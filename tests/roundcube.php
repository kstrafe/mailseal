<?php
// Run via roundcube.sh against disposable PostgreSQL.
error_reporting(E_ALL);
set_error_handler(function ($severity, $message, $file, $line) {
    throw new ErrorException($message, 0, $severity, $file, $line);
});
$package = getenv('TEST_ROUNDCUBE_PACKAGE');
require $package . '/program/lib/Roundcube/rcube.php';
require $package . '/program/lib/Roundcube/rcube_utils.php';

class TestConfig
{
    public array $values;
    public function __construct()
    {
        require getenv('TEST_ROUNDCUBE_CONFIG');
        $this->values = $config;
    }
    public function get($key, $default = null) { return $this->values[$key] ?? $default; }
    public function set($key, $value, $immutable = false) { $this->values[$key] = $value; }
    public function get_crypto_key($key) { return $this->get($key); }
    public function get_crypto_method() { return $this->get('cipher_method'); }
}

class TestDatabase
{
    public PDO $pdo;
    public function __construct()
    {
        $this->pdo = new PDO(getenv('TEST_ROUNDCUBE_DSN'), null, null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        ]);
    }
    public function query($sql, ...$parameters)
    {
        $statement = $this->pdo->prepare($sql);
        $statement->execute($parameters);
        return $statement;
    }
    public function table_name($name) { return $name; }
    public function affected_rows($result) { return $result->rowCount(); }
    public function now() { return 'CURRENT_TIMESTAMP'; }
    public function fetch_assoc($statement) { return $statement->fetch(PDO::FETCH_ASSOC); }
}

// Keep Roundcube's real encryption and input helpers; isolate its UI and IMAP server.
class rcmail extends rcube
{
    protected function __construct($env = '')
    {
        $this->config = new TestConfig();
        $this->db = new TestDatabase();
        $this->user = (object) ['ID' => 1, 'data' => ['username' => 'test@example.test']];
    }
    public static function get_instance($mode = 0, $env = '')
    {
        return self::$instance ??= new self();
    }
}

class rcube_plugin
{
    public function load_config() {}
    public function add_hook($name, $callback) {}
}
require $package . '/plugins/mailseal_remember/mailseal_remember.php';

function browserCookies()
{
    $expires = 0;
    foreach (headers_list() as $header) {
        if (!preg_match('/^Set-Cookie: (__Host-mailseal-remember|__Host-rc-key)=([^;]*)/i', $header, $matches)) {
            continue;
        }
        [, $name, $value] = $matches;
        check(str_contains($header, 'secure'), 'Cookie must require HTTPS');
        check(str_contains($header, 'HttpOnly'), 'Cookie must be inaccessible to JavaScript');
        $expiration = preg_match('/; expires=([^;]+)/i', $header, $date) ? strtotime($date[1]) : 0;
        if ($name === '__Host-rc-key') {
            check(str_contains($header, 'SameSite=Lax') && str_contains($header, 'path=/')
                && !str_contains(strtolower($header), 'domain='), 'Host-only key cookie');
            $expires = $expiration;
        }
        if ($expiration && $expiration < time()) {
            unset($_COOKIE[$name]);
        } else {
            $_COOKIE[$name] = urldecode($value);
        }
    }
    header_remove('Set-Cookie');
    return $expires;
}

function check($condition, $message)
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

$app = rcmail::get_instance();
$db = $app->db;
$db->query("INSERT INTO users (user_id, username, mail_host) VALUES (1, 'test@example.test', 'mail.example.test')");
$password = str_repeat('long-password-', 20);
$credentials = ['user' => 'test@example.test', 'pass' => $password, 'host' => 'ssl://mail.example.test:993'];
$_SESSION = ['password' => $app->encrypt($password)];
$_SERVER['REQUEST_METHOD'] = 'GET';
$_SERVER['HTTPS'] = 'on';
session_set_cookie_params(['path' => '/', 'secure' => true, 'httponly' => true]);
$_COOKIE = $_POST = [];
$plugin = new mailseal_remember();
$plugin->init();
$plugin->authenticate($credentials);
$plugin->login_after([]);
check(browserCookies() === 0 && !isset($_COOKIE['__Host-mailseal-remember']), 'No persistent cookies without opt-in');
$key = '__Host-rc-key';
check(strlen($_COOKIE[$key]) === 64, 'Missing session key');
$session = $_COOKIE;
foreach ([[], [$key => 'invalid'], [$key => []], [$key => str_repeat('a', 64)]] as $cookies) {
    $_COOKIE = $cookies;
    $app->config = new TestConfig();
    check($app->decrypt($_SESSION['password']) === false, 'Wrong browser opened session');
}
$_COOKIE = $session;
$app->config = new TestConfig();
check($app->decrypt($_SESSION['password']) === $password, 'Browser must reopen session');

$_SERVER['REQUEST_METHOD'] = 'POST';
$_POST['_mailseal_remember'] = '1';
$plugin->login_after([]);
$expires = browserCookies();
$firstCookie = $_COOKIE['__Host-mailseal-remember'];
$firstBrowser = $_COOKIE;
check($firstBrowser[$key] !== $session[$key], 'Login must rotate browser secret');
$app->config = new TestConfig();
check(abs($expires - time() - 31536000) <= 2, 'Remember-me must last one year');
$row = $db->fetch_assoc($db->query('SELECT * FROM persistent_login_tokens'));
check($row['user_pass'] !== $password, 'Stored credentials must be encrypted');
check(json_decode($app->decrypt($row['user_pass']), true)['pass'] === $password, 'Long passwords must survive storage');
check(strlen($firstCookie) === 64 && $firstCookie !== $row['token'], 'Cookie must contain only an authentication token');

// The complete server-side state, including the server key, is insufficient.
check(!str_contains(serialize([$row, $_SESSION]), $firstBrowser[$key]), 'Secret stored server-side');
$_SERVER['REQUEST_METHOD'] = 'GET';
$app->config->set('mailseal_remember_seconds', 0);
check($plugin->loginform_content([]) === [], 'Disabled tokens must hide the opt-in');
check(empty($plugin->startup(['task' => 'login'])['action']), 'Disabled tokens cannot log in');
foreach ([null, 'broken', str_repeat('f', 64)] as $wrong) {
    $_COOKIE = ['__Host-mailseal-remember' => $firstCookie, $key => $wrong];
    $app->config = new TestConfig();
    check($app->decrypt($row['user_pass']) === false, 'Disk data opened remembered password');
    $plugin->startup(['task' => 'login', 'action' => '']);
    $failed = $plugin->authenticate(['user' => '', 'pass' => '', 'host' => '']);
    browserCookies();
    check(empty($failed['valid']) && !isset($_COOKIE['__Host-mailseal-remember']), 'Wrong browser accepted token');
}
$_COOKIE = $firstBrowser;
$app->config = new TestConfig();

// Simulate a new browser session and ensure that automatic login rotates the token.
$_POST = $_SESSION = [];
$plugin = new mailseal_remember();
$plugin->init();
check($plugin->startup(['task' => 'login', 'action' => ''])['action'] === 'login', 'Returning browser must authenticate');
$restored = $plugin->authenticate(['user' => '', 'pass' => '', 'host' => '']);
check($restored['user'] === $credentials['user'] && $restored['pass'] === $password, 'Automatic login must restore credentials');
check($restored['host'] === $credentials['host'], 'Automatic login must retain the TLS IMAP endpoint');
check(!$db->fetch_assoc($db->query('SELECT * FROM persistent_login_tokens')), 'Used token must be consumed');
$_SESSION['password'] = $app->encrypt($restored['pass']);
$plugin->login_after([]);
$expires = browserCookies();
check($_COOKIE[$key] !== $firstBrowser[$key], 'Automatic login must rotate browser secret');
$app->config = new TestConfig();
check($app->decrypt($_SESSION['password']) === $password, 'Renewed browser must reopen session');
check($_COOKIE['__Host-mailseal-remember'] !== $firstCookie, 'Automatic login must rotate the cookie');
check(abs($expires - time() - 31536000) <= 2, 'Automatic login must renew expiration');

$plugin->logout_after([]);
browserCookies();
check(!$_COOKIE, 'Logout must clear the persistent cookie');
check(!$db->fetch_assoc($db->query('SELECT * FROM persistent_login_tokens')), 'Logout must revoke the token');

// Expired and replayed tokens must fail closed.
$_SERVER['REQUEST_METHOD'] = 'POST';
$_POST['_mailseal_remember'] = '1';
$app->config = new TestConfig();
$plugin = new mailseal_remember();
$_SESSION = ['password' => $app->encrypt($password)];
$plugin->authenticate($credentials);
$plugin->login_after([]);
browserCookies();
$db->query("UPDATE persistent_login_tokens SET expires = CURRENT_TIMESTAMP - INTERVAL '1 second'");
$_SERVER['REQUEST_METHOD'] = 'GET';
$plugin->startup(['task' => 'login', 'action' => '']);
$failed = $plugin->authenticate(['user' => '', 'pass' => '', 'host' => '']);
browserCookies();
check(empty($failed['valid']) && !isset($_COOKIE['__Host-mailseal-remember']), 'Expired token must not authenticate');
$_COOKIE = $firstBrowser;
$app->config = new TestConfig();
$_SERVER['REQUEST_METHOD'] = 'GET';
$plugin->startup(['task' => 'login', 'action' => '']);
$failed = $plugin->authenticate(['user' => '', 'pass' => '', 'host' => '']);
browserCookies();
check(empty($failed['valid']) && !isset($_COOKIE['__Host-mailseal-remember']), 'Consumed token must not authenticate');

echo "PASS: opt-in, encrypted storage, automatic login, renewal, rotation, logout, expiry, replay rejection\n";
