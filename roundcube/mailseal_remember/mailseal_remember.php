<?php
// A one-use browser credential for a single configured IMAP endpoint.
// Load the browser key in config.inc.php before Roundcube opens the session.
final class mailseal_remember extends rcube_plugin
{
    private const COOKIE = '__Host-mailseal-remember';
    private bool $returning = false;

    public function init()
    {
        foreach (['startup', 'authenticate', 'login_after', 'logout_after', 'loginform_content'] as $name) {
            $this->add_hook($name, [$this, $name]);
        }
    }

    public function loginform_content($form)
    {
        if ($this->lifetime() <= 0) {
            return $form;
        }
        // Elastic hides label parents in the credentials table, including
        // the entire checkbox switch. Render it just above the submit button.
        $form['buttons'] = ['mailseal_remember' => [
            'outterclass' => 'mailseal-remember',
            'content' => '<label><input type="checkbox" name="_mailseal_remember" value="1"> Keep me signed in on this device</label>',
        ]] + ($form['buttons'] ?? []);
        return $form;
    }

    private function lifetime(): int
    {
        return (int) rcmail::get_instance()->config->get('mailseal_remember_seconds', 0);
    }

    private function cookie(string $value, int $expires): void
    {
        if (!setcookie(self::COOKIE, $value, ['expires' => $expires, 'path' => '/',
            'secure' => true, 'httponly' => true, 'samesite' => 'Lax'])) {
            throw new RuntimeException('Unable to set webmail cookie');
        }
        unset($_COOKIE[self::COOKIE]);
    }

    private function digest(string $token): string
    {
        $key = rcmail::get_instance()->config->get('des_key');
        return hash_hmac('sha256', 'mailseal-remember-v1:' . $token, $key);
    }

    public function startup($args)
    {
        $this->returning = $this->lifetime() > 0 && $_SERVER['REQUEST_METHOD'] === 'GET'
            && ($args['task'] ?? '') === 'login' && empty($args['action'])
            && empty($_SESSION['user_id']) && isset($_COOKIE[self::COOKIE]);
        if ($this->returning) {
            $args['action'] = 'login';
        }
        return $args;
    }

    private function consume(string $digest): bool
    {
        $db = rcmail::get_instance()->db;
        $table = $db->table_name('persistent_login_tokens');
        $result = $db->query("DELETE FROM $table WHERE token = ? AND expires > CURRENT_TIMESTAMP", $digest);
        return $result && $db->affected_rows($result) === 1;
    }

    public function authenticate($args)
    {
        if (!$this->returning || !empty($args['abort']) || !empty($args['user']) || !empty($args['pass'])) {
            return $args;
        }
        $token = $_COOKIE[self::COOKIE] ?? null;
        $this->cookie('', 1);
        if (!is_string($token) || !preg_match('/^[0-9a-f]{64}$/D', $token)) {
            return $args;
        }
        $app = rcmail::get_instance();
        $host = $app->config->get('imap_host');
        $db = $app->db;
        $table = $db->table_name('persistent_login_tokens');
        $digest = $this->digest($token);
        $result = $db->query("SELECT user_pass FROM $table WHERE token = ? AND expires > CURRENT_TIMESTAMP", $digest);
        $row = $result ? $db->fetch_assoc($result) : null;
        if (!$row || !is_string($host)) {
            return $args;
        }
        $plain = $app->decrypt($row['user_pass']);
        $saved = is_string($plain) ? json_decode($plain, true) : null;
        if (($saved['host'] ?? null) !== $host || !is_string($saved['user'] ?? null)
            || !is_string($saved['pass'] ?? null) || !$this->consume($digest)) {
            return $args;
        }
        // Only the winner of the atomic DELETE can hand credentials to IMAP.
        return array_replace($args, ['valid' => true, 'cookiecheck' => false,
            'user' => $saved['user'], 'pass' => $saved['pass'], 'host' => $host]);
    }

    private function revoke(): void
    {
        $token = $_COOKIE[self::COOKIE] ?? null;
        if (is_string($token)) {
            $this->consume($this->digest($token));
        }
        $this->cookie('', 1);
    }

    public function login_after($args)
    {
        $app = rcmail::get_instance();
        $remember = $this->returning || ($_SERVER['REQUEST_METHOD'] === 'POST'
            && ($_POST['_mailseal_remember'] ?? null) === '1');
        $this->returning = false;
        $ttl = $this->lifetime();
        $host = $app->config->get('imap_host');
        $remember = $remember && is_string($host) && $host !== '' && $ttl > 0;
        $expires = $remember ? time() + $ttl : 0;
        $this->revoke();
        RoundcubeBrowserKey::rotate($app, $expires);
        if (!$remember) {
            return $args;
        }
        $name = $app->user->data['username'];
        $password = $app->decrypt($_SESSION['password']);
        if (!is_string($password)) {
            throw new RuntimeException('Unable to read webmail session');
        }
        $payload = $app->encrypt(json_encode(['host' => $host, 'user' => $name, 'pass' => $password], JSON_THROW_ON_ERROR));
        $token = bin2hex(random_bytes(32));
        $db = $app->db;
        $table = $db->table_name('persistent_login_tokens');
        $db->query("DELETE FROM $table WHERE expires <= CURRENT_TIMESTAMP");
        if (!$payload || !$db->query("INSERT INTO $table (token, expires, user_id, user_name, user_pass, host)
              VALUES (?, ?, ?, ?, ?, ?)", $this->digest($token), gmdate('c', $expires),
              $app->user->ID, $name, $payload, $host)) {
            throw new RuntimeException('Unable to remember this device');
        }
        $this->cookie($token, $expires);
        return $args;
    }

    public function logout_after($args)
    {
        $this->revoke();
        RoundcubeBrowserKey::forget();
        return $args;
    }
}
