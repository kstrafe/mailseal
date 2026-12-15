<?php

// Loaded by config.inc.php before Roundcube opens its session. Never persist
// the browser secret or derived key in session data, preferences or the DB.
final class RoundcubeBrowserKey
{
    private const COOKIE = '__Host-rc-key';
    private const OPTIONS = [
        'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax',
    ];
    private static string $serverKey;

    private static function derive(string $secret): string
    {
        return hash_hkdf('sha256', $secret, 32, 'roundcube/browser/v1', self::$serverKey);
    }

    public static function configure(array &$config): void
    {
        self::$serverKey = $config['des_key'];
        $cookie = $_COOKIE[self::COOKIE] ?? null;
        if (is_string($cookie) && preg_match('/^[0-9a-f]{64}$/D', $cookie)) {
            $secret = hex2bin($cookie);
        } else {
            // A fresh request can log in, but cannot reopen an existing session.
            unset($_COOKIE['roundcube_sessauth']);
            $secret = random_bytes(32);
        }

        $config['des_key'] = self::derive($secret);
        $config['cipher_method'] = 'aes-256-gcm';
        $config['dont_override'] = array_merge($config['dont_override'] ?? [], ['des_key', 'cipher_method', 'imap_host', 'mailseal_socket', 'mailseal_password_host', 'mailseal_password_socket', 'mailseal_remember_seconds']);
    }

    // Called after successful authentication and before mailseal_remember
    // stores the encrypted credential in the remember-me table.
    public static function rotate(rcmail $app, int $expires): void
    {
        $pass = $app->decrypt($_SESSION['password']);
        if ($pass === false) {
            throw new RuntimeException('Cannot unlock Roundcube session');
        }

        $secret = random_bytes(32);
        $app->config->set('des_key', self::derive($secret), true);
        $_SESSION['password'] = $app->encrypt($pass);
        if (!$_SESSION['password'] || !setcookie(self::COOKIE, bin2hex($secret),
            self::OPTIONS + ['expires' => $expires])) {
            throw new RuntimeException('Cannot secure Roundcube session');
        }
    }

    public static function forget(): void
    {
        setcookie(self::COOKIE, '', self::OPTIONS + ['expires' => 1]);
    }
}
