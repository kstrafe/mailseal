<?php
// Load after mailseal_remember so we see the authenticated form of the account.
final class mailseal extends rcube_plugin
{
    private ?array $attempt = null;
    private ?array $grant = null;

    public function init()
    {
        $this->add_hook('authenticate', [$this, 'attempt']);
        $this->add_hook('write_log', [$this, 'classify']);
        $this->add_hook('login_failed', [$this, 'failed']);
        $this->add_hook('startup', [$this, 'progress']);
    }

    private function query(array $data): array
    {
        $path = rcmail::get_instance()->config->get('mailseal_socket', '/run/mailseal-watch.sock');
        $socket = @stream_socket_client('unix://' . $path, $errno, $error, 1);
        if (!$socket) {
            return [];
        }
        try {
            stream_set_timeout($socket, 3);
            $line = json_encode($data);
            if (!$line || strlen($line) >= 8192 || fwrite($socket, $line . "\n") !== strlen($line) + 1) {
                return [];
            }
            $response = json_decode((string) fgets($socket, 1024), true);
            return is_array($response) ? $response : [];
        } finally {
            fclose($socket);
        }
    }

    public function attempt($args)
    {
        unset($_SESSION['mailseal']);
        $this->grant = $this->attempt = null;
        if (!empty($args['valid']) && empty($args['abort']) && is_string($args['pass'])) {
            $this->attempt = ['user' => strtolower($args['user']), 'password' => $args['pass']];
        }
        return $args;
    }

    private function verifyProgress(): void
    {
        if ($this->attempt === null) {
            return;
        }
        $attempt = $this->attempt;
        $this->attempt = null;
        $ticket = $this->query($attempt)['ticket'] ?? null;
        if (is_string($ticket) && $ticket !== '') {
            $this->grant = ['user' => $attempt['user'], 'ticket' => $ticket];
        }
    }

    // Roundcube logs before login_failed. Preserve failed attempts verbatim
    // unless the worker has independently verified this user's password.
    public function classify($args)
    {
        $prefix = match ($args['name']) {
            'errors' => 'IMAP Error: Login failed for ',
            'userlogins' => 'Failed login for ',
            default => null,
        };
        if ($prefix === null || $this->attempt === null
            || stripos($args['line'], $prefix . $this->attempt['user'] . ' ') !== 0) {
            return $args;
        }
        $this->verifyProgress();
        if ($this->grant !== null) {
            $args['line'] = sprintf('Mailbox migration for %s from %s',
                $this->grant['user'], rcube_utils::remote_ip());
        }
        return $args;
    }

    public function failed($args)
    {
        $this->verifyProgress();
        if ($this->grant === null || strtolower($args['user']) !== $this->grant['user']) {
            return $args;
        }
        rcmail::get_instance()->session->regenerate_id(false);
        $_SESSION['mailseal'] = $this->grant;
        header('Cache-Control: no-store');
        header('Location: ./?_task=login&_action=mailseal', true, 303);
        exit;
    }

    public function progress($args)
    {
        if ($args['task'] !== 'login' || $args['action'] !== 'mailseal') {
            return $args;
        }
        $grant = $_SESSION['mailseal'] ?? null;
        $status = is_array($grant) ? $this->query($grant) : [];
        header('Cache-Control: private, no-store');
        header('Referrer-Policy: no-referrer');
        header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'");
        header('Content-Type: text/html; charset=UTF-8');
        if (empty($status['stage'])) {
            http_response_code(403);
            echo 'Progress unavailable. Please return to <a href="./">webmail</a>.';
            exit;
        }
        require __DIR__ . '/progress.php';
        exit;
    }
}
