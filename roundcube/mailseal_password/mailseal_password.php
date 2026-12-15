<?php
// Independent local passwords. This endpoint knows nothing about SSH or peers.
final class mailseal_password extends rcube_plugin
{
    private const ACTION = 'plugin.mailseal-password';
    private string $error = '';
    private ?int $serial = null;

    public function init()
    {
        $this->add_hook('startup', [$this, 'checkSession']);
        $this->add_hook('authenticate', [$this, 'beforeLogin']);
        $this->add_hook('login_after', [$this, 'afterLogin']);
        if (rcmail::get_instance()->task === 'settings') {
            $this->add_hook('settings_actions', [$this, 'menu']);
            $this->register_action(self::ACTION, [$this, 'page']);
        }
    }

    public function menu($args)
    {
        $args['actions'][] = [
            'action' => self::ACTION, 'class' => 'password', 'label' => 'password',
        ];
        return $args;
    }

    private function user(): string
    {
        return strtolower(rcmail::get_instance()->user->data['username']);
    }

    // Allocate before IMAP auth so a concurrent old login cannot outlive a change.
    public function beforeLogin($args)
    {
        $db = rcmail::get_instance()->db;
        $row = $db->fetch_assoc($db->query("SELECT nextval('mailseal_session_seq') AS serial"));
        if (empty($row['serial'])) {
            throw new RuntimeException('Cannot verify session version');
        }
        $this->serial = (int) $row['serial'];
        return $args;
    }

    public function afterLogin($args)
    {
        $_SESSION['mailseal_serial'] = $this->serial;
        return $args;
    }

    public function checkSession($args)
    {
        if (!empty($_SESSION['user_id'])) {
            $db = rcmail::get_instance()->db;
            $result = $db->query('SELECT COALESCE((SELECT revoked_through FROM mailseal_password_changes WHERE username = ?), 0) AS cutoff', $this->user());
            $row = $result ? $db->fetch_assoc($result) : null;
            if (!isset($row['cutoff']) || (int) $row['cutoff'] > (int) ($_SESSION['mailseal_serial'] ?? 0)) {
                $this->signOut();
                header('Location: ./', true, 303);
                exit;
            }
        }
        return $args;
    }

    private function revoke(): bool
    {
        $db = rcmail::get_instance()->db;
        $table = $db->table_name('persistent_login_tokens');
        return (bool) $db->query("WITH revoked AS (
            INSERT INTO mailseal_password_changes (username, revoked_through)
            VALUES (?, nextval('mailseal_session_seq'))
            ON CONFLICT (username) DO UPDATE SET revoked_through =
              GREATEST(mailseal_password_changes.revoked_through, EXCLUDED.revoked_through)
            RETURNING username
        ) DELETE FROM $table WHERE lower(user_name) IN (SELECT username FROM revoked)", $this->user());
    }

    private function signOut(): void
    {
        $app = rcmail::get_instance();
        $userdata = ['user' => $_SESSION['username'], 'host' => $_SESSION['storage_host'],
                     'lang' => $app->user->language];
        $app->kill_session();
        $app->plugins->exec_hook('logout_after', $userdata);
    }

    // Check with the same local policy as the write path before session
    // revocation. An older or unavailable worker must fail closed.
    private function checkPassword(string $path, string $new): string
    {
        $line = json_encode(['user' => $this->user(), 'current' => '', 'new' => $new, 'check_only' => true],
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $error = 'Password checks are temporarily unavailable. Please try again later.';
        if (!$line || !($socket = @stream_socket_client('unix://' . $path, $errno, $errstr, 2))) {
            return $error;
        }
        try {
            stream_set_timeout($socket, 5);
            $result = @fwrite($socket, $line . "\n") === strlen($line) + 1 ? @fgets($socket, 64) : false;
            if ($result === "weak\n") {
                return 'This password is too predictable. Try unrelated words or generate a passphrase.';
            }
            return $result === "acceptable\n" ? '' : $error;
        } finally {
            fclose($socket);
        }
    }

    private function submit(): string
    {
        $app = rcmail::get_instance();
        if (!$app->check_request(rcube_utils::INPUT_POST)) {
            http_response_code(403);
            return 'This form has expired. Reload the page and try again.';
        }

        $current = $_POST['_current'] ?? null;
        $new = $_POST['_new'] ?? null;
        $confirm = $_POST['_confirm'] ?? null;
        $session = $app->decrypt($_SESSION['password']);
        if (!is_string($current) || $current === '' || !is_string($session) || !hash_equals($session, $current)) {
            return 'Your current password is incorrect.';
        }
        if (!is_string($new) || strlen($new) > 256 || !preg_match('/\A[^\p{Cc}]{16,}\z/u', $new)) {
            return 'Use at least 16 characters, up to 256 bytes, without control characters.';
        }
        if ($new !== $confirm) {
            return 'The new passwords do not match.';
        }
        if (hash_equals($current, $new)) {
            return 'Choose a different password.';
        }

        $line = json_encode(['user' => $this->user(), 'current' => $current, 'new' => $new],
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $path = $app->config->get('mailseal_password_socket', '/run/mailseal-password.sock');
        $error = $this->checkPassword($path, $new);
        if ($error !== '') {
            return $error;
        }
        if (!$line || strlen($line) >= 8192 || !($socket = @stream_socket_client('unix://' . $path, $errno, $errstr, 2))) {
            return 'Password changes are temporarily unavailable. Please try again later.';
        }
        try {
            // Invalidate other sessions before committing, even if PHP is
            // interrupted after the worker has replaced the key record.
            if (!$this->revoke()) {
                return 'Unable to sign out other devices. Your password was not changed.';
            }
            stream_set_timeout($socket, 25);
            $result = @fwrite($socket, $line . "\n") === strlen($line) + 1 ? @fgets($socket, 64) : false;
        } finally {
            fclose($socket);
        }
        // Cover logins which started while the key was being rewrapped.
        $revoked = $this->revoke();
        $this->signOut();
        if ($result === "ok\n" && $revoked) {
            $message = 'Password changed. Sign in again with your new password.';
        } elseif ($result === "changed-kick-failed\n" || $result === "ok\n") {
            $message = 'Password changed. Some sessions may remain open. Contact the administrator.';
        } else {
            $message = 'Password change could not be confirmed. Sign in again to check your password.';
        }
        header('Content-Type: text/html; charset=UTF-8');
        echo '<!doctype html><html lang="en"><meta name="viewport" content="width=device-width, initial-scale=1">'
           . '<title>Mailbox password</title><main style="max-width:30rem;margin:12vh auto;padding:1.5rem;font:1.1rem/1.55 system-ui;color-scheme:light dark">'
           . '<h1>Mailbox password</h1><p role="status">' . $message . '</p><a href="./">Sign in</a></main></html>';
        exit;
    }

    public function page()
    {
        $app = rcmail::get_instance();
        header('Cache-Control: private, no-store');
        if (empty($_SESSION['user_id']) || !$app->user->ID || $app->task !== 'settings') {
            http_response_code(403);
            exit;
        }
        if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            $this->error = $this->submit();
        }
        $this->include_stylesheet('password.css');
        $this->include_script('vendor/zxcvbn.js');
        $this->include_script('vendor/words.js');
        $this->include_script('password.js');
        $this->register_handler('plugin.body', [$this, 'form']);
        $app->output->set_pagetitle('Change password');
        $app->output->send('plugin');
    }

    public function form()
    {
        $app = rcmail::get_instance();
        $host = htmlspecialchars($app->config->get('mailseal_password_host', $app->config->get('imap_host')), ENT_QUOTES, 'UTF-8');
        $account = htmlspecialchars($this->user(), ENT_QUOTES, 'UTF-8');
        $body = '<h1>Change password</h1><p class="ms-account">' . $account . '</p>'
            . '<div class="ms-scope"><strong>' . $host . '</strong>'
            . '<p>Only the password on this server will change. Your other mail server keeps its own password.</p></div>';
        if ($this->error !== '') {
            $body .= '<p role="alert" class="alert alert-danger">' . htmlspecialchars($this->error) . '</p>';
        }
        foreach (['current' => 'Current password', 'new' => 'New password', 'confirm' => 'Confirm new password'] as $id => $label) {
            $auto = $id === 'current' ? 'current-password' : 'new-password';
            $field = $id === 'confirm' ? 'password confirmation' : strtolower($label);
            $body .= '<label for="ms-' . $id . '">' . $label . '</label>'
                . '<div class="ms-field">'
                . '<input type="password" autocapitalize="none" autocorrect="off" spellcheck="false"'
                . ' class="form-control" name="_' . $id . '" id="ms-' . $id
                . '" autocomplete="' . $auto . '" required' . ($id === 'new' ? ' aria-describedby="ms-hint"' : '') . '>'
                . '<button type="button" class="ms-toggle" aria-controls="ms-' . $id
                . '" data-field="' . $field . '" hidden>Show</button></div>';
            if ($id === 'new') {
                $blocked = file(__DIR__ . '/blocked.txt', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
                $body .= '<small id="ms-hint">Use at least 16 characters. Spaces are welcome.</small>'
                    . '<div id="ms-strength" data-blocked="' . htmlspecialchars(implode(' ', $blocked)) . '" role="status"></div>'
                    . '<div id="ms-generator" hidden>'
                    . '<button type="button" id="ms-generate" aria-controls="ms-suggestion">Generate a passphrase</button>'
                    . '<div id="ms-suggestion" hidden>'
                    . '<div id="ms-phrase" dir="ltr" translate="no"></div>'
                    . '<small>Save this phrase in your password manager before continuing.</small>'
                    . '<div class="ms-actions"><button type="button" id="ms-use">Use this phrase</button>'
                    . '<button type="button" id="ms-another">Try another</button>'
                    . '<button type="button" id="ms-dismiss">Dismiss</button></div></div>'
                    . '<span class="sr-only" id="ms-feedback" role="status"></span></div>';
            }
        }
        $body .= '<p class="ms-note">You’ll be signed out on all devices using this server. Update your mail apps when you sign back in.</p>'
            . '<button type="submit" class="btn btn-primary">Change password</button>';
        return '<div class="scroller ms-password">' . $app->output->form_tag([
            'id' => 'ms-password', 'method' => 'post', 'action' => './?_task=settings&_action=' . self::ACTION,
        ], $body) . '</div>';
    }
}
