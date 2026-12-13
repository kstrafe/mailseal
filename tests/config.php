<?php
$config = [
    'des_key' => file_get_contents(getenv('STATE_DIRECTORY') . '/des_key'),
    'plugins' => ['mailseal_remember'],
    'imap_host' => 'ssl://mail.example.test:993',
    'mailseal_remember_seconds' => 365 * 24 * 60 * 60,
    'db_table_auth_tokens' => 'persistent_login_tokens',
];
require_once getenv('BROWSER_KEY');
RoundcubeBrowserKey::configure($config);
