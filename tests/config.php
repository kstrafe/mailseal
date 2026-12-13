<?php
$config = [
    'des_key' => file_get_contents(getenv('STATE_DIRECTORY') . '/des_key'),
    'plugins' => ['persistent_login'],
    'ifpl_use_auth_tokens' => true,
    'ifpl_login_expire' => 365 * 24 * 60 * 60,
    'db_table_auth_tokens' => 'persistent_login_tokens',
];
require_once getenv('BROWSER_KEY');
RoundcubeBrowserKey::configure($config);
