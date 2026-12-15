<?php
$config['db_dsnw'] = 'pgsql://pgtest@unix(/tmp/pgtest)/postgres';
$config['imap_host'] = 'mail.example.test:143';
$config['imap_auth_type'] = 'PLAIN';
$config['mailseal_socket'] = '/tmp/watch.sock';
$config['plugins'] = ['mailseal_remember', 'mailseal', 'mailseal_password'];
$config['mailseal_remember_seconds'] = 3600;
$config['log_dir'] = '/tmp/pgtest/';
$config['temp_dir'] = '/tmp/pgtest/';
$config['des_key'] = file_get_contents('/tmp/pgtest/des_key');
$config['session_storage'] = 'php';
$config['ip_check'] = false;
$config['log_driver'] = 'file';
$config['log_logins'] = true;
require_once getenv('BROWSER_KEY');
RoundcubeBrowserKey::configure($config);
$config['mailseal_password_host'] = 'mail.example.test';
$config['mailseal_password_socket'] = '/tmp/change.sock';
