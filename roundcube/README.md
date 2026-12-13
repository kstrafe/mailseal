# Mailseal for Roundcube

Tested with Roundcube 1.7.5, PHP 8.5, PostgreSQL and one fixed IMAP
server. Install on a staging copy first. NixOS users can enable the
Mailseal module's Roundcube option instead of following these manual
steps.

1. Serve webmail exclusively over HTTPS. Back up the database, configuration
   and existing server key. Drain old web sessions. Remove any legacy
   `persistent_login` plugin. Plan revocation of old tokens and a separate
   server key rotation when upgrading from disk-only encryption.
2. Copy the two directories under `plugins/` into Roundcube's plugin
   directory. Keep `browser-key.php` and `schema.sql` outside the web root.
   Use a private, persistent, high-entropy Roundcube `des_key`. Never write
   the browser key or derived key to disk.
3. For the default unprefixed PostgreSQL schema, apply `schema.sql` as the
   database owner after the Roundcube tables exist. Verify the table
   definition first if a previous plugin created it. This script creates
   missing objects and leaves existing rows in place.
4. Give the PHP worker group access to the Mailseal progress socket only.
   The authentication socket and mailbox keys must remain inaccessible.
   For the progress page, use the matching Mailseal worker on this host.
5. Add the following at the end of `config.inc.php` after setting the
   server key. Substitute your IMAP hostname and helper location. Load
   the helper on every request before the session opens.

```php
$config['imap_host'] = 'ssl://mail.example.test:993';
$config['mailseal_socket'] = '/run/mailseal-watch.sock';
$config['mailseal_remember_seconds'] = 0;
$config['log_logins'] = true;
$config['plugins'] = array_merge(['mailseal_remember', 'mailseal'], $config['plugins'] ?? []);
require_once '/etc/roundcube/mailseal/browser-key.php';
RoundcubeBrowserKey::configure($config);
```

The plugin order matters. Configure a positive lifetime in seconds to
offer remembered login, for example `2592000` for 30 days. The checkbox
is optional. The browser receives a new secret at successful login. A
remembered login also requires a one-use token. Both host-only cookies
rotate on automatic login. Logout revokes the current token. Setting
the lifetime to zero disables automatic login without deleting records.

Validate a normal login, failed login, migration with a synthetic mailbox,
logout and a fresh browser session before rollout. Verify that proxy logs
exclude cookies and passwords. A compromised live server or a stolen
browser profile remains a risk. Save any recovery key outside webmail.
