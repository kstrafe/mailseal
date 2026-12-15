# Mailseal for Roundcube

Tested with Roundcube 1.7.5, PHP 8.5, PostgreSQL and one fixed IMAP
server. Install on a staging copy first. NixOS users can enable the
Mailseal module's Roundcube option instead of following these manual
steps.

1. Serve webmail exclusively over HTTPS. Back up the database, configuration
   and existing server key. Drain old web sessions. Remove any legacy
   `persistent_login` plugin. Plan revocation of old tokens and a separate
   server key rotation when upgrading from disk-only encryption.
2. Copy the plugin directories under `plugins/` into Roundcube's plugin
   directory. Keep `browser-key.php` and `schema.sql` outside the web root.
   Use a private, persistent, high-entropy Roundcube `des_key`. Never write
   the browser key or derived key to disk.
3. For the default unprefixed PostgreSQL schema, apply `schema.sql` as the
   database owner after the Roundcube tables exist. Verify the table
   definition first if a previous plugin created it. This script creates
   missing objects and leaves existing rows in place.
4. Give the PHP worker group access to the Mailseal progress socket.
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

## Local password changes

Enable `services.mailseal.roundcube.passwordChange` on NixOS. On other
systems apply the additive PostgreSQL schema, install the matching worker
and password supervisor, then load `mailseal_password` after
`mailseal_remember` and `mailseal`. Set `mailseal_password_host` to the
canonical hostname shown to users. Use one fixed local IMAP endpoint
and one unprefixed Roundcube database per server. Do not enable a second
password plugin or log request bodies. Keep PHP exception arguments off.

Under **Settings → Password**, the current password must match the
authenticated session and decrypt the local key. A new password must
differ, contain at least 16 characters, use at most 256 UTF-8 bytes and
contain no control characters. The Rust worker also checks a local list of
predictable phrases and requires a zxcvbn score of at least 3 out of 4.
The same checks apply to new passwords set with the Rust admin tool
during a change or recovery. Existing credentials still unlock the key.
The browser meter is advisory. The browser and Rust estimators can
differ and each scores up to the first 100 characters. Mailseal uses the
full accepted password to protect the key.

**Generate a passphrase** draws six independent words with Web Crypto
on a secure page. Save the example privately before selecting **Use this
phrase**. The selection fills both new password fields. Only submitting
the form sends the password to the local server. Dismissing the preview,
pressing Escape in the form, switching tabs or leaving the page clears
the suggestion. No third-party service, clipboard or browser storage is
needed. Deploy the updated worker alongside the plugin.

The worker holds the account and backup
locks, verifies the new wrapper, then atomically replaces the local
record. Mail, the public key and recovery wrapper are unchanged. Save a
separate recovery secret for each server outside webmail. Previously
saved backups still require the credentials valid at backup time.

The native adapter still checks account membership and rejects disabled
entries. It verifies the configured hash only for mailboxes without a
bound key. Update the adapter and worker together. The worker supports
the previous verified-login protocol during upgrades. Changing the
initial hash never resets a bound password. Pending accounts on a peer
still need their own first login with that peer's initial password.

The dedicated socket accepts one bounded JSON line with only the local
user, current password and new password for a change. Before revoking
web sessions, the plugin sends a separate request with `check_only` set
to true and an empty current password. This checks only the proposed
password and returns `weak` or `acceptable` without accessing a mailbox.
A change request always repeats the policy check. The service runs
`bash change-password.sh MAIL_USER MAIL_GROUP DOVEADM WORKER [SETTINGS]`.
The wrapper reads only the worker's account result. The worker receives
the socket on standard input after dropping privileges. Keep that socket
restricted to the webmail service. Never grant PHP access to the auth
socket, the key directory, sudo or arbitrary doveadm commands.

A web change revokes local remember tokens and invalidates old web
sessions on their next request. Revocation runs before and after the
worker to cover overlapping logins. A busy mailbox, interrupted request
or a failed write can therefore require signing in again. If the result
is uncertain, check the new password before retrying. The supervisor
disconnects active Dovecot mail sessions after saving. Existing outbound
SMTP connections may finish. Update saved IMAP, POP and SMTP credentials
for this server. The other server is never contacted. Administrative CLI
changes bypass the web session table, so revoke web sessions separately.


### Bundled password resources

The password page serves both JavaScript resources locally.

- [EFF large word list](https://www.eff.org/dice) © 2016 Electronic Frontier Foundation,
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The dice indices
  were removed and the 7,776 words packaged into `vendor/words.js`.
- [zxcvbn 4.4.2](https://registry.npmjs.org/zxcvbn/-/zxcvbn-4.4.2.tgz)
  from npm, MIT license in `vendor/zxcvbn-LICENSE.txt`. The vendored script
  is `package/dist/zxcvbn.js` with the source map reference removed.
  The original tarball has SHA-512 (base64)
  `Bq0B+ixT/DMyG8kgX2xWcI5jUvCwqrMxSFam7m0lAf78nf04hv6lNCsyLYdyYTrCVMqNDY/206K7eExYCeSyUQ==`.
