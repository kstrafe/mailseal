# Staging Mailseal on NixOS

Use a fresh virtual-user Maildir test host. The module supplies the native
Dovecot authentication and session guard plugins, socket-activated migration
workers, administrative CLI and offline exporter. The optional Roundcube
integration supplies progress, browser-bound credentials and a PostgreSQL
table. The module does not provision public DNS, mail domains, SMTP routing,
certificates, backups or account passwords.

The integration target is x86_64 Linux with the Dovecot 2.4 and Roundcube
packages from the locked nixpkgs. The auth and guard modules compile against
the host's `services.dovecot2.package`. Pin that package set when testing.
Retest after every Dovecot or Roundcube upgrade.

## Example

Import `inputs.mailseal.nixosModules.default` from the host flake. Keep
the host's TLS, protocol and virtual account settings. Configure the mail
owner and paths to match the actual Maildirs. The example assumes a
dedicated, pre-existing `/var/vmail` owned by `vmail` and a runtime password
file supplied by the host.

```nix
{ inputs, ... }:
{
  imports = [ inputs.mailseal.nixosModules.default ];
  services.dovecot2 = {
    enable = true;
    settings = {
      dovecot_config_version = "2.4.4";
      dovecot_storage_version = "2.3.21.1";
      protocols.imap = true;
      protocols.lmtp = true;
    };
  };
  services.mailseal = {
    enable = true;
    root = "/var/vmail";
    stateDir = "/var/lib/mailseal";
    passwdFile = "/run/dovecot2/passwd";
    accounts."alice@example.test" = {
      enroll = false;
      recoveryNotice = true;
    };
  };
}
```

The example versions match the VM fixture. Keep the storage version of
an existing installation. The server must use the NixOS-generated Dovecot
settings and system plugin directory. Mailseal uses one shared Unix UID
and GID. Store addresses in lowercase. Use runtime `address:{SCHEME}hash`
entries readable by the Dovecot auth worker. The file must remain present
even after enrollment. Never put passwords, password hashes or private keys
into Nix expressions.

Check the effective database order in staging. Mailseal passdb must run
first for the selected addresses. The prefetch userdb must come before
the Mailseal userdb. Preserve your ordinary passdb and userdb for everyone
else, excluding managed addresses from fallback authentication. Disable
authentication caching. Keep LMTP workers at one request per process.
If using quotas, enable the Dovecot user quota plugin and declare the
account's `quota` explicitly, for example `"2G"`.

## Rollout

1. Follow [the pilot checklist](../README.md#before-a-pilot). Back up the
   original mailbox and keys, test recovery and restart Dovecot with all
   old sessions drained. Check an unselected user and the selected account
   before enabling migration. With `enroll = false` the selected account
   can still use its existing mailbox.
2. Run `runuser -u vmail -- mail-pilot preflight alice@example.test`. Fix
   storage, quota and locking issues before proceeding. Use the configured
   mail identity for every administrative command.
3. Set `enroll = true` for one disposable account and activate in staging.
   A correct IMAP or POP3 password initiates migration. Roundcube uses IMAP.
   The first request may return a temporary error. SMTP authentication and
   LMTP delivery alone do not trigger migration.
4. Check `mail-pilot status ADDRESS`, folders, delivery, quotas and the
   encrypted recovery notice. Save the recovery key outside webmail. Test
   an [offline export](../README.md#offline-recovery) from a consistent
   copy of the JSON record and sealed Maildir. Keep independent backups.
5. The old `mail.plain` directory remains readable on disk until manual
   finalization. Only after verification, `mail-pilot finalize ADDRESS`
   prompts for the password, recovery secret and address before deleting
   that copy. This cannot erase snapshots, backups or earlier disk blocks.

Keep migrated addresses configured even if you disable new enrollments.
Turning enrollment off leaves existing keys and encrypted mail in use.
Removing the plugins after cutover can break access. Recover from a
consistent backup if a rollback is necessary. Use `mail-pilot passwd`
to rewrap an existing login key. Editing the password hash alone cannot
rewrap it. A successful `mail-pilot recover` consumes the recovery wrapper.
Issue and save a new secret using `mail-pilot recovery-key`.

## Optional Roundcube integration

Use the NixOS Roundcube service with local PostgreSQL, a fixed IMAP
endpoint and HTTPS. Remove the previous `persistent_login` plugin. The
module supplies the Roundcube plugin package. Merge additional third-party
plugins deliberately if the host already overrides that package.

```nix
services.roundcube = {
  enable = true;
  hostName = "webmail.example.test";
  extraConfig = "$config['imap_host'] = 'ssl://mail.example.test:993';";
};
services.mailseal.roundcube = {
  enable = true;
  rememberSeconds = 2592000;
  passwordChange = true;
};
```

Password changes are opt-in. The password service runs the worker under
the mail UID and calls `doveadm kick` for the exact account after a change.
PHP can use only the progress and password sockets. See the
[Roundcube guide](../roundcube/README.md#local-password-changes) for
session handling, initial passwords and failure behaviour.

The lifetime defaults to zero, which disables remembered login. Positive
values enable a checkbox and renew the lifetime on automatic login.
Ordinary sessions still require the browser key. The module creates the
token table without clearing an existing database. For an existing webmail
installation, stop the PHP pool and plan a separate credential rotation
and revocation of legacy sessions and tokens. Test this on a disposable
database first. The fixture upgrade script deliberately deletes sessions.
Disabling remembered login does not erase stored rows. Revoke old records
before re-enabling it if they must stay invalid.

Treat a stolen browser profile or a compromised live server as a separate
risk. The browser supplies a secret that is absent from the server-side
credential store. Both cookies together can sign in until expiration or
revocation. Keep password logging off and check the deployed Fail2ban rules.

## Upgrading an existing encrypted mailbox

The sealed userdb reply disables Dovecot's adaptive message cache with
`mail_never_cache_fields=*`. This covers both login and delivery.
The guard rejects an encrypted session that lacks this setting. Reading
headers and previews can require more disk I/O. Maildir filenames,
message sizes, flags, folder names and UID metadata remain visible.

A previous release could write subjects and previews to
`dovecot.index.cache`. Changing the setting cannot erase existing files.
During a maintenance window, drain sessions, stop all mailbox writers and
inventory the affected sealed trees on a verified backup first. For example,
run this read-only check against one restored account.

```bash
find /restore/example.test/alice/sealed/mail -type f -name 'dovecot.index.cache*' -print
```

Treat any hits as sensitive. With Dovecot stopped, quarantine the cache
files on encrypted storage and validate the mailbox after reopening it
with the new plugin. Preserve the UID lists, index logs and message files.
Review snapshots and old backups separately. Search indexes and webmail
caches maintained by other software are outside the plugin's control.

## Configuration changes after enrollment

Changing `services.mailseal.accounts` regenerates the worker settings and
Dovecot routing filters without recompiling the native plugins. A NixOS
switch can still restart Dovecot. Keep the host's password file and any
additional passdb exclusions in sync with the selected addresses.

The NixOS pre-switch check looks for existing key records, sealed trees
and retained originals. It also checks the previous locations recorded
in `/etc/mailseal/paths`. It refuses switches that would drop an enrolled
address or switch away from occupied storage. Leave the module imported
when disabling it so this check can run. The check only examines mounted
paths and cannot protect a boot into an older generation. Quiesce new
enrollments and keep the mailbox and key filesystems mounted during a
switch. Plan a separate offline migration for storage moves.
