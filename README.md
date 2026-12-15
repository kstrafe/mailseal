# Mailseal for Dovecot and Roundcube

This repository develops mailbox encryption and webmail credential protection
against upstream Dovecot and Roundcube. It contains no production configuration.
The initial compatibility reference comes from the stravps-2 integration
through NixOS commit `7bd8548`.

- `dovecot/auth/` implements the native passdb and userdb adapter in Rust.
  A small C shim handles the versioned Dovecot ABI and password schemes.
  The companion `mailseal_guard` storage plugin holds a shared lock for
  the lifetime of each plaintext mail session.
- `dovecot/worker/` implements enrollment, mailbox operations and the
  administrative CLI. It runs under the mail UID. The C helper in
  `dovecot/seal.c` uses Dovecot's encrypted streams. Dovecot reads the
  resulting messages with its upstream mail_crypt plugin. The original
  Python worker and Lua adapter remain as compatibility references.
- `roundcube/mailseal/` provides the migration progress plugin. The separate
  `roundcube/mailseal_remember/` plugin uses a browser key configured
  before session startup. The optional `mailseal_password` plugin adds
  local password changes to Settings without patching Roundcube.
- `nixos/module.nix` exports an opt-in NixOS module. See the
  [staging guide](nixos/README.md) and the [offline exporter](#offline-recovery).

These experimental components are for local testing. Do not run the upgrade
script on an existing database. It clears remembered logins and sessions.

## Runtime accounts

The native Dovecot adapter asks the socket-activated worker which addresses
Mailseal manages. Each worker reads the `accounts` object in its settings JSON
on startup. Upgrade the adapter and worker together once. Subsequent address
changes reuse the same binaries. The old `MAILSEAL_USERS` build variable has
no effect.

For a standalone install, keep the settings file administrator-owned and
readable by the mail worker. Add the password-file entry and mailbox first,
then replace the JSON atomically. For example, an entry under `accounts` can
look like this.

```json
{
  "alice@example.test": { "enroll": false, "quota": "2G" }
}
```

Keep Dovecot auth caching disabled. A new request sees the new file once
Dovecot routes that address to Mailseal. If using explicit username filters,
update them and reload Dovecot too. On NixOS, edit
[`services.mailseal.accounts`](nixos/README.md) and switch normally.

An unlisted address can continue to another configured user database.
If the worker cannot read its settings, or finds a key record, sealed
directory or retained original for an unlisted mailbox, it returns a
temporary failure. Keep enrolled accounts listed. Removing an entry does
not delete mail, change passwords or terminate open sessions.

## Build the 0.1.0 staging packages

```bash
nix build --offline .#release --out-link result-release
(cd result-release && sha256sum -c SHA256SUMS)
```

The source archive contains the pinned NixOS module, Rust and C sources,
both webmail plugins and the synthetic tests. Build the native plugins
against the host Dovecot using the [module instructions](nixos/README.md).
The separate Roundcube archive includes the PHP plugins, browser key
helper, SQL schema and [manual installation guide](roundcube/README.md).
Keep the helper and schema outside the public web root.

The tested combination is Dovecot 2.4.5 and Roundcube 1.7.5 on x86_64
Linux. This staging build has not received an independent security audit.
Keep existing backup and recovery procedures in place.

## Local test

Run as an ordinary user on x86_64 Linux with Nix flakes, unprivileged user
namespaces, subordinate UID/GID ranges, and working newuidmap/newgidmap.
No root login, public domains, certificates or live accounts are required.

```bash
cd ~/k/base/mailserver
nix run --offline .#test
```

On a clean machine first run `nix build .#test` while connected to fetch
the pinned packages. The resulting `./result/bin/test-mailserver` runs
without Nix evaluation or network access. Build again after source edits.
Add new files to Git before running the flake so Nix sees them.

For a memory, CPU and process budget on a systemd host, run the same test
in a user scope. The Nix daemon builds outside this scope.

```bash
systemd-run --user --scope --quiet -p MemoryMax=1G -p TasksMax=128 \
  -p CPUQuota=200% nix run --offline .#test
```

The test launches real Dovecot, its mail_crypt and Sieve plugins, PHP,
Roundcube code and PostgreSQL. The user, mount, PID, hostname and network
namespaces live for one test run. Only loopback exists. A private dnsmasq
answers for mail.example.test and the example.test MX with no upstream
servers. Tests check a negative DNS response and use the mail hostname
for IMAP and POP3. The MX fixture checks DNS only. Delivery uses local LMTP.
The runner mounts disposable tmpfs filesystems on /etc, /tmp and /run
inside the namespace. This setup isolates test services, but other host
files can still be visible. Run trusted project code only.

## Browser, stress and VM tests

Run the extended suite with headless Chromium or build the separate NixOS
VM test on a machine with KVM available to the Nix builder.

```bash
nix run --offline .#browser
nix run --offline .#stress
nix build --offline --no-link -L .#vm
```

Omit `--offline` once to populate the store. The tests use synthetic
accounts and disposable TLS certificates. The browser runs inside the
network namespace as its own user, with Playwright's browser sandbox
disabled. Only run trusted fixtures. Chromium trusts the temporary
HTTPS proxy key for this run. PHP and Dovecot use loopback behind it.
The VM uses its own hosts entry and a separate IMAPS test certificate.

## Multi-gigabyte migration

Run the optional scale test on a host with at least 7 GiB of available
memory. It creates a private 5 GiB tmpfs to hold both Maildirs.

```bash
systemd-run --user --scope --quiet -p MemoryMax=6G -p TasksMax=128 \
  -p CPUQuota=200% nix run --offline .#scale
```

The test migrates 64 large messages and 1,024 small ones. It checks
progress, restarts Dovecot and compares every original SHA-256 digest
with the message retrieved over IMAP. The memory-backed filesystem
exercises the data volume without measuring production disk latency.

## What the tests cover

- Alice signs in over IMAP. An incorrect password and SMTP authentication
  alone do not enroll her. A small tmpfs forces a low-space failure and
  leaves the original in place. With space restored, a valid IMAP attempt
  starts migration and gets a temporary failure. The next login sees the
  same messages, UIDs, flags, dates and subscriptions, plus one notice.
- Carol submits Roundcube's login form on a second domain. The test
  holds migration before encrypting the notice, checks the verified count,
  and confirms an unrelated session gets HTTP 403. The browser variant
  signs in concurrently over HTTPS, checks the mobile layout and waits for
  automatic refresh to reach completion with just one form submission.
  Roundcube's IMAP client checks for one notice from her domain.
  A second attempt with a wrong password gets HTTP 401. The pinned
  `roundcube-auth` Fail2ban filter runs against Roundcube's own login log.
  Only the incorrect password matches. Bob stays outside enrollment.
- A pre-existing IMAP connection prevents migration while retaining access.
  A stale plaintext lookup after publication fails to open a new session.
- The stress test fills the private 128 MiB tmpfs during copying, kills a
  worker at notice creation, then rewrites a source message while keeping
  its size and mtime. Each run must stop before publication. A successful
  retry checks the hashes of 129 messages including a 16 MiB body and
  verifies that exactly one new recovery notice arrived. The intentional
  full-disk failure prints `Fatal: Encryption failed` from the helper.
- After a simulated interrupted publication, the same notice and key work.
  We check the encrypted message headers and search the fixture mailbox
  trees, key records and Dovecot log for the raw recovery secret. The test
  changes the password and uses the emailed key to recover the mailbox.
  It checks key consumption, POP3, Sieve, cleanup, and refusal to deliver
  into a mailbox with a missing key.
- A separate PHP test uses the Mailseal remembered-login plugin, Roundcube
  crypto helpers, a disposable PostgreSQL database and simulated browser
  cookies. It tests upgrade, renewal, rotation, replay, expiry and logout.
  Chromium signs in again with just the two host cookies over HTTPS and
  verifies that both rotate. The export test decrypts copied backups with
  both credentials and rejects a wrong recovery key and a damaged message.
- The Python reference reads a Rust key record and changes its password.
  The Rust worker opens that record and Dovecot reads the same mailbox.
  Nix runs the Rust workspace tests when building the binaries.
- The VM imports the NixOS module and runs a real Fail2ban Dovecot jail.
  It checks the Roundcube form through Nginx and PHP-FPM over HTTPS, the
  token table, and access to the progress and authentication sockets. A
  staged account signs in without migrating. Two source addresses exercise bad credentials and the temporary migration
  response. LMTP rejects oversized mail before the first successful login
  with a strict 512 KiB quota and zero grace. A Postfix alias forwards a
  control message to a local Maildir. The test checks the forwarded inbox
  and mail queue after migration. It restores the encrypted tree and
  wrapped keys without the retained plaintext copy and compares both
  messages byte for byte over IMAPS using SHA-256 digests.

The low-space and interrupted cutover tests intentionally log a pause
and temporary mailbox failures. Exit status zero indicates success.

## Recovery notice prototype

The primary test mailbox opts in with `recoveryNotice = true` per account. The worker
generates a random recovery secret, wraps the mailbox private key with
it and verifies that wrapper. The Rust program in `dovecot/notice/`
renders the email using the secret on stdin. The worker encrypts it from
an anonymous memory file and verifies the result before publishing the
new Maildir and recovery record. The message becomes visible at cutover.
It never goes through SMTP, forwarding rules or Sieve. The reserved
`mail.plain` copy stays until explicit finalization.

This is a prototype. An open session, compromised server, synced client,
preview cache or copy of the email could expose the recovery key. Users
must save it outside the mailbox before they lose access. Memory-backed
files can be swapped. The fixture scan does not establish resistance to
disk forensics or cover historical backups. Never use real keys in tests.

## Before a pilot

The flake runs disposable fixtures. Its paths, credentials and test gates
belong only in those fixtures. There is no production activation target.

1. Use the native auth module and the companion `mailseal_guard` plugin
   built for the same Dovecot ABI. Enable the guard across IMAP, POP3,
   LMTP and administrative mailbox processes, including accounts that
   have yet to opt in. Start with a full Dovecot restart in a maintenance
   window. Existing processes cannot acquire newly installed hooks.
   Every mailbox writer must participate in locking. Quiesce external
   writers and disable stale auth caching before enrollment.
2. Use a private, local key directory shared by the worker and mail UID.
   The guard and worker must see the same state directory, lock files
   and canonical mailbox names. Keep the authentication socket restricted
   to Dovecot auth workers. Give webmail only the separate progress socket.
   Ensure the worker sees LMTP processes in /proc and that LMTP workers
   exit after one request. Allow for the peak size of both Maildirs.
3. Before enabling login-triggered migration, run the configured Rust
   worker as the mail UID with `mail-pilot preflight ADDRESS`. It takes
   locks and scans the pending mailbox without migrating or renaming mail.
   It reports message count, source bytes, missing virtual sizes, estimated
   bytes needed and available storage. The estimate includes 8 KiB per file
   and 64 MiB headroom. It cannot reserve space. A quota-enabled mailbox
   with missing or invalid numeric `W=` fields must be reviewed before
   enrollment. The worker stops to preserve existing filenames and UID
   associations. Do not enable a failing account.
4. Test a disposable mailbox first. Confirm delivery, quota, the recovery
   notice and a restore before adding any real account. Keep a verified
   independent backup of the mailbox and wrapped keys together.

## Interruption and recovery

`mail-pilot status ADDRESS` reports a busy mailbox while the account lock
is exclusive. Before publication the original remains authoritative. Fix
the underlying fault and retry a valid login. The worker replaces its
reserved `.mail-pilot-staging` directory and starts the copy again.
Never place unrelated data in that directory.

An interrupted cutover with `sealed/commit` requires review. Keep both
trees, the journal and all key records. After inspecting the cause, use
`mail-pilot resume ADDRESS` with the enrollment password. The worker checks
the original tree's names, file identities, sizes and change times against
the saved inventory. This detects ordinary changes between passes.
A mismatch or missing inventory requires
manual investigation, including older interrupted migrations. Never
discard the journal to make a login succeed.

## Progress and remaining limits

Roundcube requests a ticket using the login password over the restricted
progress socket. With `log_logins` enabled, the plugin reclassifies only
a verified migration as a migration event. Wrong passwords and failures
without a ticket retain their normal failure logs. The server keeps the
ticket in the web session. Page refreshes do not retry IMAP or renew the
ticket. Verified copy progress and completion refresh the 30-minute
window. A new migration, Rust password change, recovery or key rotation revokes the old
ticket. Closing the page leaves migration running. Sign in again after
completion.

The VM runs a real Dovecot jail. The separate Roundcube test exercises the filter
against file logs, so still validate the deployed journal format and jail
configuration in staging. Test representative multi-gigabyte mailboxes,
very large folders, backup consistency, suspended sessions and the actual
storage backend before rollout. The stress test simulates elapsed time
for ticket expiry. The VM restore provides no off-site backup.

## Offline recovery

On an isolated Linux machine, mount a consistent backup read-only. Have the
wrapped JSON record and the matching `sealed/mail` Maildir available. Choose
a private, encrypted volume with enough space for all the plaintext. Its
parent directory must exist and the output directory must be new.

```bash
nix build --offline .#mailseal-export
./result/bin/mailseal-export recovery alice@example.test \
  /backup/keys/alice@example.test.json \
  /backup/vmail/example.test/alice/sealed/mail /private/restored
```

Use `password` in place of `recovery` for the password valid at backup time.
Type the credential at the hidden terminal prompt. The command runs without
a mail service, network, passwd file or live configuration. It uses Dovecot's
stream library to decrypt messages in each `cur` and `new`, preserving names,
flags and modification times. It skips indexes, subscriptions and temporary
files. This is a message export. Use a whole backup restore to retain IMAP
UIDs and server metadata.

The finished directory appears only after the streams verify. An interrupted
process can leave a private `.mailseal-export-*` directory in the destination
parent. Treat it and the entire export as sensitive plaintext, including
any recovery notice. Verify counts and representative messages against an
independent inventory. The tool cannot detect a missing message or a stale
backup. Older backups remain usable with credentials valid for those copies.

### Encrypt before the first login

For a managed, enrollment-enabled account with no existing key record,
run `mail-pilot preflight ADDRESS`, then `mail-pilot pre-enroll ADDRESS`
with the usual mail UID wrapper. Use the same quiet window and backups
as for a normal migration. This command refuses to replace an existing
enrollment. It migrates the Maildir, retains the original for verification
and inserts an encrypted local recovery notice when configured. Check
`mail-pilot status ADDRESS` for the temporary unlock warning.

Until a successful password authentication, a random temporary secret
is in the same private record as the authenticated key wrapper. Treat
that record as an **unencrypted private key**. Disk copies and snapshots
taken during this period can still decrypt messages, including future
mail encrypted with the same public key. Protect backup access and follow
the usual separate procedure for finalizing retained plaintext.

User lookups return public delivery settings. Only a password verified
against the configured hash via the root-only authentication socket can
replace the temporary wrapper. The worker checks the new password wrapper
then publishes a single record atomically, preserving the key pair and
recovery wrapper. Each server needs a separate successful login. Retain
a compatible worker on upgrades and restores until all pending records
have been bound. No user password is saved.
