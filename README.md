# Mailserver add-ons

This repository develops mailbox encryption and webmail credential protection
against upstream Dovecot and Roundcube. It contains no production configuration.
The initial compatibility reference comes from the stravps-2 integration
through NixOS commit `7bd8548`.

- `dovecot/auth/` implements the native passdb and userdb adapter in Rust.
  A small C shim handles the versioned Dovecot ABI and password schemes.
- `dovecot/worker/` implements enrollment, mailbox operations and the
  administrative CLI. It runs under the mail UID. The C helper in
  `dovecot/seal.c` uses Dovecot's encrypted streams. Dovecot reads the
  resulting messages with its upstream mail_crypt plugin. The original
  Python worker and Lua adapter remain as compatibility references.
- `roundcube/mailseal/` provides the migration progress plugin. The separate
  browser-key helper, persistent_login patch and database upgrade protect
  remembered logins. Neither project requires an upstream fork.

These experimental components are for local testing. Do not run the upgrade
script on an existing database. It clears remembered logins and sessions.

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

## Browser and VM tests

Run the extended suite with headless Chromium or build the separate NixOS
VM test on a machine with KVM available to the Nix builder.

```bash
nix run --offline .#browser
nix build --offline --no-link -L .#vm
```

Omit `--offline` once to populate the store. The tests use synthetic
accounts and disposable TLS certificates. The browser runs inside the
network namespace as its own user, with Playwright's browser sandbox
disabled. Only run trusted fixtures. Chromium trusts the temporary
HTTPS proxy key for this run. PHP and Dovecot use loopback behind it.
The VM uses its own hosts entry and a separate IMAPS test certificate.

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
  Bob stays outside the enrollment group.
- After a simulated interrupted publication, the same notice and key work.
  We check the encrypted message headers and search the fixture mailbox
  trees, key records and Dovecot log for the raw recovery secret. The test
  changes the password and uses the emailed key to recover the mailbox.
  It checks key consumption, POP3, Sieve, cleanup, and refusal to deliver
  into a mailbox with a missing key.
- A separate PHP test uses the patched persistent_login plugin, Roundcube
  crypto helpers, a disposable PostgreSQL database and simulated browser
  cookies. It tests upgrade, renewal, rotation, replay, expiry and logout.
- The Python reference reads a Rust key record and changes its password.
  The Rust worker opens that record and Dovecot reads the same mailbox.
  Nix runs the Rust workspace tests when building the binaries.
- The VM runs systemd socket activation and a real Fail2ban Dovecot jail.
  Two source addresses exercise bad credentials and the temporary migration
  response. LMTP rejects oversized mail before the first successful login
  with a strict 512 KiB quota and zero grace. A Postfix alias forwards a
  control message to a local Maildir. The test checks the forwarded inbox
  and mail queue after migration. It restores the encrypted tree and
  wrapped keys without the retained plaintext copy and compares both
  messages byte for byte over IMAPS using SHA-256 digests.

The low-space and interrupted cutover tests intentionally log a pause
and temporary mailbox failures. Exit status zero indicates success.

## Recovery notice prototype

The fixture opts in with `recoveryNotice = true` per account. The worker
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

## Progress and deployment limits

Only the Dovecot auth worker should reach the privileged authentication
socket. Roundcube uses a separate read-only socket. On a failed login the
plugin can obtain a mailbox-specific progress ticket by proving knowledge
of the password. The server keeps the ticket in the web session. Subsequent
page requests use that ticket, without retrying IMAP. Tickets expire after
30 minutes based on the worker's runtime file timestamp. Closing the page
does not stop migration. Sign in again after completion.

This repository has no production switch. Before rollout, test legacy
Maildirs missing message sizes, writes that run out of space mid-copy,
long-running migrations and actual Roundcube log filters
with the deployment's Fail2ban rules. The VM tests Dovecot's jail only.
Review handling of existing IMAP sessions and temporary plaintext backups.
The VM restore is a local exercise and provides no off-site backup.
