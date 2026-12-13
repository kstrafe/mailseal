# Mailserver add-ons

This repository develops mailbox encryption and webmail credential protection
against upstream Dovecot and Roundcube. It contains no production configuration.
The initial compatibility reference comes from the stravps-2 integration
through NixOS commit `7bd8548`.

- `dovecot/` holds the Lua authentication adapter, Python key and migration
  worker and a small C helper using Dovecot's own encrypted streams.
- `roundcube/` holds the browser-key helper, persistent_login patch and
  one-time database upgrade. The patch applies to the plugin only.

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

## What the test proves

- Alice signs in over IMAP. An incorrect password and SMTP authentication
  alone do not enroll her. The first valid IMAP attempt gets a temporary
  failure during migration. The next login sees the same messages, UIDs,
  flags, dates and subscriptions, plus one local recovery notice.
- Carol signs in through Roundcube's actual PHP IMAP client on a second
  synthetic domain. The notice comes from postmaster at her own domain.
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
- The Rust notice renderer rejects malformed input. Its unit test runs
  when Nix builds it. With a local Rust toolchain, use
  `cargo test --offline --locked` to run it separately.

The interrupted publication and interrupted cutover log entries are
expected fault injections. Exit status zero indicates success.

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

## Next tests

1. Replace the Lua adapter and Python worker incrementally with Rust.
   Run the same fixtures against both implementations, including cross-read
   tests for old key records and previously encrypted messages.
2. Add Roundcube's progress page and exercise it through a real browser
   against an isolated HTTPS endpoint. Validate per-session authorization,
   two simultaneous logins, pause and resume, and polling without repeated
   authentication or Fail2ban penalties.
3. Add a NixOS VM with systemd socket activation, Postfix, forwarding
   traps, Fail2ban and a backup restore. Verify no recovery message reaches
   an SMTP queue or redirected inbox, even across crashes and quota errors.
   Use private test DNS and a disposable certificate authority.
