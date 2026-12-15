"""Real Dovecot, dummy accounts, an isolated loopback and tmpfs (no VM)."""
from contextlib import closing
from email import policy
from email.parser import BytesParser
import json
import re
import fcntl
import imaplib
import os
from pathlib import Path
import poplib
import pty
import select
import smtplib
import socket
import subprocess
import threading
import time

worker = os.environ['TOOLS'] + '/worker/bin/mail-pilot'
binary = os.environ['TOOLS'] + '/binaries/bin/mailseal-worker'
settings = Path('/run/mailseal-test.json')
fixture = json.loads((Path(os.environ['TOOLS']) / 'settings').read_bytes())


def configure(config):
    temp = settings.with_suffix('.new')
    temp.write_text(json.dumps(config))
    temp.chmod(0o644)
    temp.replace(settings)


configure(fixture)

user = 'alice@example.test'
other = 'bob@example.test'
password = 'synthetic-test-password'
home = Path('/tmp/vmail/example.test/alice')
record = Path('/tmp/keys/alice@example.test.json')
identity = dict(user=5000, group=5000, extra_groups=[])
listener = socket.socket(socket.AF_UNIX)
listener.bind('/tmp/auth.sock')
listener.listen()
os.chmod('/tmp/auth.sock', 0o600)
monitor = socket.socket(socket.AF_UNIX)
monitor.bind('/tmp/watch.sock')
os.chown('/tmp/watch.sock', 0, 5001)
os.chmod('/tmp/watch.sock', 0o660)
monitor.listen()
changer = socket.socket(socket.AF_UNIX)
changer.bind('/tmp/change.sock')
os.chown('/tmp/change.sock', 0, 5001)
os.chmod('/tmp/change.sock', 0o660)
changer.listen()


def change_server():
    while True:
        conn, _ = changer.accept()
        with conn:
            tools = Path(os.environ['TOOLS'])
            subprocess.run(['bash', tools / 'passwordSupervisor', '5000', '5000',
                            tools / 'kick', binary, settings], stdin=conn, check=True)


def change(account, current, new, **extra):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(10)
        sock.connect('/tmp/change.sock')
        sock.sendall(json.dumps(dict(user=account, current=current, new=new, **extra)).encode() + b'\n')
        return sock.makefile().readline().strip()


def watch(**args):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(5)
        sock.connect('/tmp/watch.sock')
        sock.sendall(json.dumps(args).encode() + b'\n')
        return json.loads(sock.makefile().readline())



def serve(sock=listener, action="serve"):
    # Emulate systemd Accept=yes, with one unprivileged process per connection.
    while True:
        conn, _ = sock.accept()
        with conn:
            child = subprocess.Popen([binary, settings, action], stdin=conn, **identity)
            threading.Thread(target=child.wait, daemon=True).start()


reference = os.environ['TOOLS'] + '/reference/bin/mail-pilot'


def check_reference(password):
    # Exercise the previous worker against a newly generated Rust key record.
    client, server = socket.socketpair()
    with client, server, subprocess.Popen([reference, 'serve'], stdin=server, **identity) as proc:
        client.sendall(f'{user} 0imap {password.encode().hex()}\n'.encode())
        assert b'crypt_global_private_key=personal' in client.recv(8192)
        assert proc.wait(timeout=5) == 0


def manage(action, *answers, tool=worker, expected=0, arguments=()):
    master, slave = pty.openpty()
    try:
        proc = subprocess.Popen([tool, action, user, *arguments], stdin=slave, stderr=slave,
                                stdout=slave, start_new_session=True, **identity)
        output = b''
        for answer in answers:
            while not output.endswith(b': '):
                assert select.select([master], [], [], 5)[0], 'Missing CLI prompt'
                output += os.read(master, 4096)
            if answer is None:
                secret = output.split(b'offline: ')[1].split()[0].decode()
                answer = secret
            os.write(master, answer.encode() + b'\n')
            output = b''
        assert proc.wait(timeout=10) == expected, action
        if action == 'recovery-key':
            return secret
    finally:
        os.close(master)
        os.close(slave)


def deliver(to):
    with smtplib.LMTP('/tmp/lmtp', timeout=10) as client:
        client.sendmail('sender@example.test', [to], b'Subject: pilot\r\n\r\nsecret text\r\n')


def login(name, passwd):
    client = imaplib.IMAP4('mail.example.test', timeout=15)
    try:
        client.login(name, passwd)
    except imaplib.IMAP4.error:
        client.shutdown()
        raise
    return client


def denied(passwd):
    try:
        login(user, passwd)
    except imaplib.IMAP4.error as e:
        return str(e)
    raise AssertionError('Unexpected access')


def smtp(passwd):
    result = subprocess.run(['doveadm', '-c', '/tmp/dove.conf', 'auth', 'test',
                             '-x', 'service=smtp', user, passwd], capture_output=True)
    assert result.returncode == 0, result.stderr
    assert b'private_key' not in result.stdout


def restart(old, new="dove"):
    subprocess.run(['dovecot', '-c', '/tmp/' + old + '.conf', 'stop'], check=True)
    for _ in range(100):
        if not Path('/run/dovecot2/master.pid').exists():
            break
        time.sleep(.05)
    subprocess.run(['dovecot', '-c', '/tmp/' + new + '.conf'], check=True)


def snapshot(client):
    client.select('INBOX', readonly=True)
    uidvalidity = client.response('UIDVALIDITY')
    return uidvalidity, client.fetch('1', '(UID FLAGS INTERNALDATE RFC822)')


def recovery_notice(client):
    client.select('INBOX', readonly=True)
    status, hits = client.search(None, 'HEADER', 'Subject', '"save your recovery key"')
    assert status == 'OK' and len(hits[0].split()) == 1, 'Expected one recovery email'
    status, response = client.fetch(hits[0], '(BODY.PEEK[])')
    assert status == 'OK'
    message = BytesParser(policy=policy.default).parsebytes(response[0][1])
    assert message['From'].addresses[0].addr_spec == 'postmaster@example.test'
    assert message['To'].addresses[0].addr_spec == user
    assert message['Auto-Submitted'] == 'auto-generated'
    body = message.get_content()
    assert 'stolen' in body and 'retired without being wiped' in body
    assert 'temporary unencrypted copy' in body
    keys = re.findall(r'(?m)^([A-Za-z0-9_-]{43})\r?$', body)
    assert len(keys) == 1
    return keys[0]


threading.Thread(target=change_server, daemon=True).start()
threading.Thread(target=serve, daemon=True).start()
threading.Thread(target=serve, args=(monitor, "watch"), daemon=True).start()
if os.environ.get('MAILSEAL_MODE') in ('stress', 'scale'):
    if os.environ['MAILSEAL_MODE'] == 'scale':
        from scale import exercise
    else:
        from stress import exercise
    exercise(worker, identity, password, login, restart, watch)
    raise SystemExit(0)

deliver(other)
deliver('carol@family.test')
deliver(user)
with login(user, password) as client:
    client.select()
    client.store('1', '+FLAGS', r'(\Flagged)')
    client.create('Archive')
    client.subscribe('Archive')
    large = b'Subject: large\r\n\r\n' + b'a' * 150000 + b'\r\n'
    assert client.append('Archive', None, None, large)[0] == 'OK'
    # Send the same verified request as a new auth worker while the
    # existing session still has the original Maildir selected.
    with socket.socket(socket.AF_UNIX) as request:
        request.settimeout(5)
        request.connect('/tmp/auth.sock')
        request.sendall(f'{user} 1imap {password.encode().hex()}\n'.encode())
        assert request.makefile().readline() == 'unavailable \n'
    assert not record.exists() and not (home / 'sealed').exists()
    assert client.noop()[0] == 'OK'
    original = snapshot(client)
    print('PASS existing IMAP session blocks migration and remains usable')
restart('plain')


def check_runtime_accounts():
    # This address was absent at build time and at Dovecot startup.
    name = 'new-account@family.test'
    passwd = Path('/run/dovecot2/passwd')
    original = passwd.read_bytes()
    check = ['doveadm', '-c', '/tmp/dove.conf', 'user', '-f', 'home', name]
    assert subprocess.run(check, capture_output=True).returncode != 0
    config = fixture | {'accounts': fixture['accounts'] | {name: {'enroll': False}}}
    configure(config)
    assert subprocess.check_output(check).strip() == b'/tmp/vmail/family.test/new-account'
    with passwd.open('ab') as f:
        f.write(f'{name}:{{PLAIN}}{password}::::::\n'.encode())
    deliver(name)
    with login(name, password) as client:
        assert client.select(readonly=True)[1] == [b'1']
    # A valid password file entry alone must not grant access after removal.
    configure(fixture)
    try:
        with login(name, password):
            raise AssertionError('Removed account still authenticated')
    except imaplib.IMAP4.error:
        pass
    passwd.write_bytes(original)
    assert subprocess.run(check, capture_output=True).returncode != 0
    assert Path('/tmp/vmail/family.test/new-account/mail').is_dir()
    print('PASS runtime account add, IMAP, LMTP and removal without a reload')


check_runtime_accounts()

# The browser process has no read access to the private key directory.
def webmail():
    subprocess.run([os.environ['TOOLS'] + '/php/bin/php',
                    os.environ['TESTS'] + '/roundcube-imap.php'],
                   user=5001, group=5001, extra_groups=[], check=True, timeout=20)


carol = Path('/tmp/keys/carol@family.test.json')
assert not carol.exists()
from web import check_progress
check_progress()
for _ in range(100):
    if carol.exists():
        break
    time.sleep(.1)
assert carol.exists(), 'First Roundcube IMAP login did not enroll Carol'
if os.environ.get('PLAYWRIGHT'):
    changed = 'abacus abdomen abdominal abide abiding ability'
    try:
        login('carol@family.test', password)
    except imaplib.IMAP4.error:
        pass
    else:
        raise AssertionError('Initial hash still authenticates after web password change')
    with login('carol@family.test', changed) as client:
        assert client.select(readonly=True)[1] == [b'2']
    assert change('carol@family.test', changed, password) == 'ok'
    for path in [Path('/tmp/log'), *Path('/tmp/pgtest').glob('*.log'), carol]:
        assert changed.encode() not in path.read_bytes()
webmail()
from web import check_without_notice
deliver('quiet@example.test')
check_without_notice(password)
with login('quiet@example.test', password) as client:
    assert client.select(readonly=True)[1] == [b'1']
smtp(password)
# Before enrollment the native userdb must also authorize the LMTP worker.
with smtplib.LMTP("/tmp/lmtp", timeout=10) as client:
    client.ehlo()
    assert client.mail("sender@example.test")[0] == 250
    assert client.rcpt(user)[0] == 250
denied('incorrect')
assert not record.exists()
with Path('/tmp/keys/alice@example.test.lock').open('a') as lock:
    fcntl.flock(lock, fcntl.LOCK_SH)
    status = subprocess.run([worker, 'status', user], capture_output=True, **identity)
    assert status.returncode == 0 and b'pending' in status.stdout
    fcntl.flock(lock, fcntl.LOCK_EX)
    status = subprocess.run([worker, 'status', user], capture_output=True, **identity)
    assert status.returncode == os.EX_TEMPFAIL and b'busy' in status.stderr
    assert b'Traceback' not in status.stderr
    try:
        deliver(user)
        raise AssertionError('Delivery bypassed migration lock')
    except smtplib.SMTPRecipientsRefused as e:
        assert 400 <= e.recipients[user][0] < 500, e.recipients
    deliver(other)


def preflight():
    return subprocess.run([worker, 'preflight', user], capture_output=True, **identity)


check = preflight()
assert check.returncode == 0 and b'messages=2 ' in check.stdout, (check.stdout, check.stderr)
legacy_file = home / 'mail/new/legacy-without-size'
legacy_file.write_bytes(b'Subject: legacy\n\nlegacy body\n')
os.chown(legacy_file, 5000, 5000)
check = preflight()
assert check.returncode != 0 and b'missing_virtual_sizes=1 ' in check.stdout
assert 'UNAVAILABLE' in denied(password)
assert legacy_file.exists() and not record.exists() and not (home / 'sealed').exists()
legacy_file.unlink()
print('PASS preflight detects missing quota metadata without renaming messages')

# Force the migration's free-space check to fail on a real small filesystem.
subprocess.run(['mount', '-o', 'remount,size=16m', 'tmpfs', '/tmp/vmail'], check=True)
assert b'insufficient space' in preflight().stderr
assert 'UNAVAILABLE' in denied(password)
progress = record.with_suffix('.progress')
for _ in range(100):
    if progress.exists() and json.loads(progress.read_bytes())['stage'] == 'paused':
        break
    time.sleep(.1)
assert json.loads(progress.read_bytes())['stage'] == 'paused'
assert not record.exists() and not (home / 'sealed').exists()
assert (home / 'mail').is_dir() and not (home / 'mail.plain').exists()
subprocess.run(['mount', '-o', 'remount,size=128m', 'tmpfs', '/tmp/vmail'], check=True)
print('PASS low disk space pauses enrollment before cutover, original mailbox retained')
assert 'UNAVAILABLE' in denied(password)
for _ in range(100):
    if record.exists():
        break
    time.sleep(.1)
assert record.exists()
assert watch(user=user,password='wrong') == {}
assert watch(user=user,ticket='guess') == {}
ticket = watch(user=user,password=password)['ticket']
assert watch(user=user,ticket=ticket) == {'stage': 'complete', 'recovery_notice': True}
assert watch(user='carol@family.test',ticket=ticket) == {}
print('PASS progress ticket requires password and is scoped to the migrated mailbox')
with login(user, password) as client:
    assert snapshot(client) == original
    secret = recovery_notice(client)
    assert b'Archive' in str(client.lsub()).encode()
    client.select('Archive')
    assert client.fetch('1', 'RFC822')[1][0][1] == large
    assert client.append('INBOX', None, None, b'Subject: appended\r\n\r\nsecret text\r\n')[0] == 'OK'
print('PASS migration, folders, UID, flags, contents, lock and failed login', flush=True)
# An accidentally omitted seal is not a regular unmanaged account.
configure(fixture | {'accounts': {}})
assert 'UNAVAILABLE' in denied(password)
try:
    deliver(user)
    raise AssertionError('Orphaned mailbox accepted delivery')
except smtplib.SMTPRecipientsRefused as e:
    assert 400 <= e.recipients[user][0] < 500, e.recipients
configure(fixture)
assert record.exists() and not (home / 'mail').exists()
print('PASS missing runtime entry cannot bypass an existing seal')
# Simulate a crash between publishing the mailbox and removing its journal.
(home / 'sealed/commit').write_bytes(record.read_bytes())
record.unlink()
assert watch(user=user, ticket=ticket) == {'stage': 'paused'}
assert 'UNAVAILABLE' in denied(password)
assert b'interrupted cutover' in subprocess.check_output([worker, 'status', user], **identity)
# A changed original must never be overwritten by a stale publication.
extra = home / 'mail.plain/new-after-interruption'
extra.write_text('unexpected mail')
os.chown(extra, 5000, 5000)
manage('resume', password, expected=1)
assert not record.exists() and (home / 'sealed/commit').exists()
extra.unlink()
manage('resume', password)
assert watch(user=user, ticket=ticket) == {'stage': 'complete', 'recovery_notice': True}
os.utime(Path('/run/mailseal') / user, (0, 0))
assert watch(user=user, ticket=ticket) == {}
print('PASS progress reports paused and resumed publication and rejects expired tickets')
restart('dove')
deliver(user)
deliver(other)
with login(other, password) as client:
    assert client.select()[1] == [b'3']
files = [f for f in (home / 'sealed/mail').rglob('*') if f.parent.name in ('cur', 'new')]
assert len(files) == 5
assert all(f.read_bytes().startswith(b'CRYPTED\x03\x07') for f in files)
assert all(b'secret text' not in f.read_bytes() for f in files)
assert b'PRIVATE KEY' not in record.read_bytes()
print('PASS offline encrypted delivery after restart, unselected account', flush=True)
with login(user, password) as client:
    assert recovery_notice(client) == secret, 'Resuming must reuse the same notice'
for root in (home, record.parent, Path('/tmp/vmail/example.test/bob')):
    for entry in root.rglob('*'):
        if entry.is_file():
            assert secret.encode() not in entry.read_bytes(), f'Plaintext recovery key in {entry.name}'
assert secret.encode() not in Path('/tmp/log').read_bytes()
print('PASS one encrypted recovery email, unchanged after resume, no key found in test files')
# Use only a copied Maildir and key record. The exporter has no configured accounts.
backup = Path('/tmp/recovery')
backup.mkdir(mode=0o700)
os.chown(backup, 5000, 5000)
subprocess.run(['cp', '-r', home / 'sealed/mail', record, backup], check=True, **identity)
exporter = os.environ['TOOLS'] + '/exporter/bin/mailseal-export'
source = backup / 'mail'
def export(mode, credential, dest, expected=0):
    manage(mode, credential, tool=exporter, expected=expected,
           arguments=(backup / record.name, source, backup / dest))
    assert not list(backup.glob('.mailseal-export-*'))
    assert (backup / dest).exists() == (expected == 0)


export('recovery', 'incorrect', 'wrong', 1)
export('recovery', secret, 'restored')
export('password', password, 'second')
restored = backup / 'restored'
assert restored.stat().st_mode & 0o777 == 0o700
messages = [f.relative_to(source) for f in source.rglob('*') if f.parent.name in ('cur','new')]
assert len(messages) == 5 and any('Archive' in str(f) for f in messages)
assert any(b'secret text' in (restored / f).read_bytes() for f in messages)
assert any(secret.encode() in (restored / f).read_bytes() for f in messages)
for f in messages:
    assert (restored / f).stat().st_mode & 0o777 == 0o600
    assert (restored / f).stat().st_mtime_ns == (source / f).stat().st_mtime_ns
    assert (restored / f).read_bytes() == (backup / 'second' / f).read_bytes()
with (source / messages[-1]).open('r+b') as damaged:
    damaged.seek(-1, 2)
    byte = damaged.read(1)[0]
    damaged.seek(-1, 2)
    damaged.write(bytes([byte ^ 1]))
export('password', password, 'damaged', 1)
print('PASS independent password and recovery exports, wrong key and corrupted message rejection')
check_reference(password)
legacy = 'legacy-written-password'
manage('passwd', password, legacy, legacy, tool=reference)
with login(user, legacy) as client:
    assert recovery_notice(client) == secret
print('PASS Python reads Rust key and Rust reads Python rewrap', flush=True)
password = legacy
new = 'different-test-password'
# Simulate a still-fresh progress session when changing credentials.
os.utime(Path('/run/mailseal') / user)
assert watch(user=user, ticket=ticket) == {'stage': 'complete', 'recovery_notice': True}
manage('passwd', password, 'abcdefghijklmnop', expected=1)
manage('passwd', password, new, new)
assert watch(user=user, ticket=ticket) == {}
denied(password)
smtp(new)
with login(user, new) as client:
    assert b'secret text' in snapshot(client)[1][1][0][1]
from password import exercise as exercise_password
exercise_password(binary, fixture, identity, user, new, record, change, login, denied, smtp)
reset = 'third-test-password'
manage('recover', secret, 'correct horse battery staple', expected=1)
manage('recover', secret, reset, reset)
assert 'recovery' not in json.loads(record.read_text())
print('PASS recovered mailbox with the emailed key and consumed the recovery wrapper')
denied(new)
with closing(poplib.POP3('mail.example.test', timeout=10)) as client:
    client.user(user)
    client.pass_(reset)
    assert b'secret text' in client.retr(1)[1]
    client.quit()
secret = manage('recovery-key', reset, None)
manage('finalize', reset, secret, user)
assert not (home / 'mail.plain').exists()
with smtplib.LMTP("/tmp/lmtp") as client:
    client.sendmail("sender@example.test", [user], b"Subject: filter\r\n\r\nfiltered message\r\n")
with login(user, reset) as client:
    assert client.select("Filtered")[0] == "OK"
    assert b"filtered message" in client.fetch("1", "RFC822")[1][0][1]
assert "BUG:" not in Path("/tmp/log").read_text()
assert password not in Path('/tmp/log').read_text()
assert b'PRIVATE KEY' not in Path('/tmp/log').read_bytes()
# IMAP clients request headers and previews even without opening a message.
# Exercise adaptive cache decisions across connections, including new delivery.
subject = b'private-subject-726f8e'
body = b'private-preview-8fb3c5'
with smtplib.LMTP('/tmp/lmtp') as delivery:
    delivery.sendmail('sender@example.test', [user], b'Subject: ' + subject + b'\r\n\r\n' + body + b'\r\n')
for _ in range(2):
    with login(user, reset) as client:
        client.select(readonly=True)
        status, response = client.fetch('1:*', '(ENVELOPE PREVIEW BODY.PEEK[HEADER.FIELDS (SUBJECT)])')
        data = repr(response).encode()
        assert status == 'OK' and subject in data and body in data
for path in (home / 'sealed').rglob('*'):
    if path.is_file():
        data = path.read_bytes()
        assert subject not in data and body not in data, f'Unencrypted preview or header in {path.name}'
print('PASS IMAP previews and headers remain readable without plaintext Maildir caches')
# Reproduce a stale plaintext userdb lookup after cutover.
restart('dove', 'plain')
try:
    with login(user, 'synthetic-test-password') as client:
        client.select()
except (imaplib.IMAP4.error, ConnectionError):
    pass
else:
    raise AssertionError('Legacy session opened the original path')
assert 'Mailbox unavailable during migration' in Path('/tmp/log').read_text()
assert not (home / 'mail').exists()
print('PASS stale plaintext configuration cannot reopen a sealed mailbox')
restart('plain')
record.unlink()
try:
    deliver(user)
    raise AssertionError('Missing key silently enabled plaintext writes')
except smtplib.SMTPRecipientsRefused as e:
    assert 400 <= e.recipients[user][0] < 500
assert not (home / 'mail').exists()
print('PASS password change, recovery, POP3 retrieval and cleanup')
