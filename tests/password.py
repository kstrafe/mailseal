"""Local password isolation and failure paths. Disposable namespace only."""
import fcntl
import json
import os
from pathlib import Path
import socket
import subprocess


def exercise(binary, fixture, identity, user, password, record, change, login, denied, smtp):
    new = 'unique local phrase 42 🔐'
    original = record.read_bytes()
    # Same address on a second server, separate enrollment and keys.
    peer = Path('/tmp/peer')
    peer.mkdir(mode=0o700)
    os.chown(peer, 5000, 5000)
    cfg = fixture.copy()
    for name in ('state', 'runtime', 'root'):
        path = peer / name
        path.mkdir(mode=0o700)
        os.chown(path, 5000, 5000)
        cfg[name] = str(path)
    config = peer / 'config'
    config.write_text(json.dumps(cfg))
    subprocess.run([binary, config, 'pre-enroll', user], check=True, **identity)
    remote = peer / 'state' / (user + '.json')

    def request(mode, packet):
        client, server = socket.socketpair()
        with client, server, subprocess.Popen([binary, config, mode], stdin=server,
                                             stdout=subprocess.PIPE, **identity) as process:
            client.settimeout(10)
            client.sendall(packet.encode() + b'\n')
            assert process.wait(timeout=10) == 0
            return client.recv(8192)

    pending = remote.read_bytes()
    assert request('password', json.dumps(dict(user=user, current=password, new=new))) == b'unavailable\n'
    assert request('serve', f'{user} ?imap {password.encode().hex()}') == b'bootstrap \n'
    assert request('serve', f'{user} 0imap {password.encode().hex()}') == b'bad \n'
    assert remote.read_bytes() == pending
    assert request('serve', f'{user} 1imap {password.encode().hex()}').startswith(b'ok ')
    bound = remote.read_bytes()
    assert json.loads(bound)['public'] != json.loads(original)['public']

    assert change(user, '', new, check_only=True) == 'acceptable'
    assert change(user, '', 'aaaaaaaaaaaaaaaa', check_only=True) == 'weak'
    assert change(user, password, new, check_only=True) == 'unavailable'
    for invalid in ['abcdefghijklmnop', 'passwordpassword', 'correct horse battery staple', 'short', password, 'x' * 257, new + '\n', new + '\0']:
        assert change(user, password, invalid) == 'unavailable'
    assert change(user, 'wrong-password', new) == 'unavailable'
    assert change(user, password, new, verified=True) == 'unavailable'
    assert change('unknown@example.test', password, new) == 'unavailable'
    assert change('bob@example.test', password, new) == 'unavailable'
    assert change('../alice@example.test', password, new) == 'unavailable'
    for path in [record.parent, record.with_suffix('.lock')]:
        fd = os.open(path, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            assert change(user, password, new) == 'unavailable'
        finally:
            os.close(fd)
    assert record.read_bytes() == original
    assert change(user, password, new) == 'ok'
    assert change(user, password, 'stale concurrent request') == 'unavailable'
    after = json.loads(record.read_bytes())
    before = json.loads(original)
    assert after.pop('login') != before.pop('login') and after == before
    assert new.encode() not in record.read_bytes()
    assert remote.read_bytes() == bound
    assert request('serve', f'{user} ?imap {password.encode().hex()}').startswith(b'ok ')
    assert request('serve', f'{user} ?imap {new.encode().hex()}') == b'bad \n'
    denied(password)
    smtp(new)
    # Simulate a rebuild replacing the initial verifier. The new hash must
    # never become a fallback password. An explicit lock must still work.
    db = Path('/run/dovecot2/passwd')
    old = db.read_bytes()
    def replace(value):
        prefix = (user + ':').encode()
        row = next(line for line in old.splitlines() if line.startswith(prefix))
        db.write_bytes(old.replace(row, prefix + value.encode() + b':' + row.split(b':', 2)[2]))
    try:
        replace('{PLAIN}replacement-initial-password')
        denied('replacement-initial-password')
        replace('{INVALID}bad-format')
        with login(user, new.encode()) as client:
            assert client.select(readonly=True)[0] == 'OK'
        replace('!')
        denied(new.encode())
    finally:
        db.write_bytes(old)
    assert change(user, new, password) == 'ok'
    print('PASS independent peer password, bootstrap, malformed and locked accounts, backup lock, replay and recovery preservation')
