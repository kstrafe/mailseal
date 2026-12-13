"""Destructive fault injection only on the disposable test tmpfs."""
import hashlib
import imaplib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import time

user = 'carol@family.test'
home = Path('/tmp/vmail/family.test/carol')
stage = home / '.mail-pilot-staging/mail'
record = Path('/tmp/keys/carol@family.test.json')
count = 129


def until(condition, proc=None):
    deadline = time.monotonic() + 40
    while not condition():
        assert time.monotonic() < deadline, 'Migration did not reach the expected boundary'
        if proc:
            assert proc.poll() is None, 'Worker exited before fault injection'
        time.sleep(.05)


def contents(client):
    assert client.select('INBOX', readonly=True)[0] == 'OK'
    hits = client.search(None, 'SUBJECT', '"fixture-"')[1][0].split()
    assert len(hits) == count
    hashes = []
    for num in hits:
        status, response = client.fetch(num, '(BODY.PEEK[])')
        assert status == 'OK'
        hashes.append(hashlib.sha256(response[0][1]).digest())
    return sorted(hashes)


def exercise(worker, identity, password, login, restart, watch):
    mounts = Path('/proc/self/mountinfo').read_text().splitlines()
    if not any(line.split()[4] == '/tmp/vmail' and ' - tmpfs ' in line for line in mounts):
        raise RuntimeError('Storage fault injection requires a dedicated test tmpfs')
    fs = os.statvfs('/tmp/vmail')
    if fs.f_blocks * fs.f_frsize != 128 << 20:
        raise RuntimeError('Unexpected test filesystem size')
    with login(user, password) as client:
        for index in range(count):
            size = (16 << 20) if index == 0 else 512
            payload = f'Subject: fixture-{index}\r\n\r\n'.encode() + b'x' * size + b'\r\n'
            assert client.append('INBOX', None, None, payload)[0] == 'OK'
        before = contents(client)
    restart('plain')
    previous = None
    for fault in ('full', 'kill', 'edit'):
        gate = Path('/tmp/hold-message' if fault == 'full' else '/tmp/hold-notice')
        gate.touch()
        pause = Path('/tmp/hold-message')
        if fault == 'kill':
            pause.touch()
        client, server = socket.socketpair()
        with client, server, subprocess.Popen([worker, 'serve'], stdin=server,
                start_new_session=True, **identity) as proc:
            client.settimeout(10)
            client.sendall(f'{user} 1imap {password.encode().hex()}\n'.encode())
            assert client.makefile().readline() == 'migrate \n'
            # The initial login response guarantees the ticket already exists.
            assert (Path('/run/mailseal') / user).is_file()
            # Stale staging data from a killed process must first be replaced.
            old = previous

            def started():
                path = Path('/run/mailseal') / user
                return path.exists() and json.loads(path.read_bytes())['token'] != old

            until(started, proc)
            if old:
                assert watch(user=user, ticket=old) == {}
            previous = watch(user=user, password=password)['ticket']
            if fault == 'full':
                until(lambda: any(stage.glob('cur/*')) or any(stage.glob('new/*')), proc)
                filler = home / 'fill'
                with filler.open('wb') as file:
                    space = os.statvfs(home)
                    os.posix_fallocate(file.fileno(), 0, space.f_bavail * space.f_frsize)
                    gate.unlink()
                    assert proc.wait(timeout=15) == 0
                filler.unlink()
            else:
                if fault == 'kill':
                    # Simulate 31 minutes passing during a long copy. A read
                    # cannot extend an expired ticket. Worker progress can.
                    os.utime(Path('/run/mailseal') / user, (0, 0))
                    assert watch(user=user, ticket=previous) == {}
                    pause.unlink()
                until(lambda: any(stage.glob('new/*.mailseal,S=*')), proc)
                progress = watch(user=user, ticket=previous)
                assert progress == dict(stage='encrypting', done=count, total=count)
                if fault == 'kill':
                    os.killpg(proc.pid, signal.SIGKILL)
                    assert proc.wait(timeout=10) == -signal.SIGKILL
                    gate.unlink()
                else:
                    # Rewrite the same bytes with the same mtime. Only ctime
                    # changes, which the old aggregate size check missed.
                    src = next(p for p in (home / 'mail').rglob('*')
                               if p.parent.name in ('cur', 'new') and p.stat().st_size < 4096)
                    original = src.stat()
                    with src.open('r+b') as message:
                        first = message.read(1)
                        message.seek(0)
                        message.write(first)
                    os.utime(src, ns=(original.st_atime_ns, original.st_mtime_ns))
                    gate.unlink()
                    assert proc.wait(timeout=15) == 0
        assert not record.exists() and not (home / 'sealed').exists()
        assert (home / 'mail').is_dir() and not (home / 'mail.plain').exists()
        assert watch(user=user, ticket=previous) == {'stage': 'paused'}
        print('PASS paused without publishing after', fault, flush=True)

    # Retry via Dovecot itself and confirm every original plus one local notice.
    try:
        login(user, password)
    except imaplib.IMAP4.error as error:
        assert 'UNAVAILABLE' in str(error)
    else:
        raise AssertionError('Initial login should start a new migration')
    until(record.exists)
    with login(user, password) as client:
        assert contents(client) == before
        assert client.select(readonly=True)[1] == [str(count + 1).encode()]
        assert len(client.search(None, 'SUBJECT', '"save your recovery key"')[1][0].split()) == 1
    print('PASS recovered all 129 messages including a 16 MiB body and one encrypted notice')
