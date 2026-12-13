"""Opt-in multi-GiB test. All payloads live on a disposable private tmpfs."""
import hashlib
import imaplib
import os
from pathlib import Path
import subprocess
import time


def exercise(worker, identity, password, login, restart, watch):
    user = 'carol@family.test'
    home = Path('/tmp/vmail/family.test/carol')
    root = home / 'mail'
    record = Path('/tmp/keys/carol@family.test.json')
    mounts = Path('/proc/self/mountinfo').read_text().splitlines()
    assert any(line.split()[4] == '/tmp/vmail' and ' - tmpfs ' in line for line in mounts)
    subprocess.run(['mount', '-o', 'remount,size=5g', 'tmpfs', '/tmp/vmail'], check=True)

    # This is a clean Maildir. Produce valid short CRLF lines, unique subjects
    # and realistic file sizes. Never buffer the entire fixture in the client.
    with login(user, password) as client:
        assert client.select()[0] == 'OK'
    restart('plain')
    chunk = (b'x' * 510 + b'\r\n') * 2048
    expected = {}
    size = 0
    for index in range(1088):
        header = f'Subject: scale-{index}\r\n\r\n'.encode()
        blocks = 32 if index < 64 else 0
        length = len(header) + (blocks * len(chunk) if blocks else 512)
        path = root / 'new' / f'1700000000.M{index}P1.test,S={length},W={length}'
        digest = hashlib.sha256(header)
        with path.open('xb') as message:
            os.fchown(message.fileno(), identity['user'], identity['group'])
            message.write(header)
            for _ in range(blocks):
                message.write(chunk)
                digest.update(chunk)
            if not blocks:
                message.write(chunk[:512])
                digest.update(chunk[:512])
        assert path.stat().st_size == length
        expected[digest.digest()] = index
        size += length
    assert len(expected) == 1088 and size > 2 << 30
    report = subprocess.check_output([worker, 'preflight', user], **identity)
    assert b'messages=1088 ' in report and b'missing_virtual_sizes=0' in report
    print(f'PASS preflight for {len(expected)} messages, {size} bytes', flush=True)
    start = time.monotonic()
    try:
        login(user, password)
    except imaplib.IMAP4.error as error:
        assert 'UNAVAILABLE' in str(error)
    else:
        raise AssertionError('Expected a migration')
    ticket = watch(user=user, password=password)['ticket']
    done = 0
    while time.monotonic() - start < 300:
        status = watch(user=user, ticket=ticket)
        assert status['stage'] != 'paused'
        if status['stage'] == 'complete':
            break
        if status['stage'] == 'encrypting':
            assert done <= status['done'] <= status['total'] == len(expected)
            done = status['done']
        time.sleep(.25)
    else:
        raise AssertionError('Migration timed out')
    assert done and record.exists() and (home / 'mail.plain').is_dir()
    print(f'PASS migration finished in {time.monotonic() - start:.1f}s', flush=True)
    restart('dove')
    with login(user, password) as client:
        assert client.select(readonly=True)[1] == [b'1089']
        messages = client.search(None, 'SUBJECT', '"scale-"')[1][0].split()
        assert len(messages) == len(expected)
        for number in messages:
            status, response = client.fetch(number, '(BODY.PEEK[])')
            assert status == 'OK'
            digest = hashlib.sha256(response[0][1]).digest()
            assert expected.pop(digest, None) is not None, 'Altered or duplicate message'
        assert not expected
        assert len(client.search(None, 'SUBJECT', '"save your recovery key"')[1][0].split()) == 1
    print('PASS all 1088 messages matched over IMAP after restart, plus one recovery notice')
