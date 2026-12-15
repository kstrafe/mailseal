"""Run only in the disposable mail VM."""
import fcntl
import hashlib
import imaplib
import json
from pathlib import Path
import smtplib
import socket
import ssl
import sys
import time

user = 'alice@example.test'
password = 'synthetic-test-password'
context = ssl.create_default_context(cafile='/run/test.crt')


class Client(imaplib.IMAP4_SSL):
    def __init__(self, source):
        self.source = source
        super().__init__('mail.example.test', ssl_context=context, timeout=10)

    def _create_socket(self, timeout):
        sock = socket.create_connection((self.host, self.port), timeout, (self.source, 0))
        return self.ssl_context.wrap_socket(sock, server_hostname=self.host)


def rejected(source, attempt, reason):
    with Client(source) as client:
        try:
            client.login(user, attempt)
        except imaplib.IMAP4.error as error:
            assert reason in str(error), str(error)
        else:
            raise AssertionError("Login should have failed")


if sys.argv[1] == 'progress':
    def watch(**args):
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(5)
            conn.connect('/run/mailseal-watch.sock')
            conn.sendall(json.dumps(dict(user=user, **args)).encode() + b'\n')
            return json.loads(conn.makefile('rb').readline())

    assert watch(password='wrong') == {}
    ticket = watch(password=password)['ticket']
    assert watch(ticket=ticket) == {'stage': 'complete', 'recovery_notice': True}
    sys.exit(0)

new_password = 'fresh-vm-password-after-change'
if sys.argv[1] == 'password':
    session = Client('192.0.2.6')
    session.login(user, password)
    session.select()
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(15)
        sock.connect('/run/mailseal-password.sock')
        sock.sendall(json.dumps(dict(user=user, current=password, new=new_password)).encode() + b'\n')
        assert sock.makefile().readline() == 'ok\n'
    try:
        session.noop()
    except (imaplib.IMAP4.abort, ConnectionError):
        pass
    else:
        raise AssertionError('Existing IMAP connection survived the password change')
    sys.exit(0)

if sys.argv[1] == 'after-change':
    rejected('192.0.2.7', password, 'AUTHENTICATIONFAILED')
    password = new_password

if sys.argv[1] == 'enroll':
    with Client('192.0.2.6') as staged:
        staged.login('bob@example.test', password)
        assert staged.select()[0] == 'OK'
    assert Path('/var/vmail/example.test/bob/mail').is_dir()
    assert not Path('/var/lib/mailseal/bob@example.test.json').exists()
    with smtplib.LMTP('/run/lmtp', timeout=10) as delivery:
        delivery.sendmail('sender@example.test', [user], b'Subject: test\r\n\r\nrestore marker\r\n')
    rejected('192.0.2.5', 'wrong', 'AUTHENTICATIONFAILED')
    rejected('192.0.2.6', password, 'UNAVAILABLE')
    for _ in range(100):
        if Path('/var/lib/mailseal/alice@example.test.json').exists():
            break
        time.sleep(.1)

    # Publication writes the record before releasing the migration lock.
    # Wait until the just-finished worker has also finalized its progress.
    with Path('/var/lib/mailseal/alice@example.test.lock').open() as lock:
        fcntl.flock(lock, fcntl.LOCK_SH)
    # Oversized mail must be rejected locally without affecting enrollment.
    with smtplib.LMTP('/run/lmtp', timeout=10) as delivery:
        try:
            body = b'Subject: over quota\r\n\r\n' + (b'x' * 800 + b'\r\n') * 800
            delivery.sendmail('sender@example.test', [user], body)
        except smtplib.SMTPRecipientsRefused as error:
            code, reason = error.recipients[user]
        except smtplib.SMTPDataError as error:
            code, reason = error.smtp_code, error.smtp_error
        else:
            raise AssertionError('Over-quota delivery succeeded')
        assert code in (452, 552) and b'quota' in reason.lower(), (code, reason)

with Client('192.0.2.6') as client:
    client.login(user, password)
    assert client.select(readonly=True) == ('OK', [b'2'])
    for index, (query, marker) in enumerate([
        (['BODY', '"restore marker"'], b'restore marker'),
        (['SUBJECT', '"save your recovery key"'], b'Keep this key private'),
    ]):
        hits = client.search(None, *query)[1][0].split()
        assert len(hits) == 1
        status, response = client.fetch(hits[0], '(BODY.PEEK[])')
        assert status == 'OK'
        message = response[0][1]
        assert marker in message
        digest = hashlib.sha256(message).digest()
        expected = Path(f'/root/message-{index}.sha256')
        if sys.argv[1] == 'enroll':
            expected.write_bytes(digest)
        else:
            assert expected.read_bytes() == digest, 'Message changed during restore'
