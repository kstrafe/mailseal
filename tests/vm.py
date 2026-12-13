"""Run only in the disposable mail VM."""
import hashlib
import imaplib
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


if sys.argv[1] == 'enroll':
    with smtplib.LMTP('/tmp/lmtp', timeout=10) as delivery:
        delivery.sendmail('sender@example.test', [user], b'Subject: test\r\n\r\nrestore marker\r\n')
    rejected('192.0.2.5', 'wrong', 'AUTHENTICATIONFAILED')
    rejected('192.0.2.6', password, 'UNAVAILABLE')
    for _ in range(100):
        if Path('/tmp/keys/alice@example.test.json').exists():
            break
        time.sleep(.1)

    # Oversized mail must be rejected locally without affecting enrollment.
    with smtplib.LMTP('/tmp/lmtp', timeout=10) as delivery:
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
