"""Run only in the disposable mail VM."""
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

with Client('192.0.2.6') as client:
    client.login(user, password)
    assert client.select(readonly=True) == ('OK', [b'2'])
    assert client.search(None, 'BODY', '"restore marker"')[1] == [b'1']
    assert client.search(None, 'SUBJECT', '"save your recovery key"')[1] == [b'2']
