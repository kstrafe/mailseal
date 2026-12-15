"""Exercise Roundcube's real HTTP login, temporary session and progress hook."""
import http.cookiejar
import os
from pathlib import Path
import subprocess
import re
import time
import urllib.parse
import urllib.request
import urllib.error


def browser():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def submit(password, user='carol@family.test'):
    site = 'http://mail.example.test:8080/'
    client = browser()
    with client.open(site, timeout=5) as response:
        form = response.read().decode()
    token = re.search(r'name="_token"[^>]+value="([^"]+)"', form)
    assert token, "Missing Roundcube login form"
    payload = urllib.parse.urlencode(dict(
        _task='login', _action='login', _token=token[1],
        _user=user, _pass=password,
    )).encode()
    with client.open(site + '?_task=login', payload, timeout=15) as response:
        url = response.url
        page = response.read()
    return client, url, page


def check_progress():
    gate = Path('/tmp/hold-notice')
    gate.touch()
    client, url, page = submit('synthetic-test-password')
    assert url.endswith('?_task=login&_action=mailseal'), 'Missing progress redirect'
    try:
        submit('wrong-test-password')
    except urllib.error.HTTPError as error:
        assert error.code == 401 and b'messages verified' not in error.read()
    else:
        raise AssertionError('Bad password did not return HTTP 401')
    log = Path('/tmp/pgtest/userlogins.log')
    lines = log.read_text()
    assert lines.count('Mailbox migration for carol@family.test') == 1
    assert lines.count('Failed login for carol@family.test') == 1
    assert 'test-password' not in lines and 'ticket' not in lines
    f2b = Path(os.environ['TOOLS']) / 'fail2ban'
    matched = subprocess.check_output([
        f2b / 'bin/fail2ban-regex', '-c', f2b / 'etc/fail2ban',
        '-o', 'ip', log, 'roundcube-auth'], text=True)
    assert matched.splitlines() == ['127.0.0.1'], matched
    print('PASS Fail2ban matches only the wrong password during migration', flush=True)
    try:
        browser().open(url, timeout=5)
    except urllib.error.HTTPError as error:
        assert error.code == 403
    else:
        raise AssertionError('Another session could read progress')
    for _ in range(20):
        if b'1 of 1 messages verified' in page:
            break
        time.sleep(.1)
        with client.open(url, timeout=5) as response:
            page = response.read()
    assert b'Encrypting your mailbox' in page and b'1 of 1 messages verified' in page
    assert b'http-equiv="refresh"' in page
    def completed(page):
        for _ in range(60):
            assert b'synthetic-test-password' not in page and b'ticket' not in page
            if b'Your mailbox is ready' in page:
                break
            assert b'http-equiv="refresh"' in page
            time.sleep(.25)
            with client.open(url, timeout=5) as response:
                page = response.read()
        assert b'Return to sign in' in page and b'save your recovery key' in page

    if os.environ.get('PLAYWRIGHT'):
        # A second valid login must join the same migration.
        with subprocess.Popen([os.environ['NODE'], os.environ['TESTS'] + '/browser.cjs'],
                              user=5002, group=5002, extra_groups=[], stdout=subprocess.PIPE) as proc:
            assert proc.stdout.readline() == b'ready\n'
            gate.unlink()
            completed(page)
            assert proc.wait(timeout=70) == 0
            # Changing the password must revoke the old progress capability.
            try:
                client.open(url, timeout=5)
            except urllib.error.HTTPError as error:
                assert error.code == 403
            else:
                raise AssertionError('Old migration ticket survived a password change')
    else:
        gate.unlink()
        completed(page)
    print('PASS Roundcube web login, progress redirect, session isolation and completion', flush=True)


def check_without_notice(password):
    client, url, page = submit(password, 'quiet@example.test')
    assert url.endswith('?_task=login&_action=mailseal')
    for _ in range(40):
        if b'Your mailbox is ready' in page:
            break
        time.sleep(.25)
        with client.open(url, timeout=5) as response:
            page = response.read()
    assert b'No recovery email was issued' in page
    assert b'Open the message' not in page and b'http-equiv="refresh"' not in page
    print('PASS webmail gives accurate instructions with recovery notices off')
