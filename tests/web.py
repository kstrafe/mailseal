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


def check_progress():
    site = 'http://mail.example.test:8080/'
    client = browser()
    with client.open(site, timeout=5) as response:
        form = response.read().decode()
    token = re.search(r'name="_token"[^>]+value="([^"]+)"', form)
    assert token, "Missing Roundcube login form"
    payload = urllib.parse.urlencode(dict(
        _task='login', _action='login', _token=token[1],
        _user='carol@family.test', _pass='synthetic-test-password',
    )).encode()
    gate = Path('/tmp/hold-notice')
    gate.touch()
    with client.open(site + '?_task=login', payload, timeout=15) as response:
        url = response.url
        page = response.read()
    assert url == site + '?_task=login&_action=mailseal', 'Missing progress redirect'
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
    if os.environ.get('PLAYWRIGHT'):
        # A second valid login must join the same migration.
        with subprocess.Popen([os.environ['NODE'], os.environ['TESTS'] + '/browser.cjs'],
                              user=5002, group=5002, extra_groups=[], stdout=subprocess.PIPE) as proc:
            assert proc.stdout.readline() == b'ready\n'
            gate.unlink()
            assert proc.wait(timeout=20) == 0
    else:
        gate.unlink()
    for _ in range(60):
        assert b'synthetic-test-password' not in page and b'ticket' not in page
        if b'Your mailbox is ready' in page:
            break
        assert b'http-equiv="refresh"' in page
        time.sleep(.25)
        with client.open(url, timeout=5) as response:
            page = response.read()
    assert b'Return to sign in' in page and b'save your recovery key' in page
    print('PASS Roundcube web login, progress redirect, session isolation and completion', flush=True)
