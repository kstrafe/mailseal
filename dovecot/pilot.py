"""First-login Maildir sealing. Run with the virtual mailbox UID only."""
import base64
import contextlib
from email.utils import formatdate
import fcntl
import getpass
import json
import os
from pathlib import Path
import resource
import secrets
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

os.umask(0o077)
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
cfg = json.loads(Path(sys.argv[1]).read_text())
state = Path(cfg['state'])


def encode(data):
    return base64.b64encode(data).decode('ascii')


def public(key):
    return encode(key.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))


def private(key):
    return key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())


def derive(password, salt):
    return Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(password)


def wrap(user, key, password):
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    return encode(salt + nonce + AESGCM(derive(password, salt)).encrypt(
        nonce, private(key), user.encode()))


def unwrap(user, data, password, field='login'):
    blob = base64.b64decode(data[field], validate=True)
    raw = AESGCM(derive(password, blob[:16])).decrypt(blob[16:28], blob[28:], user.encode())
    key = ser.load_pem_private_key(raw, password=None)
    if public(key) != data['public']:
        raise ValueError('Key mismatch')
    return key


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(json.dumps(data).encode())
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)
    sync_dir(path.parent)


@contextlib.contextmanager
def lock(path, shared=False):
    with path.open('a') as f:
        fcntl.flock(f, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        yield


@contextlib.contextmanager
def backup_lock():
    fd = os.open(state, os.O_DIRECTORY | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def drain_lmtp():
    # New selected-user lookups are gated by the account lock. Wait out
    # processes that could still hold a pre-lock userdb result.
    fds = []
    with contextlib.ExitStack() as stack:
        for path in Path('/proc').glob('[0-9]*/comm'):
            try:
                if path.read_bytes().strip() == b'lmtp':
                    fd = os.pidfd_open(int(path.parent.name))
                    stack.callback(os.close, fd)
                    fds.append(fd)
            except ProcessLookupError:
                continue
            except FileNotFoundError:
                continue
        if any(not select.select([fd], [], [], 60)[0] for fd in fds):
            raise TimeoutError


def encrypt_verified(plain, sealed, key):
    fds = (plain.fileno(), sealed.fileno())
    subprocess.run([cfg['seal'], *map(str, fds)], input=private(key),
                   pass_fds=fds, check=True)
    sealed.seek(0)
    if sealed.read(9) != b'CRYPTED\x03\x07':
        raise ValueError('Missing encrypted stream')


def stage_recovery_notice(user, dest, key, data):
    """Create the recovery wrapper and its one encrypted, local-only notice."""
    secret = secrets.token_urlsafe(32).encode('ascii')
    data['recovery'] = wrap(user, key, secret)
    unwrap(user, data, secret, 'recovery')
    message_id = secrets.token_hex(16)
    # Stage within the unpublished Maildir. No SMTP, forwarding, Sieve or
    # plaintext spool. Replaying publication reuses the same file and key.
    new = dest / 'new'
    path = new / f'{time.time_ns()}.{message_id}.mailseal'
    with os.fdopen(os.memfd_create('notice'), 'w+b') as plain:
        subprocess.run([cfg['notice'], user, formatdate(usegmt=True), message_id],
                       input=secret, stdout=plain, check=True)
        plain.seek(0)
        with path.open('x+b') as sealed:
            encrypt_verified(plain, sealed, key)
            os.fsync(sealed.fileno())
    sync_dir(new)


def copy_maildir(src, dst, key):
    if src.is_symlink() or (src.exists() and not src.is_dir()):
        raise ValueError('Unexpected Maildir root')
    if not src.exists():
        for name in ('cur', 'new', 'tmp'):
            (dst / name).mkdir()
        return
    for directory, dirs, files in os.walk(src, onerror=raise_error):
        folder = Path(directory)
        target = dst / folder.relative_to(src)
        if folder.name in ('cur', 'new', 'tmp') and dirs:
            raise ValueError('Unexpected nested Maildir')
        if folder.name == 'tmp' and files:
            raise ValueError('Maildir tmp is not empty')
        for name in dirs + files:
            item = folder / name
            if item.is_symlink() or item.stat().st_uid != os.getuid():
                raise ValueError('Unsafe Maildir entry')
        for name in dirs:
            (target / name).mkdir()
        for name in files:
            before, after = folder / name, target / name
            if not before.is_file():
                raise ValueError('Unexpected Maildir file')
            if folder.name in ('cur', 'new'):
                with before.open('rb') as plain, after.open('x+b') as sealed:
                    encrypt_verified(plain, sealed, key)
                    shutil.copystat(before, after)
                    os.fsync(sealed.fileno())
            elif name != 'dovecot.index.cache':
                # Keep UID lists, keywords, flags, subscriptions and index logs.
                shutil.copy2(before, after)
                with after.open('rb') as copied:
                    os.fsync(copied.fileno())
    for directory, _, _ in os.walk(dst, topdown=False, onerror=raise_error):
        sync_dir(directory)


def raise_error(error):
    raise error


class Account:
    def __init__(self, user):
        self.user = user
        self.options = cfg['accounts'][user]
        local, domain = user.split('@')
        self.home = Path(cfg['root']) / domain / local
        self.source = self.home / 'mail'
        self.dest = self.home / 'sealed'
        self.record = state / (user + '.json')
        self.lock = state / (user + '.lock')

    def load(self):
        if (self.dest / 'commit').exists():
            raise RuntimeError('Interrupted publication. Use mail-pilot resume')
        if self.record.exists():
            if not (self.dest / 'mail').is_dir() or self.source.exists():
                raise RuntimeError('Inconsistent cutover')
            return json.loads(self.record.read_text())
        if self.dest.exists() or (self.home / 'mail.plain').exists():
            raise RuntimeError('Interrupted cutover, inspect mailbox before resuming')
        return None

    def migrate(self, password):
        with backup_lock():
            drain_lmtp()
            self.home.mkdir(parents=True, exist_ok=True)
            key = ec.generate_private_key(ec.SECP256R1())
            data = {'public': public(key), 'login': wrap(self.user, key, password)}
            unwrap(self.user, data, password)
            staging = self.home / '.mail-pilot-staging'
            if staging.exists():
                shutil.rmtree(staging)
            # Leave space for queued deliveries, indexes and key publication.
            usage = shutil.disk_usage(self.home)
            sizes = [f.stat().st_size for f in self.source.rglob('*') if f.is_file()]
            if usage.free < sum(sizes) + 8192 * len(sizes) + 64 * 1024**2:
                raise RuntimeError('Insufficient free space to stage this mailbox')
            staging.mkdir()
            (staging / 'mail').mkdir()
            copy_maildir(self.source, staging / 'mail', key)
            if self.options.get('recoveryNotice', False):
                stage_recovery_notice(self.user, staging / 'mail', key, data)
            # The commit record is made durable before publishing. Recovery
            # can continue exactly this cutover without inventing a new key.
            save(staging / 'commit', data)
            staging.rename(self.dest)
            sync_dir(self.home)
            self.publish(data)

    def publish(self, data):
        if self.source.exists():
            self.source.rename(self.home / 'mail.plain')
        sync_dir(self.home)
        save(self.record, data)
        (self.dest / 'commit').unlink()
        sync_dir(self.dest)

    def request(self, protocol, password):
        data = self.load()
        # The pilot worker runs as mail.storage.owner/group. Unprivileged
        # LMTP needs an explicit UID in every userdb reply, even before login.
        fields = {'home': str(self.home), 'uid': str(os.geteuid()), 'gid': str(os.getegid())}
        if self.options['quota']:
            fields['quota/user/storage_size'] = self.options['quota']
        if data is None:
            if protocol == 'lookup':
                return 'ok', fields
            if not protocol.startswith('1') or not password:
                return 'bad', {}
            if protocol[1:] in ('imap', 'pop3'):
                return 'migrate', {}
            return 'ok', {}
        # Dovecot calls this global mode. Both keys are unique per account.
        fields.update({'mail_path': str(self.dest / 'mail'),
                       'mail_plugins/mail_crypt': 'yes',
                       'crypt_global_public_key_file': 'inline:' + data['public']})
        if protocol != 'lookup':
            try:
                key = unwrap(self.user, data, password)
            except InvalidTag:
                return 'bad', {}
            if protocol[1:] not in ('imap', 'pop3'):
                return 'ok', {}
            fields['crypt_global_private_key'] = 'personal'
            fields['crypt_global_private_key/personal/crypt_private_key_file'] = 'inline:' + encode(private(key))
        return 'ok', fields

    def manage(self, action):
        if action == 'resume' and sys.stdin.isatty():
            data = json.loads((self.dest / 'commit').read_text())
            unwrap(self.user, data, getpass.getpass('Enrollment password: ').encode())
            if self.record.exists() and self.record.read_text() != json.dumps(data):
                sys.exit('Conflicting key records')
            self.publish(data)
            return
        data = self.load()
        if action == 'status':
            print(self.user, 'encrypted' if data else 'pending',
                  'recovery enabled' if data and 'recovery' in data else '',
                  'plaintext retained' if (self.home / 'mail.plain').exists() else '')
            return
        if not data or not sys.stdin.isatty():
            sys.exit('Requires an enrolled mailbox and an interactive terminal')
        if action == 'recover':
            key = unwrap(self.user, data, getpass.getpass('Offline recovery secret: ').encode(), 'recovery')
        else:
            key = unwrap(self.user, data, getpass.getpass('Current password: ').encode())
        if action == 'finalize' and not (self.home / 'mail.plain').exists():
            sys.exit('No original mailbox to remove')
        if action == 'finalize':
            if 'recovery' not in data:
                sys.exit('Create and verify an offline recovery key first')
            unwrap(self.user, data, getpass.getpass('Offline recovery secret: ').encode(), 'recovery')
            if input('Type the mailbox address to remove the plaintext copy: ') != self.user:
                sys.exit('Unchanged')
            shutil.rmtree(self.home / 'mail.plain')
            sync_dir(self.home)
            return
        if action == 'recovery-key':
            secret = secrets.token_urlsafe(32)
            print('Store this recovery secret offline:', secret, file=sys.stderr)
            if getpass.getpass('Repeat secret to activate: ') != secret:
                sys.exit('Unchanged')
            data['recovery'] = wrap(self.user, key, secret.encode())
            unwrap(self.user, data, secret.encode(), 'recovery')
        elif action in ('passwd', 'recover'):
            password = getpass.getpass('New password: ')
            if len(password) < 16 or password != getpass.getpass('Repeat new password: '):
                sys.exit('Use matching passwords of at least 16 characters')
            data['login'] = wrap(self.user, key, password.encode())
            unwrap(self.user, data, password.encode())
            if action == 'recover':
                del data['recovery']
        else:
            sys.exit('Unknown action')
        save(self.record, data)


def serve(conn):
    conn.settimeout(5)
    line = conn.makefile('rb').readline(8192)
    if not line.endswith(b'\n'):
        return
    user, protocol, hexpass = line[:-1].decode('ascii').split(' ')
    account = Account(user)
    password = bytes.fromhex(hexpass)
    try:
        with lock(account.lock, shared=account.record.exists()):
            status, fields = account.request(protocol, password)
            conn.sendall((status + ' ' + ' '.join(k + '=' + v for k, v in fields.items()) + '\n').encode())
            if status == 'migrate':
                try:
                    account.migrate(password)
                    print('Enrolled', user, flush=True)
                except BlockingIOError:
                    print('Migration deferred while backup or another migration runs', user, flush=True)
    except RuntimeError as error:
        print('Mailbox unavailable:', user, error, file=sys.stderr)
        conn.sendall(b'unavailable \n')
    except BlockingIOError:
        conn.sendall(b'busy \n')


if __name__ == '__main__':
    if sys.argv[2:] == ['serve']:
        with socket.socket(fileno=0) as client:
            serve(client)
    else:
        if len(sys.argv) != 4 or sys.argv[3] not in cfg['accounts']:
            sys.exit('Usage: mail-pilot status|passwd|recovery-key|recover|resume|finalize ADDRESS')
        action, user = sys.argv[2:]
        account = Account(user)
        with contextlib.ExitStack() as locks:
            try:
                locks.enter_context(lock(account.lock, shared=action == 'status'))
            except BlockingIOError:
                print(user, 'busy (another mailbox operation is running, retry shortly)', file=sys.stderr)
                sys.exit(os.EX_TEMPFAIL)
            if action != 'status':
                try:
                    locks.enter_context(backup_lock())
                except BlockingIOError:
                    print('Backup or migration lock busy, retry shortly', file=sys.stderr)
                    sys.exit(os.EX_TEMPFAIL)
            try:
                account.manage(action)
            except (InvalidTag, KeyError):
                sys.exit('Incorrect credential or damaged key')
