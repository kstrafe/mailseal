use crate::{
    Account,
    keys::{Key, Record},
    save,
};
use anyhow::{Result, ensure};
use openssl::{rand::rand_bytes, sha::Sha256};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{Read, Seek, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{fs::MetadataExt, process::CommandExt},
    },
    path::Path,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

fn run(mut cmd: Command, input: &[u8]) -> Result<()> {
    let mut child = cmd.stdin(Stdio::piped()).spawn()?;
    let sent = child.stdin.take().unwrap().write_all(input);
    let status = child.wait()?;
    sent?;
    ensure!(status.success(), "mail helper failed");
    Ok(())
}

fn seal(a: &Account, key: &Key, input: &File, path: &Path) -> Result<()> {
    transform(Path::new(&a.cfg.seal), key, input, path, false)
}

pub(crate) fn transform(
    program: &Path,
    key: &Key,
    input: &File,
    path: &Path,
    decrypt: bool,
) -> Result<()> {
    use std::os::unix::fs::FileExt;
    let mut magic = [0; 9];
    if decrypt {
        input.read_exact_at(&mut magic, 0)?;
        ensure!(
            &magic == b"CRYPTED\x03\x07",
            "expected an encrypted message"
        );
    }
    let out = File::options()
        .create_new(true)
        .read(true)
        .write(true)
        .open(path)?;
    let fds = [input.as_raw_fd(), out.as_raw_fd()];
    let mut cmd = Command::new(program);
    cmd.args(fds.map(|fd| fd.to_string()));
    if decrypt {
        cmd.arg("--decrypt");
    }
    // SAFETY: only async-signal-safe fcntl operations between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            for fd in fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    run(cmd, &Zeroizing::new(key.private_key_to_pem_pkcs8()?))?;
    if !decrypt {
        out.read_exact_at(&mut magic, 0)?;
        ensure!(&magic == b"CRYPTED\x03\x07", "invalid encrypted file");
    }
    out.set_modified(input.metadata()?.modified()?)?;
    out.sync_all()?;
    Ok(())
}

fn notice(a: &Account, dest: &Path, data: &mut Record, key: &Key) -> Result<()> {
    let secret = data.recovery_secret(a.user, key)?;
    let mut id = [0; 16];
    rand_bytes(&mut id)?;
    let id = format!("{:032x}", u128::from_be_bytes(id));
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let date = Command::new(&a.cfg.date)
        .args(["-u", "-R"])
        .env("LC_ALL", "C")
        .output()?;
    ensure!(date.status.success(), "date unavailable");
    // SAFETY: a fresh anonymous file is owned by this process on success.
    let fd = unsafe { libc::memfd_create(c"mailseal".as_ptr(), libc::MFD_CLOEXEC) };
    ensure!(fd >= 0, "anonymous file unavailable");
    let mut plain = unsafe { File::from_raw_fd(fd) };
    let mut cmd = Command::new(&a.cfg.notice);
    cmd.args([a.user, std::str::from_utf8(&date.stdout)?.trim(), &id])
        .stdout(plain.try_clone()?);
    run(cmd, secret.as_bytes())?;
    // The renderer emits CRLF throughout. Maildir's virtual (W) and
    // unencrypted stream (S) sizes therefore match. LMTP must count this
    // message before the first IMAP login, with only the public key.
    let size = plain.metadata()?.len();
    plain.rewind()?;
    let new = dest.join("new");
    seal(
        a,
        key,
        &plain,
        &new.join(format!(
            "{}.{id}.mailseal,S={size},W={size}",
            now.as_nanos()
        )),
    )?;
    File::open(new)?.sync_all()?;
    Ok(())
}

#[derive(Default, PartialEq, Serialize, Deserialize)]
struct Counts {
    bytes: u64,
    files: u64,
    messages: u64,
    fingerprint: [u8; 32],
    #[serde(default)]
    missing_sizes: u64,
}

fn walk(
    a: &Account,
    src: &Path,
    dst: &Path,
    key: Option<&Key>,
    count: &mut Counts,
    total: &Counts,
) -> Result<()> {
    let kind = src.file_name().unwrap();
    let message = kind == "new" || kind == "cur";
    // Detect edits that preserve byte and message totals, including Maildir
    // flag renames. Do not include atime, since sealing reads each message.
    let mut entries = fs::read_dir(src)?
        .map(|entry| entry.map(|e| e.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_unstable();
    for name in entries {
        let path = src.join(&name);
        let dest = dst.join(&name);
        let meta = fs::symlink_metadata(&path)?;
        let mut hash = Sha256::new();
        hash.update(&count.fingerprint);
        // The original root can be renamed from mail to mail.plain.
        let relative = path.strip_prefix(&a.home)?.components().skip(1);
        for component in relative {
            hash.update(component.as_os_str().as_encoded_bytes());
            hash.update(&[0]);
        }
        for value in [
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.ctime() as u64,
            meta.ctime_nsec() as u64,
            meta.mtime() as u64,
            meta.mtime_nsec() as u64,
        ] {
            hash.update(&value.to_le_bytes());
        }
        count.fingerprint = hash.finish();
        ensure!(meta.uid() == a.uid && kind != "tmp", "unsafe Maildir entry");
        if meta.is_dir() {
            ensure!(!message, "nested Maildir");
            if key.is_some() {
                fs::create_dir(&dest)?;
            }
            walk(a, &path, &dest, key, count, total)?;
            continue;
        }
        ensure!(meta.is_file(), "invalid file type");
        count.files += 1;
        count.bytes += meta.len();
        if message {
            // Count quota needs the virtual size while the mailbox is locked.
            // Renaming legacy files here could invalidate UID associations.
            let unique = name
                .as_encoded_bytes()
                .split(|b| *b == b':')
                .next()
                .unwrap();
            if !unique.split(|b| *b == b',').skip(1).any(|field| {
                field.strip_prefix(b"W=").is_some_and(|size| {
                    !size.is_empty()
                        && size.iter().all(u8::is_ascii_digit)
                        && std::str::from_utf8(size)
                            .ok()
                            .and_then(|n| n.parse::<u64>().ok())
                            .is_some()
                })
            }) {
                count.missing_sizes += 1;
            }
            if let Some(key) = key {
                seal(a, key, &File::open(&path)?, &dest)?;
            }
            count.messages += 1;
            if key.is_some()
                && (count.messages % 20 == 0
                    || count.messages == total.messages
                    || count.messages == 1)
            {
                a.progress("encrypting", count.messages, total.messages)?;
                // A web status failure must not prevent the mailbox cutover.
                let _ = a.heartbeat();
            }
        } else if key.is_some() && name != "dovecot.index.cache" {
            fs::copy(&path, &dest)?;
            let f = File::open(&dest)?;
            f.set_modified(meta.modified()?)?;
            f.sync_all()?;
        }
    }
    if key.is_some() {
        File::open(dst)?.sync_all()?;
    }
    Ok(())
}

fn inspect(a: &Account, src: &Path) -> Result<Option<Counts>> {
    if !src.try_exists()? {
        return Ok(None);
    }
    ensure!(src.symlink_metadata()?.is_dir(), "invalid mail root");
    let mut counts = Counts::default();
    walk(a, src, src, None, &mut counts, &Counts::default())?;
    Ok(Some(counts))
}

fn check_capacity(a: &Account, target: &Path, counts: &Counts, report: bool) -> Result<()> {
    let file = File::open(target)?;
    let mut space = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: fstatvfs initializes space on success, while file is open.
    ensure!(
        unsafe { libc::fstatvfs(file.as_raw_fd(), space.as_mut_ptr()) } == 0,
        "disk usage unavailable"
    );
    let space = unsafe { space.assume_init() };
    let available = space.f_bavail.saturating_mul(space.f_frsize);
    let required = counts
        .bytes
        .saturating_add(counts.files.saturating_mul(8192))
        .saturating_add(64 << 20);
    if report {
        println!(
            "{} messages={} bytes={} missing_virtual_sizes={} estimated_required={} available={}",
            a.user, counts.messages, counts.bytes, counts.missing_sizes, required, available
        );
    }
    ensure!(
        a.opts.quota.is_none() || counts.missing_sizes == 0,
        "legacy Maildir missing virtual sizes required for quota"
    );
    ensure!(available > required, "insufficient space");
    Ok(())
}

pub fn preflight(a: &Account) -> Result<()> {
    ensure!(a.load()?.is_none(), "already enrolled");
    let _sessions = a.exclude_sessions()?;
    let counts = inspect(a, &a.home.join("mail"))?.unwrap_or_default();
    let target = if a.home.try_exists()? {
        &a.home
    } else {
        &a.cfg.root
    };
    check_capacity(a, target, &counts, true)
}

// A crash after staging but before moving the original can leave both
// trees in place. Never resume over mail received or edited in the meantime.
pub fn check_resume(a: &Account) -> Result<()> {
    let src = a.home.join("mail");
    let retained = a.home.join("mail.plain");
    let original = if retained.try_exists()? {
        ensure!(!src.try_exists()?, "conflicting original paths");
        retained
    } else {
        src
    };
    let expected: Option<Counts> =
        serde_json::from_slice(&fs::read(a.home.join("sealed/source"))?)?;
    ensure!(
        inspect(a, &original)? == expected,
        "original mailbox changed since staging"
    );
    Ok(())
}

// Gate new lookups with the account lock and drain existing LMTP processes
// before changing paths. Dovecot must use restart_request_count=1.
fn drain() -> Result<()> {
    let mut procs = vec![];
    for entry in fs::read_dir("/proc")? {
        let path = entry?.path();
        let Ok(pid) = path.file_name().unwrap().to_string_lossy().parse::<i32>() else {
            continue;
        };
        let name = match fs::read(path.join("comm")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            v => v?,
        };
        if name != b"lmtp\n" {
            continue;
        }
        // SAFETY: pidfd_open returns an owned descriptor or an errno.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32 };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                continue;
            }
            return Err(err.into());
        }
        procs.push(unsafe { File::from_raw_fd(fd) });
    }
    for proc in procs {
        let mut p = libc::pollfd {
            fd: proc.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        ensure!(
            unsafe { libc::poll(&mut p, 1, 60000) } == 1 && p.revents & libc::POLLIN != 0,
            "LMTP busy"
        );
    }
    Ok(())
}

pub fn migrate(a: &Account, password: &[u8]) -> Result<()> {
    let backup = File::open(&a.cfg.state)?;
    backup.try_lock()?;
    a.revoke_ticket()?;
    a.progress("preparing", 0, 0)?;
    let (mut record, key) = Record::generate(a.user, password)?;
    a.issue(&record)?;
    drain()?;
    let src = a.home.join("mail");
    let stage = a.home.join(".mail-pilot-staging");
    fs::create_dir_all(&a.home)?;
    if stage.try_exists()? {
        fs::remove_dir_all(&stage)?;
    }
    let dest = stage.join("mail");
    fs::create_dir_all(&dest)?;
    let original = inspect(a, &src)?;
    let total = original.as_ref().map_or(0, |c| c.messages);
    check_capacity(
        a,
        &stage,
        original.as_ref().unwrap_or(&Counts::default()),
        false,
    )?;
    if let Some(expected) = &original {
        let mut copied = Counts::default();
        walk(a, &src, &dest, Some(&key), &mut copied, expected)?;
        ensure!(&copied == expected, "mailbox changed");
    }
    for name in ["new", "cur", "tmp"] {
        fs::create_dir_all(dest.join(name))?;
    }
    if a.opts.recovery_notice {
        notice(a, &dest, &mut record, &key)?
    }
    a.progress("switching", total, total)?;
    ensure!(
        inspect(a, &src)? == original,
        "source changed during encryption"
    );
    save(&stage.join("source"), &original)?;
    File::open(&dest)?.sync_all()?;
    save(&stage.join("commit"), &record)?;
    let sealed = a.home.join("sealed");
    fs::rename(stage, &sealed)?;
    File::open(&a.home)?.sync_all()?;
    a.publish(&record)?;
    Ok(())
}
