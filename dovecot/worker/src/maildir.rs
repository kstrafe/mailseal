use crate::{
    Account,
    keys::{Key, Record},
    save,
};
use anyhow::{Result, ensure};
use openssl::rand::rand_bytes;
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
    let mut out = File::options()
        .create_new(true)
        .read(true)
        .write(true)
        .open(path)?;
    let fds = [input.as_raw_fd(), out.as_raw_fd()];
    let mut cmd = Command::new(&a.cfg.seal);
    cmd.args(fds.map(|fd| fd.to_string()));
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
    out.rewind()?;
    let mut magic = [0; 9];
    out.read_exact(&mut magic)?;
    ensure!(&magic == b"CRYPTED\x03\x07", "invalid encrypted file");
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

#[derive(Default, PartialEq)]
struct Counts {
    bytes: u64,
    files: u64,
    messages: u64,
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
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let dest = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&path)?;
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
            }
        } else if key.is_some() && entry.file_name() != "dovecot.index.cache" {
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
    let mut total = Counts::default();
    if src.try_exists()? {
        ensure!(src.symlink_metadata()?.is_dir(), "invalid mail root");
        walk(a, &src, &dest, None, &mut total, &Counts::default())?;
        let mut space = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        let file = File::open(&stage)?;
        ensure!(
            unsafe { libc::fstatvfs(file.as_raw_fd(), space.as_mut_ptr()) } == 0,
            "disk usage unavailable"
        );
        let space = unsafe { space.assume_init() };
        ensure!(
            space.f_bavail * space.f_frsize > total.bytes + total.files * 8192 + (64 << 20),
            "insufficient space"
        );
        let mut copied = Counts::default();
        walk(a, &src, &dest, Some(&key), &mut copied, &total)?;
        ensure!(copied == total, "mailbox changed");
    }
    for name in ["new", "cur", "tmp"] {
        fs::create_dir_all(dest.join(name))?;
    }
    if a.opts.recovery_notice {
        notice(a, &dest, &mut record, &key)?
    }
    a.progress("switching", total.messages, total.messages)?;
    File::open(&dest)?.sync_all()?;
    save(&stage.join("commit"), &record)?;
    let sealed = a.home.join("sealed");
    fs::rename(stage, &sealed)?;
    File::open(&a.home)?.sync_all()?;
    a.publish(&record)?;
    Ok(())
}
