mod admin;
mod keys;
mod maildir;
mod offline;
mod password;
mod watch;
use anyhow::{Context, Result, bail, ensure};
use keys::{Record, Secret};
use openssl::base64::encode_block;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    os::unix::{io::FromRawFd, net::UnixStream},
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
struct Options {
    quota: Option<String>,
    #[serde(default)]
    enroll: bool,
    #[serde(default, rename = "recoveryNotice")]
    recovery_notice: bool,
}
#[derive(Deserialize)]
struct Config {
    root: PathBuf,
    state: PathBuf,
    runtime: PathBuf,
    seal: PathBuf,
    notice: PathBuf,
    date: PathBuf,
    accounts: HashMap<String, Options>,
}
struct Account<'a> {
    user: &'a str,
    opts: &'a Options,
    cfg: &'a Config,
    uid: u32,
    home: PathBuf,
    record: PathBuf,
}

fn save(path: &Path, value: &impl Serialize) -> Result<()> {
    // A killed process can leave a temporary file behind across PID reuse.
    let mut nonce = [0; 16];
    openssl::rand::rand_bytes(&mut nonce)?;
    let temp = path.with_extension(format!("tmp.{:032x}", u128::from_be_bytes(nonce)));
    let mut out = File::options().create_new(true).write(true).open(&temp)?;
    let result = (|| -> Result<()> {
        serde_json::to_writer(&mut out, value)?;
        out.sync_all()?;
        fs::rename(&temp, path)?;
        File::open(path.parent().unwrap())?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

impl<'a> Account<'a> {
    fn new(cfg: &'a Config, user: &'a str) -> Result<Self> {
        Self::find(cfg, user)?.context("unknown account")
    }

    // Only an explicit miss in a successfully loaded configuration may
    // fall through to another Dovecot userdb. An orphaned seal must not.
    fn find(cfg: &'a Config, user: &'a str) -> Result<Option<Self>> {
        let (name, domain) = user.split_once('@').context("invalid address")?;
        for part in [name, domain] {
            ensure!(
                !part.is_empty()
                    && !part.starts_with('.')
                    && part
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_+.-".contains(&c)),
                "invalid address"
            );
        }
        let home = cfg.root.join(domain).join(name);
        let record = cfg.state.join(format!("{user}.json"));
        let Some(opts) = cfg.accounts.get(user) else {
            ensure!(
                !record.try_exists()?
                    && !home.join("sealed").try_exists()?
                    && !home.join("mail.plain").try_exists()?,
                "missing configuration for enrolled account"
            );
            return Ok(None);
        };
        Ok(Some(Self {
            user,
            opts,
            cfg,
            home,
            record,
            uid: unsafe { libc::geteuid() },
        }))
    }

    fn lock(&self, shared: bool) -> Result<Option<File>> {
        let f = File::options()
            .create(true)
            .append(true)
            .open(self.record.with_extension("lock"))?;
        match if shared {
            f.try_lock_shared()
        } else {
            f.try_lock()
        } {
            Ok(()) => Ok(Some(f)),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(fs::TryLockError::Error(e)) => Err(e.into()),
        }
    }
    // Shared by plaintext Dovecot users from mail_user creation to deinit.
    // Use a distinct lock so ordinary authentication and LMTP still work.
    fn exclude_sessions(&self) -> Result<File> {
        let file = File::options()
            .create(true)
            .append(true)
            .open(self.record.with_extension("sessions"))?;
        file.try_lock().context("mailbox has active sessions")?;
        Ok(file)
    }
    fn load(&self) -> Result<Option<Record>> {
        let sealed = self.home.join("sealed");
        ensure!(
            !sealed.join("commit").try_exists()?,
            "interrupted publication"
        );
        if self.record.try_exists()? {
            ensure!(
                sealed.join("mail").is_dir() && !self.home.join("mail").try_exists()?,
                "inconsistent cutover"
            );
            return Ok(Some(serde_json::from_slice(&fs::read(&self.record)?)?));
        }
        ensure!(
            !sealed.try_exists()? && !self.home.join("mail.plain").try_exists()?,
            "missing record"
        );
        Ok(None)
    }
    fn publish(&self, data: &Record) -> Result<()> {
        let src = self.home.join("mail");
        let dest = self.home.join("sealed");
        if src.try_exists()? {
            ensure!(
                !self.home.join("mail.plain").try_exists()?,
                "original already present"
            );
            fs::rename(src, self.home.join("mail.plain"))?;
        }
        File::open(&self.home)?.sync_all()?;
        save(&self.record, data)?;
        fs::remove_file(dest.join("commit"))?;
        File::open(dest)?.sync_all()?;
        Ok(())
    }
    fn progress(&self, stage: &str, done: u64, total: u64) -> Result<()> {
        save(
            &self.record.with_extension("progress"),
            &serde_json::json!({"stage":stage,"done":done,"total":total}),
        )
    }
}

fn request(cfg: &Config, conn: &mut UnixStream) -> Result<()> {
    let mut buf = Zeroizing::new(String::new());
    BufReader::new(&*conn).take(8192).read_line(&mut buf)?;
    let mut req = buf
        .strip_suffix('\n')
        .context("truncated request")?
        .split(' ');
    let user = req.next().context("user")?;
    let protocol = req.next().context("protocol")?;
    let hex = req.next().context("password")?;
    ensure!(
        req.next().is_none() && hex.len() % 2 == 0 && hex.is_ascii(),
        "invalid request"
    );
    let Some(a) = Account::find(cfg, user)? else {
        return Ok(writeln!(conn, "unknown ")?);
    };
    let password: Secret = Zeroizing::new(
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
            .collect::<Result<Vec<_>, _>>()?,
    );
    let Some(mut account_lock) = a.lock(a.record.try_exists()?)? else {
        return Ok(writeln!(conn, "busy ")?);
    };
    let mut data = a.load()?;
    // Never accept the bootstrap verifier for a bound record. Re-read
    // under the account lock on the second request in case of a race.
    if protocol.starts_with('?') && data.as_ref().is_none_or(Record::pending) {
        return Ok(writeln!(conn, "bootstrap ")?);
    }
    let lookup = protocol == "lookup";
    if !lookup && data.as_ref().is_some_and(Record::pending) {
        // Only the root-owned auth socket may assert a verified passdb
        // password. Lookups, including LMTP and local replica writes, only
        // get the public key. Never bind on a failed password check.
        if !protocol.starts_with('1') || password.is_empty() {
            return Ok(writeln!(conn, "bad ")?);
        }
        drop(account_lock);
        let Some(exclusive) = a.lock(false)? else {
            return Ok(writeln!(conn, "busy ")?);
        };
        account_lock = exclusive;
        let mut current = a.load()?.context("missing enrollment")?;
        // A concurrent login or recovery may already have completed.
        if current.pending() {
            let backup = File::open(&cfg.state)?;
            backup.try_lock()?;
            current.bind(a.user, &password)?;
            a.revoke_ticket()?;
            save(&a.record, &current)?;
        }
        data = Some(current);
    }
    let _lock = account_lock;
    let login = matches!(
        protocol,
        "?imap" | "?pop3" | "1imap" | "0imap" | "1pop3" | "0pop3"
    );
    let mut fields = Zeroizing::new(format!(
        "home={} uid={} gid={}",
        a.home.display(),
        a.uid,
        unsafe { libc::getegid() }
    ));
    if let Some(quota) = &a.opts.quota {
        ensure!(
            quota.bytes().all(|b| b.is_ascii_alphanumeric()),
            "invalid quota"
        );
        fields.push_str(" quota/user/storage_size=");
        fields.push_str(quota);
    }
    if let Some(data) = data {
        // The stream plugin encrypts messages. IMAP ENVELOPE and PREVIEW
        // otherwise persist plaintext in a separate adaptive index cache.
        fields.push_str(" mail_never_cache_fields=*");
        fields.push_str(&format!(" mail_path={}/sealed/mail mail_plugins/mail_crypt=yes crypt_global_public_key_file=inline:{}",a.home.display(),data.public));
        if !lookup {
            let Some(key) = data.unlock(a.user, &password, false)? else {
                return Ok(writeln!(conn, "bad ")?);
            };
            if !login {
                return Ok(writeln!(conn, "ok ")?);
            }
            fields.push_str(" crypt_global_private_key=personal crypt_global_private_key/personal/crypt_private_key_file=inline:");
            fields.push_str(&Zeroizing::new(encode_block(&Zeroizing::new(
                key.private_key_to_pem_pkcs8()?,
            ))));
        }
    } else if !lookup {
        if !protocol.starts_with('1') || password.is_empty() {
            return Ok(writeln!(conn, "bad ")?);
        }
        if !login {
            return Ok(writeln!(conn, "ok ")?);
        }
        if !a.opts.enroll {
            return Ok(writeln!(conn, "ok {}", &*fields)?);
        }
        let _sessions = a.exclude_sessions()?;
        // A second migration or a backup must not disturb existing tickets.
        let backup = File::open(&cfg.state)?;
        backup.try_lock()?;
        a.revoke_ticket()?;
        a.progress("preparing", 0, 0)?;
        let (record, key) = Record::generate(a.user, &password)?;
        a.issue(&record)?;
        // The login failure can reach Roundcube immediately. Publish the
        // verifier before replying, even when scrypt runs on a busy host.
        writeln!(conn, "migrate ")?;
        let result = maildir::migrate(&a, record, &key);
        let _ = a.finish();
        if result.is_err() {
            let _ = a.progress("paused", 0, 0);
            eprintln!("Migration paused. Inspect the mailbox before retrying.");
        } else {
            a.progress("complete", 0, 0)?;
        }
        return Ok(());
    }
    writeln!(conn, "ok {}", &*fields)?;
    Ok(())
}

fn main() -> Result<()> {
    unsafe {
        libc::umask(0o077);
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        ensure!(
            libc::setrlimit(libc::RLIMIT_CORE, &limit) == 0,
            "cannot disable core dumps"
        );
    }
    let args: Vec<_> = std::env::args().collect();
    ensure!(args.len() >= 3, "missing configuration or command");
    if args[1] == "--offline-export" {
        return offline::export(Path::new(&args[2]), &args[3..]);
    }
    let cfg = serde_json::from_slice(&fs::read(&args[1])?)?;
    match args[2].as_str() {
        "serve" | "watch" | "password" => {
            // The socket unit passes a connected stream on standard input.
            let mut conn = unsafe { UnixStream::from_raw_fd(0) };
            conn.set_read_timeout(Some(Duration::from_secs(5)))?;
            conn.set_write_timeout(Some(Duration::from_secs(5)))?;
            if args[2] == "password" {
                // The supervisor only receives a canonical account on stdout.
                // It disconnects existing mail sessions before acknowledging.
                match password::change(&cfg, &mut conn) {
                    Ok(Some(user)) => println!("{user}"),
                    Ok(None) => (),
                    Err(_) => writeln!(conn, "unavailable")?,
                }
            } else if args[2] == "watch" {
                if watch::serve(&cfg, &mut conn).is_err() {
                    let _ = writeln!(conn, "{{}}");
                }
            } else if request(&cfg, &mut conn).is_err() {
                let _ = writeln!(conn, "unavailable ");
                eprintln!("Mailbox temporarily unavailable");
            }
            Ok(())
        }
        action if args.len() == 4 => admin::manage(&Account::new(&cfg, &args[3])?, action),
        _ => bail!("expected a mailbox address"),
    }
}
