use super::*;
use std::io::IsTerminal;

struct Echo(libc::termios);
impl Drop for Echo {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &self.0);
        }
    }
}
pub(crate) fn prompt(label: &str) -> Result<Zeroizing<String>> {
    let mut settings = std::mem::MaybeUninit::uninit();
    ensure!(
        unsafe { libc::tcgetattr(0, settings.as_mut_ptr()) } == 0,
        "terminal required"
    );
    let mut flags = unsafe { settings.assume_init() };
    let _restore = Echo(flags);
    flags.c_lflag &= !libc::ECHO;
    ensure!(
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &flags) } == 0,
        "terminal error"
    );
    eprint!("{label}: ");
    let mut value = Zeroizing::new(String::new());
    std::io::stdin().read_line(&mut value)?;
    eprintln!();
    ensure!(
        value.pop() == Some('\n') && !value.is_empty(),
        "missing input"
    );
    Ok(value)
}

fn busy() -> ! {
    eprintln!("Mailbox or backup busy, retry shortly");
    std::process::exit(75)
}
pub fn manage(a: &Account, action: &str) -> Result<()> {
    let _lock = a.lock(action == "status")?.unwrap_or_else(|| busy());
    if action == "preflight" {
        return maildir::preflight(a);
    }
    if action == "status" {
        if a.home.join("sealed/commit").try_exists()? {
            println!("{} interrupted cutover, inspect before resume", a.user);
            return Ok(());
        }
        let data = a.load()?;
        println!(
            "{} {} {} {}",
            a.user,
            if data.as_ref().is_some_and(Record::pending) {
                "encrypted (temporary unlock until first verified login)"
            } else if data.is_some() {
                "encrypted"
            } else {
                "pending"
            },
            if data.and_then(|v| v.recovery).is_some() {
                "recovery enabled"
            } else {
                ""
            },
            if a.home.join("mail.plain").exists() {
                "plaintext retained"
            } else {
                ""
            }
        );
        return Ok(());
    }
    if action == "pre-enroll" {
        ensure!(a.opts.enroll, "enrollment is disabled");
        ensure!(a.load()?.is_none(), "already enrolled");
        let _sessions = a.exclude_sessions()?;
        let backup = File::open(&a.cfg.state)?;
        backup.try_lock().unwrap_or_else(|_| busy());
        a.revoke_ticket()?;
        a.progress("preparing", 0, 0)?;
        let (record, key) = Record::pre_enroll(a.user)?;
        if let Err(e) = maildir::migrate(a, record, &key) {
            let _ = a.progress("paused", 0, 0);
            return Err(e);
        }
        return a.progress("complete", 0, 0);
    }
    ensure!(
        std::io::stdin().is_terminal() && std::io::stderr().is_terminal(),
        "interactive terminal required"
    );
    let backup = File::open(&a.cfg.state)?;
    if backup.try_lock().is_err() {
        busy()
    }
    if action == "resume" {
        let _sessions = a.exclude_sessions()?;
        let data: Record = serde_json::from_slice(&fs::read(a.home.join("sealed/commit"))?)?;
        ensure!(
            a.home.join("sealed/mail").is_dir(),
            "missing sealed mailbox"
        );
        if data.pending() {
            data.pending_key(a.user)?;
            ensure!(
                prompt("Type the pending mailbox address to resume")?.as_str() == a.user,
                "unchanged"
            );
        } else {
            ensure!(
                data.unlock(a.user, prompt("Enrollment password")?.as_bytes(), false)?
                    .is_some(),
                "incorrect password"
            );
        }
        if a.record.try_exists()? {
            let current: Record = serde_json::from_slice(&fs::read(&a.record)?)?;
            ensure!(
                serde_json::to_vec(&data)? == serde_json::to_vec(&current)?,
                "conflicting records"
            );
        }
        maildir::check_resume(a)?;
        a.publish(&data)?;
        return a.progress("complete", 0, 0);
    }
    let mut data = a.load()?.context("not enrolled")?;
    let recover = action == "recover";
    let pass = prompt(if recover {
        "Offline recovery secret"
    } else {
        "Current password"
    })?;
    let key = data
        .unlock(a.user, pass.as_bytes(), recover)?
        .context("incorrect credential")?;
    match action {
        "passwd" | "recover" => {
            let new = prompt("New password")?;
            ensure!(
                new.chars().count() >= 16 && new == prompt("Repeat new password")?,
                "use matching passwords of at least 16 characters"
            );
            data.login = keys::wrap(a.user, &key, new.as_bytes())?;
            ensure!(
                data.unlock(a.user, new.as_bytes(), false)?.is_some(),
                "password verification failed"
            );
            if recover {
                data.recovery = None;
            }
        }
        "recovery-key" => {
            let secret = data.recovery_secret(a.user, &key)?;
            eprintln!("Store this recovery secret offline: {}", &*secret);
            ensure!(prompt("Repeat secret to activate")? == secret, "unchanged");
        }
        "finalize" => {
            let recovery = prompt("Offline recovery secret")?;
            ensure!(
                data.unlock(a.user, recovery.as_bytes(), true)?.is_some(),
                "invalid recovery key"
            );
            ensure!(
                prompt("Type the mailbox address to remove the plaintext copy")?.as_str() == a.user,
                "unchanged"
            );
            fs::remove_dir_all(a.home.join("mail.plain"))?;
            return Ok(File::open(&a.home)?.sync_all()?);
        }
        _ => bail!("unknown command"),
    }
    a.revoke_ticket()?;
    save(&a.record, &data)
}
