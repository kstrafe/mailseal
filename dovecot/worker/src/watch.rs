//! A separate read-only socket for Roundcube. It cannot submit a verified
//! login or request crypt fields. Tickets live in the worker's private tmpfs.
use super::*;
use openssl::{memcmp, rand::rand_bytes};

#[derive(Serialize, Deserialize)]
struct Ticket {
    token: String,
    pending: Option<Record>,
}

impl Account<'_> {
    fn ticket_path(&self) -> PathBuf {
        self.cfg.runtime.join(self.user)
    }
    pub fn revoke_ticket(&self) -> Result<()> {
        match fs::remove_file(self.ticket_path()) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
    // Only verified copy progress extends a long migration. Browser polling
    // must never renew an idle ticket.
    pub fn heartbeat(&self) -> Result<()> {
        File::open(self.ticket_path())?.set_modified(std::time::SystemTime::now())?;
        Ok(())
    }
    pub fn issue(&self, data: &Record) -> Result<()> {
        let mut bytes = [0; 32];
        rand_bytes(&mut bytes)?;
        // This is the existing encrypted login wrapper, never a plaintext key.
        save(
            &self.ticket_path(),
            &serde_json::json!({"token":encode_block(&bytes),"pending":data}),
        )
    }
    pub fn finish(&self) -> Result<()> {
        let mut ticket: Ticket = serde_json::from_slice(&fs::read(self.ticket_path())?)?;
        ticket.pending = None;
        save(&self.ticket_path(), &ticket)
    }
}

pub fn serve(cfg: &Config, conn: &mut UnixStream) -> Result<()> {
    let mut input = Zeroizing::new(String::new());
    BufReader::new(&*conn).take(8192).read_line(&mut input)?;
    ensure!(input.ends_with('\n'), "incomplete");
    let mut fields: HashMap<String, String> = serde_json::from_str(&input)?;
    let password = fields.remove("password").map(Zeroizing::new);
    let a = Account::new(cfg, fields.get("user").context("missing user")?)?;
    // Keep the shared lock across verification when the worker is idle.
    // Otherwise a password change can race the read of the wrapped key.
    // The watch service has a read-only mount of state. Only the migration
    // worker creates the lock, before it issues the first ticket.
    let lock = File::open(a.record.with_extension("lock"))?;
    let active = match lock.try_lock_shared() {
        Ok(()) => false,
        Err(fs::TryLockError::WouldBlock) => true,
        Err(fs::TryLockError::Error(e)) => return Err(e.into()),
    };
    let path = a.ticket_path();
    let file = File::open(path)?;
    ensure!(
        file.metadata()?.modified()?.elapsed()? < Duration::from_secs(1800),
        "expired"
    );
    let ticket: Ticket = serde_json::from_reader(file)?;
    let snapshot: serde_json::Value =
        serde_json::from_slice(&fs::read(a.record.with_extension("progress"))?)?;
    if let Some(password) = password {
        let data = if active { ticket.pending } else { a.load()? };
        ensure!(
            data.context("no migration")?
                .unlock(a.user, password.as_bytes(), false)?
                .is_some(),
            "denied"
        );
        writeln!(conn, "{}", serde_json::json!({"ticket":ticket.token}))?;
    } else {
        let token = fields.get("ticket").context("missing ticket")?;
        ensure!(
            token.len() == ticket.token.len()
                && memcmp::eq(token.as_bytes(), ticket.token.as_bytes()),
            "denied"
        );
        let result = if !active {
            match a.load() {
                Ok(Some(record)) => serde_json::json!({
                    "stage":"complete", "recovery_notice":record.recovery.is_some()
                }),
                _ => serde_json::json!({"stage":"paused"}),
            }
        } else if snapshot["stage"] == "complete" {
            // The final lock release makes the published record authoritative.
            serde_json::json!({"stage":"switching"})
        } else {
            snapshot
        };
        writeln!(conn, "{result}")?;
    }
    Ok(())
}
