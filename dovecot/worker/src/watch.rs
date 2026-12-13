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
    let fields: HashMap<String, String> = serde_json::from_str(&input)?;
    let a = Account::new(cfg, fields.get("user").context("missing user")?)?;
    let path = a.ticket_path();
    let file = File::open(path)?;
    ensure!(
        file.metadata()?.modified()?.elapsed()? < Duration::from_secs(1800),
        "expired"
    );
    let ticket: Ticket = serde_json::from_reader(file)?;
    let snapshot: serde_json::Value =
        serde_json::from_slice(&fs::read(a.record.with_extension("progress"))?)?;
    let active = a.lock(true)?.is_none();
    let ready = !active && a.load().is_ok_and(|data| data.is_some());
    if let Some(password) = fields.get("password") {
        let data = if ready {
            a.load()?
        } else if active {
            ticket.pending
        } else {
            None
        };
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
            serde_json::json!({"stage":if ready{"complete"}else{"paused"}})
        } else {
            snapshot
        };
        writeln!(conn, "{result}")?;
    }
    Ok(())
}
