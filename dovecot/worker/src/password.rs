//! Dedicated socket for changing an already bound local mailbox. No lookup,
//! enrollment, reset, key export or caller-asserted authentication here.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    user: String,
    current: String,
    new: String,
}

impl Drop for Change {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.current.zeroize();
        self.new.zeroize();
    }
}

pub fn change(cfg: &Config, conn: &mut UnixStream) -> Result<String> {
    let mut input = Zeroizing::new(String::new());
    BufReader::new(&*conn).take(8192).read_line(&mut input)?;
    ensure!(input.ends_with('\n'), "incomplete request");
    let req: Change = serde_json::from_str(&input)?;
    ensure!(
        !req.current.is_empty()
            && req.current != req.new
            && req.new.chars().count() >= 16
            && req.new.len() <= 256
            && !req.new.chars().any(char::is_control),
        "invalid password"
    );
    let a = Account::new(cfg, &req.user)?;
    let _lock = a.lock(false)?.context("busy")?;
    let backup = File::open(&cfg.state)?;
    backup.try_lock()?;
    let mut data = a.load()?.context("missing record")?;
    let key = data
        .unlock(a.user, req.current.as_bytes(), false)?
        .context("invalid credential")?;
    data.rewrap(a.user, &key, req.new.as_bytes())?;
    a.revoke_ticket()?;
    save(&a.record, &data)?;
    Ok(a.user.to_owned())
}
