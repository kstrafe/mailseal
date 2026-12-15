//! Dedicated socket for changing an already bound local mailbox. No lookup,
//! enrollment, reset, key export or caller-asserted authentication here.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    user: String,
    current: String,
    new: String,
    #[serde(default)]
    check_only: bool,
}

impl Drop for Change {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.current.zeroize();
        self.new.zeroize();
    }
}

// Only for new credentials. Do not apply this on login or key unlock.
// zxcvbn includes a local dictionary of common passwords. Also block whole
// well-known passphrases that can otherwise score highly as separate words.
pub fn strong(user: &str, new: &str) -> bool {
    if new.len() > 256 || new.chars().count() < 16 || new.chars().any(char::is_control) {
        return false;
    }
    let compact = Zeroizing::new(
        new.chars()
            .filter(|c| c.is_alphanumeric())
            .collect::<String>(),
    );
    if include_str!("../../../roundcube/mailseal_password/blocked.txt")
        .lines()
        .any(|phrase| compact.eq_ignore_ascii_case(phrase))
    {
        return false;
    }
    let (name, domain) = user.split_once('@').unwrap_or((user, ""));
    let site = domain.split('.').next().unwrap_or("");
    let estimate = zxcvbn::zxcvbn(
        new,
        &[user, name, domain, site, "roundcube", "webmail", "mailseal"],
    );
    estimate.score() >= zxcvbn::Score::Three
}

pub fn change(cfg: &Config, conn: &mut UnixStream) -> Result<Option<String>> {
    let mut input = Zeroizing::new(String::new());
    BufReader::new(&*conn).take(8192).read_line(&mut input)?;
    ensure!(input.ends_with('\n'), "incomplete request");
    let req: Change = serde_json::from_str(&input)?;
    // Roundcube can reject a weak choice before revoking any sessions.
    // This path never reads account state, issues a token or authorizes a change.
    let accepted = strong(&req.user, &req.new);
    if req.check_only {
        ensure!(req.current.is_empty(), "unexpected current password");
        writeln!(conn, "{}", if accepted { "acceptable" } else { "weak" })?;
        return Ok(None);
    }
    ensure!(
        !req.current.is_empty() && req.current != req.new && accepted,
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
    Ok(Some(a.user.to_owned()))
}

#[test]
fn password_policy() {
    let user = "alice@example.test";
    for weak in [
        "short",
        "aaaaaaaaaaaaaaaa",
        "abcdefghijklmnop",
        "qwertyuiopasdfgh",
        "correct horse battery staple",
        "alice@example.test",
        "alicealicealicealice",
        "space canyon orbit rain\n",
        &"ë".repeat(129),
    ] {
        assert!(!strong(user, weak), "{weak}");
    }
    for valid in [
        "ember orchard denim ladder kiwi violin",
        "horizon café olive spindle",
        "aqua buzz vixen cedar world atlas",
    ] {
        assert!(strong(user, valid), "{valid}");
    }
}
