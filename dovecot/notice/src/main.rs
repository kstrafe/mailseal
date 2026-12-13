//! Render directly to an anonymous file descriptor supplied by the worker.
//! Only the worker handles private keys. No SMTP, recipient lookup or spool.
use std::io::{self, Read, Write};

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid enrollment notice")
}

fn render(
    mut out: impl Write,
    recipient: &str,
    date: &str,
    id: &str,
    key: &[u8],
) -> io::Result<()> {
    let (local, domain) = recipient.split_once('@').ok_or_else(invalid)?;
    let atom = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
    if recipient.len() > 254
        || local.is_empty()
        || local.len() > 64
        || !local.bytes().all(|b| atom(b) || b"._+".contains(&b))
        || domain
            .split('.')
            .any(|s| s.is_empty() || !s.bytes().all(atom))
        || date.is_empty()
        || date.len() > 64
        || !date.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
        || id.len() != 32
        || !id.bytes().all(|b| b.is_ascii_hexdigit())
        || key.len() != 43
        || !key.iter().all(|&b| atom(b) || b == b'_')
    {
        return Err(invalid());
    }

    write!(out, "From: Mailbox Security <postmaster@{domain}>\r\n")?;
    write!(
        out,
        "To: {recipient}\r\nDate: {date}\r\nMessage-ID: <{id}@{domain}>\r\n"
    )?;
    out.write_all(b"Subject: Your mailbox is encrypted - save your recovery key\r\n")?;
    out.write_all(b"Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\n")?;
    out.write_all(b"Content-Type: text/plain; charset=us-ascii\r\n\r\n")?;
    for line in include_str!("../body.txt").lines() {
        if line == "{key}" {
            out.write_all(key)?;
        } else {
            out.write_all(line.as_bytes())?;
        }
        out.write_all(b"\r\n")?;
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let recipient = args.next().ok_or_else(invalid)?;
    let date = args.next().ok_or_else(invalid)?;
    let id = args.next().ok_or_else(invalid)?;
    if args.next().is_some() || std::io::IsTerminal::is_terminal(&io::stdout()) {
        return Err(invalid());
    }
    let mut key = [0; 43];
    let mut input = io::stdin().lock();
    input.read_exact(&mut key)?;
    if input.read(&mut [0])? != 0 {
        return Err(invalid());
    }
    let mut out = io::stdout().lock();
    render(&mut out, &recipient, &date, &id, &key)?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_header_injection_and_malformed_keys_before_output() {
        let mut out = Vec::new();
        let id = "a".repeat(32);
        let key = [b'a'; 43];
        for user in [
            "a@example.test\r\nBcc: other",
            "alice",
            "a@@example.test",
            "@",
        ] {
            assert!(render(&mut out, user, "date", &id, &key).is_err());
        }
        assert!(render(&mut out, "a@example.test", "date\r\n", &id, &key).is_err());
        assert!(render(&mut out, "a@example.test", "date", &id, &[0; 43]).is_err());
        assert!(out.is_empty());
    }
}
