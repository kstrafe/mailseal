//! The C shim owns all Dovecot data structures. This code owns the blocking
//! socket exchange in an auth worker. Never let Rust panics cross the ABI.
use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::net::UnixStream,
    time::Duration,
};
use zeroize::Zeroizing;
type Verify = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> c_int;
type Field = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char);
const TEMP: c_int = -1;
const UNKNOWN: c_int = -2;

fn valid_address(user: &str) -> bool {
    user.split_once('@').is_some_and(|(name, domain)| {
        [name, domain].iter().all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_+.-".contains(&c))
        })
    })
}

fn query(user: &str, protocol: &str, password: &[u8]) -> io::Result<Zeroizing<String>> {
    let mut conn =
        UnixStream::connect(option_env!("MAILSEAL_SOCKET").unwrap_or("/run/mailseal.sock"))?;
    let timeout = Some(Duration::from_secs(5));
    conn.set_write_timeout(timeout)?;
    conn.set_read_timeout(timeout)?;
    let mut line = Zeroizing::new(format!("{user} {protocol} ").into_bytes());
    for b in password {
        write!(&mut *line, "{b:02x}")?;
    }
    line.push(b'\n');
    conn.write_all(&line)?;
    let mut reply = Zeroizing::new(String::new());
    BufReader::new(conn).take(16384).read_line(&mut reply)?;
    Ok(reply)
}

/// # Safety
/// All pointers are borrowed from a live Dovecot auth request. The username
/// and protocol are NUL-terminated. A null password means userdb lookup.
/// Callbacks must consume strings synchronously without retaining pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mailseal_auth(
    req: *mut c_void,
    name: *const c_char,
    service: *const c_char,
    pass: *const c_char,
    verify: Verify,
    set: Field,
) -> c_int {
    std::panic::catch_unwind(|| -> Option<c_int> {
        let user = unsafe { CStr::from_ptr(name) }.to_str().ok()?;
        // Membership belongs to the worker. Do not let an untrusted address
        // introduce fields or a second request on the line-based protocol.
        if !valid_address(user) {
            return Some(UNKNOWN);
        }
        let reply = if pass.is_null() {
            query(user, "lookup", b"").ok()?
        } else {
            let protocol = unsafe { CStr::from_ptr(service) }.to_str().ok()?;
            if !protocol
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            {
                return None;
            }
            let password = unsafe { CStr::from_ptr(pass) }.to_bytes();
            let users = Zeroizing::new(
                fs::read_to_string(
                    option_env!("MAILSEAL_PASSWD").unwrap_or("/run/dovecot2/passwd"),
                )
                .ok()?,
            );
            let stored = users.lines().find_map(|line| {
                let mut cols = line.split(':');
                if cols.next() == Some(user) {
                    cols.next()
                } else {
                    None
                }
            })?;
            if stored.is_empty() || stored.starts_with(['!', '*']) {
                return Some(0);
            }
            // Still honor account removal and explicit lock markers. Only the
            // worker knows whether this mailbox needs its initial verifier.
            let reply = query(user, &format!("?{protocol}"), password).ok()?;
            if reply.as_str() == "bootstrap \n" {
                let hash = CString::new(stored).ok()?;
                match unsafe { verify(req, pass, hash.as_ptr()) } {
                    0 => return Some(0),
                    1 => query(user, &format!("1{protocol}"), password).ok()?,
                    _ => return None,
                }
            } else {
                reply
            }
        };
        let (status, fields) = reply.strip_suffix('\n')?.split_once(' ')?;
        match status {
            "unknown" if fields.is_empty() => Some(UNKNOWN),
            "bad" => Some(0),
            "ok" => {
                for field in fields.split_ascii_whitespace() {
                    let (name, value) = field.split_once('=')?;
                    let name = CString::new(name).ok()?;
                    let value = CString::new(value).ok()?;
                    unsafe { set(req, name.as_ptr(), value.as_ptr()) };
                }
                Some(1)
            }
            _ => None,
        }
    })
    .ok()
    .flatten()
    .unwrap_or(TEMP)
}
