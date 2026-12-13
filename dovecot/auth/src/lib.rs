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
        if !option_env!("MAILSEAL_USERS")
            .unwrap_or("")
            .split_ascii_whitespace()
            .any(|u| u == user)
        {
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
            let hash = CString::new(stored).ok()?;
            let verified = unsafe { verify(req, pass, hash.as_ptr()) };
            if verified < 0 {
                return None;
            }
            query(user, &format!("{verified}{protocol}"), password).ok()?
        };
        let (status, fields) = reply.strip_suffix('\n')?.split_once(' ')?;
        match status {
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
