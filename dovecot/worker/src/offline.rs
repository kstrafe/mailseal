// Read an immutable backup. Never load live configuration or contact Dovecot.
use crate::{
    admin::prompt,
    keys::{Key, Record},
    maildir::transform,
};
use anyhow::{Context, Result, ensure};
use std::{
    ffi::CString,
    fs::{self, File},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

fn open(path: &Path) -> Result<File> {
    ensure!(
        path.symlink_metadata()?.is_file(),
        "expected a regular file"
    );
    Ok(File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?)
}

fn folder(program: &Path, key: &Key, src: &Path, dst: &Path, depth: usize) -> Result<u64> {
    ensure!(depth < 128, "excessive folder nesting");
    let mut count = 0;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        ensure!(kind.is_file() || kind.is_dir(), "unexpected backup entry");
        let name = entry.file_name();
        if name == "tmp" {
            ensure!(kind.is_dir(), "invalid Maildir tmp");
            continue;
        }
        if name == "cur" || name == "new" {
            ensure!(kind.is_dir(), "invalid Maildir folder");
            let dest = dst.join(&name);
            fs::create_dir(&dest)?;
            for message in fs::read_dir(entry.path())? {
                let message = message?;
                let input = open(&message.path())?;
                transform(program, key, &input, &dest.join(message.file_name()), true)
                    .context("message recovery failed")?;
                count += 1;
            }
            File::open(dest)?.sync_all()?;
        } else if kind.is_dir() {
            let dest = dst.join(&name);
            fs::create_dir(&dest)?;
            count += folder(program, key, &entry.path(), &dest, depth + 1)?;
        }
    }
    if depth == 0 || dst.join("cur").exists() || dst.join("new").exists() {
        ensure!(
            dst.join("cur").is_dir() && dst.join("new").is_dir(),
            "incomplete Maildir"
        );
        fs::create_dir(dst.join("tmp"))?;
    }
    File::open(dst)?.sync_all()?;
    Ok(count)
}

pub fn export(program: &Path, args: &[String]) -> Result<()> {
    const USAGE: &str =
        "usage: mailseal-export password|recovery ADDRESS KEY.json SEALED_MAILDIR NEW_DIRECTORY";
    let [mode, user, record, src, dst] = args else {
        anyhow::bail!(USAGE)
    };
    ensure!(matches!(mode.as_str(), "password" | "recovery"), USAGE);
    let recovery = mode == "recovery";
    let record = open(Path::new(record))?;
    ensure!(
        record.metadata()?.len() <= 65536,
        "unexpected key record size"
    );
    let data: Record = serde_json::from_reader(record)?;
    let src = Path::new(src);
    ensure!(
        src.symlink_metadata()?.is_dir(),
        "expected a backup directory"
    );
    let src = src.canonicalize()?;
    let dst = std::path::absolute(dst)?;
    let parent = dst
        .parent()
        .context("invalid destination")?
        .canonicalize()?;
    ensure!(
        !parent.starts_with(&src) && !dst.try_exists()?,
        "choose a new destination outside the backup"
    );
    let secret = prompt(if recovery {
        "Recovery key"
    } else {
        "Mailbox password"
    })?;
    let key = data
        .unlock(user, secret.as_bytes(), recovery)?
        .context("could not unlock key")?;
    drop(secret);
    let mut nonce = [0u8; 16];
    openssl::rand::rand_bytes(&mut nonce)?;
    let stage = parent.join(format!(
        ".mailseal-export-{:032x}",
        u128::from_be_bytes(nonce)
    ));
    fs::create_dir(&stage)?;
    let result = (|| -> Result<u64> {
        let count = folder(program, &key, &src, &stage, 0)?;
        let from = CString::new(stage.as_os_str().as_encoded_bytes())?;
        let to = CString::new(dst.as_os_str().as_encoded_bytes())?;
        // SAFETY: both C strings live through the call. Never replace a racing destination.
        if unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                from.as_ptr(),
                libc::AT_FDCWD,
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(count)
    })();
    if result.is_err() {
        fs::remove_dir_all(&stage).context("remove private plaintext staging folder manually")?;
    }
    let count = result?;
    File::open(parent)?.sync_all()?;
    println!("Exported {count} plaintext messages");
    Ok(())
}
