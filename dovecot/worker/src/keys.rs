//! Compatibility with the existing Python enrollment format. Password bytes
//! are used verbatim. The canonical mailbox address is authenticated as AAD.
use anyhow::{Result, ensure};
use openssl::{
    base64::{decode_block, encode_block},
    ec::{EcGroup, EcKey},
    nid::Nid,
    pkcs5::scrypt,
    pkey::{PKey, Private},
    rand::rand_bytes,
    symm::{Cipher, decrypt_aead, encrypt_aead},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub type Key = PKey<Private>;
pub type Secret = Zeroizing<Vec<u8>>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub public: String,
    pub login: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery: Option<String>,
}

fn derive(password: &[u8], salt: &[u8]) -> Result<Secret> {
    let mut key = Zeroizing::new(vec![0; 32]);
    scrypt(password, salt, 1 << 16, 8, 1, 128 << 20, &mut key)?;
    Ok(key)
}

pub fn wrap(user: &str, key: &Key, password: &[u8]) -> Result<String> {
    ensure!(!password.is_empty(), "missing password");
    let mut blob = vec![0; 28];
    rand_bytes(&mut blob)?;
    let derived = derive(password, &blob[..16])?;
    let mut tag = [0; 16];
    let pem = Zeroizing::new(key.private_key_to_pem_pkcs8()?);
    let ciphertext = encrypt_aead(
        Cipher::aes_256_gcm(),
        &derived,
        Some(&blob[16..]),
        user.as_bytes(),
        &pem,
        &mut tag,
    )?;
    blob.extend(ciphertext);
    blob.extend(tag);
    Ok(encode_block(&blob))
}

// The temporary unlock secret lives alongside its authenticated wrapper.
// Both disappear from the live record in the same atomic rename. Anyone
// who can read a pending record (including a snapshot) can unlock its key.
const PENDING: &str = "prelogin-v1:";

impl Record {
    pub fn pre_enroll(user: &str) -> Result<(Self, Key)> {
        let mut temporary = Zeroizing::new([0u8; 32]);
        rand_bytes(&mut *temporary)?;
        let (mut record, key) = Self::generate(user, &*temporary)?;
        let secret = Zeroizing::new(encode_block(&*temporary));
        record.login = format!("{PENDING}{}:{}", secret.as_str(), record.login);
        Ok((record, key))
    }

    pub fn pending(&self) -> bool {
        self.login.starts_with(PENDING)
    }

    pub fn pending_key(&self, user: &str) -> Result<Key> {
        let (secret, wrapper) = self
            .login
            .strip_prefix(PENDING)
            .and_then(|s| s.split_once(':'))
            .ok_or_else(|| anyhow::anyhow!("invalid pending record"))?;
        let secret = Zeroizing::new(decode_block(secret)?);
        ensure!(secret.len() == 32, "invalid temporary unlock secret");
        let initial = Self {
            public: self.public.clone(),
            login: wrapper.into(),
            recovery: None,
        };
        initial
            .unlock(user, &secret, false)?
            .ok_or_else(|| anyhow::anyhow!("invalid pending key"))
    }

    pub fn bind(&mut self, user: &str, password: &[u8]) -> Result<()> {
        let key = self.pending_key(user)?;
        let login = wrap(user, &key, password)?;
        zeroize::Zeroize::zeroize(&mut self.login);
        self.login = login;
        ensure!(
            self.unlock(user, password, false)?.is_some(),
            "binding verification failed"
        );
        Ok(())
    }

    pub fn rewrap(&mut self, user: &str, key: &Key, password: &[u8]) -> Result<()> {
        self.login = wrap(user, key, password)?;
        ensure!(
            self.unlock(user, password, false)?.is_some(),
            "password verification failed"
        );
        Ok(())
    }

    pub fn generate(user: &str, password: &[u8]) -> Result<(Self, Key)> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
        let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
        let data = Self {
            public: encode_block(&key.public_key_to_pem()?),
            login: wrap(user, &key, password)?,
            recovery: None,
        };
        ensure!(
            data.unlock(user, password, false)?.is_some(),
            "key verification failed"
        );
        Ok((data, key))
    }

    pub fn unlock(&self, user: &str, password: &[u8], recovery: bool) -> Result<Option<Key>> {
        if !recovery && self.pending() {
            return Ok(None);
        }
        let encoded = if recovery {
            self.recovery
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("missing recovery key"))?
        } else {
            &self.login
        };
        let blob = decode_block(encoded)?;
        ensure!((45..=4096).contains(&blob.len()), "invalid wrapper");
        let derived = derive(password, &blob[..16])?;
        let (data, tag) = blob.split_at(blob.len() - 16);
        let Ok(pem) = decrypt_aead(
            Cipher::aes_256_gcm(),
            &derived,
            Some(&data[16..28]),
            user.as_bytes(),
            &data[28..],
            tag,
        ) else {
            return Ok(None);
        };
        let key = PKey::private_key_from_pem(&Zeroizing::new(pem))?;
        ensure!(
            encode_block(&key.public_key_to_pem()?) == self.public,
            "key mismatch"
        );
        Ok(Some(key))
    }

    pub fn recovery_secret(&mut self, user: &str, key: &Key) -> Result<Zeroizing<String>> {
        let mut raw = Zeroizing::new([0; 32]);
        rand_bytes(&mut *raw)?;
        let mut code = Zeroizing::new(encode_block(&*raw));
        code.pop();
        // Convert standard base64 to unpadded base64url without temporary copies.
        let mut bytes = Zeroizing::new(code.as_bytes().to_vec());
        for b in bytes.iter_mut() {
            *b = match *b {
                b'+' => b'-',
                b'/' => b'_',
                x => x,
            };
        }
        code.clear();
        code.push_str(std::str::from_utf8(&bytes)?);
        self.recovery = Some(wrap(user, key, code.as_bytes())?);
        ensure!(
            self.unlock(user, code.as_bytes(), true)?.is_some(),
            "recovery verification failed"
        );
        Ok(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binding_preserves_identity_and_recovery() -> Result<()> {
        let user = "alice@test";
        let (mut record, key) = Record::pre_enroll(user)?;
        let recovery = record.recovery_secret(user, &key)?;
        let original = record.public.clone();
        assert!(record.pending_key("bob@test").is_err());
        assert!(record.unlock(user, b"pw", false)?.is_none());
        record.bind(user, b"pw")?;
        assert!(!record.pending());
        assert_eq!(record.public, original);
        assert!(record.unlock(user, recovery.as_bytes(), true)?.is_some());
        assert!(record.unlock(user, b"pw", false)?.is_some());
        assert!(record.unlock(user, b"other", false)?.is_none());
        assert!(record.bind(user, b"other").is_err());
        Ok(())
    }

    #[test]
    fn wrong_password_or_user_cannot_open_wrapper() -> Result<()> {
        let (record, _) = Record::generate("a@test", b"secret")?;
        assert!(record.unlock("a@test", b"wrong", false)?.is_none());
        assert!(record.unlock("b@test", b"secret", false)?.is_none());
        Ok(())
    }
}
