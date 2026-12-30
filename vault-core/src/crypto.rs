use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use zeroize::Zeroize;

use crate::error::{CoreError, Result};

pub const MAGIC: &[u8; 4] = b"FVLT";
pub const FORMAT_VERSION: u32 = 1;
pub const SALT_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const CHUNK_PLAIN_LEN: usize = 64 * 1024;
pub const DEFAULT_ARGON_M_KIB: u32 = 65536;
pub const DEFAULT_ARGON_T: u32 = 3;
pub const DEFAULT_ARGON_P: u32 = 1;
pub const HEADER_LEN: usize = 4 + 4 + SALT_LEN + 4 + 4 + 4 + 8;

#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_kib: DEFAULT_ARGON_M_KIB,
            t: DEFAULT_ARGON_T,
            p: DEFAULT_ARGON_P,
        }
    }
}

pub struct MasterKey([u8; 32]);

impl MasterKey {
    pub fn derive(passphrase: &str, salt: &[u8; SALT_LEN], kdf: &KdfParams) -> Result<Self> {
        let params = Params::new(kdf.m_kib, kdf.t, kdf.p, Some(32))
            .map_err(|e| CoreError::Crypto(format!("argon2 params: {e}")))?;
        let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = [0u8; 32];
        a2.hash_password_into(passphrase.as_bytes(), salt, &mut out)
            .map_err(|e| CoreError::Crypto(format!("argon2 derive: {e}")))?;
        // Best-effort: pin master key memory so it is never swapped to disk.
        // Failure (e.g. low RLIMIT_MEMLOCK) is non-fatal.
        let rc = unsafe { libc::mlock(out.as_ptr().cast(), out.len()) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            tracing::warn!("mlock on master key failed: {err}, continuing");
        }
        tracing::debug!(
            "master key derived (m={}KiB t={} p={})",
            kdf.m_kib,
            kdf.t,
            kdf.p
        );
        Ok(MasterKey(out))
    }

    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Clone, Debug)]
pub struct VaultHeader {
    pub version: u32,
    pub salt: [u8; SALT_LEN],
    pub kdf: KdfParams,
    pub vault_version: u64,
}

impl VaultHeader {
    pub fn new() -> Self {
        let mut salt = [0u8; SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        Self {
            version: FORMAT_VERSION,
            salt,
            kdf: KdfParams::default(),
            vault_version: 1,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.kdf.m_kib.to_be_bytes());
        out.extend_from_slice(&self.kdf.t.to_be_bytes());
        out.extend_from_slice(&self.kdf.p.to_be_bytes());
        out.extend_from_slice(&self.vault_version.to_be_bytes());
        out
    }
}

impl Default for VaultHeader {
    fn default() -> Self {
        Self::new()
    }
}

pub fn parse_header(data: &[u8]) -> Result<VaultHeader> {
    if data.len() < HEADER_LEN {
        return Err(CoreError::Format("file too short for header".into()));
    }
    if &data[0..4] != MAGIC {
        return Err(CoreError::Format(
            "bad magic, not a fusion-vault file".into(),
        ));
    }
    let version = u32::from_be_bytes(data[4..8].try_into().unwrap());
    if version != FORMAT_VERSION {
        return Err(CoreError::Format(format!(
            "unsupported format version {version}"
        )));
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&data[8..8 + SALT_LEN]);
    let mut off = 8 + SALT_LEN;
    let m_kib = u32::from_be_bytes(data[off..off + 4].try_into().unwrap());
    off += 4;
    let t = u32::from_be_bytes(data[off..off + 4].try_into().unwrap());
    off += 4;
    let p = u32::from_be_bytes(data[off..off + 4].try_into().unwrap());
    off += 4;
    let vault_version = u64::from_be_bytes(data[off..off + 8].try_into().unwrap());
    Ok(VaultHeader {
        version,
        salt,
        kdf: KdfParams { m_kib, t, p },
        vault_version,
    })
}

fn cipher_for(key: &MasterKey) -> Result<Aes256Gcm> {
    Aes256Gcm::new_from_slice(key.expose())
        .map_err(|e| CoreError::Crypto(format!("cipher init: {e}")))
}

fn aad_for(header: &[u8], chunk_index: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header.len() + 4);
    aad.extend_from_slice(header);
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad
}

pub fn encrypt_vault(header: &VaultHeader, key: &MasterKey, plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = cipher_for(key)?;
    let mut out = header.to_bytes();
    let header_bytes = header.to_bytes();
    for (idx, chunk) in plaintext.chunks(CHUNK_PLAIN_LEN).enumerate() {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let aad = aad_for(&header_bytes, idx as u32);
        let ct = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: chunk,
                    aad: &aad,
                },
            )
            .map_err(|e| CoreError::Crypto(format!("encrypt chunk {idx}: {e}")))?;
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
    }
    tracing::debug!(
        "vault encrypted: {} plain bytes -> {} cipher bytes, vault_version={}",
        plaintext.len(),
        out.len(),
        header.vault_version
    );
    Ok(out)
}

pub fn decrypt_vault(passphrase: &str, data: &[u8]) -> Result<(MasterKey, Vec<u8>)> {
    let header = parse_header(data)?;
    let key = MasterKey::derive(passphrase, &header.salt, &header.kdf)?;
    let cipher = cipher_for(&key)?;
    let body = &data[HEADER_LEN..];
    if body.is_empty() {
        return Err(CoreError::Format("empty vault body".into()));
    }
    let mut plain = Vec::with_capacity(body.len());
    let mut idx: u32 = 0;
    let mut pos = 0usize;
    let header_bytes = header.to_bytes();
    while pos < body.len() {
        if pos + NONCE_LEN > body.len() {
            return Err(CoreError::Format("truncated chunk nonce".into()));
        }
        let nonce = Nonce::from_slice(&body[pos..pos + NONCE_LEN]);
        pos += NONCE_LEN;
        let ct_len = (CHUNK_PLAIN_LEN + 16).min(body.len() - pos);
        let aad = aad_for(&header_bytes, idx);
        let pt = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &body[pos..pos + ct_len],
                    aad: &aad,
                },
            )
            .map_err(|_| {
                CoreError::Crypto("decryption failed: wrong passphrase or corrupted vault".into())
            })?;
        plain.extend_from_slice(&pt);
        pos += ct_len;
        idx += 1;
    }
    tracing::debug!(
        "vault decrypted: {} bytes, vault_version={}",
        plain.len(),
        header.vault_version
    );
    Ok((key, plain))
}

pub fn unlock_master(passphrase: &str, data: &[u8]) -> Result<MasterKey> {
    let header = parse_header(data)?;
    MasterKey::derive(passphrase, &header.salt, &header.kdf)
}

pub fn seal_field(key: &MasterKey, plain: &[u8]) -> Result<Vec<u8>> {
    let cipher = cipher_for(key)?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plain,
                aad: b"fv1-entry",
            },
        )
        .map_err(|e| CoreError::Crypto(format!("seal field: {e}")))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open_field(key: &MasterKey, sealed: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() <= NONCE_LEN {
        return Err(CoreError::Format("sealed field too short".into()));
    }
    let cipher = cipher_for(key)?;
    let nonce = Nonce::from_slice(&sealed[..NONCE_LEN]);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: &sealed[NONCE_LEN..],
                aad: b"fv1-entry",
            },
        )
        .map_err(|_| {
            CoreError::Crypto("field decryption failed: wrong key or corrupted data".into())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_roundtrip() {
        let data = b"hello fusion-vault".repeat(3000);
        let header = VaultHeader::new();
        let key = MasterKey::derive("correct horse", &header.salt, &header.kdf).unwrap();
        let enc = encrypt_vault(&header, &key, &data).unwrap();
        let (key2, plain) = decrypt_vault("correct horse", &enc).unwrap();
        assert_eq!(plain, data);
        assert_eq!(key2.expose(), key.expose());
    }

    #[test]
    fn wrong_passphrase_fails() {
        let header = VaultHeader::new();
        let key = MasterKey::derive("right", &header.salt, &header.kdf).unwrap();
        let enc = encrypt_vault(&header, &key, b"secret").unwrap();
        assert!(decrypt_vault("wrong", &enc).is_err());
    }

    #[test]
    fn tampered_magic_fails() {
        let mut enc = {
            let header = VaultHeader::new();
            let key = MasterKey::derive("p", &header.salt, &header.kdf).unwrap();
            encrypt_vault(&header, &key, b"secret").unwrap()
        };
        enc[0] = b'X';
        assert!(decrypt_vault("p", &enc).is_err());
    }

    #[test]
    fn field_roundtrip() {
        let header = VaultHeader::new();
        let key = MasterKey::derive("p", &header.salt, &header.kdf).unwrap();
        let sealed = seal_field(&key, b"entry-secret").unwrap();
        assert_eq!(open_field(&key, &sealed).unwrap(), b"entry-secret");
        assert!(open_field(&key, &sealed[1..]).is_err());
    }
}
