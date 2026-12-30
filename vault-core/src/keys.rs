use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use rsa::pkcs1v15::{
    Signature as RsaSignature, SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey,
};
use rsa::signature::SignatureEncoding;
use rsa::traits::{PrivateKeyParts as _, PublicKeyParts as _};
use rsa::{BigUint, RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::error::{CoreError, Result};
use crate::wire::{encode_sig_blob, push_mpint, push_string, push_u32, Reader};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyType {
    Ed25519,
    Rsa,
    EcdsaP256,
}

impl KeyType {
    pub fn algo_name(self) -> &'static str {
        match self {
            KeyType::Ed25519 => "ssh-ed25519",
            KeyType::Rsa => "ssh-rsa",
            KeyType::EcdsaP256 => "ecdsa-sha2-nistp256",
        }
    }

    pub fn sig_algo(self) -> &'static str {
        match self {
            KeyType::Ed25519 => "ssh-ed25519",
            KeyType::Rsa => "rsa-sha2-256",
            KeyType::EcdsaP256 => "ecdsa-sha2-nistp256",
        }
    }

    fn from_algo(algo: &str) -> Result<Self> {
        match algo {
            "ssh-ed25519" => Ok(KeyType::Ed25519),
            "ssh-rsa" => Ok(KeyType::Rsa),
            "ecdsa-sha2-nistp256" => Ok(KeyType::EcdsaP256),
            other => Err(CoreError::KeyParse(format!(
                "unsupported key algo {other:?}"
            ))),
        }
    }
}

#[derive(Clone)]
pub enum PrivateKey {
    Ed25519 { seed: [u8; 32] },
    Rsa { n: Vec<u8>, e: Vec<u8>, d: Vec<u8>, p: Vec<u8>, q: Vec<u8> },
    EcdsaP256 { secret: [u8; 32] },
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PrivateKey(<redacted>)")
    }
}

#[derive(Clone)]
pub struct SshKeypair {
    pub ty: KeyType,
    pub public_blob: Vec<u8>,
    pub private: PrivateKey,
}

impl Drop for SshKeypair {
    fn drop(&mut self) {
        match &mut self.private {
            PrivateKey::Ed25519 { seed } => seed.zeroize(),
            PrivateKey::Rsa { n, e, d, p, q } => {
                n.zeroize();
                e.zeroize();
                d.zeroize();
                p.zeroize();
                q.zeroize();
            }
            PrivateKey::EcdsaP256 { secret } => secret.zeroize(),
        }
    }
}

impl std::fmt::Debug for SshKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SshKeypair({}, <redacted>)", self.ty.algo_name())
    }
}

/// Assemble a keypair from private material, deriving and validating the public blob.
pub fn from_private(private: PrivateKey) -> Result<SshKeypair> {
    match &private {
        PrivateKey::Ed25519 { seed } => {
            let signing = SigningKey::from_bytes(seed);
            let public = signing.verifying_key().to_bytes();
            let mut blob = Vec::with_capacity(4 + 4 + 32);
            push_string(&mut blob, KeyType::Ed25519.algo_name().as_bytes());
            push_string(&mut blob, &public);
            Ok(SshKeypair {
                ty: KeyType::Ed25519,
                public_blob: blob,
                private,
            })
        }
        PrivateKey::Rsa { n, e, d, p, q } => {
            build_rsa_key(n, e, d, p, q)?;
            let mut blob = Vec::new();
            push_string(&mut blob, KeyType::Rsa.algo_name().as_bytes());
            push_mpint(&mut blob, e);
            push_mpint(&mut blob, n);
            Ok(SshKeypair {
                ty: KeyType::Rsa,
                public_blob: blob,
                private,
            })
        }
        PrivateKey::EcdsaP256 { secret } => {
            let signing = P256SigningKey::from_slice(secret)
                .map_err(|e| CoreError::KeyParse(format!("p256 secret: {e}")))?;
            let q = signing.verifying_key().to_encoded_point(false);
            let mut blob = Vec::new();
            push_string(&mut blob, KeyType::EcdsaP256.algo_name().as_bytes());
            push_string(&mut blob, b"nistp256");
            push_string(&mut blob, q.as_bytes());
            Ok(SshKeypair {
                ty: KeyType::EcdsaP256,
                public_blob: blob,
                private,
            })
        }
    }
}

fn build_rsa_key(n: &[u8], e: &[u8], d: &[u8], p: &[u8], q: &[u8]) -> Result<RsaPrivateKey> {
    RsaPrivateKey::from_components(
        BigUint::from_bytes_be(n),
        BigUint::from_bytes_be(e),
        BigUint::from_bytes_be(d),
        vec![BigUint::from_bytes_be(p), BigUint::from_bytes_be(q)],
    )
    .map_err(|err| CoreError::KeyParse(format!("rsa key: {err}")))
}

pub fn generate_keypair(ty: KeyType) -> Result<SshKeypair> {
    match ty {
        KeyType::Ed25519 => {
            let mut seed = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut seed);
            from_private(PrivateKey::Ed25519 { seed })
        }
        KeyType::Rsa => {
            let key = RsaPrivateKey::new(&mut rand::thread_rng(), 2048)
                .map_err(|e| CoreError::Crypto(format!("rsa keygen: {e}")))?;
            from_private(PrivateKey::Rsa {
                n: key.n().to_bytes_be(),
                e: key.e().to_bytes_be(),
                d: key.d().to_bytes_be(),
                p: key.primes()[0].to_bytes_be(),
                q: key.primes()[1].to_bytes_be(),
            })
        }
        KeyType::EcdsaP256 => {
            let mut secret = [0u8; 32];
            loop {
                rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut secret);
                if P256SigningKey::from_slice(&secret).is_ok() {
                    break;
                }
            }
            from_private(PrivateKey::EcdsaP256 { secret })
        }
    }
}

pub fn public_key_line(blob: &[u8], comment: &str) -> String {
    let mut r = Reader::new(blob);
    let algo = r
        .string()
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .unwrap_or_default();
    format!("{} {} {}", algo, URL_SAFE_NO_PAD.encode(blob), comment)
}

pub fn parse_pubkey_line(line: &str) -> Result<(Vec<u8>, String)> {
    let line = line.trim();
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(CoreError::KeyParse(
            "expected: <algo> <base64> [comment]".into(),
        ));
    }
    let blob = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| CoreError::KeyParse(format!("base64 pubkey: {e}")))?;
    let ty = validate_public_blob(&blob)?;
    if parts[0] != ty.algo_name() {
        return Err(CoreError::KeyParse(format!(
            "algo mismatch: {} vs {}",
            parts[0],
            ty.algo_name()
        )));
    }
    let comment = parts.get(2..).map(|p| p.join(" ")).unwrap_or_default();
    Ok((blob, comment))
}

fn validate_public_blob(blob: &[u8]) -> Result<KeyType> {
    let mut r = Reader::new(blob);
    let algo = r
        .string()
        .map_err(|e| CoreError::KeyParse(format!("blob algo: {e}")))?;
    let ty = KeyType::from_algo(&String::from_utf8_lossy(algo))?;
    match ty {
        KeyType::Ed25519 => {
            let key = r
                .string()
                .map_err(|e| CoreError::KeyParse(format!("blob key: {e}")))?;
            if key.len() != 32 || !r.is_empty() {
                return Err(CoreError::KeyParse(
                    "ed25519 pubkey must be 32 bytes".into(),
                ));
            }
        }
        KeyType::Rsa => {
            let e = r
                .mpint()
                .map_err(|e| CoreError::KeyParse(format!("blob e: {e}")))?;
            let n = r
                .mpint()
                .map_err(|e| CoreError::KeyParse(format!("blob n: {e}")))?;
            if e.is_empty() || n.is_empty() || !r.is_empty() {
                return Err(CoreError::KeyParse(
                    "rsa pubkey needs non-empty e and n".into(),
                ));
            }
        }
        KeyType::EcdsaP256 => {
            let curve = r
                .string()
                .map_err(|e| CoreError::KeyParse(format!("blob curve: {e}")))?;
            if curve != b"nistp256" {
                return Err(CoreError::KeyParse(format!(
                    "unsupported curve {:?}",
                    String::from_utf8_lossy(curve)
                )));
            }
            let q = r
                .string()
                .map_err(|e| CoreError::KeyParse(format!("blob q: {e}")))?;
            if q.len() != 65 || q[0] != 4 || !r.is_empty() {
                return Err(CoreError::KeyParse(
                    "p256 pubkey must be a 65-byte uncompressed point".into(),
                ));
            }
        }
    }
    Ok(ty)
}

pub fn fingerprint(blob: &[u8]) -> String {
    let digest = Sha256::digest(blob);
    format!(
        "SHA256:{}",
        STANDARD_NO_PAD.encode(digest)
    )
}

/// Produce the full SSH signature blob (string <sig algo> + type-specific payload).
pub fn sign(kp: &SshKeypair, data: &[u8]) -> Result<Vec<u8>> {
    match &kp.private {
        PrivateKey::Ed25519 { seed } => {
            let signing = SigningKey::from_bytes(seed);
            let sig: Signature = signing.sign(data);
            Ok(encode_sig_blob(KeyType::Ed25519.sig_algo(), &sig.to_bytes()))
        }
        PrivateKey::Rsa { n, e, d, p, q } => {
            let key = build_rsa_key(n, e, d, p, q)?;
            let signing: RsaSigningKey<Sha256> = RsaSigningKey::new(key);
            let sig = signing.sign(data);
            Ok(encode_sig_blob(KeyType::Rsa.sig_algo(), &sig.to_vec()))
        }
        PrivateKey::EcdsaP256 { secret } => {
            let signing = P256SigningKey::from_slice(secret)
                .map_err(|e| CoreError::Crypto(format!("p256 secret: {e}")))?;
            let sig: P256Signature = signing.sign(data);
            let mut out = Vec::new();
            push_string(&mut out, KeyType::EcdsaP256.sig_algo().as_bytes());
            push_mpint(&mut out, sig.r().to_bytes().as_slice());
            push_mpint(&mut out, sig.s().to_bytes().as_slice());
            Ok(out)
        }
    }
}

/// Verify a full SSH signature blob against a public key blob.
pub fn verify(blob: &[u8], data: &[u8], sig_blob: &[u8]) -> Result<()> {
    let mut pr = Reader::new(blob);
    let algo = pr
        .string()
        .map_err(|e| CoreError::KeyParse(format!("blob algo: {e}")))?;
    let ty = KeyType::from_algo(&String::from_utf8_lossy(algo))?;
    let mut sr = Reader::new(sig_blob);
    let sig_algo = sr
        .string()
        .map_err(|e| CoreError::KeyParse(format!("sig algo: {e}")))?;
    let sig_algo_mismatch =
        || CoreError::KeyParse("signature algo does not match key type".into());
    match ty {
        KeyType::Ed25519 => {
            let key = pr
                .string()
                .map_err(|e| CoreError::KeyParse(format!("blob key: {e}")))?;
            if key.len() != 32 {
                return Err(CoreError::KeyParse(
                    "ed25519 pubkey must be 32 bytes".into(),
                ));
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(key);
            let vk = VerifyingKey::from_bytes(&k)
                .map_err(|e| CoreError::KeyParse(format!("ed25519 key: {e}")))?;
            if sig_algo != KeyType::Ed25519.sig_algo().as_bytes() {
                return Err(sig_algo_mismatch());
            }
            let s = sr
                .string()
                .map_err(|e| CoreError::KeyParse(format!("sig: {e}")))?;
            if s.len() != 64 {
                return Err(CoreError::KeyParse("ed25519 sig must be 64 bytes".into()));
            }
            let sig = Signature::from_bytes(s.try_into().unwrap());
            vk.verify(data, &sig)
                .map_err(|e| CoreError::Crypto(format!("signature verify: {e}")))
        }
        KeyType::Rsa => {
            let e = pr
                .mpint()
                .map_err(|err| CoreError::KeyParse(format!("blob e: {err}")))?;
            let n = pr
                .mpint()
                .map_err(|err| CoreError::KeyParse(format!("blob n: {err}")))?;
            let pk = RsaPublicKey::new(BigUint::from_bytes_be(n), BigUint::from_bytes_be(e))
                .map_err(|e| CoreError::KeyParse(format!("rsa pubkey: {e}")))?;
            if sig_algo != KeyType::Rsa.sig_algo().as_bytes() {
                return Err(sig_algo_mismatch());
            }
            let s = sr
                .string()
                .map_err(|e| CoreError::KeyParse(format!("sig: {e}")))?;
            let sig = RsaSignature::try_from(s)
                .map_err(|e| CoreError::KeyParse(format!("rsa sig: {e}")))?;
            RsaVerifyingKey::<Sha256>::new(pk)
                .verify(data, &sig)
                .map_err(|e| CoreError::Crypto(format!("signature verify: {e}")))
        }
        KeyType::EcdsaP256 => {
            let curve = pr
                .string()
                .map_err(|e| CoreError::KeyParse(format!("blob curve: {e}")))?;
            if curve != b"nistp256" {
                return Err(CoreError::KeyParse(format!(
                    "unsupported curve {:?}",
                    String::from_utf8_lossy(curve)
                )));
            }
            let q = pr
                .string()
                .map_err(|e| CoreError::KeyParse(format!("blob q: {e}")))?;
            if q.len() != 65 || q[0] != 4 {
                return Err(CoreError::KeyParse(
                    "p256 pubkey must be a 65-byte uncompressed point".into(),
                ));
            }
            let vk = P256VerifyingKey::from_sec1_bytes(q)
                .map_err(|e| CoreError::KeyParse(format!("p256 key: {e}")))?;
            if sig_algo != KeyType::EcdsaP256.sig_algo().as_bytes() {
                return Err(sig_algo_mismatch());
            }
            let rb = sr
                .mpint()
                .map_err(|e| CoreError::KeyParse(format!("sig r: {e}")))?;
            let sb = sr
                .mpint()
                .map_err(|e| CoreError::KeyParse(format!("sig s: {e}")))?;
            let mut buf = [0u8; 64];
            mpint_into_fixed(&mut buf[..32], rb)?;
            mpint_into_fixed(&mut buf[32..], sb)?;
            let sig = P256Signature::from_slice(&buf)
                .map_err(|e| CoreError::KeyParse(format!("ecdsa sig: {e}")))?;
            vk.verify(data, &sig)
                .map_err(|e| CoreError::Crypto(format!("signature verify: {e}")))
        }
    }
}

/// Right-align a minimal big-endian mpint into a fixed-width buffer.
fn mpint_into_fixed(dst: &mut [u8], src: &[u8]) -> Result<()> {
    let v = if src.len() > 1 && src[0] == 0 { &src[1..] } else { src };
    if v.len() > dst.len() {
        return Err(CoreError::KeyParse("mpint too large".into()));
    }
    let start = dst.len() - v.len();
    dst[start..].copy_from_slice(v);
    Ok(())
}

/// Parse an unencrypted OpenSSH private key ("-----BEGIN OPENSSH PRIVATE KEY-----").
/// Encrypted (passphrase-protected) keys are rejected with a clear error.
pub fn parse_openssh_private(pem: &str) -> Result<SshKeypair> {
    let body: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("-----") && !l.is_empty())
        .collect();
    let der = STANDARD
        .decode(body.as_bytes())
        .map_err(|e| CoreError::KeyParse(format!("base64 pem body: {e}")))?;

    const MAGIC: &[u8] = b"openssh-key-v1\x00";
    if der.len() < MAGIC.len() || &der[..MAGIC.len()] != MAGIC {
        return Err(CoreError::KeyParse(
            "not an openssh-key-v1 container".into(),
        ));
    }
    let mut r = Reader::new(&der[MAGIC.len()..]);
    let cipher = r.string()?;
    if cipher != b"none" {
        return Err(CoreError::KeyParse(
            "encrypted openssh private keys not supported; remove passphrase first (ssh-keygen -p)"
                .into(),
        ));
    }
    let _kdf_name = r.string()?;
    let _kdf_opts = r.string()?;
    let nkeys = r.u32()?;
    if nkeys != 1 {
        return Err(CoreError::KeyParse(format!("expected 1 key, got {nkeys}")));
    }
    let _pub_blob = r.string()?;
    let priv_section = r.string()?;

    let mut pr = Reader::new(priv_section);
    let c1 = pr.u32()?;
    let c2 = pr.u32()?;
    if c1 != c2 {
        return Err(CoreError::KeyParse(
            "checkint mismatch in private section".into(),
        ));
    }
    let algo = std::str::from_utf8(pr.string()?)
        .map_err(|e| CoreError::KeyParse(format!("key type: {e}")))?;
    let pair = match algo {
        "ssh-ed25519" => {
            let _pub_key = pr.string()?;
            let sec = pr.string()?;
            if sec.len() != 64 {
                return Err(CoreError::KeyParse(format!(
                    "private key len {} != 64",
                    sec.len()
                )));
            }
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&sec[..32]);
            let mut public = [0u8; 32];
            public.copy_from_slice(&sec[32..64]);
            let signing = SigningKey::from_bytes(&seed);
            if signing.verifying_key().to_bytes() != public {
                return Err(CoreError::KeyParse(
                    "seed/public mismatch in private key".into(),
                ));
            }
            from_private(PrivateKey::Ed25519 { seed })?
        }
        "ssh-rsa" => {
            let n = pr.mpint()?.to_vec();
            let e = pr.mpint()?.to_vec();
            let d = pr.mpint()?.to_vec();
            let _iqmp = pr.mpint()?;
            let p = pr.mpint()?.to_vec();
            let q = pr.mpint()?.to_vec();
            from_private(PrivateKey::Rsa { n, e, d, p, q })?
        }
        "ecdsa-sha2-nistp256" => {
            let curve = pr.string()?;
            if curve != b"nistp256" {
                return Err(CoreError::KeyParse(format!(
                    "unsupported curve {:?}",
                    String::from_utf8_lossy(curve)
                )));
            }
            let q = pr.string()?.to_vec();
            let mut secret = [0u8; 32];
            mpint_into_fixed(&mut secret, pr.mpint()?)?;
            let signing = P256SigningKey::from_slice(&secret)
                .map_err(|e| CoreError::KeyParse(format!("p256 secret: {e}")))?;
            if signing.verifying_key().to_encoded_point(false).as_bytes() != q.as_slice() {
                return Err(CoreError::KeyParse(
                    "public/secret mismatch in private key".into(),
                ));
            }
            from_private(PrivateKey::EcdsaP256 { secret })?
        }
        other => {
            return Err(CoreError::KeyParse(format!(
                "unsupported key type {other:?}, supported: ssh-ed25519, ssh-rsa, ecdsa-sha2-nistp256"
            )));
        }
    };
    Ok(pair)
}

/// iqmp = q^-1 mod p via Fermat (p is prime): q^(p-2) mod p.
fn iqmp_for(q: &[u8], p: &[u8]) -> Vec<u8> {
    let q_bu = BigUint::from_bytes_be(q);
    let p_bu = BigUint::from_bytes_be(p);
    let exp = p_bu.clone() - BigUint::from(2u32);
    q_bu.modpow(&exp, &p_bu).to_bytes_be()
}

/// Serialize a keypair into unencrypted openssh-key-v1 PEM form.
pub fn to_openssh_pem(kp: &SshKeypair, comment: &str) -> String {
    let mut sec = Vec::new();
    push_u32(&mut sec, 1);
    push_u32(&mut sec, 1);
    push_string(&mut sec, kp.ty.algo_name().as_bytes());
    match &kp.private {
        PrivateKey::Ed25519 { seed } => {
            let signing = SigningKey::from_bytes(seed);
            let public = signing.verifying_key().to_bytes();
            push_string(&mut sec, &public);
            let mut sk = Vec::with_capacity(64);
            sk.extend_from_slice(seed);
            sk.extend_from_slice(&public);
            push_string(&mut sec, &sk);
        }
        PrivateKey::Rsa { n, e, d, p, q } => {
            let iqmp = iqmp_for(q, p);
            push_mpint(&mut sec, n);
            push_mpint(&mut sec, e);
            push_mpint(&mut sec, d);
            push_mpint(&mut sec, &iqmp);
            push_mpint(&mut sec, p);
            push_mpint(&mut sec, q);
        }
        PrivateKey::EcdsaP256 { secret } => {
            let signing = P256SigningKey::from_slice(secret).expect("valid p256 secret");
            let q = signing.verifying_key().to_encoded_point(false);
            push_string(&mut sec, b"nistp256");
            push_string(&mut sec, q.as_bytes());
            push_mpint(&mut sec, secret);
        }
    }
    push_string(&mut sec, comment.as_bytes());
    let mut pad = Vec::new();
    let mut n = 1u8;
    while (sec.len() + pad.len()) % 8 != 0 {
        pad.push(n);
        n += 1;
    }
    sec.extend_from_slice(&pad);

    let mut body = Vec::new();
    body.extend_from_slice(b"openssh-key-v1\x00");
    push_string(&mut body, b"none");
    push_string(&mut body, b"none");
    push_string(&mut body, b"");
    body.extend_from_slice(&1u32.to_be_bytes());
    push_string(&mut body, &kp.public_blob);
    push_string(&mut body, &sec);

    let b64 = STANDARD.encode(&body);
    let mut pem = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    pem
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rsa_test_key() -> SshKeypair {
        let key = RsaPrivateKey::new(&mut rand::thread_rng(), 1024).unwrap();
        from_private(PrivateKey::Rsa {
            n: key.n().to_bytes_be(),
            e: key.e().to_bytes_be(),
            d: key.d().to_bytes_be(),
            p: key.primes()[0].to_bytes_be(),
            q: key.primes()[1].to_bytes_be(),
        })
        .unwrap()
    }

    fn ecdsa_test_key() -> SshKeypair {
        let mut secret = [0u8; 32];
        loop {
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut secret);
            if P256SigningKey::from_slice(&secret).is_ok() {
                break;
            }
        }
        from_private(PrivateKey::EcdsaP256 { secret }).unwrap()
    }

    #[test]
    fn ed25519_sign_verify_roundtrip() {
        let kp = generate_keypair(KeyType::Ed25519).unwrap();
        let sig = sign(&kp, b"payload").unwrap();
        verify(&kp.public_blob, b"payload", &sig).unwrap();
        assert!(verify(&kp.public_blob, b"other", &sig).is_err());
    }

    #[test]
    fn rsa_sign_verify_roundtrip() {
        let kp = rsa_test_key();
        let sig = sign(&kp, b"payload").unwrap();
        let mut r = Reader::new(&sig);
        assert_eq!(r.string().unwrap(), b"rsa-sha2-256");
        verify(&kp.public_blob, b"payload", &sig).unwrap();
        assert!(verify(&kp.public_blob, b"other", &sig).is_err());
    }

    #[test]
    fn ecdsa_sign_verify_roundtrip() {
        let kp = ecdsa_test_key();
        let sig = sign(&kp, b"payload").unwrap();
        let mut r = Reader::new(&sig);
        assert_eq!(r.string().unwrap(), b"ecdsa-sha2-nistp256");
        let rmp = r.mpint().unwrap();
        let smp = r.mpint().unwrap();
        assert!(!rmp.is_empty() && !smp.is_empty());
        verify(&kp.public_blob, b"payload", &sig).unwrap();
        assert!(verify(&kp.public_blob, b"other", &sig).is_err());
    }

    #[test]
    fn pubkey_line_roundtrip_all_types() {
        for kp in [
            generate_keypair(KeyType::Ed25519).unwrap(),
            rsa_test_key(),
            ecdsa_test_key(),
        ] {
            let line = public_key_line(&kp.public_blob, "test@host");
            assert!(line.starts_with(kp.ty.algo_name()));
            let (blob, comment) = parse_pubkey_line(&line).unwrap();
            assert_eq!(blob, kp.public_blob);
            assert_eq!(comment, "test@host");
        }
    }

    #[test]
    fn openssh_private_roundtrip_all_types() {
        for kp in [
            generate_keypair(KeyType::Ed25519).unwrap(),
            rsa_test_key(),
            ecdsa_test_key(),
        ] {
            let pem = to_openssh_pem(&kp, "roundtrip@test");
            let parsed = parse_openssh_private(&pem).unwrap();
            assert_eq!(parsed.ty, kp.ty);
            assert_eq!(parsed.public_blob, kp.public_blob);
            let a = sign(&parsed, b"x").unwrap();
            let b = sign(&kp, b"x").unwrap();
            assert_eq!(a, b);
        }
    }

    #[test]
    fn sig_blob_shape() {
        let kp = generate_keypair(KeyType::Ed25519).unwrap();
        let sig = sign(&kp, b"d").unwrap();
        let mut r = Reader::new(&sig);
        assert_eq!(r.string().unwrap(), b"ssh-ed25519");
        assert_eq!(r.string().unwrap().len(), 64);
    }

    #[test]
    fn pem_export_reimports() {
        let kp = generate_keypair(KeyType::Ed25519).unwrap();
        let pem = to_openssh_pem(&kp, "export@test");
        let parsed = parse_openssh_private(&pem).unwrap();
        assert_eq!(parsed.public_blob, kp.public_blob);
    }

    #[test]
    fn rejects_unsupported_algo() {
        assert!(generate_keypair(KeyType::Ed25519)
            .unwrap()
            .public_blob
            .starts_with(b"\x00\x00\x00\x0bssh-ed25519"));
        let err = parse_pubkey_line("rsa-sha2-512 AAAA comment");
        assert!(err.is_err());
    }
}
