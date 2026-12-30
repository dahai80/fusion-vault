use std::sync::{Arc, Mutex};

use vault_agent::AgentState;
use vault_core::{
    decrypt_vault, encrypt_vault, generate_keypair, parse_pubkey_line, public_key_line, seal_field,
    sign, to_openssh_pem, verify, Entry, EntryKind, KeyRing, KeyType, MasterKey, VaultHeader,
    IDENTITIES_ANSWER, MSG_FAILURE, REQUEST_IDENTITIES, SIGN_REQUEST,
};

fn build_vault_with_ty(pass: &str, ty: KeyType) -> (Vec<u8>, String) {
    let header = VaultHeader::new();
    let key = MasterKey::derive(pass, &header.salt, &header.kdf).unwrap();
    let kp = generate_keypair(ty).unwrap();
    let pem = to_openssh_pem(&kp, "test@fusion");
    let pub_line = public_key_line(&kp.public_blob, "test@fusion");
    let sealed = seal_field(&key, pem.as_bytes()).unwrap();
    let ring = KeyRing {
        entries: vec![Entry {
            id: "e1".into(),
            version: 1,
            updated_at: 0,
            kind: EntryKind::Ssh {
                comment: "test@fusion".into(),
                public_key: pub_line.clone(),
            },
            ciphertext: sealed,
        }],
    };
    let plain = serde_json::to_vec(&ring).unwrap();
    let raw = encrypt_vault(&header, &key, &plain).unwrap();
    (raw, pub_line)
}

fn unlocked_state(raw: Vec<u8>, pass: &str) -> AgentState {
    let mut st = AgentState::new();
    let (master, plain) = decrypt_vault(pass, &raw).unwrap();
    let ring: KeyRing = serde_json::from_slice(&plain).unwrap();
    st.unlocked = Some(vault_agent::state::Unlocked {
        master,
        ring,
        vault_path: std::path::PathBuf::from("/tmp/fusion-vault-test-none.bin"),
        raw,
        last_used: std::time::Instant::now(),
    });
    st
}

fn sign_request(blob: &[u8], data: &[u8]) -> Vec<u8> {
    let mut req = vec![SIGN_REQUEST];
    req.extend_from_slice(&(blob.len() as u32).to_be_bytes());
    req.extend_from_slice(blob);
    req.extend_from_slice(&(data.len() as u32).to_be_bytes());
    req.extend_from_slice(data);
    req.extend_from_slice(&0u32.to_be_bytes());
    req
}

fn decode_sig_response(resp: &[u8]) -> &[u8] {
    let blen = u32::from_be_bytes(resp[1..5].try_into().unwrap()) as usize;
    &resp[5..5 + blen]
}

#[test]
fn dispatch_locked_fails() {
    let (raw, _) = build_vault_with_ty("pw", KeyType::Ed25519);
    let state = Arc::new(Mutex::new(AgentState::new()));
    let resp = vault_agent::agent::dispatch(&[REQUEST_IDENTITIES], &state);
    assert_eq!(resp[0], MSG_FAILURE);
    let _ = raw;
}

#[test]
fn dispatch_identities_and_sign_ed25519() {
    let (raw, pub_line) = build_vault_with_ty("pw", KeyType::Ed25519);
    let state = Arc::new(Mutex::new(unlocked_state(raw, "pw")));

    let resp = vault_agent::agent::dispatch(&[REQUEST_IDENTITIES], &state);
    assert_eq!(resp[0], IDENTITIES_ANSWER);

    let (blob, _) = parse_pubkey_line(&pub_line).unwrap();
    let data = b"fusion-vault sign test data";
    let resp = vault_agent::agent::dispatch(&sign_request(&blob, data), &state);
    assert_eq!(resp[0], vault_core::SIGN_RESPONSE);

    let sig_blob = decode_sig_response(&resp);
    let verified = verify(&blob, data, sig_blob);
    assert!(verified.is_ok(), "ed25519 sig must verify: {verified:?}");
}

#[test]
fn dispatch_identities_and_sign_rsa() {
    let (raw, pub_line) = build_vault_with_ty("pw", KeyType::Rsa);
    let state = Arc::new(Mutex::new(unlocked_state(raw, "pw")));

    let resp = vault_agent::agent::dispatch(&[REQUEST_IDENTITIES], &state);
    assert_eq!(resp[0], IDENTITIES_ANSWER);

    let (blob, _) = parse_pubkey_line(&pub_line).unwrap();
    let data = b"fusion-vault rsa sign test data";
    let resp = vault_agent::agent::dispatch(&sign_request(&blob, data), &state);
    assert_eq!(resp[0], vault_core::SIGN_RESPONSE);

    let sig_blob = decode_sig_response(&resp);
    let mut r = vault_core::Reader::new(sig_blob);
    assert_eq!(r.string().unwrap(), b"rsa-sha2-256");
    assert!(verify(&blob, data, sig_blob).is_ok());
}

#[test]
fn dispatch_identities_and_sign_ecdsa() {
    let (raw, pub_line) = build_vault_with_ty("pw", KeyType::EcdsaP256);
    let state = Arc::new(Mutex::new(unlocked_state(raw, "pw")));

    let resp = vault_agent::agent::dispatch(&[REQUEST_IDENTITIES], &state);
    assert_eq!(resp[0], IDENTITIES_ANSWER);

    let (blob, _) = parse_pubkey_line(&pub_line).unwrap();
    let data = b"fusion-vault ecdsa sign test data";
    let resp = vault_agent::agent::dispatch(&sign_request(&blob, data), &state);
    assert_eq!(resp[0], vault_core::SIGN_RESPONSE);

    let sig_blob = decode_sig_response(&resp);
    let mut r = vault_core::Reader::new(sig_blob);
    assert_eq!(r.string().unwrap(), b"ecdsa-sha2-nistp256");
    assert!(verify(&blob, data, sig_blob).is_ok());
}

#[test]
fn dispatch_sign_unknown_key_fails() {
    let (raw, _) = build_vault_with_ty("pw", KeyType::Ed25519);
    let state = Arc::new(Mutex::new(unlocked_state(raw, "pw")));
    let fake_blob = [7u8; 32];
    let resp = vault_agent::agent::dispatch(&sign_request(&fake_blob, b"abc"), &state);
    assert_eq!(resp[0], MSG_FAILURE);
}

#[test]
fn rsa_key_roundtrip_through_pem() {
    let kp = generate_keypair(KeyType::Rsa).unwrap();
    let pem = to_openssh_pem(&kp, "rsa@test");
    let parsed = vault_core::parse_openssh_private(&pem).unwrap();
    assert_eq!(parsed.public_blob, kp.public_blob);
    let data = b"rsa pem test";
    let sig = sign(&parsed, data).unwrap();
    assert!(verify(&kp.public_blob, data, &sig).is_ok());
}
