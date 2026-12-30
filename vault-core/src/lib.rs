mod crypto;
mod domain;
mod error;
mod keys;
mod wire;

pub use crypto::{
    decrypt_vault, encrypt_vault, open_field, parse_header, seal_field, unlock_master, KdfParams,
    MasterKey, VaultHeader, CHUNK_PLAIN_LEN, DEFAULT_ARGON_M_KIB, DEFAULT_ARGON_P, DEFAULT_ARGON_T,
    FORMAT_VERSION, MAGIC, NONCE_LEN, SALT_LEN,
};
pub use domain::{new_id, Entry, EntryKind, KeyRing};
pub use error::{CoreError, Result};
pub use keys::{
    fingerprint, from_private, generate_keypair, parse_openssh_private, parse_pubkey_line,
    public_key_line, sign, to_openssh_pem, verify, KeyType, PrivateKey, SshKeypair,
};
pub use wire::{
    encode_identities_answer, encode_sig_blob, encode_sign_response, frame, parse_sign_request,
    Reader, SignRequest, ADD_IDENTITY, IDENTITIES_ANSWER, MSG_FAILURE, MSG_SUCCESS,
    REMOVE_IDENTITY, REQUEST_IDENTITIES, SIGN_REQUEST, SIGN_RESPONSE,
};
