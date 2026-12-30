use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use vault_core::{
    encode_identities_answer, encode_sign_response, frame, parse_sign_request, sign, CoreError,
    ADD_IDENTITY, MSG_FAILURE, REMOVE_IDENTITY, REQUEST_IDENTITIES, SIGN_REQUEST,
};

use crate::state::AgentState;

const MAX_FRAME: u32 = 512 * 1024;

pub async fn serve(sock_path: &Path, state: Arc<Mutex<AgentState>>) -> std::io::Result<()> {
    let _ = std::fs::remove_file(sock_path);
    if let Some(dir) = sock_path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let listener = UnixListener::bind(sock_path)?;
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))?;
    tracing::info!("ssh-agent listening on {}", sock_path.display());

    loop {
        let (stream, _) = listener.accept().await?;
        let st = state.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(stream, st).await {
                tracing::warn!("agent connection error: {e}");
            }
        });
    }
}

async fn handle_conn(mut stream: UnixStream, state: Arc<Mutex<AgentState>>) -> std::io::Result<()> {
    loop {
        let payload = match read_frame(&mut stream).await {
            Ok(Some(p)) => p,
            Ok(None) => return Ok(()),
            Err(e) => {
                tracing::warn!("frame read failed: {e}");
                return Ok(());
            }
        };
        let reply = dispatch(&payload, &state);
        stream.write_all(&frame(&reply)).await?;
    }
}

async fn read_frame(stream: &mut UnixStream) -> std::io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match stream.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len_buf);
    if len > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut buf = vec![0u8; len as usize];
    stream.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

pub fn dispatch(payload: &[u8], state: &Arc<Mutex<AgentState>>) -> Vec<u8> {
    let mut guard = match state.lock() {
        Ok(g) => g,
        Err(_) => return vec![MSG_FAILURE],
    };
    guard.lock_if_idle();
    if guard.unlocked.is_some() {
        guard.touch();
    }
    let msg = payload.first().copied().unwrap_or(0);
    let resp = match msg {
        REQUEST_IDENTITIES => list_identities(&mut guard),
        SIGN_REQUEST => do_sign(&payload[1..], &mut guard),
        ADD_IDENTITY | REMOVE_IDENTITY => {
            tracing::debug!("agent refusing add/remove via agent socket (msg {msg})");
            vec![MSG_FAILURE]
        }
        other => {
            tracing::debug!("agent unknown message {other}, failing");
            vec![MSG_FAILURE]
        }
    };
    resp
}

fn list_identities(state: &mut AgentState) -> Vec<u8> {
    let Some(u) = state.unlocked.as_ref() else {
        tracing::debug!("identities requested while locked");
        return vec![MSG_FAILURE];
    };
    let mut keys = Vec::new();
    for e in &u.ring.entries {
        let vault_core::EntryKind::Ssh {
            public_key,
            comment,
        } = &e.kind
        else {
            continue;
        };
        let Ok((pub_bytes, _)) = vault_core::parse_pubkey_line(public_key) else {
            continue;
        };
        keys.push((pub_bytes, comment.clone()));
    }
    tracing::debug!("identities answer: {} keys", keys.len());
    encode_identities_answer(&keys)
}

fn do_sign(rest: &[u8], state: &mut AgentState) -> Vec<u8> {
    let req = match parse_sign_request(rest) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("bad sign request: {e}");
            return vec![MSG_FAILURE];
        }
    };
    match sign_for_blob(state, &req.blob, &req.data) {
        Ok(resp) => resp,
        Err(e) => {
            tracing::warn!("sign failed: {e}");
            vec![MSG_FAILURE]
        }
    }
}

pub fn sign_for_blob(
    state: &mut AgentState,
    blob: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let Some(u) = state.unlocked.as_mut() else {
        return Err(CoreError::Crypto("agent locked".into()));
    };
    for e in &u.ring.entries {
        let vault_core::EntryKind::Ssh { public_key, .. } = &e.kind else {
            continue;
        };
        let (pub_bytes, _) = vault_core::parse_pubkey_line(public_key)?;
        if pub_bytes == blob {
            let pem = vault_core::open_field(&u.master, &e.ciphertext)?;
            let pem = String::from_utf8(pem)
                .map_err(|_| CoreError::KeyParse("stored key is not utf-8 pem".into()))?;
            let kp = vault_core::parse_openssh_private(&pem)?;
            let sig = sign(&kp, data)?;
            tracing::debug!("signed request for {} ({})", vault_core::fingerprint(blob), kp.ty.algo_name());
            return Ok(encode_sign_response(&sig));
        }
    }
    Err(CoreError::NotFound("no key matches blob".into()))
}
