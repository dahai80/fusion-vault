use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

use vault_core::{
    encrypt_vault, open_field, parse_header, parse_openssh_private, public_key_line, seal_field,
    Entry, EntryKind, KeyRing, VaultHeader,
};

use crate::state::{AgentState, Unlocked};

pub async fn serve(sock_path: &Path, state: Arc<Mutex<AgentState>>) -> std::io::Result<()> {
    let _ = std::fs::remove_file(sock_path);
    if let Some(dir) = sock_path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let listener = UnixListener::bind(sock_path)?;
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))?;
    tracing::info!("control channel listening on {}", sock_path.display());

    loop {
        let (stream, _) = listener.accept().await?;
        let st = state.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(stream, st).await {
                tracing::warn!("ctrl connection error: {e}");
            }
        });
    }
}

async fn handle_conn(stream: UnixStream, state: Arc<Mutex<AgentState>>) -> std::io::Result<()> {
    let (rd, mut wr) = stream.into_split();
    let mut lines = BufReader::new(rd).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let resp = json!({"id": null, "error": format!("bad json: {e}")});
                wr.write_all(format!("{resp}\n").as_bytes()).await?;
                continue;
            }
        };
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let params = req.get("params").cloned().unwrap_or(Value::Null);
        tracing::debug!("ctrl request: {method}");
        let resp = match handle(&state, &method, &params).await {
            Ok(result) => json!({"id": id, "result": result}),
            Err(e) => {
                tracing::warn!("ctrl {method} failed: {e}");
                json!({"id": id, "error": e})
            }
        };
        wr.write_all(format!("{resp}\n").as_bytes()).await?;
    }
    Ok(())
}

/// Work that may need async IO after the state lock is dropped.
enum Job {
    Done(Result<Value, String>),
    Push {
        target: String,
        raw: Vec<u8>,
    },
    Pull {
        target: String,
        local_v: u64,
        vault_path: PathBuf,
    },
}

async fn handle(
    state: &Arc<Mutex<AgentState>>,
    method: &str,
    params: &Value,
) -> Result<Value, String> {
    match collect_job(state, method, params)? {
        Job::Done(res) => res,
        job => finish_job(job).await,
    }
}

fn collect_job(
    state: &Arc<Mutex<AgentState>>,
    method: &str,
    params: &Value,
) -> Result<Job, String> {
    let mut st = state.lock().map_err(|_| "state poisoned".to_string())?;
    st.lock_if_idle();
    if st.unlocked.is_some() {
        st.touch();
    }
    match method {
        "unlock" => {
            let pass = param_str(params, "passphrase")?;
            let path = param_path(params);
            if !path.exists() {
                init_vault(&pass, &path).map_err(|e| e.to_string())?;
                tracing::info!("created new vault at {}", path.display());
            }
            let n = st.unlock(&pass, &path).map_err(|e| e.to_string())?;
            Ok(Job::Done(Ok(json!({"entries": n}))))
        }
        "lock" => {
            st.lock();
            Ok(Job::Done(Ok(json!({"locked": true}))))
        }
        "status" => {
            let v = serde_json::to_value(st.status()).map_err(|e| e.to_string())?;
            Ok(Job::Done(Ok(v)))
        }
        "list" => {
            let u = unlocked_mut(&mut st)?;
            let items: Vec<Value> = u
                .ring
                .entries
                .iter()
                .map(|e| {
                    json!({
                        "id": e.id,
                        "label": e.kind.label(),
                        "version": e.version,
                        "updated_at": e.updated_at,
                    })
                })
                .collect();
            Ok(Job::Done(Ok(json!({"entries": items}))))
        }
        "get" => {
            let id = param_str(params, "id")?;
            let u = unlocked_mut(&mut st)?;
            let e = u
                .ring
                .find(&id)
                .ok_or_else(|| format!("entry not found: {id}"))?;
            let plain = open_field(&u.master, &e.ciphertext).map_err(|e| e.to_string())?;
            Ok(Job::Done(Ok(json!({
                "id": e.id,
                "label": e.kind.label(),
                "secret": String::from_utf8_lossy(&plain),
            }))))
        }
        "pub" => {
            let id = param_str(params, "id")?;
            let u = unlocked_mut(&mut st)?;
            let e = u
                .ring
                .find(&id)
                .ok_or_else(|| format!("entry not found: {id}"))?;
            match &e.kind {
                EntryKind::Ssh { public_key, .. } => {
                    Ok(Job::Done(Ok(json!({"public_key": public_key}))))
                }
                EntryKind::ApiKey { .. } => Err("entry has no public key".into()),
            }
        }
        "add_ssh" => {
            let pem = param_str(params, "pem")?;
            let comment = params
                .get("comment")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let kp = parse_openssh_private(&pem).map_err(|e| e.to_string())?;
            let pub_line = public_key_line(&kp.public_blob, &comment);
            tracing::debug!("add_ssh: imported {} key", kp.ty.algo_name());
            let u = unlocked_mut(&mut st)?;
            let sealed = seal_field(&u.master, pem.as_bytes()).map_err(|e| e.to_string())?;
            let v = add_entry(
                u,
                EntryKind::Ssh {
                    comment,
                    public_key: pub_line,
                },
                sealed,
            )?;
            Ok(Job::Done(Ok(v)))
        }
        "add_api" => {
            let service = param_str(params, "service")?;
            let env = params
                .get("env")
                .and_then(Value::as_str)
                .unwrap_or("default")
                .to_string();
            let secret = param_str(params, "secret")?;
            let u = unlocked_mut(&mut st)?;
            let sealed = seal_field(&u.master, secret.as_bytes()).map_err(|e| e.to_string())?;
            let v = add_entry(u, EntryKind::ApiKey { service, env }, sealed)?;
            Ok(Job::Done(Ok(v)))
        }
        "rm" => {
            let id = param_str(params, "id")?;
            let u = unlocked_mut(&mut st)?;
            u.ring.remove(&id).map_err(|e| e.to_string())?;
            persist(u)?;
            Ok(Job::Done(Ok(json!({"removed": id}))))
        }
        "sync_push" => {
            let target = param_str(params, "target")?;
            let raw = unlocked_mut(&mut st)?.raw.clone();
            Ok(Job::Push { target, raw })
        }
        "sync_pull" => {
            let target = param_str(params, "target")?;
            let u = unlocked_mut(&mut st)?;
            let local_v = parse_header(&u.raw).map(|h| h.vault_version).unwrap_or(0);
            let vault_path = u.vault_path.clone();
            Ok(Job::Pull {
                target,
                local_v,
                vault_path,
            })
        }
        other => Err(format!("unknown method: {other}")),
    }
}

async fn finish_job(job: Job) -> Result<Value, String> {
    match job {
        Job::Done(res) => res,
        Job::Push { target, raw } => {
            crate::sync::push(&target, &raw)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({"pushed": target}))
        }
        Job::Pull {
            target,
            local_v,
            vault_path,
        } => {
            let remote = crate::sync::pull(&target)
                .await
                .map_err(|e| e.to_string())?;
            let remote_v = parse_header(&remote)
                .map_err(|e| format!("remote vault invalid: {e}"))?
                .vault_version;
            if remote_v <= local_v {
                return Ok(json!({"skipped": remote_v, "local": local_v}));
            }
            vault_store::backup_vault(&vault_path).map_err(|e| e.to_string())?;
            vault_store::save_vault(&vault_path, &remote).map_err(|e| e.to_string())?;
            tracing::info!("sync pull applied remote v{remote_v} over local v{local_v}");
            Ok(json!({"applied": remote_v, "local_was": local_v}))
        }
    }
}

fn unlocked_mut(st: &mut AgentState) -> Result<&mut Unlocked, String> {
    st.unlocked
        .as_mut()
        .ok_or_else(|| "vault is locked; run: fusion-vault unlock".to_string())
}

fn init_vault(passphrase: &str, path: &Path) -> Result<(), vault_core::CoreError> {
    let header = VaultHeader::new();
    let key = vault_core::MasterKey::derive(passphrase, &header.salt, &header.kdf)?;
    let plain = serde_json::to_vec(&KeyRing::default())
        .map_err(|e| vault_core::CoreError::Format(format!("keyring json: {e}")))?;
    let enc = encrypt_vault(&header, &key, &plain)?;
    vault_store::save_vault(path, &enc)
}

fn param_str(params: &Value, key: &str) -> Result<String, String> {
    params
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| format!("missing param: {key}"))
}

fn param_path(params: &Value) -> PathBuf {
    params
        .get("vault_path")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .unwrap_or_else(vault_store::default_vault_path)
}

fn add_entry(u: &mut Unlocked, kind: EntryKind, sealed: Vec<u8>) -> Result<Value, String> {
    let entry = Entry {
        id: vault_core::new_id(),
        version: u.ring.max_version() + 1,
        updated_at: now_secs(),
        kind,
        ciphertext: sealed,
    };
    let id = entry.id.clone();
    let label = entry.kind.label();
    u.ring.upsert(entry);
    persist(u)?;
    tracing::info!("entry added: {id} ({label})");
    Ok(json!({"id": id, "label": label}))
}

fn persist(u: &mut Unlocked) -> Result<(), String> {
    let mut header: VaultHeader =
        parse_header(&u.raw).map_err(|e| format!("corrupt vault header: {e}"))?;
    header.vault_version += 1;
    let plain = serde_json::to_vec(&u.ring).map_err(|e| e.to_string())?;
    let enc = encrypt_vault(&header, &u.master, &plain).map_err(|e| e.to_string())?;
    vault_store::save_vault(&u.vault_path, &enc).map_err(|e| e.to_string())?;
    u.raw = enc;
    tracing::info!("vault persisted, vault_version={}", header.vault_version);
    Ok(())
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
