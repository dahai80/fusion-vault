//! fusion-vault CLI library: serve wiring + ctrl client, shared by the binary
//! and the OHOS in-process daemon cdylib.

use std::io::{BufRead, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use vault_agent::state::AgentState;
use vault_store::{default_ctrl_path, default_vault_path};

/// Run the daemon (ssh-agent socket + ctrl socket) until the process exits.
pub async fn run_serve(sock: PathBuf, ctrl: PathBuf, idle_lock_secs: u64) -> std::io::Result<()> {
    let state = Arc::new(Mutex::new(AgentState::new()));
    state.lock().unwrap().idle_lock_secs = idle_lock_secs;

    let vault_path = default_vault_path();
    if !vault_path.exists() {
        tracing::info!(
            "no vault at {}; a new one will be created on first unlock",
            vault_path.display()
        );
    }

    let watcher_state = state.clone();
    let watcher = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        loop {
            tick.tick().await;
            if let Ok(mut g) = watcher_state.lock() {
                g.lock_if_idle();
            }
        }
    });

    let res = tokio::select! {
        r = vault_agent::agent::serve(&sock, state.clone()) => r,
        r = vault_agent::ctrl::serve(&ctrl, state.clone()) => r,
    };
    watcher.abort();
    res
}

pub fn call_ctrl(method: &str, params: &Value) -> Result<Value, String> {
    let path = match std::env::var("FUSION_VAULT_CTRL") {
        Ok(p) => PathBuf::from(p),
        Err(_) => default_ctrl_path(),
    };
    let mut stream = UnixStream::connect(&path).map_err(|e| {
        format!(
            "cannot reach daemon at {} ({e}); start it with: fusion-vault serve",
            path.display()
        )
    })?;
    let req = json!({"id": 1, "method": method, "params": params});
    stream
        .write_all(format!("{req}\n").as_bytes())
        .map_err(|e| e.to_string())?;
    let mut reader = std::io::BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|e| e.to_string())?;
    let resp: Value = serde_json::from_str(&line).map_err(|e| format!("bad response: {e}"))?;
    if let Some(err) = resp.get("error") {
        return Err(err.as_str().unwrap_or("unknown error").to_string());
    }
    Ok(resp.get("result").cloned().unwrap_or(Value::Null))
}

pub fn read_pem(path: &str) -> Result<String, String> {
    if path == "-" {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| e.to_string())?;
        Ok(buf)
    } else {
        std::fs::read_to_string(path).map_err(|e| e.to_string())
    }
}

pub fn read_stdin_line(prompt: &str) -> Option<String> {
    print!("{prompt}");
    std::io::stdout().flush().ok()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).ok()?;
    let trimmed = line.trim_end().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}
