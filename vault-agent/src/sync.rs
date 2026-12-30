use tokio::process::Command;

use vault_core::CoreError;

/// Default remote path where the vault file lives on sync targets.
pub const REMOTE_DIR: &str = ".fusion-vault";
pub const REMOTE_FILE: &str = "vault.bin";

/// Push the current vault bytes to a remote target over scp.
/// `target` is a plain scp target like `user@host` or `user@host:/path`.
pub async fn push(target: &str, raw: &[u8]) -> Result<(), CoreError> {
    let staging = staging_path();
    std::fs::write(&staging, raw).map_err(CoreError::Io)?;
    vault_store::set_private_perms(&staging)?;

    let host = target.split(':').next().unwrap_or(target);
    let path_part = target.split_once(':').map(|(_, p)| p);
    let remote_dir = match path_part {
        Some(p) if !p.is_empty() => format!("{p}/{REMOTE_DIR}"),
        _ => format!("~/{REMOTE_DIR}"),
    };
    let remote_file = format!("{remote_dir}/{REMOTE_FILE}");
    // Ensure remote dir exists first (self-bootstrapping: our own agent keys
    // are typically what authorizes this connection).
    let mkdir = Command::new("ssh")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg(host)
        .arg(format!("mkdir -p {remote_dir}"))
        .output()
        .await
        .map_err(|e| CoreError::Io(std::io::Error::other(e.to_string())))?;
    if !mkdir.status.success() {
        return Err(CoreError::Format(format!(
            "ssh mkdir on {target} failed: {}",
            String::from_utf8_lossy(&mkdir.stderr).trim()
        )));
    }

    let remote = format!("{host}:{remote_file}");

    let out = Command::new("scp")
        .arg("-q")
        .arg(&staging)
        .arg(&remote)
        .output()
        .await
        .map_err(|e| CoreError::Io(std::io::Error::other(e.to_string())))?;
    let _ = std::fs::remove_file(&staging);
    if !out.status.success() {
        return Err(CoreError::Format(format!(
            "scp push to {remote} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    tracing::info!("vault pushed to {remote} ({} bytes)", raw.len());
    Ok(())
}

/// Pull the remote vault bytes over ssh. Returns raw file content.
pub async fn pull(target: &str) -> Result<Vec<u8>, CoreError> {
    let host = target.split(':').next().unwrap_or(target);
    let path_part = target.split_once(':').map(|(_, p)| p);
    let remote_dir = match path_part {
        Some(p) if !p.is_empty() => format!("{p}/{REMOTE_DIR}"),
        _ => format!("~/{REMOTE_DIR}"),
    };
    let out = Command::new("ssh")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg(host)
        .arg(format!("cat {remote_dir}/{REMOTE_FILE}"))
        .output()
        .await
        .map_err(|e| CoreError::Io(std::io::Error::other(e.to_string())))?;
    if !out.status.success() {
        return Err(CoreError::Format(format!(
            "ssh pull from {host} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    tracing::info!("vault pulled from {host} ({} bytes)", out.stdout.len());
    Ok(out.stdout)
}

fn staging_path() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("fusion-vault-push-{}.bin", std::process::id()))
}
