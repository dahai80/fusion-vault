use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use vault_core::CoreError;

pub const DEFAULT_DIR_NAME: &str = ".fusion-vault";
pub const DEFAULT_FILE_NAME: &str = "vault.bin";

/// Root dir for all vault artifacts. `FUSION_VAULT_HOME` overrides `$HOME`
/// so sandboxed platforms (OHOS app sandbox has no writable $HOME) can point
/// at their app-scoped storage dir.
pub fn base_dir() -> PathBuf {
    let home = match std::env::var("FUSION_VAULT_HOME") {
        Ok(h) if !h.is_empty() => h,
        _ => std::env::var("HOME").unwrap_or_else(|_| "/".to_string()),
    };
    Path::new(&home).join(DEFAULT_DIR_NAME)
}

pub fn default_vault_path() -> PathBuf {
    base_dir().join(DEFAULT_FILE_NAME)
}

pub fn default_socket_path() -> PathBuf {
    base_dir().join("agent.sock")
}

pub fn default_ctrl_path() -> PathBuf {
    base_dir().join("ctrl.sock")
}

/// Read the raw encrypted vault bytes from disk.
pub fn load_vault(path: &Path) -> Result<Vec<u8>, CoreError> {
    let data = fs::read(path).map_err(CoreError::Io)?;
    tracing::debug!(
        "loaded vault file {} ({} bytes)",
        path.display(),
        data.len()
    );
    Ok(data)
}

/// Atomically write vault bytes: temp file in same dir, fsync, rename, chmod 0600.
pub fn save_vault(path: &Path, data: &[u8]) -> Result<(), CoreError> {
    let dir = path.parent().ok_or_else(|| {
        CoreError::Format(format!("vault path has no parent: {}", path.display()))
    })?;
    fs::create_dir_all(dir).map_err(CoreError::Io)?;
    let tmp = dir.join(format!("{}.tmp-{}", DEFAULT_FILE_NAME, std::process::id()));
    {
        let mut f = fs::File::create(&tmp).map_err(CoreError::Io)?;
        f.write_all(data).map_err(CoreError::Io)?;
        f.sync_all().map_err(CoreError::Io)?;
    }
    set_private_perms(&tmp)?;
    fs::rename(&tmp, path).map_err(CoreError::Io)?;
    tracing::info!("vault saved to {} ({} bytes)", path.display(), data.len());
    Ok(())
}

/// Backup a vault file before overwrite (used by sync pull for LWW safety).
pub fn backup_vault(path: &Path) -> Result<Option<PathBuf>, CoreError> {
    if !path.exists() {
        return Ok(None);
    }
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let dir = path.parent().unwrap_or(Path::new("."));
    let backup = dir.join(format!("vault.bin.bak-{ts}"));
    fs::copy(path, &backup).map_err(CoreError::Io)?;
    set_private_perms(&backup)?;
    tracing::info!("vault backup created: {}", backup.display());
    Ok(Some(backup))
}

/// Copy bytes to a remote-sync staging path with private perms.
pub fn set_private_perms(path: &Path) -> Result<(), CoreError> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(CoreError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_load_roundtrip() {
        let dir = std::env::temp_dir().join(format!("fv-store-test-{}", std::process::id()));
        let path = dir.join("vault.bin");
        save_vault(&path, b"FVLT-fake-body").unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(load_vault(&path).unwrap(), b"FVLT-fake-body");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn base_dir_env_override() {
        // Sandbox platforms (OHOS) set FUSION_VAULT_HOME instead of $HOME.
        std::env::set_var(
            "FUSION_VAULT_HOME",
            "/data/app/el2/100/base/com.fusion.vault",
        );
        assert_eq!(
            default_vault_path(),
            Path::new("/data/app/el2/100/base/com.fusion.vault/.fusion-vault/vault.bin")
        );
        std::env::remove_var("FUSION_VAULT_HOME");
    }

    #[test]
    fn backup_only_when_exists() {
        let dir = std::env::temp_dir().join(format!("fv-store-test2-{}", std::process::id()));
        let path = dir.join("vault.bin");
        assert!(backup_vault(&path).unwrap().is_none());
        fs::create_dir_all(&dir).unwrap();
        fs::write(&path, b"data").unwrap();
        let bak = backup_vault(&path).unwrap().unwrap();
        assert!(bak.to_string_lossy().contains("vault.bin.bak-"));
        fs::remove_dir_all(&dir).unwrap();
    }
}
