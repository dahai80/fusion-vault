use std::sync::Mutex;
use std::time::{Duration, Instant};

use vault_core::{decrypt_vault, open_field, Entry, KeyRing, MasterKey};

pub const DEFAULT_IDLE_LOCK_SECS: u64 = 300;

pub struct Unlocked {
    pub master: MasterKey,
    pub ring: KeyRing,
    pub vault_path: std::path::PathBuf,
    pub raw: Vec<u8>,
    pub last_used: Instant,
}

#[derive(Default)]
pub struct AgentState {
    pub unlocked: Option<Unlocked>,
    pub idle_lock_secs: u64,
}

impl AgentState {
    pub fn new() -> Self {
        Self {
            unlocked: None,
            idle_lock_secs: DEFAULT_IDLE_LOCK_SECS,
        }
    }

    /// Unlock with passphrase; returns entry count.
    pub fn unlock(
        &mut self,
        passphrase: &str,
        vault_path: &std::path::Path,
    ) -> vault_core::Result<usize> {
        let raw = vault_store::load_vault(vault_path)?;
        let (master, plain) = decrypt_vault(passphrase, &raw)?;
        let ring: KeyRing = serde_json::from_slice(&plain)
            .map_err(|e| vault_core::CoreError::Format(format!("keyring json: {e}")))?;
        let n = ring.entries.len();
        self.unlocked = Some(Unlocked {
            master,
            ring,
            vault_path: vault_path.to_path_buf(),
            raw,
            last_used: Instant::now(),
        });
        tracing::info!("vault unlocked: {} entries", n);
        Ok(n)
    }

    pub fn lock(&mut self) -> bool {
        let had = self.unlocked.take().is_some();
        if had {
            tracing::info!("vault locked, master key dropped");
        }
        had
    }

    /// Lock if idle past the threshold. Returns true if just locked.
    pub fn lock_if_idle(&mut self) -> bool {
        let idle = self.idle_lock_secs;
        if let Some(u) = &self.unlocked {
            if u.last_used.elapsed() > Duration::from_secs(idle) {
                tracing::info!("auto-lock after {}s idle", idle);
                return self.lock();
            }
        }
        false
    }

    pub fn touch(&mut self) {
        if let Some(u) = &mut self.unlocked {
            u.last_used = Instant::now();
        }
    }

    pub fn status(&self) -> LockState {
        match &self.unlocked {
            Some(u) => LockState::Unlocked {
                entries: u.ring.entries.len(),
                vault_version: vault_core::parse_header(&u.raw)
                    .map(|h| h.vault_version)
                    .unwrap_or(0),
            },
            None => LockState::Locked,
        }
    }

    pub fn with_ring<R>(&mut self, f: impl FnOnce(&mut Unlocked) -> R) -> Option<R> {
        let idle = self.idle_lock_secs;
        if let Some(u) = &self.unlocked {
            if u.last_used.elapsed() > Duration::from_secs(idle) {
                self.lock();
                return None;
            }
        }
        let u = self.unlocked.as_mut()?;
        u.last_used = Instant::now();
        Some(f(u))
    }

    /// Replace in-memory keyring + raw bytes (after add/rm) and bump nothing on disk;
    /// caller decides when to persist.
    pub fn update_ring(&mut self, ring: KeyRing, raw: Vec<u8>) {
        if let Some(u) = &mut self.unlocked {
            u.ring = ring;
            u.raw = raw;
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum LockState {
    Locked,
    Unlocked { entries: usize, vault_version: u64 },
}

/// Decrypt one entry's secret payload by id.
pub fn open_entry_secret(state: &Mutex<AgentState>, id: &str) -> Option<Vec<u8>> {
    let mut st = state.lock().ok()?;
    st.with_ring(|u| {
        let e: &Entry = u.ring.find(id)?;
        open_field(&u.master, &e.ciphertext).ok()
    })
    .flatten()
}
