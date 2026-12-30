use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EntryKind {
    Ssh { comment: String, public_key: String },
    ApiKey { service: String, env: String },
}

impl EntryKind {
    pub fn label(&self) -> String {
        match self {
            EntryKind::Ssh { comment, .. } => format!("ssh:{comment}"),
            EntryKind::ApiKey { service, env } => format!("api:{service}/{env}"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub kind: EntryKind,
    pub ciphertext: Vec<u8>,
    pub version: u64,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct KeyRing {
    pub entries: Vec<Entry>,
}

pub fn new_id() -> String {
    let mut buf = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

impl KeyRing {
    pub fn find(&self, id: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.id == id)
    }

    pub fn find_mut(&mut self, id: &str) -> Option<&mut Entry> {
        self.entries.iter_mut().find(|e| e.id == id)
    }

    pub fn remove(&mut self, id: &str) -> Result<Entry> {
        let pos = self
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| CoreError::NotFound(id.to_string()))?;
        Ok(self.entries.remove(pos))
    }

    pub fn upsert(&mut self, entry: Entry) {
        match self.find_mut(&entry.id) {
            Some(existing) => *existing = entry,
            None => self.entries.push(entry),
        }
    }

    pub fn max_version(&self) -> u64 {
        self.entries.iter().map(|e| e.version).max().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upsert_find_remove() {
        let mut ring = KeyRing::default();
        let e = Entry {
            id: new_id(),
            kind: EntryKind::ApiKey {
                service: "gateway".into(),
                env: "prod".into(),
            },
            ciphertext: vec![1, 2, 3],
            version: 1,
            updated_at: 0,
        };
        let id = e.id.clone();
        ring.upsert(e);
        assert!(ring.find(&id).is_some());
        assert_eq!(ring.max_version(), 1);
        assert!(ring.remove(&id).is_ok());
        assert!(ring.remove(&id).is_err());
    }
}
