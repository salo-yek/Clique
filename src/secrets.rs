//! API key storage.
//!
//! Lookup order: environment variable (e.g. `MISTRAL_API_KEY`) → encrypted store.
//!
//! The store is AES-256-GCM encrypted with a random key kept in a separate, owner-only
//! file in the data directory. That keeps keys out of plain-text config files and backups
//! of the config folder; it does not protect against malware running as your user
//! (nothing short of an OS keychain prompt does). This replaces the old Windows-only DPAPI
//! store, which crashed on Linux and macOS.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::RngCore;
use std::collections::BTreeMap;
use std::path::PathBuf;

pub struct Secrets {
    store_path: PathBuf,
    key_path: PathBuf,
    values: BTreeMap<String, String>,
}

impl Secrets {
    pub fn load() -> Secrets {
        let cfg = crate::config::config_dir();
        let data = crate::config::data_dir();
        let mut s = Secrets {
            store_path: cfg.join("secrets.enc"),
            key_path: data.join("secret.key"),
            values: BTreeMap::new(),
        };
        if let Ok(v) = s.read_store() {
            s.values = v;
        }
        s
    }

    /// Key for a provider id: env var wins, then the encrypted store.
    pub fn get(&self, id: &str, env: Option<&str>) -> Option<String> {
        if let Some(var) = env {
            if let Ok(v) = std::env::var(var) {
                if !v.trim().is_empty() {
                    return Some(v.trim().to_string());
                }
            }
        }
        self.values.get(id).cloned()
    }

    pub fn source(&self, id: &str, env: Option<&str>) -> Option<&'static str> {
        if let Some(var) = env {
            if std::env::var(var)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false)
            {
                return Some("env");
            }
        }
        self.values.contains_key(id).then_some("saved")
    }

    pub fn set(&mut self, id: &str, value: &str) -> Result<()> {
        self.values.insert(id.to_string(), value.trim().to_string());
        self.write_store()
    }

    pub fn remove(&mut self, id: &str) -> Result<bool> {
        let had = self.values.remove(id).is_some();
        self.write_store()?;
        Ok(had)
    }

    fn master_key(&self, create: bool) -> Result<[u8; 32]> {
        if let Ok(text) = std::fs::read_to_string(&self.key_path) {
            let bytes = B64.decode(text.trim()).context("corrupt secret.key")?;
            return bytes.try_into().map_err(|_| anyhow!("corrupt secret.key"));
        }
        if !create {
            return Err(anyhow!("no key"));
        }
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        if let Some(dir) = self.key_path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        write_private(&self.key_path, B64.encode(key).as_bytes())?;
        Ok(key)
    }

    fn read_store(&self) -> Result<BTreeMap<String, String>> {
        let blob = std::fs::read(&self.store_path)?;
        if blob.len() < 13 {
            return Err(anyhow!("store too short"));
        }
        let key = self.master_key(false)?;
        let cipher = Aes256Gcm::new(&key.into());
        let (nonce, ct) = blob.split_at(12);
        let plain = cipher
            .decrypt(Nonce::from_slice(nonce), ct)
            .map_err(|_| anyhow!("could not decrypt secrets (key changed?)"))?;
        Ok(serde_json::from_slice(&plain)?)
    }

    fn write_store(&self) -> Result<()> {
        let key = self.master_key(true)?;
        let cipher = Aes256Gcm::new(&key.into());
        let mut nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let plain = serde_json::to_vec(&self.values)?;
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), plain.as_slice())
            .map_err(|_| anyhow!("encryption failed"))?;
        let mut blob = nonce.to_vec();
        blob.extend(ct);
        if let Some(dir) = self.store_path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        write_private(&self.store_path, &blob)
    }
}

fn write_private(path: &PathBuf, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)?;
        Ok(())
    }
}

/// Show `sk-…abcd` style hints without revealing the key.
pub fn mask(key: &str) -> String {
    let n = key.chars().count();
    if n <= 8 {
        return "••••".into();
    }
    let tail: String = key.chars().skip(n - 4).collect();
    format!("••••{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Secrets {
            store_path: dir.path().join("s.enc"),
            key_path: dir.path().join("k"),
            values: BTreeMap::new(),
        };
        s.set("mistral", "abc123secret").unwrap();
        let back = s.read_store().unwrap();
        assert_eq!(back.get("mistral").unwrap(), "abc123secret");
        let raw = std::fs::read(dir.path().join("s.enc")).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("abc123secret"));
    }

    #[test]
    fn masks() {
        assert_eq!(mask("sk-1234567890abcd"), "••••abcd");
        assert_eq!(mask("short"), "••••");
    }
}
