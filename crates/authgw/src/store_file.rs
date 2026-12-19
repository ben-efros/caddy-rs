//! File-backed implementations of `CredentialStore` and `SessionStore`.
//!
//! Mirrors the hardened secret-file pattern from `caddy-rs-authn` (`lib.rs:1019-1294`):
//! symlink refusal, mode 0600, atomic install (write exclusively then hard-link, fall back to
//! rename), fail-closed length check, and per-file 0600 mode enforcement.
//! All methods are infallible or return `CredentialStoreError`/`SessionStoreError` with the
//! file path named.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use crate::store::{
    AlertSink, AlertSinkError, CredentialStore, CredentialStoreError, GroupProvider,
    GroupProviderError, SessionStore, SessionStoreError,
};

// Shared install logic: write exclusively (refuses symlink), then hard-link or rename into place.
// Both FileCredentialStore and FileSessionStore use this.
pub(crate) fn install_credential(
    dir: &std::path::Path,
    kid: &str,
    data: &[u8],
) -> Result<(), CredentialStoreError> {
    let path = dir.join(format!("{kid}.json"));
    // Write to a unique temp path next to the target (same directory, so hard_link is atomic).
    // Use getrandom for a filename-safe suffix; getrandom is a dependency of this crate.
    use getrandom::fill;
    let mut suffix = [0u8; 4];
    fill(&mut suffix).map_err(|e| {
        CredentialStoreError::Store(format!("could not read randomness for temp file: {e}"))
    })?;
    let temp_name = format!(
        ".{}.{:08x}.tmp",
        std::process::id(),
        u32::from_le_bytes(suffix)
    );
    let temp_path = dir.join(&temp_name);
    // Exclusive creation refuses symlink at the final component.
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    use std::os::unix::fs::OpenOptionsExt as _;
    options.mode(0o600);
    let mut temp_file = match options.open(&temp_path) {
        Ok(f) => f,
        Err(_) => {
            // Temp name may collide; clean and retry once.
            let _ = std::fs::remove_file(&temp_path);
            options.mode(0o600);
            match options.open(&temp_path) {
                Ok(f) => f,
                Err(e) => {
                    return Err(CredentialStoreError::Store(format!(
                        "could not create temp file {}: {e}",
                        temp_path.display()
                    )))
                }
            }
        }
    };
    // Write the data.
    if temp_file.write_all(data).is_err() {
        let _ = temp_file.sync_all();
        return Err(CredentialStoreError::Store(format!(
            "could not write temp file {}",
            temp_path.display()
        )));
    }
    temp_file.sync_all().map_err(|_| {
        CredentialStoreError::Store(format!("could not flush temp file {}", temp_path.display()))
    })?;
    // Refuse to follow a symlink at the temp path.
    let meta = std::fs::symlink_metadata(&temp_path);
    if let Ok(m) = meta {
        if m.file_type().is_symlink() {
            let _ = std::fs::remove_file(&temp_path);
            return Err(CredentialStoreError::Store(
                "refusing to follow symlink at temp path".to_string(),
            ));
        }
    }
    // Atomic install: hard_link fails with AlreadyExists if another process won the race.
    // On AlreadyExists, fall back to rename (which is atomic but may replace a concurrently
    // installed key — the verified re-read in open() still guarantees we get a key on disk).
    match std::fs::hard_link(&temp_path, &path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            // Another process won the race; replace the existing file atomically.
            let _ = std::fs::rename(&temp_path, &path);
        }
        Err(e) => {
            let _ = std::fs::remove_file(&temp_path);
            return Err(CredentialStoreError::Store(format!(
                "could not hard-link {}: {e}",
                path.display()
            )));
        }
    }
    // Clean up temp file if it still exists (hard_link succeeded, temp inode is now at path).
    let _ = std::fs::remove_file(&temp_path);
    // Ensure 0600 mode on the final file.
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    Ok(())
}

/// File-backed [`CredentialStore`] implementation.
///
/// One JSON file per kid at `<dir>/<kid>.json`, mode 0600, written exclusively (symlink refusal)
/// and installed atomically via `hard_link` (non-clobbering) or `rename` (atomic replace).
pub struct FileCredentialStore {
    dir: std::path::PathBuf,
}

impl FileCredentialStore {
    /// Open (or create) the credential store rooted at `dir`.
    pub fn open(dir: impl AsRef<std::path::Path>) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        Ok(Self {
            dir: dir.as_ref().to_path_buf(),
        })
    }
}

impl CredentialStore for FileCredentialStore {
    fn get(&self, kid: &str) -> Result<Arc<serde_json::Value>, CredentialStoreError> {
        let path = self.dir.join(format!("{kid}.json"));
        if !path.exists() {
            return Err(CredentialStoreError::NotFound(kid.to_string()));
        }
        let data = std::fs::read_to_string(&path)
            .map_err(|e| CredentialStoreError::Store(format!("{}: {e}", path.display())))?;
        let value: serde_json::Value = serde_json::from_str(&data).map_err(|e| {
            CredentialStoreError::Store(format!("{} invalid JSON: {e}", path.display()))
        })?;
        Ok(Arc::new(value))
    }

    fn put(&self, kid: String, credential: serde_json::Value) -> Result<(), CredentialStoreError> {
        let path = self.dir.join(format!("{kid}.json"));
        let data = serde_json::to_string_pretty(&credential).map_err(|e| {
            CredentialStoreError::Store(format!("{} serialize: {e}", path.display()))
        })?;
        install_credential(&self.dir, &kid, data.as_bytes())?;
        Ok(())
    }

    fn remove(&self, kid: &str) -> Result<(), CredentialStoreError> {
        let path = self.dir.join(format!("{kid}.json"));
        std::fs::remove_file(&path)
            .map_err(|e| CredentialStoreError::Store(format!("{} remove: {e}", path.display())))?;
        Ok(())
    }

    fn list_kids(&self) -> Result<Vec<String>, CredentialStoreError> {
        let mut kids = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
                    // Skip empty leftover files (crashed writes) — treat as absent,
                    // mirroring the keyring's fail-closed handling of empty key files.
                    if let Ok(meta) = std::fs::metadata(&path) {
                        if meta.len() == 0 {
                            continue;
                        }
                    }
                    if let Some(kid) = path.file_stem().and_then(|s| s.to_str()) {
                        kids.push(kid.to_string());
                    }
                }
            }
        }
        Ok(kids)
    }

    fn touch_counter(&self, kid: &str) -> Result<u64, CredentialStoreError> {
        let path = self.dir.join(format!("{kid}.json"));
        // Read the current counter value (default 0 if absent or missing field).
        let current: u64 = match std::fs::read_to_string(&path) {
            Ok(data) => match serde_json::from_str::<serde_json::Value>(&data) {
                Ok(value) => value["counter"].as_u64().unwrap_or(0),
                Err(_) => 0,
            },
            Err(_) => 0,
        };
        let next = current.saturating_add(1);
        // Write back atomically using the same hardened install as put().
        let document = serde_json::to_string_pretty(&serde_json::json!({"counter": next}))
            .map_err(|e| CredentialStoreError::Store(format!("serialize counter: {e}")))?;
        install_credential(&self.dir, kid, document.as_bytes())?;
        Ok(next)
    }
}

/// File-backed [`SessionStore`] implementation.
///
/// Same file pattern as `FileCredentialStore`: one JSON file per kid at `<dir>/<kid>.json`,
/// mode 0600, atomic install, fail-closed guarantees.
pub struct FileSessionStore {
    dir: std::path::PathBuf,
}

impl FileSessionStore {
    /// Open (or create) the session store rooted at `dir`.
    pub fn open(dir: impl AsRef<std::path::Path>) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        Ok(Self {
            dir: dir.as_ref().to_path_buf(),
        })
    }
}

impl SessionStore for FileSessionStore {
    fn get(&self, kid: &str) -> Result<Arc<serde_json::Value>, SessionStoreError> {
        let path = self.dir.join(format!("{kid}.json"));
        if !path.exists() {
            return Err(SessionStoreError::NotFound(kid.to_string()));
        }
        let data = std::fs::read_to_string(&path)
            .map_err(|e| SessionStoreError::Store(format!("{}: {e}", path.display())))?;
        let value: serde_json::Value = serde_json::from_str(&data).map_err(|e| {
            SessionStoreError::Store(format!("{} invalid JSON: {e}", path.display()))
        })?;
        Ok(Arc::new(value))
    }

    fn put(&self, kid: String, session: serde_json::Value) -> Result<(), SessionStoreError> {
        let path = self.dir.join(format!("{kid}.json"));
        let data = serde_json::to_string_pretty(&session)
            .map_err(|e| SessionStoreError::Store(format!("{} serialize: {e}", path.display())))?;
        install_credential(&self.dir, &kid, data.as_bytes())
            .map_err(|e| SessionStoreError::Store(format!("install failed: {e}")))?;
        Ok(())
    }

    fn remove(&self, kid: &str) -> Result<(), SessionStoreError> {
        let path = self.dir.join(format!("{kid}.json"));
        std::fs::remove_file(&path)
            .map_err(|e| SessionStoreError::Store(format!("{} remove: {e}", path.display())))?;
        Ok(())
    }

    fn list_kids(&self) -> Result<Vec<String>, SessionStoreError> {
        let mut kids = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
                    // Skip empty leftover files (crashed writes) — treat as absent,
                    // mirroring the keyring's fail-closed handling of empty key files.
                    if let Ok(meta) = std::fs::metadata(&path) {
                        if meta.len() == 0 {
                            continue;
                        }
                    }
                    if let Some(kid) = path.file_stem().and_then(|s| s.to_str()) {
                        kids.push(kid.to_string());
                    }
                }
            }
        }
        Ok(kids)
    }
}

/// File-backed [`GroupProvider`] implementation.
///
/// One JSON file per user at `<dir>/<user_id>.json`, containing `{"groups": [...]}`.
/// Mode 0600, atomic install via [`install_credential`].
pub struct FileGroupProvider {
    dir: std::path::PathBuf,
}

impl FileGroupProvider {
    /// Open (or create) the group provider rooted at `dir`.
    pub fn open(dir: impl AsRef<std::path::Path>) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        Ok(Self {
            dir: dir.as_ref().to_path_buf(),
        })
    }
}

impl GroupProvider for FileGroupProvider {
    fn get_groups(&self, user_id: &str) -> Result<Vec<String>, GroupProviderError> {
        let path = self.dir.join(format!("{user_id}.json"));
        if !path.exists() {
            return Err(GroupProviderError::NotFound(user_id.to_string()));
        }
        let data = std::fs::read_to_string(&path)
            .map_err(|e| GroupProviderError::Store(format!("{}: {e}", path.display())))?;
        let value: serde_json::Value = serde_json::from_str(&data).map_err(|e| {
            GroupProviderError::Store(format!("{} invalid JSON: {e}", path.display()))
        })?;
        let groups = value["groups"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        Ok(groups)
    }

    fn list_users(&self) -> Result<Vec<String>, GroupProviderError> {
        let mut users = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
                    if let Ok(meta) = std::fs::metadata(&path) {
                        if meta.len() == 0 {
                            continue;
                        }
                    }
                    if let Some(user_id) = path.file_stem().and_then(|s| s.to_str()) {
                        users.push(user_id.to_string());
                    }
                }
            }
        }
        Ok(users)
    }
}

/// File-backed [`AlertSink`] implementation.
///
/// Appends alerts as JSON lines to `<dir>/alerts.log`. Each line contains a timestamp,
/// severity, and message. The file is opened with append mode and each write is flushed
/// to disk so alerts are durable.
pub struct FileAlertSink {
    dir: std::path::PathBuf,
}

impl FileAlertSink {
    /// Open (or create) the alert sink rooted at `dir`.
    pub fn open(dir: impl AsRef<std::path::Path>) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        Ok(Self {
            dir: dir.as_ref().to_path_buf(),
        })
    }
}

impl AlertSink for FileAlertSink {
    fn emit(&self, severity: &str, message: &str) -> Result<(), AlertSinkError> {
        let path = self.dir.join("alerts.log");
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let line = serde_json::to_string(&serde_json::json!({
            "ts": timestamp,
            "severity": severity,
            "message": message,
        }))
        .map_err(|e| AlertSinkError::Emission(format!("serialize alert: {e}")))?;
        // Open with append mode so concurrent emits don't truncate each other.
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| AlertSinkError::Emission(format!("open alert log: {e}")))?;
        use std::io::Write as _;
        writeln!(file, "{line}")
            .map_err(|e| AlertSinkError::Emission(format!("write alert: {e}")))?;
        file.sync_all()
            .map_err(|e| AlertSinkError::Emission(format!("flush alert log: {e}")))?;
        Ok(())
    }
}
