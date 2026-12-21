//! Pluggable storage trait boundaries for the auth gateway.
//!
//! This module defines trait interfaces (`CredentialStore`, `SessionStore`, `GroupProvider`,
//! `AlertSink`) so that alternative backends (Redis, Postgres, etc.) can be added later without
//! touching callers. Reference implementations (`FileCredentialStore`, `FileSessionStore`,
//! `MemoryCredentialStore`, `MemorySessionStore`) are provided in `store_file.rs` and
//! `store_memory.rs` and re-exported here.
//!
//! Atomic counter touch for passkey sign counters is also included here so that counter
//! monotonicity tests can operate on the same trait surface.

use std::sync::Arc;

use thiserror::Error;

// Re-export the trait implementations so callers can use `caddy_rs_authgw::FileCredentialStore` etc.
pub use crate::store_file::{
    FileAlertSink, FileCredentialStore, FileGroupProvider, FileSessionStore,
};
pub use crate::store_memory::{
    MemoryAlertSink, MemoryCredentialStore, MemoryGroupProvider, MemorySessionStore,
};

// Error variant for credential store operations.
#[derive(Debug, thiserror::Error)]
pub enum CredentialStoreError {
    #[error("no credential found for kid {0}")]
    NotFound(String),
    #[error("credential store error: {0}")]
    Store(String),
}

// Error variant for session store operations.
#[derive(Debug, thiserror::Error)]
pub enum SessionStoreError {
    #[error("no session found for kid {0}")]
    NotFound(String),
    #[error("session store error: {0}")]
    Store(String),
}

// Error variant for group provider operations.
#[derive(Debug, thiserror::Error)]
pub enum GroupProviderError {
    #[error("no groups found for user {0}")]
    NotFound(String),
    #[error("group provider error: {0}")]
    Store(String),
}

// Error variant for alert sink operations.
#[derive(Debug, thiserror::Error)]
pub enum AlertSinkError {
    #[error("failed to emit alert: {0}")]
    Emission(String),
}

/// Trait for credential storage and retrieval by kid.
pub trait CredentialStore: Send + Sync {
    /// Lookup a credential by kid, returning the credential data if found.
    fn get(&self, kid: &str) -> Result<Arc<serde_json::Value>, CredentialStoreError>;

    /// Store a credential by kid, replacing any existing entry.
    fn put(&self, kid: String, credential: serde_json::Value) -> Result<(), CredentialStoreError>;

    /// Remove a credential by kid.
    fn remove(&self, kid: &str) -> Result<(), CredentialStoreError>;

    /// List all kid keys currently stored.
    fn list_kids(&self) -> Result<Vec<String>, CredentialStoreError>;

    /// Atomically touch (increment) a passkey sign counter stored under `kid`.
    ///
    /// Reads the current counter value from the credential at `kid` (defaulting to 0 if absent
    /// or if the counter field is missing), increments it by one, and writes the new value back.
    /// The entire read-modify-write is atomic with respect to other callers of this method on the
    /// same store, so concurrent touches never produce a lost update. Returns the new counter
    /// value.
    ///
    /// This follows the same atomicity rules as `modify_user`: the operation either fully applies
    /// or not at all, and concurrent callers observe a monotonically increasing counter.
    fn touch_counter(&self, kid: &str) -> Result<u64, CredentialStoreError>;

    /// Atomically compare-and-swap a credential value.
    ///
    /// Replaces the current value at `kid` with `new` only if the current value equals `old`.
    /// The read and write happen under a single store-side lock so concurrent CAS operations on
    /// the same key are serialized: exactly one succeeds and the rest observe a mismatch and must
    /// retry with the freshly-read value. Returns an error if `kid` does not exist or if the
    /// current value differs from `old`.
    fn cas(
        &self,
        kid: &str,
        old: &serde_json::Value,
        new: serde_json::Value,
    ) -> Result<(), CredentialStoreError>;
}

/// Trait for session storage and retrieval by kid.
pub trait SessionStore: Send + Sync {
    /// Lookup a session by kid, returning the session data if found.
    fn get(&self, kid: &str) -> Result<Arc<serde_json::Value>, SessionStoreError>;

    /// Store a session by kid, replacing any existing entry.
    fn put(&self, kid: String, session: serde_json::Value) -> Result<(), SessionStoreError>;

    /// Remove a session by kid.
    fn remove(&self, kid: &str) -> Result<(), SessionStoreError>;

    /// List all kid keys currently stored.
    fn list_kids(&self) -> Result<Vec<String>, SessionStoreError>;
}

/// Trait for group lookup by user identifier.
pub trait GroupProvider: Send + Sync {
    /// Lookup groups for a user identified by the given user ID.
    fn get_groups(&self, user_id: &str) -> Result<Vec<String>, GroupProviderError>;

    /// List all user IDs that have group membership.
    fn list_users(&self) -> Result<Vec<String>, GroupProviderError>;
}

/// Trait for emitting alerts (e.g., security alerts, metrics).
pub trait AlertSink: Send + Sync {
    /// Emit an alert with the given severity and message.
    fn emit(&self, severity: &str, message: &str) -> Result<(), AlertSinkError>;
}

// GroupProvider and AlertSink reference implementations are provided in store_file.rs and
// store_memory.rs.

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn memory_credential_store_basic_crud() {
        let store = MemoryCredentialStore::default();
        let kid = "test-key";
        let value = serde_json::json!({"type": "passkey", "id": "abc123"});
        assert!(store.put(kid.to_string(), value.clone()).is_ok());
        let got = store.get(kid).expect("got credential");
        assert_eq!(&*got, &value);
        assert!(store.remove(kid).is_ok());
        assert!(store.get(kid).is_err());
        let kids = store.list_kids().expect("list kids");
        assert!(kids.is_empty());
    }

    #[test]
    fn memory_session_store_basic_crud() {
        let store = MemorySessionStore::default();
        let kid = "test-session";
        let value = serde_json::json!({"session_token": "xyz"});
        assert!(store.put(kid.to_string(), value.clone()).is_ok());
        let got = store.get(kid).expect("got session");
        assert_eq!(&*got, &value);
        assert!(store.remove(kid).is_ok());
        assert!(store.get(kid).is_err());
        let kids = store.list_kids().expect("list kids");
        assert!(kids.is_empty());
    }

    #[test]
    fn file_credential_store_basic_crud() {
        let dir = TempDir::new().expect("tempdir");
        let store = FileCredentialStore::open(dir.path()).expect("open store");
        let kid = "file-key";
        let value = serde_json::json!({"type": "passkey"});
        assert!(store.put(kid.to_string(), value.clone()).is_ok());
        let got = store.get(kid).expect("got credential");
        assert_eq!(&*got, &value);
        // Check file permissions
        let path = dir.path().join(format!("{kid}.json"));
        let metadata = std::fs::symlink_metadata(&path);
        assert!(metadata.is_ok_and(|m| m.permissions().mode() & 0o777 == 0o600));
        assert!(store.remove(kid).is_ok());
        let kids = store.list_kids().expect("list kids");
        assert!(kids.is_empty());
    }

    #[test]
    fn file_session_store_basic_crud() {
        let dir = TempDir::new().expect("tempdir");
        let store = FileSessionStore::open(dir.path()).expect("open store");
        let kid = "file-session";
        let value = serde_json::json!({"session_token": "xyz"});
        assert!(store.put(kid.to_string(), value.clone()).is_ok());
        let got = store.get(kid).expect("got session");
        assert_eq!(&*got, &value);
        let path = dir.path().join(format!("{kid}.json"));
        let metadata = std::fs::symlink_metadata(&path);
        assert!(metadata.is_ok_and(|m| m.permissions().mode() & 0o777 == 0o600));
        assert!(store.remove(kid).is_ok());
        let kids = store.list_kids().expect("list kids");
        assert!(kids.is_empty());
    }
}
