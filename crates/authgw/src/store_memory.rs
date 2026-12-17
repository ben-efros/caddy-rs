//! Memory-backed implementations of `CredentialStore` and `SessionStore`.
//!
//! Useful for testing and for in-process-only deployments. Data lives in
//! `RwLock<HashMap<String, Arc<serde_json::Value>>>` keyed by kid.
//! Both types implement the `CredentialStore` / `SessionStore` trait surfaces.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use crate::store::{CredentialStore, CredentialStoreError, SessionStore, SessionStoreError};

/// Memory-backed [`CredentialStore`].
pub struct MemoryCredentialStore {
    store: RwLock<HashMap<String, Arc<serde_json::Value>>>,
}

impl Default for MemoryCredentialStore {
    fn default() -> Self {
        Self {
            store: RwLock::new(HashMap::new()),
        }
    }
}

impl CredentialStore for MemoryCredentialStore {
    fn get(&self, kid: &str) -> Result<Arc<serde_json::Value>, CredentialStoreError> {
        let guard = self
            .store
            .read()
            .map_err(|e| CredentialStoreError::Store(format!("poisoned: {e}")))?;
        guard
            .get(kid)
            .cloned()
            .ok_or(CredentialStoreError::NotFound(kid.to_string()))
    }

    fn put(&self, kid: String, credential: serde_json::Value) -> Result<(), CredentialStoreError> {
        let mut guard = self
            .store
            .write()
            .map_err(|e| CredentialStoreError::Store(format!("poisoned: {e}")))?;
        guard.insert(kid.clone(), Arc::new(credential));
        Ok(())
    }

    fn remove(&self, kid: &str) -> Result<(), CredentialStoreError> {
        let mut guard = self
            .store
            .write()
            .map_err(|e| CredentialStoreError::Store(format!("poisoned: {e}")))?;
        guard
            .remove(kid)
            .ok_or(CredentialStoreError::NotFound(kid.to_string()))?;
        Ok(())
    }

    fn list_kids(&self) -> Result<Vec<String>, CredentialStoreError> {
        let guard = self
            .store
            .read()
            .map_err(|e| CredentialStoreError::Store(format!("poisoned: {e}")))?;
        Ok(guard.keys().cloned().collect())
    }
}

/// Memory-backed [`SessionStore`].
pub struct MemorySessionStore {
    store: RwLock<HashMap<String, Arc<serde_json::Value>>>,
}

impl Default for MemorySessionStore {
    fn default() -> Self {
        Self {
            store: RwLock::new(HashMap::new()),
        }
    }
}

impl SessionStore for MemorySessionStore {
    fn get(&self, kid: &str) -> Result<Arc<serde_json::Value>, SessionStoreError> {
        let guard = self
            .store
            .read()
            .map_err(|e| SessionStoreError::Store(format!("poisoned: {e}")))?;
        guard
            .get(kid)
            .cloned()
            .ok_or(SessionStoreError::NotFound(kid.to_string()))
    }

    fn put(&self, kid: String, session: serde_json::Value) -> Result<(), SessionStoreError> {
        let mut guard = self
            .store
            .write()
            .map_err(|e| SessionStoreError::Store(format!("poisoned: {e}")))?;
        guard.insert(kid.clone(), Arc::new(session));
        Ok(())
    }

    fn remove(&self, kid: &str) -> Result<(), SessionStoreError> {
        let mut guard = self
            .store
            .write()
            .map_err(|e| SessionStoreError::Store(format!("poisoned: {e}")))?;
        guard
            .remove(kid)
            .ok_or(SessionStoreError::NotFound(kid.to_string()))?;
        Ok(())
    }

    fn list_kids(&self) -> Result<Vec<String>, SessionStoreError> {
        let guard = self
            .store
            .read()
            .map_err(|e| SessionStoreError::Store(format!("poisoned: {e}")))?;
        Ok(guard.keys().cloned().collect())
    }
}
