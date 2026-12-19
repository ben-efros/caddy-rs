//! Memory-backed implementations of `CredentialStore` and `SessionStore`.
//!
//! Useful for testing and for in-process-only deployments. Data lives in
//! `RwLock<HashMap<String, Arc<serde_json::Value>>>` keyed by kid.
//! Both types implement the `CredentialStore` / `SessionStore` trait surfaces.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use crate::store::{
    AlertSink, AlertSinkError, CredentialStore, CredentialStoreError, GroupProvider,
    GroupProviderError, SessionStore, SessionStoreError,
};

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

    fn touch_counter(&self, kid: &str) -> Result<u64, CredentialStoreError> {
        // Read-modify-write under a single write lock so concurrent touches are serialized
        // and never lose an update (modify_user-style atomicity).
        let mut guard = self
            .store
            .write()
            .map_err(|e| CredentialStoreError::Store(format!("poisoned: {e}")))?;
        let current: u64 = guard
            .get(kid)
            .and_then(|v| v["counter"].as_u64())
            .unwrap_or(0);
        let next = current.saturating_add(1);
        guard.insert(
            kid.to_string(),
            Arc::new(serde_json::json!({"counter": next})),
        );
        Ok(next)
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

/// Memory-backed [`GroupProvider`].
///
/// Groups are stored as `HashMap<String, Vec<String>>` under `RwLock`.
pub struct MemoryGroupProvider {
    store: RwLock<HashMap<String, Vec<String>>>,
}

impl Default for MemoryGroupProvider {
    fn default() -> Self {
        Self {
            store: RwLock::new(HashMap::new()),
        }
    }
}

impl GroupProvider for MemoryGroupProvider {
    fn get_groups(&self, user_id: &str) -> Result<Vec<String>, GroupProviderError> {
        let guard = self
            .store
            .read()
            .map_err(|e| GroupProviderError::Store(format!("poisoned: {e}")))?;
        guard
            .get(user_id)
            .cloned()
            .ok_or(GroupProviderError::NotFound(user_id.to_string()))
    }

    fn list_users(&self) -> Result<Vec<String>, GroupProviderError> {
        let guard = self
            .store
            .read()
            .map_err(|e| GroupProviderError::Store(format!("poisoned: {e}")))?;
        Ok(guard.keys().cloned().collect())
    }
}

/// Memory-backed [`AlertSink`].
///
/// Stores emitted alerts in a `Vec` under `RwLock`, useful for testing that alerts were emitted.
pub struct MemoryAlertSink {
    alerts: RwLock<Vec<(String, String)>>,
}

impl Default for MemoryAlertSink {
    fn default() -> Self {
        Self {
            alerts: RwLock::new(Vec::new()),
        }
    }
}

impl AlertSink for MemoryAlertSink {
    fn emit(&self, severity: &str, message: &str) -> Result<(), AlertSinkError> {
        let mut guard = self
            .alerts
            .write()
            .map_err(|e| AlertSinkError::Emission(format!("poisoned: {e}")))?;
        guard.push((severity.to_string(), message.to_string()));
        Ok(())
    }
}

impl MemoryAlertSink {
    /// Allow tests to inspect emitted alerts.
    pub fn alerts(&self) -> Vec<(String, String)> {
        self.alerts
            .read()
            .map_err(|_| AlertSinkError::Emission("poisoned".to_string()))
            .unwrap()
            .clone()
    }
}
