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
#[derive(Clone, Default)]
pub struct MemoryCredentialStore {
    store: Arc<RwLock<HashMap<String, Arc<serde_json::Value>>>>,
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

    fn cas(
        &self,
        kid: &str,
        old: &serde_json::Value,
        new: serde_json::Value,
    ) -> Result<(), CredentialStoreError> {
        // Single write lock: read and conditional write happen atomically, so concurrent
        // CAS operations on the same key are serialized and at most one succeeds.
        let mut guard = self
            .store
            .write()
            .map_err(|e| CredentialStoreError::Store(format!("poisoned: {e}")))?;
        let current = guard
            .get(kid)
            .ok_or(CredentialStoreError::NotFound(kid.to_string()))?;
        if **current != *old {
            return Err(CredentialStoreError::Store(format!(
                "CAS mismatch for kid {kid}: current value changed"
            )));
        }
        guard.insert(kid.to_string(), Arc::new(new));
        Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn cas_succeeds_when_current_matches() {
        let store = MemoryCredentialStore::default();
        let kid = "cas-key";
        store
            .put(kid.to_string(), json!({"counter": 5}))
            .expect("put credential");

        let current = store.get(kid).expect("get credential");
        assert_eq!(current["counter"].as_u64(), Some(5));

        assert!(store.cas(kid, &current, json!({"counter": 6})).is_ok());
        let updated = store.get(kid).expect("get updated credential");
        assert_eq!(updated["counter"].as_u64(), Some(6));
    }

    #[test]
    fn cas_fails_when_current_changed() {
        let store = MemoryCredentialStore::default();
        let kid = "cas-key-2";
        store
            .put(kid.to_string(), json!({"counter": 5}))
            .expect("put credential");

        let old = store.get(kid).expect("get credential");
        // Change the value out from under the CAS.
        store
            .put(kid.to_string(), json!({"counter": 9}))
            .expect("put changed credential");

        let err = store
            .cas(kid, &old, json!({"counter": 6}))
            .expect_err("CAS should fail");
        assert!(matches!(err, CredentialStoreError::Store(_)));

        // Value should still be 9, not 6.
        let current = store.get(kid).expect("get credential");
        assert_eq!(current["counter"].as_u64(), Some(9));
    }

    #[test]
    fn cas_fails_for_missing_kid() {
        let store = MemoryCredentialStore::default();
        let err = store
            .cas("missing", &json!({"counter": 0}), json!({"counter": 1}))
            .expect_err("CAS should fail for missing kid");
        assert!(matches!(err, CredentialStoreError::NotFound(_)));
    }

    #[test]
    fn cas_concurrent_updates_do_not_lose_updates() {
        let store = MemoryCredentialStore::default();
        let kid = "concurrent-cred";
        store
            .put(kid.to_string(), json!({"counter": 0}))
            .expect("put credential");

        let mut handles = Vec::new();
        for _ in 0..10 {
            let store = store.clone();
            let kid = kid.to_string();
            handles.push(std::thread::spawn(move || {
                for _ in 0..100 {
                    loop {
                        let doc = store.get(&kid).expect("get credential");
                        let current: u64 = doc["counter"].as_u64().unwrap_or(0);
                        let next = current + 1;
                        match store.cas(&kid, doc.as_ref(), json!({"counter": next})) {
                            Ok(()) => break,
                            Err(_) => continue, // retry with fresh value
                        }
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let final_value = store.get(kid).expect("get final credential");
        assert_eq!(
            final_value["counter"].as_u64(),
            Some(1000),
            "all 1000 concurrent increments must be applied"
        );
    }
}
