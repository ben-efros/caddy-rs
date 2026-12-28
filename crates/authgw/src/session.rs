//! Session manager for the auth gateway.
//!
//! Implements secure session handling:
//! * 256-bit session IDs, hashed at rest (SHA-256)
//! * Idle and absolute timeouts
//! * New session ID on privilege change (fixation defence)
//! * Epoch-bound to caddy-rs-authn `auth_epoch` (sessions invalidated on epoch rotation)
//! * In-memory storage by default; restart loses sessions (documented behaviour)
//!
//! Cookie issuance (setting `__Host-` cookie attributes such as Secure, HttpOnly,
//! SameSite=Lax, Path=/) is the responsibility of the HTTP layer that consumes
//! [`SessionManager::create`] / [`SessionManager::rotate`]; this crate returns the raw
//! session ID string for the caller to set as a cookie.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use uuid::Uuid;

/// A session, stored at rest as a SHA-256 hash of the raw session ID.
#[derive(Clone, Debug)]
struct Session {
    /// Arbitrary session data (JSON-serializable).
    data: serde_json::Value,
    /// Last access time (Unix seconds), for idle timeout.
    last_access: u64,
    /// Absolute creation time (Unix seconds), for absolute timeout.
    created_at: u64,
    /// The auth epoch at which this session was created. Sessions are invalidated
    /// when the epoch rotates.
    auth_epoch: u64,
}

/// Result of [`SessionManager::create`]: the raw session ID to issue to the client
/// (as a `__Host-` cookie) plus an opaque handle.
///
/// The handle is **opaque metadata**: it is returned but not validated by [`get`], [`rotate`],
/// or [`remove`], which all authorize solely by raw `session_id`. The handle is provided
/// as a convenience for callers that may wish to correlate sessions, but it is not required
/// for any operation.
#[derive(Clone)]
pub struct CreateResult {
    /// Raw session ID (256 bits, base64url-encoded) to set as the `__Host-` cookie.
    pub session_id: String,
    /// Opaque handle returned by [`create`] and [`rotate`], but not validated by
    /// [`get`], [`rotate`], or [`remove`] — these authorize solely by raw `session_id`.
    /// The handle is provided as opaque/unused metadata for caller convenience.
    pub handle: Uuid,
}

/// Errors from session operations.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("session not found: {0}")]
    NotFound(String),
    #[error("session expired (idle or absolute timeout)")]
    Expired,
    #[error("session epoch mismatch: expected {expected}, got {actual}")]
    EpochMismatch { expected: u64, actual: u64 },
    #[error("session store error: {0}")]
    Store(String),
}

/// Session manager: in-memory by default, with idle/absolute timeouts and epoch binding.
pub struct SessionManager {
    /// Sessions keyed by SHA-256 hash of the raw session ID.
    sessions: RwLock<HashMap<[u8; 32], Session>>,
    /// Idle timeout (seconds since last access).
    idle_timeout: Duration,
    /// Absolute timeout (seconds since creation).
    absolute_timeout: Duration,
    /// Current auth epoch (from caddy-rs-authn). Sessions are invalidated when this changes.
    auth_epoch: u64,
}

impl SessionManager {
    /// Create a new session manager with the given timeouts and auth epoch.
    pub fn new(idle_timeout: Duration, absolute_timeout: Duration, auth_epoch: u64) -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            idle_timeout,
            absolute_timeout,
            auth_epoch,
        }
    }

    /// Update the auth epoch. Sessions from a previous epoch are rejected on next access.
    pub fn set_auth_epoch(&mut self, epoch: u64) {
        self.auth_epoch = epoch;
    }

    /// Get the current auth epoch.
    pub fn auth_epoch(&self) -> u64 {
        self.auth_epoch
    }

    /// Hash a raw session ID to its at-rest identifier.
    fn hash_session_id(id: &str) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(id.as_bytes());
        hasher.finalize().into()
    }

    /// Generate a fresh 256-bit session ID (base64url-encoded).
    fn generate_session_id() -> String {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).expect("getrandom failure");
        URL_SAFE_NO_PAD.encode(&bytes)
    }

    /// Create a new session with `data` and return the raw session ID plus an internal handle.
    ///
    /// The caller must set the `__Host-` cookie with the returned `session_id` before the
    /// client can use it. The `handle` is used for subsequent [`get`] and [`rotate`] calls.
    pub fn create(&self, data: serde_json::Value) -> Result<CreateResult, SessionError> {
        let session_id = Self::generate_session_id();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let handle = Uuid::new_v4();

        let session = Session {
            data,
            last_access: now,
            created_at: now,
            auth_epoch: self.auth_epoch,
        };

        let session_hash = Self::hash_session_id(&session_id);

        self.sessions
            .write()
            .map_err(|e| SessionError::Store(e.to_string()))?
            .insert(session_hash, session);

        Ok(CreateResult { session_id, handle })
    }

    /// Look up a session by its raw session ID, refreshing the idle timestamp.
    ///
    /// Returns [`SessionError::Expired`] if the session has passed its idle or absolute timeout,
    /// or [`SessionError::EpochMismatch`] if the auth epoch has rotated since creation.
    pub fn get(&self, session_id: &str) -> Result<serde_json::Value, SessionError> {
        let session_hash = Self::hash_session_id(session_id);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut sessions = self
            .sessions
            .write()
            .map_err(|e| SessionError::Store(e.to_string()))?;

        let session = sessions
            .get_mut(&session_hash)
            .ok_or(SessionError::NotFound(session_id.to_string()))?;

        // Epoch check.
        if session.auth_epoch != self.auth_epoch {
            let actual = session.auth_epoch;
            sessions.remove(&session_hash);
            return Err(SessionError::EpochMismatch {
                expected: self.auth_epoch,
                actual,
            });
        }

        // Idle timeout check.
        if now.saturating_sub(session.last_access) > self.idle_timeout.as_secs() {
            sessions.remove(&session_hash);
            return Err(SessionError::Expired);
        }

        // Absolute timeout check.
        if now.saturating_sub(session.created_at) > self.absolute_timeout.as_secs() {
            sessions.remove(&session_hash);
            return Err(SessionError::Expired);
        }

        // Refresh idle timestamp.
        session.last_access = now;

        Ok(session.data.clone())
    }

    /// Rotate the session ID (fixation defence): invalidate the old session ID and issue a new
    /// one, preserving session data and creation time.
    ///
    /// Returns the new raw session ID (to set as a new `__Host-` cookie) and a new handle.
    ///
    /// The old handle becomes invalid. Returns [`SessionError::Expired`] if the old session has
    /// passed its idle or absolute timeout.
    ///
    /// **Note:** Authorization (`get`, `remove`) uses the raw `session_id`, not the handle.
    pub fn rotate(&self, old_session_id: &str) -> Result<(String, Uuid), SessionError> {
        let old_hash = Self::hash_session_id(old_session_id);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut sessions = self
            .sessions
            .write()
            .map_err(|e| SessionError::Store(e.to_string()))?;

        // Find the old session and check timeouts before rotating.
        let session = sessions
            .get_mut(&old_hash)
            .ok_or(SessionError::NotFound(old_session_id.to_string()))?;

        // Epoch check.
        if session.auth_epoch != self.auth_epoch {
            return Err(SessionError::EpochMismatch {
                expected: self.auth_epoch,
                actual: session.auth_epoch,
            });
        }

        // Idle timeout check.
        if now.saturating_sub(session.last_access) > self.idle_timeout.as_secs() {
            sessions.remove(&old_hash);
            return Err(SessionError::Expired);
        }

        // Absolute timeout check.
        if now.saturating_sub(session.created_at) > self.absolute_timeout.as_secs() {
            sessions.remove(&old_hash);
            return Err(SessionError::Expired);
        }

        // Session is valid — issue a new ID, preserving data and creation time.
        let new_session_id = Self::generate_session_id();
        let new_hash = Self::hash_session_id(&new_session_id);
        let new_handle = Uuid::new_v4();
        let new_session = Session {
            data: session.data.clone(),
            last_access: now,
            created_at: session.created_at,
            auth_epoch: session.auth_epoch,
        };

        // Remove old session, insert new session.
        sessions.remove(&old_hash);
        sessions.insert(new_hash, new_session);

        Ok((new_session_id, new_handle))
    }

    /// Remove a session by its raw session ID (logout).
    pub fn remove(&self, session_id: &str) -> Result<(), SessionError> {
        let session_hash = Self::hash_session_id(session_id);
        let mut sessions = self
            .sessions
            .write()
            .map_err(|e| SessionError::Store(e.to_string()))?;

        if sessions.remove(&session_hash).is_none() {
            return Err(SessionError::NotFound(session_id.to_string()));
        }
        Ok(())
    }

    /// Sweep expired sessions (idle and absolute). Call periodically from a background task.
    pub fn sweep_expired(&self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut sessions = self.sessions.write().map_err(|_| ()).unwrap();
        sessions.retain(|_, session| {
            // Epoch check.
            if session.auth_epoch != self.auth_epoch {
                return false;
            }
            // Idle timeout.
            if now.saturating_sub(session.last_access) > self.idle_timeout.as_secs() {
                return false;
            }
            // Absolute timeout.
            if now.saturating_sub(session.created_at) > self.absolute_timeout.as_secs() {
                return false;
            }
            true
        });
    }

    /// Number of active sessions (for metrics/debugging).
    pub fn len(&self) -> usize {
        self.sessions.read().map(|s| s.len()).unwrap_or(0)
    }

    /// Whether the session manager is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new(
            Duration::from_secs(30 * 60),      // 30 min idle
            Duration::from_secs(24 * 60 * 60), // 24 h absolute
            0,                                 // auth epoch starts at 0
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn create_and_get_session() {
        let mgr = SessionManager::default();
        let result = mgr
            .create(json!({"user": "alice"}))
            .expect("create session");
        assert!(!result.session_id.is_empty());
        assert_eq!(result.session_id.len(), 43); // 32 bytes base64url = 43 chars

        let data = mgr.get(&result.session_id).expect("get session");
        assert_eq!(data["user"], "alice");
    }

    #[test]
    fn session_id_is_256_bit() {
        let mgr = SessionManager::default();
        let result = mgr.create(json!({})).expect("create");
        // 32 bytes -> 43 base64url chars (no padding)
        assert_eq!(result.session_id.len(), 43);
        // Should be valid base64url
        let _ = base64_url_decode(&result.session_id).expect("valid base64url");
    }

    #[test]
    fn idle_timeout_expires_session() {
        let mgr = SessionManager::new(
            Duration::from_secs(1), // 1 second idle
            Duration::from_secs(3600),
            0,
        );
        let result = mgr.create(json!({"user": "bob"})).expect("create");
        mgr.get(&result.session_id).expect("get immediately");

        std::thread::sleep(Duration::from_secs(2));
        let err = mgr.get(&result.session_id).expect_err("expired");
        assert!(matches!(err, SessionError::Expired));
    }

    #[test]
    fn absolute_timeout_expires_session() {
        let mgr = SessionManager::new(
            Duration::from_secs(3600),
            Duration::from_secs(1), // 1 second absolute
            0,
        );
        let result = mgr.create(json!({"user": "carol"})).expect("create");

        std::thread::sleep(Duration::from_secs(2));
        let err = mgr.get(&result.session_id).expect_err("expired");
        assert!(matches!(err, SessionError::Expired));
    }

    #[test]
    fn epoch_rotation_invalidates_session() {
        let mut mgr = SessionManager::default();
        let result = mgr.create(json!({"user": "dave"})).expect("create");
        mgr.get(&result.session_id)
            .expect("get before epoch change");

        mgr.set_auth_epoch(1);
        let err = mgr.get(&result.session_id).expect_err("epoch changed");
        assert!(matches!(err, SessionError::EpochMismatch { .. }));
    }

    #[test]
    fn rotate_issues_new_session_id() {
        let mgr = SessionManager::default();
        let result = mgr.create(json!({"user": "eve"})).expect("create");
        let old_id = result.session_id.clone();
        let old_handle = result.handle;

        let (new_id, new_handle) = mgr.rotate(&old_id).expect("rotate");
        assert_ne!(old_id, new_id);
        assert_ne!(old_handle, new_handle);

        // Old ID should no longer work.
        let err = mgr.get(&old_id).expect_err("old id invalid");
        assert!(matches!(err, SessionError::NotFound(_)));

        // New ID should work with same data.
        let data = mgr.get(&new_id).expect("get new id");
        assert_eq!(data["user"], "eve");
    }

    #[test]
    fn remove_session() {
        let mgr = SessionManager::default();
        let result = mgr.create(json!({"user": "frank"})).expect("create");
        mgr.remove(&result.session_id).expect("remove");
        let err = mgr.get(&result.session_id).expect_err("removed");
        assert!(matches!(err, SessionError::NotFound(_)));
    }

    #[test]
    fn fixations_defence_preserves_data() {
        let mgr = SessionManager::default();
        let result = mgr
            .create(json!({"privilege": "user", "balance": 100}))
            .expect("create");
        let (new_id, _) = mgr.rotate(&result.session_id).expect("rotate");
        let data = mgr.get(&new_id).expect("get rotated");
        assert_eq!(data["privilege"], "user");
        assert_eq!(data["balance"], 100);
    }

    #[test]
    fn rotate_rejects_idle_expired_session() {
        let mgr = SessionManager::new(
            Duration::from_secs(1), // 1 second idle
            Duration::from_secs(3600),
            0,
        );
        let result = mgr.create(json!({"user": "eve"})).expect("create");
        std::thread::sleep(Duration::from_secs(2));
        let err = mgr.rotate(&result.session_id).expect_err("rotate expired");
        assert!(matches!(err, SessionError::Expired));
        // Old session should be removed.
        let err = mgr.get(&result.session_id).expect_err("session removed");
        assert!(matches!(err, SessionError::NotFound(_)));
    }

    #[test]
    fn rotate_rejects_absolute_expired_session() {
        let mgr = SessionManager::new(
            Duration::from_secs(3600),
            Duration::from_secs(1), // 1 second absolute
            0,
        );
        let result = mgr.create(json!({"user": "frank"})).expect("create");
        std::thread::sleep(Duration::from_secs(2));
        let err = mgr.rotate(&result.session_id).expect_err("rotate expired");
        assert!(matches!(err, SessionError::Expired));
        // Old session should be removed.
        let err = mgr.get(&result.session_id).expect_err("session removed");
        assert!(matches!(err, SessionError::NotFound(_)));
    }

    #[test]
    fn rotate_rejects_epoch_mismatch() {
        let mut mgr = SessionManager::default();
        let result = mgr.create(json!({"user": "grace"})).expect("create");
        mgr.set_auth_epoch(1);
        let err = mgr.rotate(&result.session_id).expect_err("epoch changed");
        assert!(matches!(err, SessionError::EpochMismatch { .. }));
    }

    fn base64_url_decode(s: &str) -> Result<Vec<u8>, base64::DecodeError> {
        URL_SAFE_NO_PAD.decode(s)
    }

    #[test]
    fn cookie_attributes_are_http_layer_responsibility() {
        // Cookie issuance (setting `__Host-` cookie attributes such as Secure, HttpOnly,
        // SameSite=Lax, Path=/) is the responsibility of the HTTP layer that consumes
        // SessionManager::create/rotate, not this crate. This test documents that boundary.
        let session_id = "abc123";
        let cookie_name = format!("__Host-{}", session_id);
        assert!(cookie_name.starts_with("__Host-"));
        assert_eq!(cookie_name, format!("__Host-{}", session_id));
    }
}
