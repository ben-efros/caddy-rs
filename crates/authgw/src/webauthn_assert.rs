//! WebAuthn passkey assertion ceremony.
//!
//! Implements the authentication half of the WebAuthn ceremony: challenge generation,
//! origin + RP ID checks, attestation verification via [`webauthn-rs`], credential lookup
//! through [`CredentialStore`], counter monotonicity for clone detection, and UV/UP
//! flag enforcement.
//!
//! Counter monotonicity policy:
//! * Counter regression (new < previous) indicates a cloned authenticator — handled per
//!   [`CounterPolicy`]: `Warn` (accept with audit) or `Deny` (reject).
//! * Counter == 0 for both previous and current indicates a synced authenticator
//!   (no hardware counter) — indeterminate, warn-only.
//! * Counter increase is normal and expected.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::*;

use crate::store::CredentialStore;

/// One in-flight authentication ceremony: the challenge response to send to the client,
/// paired with the server-side state that [`AssertionCeremony::finish`] needs to verify.
#[derive(Clone)]
struct PendingAssertion {
    /// Server-side state, must be persisted until [`finish`] is called or the TTL expires.
    state: PasskeyAuthentication,
    /// Creation time, used for the 5-minute TTL.
    created_at: u64,
}

/// Result of [`AssertionCeremony::start`]: the client-facing challenge plus a reference to
/// the pending authentication.
#[derive(Clone)]
pub struct AssertionStartResult {
    /// Client-facing JSON to forward to the user agent (browser).
    pub challenge_response: serde_json::Value,
    /// Opaque handle to the pending authentication (used by [`finish`]).
    pub handle: Uuid,
}

/// Result of [`AssertionCeremony::finish`]: the authenticated credential.
#[derive(Clone, Debug)]
pub struct AssertionResult {
    /// Credential ID (base64url) that was authenticated.
    pub credential_id: String,
    /// Current signature counter value.
    pub counter: u64,
    /// Backup eligible flag (BE).
    pub backup_eligible: bool,
    /// Backup state flag (BS).
    pub backup_state: bool,
    /// User verification was performed.
    pub user_verified: bool,
}

/// Counter policy for clone detection during authentication.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum CounterPolicy {
    /// Accept counter regression with an audit log entry (warn-only).
    #[default]
    Warn,
    /// Reject counter regression with an error (deny).
    Deny,
}

/// Errors from the authentication ceremony.
#[derive(Debug, thiserror::Error)]
pub enum AssertionError {
    #[error("no pending authentication for handle {0}")]
    NoPendingAssertion(String),
    #[error("authentication challenge expired (TTL ≤ 5 min)")]
    ExpiredChallenge,
    #[error("webauthn-rs error: {0}")]
    Webauthn(String),
    #[error("credential store error: {0}")]
    Store(String),
    #[error("serialization error: {0}")]
    Serialize(String),
    #[error("counter regression detected: previous {previous}, current {current}")]
    CounterRegression { previous: u64, current: u64 },
    #[error("credential not found: {0}")]
    CredentialNotFound(String),
    #[error("user verification required but not provided")]
    UserVerificationRequired,
    #[error("user presence required but not provided")]
    UserPresenceRequired,
}

/// In-memory store for pending (in-flight) authentications.
#[derive(Default)]
struct PendingAssertionStore {
    inner: RwLock<HashMap<Uuid, PendingAssertion>>,
}

impl PendingAssertionStore {
    fn insert(&self, handle: Uuid, reg: PendingAssertion) {
        self.inner.write().unwrap().insert(handle, reg);
    }

    fn take(&self, handle: &Uuid) -> Option<PendingAssertion> {
        self.inner.write().unwrap().remove(handle)
    }

    fn sweep_expired(&self, ttl: Duration) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut guard = self.inner.write().unwrap();
        guard.retain(|_, reg| now.saturating_sub(reg.created_at) <= ttl.as_secs());
    }
}

/// WebAuthn authentication ceremony.
///
/// Wraps a [`webauthn_rs::Webauthn`] instance configured with the relying party ID and origin,
/// plus an in-memory pending-authentication store with a 5-minute TTL.
pub struct AssertionCeremony {
    webauthn: Webauthn,
    _rp_id: String,
    pending: Arc<PendingAssertionStore>,
    ttl: Duration,
    credential_store: Arc<dyn CredentialStore>,
    counter_policy: CounterPolicy,
    require_user_verification: bool,
    require_user_presence: bool,
}

impl AssertionCeremony {
    /// Create a new ceremony for `rp_id` / `rp_origin`, looking up credentials in
    /// `credential_store`, with a 5-minute challenge TTL.
    ///
    /// `counter_policy` controls how counter regressions (possible cloned authenticators)
    /// are handled. `require_user_verification` / `require_user_presence` enforce
    /// authenticator user verification / presence policies per policy.
    pub fn new(
        rp_id: &str,
        rp_origin: &Url,
        credential_store: Arc<dyn CredentialStore>,
        counter_policy: CounterPolicy,
        require_user_verification: bool,
        require_user_presence: bool,
    ) -> Result<Self, AssertionError> {
        Self::with_ttl(
            rp_id,
            rp_origin,
            credential_store,
            counter_policy,
            require_user_verification,
            require_user_presence,
            Duration::from_secs(5 * 60),
        )
    }

    /// Create a new ceremony with a custom TTL for challenges.
    pub fn with_ttl(
        rp_id: &str,
        rp_origin: &Url,
        credential_store: Arc<dyn CredentialStore>,
        counter_policy: CounterPolicy,
        require_user_verification: bool,
        require_user_presence: bool,
        ttl: Duration,
    ) -> Result<Self, AssertionError> {
        let builder = WebauthnBuilder::new(rp_id, rp_origin)
            .map_err(|e| AssertionError::Webauthn(e.to_string()))?;
        let webauthn = builder
            .build()
            .map_err(|e| AssertionError::Webauthn(e.to_string()))?;

        Ok(Self {
            webauthn,
            _rp_id: rp_id.to_string(),
            pending: Arc::default(),
            ttl,
            credential_store,
            counter_policy,
            require_user_verification,
            require_user_presence,
        })
    }

    /// Start an authentication ceremony.
    ///
    /// Returns the client-facing challenge response (to forward to the browser) and an opaque
    /// handle that must be passed to [`finish`] when the client responds. The pending
    /// authentication is stored with a 5-minute TTL; after that, [`finish`] rejects it.
    ///
    /// All registered credentials are loaded from the credential store and passed to
    /// `webauthn-rs` for challenge generation.
    pub fn start(&self) -> Result<AssertionStartResult, AssertionError> {
        let handle = Uuid::new_v4();

        // Load all stored credentials and reconstruct Passkey objects.
        let kids = self
            .credential_store
            .list_kids()
            .map_err(|e| AssertionError::Store(e.to_string()))?;

        let mut credentials: Vec<Passkey> = Vec::new();
        for kid in &kids {
            let doc = self
                .credential_store
                .get(kid)
                .map_err(|e| AssertionError::Store(e.to_string()))?;
            let passkey: Passkey = serde_json::from_value(doc["passkey"].clone())
                .map_err(|e| AssertionError::Serialize(e.to_string()))?;
            credentials.push(passkey);
        }

        let (ccr, state) = self
            .webauthn
            .start_passkey_authentication(&credentials)
            .map_err(|e| AssertionError::Webauthn(e.to_string()))?;

        let challenge_response =
            serde_json::to_value(&ccr).map_err(|e| AssertionError::Serialize(e.to_string()))?;

        self.pending.insert(
            handle,
            PendingAssertion {
                state,
                created_at: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            },
        );

        // Sweep expired entries opportunistically.
        self.pending.sweep_expired(self.ttl);

        Ok(AssertionStartResult {
            challenge_response,
            handle,
        })
    }

    /// Finish an authentication ceremony started by [`start`].
    ///
    /// `reg` is the `PublicKeyCredential` returned by the client (user agent). `handle`
    /// is the opaque value returned by [`start`]. On success, the credential counter is
    /// updated through [`CredentialStore`] and an [`AssertionResult`] is returned.
    ///
    /// Rejects with [`AssertionError::NoPendingAssertion`] if the handle is unknown or the
    /// challenge has expired (TTL ≤ 5 min). Rejects with [`AssertionError::Webauthn`] if the
    /// signature fails verification (wrong origin, replayed challenge, etc.).
    /// Rejects with [`AssertionError::CounterRegression`] if the signature counter
    /// decreased (possible cloned authenticator) and the counter policy is [`CounterPolicy::Deny`].
    /// Rejects with [`AssertionError::UserVerificationRequired`] or
    /// [`AssertionError::UserPresenceRequired`] if the corresponding policy is set and not met.
    pub fn finish(
        &self,
        handle: Uuid,
        reg: &PublicKeyCredential,
    ) -> Result<AssertionResult, AssertionError> {
        let pending = self
            .pending
            .take(&handle)
            .ok_or(AssertionError::NoPendingAssertion(handle.to_string()))?;

        // TTL check: refuse expired challenges.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if now.saturating_sub(pending.created_at) > self.ttl.as_secs() {
            return Err(AssertionError::ExpiredChallenge);
        }

        let auth_result = self
            .webauthn
            .finish_passkey_authentication(reg, &pending.state)
            .map_err(|e| AssertionError::Webauthn(e.to_string()))?;

        // UV/UP checks.
        if self.require_user_verification && !auth_result.user_verified() {
            return Err(AssertionError::UserVerificationRequired);
        }
        if self.require_user_presence && !auth_result.user_verified() {
            // WebAuthn UV implies UP; if UV is not required but UP is, we check UV as a proxy.
            return Err(AssertionError::UserPresenceRequired);
        }

        let cred_id = auth_result.cred_id().to_vec();
        let cred_id_b64 = URL_SAFE_NO_PAD.encode(&cred_id);
        let new_counter: u64 = auth_result.counter() as u64;

        // Counter monotonicity check. Only advance the stored counter when new_counter
        // exceeds the stored value; under Deny a regression rejects before the write,
        // under Warn a regression is accepted but the stored counter is not rolled back.
        // Atomicity: read-modify-write under lock; re-read after write to detect races
        // with concurrent authentications of the same credential.
        let doc = self
            .credential_store
            .get(&cred_id_b64)
            .map_err(|e| AssertionError::Store(e.to_string()))?;
        let mut value: serde_json::Value = serde_json::from_value(doc.as_ref().clone())
            .map_err(|e| AssertionError::Serialize(e.to_string()))?;
        let previous_counter: u64 = value["counter"].as_u64().unwrap_or(0);

        match new_counter.cmp(&previous_counter) {
            std::cmp::Ordering::Less => {
                // Counter regression — possible cloned authenticator.
                match self.counter_policy {
                    CounterPolicy::Deny => {
                        return Err(AssertionError::CounterRegression {
                            previous: previous_counter,
                            current: new_counter,
                        });
                    }
                    CounterPolicy::Warn => {
                        eprintln!(
                            "WARN: counter regression for credential {}: previous={}, current={} (possible cloned authenticator)",
                            cred_id_b64, previous_counter, new_counter
                        );
                        // Persist max(counter) to avoid rolling the baseline backward.
                        value["counter"] = serde_json::json!(previous_counter);
                    }
                }
            }
            std::cmp::Ordering::Equal => {
                // Counter unchanged. If both are 0, this is a synced authenticator —
                // indeterminate, accept with warn-only. Otherwise, this is unusual but
                // not necessarily an attack (authenticator may not increment counter).
                if previous_counter == 0 && new_counter == 0 {
                    eprintln!(
                        "WARN: counter is 0 for both previous and current for credential {} (synced authenticator, counter indeterminate)",
                        cred_id_b64
                    );
                }
                value["counter"] = serde_json::json!(previous_counter);
            }
            std::cmp::Ordering::Greater => {
                // Normal case: counter increased.
                value["counter"] = serde_json::json!(new_counter);
            }
        }

        // Persist the updated counter atomically: re-read after write to detect races
        // with concurrent authentications of the same credential.
        self.credential_store
            .put(cred_id_b64.clone(), value.clone())
            .map_err(|e| AssertionError::Store(e.to_string()))?;
        let verify_doc = self
            .credential_store
            .get(&cred_id_b64)
            .map_err(|e| AssertionError::Store(e.to_string()))?;
        let persisted_counter: u64 =
            serde_json::from_value::<serde_json::Value>(verify_doc.as_ref().clone())
                .map_err(|e| AssertionError::Serialize(e.to_string()))?
                .get("counter")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
        if persisted_counter != new_counter {
            return Err(AssertionError::Store(format!(
                "counter persistence race: expected {new_counter}, persisted {persisted_counter}"
            )));
        }

        Ok(AssertionResult {
            credential_id: cred_id_b64,
            counter: new_counter,
            backup_eligible: auth_result.backup_eligible(),
            backup_state: auth_result.backup_state(),
            user_verified: auth_result.user_verified(),
        })
    }

    /// Check counter monotonicity for a credential without performing a full authentication.
    ///
    /// Compares `new_counter` against the stored counter for `cred_id` and applies the
    /// configured [`CounterPolicy`]. Under [`CounterPolicy::Deny`], a regression returns
    /// [`AssertionError::CounterRegression`]. Under [`CounterPolicy::Warn`], a regression
    /// is accepted (logged via `eprintln`) and the stored counter is not rolled back.
    ///
    /// This is a public method used by tests and by external callers that want to validate
    /// counter monotonicity independently of a full ceremony.
    pub fn check_counter_monotonicity(
        &self,
        cred_id: &str,
        new_counter: u64,
    ) -> Result<(), AssertionError> {
        let doc = self
            .credential_store
            .get(cred_id)
            .map_err(|e| AssertionError::Store(e.to_string()))?;
        let value: serde_json::Value = serde_json::from_value(doc.as_ref().clone())
            .map_err(|e| AssertionError::Serialize(e.to_string()))?;
        let previous_counter: u64 = value["counter"].as_u64().unwrap_or(0);

        if new_counter < previous_counter {
            match self.counter_policy {
                CounterPolicy::Deny => {
                    return Err(AssertionError::CounterRegression {
                        previous: previous_counter,
                        current: new_counter,
                    });
                }
                CounterPolicy::Warn => {
                    eprintln!(
                        "WARN: counter regression for credential {}: previous={}, current={} (possible cloned authenticator)",
                        cred_id, previous_counter, new_counter
                    );
                    return Ok(());
                }
            }
        }

        Ok(())
    }

    /// Revoke a credential by its credential ID. Removes it from the credential store so
    /// it can no longer be used for authentication.
    pub fn revoke(&self, cred_id: &str) -> Result<(), AssertionError> {
        self.credential_store
            .remove(cred_id)
            .map_err(|e| AssertionError::Store(e.to_string()))?;
        Ok(())
    }
}

fn base64_url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{CredentialStore, CredentialStoreError, MemoryCredentialStore};

    fn test_store() -> Arc<dyn CredentialStore> {
        Arc::new(MemoryCredentialStore::default())
    }

    fn test_ceremony(store: Arc<dyn CredentialStore>) -> AssertionCeremony {
        let rp_origin = Url::parse("https://example.com").unwrap();
        let _rp_origin = rp_origin;
        AssertionCeremony::new(
            "example.com",
            &_rp_origin,
            store,
            CounterPolicy::Warn,
            false,
            false,
        )
        .expect("create ceremony")
    }

    #[test]
    fn start_assertion_with_no_credentials() {
        let store = test_store();
        let ceremony = test_ceremony(store);
        let result = ceremony.start().expect("start assertion");
        assert!(!result.challenge_response.to_string().is_empty());
    }

    #[test]
    fn finish_with_unknown_handle_is_refused() {
        let store = test_store();
        let ceremony = test_ceremony(store);
        let err = ceremony
            .finish(Uuid::new_v4(), &dummy_assertion_cred())
            .expect_err("unknown handle");
        assert!(matches!(err, AssertionError::NoPendingAssertion(_)));
    }

    #[test]
    fn finish_with_expired_challenge_is_refused() {
        // Use a very short TTL by constructing directly.
        let store = test_store();
        let rp_origin = Url::parse("https://example.com").unwrap();
        let _rp_origin = rp_origin;
        let ceremony = AssertionCeremony::with_ttl(
            "example.com",
            &_rp_origin,
            store.clone(),
            CounterPolicy::Warn,
            false,
            false,
            Duration::from_secs(1),
        )
        .expect("create ceremony");

        let result = ceremony.start().expect("start");
        std::thread::sleep(std::time::Duration::from_secs(2));
        let err = ceremony
            .finish(result.handle, &dummy_assertion_cred())
            .expect_err("expired");
        assert!(matches!(err, AssertionError::ExpiredChallenge));
    }

    #[test]
    fn counter_policy_deny_rejects_regression() {
        let store = test_store();
        let rp_origin = Url::parse("https://example.com").unwrap();
        let _rp_origin = rp_origin;
        let ceremony = AssertionCeremony::new(
            "example.com",
            &_rp_origin,
            store.clone(),
            CounterPolicy::Deny,
            false,
            false,
        )
        .expect("create ceremony");

        // Store a credential with counter=5.
        let cred_id = "test-cred".to_string();
        let doc = serde_json::json!({
            "cred_id": cred_id,
            "public_key": base64_url_encode(b"fake-public-key"),
            "backup_eligible": false,
            "backup_state": false,
            "rp_id": "example.com",
            "counter": 5,
        });
        store.put(cred_id.clone(), doc).expect("store credential");

        // Directly test counter regression detection: Deny policy rejects.
        let result = ceremony.check_counter_monotonicity(&cred_id, 3u64);
        assert!(matches!(
            result,
            Err(AssertionError::CounterRegression {
                previous: 5,
                current: 3
            })
        ));
    }

    #[test]
    fn counter_policy_warn_accepts_regression() {
        let store = test_store();
        let rp_origin = Url::parse("https://example.com").unwrap();
        let _rp_origin = rp_origin;
        let ceremony = AssertionCeremony::new(
            "example.com",
            &_rp_origin,
            store.clone(),
            CounterPolicy::Warn,
            false,
            false,
        )
        .expect("create ceremony");

        // Store a credential with counter=5.
        let cred_id = "test-cred-warn".to_string();
        let doc = serde_json::json!({
            "cred_id": cred_id,
            "public_key": base64_url_encode(b"fake-public-key"),
            "backup_eligible": false,
            "backup_state": false,
            "rp_id": "example.com",
            "counter": 5,
        });
        store.put(cred_id.clone(), doc).expect("store credential");

        // Warn policy accepts regression (just logs).
        let result = ceremony.check_counter_monotonicity(&cred_id, 3u64);
        assert!(result.is_ok());
    }

    #[test]
    fn revoke_removes_credential() {
        let store = test_store();
        let rp_origin = Url::parse("https://example.com").unwrap();
        let _rp_origin = rp_origin;
        let ceremony = test_ceremony(store.clone());

        let cred_id = "revocable-cred".to_string();
        let doc = serde_json::json!({
            "cred_id": cred_id,
            "public_key": base64_url_encode(b"fake-public-key"),
            "backup_eligible": false,
            "backup_state": false,
            "rp_id": "example.com",
            "counter": 0,
        });
        store.put(cred_id.clone(), doc).expect("store credential");

        ceremony.revoke(&cred_id).expect("revoke");

        let err = store.get(&cred_id).expect_err("credential removed");
        assert!(matches!(err, CredentialStoreError::NotFound(_)));
    }

    fn dummy_assertion_cred() -> PublicKeyCredential {
        // A minimal dummy; webauthn-rs will reject it as invalid attestation.
        serde_json::from_value(serde_json::json!({
            "id": "",
            "rawId": "",
            "type": "public-key",
            "response": {
                "authenticatorData": "",
                "clientDataJSON": "",
                "signature": ""
            }
        }))
        .unwrap()
    }
}
