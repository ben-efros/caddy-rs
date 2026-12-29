//! WebAuthn passkey assertion ceremony.
//!
//! Implements the authentication half of the WebAuthn ceremony: challenge generation,
//! origin + RP ID checks, assertion verification via [`passkey_auth`], credential lookup
//! through [`CredentialStore`], counter monotonicity for clone detection, and UV/UP
//! flag enforcement.
//!
//! Counter monotonicity policy:
//! * Counter regression (new < previous) indicates a cloned authenticator — handled per
//!   [`CounterPolicy`]: `Warn` (accept with audit) or `Deny` (reject).
//! * Counter == 0 for both previous and current indicates a synced authenticator
//!   (no hardware counter) — indeterminate, warn-only.
//! * Counter increase is normal and expected.
//!
//! [`passkey_auth`] also enforces its own counter-replay rule internally, but this layer
//! passes a stored credential with `counter = 0` to `finish_authentication` so that the
//! Warn/Deny policy below is the single source of truth for counter handling.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use passkey_auth::{
    AuthenticationResponse, CosePublicKey, CredentialId, PasskeyCredential, Webauthn,
};
use serde_json::json;
use url::Url;
use uuid::Uuid;

use crate::store::{CredentialStore, CredentialStoreError};

/// One in-flight authentication ceremony: the challenge response to send to the client,
/// paired with the server-side state that [`AssertionCeremony::finish`] needs to verify.
#[derive(Clone)]
struct PendingAssertion {
    /// Server-side state, must be persisted until [`finish`] is called or the TTL expires.
    state: passkey_auth::AuthenticationState,
    /// Creation time, used for the 5-minute TTL.
    created_at: u64,
}

/// Result of [`AssertionCeremony::start`]: the client-facing challenge plus a reference to
/// the pending authentication.
#[derive(Clone, Debug)]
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
    #[error("passkey-auth error: {0}")]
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
/// Wraps a [`passkey_auth::Webauthn`] instance configured with the relying party ID and origin,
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
    alert_sink: Option<Arc<dyn crate::store::AlertSink>>,
}

impl AssertionCeremony {
    /// Create a new ceremony for `rp_id` / `rp_origin`, looking up credentials in
    /// `credential_store`, with a 5-minute challenge TTL.
    ///
    /// `counter_policy` controls how counter regressions (possible cloned authenticators)
    /// are handled. `require_user_verification` / `require_user_presence` enforce
    /// authenticator user verification / presence policies per policy.
    ///
    /// `alert_sink` optional hook for alert events (e.g., counter regressions). If `None`,
    /// events are logged via `eprintln!` as before.
    pub fn new(
        rp_id: &str,
        rp_origin: &Url,
        credential_store: Arc<dyn CredentialStore>,
        counter_policy: CounterPolicy,
        require_user_verification: bool,
        require_user_presence: bool,
        alert_sink: Option<Arc<dyn crate::store::AlertSink>>,
    ) -> Result<Self, AssertionError> {
        Self::with_ttl(
            rp_id,
            rp_origin,
            credential_store,
            counter_policy,
            require_user_verification,
            require_user_presence,
            Duration::from_secs(5 * 60),
            alert_sink,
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
        alert_sink: Option<Arc<dyn crate::store::AlertSink>>,
    ) -> Result<Self, AssertionError> {
        let webauthn = Webauthn::new(rp_id, "caddy-rs", rp_origin.as_str());

        Ok(Self {
            webauthn,
            _rp_id: rp_id.to_string(),
            pending: Arc::default(),
            ttl,
            credential_store,
            counter_policy,
            require_user_verification,
            require_user_presence,
            alert_sink,
        })
    }

    /// Start an authentication ceremony.
    ///
    /// Returns the client-facing challenge response (to forward to the browser) and an opaque
    /// handle that must be passed to [`finish`] when the client responds. The pending
    /// authentication is stored with a 5-minute TTL; after that, [`finish`] rejects it.
    ///
    /// All registered credentials are loaded from the credential store and their credential IDs
    /// are passed to `passkey-auth` for challenge generation.
    pub fn start(&self) -> Result<AssertionStartResult, AssertionError> {
        let handle = Uuid::new_v4();

        // Load all stored credentials and reconstruct PasskeyCredential objects.
        let kids = self
            .credential_store
            .list_kids()
            .map_err(|e| AssertionError::Store(e.to_string()))?;

        let mut credentials: Vec<PasskeyCredential> = Vec::new();
        for kid in &kids {
            let doc = self
                .credential_store
                .get(kid)
                .map_err(|e| AssertionError::Store(e.to_string()))?;
            let cred_value = doc
                .get("credential")
                .cloned()
                .unwrap_or_else(|| serde_json::Value::Null);
            let credential: PasskeyCredential = serde_json::from_value(cred_value)
                .map_err(|e| AssertionError::Serialize(e.to_string()))?;
            credentials.push(credential);
        }

        let credential_ids: Vec<CredentialId> = credentials.iter().map(|c| c.id.clone()).collect();

        let (challenge, state) = self.webauthn.start_authentication(&credential_ids);

        let challenge_response = serde_json::to_value(&challenge)
            .map_err(|e| AssertionError::Serialize(e.to_string()))?;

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
    /// `reg` is the `AuthenticationResponse` returned by the client (user agent). `handle`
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
        reg: &AuthenticationResponse,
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

        // Decode the asserted credential ID and locate the matching stored credential.
        let asserted_id = CredentialId::from_b64url(&reg.id)
            .map_err(|e| AssertionError::Webauthn(e.to_string()))?;
        let cred_id_b64 = asserted_id.to_b64url();

        let doc = self
            .credential_store
            .get(&cred_id_b64)
            .map_err(|e| AssertionError::Store(e.to_string()))?;
        let value: serde_json::Value = serde_json::from_value(doc.as_ref().clone())
            .map_err(|e| AssertionError::Serialize(e.to_string()))?;
        let cred_value = value
            .get("credential")
            .cloned()
            .unwrap_or_else(|| serde_json::Value::Null);
        let stored: PasskeyCredential = serde_json::from_value(cred_value)
            .map_err(|e| AssertionError::Serialize(e.to_string()))?;

        // Counter monotonicity is owned by this layer: pass a stored credential with
        // `counter = 0` so `passkey-auth`'s internal counter-replay check never fires
        // (it would otherwise conflict with the Warn policy). The real policy is applied
        // below against the persisted counter.
        let mut stored_for_auth = stored.clone();
        stored_for_auth.counter = 0;

        let outcome = self
            .webauthn
            .finish_authentication(&pending.state, reg, &stored_for_auth)
            .map_err(|e| AssertionError::Webauthn(e.to_string()))?;

        // UV/UP checks. `passkey-auth` requires UP implicitly on a successful assertion;
        // user_verified is implicit in a successful auth when UV was required by the
        // ceremony. Enforce the caller's policies on top.
        if self.require_user_verification && !outcome.user_verified {
            return Err(AssertionError::UserVerificationRequired);
        }
        if self.require_user_presence && !outcome.user_verified {
            // WebAuthn UV implies UP; if UV is not required but UP is, we check UV as a proxy.
            return Err(AssertionError::UserPresenceRequired);
        }

        let new_counter: u64 = outcome.new_counter as u64;

        // Counter monotonicity + persistence via CAS loop. The read-modify-write happens
        // under a single store-side lock (`cas` holds the lock for both read and write), so
        // concurrent `finish()` calls on the same credential are serialized: each retry
        // re-reads the latest counter and recomputes, so a lower counter can never roll back
        // a higher committed counter.
        const MAX_CAS_ATTEMPTS: u32 = 10;
        let mut attempts = 0u32;
        let _persisted_counter = 'cas: loop {
            let doc = self
                .credential_store
                .get(&cred_id_b64)
                .map_err(|e| AssertionError::Store(e.to_string()))?;
            let mut value: serde_json::Value = serde_json::from_value(doc.as_ref().clone())
                .map_err(|e| AssertionError::Serialize(e.to_string()))?;
            let previous_counter: u64 = value["counter"].as_u64().unwrap_or(0);

            // Re-extract the stored credential from the latest state so backup-flag updates
            // from concurrent ceremonies are not lost.
            let cred_value = value
                .get("credential")
                .cloned()
                .unwrap_or_else(|| serde_json::Value::Null);
            let stored: PasskeyCredential = serde_json::from_value(cred_value)
                .map_err(|e| AssertionError::Serialize(e.to_string()))?;

            let next_counter = match new_counter.cmp(&previous_counter) {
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
                            self.emit_warn(
                                &format!(
                                    "WARN: counter regression for credential {}: possible cloned authenticator",
                                    cred_id_b64
                                )
                            );
                            // Persist max(counter) to avoid rolling the baseline backward.
                            previous_counter
                        }
                    }
                }
                std::cmp::Ordering::Equal => {
                    // Counter unchanged. If both are 0, this is a synced authenticator —
                    // indeterminate, accept with warn-only. Otherwise, this is unusual but
                    // not necessarily an attack (authenticator may not increment counter).
                    if previous_counter == 0 && new_counter == 0 {
                        self.emit_warn(
                            &format!(
                                "WARN: counter is 0 for both previous and current for credential {} (synced authenticator, counter indeterminate)",
                                cred_id_b64
                            )
                        );
                    }
                    previous_counter
                }
                std::cmp::Ordering::Greater => {
                    // Normal case: counter increased.
                    new_counter
                }
            };

            // Refresh the stored credential's backup flags from this assertion.
            let mut updated = stored.clone();
            updated.counter = next_counter as u32;
            updated.backup_eligible = Some(outcome.backup_eligible);
            updated.backup_state = Some(outcome.backup_state);
            value["counter"] = json!(next_counter);
            value["credential"] = serde_json::to_value(&updated)
                .map_err(|e| AssertionError::Serialize(e.to_string()))?;

            match self
                .credential_store
                .cas(&cred_id_b64, doc.as_ref(), value.clone())
            {
                Ok(()) => break 'cas next_counter,
                Err(CredentialStoreError::Store(_)) => {
                    // The store was modified concurrently; retry with the fresh value.
                    attempts += 1;
                    if attempts >= MAX_CAS_ATTEMPTS {
                        return Err(AssertionError::Store(format!(
                            "counter persistence CAS failed after {MAX_CAS_ATTEMPTS} attempts"
                        )));
                    }
                    continue;
                }
                Err(e) => return Err(AssertionError::Store(e.to_string())),
            }
        };
        let _ = _persisted_counter;

        Ok(AssertionResult {
            credential_id: cred_id_b64,
            counter: new_counter,
            backup_eligible: outcome.backup_eligible,
            backup_state: outcome.backup_state,
            user_verified: outcome.user_verified,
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
                    self.emit_warn(
                        &format!(
                            "WARN: counter regression for credential {}: previous={}, current={} (possible cloned authenticator)",
                            cred_id, previous_counter, new_counter
                        )
                    );
                    return Ok(());
                }
            }
        }

        Ok(())
    }

    /// Emit a warning alert through the configured alert sink, or fall back to `eprintln!`.
    fn emit_warn(&self, message: &str) {
        if let Some(sink) = self.alert_sink.as_ref() {
            let _ = sink.emit("warn", message);
        } else {
            eprintln!("{message}");
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{CredentialStore, CredentialStoreError, MemoryCredentialStore};
    use crate::webauthn_register::RegistrationCeremony;
    use base64::Engine as _;
    use ed25519_dalek::Signer;
    use sha2::{Digest, Sha256};

    fn test_store() -> Arc<dyn CredentialStore> {
        Arc::new(MemoryCredentialStore::default())
    }

    fn warn_ceremony(store: Arc<dyn CredentialStore>) -> AssertionCeremony {
        let rp_origin = Url::parse("https://example.com").unwrap();
        AssertionCeremony::new(
            "example.com",
            &rp_origin,
            store,
            CounterPolicy::Warn,
            false,
            false,
            None,
        )
        .expect("create warn ceremony")
    }

    fn deny_ceremony(store: Arc<dyn CredentialStore>) -> AssertionCeremony {
        let rp_origin = Url::parse("https://example.com").unwrap();
        AssertionCeremony::new(
            "example.com",
            &rp_origin,
            store,
            CounterPolicy::Deny,
            false,
            false,
            None,
        )
        .expect("create deny ceremony")
    }

    fn short_ttl_ceremony(store: Arc<dyn CredentialStore>, ttl: Duration) -> AssertionCeremony {
        let rp_origin = Url::parse("https://example.com").unwrap();
        AssertionCeremony::with_ttl(
            "example.com",
            &rp_origin,
            store,
            CounterPolicy::Warn,
            false,
            false,
            ttl,
            None,
        )
        .expect("create short-ttl ceremony")
    }

    fn dummy_auth_response() -> AuthenticationResponse {
        AuthenticationResponse {
            id: "".to_string(),
            authenticator_data: "".to_string(),
            signature: "".to_string(),
            client_data_json: "".to_string(),
            user_handle: None,
        }
    }

    /// Store a serializable passkey under its base64url credential id and return that id.
    fn store_passkey(store: &Arc<dyn CredentialStore>, passkey: &PasskeyCredential) -> String {
        let cred_b64 = passkey.id.to_b64url();
        let doc = serde_json::json!({
            "credential": serde_json::to_value(passkey).unwrap(),
            "counter": 0u64,
        });
        store.put(cred_b64.clone(), doc).expect("store passkey");
        cred_b64
    }

    fn test_passkey() -> PasskeyCredential {
        PasskeyCredential::new(
            CredentialId(vec![0x01, 0x02, 0x03, 0x04]),
            CosePublicKey(vec![0xa0, 0xa1, 0xa2]),
            0,
        )
    }

    fn put_counter(store: &Arc<dyn CredentialStore>, cred_id: &str, counter: u64) {
        store
            .put(
                cred_id.to_string(),
                serde_json::json!({"cred_id": cred_id, "counter": counter}),
            )
            .expect("store counter doc");
    }

    // ---- start ----

    #[test]
    fn start_assertion_with_no_credentials() {
        let store = test_store();
        let ceremony = warn_ceremony(store);
        let result = ceremony.start().expect("start assertion");
        assert!(!result.challenge_response.to_string().is_empty());
    }

    #[test]
    fn start_assertion_with_stored_credential() {
        let store = test_store();
        store_passkey(&store, &test_passkey());
        let ceremony = warn_ceremony(store);
        let result = ceremony.start().expect("start assertion with credential");
        assert!(!result.challenge_response.to_string().is_empty());
    }

    #[test]
    fn start_assertion_bad_stored_credential_is_serialize_error() {
        let store = test_store();
        store
            .put(
                "bad-cred".to_string(),
                serde_json::json!({"credential": "not-a-passkey", "counter": 0}),
            )
            .expect("store");
        let ceremony = warn_ceremony(store);
        let err = ceremony.start().unwrap_err();
        assert!(matches!(err, AssertionError::Serialize(_)));
    }

    // ---- finish: rejection paths ----

    #[test]
    fn finish_with_unknown_handle_is_refused() {
        let store = test_store();
        let ceremony = warn_ceremony(store);
        let err = ceremony
            .finish(Uuid::new_v4(), &dummy_auth_response())
            .expect_err("unknown handle");
        assert!(matches!(err, AssertionError::NoPendingAssertion(_)));
    }

    #[test]
    fn finish_handle_is_consumed_by_first_attempt() {
        let store = test_store();
        let ceremony = warn_ceremony(store);
        let result = ceremony.start().expect("start");
        // A bogus response fails verification but consumes the pending state.
        assert!(ceremony
            .finish(result.handle, &dummy_auth_response())
            .is_err());
        let second = ceremony.finish(result.handle, &dummy_auth_response());
        assert!(matches!(second, Err(AssertionError::NoPendingAssertion(_))));
    }

    #[test]
    fn finish_invalid_credential_yields_webauthn_error() {
        let store = test_store();
        let cred_b64 = store_passkey(&store, &test_passkey());
        let ceremony = warn_ceremony(store);
        let result = ceremony.start().expect("start");
        // Assert the stored credential id, but with a bogus signature.
        let mut reg = dummy_auth_response();
        reg.id = cred_b64.clone();
        let err = ceremony
            .finish(result.handle, &reg)
            .expect_err("signature verification must fail");
        assert!(matches!(err, AssertionError::Webauthn(_)));
    }

    #[test]
    fn finish_asserted_credential_not_found_is_store_error() {
        let store = test_store();
        let ceremony = warn_ceremony(store);
        let result = ceremony.start().expect("start");
        // A valid b64url id that nothing was stored under.
        let mut reg = dummy_auth_response();
        reg.id = CredentialId(vec![0x09, 0x09, 0x09]).to_b64url();
        let err = ceremony
            .finish(result.handle, &reg)
            .expect_err("store lookup");
        assert!(matches!(err, AssertionError::Store(_)));
    }

    #[test]
    fn finish_expired_challenge_before_verification() {
        let store = test_store();
        let ceremony = short_ttl_ceremony(store, Duration::from_secs(1));
        let result = ceremony.start().expect("start");
        std::thread::sleep(Duration::from_secs(2));
        // The TTL is enforced before signature verification.
        let err = ceremony
            .finish(result.handle, &dummy_auth_response())
            .expect_err("expired");
        assert!(matches!(err, AssertionError::ExpiredChallenge));
    }

    // ---- finish: UV/UP configuration ----
    //
    // The UserVerificationRequired / UserPresenceRequired branches run only after
    // passkey-auth accepts the signature, which requires a real authenticator and
    // cannot be produced in a unit test. These tests confirm the ceremonies are
    // constructible with UV/UP required and that webauthn rejection still takes
    // precedence over the UV/UP checks.

    #[test]
    fn require_user_verification_ceremony_starts() {
        let store = test_store();
        let rp_origin = Url::parse("https://example.com").unwrap();
        let ceremony = AssertionCeremony::new(
            "example.com",
            &rp_origin,
            store,
            CounterPolicy::Warn,
            true,
            false,
            None,
        )
        .expect("uv ceremony");
        let result = ceremony.start().expect("start");
        assert!(!result.challenge_response.to_string().is_empty());
    }

    #[test]
    fn require_user_presence_ceremony_starts() {
        let store = test_store();
        let rp_origin = Url::parse("https://example.com").unwrap();
        let ceremony = AssertionCeremony::new(
            "example.com",
            &rp_origin,
            store,
            CounterPolicy::Warn,
            false,
            true,
            None,
        )
        .expect("up ceremony");
        let result = ceremony.start().expect("start");
        assert!(!result.challenge_response.to_string().is_empty());
    }

    #[test]
    fn finish_invalid_credential_with_uv_required_reports_webauthn_not_uv() {
        let store = test_store();
        let cred_b64 = store_passkey(&store, &test_passkey());
        let rp_origin = Url::parse("https://example.com").unwrap();
        let ceremony = AssertionCeremony::new(
            "example.com",
            &rp_origin,
            store,
            CounterPolicy::Warn,
            true,
            true,
            None,
        )
        .expect("uv+up ceremony");
        let result = ceremony.start().expect("start");
        let mut reg = dummy_auth_response();
        reg.id = cred_b64.clone();
        let err = ceremony
            .finish(result.handle, &reg)
            .expect_err("signature verification precedes UV/UP");
        assert!(matches!(err, AssertionError::Webauthn(_)));
    }

    // ---- counter monotonicity (reachable via check_counter_monotonicity) ----

    #[test]
    fn counter_policy_deny_rejects_regression() {
        let store = test_store();
        let ceremony = deny_ceremony(store.clone());
        put_counter(&store, "regression-deny", 5);
        let err = ceremony
            .check_counter_monotonicity("regression-deny", 3)
            .expect_err("regression");
        assert!(matches!(
            err,
            AssertionError::CounterRegression {
                previous: 5,
                current: 3
            }
        ));
    }

    #[test]
    fn counter_policy_warn_accepts_regression() {
        let store = test_store();
        let ceremony = warn_ceremony(store.clone());
        put_counter(&store, "regression-warn", 5);
        assert!(ceremony
            .check_counter_monotonicity("regression-warn", 3)
            .is_ok());
        // Warn audits but does not roll the stored baseline backward.
        let doc = store.get("regression-warn").expect("present");
        assert_eq!(doc["counter"].as_u64(), Some(5));
    }

    #[test]
    fn counter_monotonicity_warn_accepts_synced_counter_zero() {
        let store = test_store();
        let ceremony = warn_ceremony(store.clone());
        put_counter(&store, "synced-zero", 0);
        // previous == current == 0: synced authenticator, indeterminate, warn-only.
        assert!(ceremony
            .check_counter_monotonicity("synced-zero", 0)
            .is_ok());
        let doc = store.get("synced-zero").expect("present");
        assert_eq!(doc["counter"].as_u64(), Some(0));
    }

    #[test]
    fn counter_monotonicity_deny_accepts_synced_counter_zero() {
        let store = test_store();
        let ceremony = deny_ceremony(store.clone());
        put_counter(&store, "synced-zero-deny", 0);
        // 0 < 0 is false, so even Deny accepts a counter of 0.
        assert!(ceremony
            .check_counter_monotonicity("synced-zero-deny", 0)
            .is_ok());
    }

    #[test]
    fn counter_monotonicity_normal_increase_is_accepted() {
        for policy in [CounterPolicy::Warn, CounterPolicy::Deny] {
            let store = test_store();
            let rp_origin = Url::parse("https://example.com").unwrap();
            let ceremony = AssertionCeremony::new(
                "example.com",
                &rp_origin,
                store.clone(),
                policy,
                false,
                false,
                None,
            )
            .expect("ceremony");
            put_counter(&store, "increasing", 5);
            assert!(ceremony.check_counter_monotonicity("increasing", 9).is_ok());
            // check_counter_monotonicity is read-only: the stored counter is unchanged.
            let doc = store.get("increasing").expect("present");
            assert_eq!(doc["counter"].as_u64(), Some(5));
        }
    }

    #[test]
    fn counter_monotonicity_equal_counter_is_not_regression() {
        let store = test_store();
        let ceremony = deny_ceremony(store.clone());
        put_counter(&store, "equal", 5);
        assert!(ceremony.check_counter_monotonicity("equal", 5).is_ok());
        let doc = store.get("equal").expect("present");
        assert_eq!(doc["counter"].as_u64(), Some(5));
    }

    #[test]
    fn counter_monotonicity_warn_does_not_roll_back_on_regression() {
        let store = test_store();
        let ceremony = warn_ceremony(store.clone());
        put_counter(&store, "no-rollback", 5);
        assert!(ceremony
            .check_counter_monotonicity("no-rollback", 3)
            .is_ok());
        let doc = store.get("no-rollback").expect("present");
        assert_eq!(doc["counter"].as_u64(), Some(5));
    }

    #[test]
    fn counter_monotonicity_deny_does_not_modify_store_on_regression() {
        let store = test_store();
        let ceremony = deny_ceremony(store.clone());
        put_counter(&store, "deny-no-modify", 5);
        let err = ceremony
            .check_counter_monotonicity("deny-no-modify", 2)
            .expect_err("regression");
        assert!(matches!(
            err,
            AssertionError::CounterRegression {
                previous: 5,
                current: 2
            }
        ));
        let doc = store.get("deny-no-modify").expect("present");
        assert_eq!(doc["counter"].as_u64(), Some(5));
    }

    #[test]
    fn counter_monotonicity_unknown_credential_is_store_error() {
        let store = test_store();
        let ceremony = warn_ceremony(store);
        let err = ceremony
            .check_counter_monotonicity("does-not-exist", 1)
            .expect_err("not found");
        assert!(matches!(err, AssertionError::Store(_)));
    }

    // ---- revocation ----

    #[test]
    fn revoke_then_get_is_not_found() {
        let store = test_store();
        let ceremony = warn_ceremony(store.clone());
        put_counter(&store, "revocable", 0);
        ceremony.revoke("revocable").expect("revoke");
        assert!(matches!(
            store.get("revocable"),
            Err(CredentialStoreError::NotFound(_))
        ));
    }

    #[test]
    fn start_after_revoke_still_succeeds() {
        let store = test_store();
        let cred_b64 = store_passkey(&store, &test_passkey());
        let ceremony = warn_ceremony(store.clone());
        ceremony.revoke(&cred_b64).expect("revoke");
        // No credentials remain, so challenge generation must not crash.
        let result = ceremony.start().expect("start");
        assert!(!result.challenge_response.to_string().is_empty());
    }

    // ---------- end-to-end ceremony tests with a synthetic authenticator ----------

    /// A minimal fake authenticator (Ed25519) that produces cryptographically valid
    /// WebAuthn registration and authentication responses for passkey-auth.
    struct E2eAuthenticator {
        sk: ed25519_dalek::SigningKey,
        credential_id: Vec<u8>,
        flags: u8,
    }

    const E2E_FLAGS_UP: u8 = 1 << 0;
    const E2E_FLAGS_UV: u8 = 1 << 2;
    const E2E_FLAGS_AT: u8 = 1 << 6;
    const E2E_RP_ID: &str = "example.com";
    const E2E_ORIGIN: &str = "https://example.com/";

    impl E2eAuthenticator {
        fn new() -> Self {
            let seed = [0x42u8; 32];
            Self {
                sk: ed25519_dalek::SigningKey::from_bytes(&seed),
                credential_id: b"e2e-credential-0001".to_vec(),
                flags: E2E_FLAGS_UP | E2E_FLAGS_UV,
            }
        }

        /// COSE_Key for Ed25519: {1:1, 3:-8, -1:6, -2:<pub>}.
        fn cose_pubkey(&self) -> Vec<u8> {
            let pk = self.sk.verifying_key().to_bytes().to_vec();
            let map = ciborium::value::Value::Map(vec![
                (
                    ciborium::value::Value::Integer(1.into()),
                    ciborium::value::Value::Integer(1.into()),
                ),
                (
                    ciborium::value::Value::Integer(3.into()),
                    ciborium::value::Value::Integer((-8).into()),
                ),
                (
                    ciborium::value::Value::Integer((-1).into()),
                    ciborium::value::Value::Integer(6.into()),
                ),
                (
                    ciborium::value::Value::Integer((-2).into()),
                    ciborium::value::Value::Bytes(pk),
                ),
            ]);
            let mut out = Vec::new();
            ciborium::ser::into_writer(&map, &mut out).unwrap();
            out
        }

        /// authenticatorData with attestedCredentialData (registration).
        fn auth_data_register(&self) -> Vec<u8> {
            let mut buf = Vec::new();
            buf.extend_from_slice(&Sha256::digest(E2E_RP_ID.as_bytes()));
            buf.push(self.flags | E2E_FLAGS_AT);
            buf.extend_from_slice(&0u32.to_be_bytes()); // counter=0
            buf.extend_from_slice(&[0u8; 16]); // aaguid
            let cid_len = self.credential_id.len() as u16;
            buf.extend_from_slice(&cid_len.to_be_bytes());
            buf.extend_from_slice(&self.credential_id);
            buf.extend_from_slice(&self.cose_pubkey());
            buf
        }

        /// attestationObject fmt=none wrapping registration authData.
        fn attestation_object(&self) -> Vec<u8> {
            let map = ciborium::value::Value::Map(vec![
                (
                    ciborium::value::Value::Text("fmt".into()),
                    ciborium::value::Value::Text("none".into()),
                ),
                (
                    ciborium::value::Value::Text("attStmt".into()),
                    ciborium::value::Value::Map(Vec::new()),
                ),
                (
                    ciborium::value::Value::Text("authData".into()),
                    ciborium::value::Value::Bytes(self.auth_data_register()),
                ),
            ]);
            let mut out = Vec::new();
            ciborium::ser::into_writer(&map, &mut out).unwrap();
            out
        }

        /// Build clientDataJSON (raw + base64url).
        fn client_data(kind: &str, challenge_b64: &str) -> (Vec<u8>, String) {
            let json = format!(
                r#"{{"type":"{kind}","challenge":"{challenge_b64}","origin":"{E2E_ORIGIN}","crossOrigin":false}}"#
            );
            let raw = json.into_bytes();
            let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw);
            (raw, enc)
        }

        /// Build a RegistrationResponse for a given challenge string.
        fn register_response_str(&self, challenge_b64: &str) -> passkey_auth::RegistrationResponse {
            let (_raw, cdj_b64) = Self::client_data("webauthn.create", challenge_b64);
            let attestation =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.attestation_object());
            passkey_auth::RegistrationResponse {
                id: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&self.credential_id),
                transports: vec!["internal".to_string()],
                attestation_object: attestation,
                client_data_json: cdj_b64,
            }
        }

        /// authenticatorData for authentication (no AT flag), with given counter.
        fn auth_data_authenticate(&self, counter: u32) -> Vec<u8> {
            let mut buf = Vec::new();
            buf.extend_from_slice(&Sha256::digest(E2E_RP_ID.as_bytes()));
            buf.push(self.flags);
            buf.extend_from_slice(&counter.to_be_bytes());
            buf
        }

        /// Sign authData || SHA-256(clientDataJSON) as a real authenticator does.
        fn sign_assertion(&self, auth_data: &[u8], client_data_json_raw: &[u8]) -> Vec<u8> {
            let cdj_hash = Sha256::digest(client_data_json_raw);
            let mut msg = Vec::with_capacity(auth_data.len() + 32);
            msg.extend_from_slice(auth_data);
            msg.extend_from_slice(&cdj_hash);
            self.sk.sign(&msg).to_bytes().to_vec()
        }

        /// Build an AuthenticationResponse for a given challenge string and counter.
        fn assert_response_str(
            &self,
            challenge_b64: &str,
            counter: u32,
        ) -> passkey_auth::AuthenticationResponse {
            let auth_data = self.auth_data_authenticate(counter);
            let (raw, cdj_b64) = Self::client_data("webauthn.get", challenge_b64);
            let sig = self.sign_assertion(&auth_data, &raw);
            passkey_auth::AuthenticationResponse {
                id: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&self.credential_id),
                authenticator_data: base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(&auth_data),
                signature: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&sig),
                client_data_json: cdj_b64,
                user_handle: None,
            }
        }
    }

    #[test]
    fn e2e_register_then_authenticate_counter_update() {
        let store = test_store();
        let rp_origin = Url::parse(E2E_ORIGIN).unwrap();
        let auth = E2eAuthenticator::new();

        // ---- Registration via RegistrationCeremony ----
        let reg_ceremony = RegistrationCeremony::new(E2E_RP_ID, &rp_origin, store.clone())
            .expect("create registration ceremony");
        let reg_result = reg_ceremony
            .start("user1", "alice@example.com", "Alice")
            .expect("start registration");
        let challenge_b64 = reg_result
            .challenge_response
            .get("challenge")
            .and_then(|c| c.as_str())
            .expect("challenge in response");
        let reg_response = auth.register_response_str(challenge_b64);
        let registered = reg_ceremony
            .finish(reg_result.handle, &reg_response)
            .expect("registration");
        let cred_b64 = registered.credential_id.clone();

        // ---- Authentication via AssertionCeremony ----
        let ceremony = AssertionCeremony::new(
            E2E_RP_ID,
            &rp_origin,
            store.clone(),
            CounterPolicy::Warn,
            false,
            false,
            None,
        )
        .expect("create assertion ceremony");
        let auth_result = ceremony.start().expect("start assertion");
        let auth_challenge_b64 = auth_result
            .challenge_response
            .get("challenge")
            .and_then(|c| c.as_str())
            .expect("challenge in response");
        let auth_response = auth.assert_response_str(auth_challenge_b64, 1);
        let assertion_result = ceremony
            .finish(auth_result.handle, &auth_response)
            .expect("authentication");

        assert_eq!(assertion_result.credential_id, cred_b64);
        assert_eq!(assertion_result.counter, 1);
        assert!(assertion_result.user_verified);

        // Verify counter was persisted in the store.
        let doc = store.get(&cred_b64).expect("credential stored");
        let doc_val: serde_json::Value = serde_json::from_value(doc.as_ref().clone()).unwrap();
        assert_eq!(doc_val["counter"].as_u64(), Some(1));
    }

    #[test]
    fn e2e_counter_regression_deny_policy_rejects() {
        let store = test_store();
        let rp_origin = Url::parse(E2E_ORIGIN).unwrap();
        let auth = E2eAuthenticator::new();

        // Store a PasskeyCredential matching the E2eAuthenticator with counter=5.
        let pk = PasskeyCredential::new(
            CredentialId(auth.credential_id.clone()),
            CosePublicKey(auth.cose_pubkey()),
            0,
        );
        let cred_b64 = pk.id.to_b64url();
        store
            .put(
                cred_b64.clone(),
                serde_json::json!({
                    "credential": serde_json::to_value(&pk).unwrap(),
                    "counter": 5u64,
                }),
            )
            .expect("store counter");

        // Attempt authentication with counter=3 (regression) using Deny policy.
        let ceremony = AssertionCeremony::new(
            E2E_RP_ID,
            &rp_origin,
            store.clone(),
            CounterPolicy::Deny,
            false,
            false,
            None,
        )
        .expect("create ceremony");
        let auth_result = ceremony.start().expect("start assertion");
        let auth_challenge_b64 = auth_result
            .challenge_response
            .get("challenge")
            .and_then(|c| c.as_str())
            .expect("challenge in response");
        let auth_response = auth.assert_response_str(auth_challenge_b64, 3);
        let err = ceremony
            .finish(auth_result.handle, &auth_response)
            .expect_err("regression denied");
        assert!(matches!(
            err,
            AssertionError::CounterRegression {
                previous: 5,
                current: 3
            }
        ));
    }

    #[test]
    fn e2e_counter_regression_warn_policy_accepts_no_rollback() {
        let store = test_store();
        let rp_origin = Url::parse(E2E_ORIGIN).unwrap();
        let auth = E2eAuthenticator::new();

        // Store a PasskeyCredential matching the E2eAuthenticator with counter=5.
        let pk = PasskeyCredential::new(
            CredentialId(auth.credential_id.clone()),
            CosePublicKey(auth.cose_pubkey()),
            0,
        );
        let cred_b64 = pk.id.to_b64url();
        store
            .put(
                cred_b64.clone(),
                serde_json::json!({
                    "credential": serde_json::to_value(&pk).unwrap(),
                    "counter": 5u64,
                }),
            )
            .expect("store counter");

        // Attempt authentication with counter=3 (regression) using Warn policy.
        let ceremony = AssertionCeremony::new(
            E2E_RP_ID,
            &rp_origin,
            store.clone(),
            CounterPolicy::Warn,
            false,
            false,
            None,
        )
        .expect("create ceremony");
        let auth_result = ceremony.start().expect("start assertion");
        let auth_challenge_b64 = auth_result
            .challenge_response
            .get("challenge")
            .and_then(|c| c.as_str())
            .expect("challenge in response");
        let auth_response = auth.assert_response_str(auth_challenge_b64, 3);
        let assertion_result = ceremony
            .finish(auth_result.handle, &auth_response)
            .expect("regression warned");

        assert_eq!(assertion_result.counter, 3);
        // Warn policy does not roll back the stored baseline.
        let doc = store.get(&cred_b64).expect("credential stored");
        let doc_val: serde_json::Value = serde_json::from_value(doc.as_ref().clone()).unwrap();
        assert_eq!(doc_val["counter"].as_u64(), Some(5));
    }

    #[test]
    fn e2e_concurrent_authentication_counter_does_not_lose_updates() {
        // Concurrent `finish()` calls on the same credential must not lose counter updates.
        // The CAS loop in `finish()` serializes the read-modify-write so the final stored
        // counter equals the maximum counter asserted by any thread.
        let store = test_store();
        let rp_origin = Url::parse(E2E_ORIGIN).unwrap();
        let auth = E2eAuthenticator::new();

        // Register a credential.
        let reg_ceremony = RegistrationCeremony::new(E2E_RP_ID, &rp_origin, store.clone())
            .expect("create registration ceremony");
        let reg_result = reg_ceremony
            .start("user1", "alice@example.com", "Alice")
            .expect("start registration");
        let challenge_b64 = reg_result
            .challenge_response
            .get("challenge")
            .and_then(|c| c.as_str())
            .expect("challenge in response");
        let reg_response = auth.register_response_str(challenge_b64);
        let registered = reg_ceremony
            .finish(reg_result.handle, &reg_response)
            .expect("registration");
        let cred_b64 = registered.credential_id.clone();

        const NUM_THREADS: u32 = 5;
        const UPDATES_PER_THREAD: u32 = 20;
        let expected_counter: u64 = (NUM_THREADS * UPDATES_PER_THREAD) as u64;

        let mut handles = Vec::new();
        for t in 0..NUM_THREADS {
            let store = store.clone();
            let rp_origin = rp_origin.clone();
            handles.push(std::thread::spawn(move || {
                let ceremony = AssertionCeremony::new(
                    E2E_RP_ID,
                    &rp_origin,
                    store.clone(),
                    CounterPolicy::Warn,
                    false,
                    false,
                    None,
                )
                .expect("create ceremony");
                for i in 0..UPDATES_PER_THREAD {
                    let auth_result = ceremony.start().expect("start assertion");
                    let auth_challenge_b64 = auth_result
                        .challenge_response
                        .get("challenge")
                        .and_then(|c| c.as_str())
                        .expect("challenge in response");
                    // Each thread uses a unique, strictly increasing counter range so every
                    // finish() call either advances the stored counter or (under Warn) is a
                    // regression that preserves the max. No update is ever lost.
                    let counter = (t * UPDATES_PER_THREAD + i + 1) as u32;
                    let auth = E2eAuthenticator::new();
                    let auth_response = auth.assert_response_str(auth_challenge_b64, counter);
                    ceremony
                        .finish(auth_result.handle, &auth_response)
                        .expect("finish authentication");
                }
            }));
        }
        for h in handles {
            h.join().expect("thread join");
        }

        let doc = store.get(&cred_b64).expect("credential stored");
        let doc_val: serde_json::Value = serde_json::from_value(doc.as_ref().clone()).unwrap();
        assert_eq!(
            doc_val["counter"].as_u64(),
            Some(expected_counter),
            "concurrent counter updates must not lose updates"
        );
    }
}
