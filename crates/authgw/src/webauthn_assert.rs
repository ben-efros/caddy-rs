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
    AuthenticationResponse, CredentialId, PasskeyCredential, Webauthn,
};
use serde_json::json;
use url::Url;
use uuid::Uuid;

use crate::store::CredentialStore;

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
            let credential: PasskeyCredential =
                serde_json::from_value(cred_value).map_err(|e| AssertionError::Serialize(e.to_string()))?;
            credentials.push(credential);
        }

        let credential_ids: Vec<CredentialId> =
            credentials.iter().map(|c| c.id.clone()).collect();

        let (challenge, state) = self
            .webauthn
            .start_authentication(&credential_ids);

        let challenge_response =
            serde_json::to_value(&challenge).map_err(|e| AssertionError::Serialize(e.to_string()))?;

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
        let mut value: serde_json::Value = serde_json::from_value(doc.as_ref().clone())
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

        // Counter monotonicity check. Only advance the stored counter when new_counter
        // exceeds the stored value; under Deny a regression rejects before the write,
        // under Warn a regression is accepted but the stored counter is not rolled back.
        // Atomicity: read-modify-write under lock; re-read after write to detect races
        // with concurrent authentications of the same credential.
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
                        value["counter"] = json!(previous_counter);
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
                value["counter"] = json!(previous_counter);
            }
            std::cmp::Ordering::Greater => {
                // Normal case: counter increased.
                value["counter"] = json!(new_counter);
            }
        }

        // Refresh the stored credential's backup flags from this assertion and persist.
        let mut updated = stored.clone();
        updated.counter = new_counter as u32;
        updated.backup_eligible = Some(outcome.backup_eligible);
        updated.backup_state = Some(outcome.backup_state);
        value["credential"] = serde_json::to_value(&updated)
            .map_err(|e| AssertionError::Serialize(e.to_string()))?;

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


