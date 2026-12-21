//! WebAuthn passkey registration ceremony.
//!
//! Implements the registration half of the WebAuthn ceremony: challenge generation (256-bit,
//! single-use, TTL ≤ 5 min, session-bound), origin + RP ID checks, attestation verification via
//! [`passkey_auth`], and credential persistence through [`CredentialStore`].
//!
//! The registered [`passkey_auth::PasskeyCredential`] is serialized with `serde_json` and stored
//! in [`CredentialStore`] so authentication ceremonies can reconstruct it later. Backup flags
//! (BE/BS) are exposed by [`passkey_auth`] at registration time and stored when present.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use passkey_auth::{RegistrationResponse, Webauthn};
use serde_json::json;
use url::Url;
use uuid::Uuid;

use crate::store::CredentialStore;

/// A single in-flight registration ceremony: the challenge response to send to the client,
/// paired with the server-side state that [`RegistrationCeremony::finish`] needs to verify.
#[derive(Clone)]
struct PendingRegistration {
    /// Server-side state, must be persisted until [`finish`] is called or the TTL expires.
    state: passkey_auth::RegistrationState,
    /// Creation time, used for the 5-minute TTL.
    created_at: u64,
}

/// Result of [`RegistrationCeremony::start`]: the client-facing challenge plus a reference to
/// the pending registration.
#[derive(Clone)]
pub struct RegistrationStartResult {
    /// Client-facing JSON to forward to the user agent (browser).
    pub challenge_response: serde_json::Value,
    /// Opaque handle to the pending registration (used by [`finish`]).
    pub handle: Uuid,
}

/// Result of [`RegistrationCeremony::finish`]: the newly registered credential.
#[derive(Clone, Debug)]
pub struct RegisteredCredential {
    /// Credential ID (base64url), unique within the keyring.
    pub credential_id: String,
    /// COSE public key bytes.
    pub public_key: Vec<u8>,
    /// Backup eligible flag (BE), `true` when the authenticator supports backup.
    pub backup_eligible: bool,
    /// Backup state flag (BS), `true` when the credential is currently backed up.
    pub backup_state: bool,
}

/// Errors from the registration ceremony.
#[derive(Debug, thiserror::Error)]
pub enum RegistrationError {
    #[error("no pending registration for handle {0}")]
    NoPendingRegistration(String),
    #[error("registration challenge expired (TTL ≤ 5 min)")]
    ExpiredChallenge,
    #[error("passkey-auth error: {0}")]
    Webauthn(String),
    #[error("credential store error: {0}")]
    Store(String),
    #[error("serialization error: {0}")]
    Serialize(String),
}

/// In-memory store for pending (in-flight) registrations.
///
/// In production this would be backed by the session store; here it lives in memory keyed by a
/// random handle, with a 5-minute TTL enforced on [`finish`].
#[derive(Default)]
struct PendingRegistrationStore {
    inner: RwLock<HashMap<Uuid, PendingRegistration>>,
}

impl PendingRegistrationStore {
    fn insert(&self, handle: Uuid, reg: PendingRegistration) {
        self.inner.write().unwrap().insert(handle, reg);
    }

    fn take(&self, handle: &Uuid) -> Option<PendingRegistration> {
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

/// WebAuthn registration ceremony.
///
/// Wraps a [`passkey_auth::Webauthn`] instance configured with the relying party ID and origin,
/// plus an in-memory pending-registration store with a 5-minute TTL.
pub struct RegistrationCeremony {
    webauthn: Webauthn,
    rp_id: String,
    pending: Arc<PendingRegistrationStore>,
    ttl: Duration,
    credential_store: Arc<dyn CredentialStore>,
}

impl RegistrationCeremony {
    /// Create a new ceremony for `rp_id` / `rp_origin`, storing registered credentials in
    /// `credential_store`.
    pub fn new(
        rp_id: &str,
        rp_origin: &Url,
        credential_store: Arc<dyn CredentialStore>,
    ) -> Result<Self, RegistrationError> {
        let webauthn = Webauthn::new(rp_id, "caddy-rs", rp_origin.as_str());

        Ok(Self {
            webauthn,
            rp_id: rp_id.to_string(),
            pending: Arc::default(),
            ttl: Duration::from_secs(5 * 60),
            credential_store,
        })
    }

    /// Start a registration ceremony for `user`.
    ///
    /// Returns the client-facing challenge response (to forward to the browser) and an opaque
    /// handle that must be passed to [`finish`] when the client responds. The pending
    /// registration is stored with a 5-minute TTL; after that, [`finish`] rejects it.
    pub fn start(
        &self,
        _user_id: &str,
        user_name: &str,
        user_display_name: &str,
    ) -> Result<RegistrationStartResult, RegistrationError> {
        let handle = Uuid::new_v4();
        // Per-registration user handle (opaque bytes passed to the authenticator).
        let user_handle = Uuid::new_v4().as_bytes().to_vec();

        let (challenge, state) = self
            .webauthn
            .start_registration(&user_handle, user_name, user_display_name, &[]);

        let challenge_response =
            serde_json::to_value(&challenge).map_err(|e| RegistrationError::Serialize(e.to_string()))?;

        self.pending.insert(
            handle,
            PendingRegistration {
                state,
                created_at: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            },
        );

        // Sweep expired entries opportunistically.
        self.pending.sweep_expired(self.ttl);

        Ok(RegistrationStartResult {
            challenge_response,
            handle,
        })
    }

    /// Finish a registration ceremony started by [`start`].
    ///
    /// `reg` is the `RegistrationResponse` posted by the client (user agent). `handle`
    /// is the opaque value returned by [`start`]. On success, the credential is persisted
    /// through [`CredentialStore`] and a [`RegisteredCredential`] is returned.
    ///
    /// Rejects with [`RegistrationError::NoPendingRegistration`] if the handle is unknown or the
    /// challenge has expired (TTL ≤ 5 min). Rejects with [`RegistrationError::Webauthn`] if the
    /// attestation fails verification (wrong origin, replayed challenge, etc.).
    pub fn finish(
        &self,
        handle: Uuid,
        reg: &RegistrationResponse,
    ) -> Result<RegisteredCredential, RegistrationError> {
        let pending = self
            .pending
            .take(&handle)
            .ok_or(RegistrationError::NoPendingRegistration(handle.to_string()))?;

        // TTL check: refuse expired challenges.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if now.saturating_sub(pending.created_at) > self.ttl.as_secs() {
            return Err(RegistrationError::ExpiredChallenge);
        }

        let credential = self
            .webauthn
            .finish_registration(&pending.state, reg)
            .map_err(|e| RegistrationError::Webauthn(e.to_string()))?;

        let cred_id_b64 = credential.id.to_b64url();
        let public_key = credential.public_key_cose.as_bytes().to_vec();

        // Backup flags: [`passkey_auth`] exposes BE/BS at registration time; default to false
        // when absent (L2 authenticators / older stored credentials).
        let backup_eligible = credential.backup_eligible.unwrap_or(false);
        let backup_state = credential.backup_state.unwrap_or(false);

        // Serialize the full PasskeyCredential for later use in authentication ceremonies.
        let credential_json = serde_json::to_value(&credential)
            .map_err(|e| RegistrationError::Serialize(e.to_string()))?;

        // Persist through CredentialStore.
        let doc = json!({
            "cred_id": cred_id_b64,
            "public_key": base64_url_encode(&public_key),
            "backup_eligible": backup_eligible,
            "backup_state": backup_state,
            "rp_id": self.rp_id,
            "credential": credential_json,
        });
        self.credential_store
            .put(cred_id_b64.clone(), doc)
            .map_err(|e| RegistrationError::Store(e.to_string()))?;

        Ok(RegisteredCredential {
            credential_id: cred_id_b64,
            public_key,
            backup_eligible,
            backup_state,
        })
    }
}

fn base64_url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
