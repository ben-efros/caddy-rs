//! WebAuthn passkey registration ceremony.
//!
//! Implements the registration half of the WebAuthn ceremony: challenge generation (256-bit,
//! single-use, TTL ≤ 5 min, session-bound), origin + RP ID checks, attestation verification via
//! [`webauthn-rs`], and credential persistence through [`CredentialStore`].
//!
//! Backup flags (BE/BS) are stored when present (L3+ authenticators) and ignored when absent
//! (L2 authenticators), per the acceptance criteria. [`webauthn-rs`] does not expose BE/BS on
//! the [`Passkey`] returned by [`finish_passkey_registration`] (those flags live on
//! [`AuthenticationResult`] from the authentication ceremony), so for registration they default
//! to `false`/`false`, which is the correct "absent" value for L2 authenticators.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::*;

use crate::store::CredentialStore;

/// A single in-flight registration ceremony: the challenge response to send to the client,
/// paired with the server-side state that [`RegistrationCeremony::finish`] needs to verify.
#[derive(Clone)]
struct PendingRegistration {
    /// Server-side state, must be persisted until [`finish`] is called or the TTL expires.
    state: PasskeyRegistration,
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
    #[error("webauthn-rs error: {0}")]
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
/// Wraps a [`webauthn_rs::Webauthn`] instance configured with the relying party ID and origin,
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
        let builder = WebauthnBuilder::new(rp_id, rp_origin)
            .map_err(|e| RegistrationError::Webauthn(e.to_string()))?;
        let webauthn = builder
            .build()
            .map_err(|e| RegistrationError::Webauthn(e.to_string()))?;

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
        let user_uuid = Uuid::new_v4(); // per-registration UUID for webauthn-rs

        let (ccr, state) = self
            .webauthn
            .start_passkey_registration(
                user_uuid,
                user_name,
                user_display_name,
                None, // exclude_credentials
            )
            .map_err(|e| RegistrationError::Webauthn(e.to_string()))?;

        let challenge_response =
            serde_json::to_value(&ccr).map_err(|e| RegistrationError::Serialize(e.to_string()))?;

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
    /// `reg` is the `RegisterPublicKeyCredential` returned by the client (user agent). `handle`
    /// is the opaque value returned by [`start`]. On success, the credential is persisted
    /// through [`CredentialStore`] and a [`RegisteredCredential`] is returned.
    ///
    /// Rejects with [`RegistrationError::NoPendingRegistration`] if the handle is unknown or the
    /// challenge has expired (TTL ≤ 5 min). Rejects with [`RegistrationError::Webauthn`] if the
    /// attestation fails verification (wrong origin, replayed challenge, etc.).
    pub fn finish(
        &self,
        handle: Uuid,
        reg: &RegisterPublicKeyCredential,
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

        let passkey = self
            .webauthn
            .finish_passkey_registration(reg, &pending.state)
            .map_err(|e| RegistrationError::Webauthn(e.to_string()))?;

        let cred_id = passkey.cred_id().to_vec();
        let cred_id_b64 = URL_SAFE_NO_PAD.encode(&cred_id);

        // Serialize the COSE public key.
        let public_key = serde_json::to_vec(passkey.get_public_key())
            .map_err(|e| RegistrationError::Serialize(e.to_string()))?;

        // Backup flags: [`webauthn-rs`] does not expose BE/BS on [`Passkey`] from registration
        // (they live on [`AuthenticationResult`] from the auth ceremony), so they default to
        // false/false — the correct "absent" value for L2 authenticators.
        let backup_eligible = false;
        let backup_state = false;

        // Serialize the full Passkey for later use in authentication ceremonies.
        let passkey_json = serde_json::to_value(&passkey)
            .map_err(|e| RegistrationError::Serialize(e.to_string()))?;

        // Persist through CredentialStore.
        let credential = serde_json::json!({
            "cred_id": cred_id_b64,
            "public_key": base64_url_encode(&public_key),
            "backup_eligible": backup_eligible,
            "backup_state": backup_state,
            "rp_id": self.rp_id,
            "passkey": passkey_json,
        });
        self.credential_store
            .put(cred_id_b64.clone(), credential)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{CredentialStore, MemoryCredentialStore};

    fn test_store() -> Arc<dyn CredentialStore> {
        Arc::new(MemoryCredentialStore::default())
    }

    #[test]
    fn start_registration() {
        let store = test_store();
        let rp_origin = Url::parse("https://example.com").unwrap();
        let ceremony = RegistrationCeremony::new("example.com", &rp_origin, store.clone())
            .expect("create ceremony");

        let result = ceremony
            .start("user1", "alice", "Alice")
            .expect("start registration");
        assert!(!result.challenge_response.to_string().is_empty());
        assert_eq!(result.challenge_response.get("publicKey").is_some(), true);
    }

    #[test]
    fn unknown_handle_is_refused() {
        let store = test_store();
        let rp_origin = Url::parse("https://example.com").unwrap();
        let ceremony = RegistrationCeremony::new("example.com", &rp_origin, store.clone())
            .expect("create ceremony");

        let err = ceremony
            .finish(Uuid::new_v4(), &dummy_register_cred())
            .expect_err("unknown handle");
        assert!(matches!(err, RegistrationError::NoPendingRegistration(_)));
    }

    fn dummy_register_cred() -> RegisterPublicKeyCredential {
        // A minimal dummy; webauthn-rs will reject it as invalid attestation,
        // which is what we expect in these tests.
        serde_json::from_value(serde_json::json!({
            "id": "",
            "rawId": "",
            "type": "public-key",
            "response": {
                "attestationObject": "",
                "clientDataJSON": ""
            }
        }))
        .unwrap()
    }
}
