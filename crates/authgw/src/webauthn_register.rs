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
    /// The username this registration is for. Stored with the credential so authentication
    /// can look up credentials belonging to a specific user.
    user_name: String,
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
#[derive(Clone, Debug, serde::Serialize)]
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
        Ok(Self::with_ttl(
            rp_id,
            rp_origin,
            credential_store,
            Duration::from_secs(5 * 60),
        ))
    }

    /// Create a new ceremony with a custom TTL for challenges (used by tests).
    pub fn with_ttl(
        rp_id: &str,
        rp_origin: &Url,
        credential_store: Arc<dyn CredentialStore>,
        ttl: Duration,
    ) -> Self {
        let webauthn = Webauthn::new(rp_id, "caddy-rs", rp_origin.as_str());

        Self {
            webauthn,
            rp_id: rp_id.to_string(),
            pending: Arc::default(),
            ttl,
            credential_store,
        }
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

        let (challenge, state) =
            self.webauthn
                .start_registration(&user_handle, user_name, user_display_name, &[]);

        let challenge_response = serde_json::to_value(&challenge)
            .map_err(|e| RegistrationError::Serialize(e.to_string()))?;

        self.pending.insert(
            handle,
            PendingRegistration {
                state,
                created_at: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
                user_name: user_name.to_string(),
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
            "user_name": pending.user_name,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{CredentialStore, MemoryCredentialStore};
    use ed25519_dalek::Signer;
    use sha2::{Digest, Sha256};

    fn test_store() -> Arc<dyn CredentialStore> {
        Arc::new(MemoryCredentialStore::default())
    }

    fn reg_ceremony(store: Arc<dyn CredentialStore>) -> RegistrationCeremony {
        let rp_origin = Url::parse("https://example.com").unwrap();
        RegistrationCeremony::new("example.com", &rp_origin, store)
            .expect("create registration ceremony")
    }

    fn dummy_register_response() -> RegistrationResponse {
        RegistrationResponse {
            id: "".to_string(),
            transports: vec![],
            attestation_object: "".to_string(),
            client_data_json: "".to_string(),
        }
    }

    // ---- start ----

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
        assert_eq!(result.challenge_response.get("challenge").is_some(), true);
    }

    #[test]
    fn start_registration_returns_handle_and_challenge() {
        let store = test_store();
        let rp_origin = Url::parse("https://example.com").unwrap();
        let ceremony = RegistrationCeremony::new("example.com", &rp_origin, store.clone())
            .expect("create ceremony");

        let result = ceremony
            .start("user1", "alice", "Alice")
            .expect("start registration");
        assert!(!result.challenge_response.to_string().is_empty());
        assert_ne!(result.handle, Uuid::nil());
    }

    #[test]
    fn start_registration_with_no_existing_credentials() {
        // With no credentials registered yet, exclude_credentials is empty and the
        // ceremony must still produce a challenge.
        let store = test_store();
        let rp_origin = Url::parse("https://example.com").unwrap();
        let ceremony = RegistrationCeremony::new("example.com", &rp_origin, store.clone())
            .expect("create ceremony");

        let result = ceremony
            .start("user2", "bob", "Bob")
            .expect("start registration");
        assert!(!result.challenge_response.to_string().is_empty());
        assert_ne!(result.handle, Uuid::nil());
    }

    // ---- finish: rejection paths ----

    #[test]
    fn finish_with_unknown_handle_is_refused() {
        let store = test_store();
        let ceremony = reg_ceremony(store);
        let err = ceremony
            .finish(Uuid::new_v4(), &dummy_register_response())
            .expect_err("unknown handle");
        assert!(matches!(err, RegistrationError::NoPendingRegistration(_)));
    }

    #[test]
    fn finish_registration_handle_is_consumed_by_first_attempt() {
        let store = test_store();
        let ceremony = reg_ceremony(store);
        let result = ceremony
            .start("user1", "alice", "Alice")
            .expect("start registration");
        // A bogus attestation fails verification but consumes the pending state.
        assert!(ceremony
            .finish(result.handle, &dummy_register_response())
            .is_err());
        let second = ceremony.finish(result.handle, &dummy_register_response());
        assert!(matches!(
            second,
            Err(RegistrationError::NoPendingRegistration(_))
        ));
    }

    #[test]
    fn finish_registration_invalid_credential_yields_webauthn_error() {
        let store = test_store();
        let ceremony = reg_ceremony(store);
        let result = ceremony
            .start("user1", "alice", "Alice")
            .expect("start registration");
        let err = ceremony
            .finish(result.handle, &dummy_register_response())
            .expect_err("attestation verification must fail");
        assert!(matches!(err, RegistrationError::Webauthn(_)));
    }

    // ---------- synthetic authenticator (Ed25519) ----------

    /// A minimal fake authenticator that produces valid WebAuthn registration
    /// and authentication responses passkey-auth will cryptographically verify.
    struct FakeAuthenticator {
        sk: ed25519_dalek::SigningKey,
        credential_id: Vec<u8>,
        flags: u8,
    }

    const FLAG_UP: u8 = 1 << 0;
    const FLAG_UV: u8 = 1 << 2;
    const FLAG_AT: u8 = 1 << 6;
    const RP_ID: &str = "example.com";
    const ORIGIN: &str = "https://example.com/";

    impl FakeAuthenticator {
        fn new() -> Self {
            let seed = [0x42u8; 32];
            Self {
                sk: ed25519_dalek::SigningKey::from_bytes(&seed),
                credential_id: b"test-credential-0001".to_vec(),
                flags: FLAG_UP | FLAG_UV,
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
            buf.extend_from_slice(&Sha256::digest(RP_ID.as_bytes()));
            buf.push(self.flags | FLAG_AT);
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
                r#"{{"type":"{kind}","challenge":"{challenge_b64}","origin":"{ORIGIN}","crossOrigin":false}}"#
            );
            let raw = json.into_bytes();
            let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw);
            (raw, enc)
        }

        /// Build a RegistrationResponse for a given challenge.
        fn register_response(
            &self,
            challenge: &passkey_auth::RegistrationChallenge,
        ) -> passkey_auth::RegistrationResponse {
            let (_raw, cdj_b64) = Self::client_data("webauthn.create", &challenge.challenge);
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
            buf.extend_from_slice(&Sha256::digest(RP_ID.as_bytes()));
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

        /// Build an AuthenticationResponse for a given challenge and counter.
        fn assert_response(
            &self,
            challenge: &passkey_auth::AuthenticationChallenge,
            counter: u32,
        ) -> passkey_auth::AuthenticationResponse {
            let auth_data = self.auth_data_authenticate(counter);
            let (raw, cdj_b64) = Self::client_data("webauthn.get", &challenge.challenge);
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
    fn finish_registration_stores_credential() {
        let store = test_store();
        let rp_origin = Url::parse(ORIGIN).unwrap();
        let ceremony =
            RegistrationCeremony::new(RP_ID, &rp_origin, store.clone()).expect("create ceremony");

        // Start a ceremony to get a valid handle + challenge.
        let result = ceremony
            .start("user1", "alice", "Alice")
            .expect("start registration");
        let challenge_b64 = result
            .challenge_response
            .get("challenge")
            .and_then(|c| c.as_str())
            .expect("challenge in response");

        let auth = FakeAuthenticator::new();
        // Build a RegistrationResponse using the challenge from start().
        let (_raw, cdj_b64) = FakeAuthenticator::client_data("webauthn.create", challenge_b64);
        let attestation =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(auth.attestation_object());
        let response = passkey_auth::RegistrationResponse {
            id: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&auth.credential_id),
            transports: vec!["internal".to_string()],
            attestation_object: attestation,
            client_data_json: cdj_b64,
        };

        let registered = ceremony.finish(result.handle, &response).unwrap();
        assert_eq!(
            registered.credential_id,
            base64_url_encode(b"test-credential-0001")
        );
        assert_eq!(registered.public_key, auth.cose_pubkey());
        // FakeAuthenticator doesn't set BE/BS flags, so they default to false.
        assert_eq!(registered.backup_eligible, false);
        assert_eq!(registered.backup_state, false);

        // Verify it's retrievable from the store.
        let doc = store
            .get(&registered.credential_id)
            .expect("credential stored");
        let doc_val: serde_json::Value = serde_json::from_value(doc.as_ref().clone()).unwrap();
        assert_eq!(doc_val["cred_id"], registered.credential_id);
        assert_eq!(doc_val["rp_id"], RP_ID);
    }

    #[test]
    fn expired_registration_challenge_is_refused() {
        let store = test_store();
        let rp_origin = Url::parse(ORIGIN).unwrap();
        let ceremony = RegistrationCeremony::with_ttl(
            RP_ID,
            &rp_origin,
            store.clone(),
            std::time::Duration::from_secs(1),
        );

        let result = ceremony.start("user1", "alice", "Alice").expect("start");
        std::thread::sleep(std::time::Duration::from_secs(2));
        let err = ceremony
            .finish(result.handle, &dummy_register_response())
            .expect_err("expired");
        assert!(matches!(err, RegistrationError::ExpiredChallenge));
    }

    #[test]
    fn start_registration_distinct_users_yield_distinct_handles() {
        let store = test_store();
        let rp_origin = Url::parse(ORIGIN).unwrap();
        let ceremony =
            RegistrationCeremony::new(RP_ID, &rp_origin, store.clone()).expect("create ceremony");
        let first = ceremony.start("user-a", "alice", "Alice").expect("start");
        let second = ceremony.start("user-b", "bob", "Bob").expect("start");
        assert_ne!(first.handle, second.handle);
        assert_ne!(
            first.challenge_response.to_string(),
            second.challenge_response.to_string()
        );
    }

    #[test]
    fn registration_challenge_contains_rp_and_user() {
        let store = test_store();
        let rp_origin = Url::parse(ORIGIN).unwrap();
        let ceremony =
            RegistrationCeremony::new(RP_ID, &rp_origin, store.clone()).expect("create ceremony");
        let result = ceremony.start("user1", "alice", "Alice").expect("start");
        let body = result.challenge_response.to_string();
        assert!(body.contains(RP_ID));
        assert!(body.contains("alice"));
    }
}
