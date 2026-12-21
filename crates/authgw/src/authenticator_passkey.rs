//! Passkey authenticator implementation.
//!
//! Implements the [`Authenticator`](crate::authenticator::Authenticator) trait
//! using WebAuthn passkeys. Wraps [`AssertionCeremony`](crate::webauthn_assert::AssertionCeremony)
//! for authentication ceremonies, looking up credentials through
//! [`CredentialStore`](crate::store::CredentialStore).

use std::sync::Arc;

use async_trait::async_trait;
use caddy_rs_authn::{AuthnService, TokenPair, UserId};
use passkey_auth::AuthenticationResponse;
use serde_json::Value;
use uuid::Uuid;

use crate::store::CredentialStore;
use crate::webauthn_assert::{AssertionCeremony, AssertionError, AssertionResult};
use crate::webauthn_register::RegistrationCeremony;

use super::authenticator::{
    AuthMethod, AuthParams, AuthenticatedUser, Authenticator, AuthenticatorError,
};

/// Passkey authenticator.
///
/// Wraps WebAuthn assertion and registration ceremonies, looking up stored
/// credentials through [`CredentialStore`]. Implements [`Authenticator`].
pub struct PasskeyAuthenticator {
    assertion: AssertionCeremony,
    registration: RegistrationCeremony,
    store: Arc<dyn CredentialStore>,
}

impl PasskeyAuthenticator {
    /// Create a new passkey authenticator.
    pub fn new(
        assertion: AssertionCeremony,
        registration: RegistrationCeremony,
        store: Arc<dyn CredentialStore>,
    ) -> Self {
        Self {
            assertion,
            registration,
            store,
        }
    }

    /// Look up a user's registered credential IDs.
    ///
    /// Returns the base64url-encoded credential IDs stored in the credential store for `username`.
    fn credential_ids_for_user(&self, username: &str) -> Result<Vec<String>, AuthenticatorError> {
        let kids = self
            .store
            .list_kids()
            .map_err(|e| AuthenticatorError::Internal(e.to_string()))?;

        let mut result = Vec::new();
        for kid in &kids {
            let doc = self
                .store
                .get(kid)
                .map_err(|e| AuthenticatorError::Internal(e.to_string()))?;
            let doc: Value = serde_json::from_value(doc.as_ref().clone())
                .map_err(|e| AuthenticatorError::Serialize(e.to_string()))?;
            // Only return credentials belonging to this user. Older credentials without a
            // user_name field (registered before this change) are not returned.
            if doc.get("user_name").and_then(|v| v.as_str()) == Some(username) {
                result.push(kid.clone());
            }
        }
        Ok(result)
    }

    /// Convert an [`AssertionResult`] into an [`AuthenticatedUser`].
    fn assertion_to_authenticated(&self, result: AssertionResult) -> AuthenticatedUser {
        // Derive a deterministic user ID from the credential ID bytes.
        // In a full implementation, the stored credential document would contain
        // a user_id field mapping credentials to users.
        let bytes: [u8; 16] = result
            .credential_id
            .as_bytes()
            .get(..16)
            .map(|b| b.try_into().unwrap_or([0u8; 16]))
            .unwrap_or([0u8; 16]);
        let user_id = UserId(Uuid::from_bytes(bytes));

        AuthenticatedUser {
            user_id,
            method: AuthMethod::Passkey,
            tokens: None,
        }
    }
}

#[async_trait]
impl Authenticator for PasskeyAuthenticator {
    type Error = AuthenticatorError;

    async fn start_passkey_auth(&self, username: &str) -> Result<(String, Uuid), Self::Error> {
        // Verify the user has at least one registered credential.
        let cred_ids = self.credential_ids_for_user(username)?;
        if cred_ids.is_empty() {
            return Err(AuthenticatorError::UserNotFound(username.to_string()));
        }

        let result = self
            .assertion
            .start()
            .map_err(|e| AuthenticatorError::Webauthn(e.to_string()))?;

        Ok((result.challenge_response.to_string(), result.handle))
    }

    async fn authenticate(
        &self,
        method: AuthMethod,
        params: AuthParams,
    ) -> Result<AuthenticatedUser, Self::Error> {
        match method {
            AuthMethod::Passkey => match params {
                AuthParams::Passkey { handle, assertion } => {
                    let reg: AuthenticationResponse = serde_json::from_str(&assertion)
                        .map_err(|e| AuthenticatorError::Serialize(e.to_string()))?;

                    let result = self
                        .assertion
                        .finish(handle, &reg)
                        .map_err(|e| AuthenticatorError::Webauthn(e.to_string()))?;

                    Ok(self.assertion_to_authenticated(result))
                }
                _ => Err(AuthenticatorError::MethodNotAvailable(method)),
            },
            AuthMethod::Legacy | AuthMethod::Federated | AuthMethod::BreakGlass => {
                Err(AuthenticatorError::MethodNotAvailable(method))
            }
        }
    }

    fn available_methods(&self, username: &str) -> Vec<AuthMethod> {
        match self.credential_ids_for_user(username) {
            Ok(ids) if !ids.is_empty() => vec![AuthMethod::Passkey],
            _ => Vec::new(),
        }
    }
}
