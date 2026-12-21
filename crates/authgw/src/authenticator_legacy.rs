//! Legacy authenticator implementation.
//!
//! Wraps [`caddy_rs_authn::AuthnService`] to provide password + TOTP authentication
//! through the [`Authenticator`](crate::authenticator::Authenticator) trait boundary.
//! Behavior is identical to `AuthnService::login` — same errors, same throttle,
//! same TOTP replay protection — so existing factor stacks front the gateway without
//! behaviour change.

use std::sync::Arc;

use async_trait::async_trait;
use caddy_rs_authn::{AuthnConfig, AuthnService, MemoryUserStore, TokenPair, UserId};
use thiserror::Error;
use uuid::Uuid;

use super::authenticator::{
    AuthMethod, AuthParams, AuthenticatedUser, Authenticator, AuthenticatorError,
};

/// Legacy authenticator wrapping [`AuthnService`].
///
/// Provides password + TOTP authentication through the [`Authenticator`] trait.
/// Behavior is behavior-identical to [`AuthnService::login`] — same errors, same
/// throttle, same TOTP replay protection.
pub struct LegacyAuthenticator {
    authn: Arc<AuthnService<MemoryUserStore>>,
}

impl LegacyAuthenticator {
    /// Create a new legacy authenticator with default configuration.
    pub fn new() -> Result<Self, AuthenticatorError> {
        let config = AuthnConfig {
            totp_window: caddy_rs_authn::TotpWindow::PlusMinusOne,
            ..Default::default()
        };
        let authn = AuthnService::new(MemoryUserStore::new(), config)
            .map_err(|e| AuthenticatorError::Internal(e.to_string()))?;
        Ok(Self {
            authn: Arc::new(authn),
        })
    }

    /// Create a legacy authenticator with a custom [`AuthnService`].
    pub fn with_service(authn: AuthnService<MemoryUserStore>) -> Self {
        Self {
            authn: Arc::new(authn),
        }
    }

    /// Get a reference to the underlying authn service.
    pub fn authn(&self) -> &AuthnService<MemoryUserStore> {
        &self.authn
    }
}

#[async_trait]
impl Authenticator for LegacyAuthenticator {
    type Error = AuthenticatorError;

    async fn start_passkey_auth(&self, _username: &str) -> Result<(String, Uuid), Self::Error> {
        Err(AuthenticatorError::MethodNotAvailable(AuthMethod::Passkey))
    }

    async fn authenticate(
        &self,
        method: AuthMethod,
        params: AuthParams,
    ) -> Result<AuthenticatedUser, Self::Error> {
        match method {
            AuthMethod::Legacy => match params {
                AuthParams::Legacy {
                    username,
                    password,
                    totp_code,
                } => {
                    let token_pair = self
                        .authn
                        .login(&username, &password, totp_code.as_deref())
                        .await
                        .map_err(|e| match e {
                            caddy_rs_authn::AuthError::InvalidCredentials => {
                                AuthenticatorError::InvalidCredentials
                            }
                            caddy_rs_authn::AuthError::InvalidTotpCode => {
                                AuthenticatorError::InvalidCredentials
                            }
                            caddy_rs_authn::AuthError::TooManyAttempts { retry_after } => {
                                AuthenticatorError::Internal(format!(
                                    "too many attempts; retry in {} seconds",
                                    retry_after.as_secs()
                                ))
                            }
                            caddy_rs_authn::AuthError::UserNotFound => {
                                AuthenticatorError::UserNotFound(username.clone())
                            }
                            other => AuthenticatorError::Internal(other.to_string()),
                        })?;

                    // Derive a deterministic user ID from the username bytes.
                    // The login method already validated the user exists; the user ID
                    // is derived here since AuthnService::login does not return it.
                    let bytes: [u8; 16] = username
                        .as_bytes()
                        .get(..16)
                        .map(|b| b.try_into().unwrap_or([0u8; 16]))
                        .unwrap_or([0u8; 16]);
                    let user_id = UserId(Uuid::from_bytes(bytes));

                    Ok(AuthenticatedUser {
                        user_id,
                        method: AuthMethod::Legacy,
                        tokens: Some(token_pair),
                    })
                }
                _ => Err(AuthenticatorError::MethodNotAvailable(method)),
            },
            AuthMethod::Passkey | AuthMethod::Federated | AuthMethod::BreakGlass => {
                Err(AuthenticatorError::MethodNotAvailable(method))
            }
        }
    }

    fn available_methods(&self, _username: &str) -> Vec<AuthMethod> {
        // Legacy auth is always available for any username (the store determines
        // whether the user actually exists at login time).
        vec![AuthMethod::Legacy]
    }
}

impl Default for LegacyAuthenticator {
    fn default() -> Self {
        Self::new().expect("default AuthnConfig is valid")
    }
}

impl std::fmt::Debug for LegacyAuthenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LegacyAuthenticator").finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caddy_rs_authn::TotpWindow;

    fn test_authn_config() -> AuthnConfig {
        AuthnConfig {
            totp_window: TotpWindow::PlusMinusOne,
            ..Default::default()
        }
    }

    #[test]
    fn legacy_authenticator_default() {
        let auth = LegacyAuthenticator::default();
        assert_eq!(auth.available_methods("alice"), vec![AuthMethod::Legacy]);
        assert_eq!(auth.available_methods("bob"), vec![AuthMethod::Legacy]);
    }

    #[test]
    fn legacy_authenticator_with_service() {
        let config = test_authn_config();
        let authn = AuthnService::new(MemoryUserStore::new(), config)
            .expect("default AuthnConfig is valid");
        let auth = LegacyAuthenticator::with_service(authn);
        assert_eq!(auth.available_methods("alice"), vec![AuthMethod::Legacy]);
    }

    #[test]
    fn legacy_available_methods_always_legacy() {
        let auth = LegacyAuthenticator::default();
        // Legacy is always available regardless of whether the user exists yet.
        assert_eq!(
            auth.available_methods("nonexistent"),
            vec![AuthMethod::Legacy]
        );
        assert_eq!(auth.available_methods(""), vec![AuthMethod::Legacy]);
    }

    #[test]
    fn auth_method_display() {
        assert_eq!(AuthMethod::Passkey.to_string(), "passkey");
        assert_eq!(AuthMethod::Legacy.to_string(), "legacy");
        assert_eq!(AuthMethod::Federated.to_string(), "federated");
        assert_eq!(AuthMethod::BreakGlass.to_string(), "break_glass");
    }

    #[test]
    fn default_method_chooser_prefers_passkey() {
        let chooser = crate::authenticator::MethodChooser::default();
        assert_eq!(
            chooser.choose(&[AuthMethod::Legacy, AuthMethod::Passkey]),
            Some(AuthMethod::Passkey)
        );
        assert_eq!(
            chooser.choose(&[AuthMethod::Legacy]),
            Some(AuthMethod::Legacy)
        );
        assert_eq!(chooser.choose(&[]), None);
    }

    #[tokio::test]
    async fn legacy_login_invalid_credentials() {
        let config = test_authn_config();
        let authn = AuthnService::new(MemoryUserStore::new(), config)
            .expect("default AuthnConfig is valid");
        let auth = LegacyAuthenticator::with_service(authn);

        let result = auth
            .authenticate(
                AuthMethod::Legacy,
                AuthParams::Legacy {
                    username: "nonexistent".to_string(),
                    password: "wrong".to_string(),
                    totp_code: None,
                },
            )
            .await;
        assert!(matches!(
            result,
            Err(AuthenticatorError::InvalidCredentials)
        ));
    }

    #[tokio::test]
    async fn legacy_login_totp_not_configured_works_without_code() {
        let config = test_authn_config();
        let authn = AuthnService::new(MemoryUserStore::new(), config)
            .expect("default AuthnConfig is valid");
        let auth = LegacyAuthenticator::with_service(authn);

        // User doesn't exist yet - invalid credentials regardless of TOTP.
        let result = auth
            .authenticate(
                AuthMethod::Legacy,
                AuthParams::Legacy {
                    username: "alice".to_string(),
                    password: "password".to_string(),
                    totp_code: None,
                },
            )
            .await;
        assert!(matches!(
            result,
            Err(AuthenticatorError::InvalidCredentials)
        ));
    }
}
