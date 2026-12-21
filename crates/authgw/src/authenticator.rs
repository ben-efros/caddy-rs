//! Authenticator trait and method implementations.
//!
//! Provides a unified authentication abstraction supporting multiple methods:
//! passkey (WebAuthn), legacy (password + TOTP), federated (OAuth/OIDC), and
//! break-glass (emergency access). A [`MethodChooser`] selects the appropriate
//! method based on user enrollment and policy.
//!
//! The trait is object-safe and third-party implementations are supported.

use std::fmt;

use async_trait::async_trait;
use caddy_rs_authn::{TokenPair, UserId};
use thiserror::Error;
use uuid::Uuid;

/// Authentication method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthMethod {
    /// WebAuthn passkey authentication.
    #[default]
    Passkey,
    /// Password + TOTP legacy authentication.
    Legacy,
    /// Federated identity (OAuth/OIDC).
    Federated,
    /// Emergency break-glass access.
    BreakGlass,
}

/// Parameters for an authentication attempt.
pub enum AuthParams {
    /// Passkey assertion ceremony response.
    ///
    /// The `handle` is obtained from [`AssertionCeremony::start`](crate::webauthn_assert::AssertionCeremony::start)
    /// and links this finish attempt to the previously issued challenge.
    Passkey {
        /// Opaque handle from the assertion ceremony start.
        handle: Uuid,
        /// The signed assertion (JSON from navigator.credentials.get).
        assertion: String,
    },
    /// Legacy username/password/TOTP login.
    Legacy {
        username: String,
        password: String,
        totp_code: Option<String>,
    },
    /// Federated identity token (OAuth/OIDC).
    Federated { token: String },
    /// Break-glass emergency code.
    BreakGlass { code: String },
}

/// Result of a successful authentication.
pub struct AuthenticatedUser {
    /// The authenticated user's ID.
    pub user_id: UserId,
    /// The method used for authentication.
    pub method: AuthMethod,
    /// Issued token pair (if applicable).
    pub tokens: Option<TokenPair>,
}

/// Errors from the authenticator.
#[derive(Debug, Error)]
pub enum AuthenticatorError {
    /// The supplied credentials are invalid.
    #[error("invalid credentials")]
    InvalidCredentials,
    /// The requested method is not available for this user.
    #[error("method not available: {0:?}")]
    MethodNotAvailable(AuthMethod),
    /// The user does not exist.
    #[error("user not found: {0}")]
    UserNotFound(String),
    /// WebAuthn ceremony error.
    #[error("webauthn error: {0}")]
    Webauthn(String),
    /// Serialization error.
    #[error("serialization error: {0}")]
    Serialize(String),
    /// Too many failed attempts; the caller must wait before retrying.
    #[error("too many failed attempts; retry in {} seconds", .retry_after.as_secs())]
    Throttle { retry_after: std::time::Duration },
    /// The supplied TOTP code was already used or predates the newest accepted code.
    #[error("TOTP code replay or impersonation attempt")]
    TotpReplay,
    /// Internal authenticator error.
    #[error("internal error: {0}")]
    Internal(String),
}

/// Trait for authenticating users through multiple methods.
///
/// Implementations are provided for passkey (WebAuthn) and legacy
/// (password + TOTP) methods. Third-party implementations are supported
/// through this trait boundary.
#[async_trait]
pub trait Authenticator: Send + Sync {
    /// Error type returned by this authenticator.
    type Error: std::error::Error + Send + Sync;

    /// Start a passkey authentication ceremony.
    ///
    /// Returns the client-facing challenge response (to forward to the browser)
    /// and an opaque handle that must be passed to [`authenticate`] with
    /// [`AuthParams::Passkey`] when the client responds.
    ///
    /// [`authenticate`]: Self::authenticate
    async fn start_passkey_auth(&self, username: &str) -> Result<(String, Uuid), Self::Error>;

    /// Authenticate a user using the specified method.
    ///
    /// Returns the authenticated user and any issued tokens on success.
    async fn authenticate(
        &self,
        method: AuthMethod,
        params: AuthParams,
    ) -> Result<AuthenticatedUser, Self::Error>;

    /// List authentication methods available for a user.
    ///
    /// Returns methods in priority order (most preferred first).
    fn available_methods(&self, username: &str) -> Vec<AuthMethod>;
}

/// Policy for selecting an authentication method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MethodPolicy {
    /// Prefer passkey, fall back to legacy.
    PasskeyFirst,
    /// Prefer legacy, fall back to passkey.
    LegacyFirst,
    /// Only allow passkey.
    PasskeyOnly,
    /// Only allow legacy.
    LegacyOnly,
    /// Custom ordered list of methods.
    Custom(Vec<AuthMethod>),
}

/// Chooses an authentication method based on policy and availability.
#[derive(Debug, Clone)]
pub struct MethodChooser {
    policy: MethodPolicy,
}

impl Default for MethodChooser {
    fn default() -> Self {
        Self {
            policy: MethodPolicy::PasskeyFirst,
        }
    }
}

impl MethodChooser {
    /// Create a new method chooser with the given policy.
    pub fn new(policy: MethodPolicy) -> Self {
        Self { policy }
    }

    /// Choose the best available method for a user.
    ///
    /// Returns `None` if no available method matches the policy.
    pub fn choose(&self, available: &[AuthMethod]) -> Option<AuthMethod> {
        match &self.policy {
            MethodPolicy::PasskeyFirst => {
                if available.contains(&AuthMethod::Passkey) {
                    Some(AuthMethod::Passkey)
                } else if available.contains(&AuthMethod::Legacy) {
                    Some(AuthMethod::Legacy)
                } else if available.contains(&AuthMethod::Federated) {
                    Some(AuthMethod::Federated)
                } else if available.contains(&AuthMethod::BreakGlass) {
                    Some(AuthMethod::BreakGlass)
                } else {
                    None
                }
            }
            MethodPolicy::LegacyFirst => {
                if available.contains(&AuthMethod::Legacy) {
                    Some(AuthMethod::Legacy)
                } else if available.contains(&AuthMethod::Passkey) {
                    Some(AuthMethod::Passkey)
                } else if available.contains(&AuthMethod::Federated) {
                    Some(AuthMethod::Federated)
                } else if available.contains(&AuthMethod::BreakGlass) {
                    Some(AuthMethod::BreakGlass)
                } else {
                    None
                }
            }
            MethodPolicy::PasskeyOnly => {
                if available.contains(&AuthMethod::Passkey) {
                    Some(AuthMethod::Passkey)
                } else {
                    None
                }
            }
            MethodPolicy::LegacyOnly => {
                if available.contains(&AuthMethod::Legacy) {
                    Some(AuthMethod::Legacy)
                } else {
                    None
                }
            }
            MethodPolicy::Custom(methods) => {
                for m in methods {
                    if available.contains(m) {
                        return Some(*m);
                    }
                }
                None
            }
        }
    }

    /// Returns the policy in effect.
    pub fn policy(&self) -> &MethodPolicy {
        &self.policy
    }
}

impl fmt::Display for AuthMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthMethod::Passkey => write!(f, "passkey"),
            AuthMethod::Legacy => write!(f, "legacy"),
            AuthMethod::Federated => write!(f, "federated"),
            AuthMethod::BreakGlass => write!(f, "break_glass"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_chooser_passkey_first() {
        let chooser = MethodChooser::new(MethodPolicy::PasskeyFirst);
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

    #[test]
    fn method_chooser_legacy_first() {
        let chooser = MethodChooser::new(MethodPolicy::LegacyFirst);
        assert_eq!(
            chooser.choose(&[AuthMethod::Legacy, AuthMethod::Passkey]),
            Some(AuthMethod::Legacy)
        );
        assert_eq!(
            chooser.choose(&[AuthMethod::Passkey]),
            Some(AuthMethod::Passkey)
        );
        assert_eq!(chooser.choose(&[]), None);
    }

    #[test]
    fn method_chooser_passkey_only() {
        let chooser = MethodChooser::new(MethodPolicy::PasskeyOnly);
        assert_eq!(
            chooser.choose(&[AuthMethod::Passkey]),
            Some(AuthMethod::Passkey)
        );
        assert_eq!(chooser.choose(&[AuthMethod::Legacy]), None);
    }

    #[test]
    fn method_chooser_custom_order() {
        let chooser = MethodChooser::new(MethodPolicy::Custom(vec![
            AuthMethod::BreakGlass,
            AuthMethod::Federated,
        ]));
        assert_eq!(
            chooser.choose(&[AuthMethod::Passkey, AuthMethod::BreakGlass]),
            Some(AuthMethod::BreakGlass)
        );
        assert_eq!(
            chooser.choose(&[AuthMethod::Passkey, AuthMethod::Federated]),
            Some(AuthMethod::Federated)
        );
        assert_eq!(chooser.choose(&[AuthMethod::Passkey]), None);
    }

    #[test]
    fn auth_method_display() {
        assert_eq!(AuthMethod::Passkey.to_string(), "passkey");
        assert_eq!(AuthMethod::Legacy.to_string(), "legacy");
        assert_eq!(AuthMethod::Federated.to_string(), "federated");
        assert_eq!(AuthMethod::BreakGlass.to_string(), "break_glass");
    }
}
