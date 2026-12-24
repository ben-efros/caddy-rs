//! caddy-rs auth gateway foundations.
//!
//! The gateway issues and verifies its own asymmetric JWTs (ES256 preferred, RS256 supported),
//! distinct from the pm-api's HS256 tokens. This crate holds the foundations story by story:
//!
//! * [`keyring`] — [`SignerKeyring`](keyring::SignerKeyring) trait plus a file-backed
//!   implementation: ES256/RS256 key pairs with `kid`s, `active`/`retiring`/`retired` status,
//!   rotation with bounded overlap, and JWKS export. Key files are 0600 and installed with the
//!   same hardened secret-file pattern `caddy-rs-authn` uses (symlink refusal, fstat mode check,
//!   atomic hard-link install, fail-closed length check).
//!
//! * [`audit`] — [`AuditSink`](audit::AuditSink) trait plus a [`JsonlAuditSink`](audit::JsonlAuditSink)
//!   append-only JSONL file implementation with 0600 permissions, secret redaction, and
//!   fail-closed write propagation.
//!
//! * [`breakglass_store`] — [`BreakGlassStore`](breakglass_store::BreakGlassStore) plus
//!   [`BreakGlassState`](breakglass_store::BreakGlassState), a single-file, exclusive-lock,
//!   break-glass credential store with arm/disarm, TTL, max-uses, and atomic rename persistence.
//!
//! * [`csrf`] — [`SynchronizerTokens`](csrf::SynchronizerTokens) and
//!   [`CsrfEnforcer`](csrf::CsrfEnforcer), synchronizer-token CSRF protection for the
//!   cookie-authenticated form endpoints (enrolment, sign-in POST, break-glass form):
//!   256-bit tokens bound to the session-ID hash, constant-time comparison, 403 +
//!   `CsrfReject` audit on rejection, and `SameSite=Lax` session-cookie attributes as
//!   defence in depth (T-AUTHGW-011).
//!
//! JWKS/discovery (T-AUTHGW-002) and the HTTP surface land in later stories; the keyring is the
//! storage/API boundary they consume.

pub mod audit;
pub mod authenticator;
pub mod authenticator_legacy;
pub mod authenticator_passkey;
pub mod breakglass_store;
pub mod csrf;
pub mod enrolment;
pub mod fetch_policy;
pub mod keyring;
pub mod seam;
pub mod session;
pub mod store;
pub mod store_file;
pub mod store_memory;
pub mod webauthn_assert;
pub mod webauthn_register;

pub mod federated;

pub use audit::{AuditEvent, AuditRecord, AuditSink, JsonlAuditSink};
pub use authenticator::{
    AuthMethod, AuthParams, AuthenticatedUser, Authenticator, AuthenticatorError, MethodChooser,
};
pub use authenticator_legacy::LegacyAuthenticator;
pub use authenticator_passkey::PasskeyAuthenticator;
pub use breakglass_store::{BreakGlassError, BreakGlassState, BreakGlassStore};
pub use csrf::{
    requires_csrf, session_cookie_header, CsrfEnforcementError, CsrfEnforcer, CsrfError,
    CsrfRejectReason, CsrfTokenValue, SynchronizerTokens, SESSION_COOKIE_NAME,
};
pub use enrolment::{
    CsrfToken, EnrolmentError, EnrolmentService, EnrolmentState, EnrolmentToken,
    EnrolmentTokenStore, TokenError,
};
pub use keyring::{FileSignerKeyring, KeyAlg, KeyStatus, KeyringError, SignerKeyring, SigningKey};
pub use seam::{SeamError, Signer, Verifier};
pub use session::{CreateResult, SessionError, SessionManager};
pub use webauthn_assert::{
    AssertionCeremony, AssertionError, AssertionResult, AssertionStartResult, CounterPolicy,
};
pub use webauthn_register::{
    RegisteredCredential, RegistrationCeremony, RegistrationError, RegistrationStartResult,
};
