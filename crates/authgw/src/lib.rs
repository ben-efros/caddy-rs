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
//! JWKS/discovery (T-AUTHGW-002) and the HTTP surface land in later stories; the keyring is the
//! storage/API boundary they consume.

pub mod enrolment;
pub mod keyring;
pub mod seam;
pub mod store;
pub mod store_file;
pub mod store_memory;
pub mod webauthn_assert;
pub mod webauthn_register;

pub use enrolment::{
    CsrfToken, EnrolmentError, EnrolmentService, EnrolmentState, EnrolmentToken,
    EnrolmentTokenStore, TokenError,
};
pub use keyring::{FileSignerKeyring, KeyAlg, KeyStatus, KeyringError, SignerKeyring, SigningKey};
pub use seam::{SeamError, Signer, Verifier};
pub use webauthn_assert::{
    AssertionCeremony, AssertionError, AssertionResult, AssertionStartResult, CounterPolicy,
};
pub use webauthn_register::{
    RegisteredCredential, RegistrationCeremony, RegistrationError, RegistrationStartResult,
};
