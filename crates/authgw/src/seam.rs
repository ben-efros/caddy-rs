//! Signer/Verifier seam for WebAuthn and JWT operations.
//!
//! Defines trait abstractions over [`webauthn-rs`] and [`jsonwebtoken`] so callers
//! can sign and verify challenges without depending on a specific library. Concrete
//! implementations are provided by dependent crates; this module only defines the
//! trait boundary and a shared error type.
//!
//! [`webauthn-rs`]: https://crates.io/crates/webauthn-rs
//! [`jsonwebtoken`]: https://crates.io/crates/jsonwebtoken

use thiserror::Error;

/// Error from signer or verifier operations.
#[derive(Debug, Error)]
pub enum SeamError {
    /// Signing the challenge failed.
    #[error("signing failed: {0}")]
    Sign(String),
    /// Verifying the signature failed.
    #[error("verification failed: {0}")]
    Verify(String),
    /// The requested algorithm is not supported by this signer/verifier.
    #[error("unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),
}

/// A signer that produces a signed artifact from a challenge.
///
/// Implementations may back this with [`webauthn-rs`] (WebAuthn authentication
/// signatures) or [`jsonwebtoken`] (JWT signatures), among others.
pub trait Signer: Send + Sync {
    /// Error type returned by this signer.
    type Error: std::error::Error + Send + Sync;

    /// Sign `challenge`, returning the signed artifact.
    fn sign(&self, challenge: &[u8]) -> Result<Vec<u8>, Self::Error>;
}

/// A verifier that checks a signature against a challenge.
///
/// Implementations may back this with [`webauthn-rs`] (WebAuthn authentication
/// verification) or [`jsonwebtoken`] (JWT verification), among others.
pub trait Verifier: Send + Sync {
    /// Error type returned by this verifier.
    type Error: std::error::Error + Send + Sync;

    /// Verify `signature` against `challenge`, returning `true` if valid.
    fn verify(&self, challenge: &[u8], signature: &[u8]) -> Result<bool, Self::Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stub signer that echoes the challenge with a prefix, used only for
    /// exercising the trait object bounds.
    struct EchoSigner;

    impl Signer for EchoSigner {
        type Error = SeamError;
        fn sign(&self, challenge: &[u8]) -> Result<Vec<u8>, Self::Error> {
            let mut out = b"echo:".to_vec();
            out.extend_from_slice(challenge);
            Ok(out)
        }
    }

    /// A stub verifier that accepts only signatures produced by [`EchoSigner`].
    struct EchoVerifier;

    impl Verifier for EchoVerifier {
        type Error = SeamError;
        fn verify(&self, challenge: &[u8], signature: &[u8]) -> Result<bool, Self::Error> {
            let mut expected = b"echo:".to_vec();
            expected.extend_from_slice(challenge);
            Ok(signature == expected)
        }
    }

    #[test]
    fn signer_verifier_roundtrip() {
        let signer = EchoSigner;
        let verifier = EchoVerifier;
        let challenge = b"passkey-registration-challenge";
        let sig = signer.sign(challenge).expect("sign");
        assert!(verifier.verify(challenge, &sig).expect("verify"));
        assert!(!verifier
            .verify(b"wrong-challenge", &sig)
            .expect("verify wrong"));
    }

    #[test]
    fn trait_object_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Box<dyn Signer<Error = SeamError>>>();
        assert_send_sync::<Box<dyn Verifier<Error = SeamError>>>();
    }
}
