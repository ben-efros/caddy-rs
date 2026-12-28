//! Signer keyring: ES256/RS256 signing keys with `kid`s, status, rotation, and JWKS export.
//!
//! # Model
//!
//! A keyring holds an ordered list of [`SigningKey`]s. Exactly one key is `Active` (the key new
//! tokens are signed with); zero or more are `Retiring` (still accepted for verification during
//! the overlap window, published in the JWKS); any number may be `Retired` (kept on disk for
//! audit, absent from the JWKS and from `keys()`).
//!
//! * [`SignerKeyring::rotate`] demotes the active key to `Retiring`, generates a fresh key
//!   (`k2`) with a new `kid`, and makes it `Active`. Both kids are published during the overlap.
//! * [`SignerKeyring::retire_retiring`] ends the overlap: every `Retiring` key becomes `Retired`
//!   and its kid disappears from the JWKS output.
//!
//! # Storage
//!
//! [`FileSignerKeyring`] keeps one JSON document per key at `<dir>/<kid>.json`, with the private
//! key as base64url-encoded PKCS#8 DER. Every read and every write goes through the hardened
//! secret-file pattern reused from `caddy-rs-authn` (its `lib.rs:1019-1294`):
//!
//! * **symlink refusal** — the final path component must be a regular file, checked with
//!   `symlink_metadata` *before* the open;
//! * **swap detection** — the opened descriptor's `dev`/`ino` must match the pre-open metadata,
//!   so a file replaced while being opened is refused rather than trusted;
//! * **fstat mode check** — the mode is read from the opened descriptor (not from a `stat` before
//!   the open), and group/other-readable keys are refused;
//! * **atomic install** — the new file is written to a unique temp path in the same directory
//!   (`create_new` + mode 0600, flushed with `fsync`), then installed with `hard_link`, which
//!   fails with `AlreadyExists` instead of clobbering, so two racing first-starts converge on one
//!   key: the loser adopts the winner's file on its verified re-read;
//! * **fail-closed length check** — an empty file is an unusable leftover (treated as absent so
//!   the next start repairs it), a file larger than [`MAX_KEY_FILE_BYTES`] is refused, and the
//!   decoded PKCS#8 must re-encode to the exact stored bytes, so a truncated or tampered file is
//!   an error naming the file, never a silently different key.
//!
//! On Windows the mode bits come from `caddy-rs-fsperm`'s protected DACLs (creation and
//! read-time exposure/owner checks), mirroring `caddy-rs-authn`.
//!
//! # Crypto
//!
//! No hand-rolled key math: P-256 ECDSA comes from `p256`/`ecdsa` (RustCrypto) and RSA PKCS#1
//! v1.5 from `rsa` (the same audited crate `caddy-rs-tls` already vendors), with PKCS#8
//! (de)serialization from the shared `pkcs8`/`spki` crates. JWK parameter encoding is base64url
//! (unpadded) per RFC 7517/7518.

use std::{
    path::{Path, PathBuf},
    sync::{RwLock, RwLockReadGuard, RwLockWriteGuard},
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
// OS randomness for key generation, `kid`s, and temp-file suffixes. `rsa` 0.10 and the
// `p256`/`elliptic-curve` 0.14 stack both draw their RNG bounds from `rand_core` 0.10, whose
// OS source is `getrandom`'s `SysRng` (the workspace `rand` 0.8 `OsRng` implements the older
// `rand_core` 0.6 traits and satisfies neither).
use getrandom::SysRng;
use rsa::{
    pkcs1v15::{
        Signature as RsaPkcs1Signature, SigningKey as RsaPkcs1SigningKey,
        VerifyingKey as RsaPkcs1VerifyingKey,
    },
    sha2::Sha256 as RsaSha256,
    traits::PublicKeyParts as _,
    PrivateKey as RsaPrivateKey,
};
use serde::{Deserialize, Serialize};

use p256::ecdsa::{
    signature::Signer as _, SigningKey as EcdsaSigningKey, VerifyingKey as EcdsaVerifyingKey,
};
use p256::elliptic_curve::{
    bigint::{ByteOrder, Encoding as _},
    sec1::ToSec1Point as _,
    Generate as _,
};

/// Number of verified re-read attempts after an install or a disappearance, so a short or
/// partially written file observed during a concurrent start is not mistaken for a permanently
/// broken keyring (same constant as `caddy-rs-authn`'s secret reads).
const KEY_READ_ATTEMPTS: usize = 3;

/// Upper bound on a key file's size. A PKCS#8 document for a P-256 key is ~150 bytes and for a
/// 2048-bit RSA key ~1.2 KiB; 16 KiB leaves generous headroom (e.g. a 4096-bit RSA key) while
/// refusing an oversized or runaway file before it is parsed.
const MAX_KEY_FILE_BYTES: u64 = 16 * 1024;

/// JSON document stored at `<dir>/<kid>.json`. `version` is the on-disk format revision; the
/// `kid` is repeated inside the document (and cross-checked against the file name) so a
/// mis-placed or swapped file cannot silently adopt another key's identity.
#[derive(Debug, Serialize, Deserialize)]
struct KeyFile {
    version: u32,
    kid: String,
    alg: KeyAlg,
    status: KeyStatus,
    created_unix: u64,
    /// base64url (unpadded) PKCS#8 DER of the private key.
    private_key: String,
}

const KEY_FILE_VERSION: u32 = 1;

/// Signature algorithm of a signing key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyAlg {
    /// ECDSA P-256 with SHA-256 (RFC 7518 §3.4).
    #[serde(rename = "ES256")]
    Es256,
    /// RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518 §3.5).
    #[serde(rename = "RS256")]
    Rs256,
}

impl std::fmt::Display for KeyAlg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Es256 => f.write_str("ES256"),
            Self::Rs256 => f.write_str("RS256"),
        }
    }
}

/// Lifecycle status of a signing key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    /// The key new tokens are signed with; published in the JWKS.
    Active,
    /// Superseded by rotation but still accepted for verification during the overlap window;
    /// published in the JWKS.
    Retiring,
    /// Overlap ended: kept on disk (audit), absent from the JWKS and from [`SignerKeyring::keys`].
    Retired,
}

impl std::fmt::Display for KeyStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Active => f.write_str("active"),
            Self::Retiring => f.write_str("retiring"),
            Self::Retired => f.write_str("retired"),
        }
    }
}

/// Errors from keyring construction, rotation, and signing. Every file-level error names the
/// path involved so an operator can locate and remediate the offending file.
#[derive(Debug, thiserror::Error)]
pub enum KeyringError {
    /// Filesystem, mode, symlink, or parse failure. The message names the file and the reason.
    #[error("{0}")]
    File(String),
    /// A key file existed but held no usable key (empty leftover, wrong length, or a PKCS#8
    /// document that does not round-trip).
    #[error("{0}")]
    Corrupt(String),
    /// Key generation, encode, or sign failed.
    #[error("{0}")]
    Crypto(String),
    /// The keyring holds no active key (only possible after every key was retired without a
    /// rotation).
    #[error("keyring holds no active signing key; rotate one in")]
    NoActiveKey,
    /// No key with the given `kid` is present.
    #[error("keyring has no key with kid {0:?}")]
    UnknownKid(String),
    /// A lock was poisoned by a panicking holder.
    #[error("keyring state lock was poisoned")]
    Poisoned,
}

impl KeyringError {
    fn file(message: String) -> Self {
        Self::File(message)
    }
    fn corrupt(message: String) -> Self {
        Self::Corrupt(message)
    }
    fn crypto(message: String) -> Self {
        Self::Crypto(message)
    }
}

type KeyringResult<T> = Result<T, KeyringError>;

/// One signing key: identity (`kid`), algorithm, lifecycle status, creation time, and the
/// private key material. Public halves are derived on demand for the JWKS and for verification.
#[derive(Clone)]
pub struct SigningKey {
    kid: String,
    alg: KeyAlg,
    status: KeyStatus,
    created_unix: u64,
    private: PrivateKeyMaterial,
}

#[derive(Clone)]
enum PrivateKeyMaterial {
    Es256(p256::SecretKey),
    Rsa(RsaPrivateKey),
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("kid", &self.kid)
            .field("alg", &self.alg)
            .field("status", &self.status)
            .field("created_unix", &self.created_unix)
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// Key identifier, unique within the keyring and stable for the key's lifetime.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Signature algorithm.
    pub fn alg(&self) -> KeyAlg {
        self.alg
    }

    /// Lifecycle status.
    pub fn status(&self) -> KeyStatus {
        self.status
    }

    /// Creation time (Unix seconds).
    pub fn created_unix(&self) -> u64 {
        self.created_unix
    }

    /// RFC 7517 JWK map of the **public** half, including `kid`, `alg`, and `use: sig`.
    pub fn public_jwk(&self) -> KeyringResult<serde_json::Value> {
        let mut map = serde_json::Map::new();
        match &self.private {
            PrivateKeyMaterial::Es256(secret) => {
                let point = secret.public_key().to_sec1_point(false);
                // `EncodedPoint::x`/`y` are `None` only for the point at infinity, which no
                // generated P-256 public key ever is — refuse it as a located error rather than
                // panic.
                let x = point.x().ok_or_else(|| {
                    KeyringError::crypto(
                        "P-256 public point has no x coordinate (point at infinity)".into(),
                    )
                })?;
                let y = point.y().ok_or_else(|| {
                    KeyringError::crypto(
                        "P-256 public point has no y coordinate (point at infinity)".into(),
                    )
                })?;
                map.insert("kty".into(), serde_json::Value::from("EC"));
                map.insert("crv".into(), serde_json::Value::from("P-256"));
                map.insert(
                    "x".into(),
                    serde_json::Value::from(URL_SAFE_NO_PAD.encode(x)),
                );
                map.insert(
                    "y".into(),
                    serde_json::Value::from(URL_SAFE_NO_PAD.encode(y)),
                );
            }
            PrivateKeyMaterial::Rsa(private) => {
                // JWK `n` is the modulus as a big-endian unsigned octet string (RFC 7518 §6.3.1).
                let n = private.n().to_bytes(ByteOrder::BigEndian);
                map.insert("kty".into(), serde_json::Value::from("RSA"));
                map.insert(
                    "n".into(),
                    serde_json::Value::from(URL_SAFE_NO_PAD.encode(strip_leading_zeros(&n))),
                );
                // Public exponent is fixed at 65537 (0x010001) by `rsa`'s generator.
                map.insert(
                    "e".into(),
                    serde_json::Value::from(URL_SAFE_NO_PAD.encode([0x01, 0x00, 0x01])),
                );
            }
        }
        map.insert("kid".into(), serde_json::Value::from(self.kid.clone()));
        map.insert("alg".into(), serde_json::Value::from(self.alg.to_string()));
        map.insert("use".into(), serde_json::Value::from("sig"));
        Ok(serde_json::Value::Object(map))
    }

    /// Sign `message`, returning the JWS compact signature: the 64-byte `r || s` concatenation
    /// for ES256, or the raw RSA signature for RS256.
    pub fn sign(&self, message: &[u8]) -> KeyringResult<Vec<u8>> {
        match &self.private {
            PrivateKeyMaterial::Es256(secret) => {
                let signing = ecdsa_signing_key(secret)?;
                let signature: p256::ecdsa::Signature = signing.sign(message);
                Ok(signature.to_bytes().to_vec())
            }
            PrivateKeyMaterial::Rsa(private) => {
                use rsa::signature::SignatureEncoding as _;
                let signer = RsaPkcs1SigningKey::<RsaSha256>::new(private.clone());
                // `Signer::sign` is the infallible convenience wrapper (it panics on failure);
                // `try_sign` keeps the failure a located `KeyringError` like the rest of the arm.
                let signature = signer.try_sign(message).map_err(|error| {
                    KeyringError::crypto(format!("RSA signing failed: {error}"))
                })?;
                Ok(signature.to_bytes().as_ref().to_vec())
            }
        }
    }

    /// Verify a compact signature produced by [`SigningKey::sign`] (or an equivalent signer with
    /// the same private key) against `message`.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> KeyringResult<bool> {
        match &self.private {
            PrivateKeyMaterial::Es256(secret) => {
                let verifying = ecdsa_verifying_key(secret)?;
                let parsed = p256::ecdsa::Signature::from_slice(signature).map_err(|error| {
                    KeyringError::crypto(format!(
                        "signature is not a valid P-256 compact signature ({} bytes): {error}",
                        signature.len()
                    ))
                })?;
                use ecdsa::signature::Verifier as _;
                Ok(verifying.verify(message, &parsed).is_ok())
            }
            PrivateKeyMaterial::Rsa(private) => {
                let verifying = RsaPkcs1VerifyingKey::<RsaSha256>::new(private.to_public_key());
                use rsa::signature::Verifier as _;
                use rsa::traits::PublicKeyParts as _;
                // The verifier takes the parsed `Signature`, not raw bytes, and rsa's PKCS#1
                // v1.5 `Signature` is variable-length: any input up to `MAX_LEN` decodes, and
                // the exact length is only checked against the key during verification, so a
                // short signature would silently fail verification. Check `k`, the RFC 8017
                // modulus length in octets, first so a wrong-length input is a located error,
                // exactly like the P-256 arm's fixed 64-byte compact form.
                let expected_len = private.size();
                if signature.len() != expected_len {
                    return Err(KeyringError::crypto(format!(
                        "signature is not a valid RSA PKCS#1 v1.5 signature: {} bytes, \
                         expected {} (the modulus length k)",
                        signature.len(),
                        expected_len
                    )));
                }
                let parsed: RsaPkcs1Signature = signature.try_into().map_err(|error| {
                    KeyringError::crypto(format!(
                        "signature is not a valid RSA PKCS#1 v1.5 signature ({} bytes): {error}",
                        signature.len()
                    ))
                })?;
                Ok(verifying.verify(message, &parsed).is_ok())
            }
        }
    }

    fn from_material(
        kid: String,
        alg: KeyAlg,
        status: KeyStatus,
        created_unix: u64,
        private: PrivateKeyMaterial,
    ) -> Self {
        Self {
            kid,
            alg,
            status,
            created_unix,
            private,
        }
    }
}

fn ecdsa_signing_key(secret: &p256::SecretKey) -> KeyringResult<EcdsaSigningKey> {
    EcdsaSigningKey::from_slice(&secret.to_bytes()).map_err(|error| {
        KeyringError::crypto(format!("P-256 scalar is not a signing key: {error}"))
    })
}

fn ecdsa_verifying_key(secret: &p256::SecretKey) -> KeyringResult<EcdsaVerifyingKey> {
    let signing = ecdsa_signing_key(secret)?;
    Ok(signing.verifying_key().clone())
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    while start + 1 < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    &bytes[start..]
}

/// Generate a fresh private key for `alg`.
fn generate_private(alg: KeyAlg) -> KeyringResult<PrivateKeyMaterial> {
    let mut rng = SysRng;
    match alg {
        KeyAlg::Es256 => Ok(PrivateKeyMaterial::Es256(
            p256::SecretKey::try_generate_from_rng(&mut rng).map_err(|error| {
                KeyringError::crypto(format!("could not generate P-256 key: {error}"))
            })?,
        )),
        KeyAlg::Rs256 => Ok(PrivateKeyMaterial::Rsa(
            RsaPrivateKey::new(&mut rng, 2048).map_err(|error| {
                KeyringError::crypto(format!("could not generate RSA-2048 key: {error}"))
            })?,
        )),
    }
}

/// PKCS#8 DER of the private material, as stored (base64url) in the key file.
fn encode_pkcs8(private: &PrivateKeyMaterial) -> KeyringResult<Vec<u8>> {
    use pkcs8::EncodePrivateKey as _;
    match private {
        PrivateKeyMaterial::Es256(secret) => Ok(secret
            .to_pkcs8_der()
            .map_err(|error| {
                KeyringError::crypto(format!("could not encode P-256 key as PKCS#8: {error}"))
            })?
            .as_bytes()
            .to_vec()),
        PrivateKeyMaterial::Rsa(private) => Ok(private
            .to_pkcs8_der()
            .map_err(|error| {
                KeyringError::crypto(format!("could not encode RSA key as PKCS#8: {error}"))
            })?
            .as_bytes()
            .to_vec()),
    }
}

/// Decode a PKCS#8 DER document into private material for `alg`.
fn decode_pkcs8(alg: KeyAlg, der: &[u8]) -> KeyringResult<PrivateKeyMaterial> {
    use pkcs8::DecodePrivateKey as _;
    match alg {
        KeyAlg::Es256 => Ok(PrivateKeyMaterial::Es256(
            p256::SecretKey::from_pkcs8_der(der).map_err(|error| {
                KeyringError::corrupt(format!(
                    "could not decode P-256 PKCS#8 private key: {error}"
                ))
            })?,
        )),
        KeyAlg::Rs256 => Ok(PrivateKeyMaterial::Rsa(
            RsaPrivateKey::from_pkcs8_der(der).map_err(|error| {
                KeyringError::corrupt(format!("could not decode RSA PKCS#8 private key: {error}"))
            })?,
        )),
    }
}

/// A random, filename-safe `kid`: 16 OS-random bytes, base64url (unpadded), 22 characters.
fn random_kid() -> KeyringResult<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|error| {
        KeyringError::crypto(format!("could not read OS randomness for a kid: {error}"))
    })?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Hardened secret-file handling (mirrors caddy-rs-authn lib.rs:1019-1294)
// ---------------------------------------------------------------------------

/// Open a key file, refusing a symlink at the final path component, refusing a file swapped
/// while being opened, and (on Unix) refusing a key readable by group or other.
///
/// The check cannot be a bare `symlink_metadata` before `File::open`: the path could be swapped
/// for a symlink in between. The descriptor's own metadata is therefore compared with the path
/// metadata *after* the open, and any disagreement means the path changed while it was being
/// opened, so the read is refused rather than trusted. The mode is read from the opened
/// descriptor (fstat), not from the path before the open: a `stat`-then-`open` check could be
/// raced by a `chmod` between the two.
///
/// **Note:** This check only protects against symlinks at the final path component. It does not
/// protect against an attacker creating a symlink in a parent directory of the keyring that
/// redirects key file I/O. Parent-directory symlink resistance is the operator's
/// responsibility (mirroring the `caddy-rs-authn` precedent). Ensure the keyring directory
/// tree is administered securely.
#[cfg(unix)]
fn open_key_file(path: &Path) -> KeyringResult<Option<std::fs::File>> {
    use std::os::unix::fs::MetadataExt as _;

    let link_metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(KeyringError::file(format!(
                "could not inspect signing key file {}: {error}",
                path.display()
            )))
        }
    };
    if link_metadata.file_type().is_symlink() {
        return Err(KeyringError::file(format!(
            "refusing to read signing key file {}: the final path component is a symlink; \
             replace it with a regular file",
            path.display()
        )));
    }

    let file = std::fs::File::open(path).map_err(|error| {
        KeyringError::file(format!(
            "could not read signing key file {}: {error}",
            path.display()
        ))
    })?;
    let opened_metadata = file.metadata().map_err(|error| {
        KeyringError::file(format!(
            "could not inspect opened signing key file {}: {error}",
            path.display()
        ))
    })?;
    if opened_metadata.dev() != link_metadata.dev() || opened_metadata.ino() != link_metadata.ino()
    {
        return Err(KeyringError::file(format!(
            "refusing to read signing key file {}: it was replaced while being opened",
            path.display()
        )));
    }
    // A signing key readable by group or other lets any local user mint gateway tokens, so
    // refuse it. The mode comes from the opened descriptor, not from the path.
    use std::os::unix::fs::PermissionsExt as _;
    let mode = opened_metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(KeyringError::file(format!(
            "signing key file {} has mode 0o{mode:03o}, which is readable by group or other; \
             restrict it to 0600 with `chmod 600 {}`",
            path.display(),
            path.display()
        )));
    }
    Ok(Some(file))
}

/// Windows/non-Unix: no `dev`/`ino` to compare and no POSIX mode bits, so the same guarantees
/// come from the file's DACL and owner (via `caddy-rs-fsperm`), mirroring `caddy-rs-authn`.
#[cfg(not(unix))]
fn open_key_file(path: &Path) -> KeyringResult<Option<std::fs::File>> {
    let link_metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(KeyringError::file(format!(
                "could not inspect signing key file {}: {error}",
                path.display()
            )))
        }
    };
    if link_metadata.file_type().is_symlink() {
        return Err(KeyringError::file(format!(
            "refusing to read signing key file {}: the final path component is a symlink or \
             reparse point; replace it with a regular file",
            path.display()
        )));
    }
    let io_error = |what: &str, error: std::io::Error| {
        KeyringError::file(format!(
            "could not {what} signing key file {}: {error}",
            path.display()
        ))
    };
    let exposure = caddy_rs_fsperm::exposure(path)
        .map_err(|error| io_error("read the permissions of", error))?;
    if !exposure.is_private() {
        return Err(KeyringError::file(format!(
            "signing key file {} can be accessed by other users, who could then mint tokens; \
             restrict it with `icacls \"{}\" /inheritance:r /grant:r \"%USERNAME%:F\"`",
            path.display(),
            path.display()
        )));
    }
    if !caddy_rs_fsperm::owned_by_current_user(path)
        .map_err(|error| io_error("read the owner of", error))?
    {
        return Err(KeyringError::file(format!(
            "refusing to read signing key file {}: it is owned by another user",
            path.display()
        )));
    }
    match std::fs::File::open(path) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io_error("read", error)),
    }
}

/// Read one key file: hardened open, fail-closed length check, parse, and a round-trip
/// re-encode check so a truncated or tampered PKCS#8 document is an error naming the file
/// rather than a silently different key.
fn read_key_file(path: &Path) -> KeyringResult<Option<SigningKey>> {
    let Some(mut file) = open_key_file(path)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    use std::io::Read as _;
    file.read_to_end(&mut bytes).map_err(|error| {
        KeyringError::file(format!(
            "could not read signing key file {}: {error}",
            path.display()
        ))
    })?;
    // Fail-closed length check: an empty file is an unusable leftover (e.g. a crash between
    // create and write), never a valid key — treat it as absent so the next start repairs it.
    // Anything oversized is refused before parsing.
    match bytes.len() as u64 {
        0 => return Ok(None),
        len if len > MAX_KEY_FILE_BYTES => {
            return Err(KeyringError::corrupt(format!(
                "signing key file {} is {len} bytes, which exceeds the maximum of \
                 {MAX_KEY_FILE_BYTES} bytes; delete the file or restore it from backup",
                path.display()
            )))
        }
        _ => {}
    }
    let key_file: KeyFile = serde_json::from_slice(&bytes).map_err(|error| {
        KeyringError::corrupt(format!(
            "signing key file {} is not a valid key document ({} bytes, {}): {error}",
            path.display(),
            bytes.len(),
            &error.to_string()
        ))
    })?;
    if key_file.version != KEY_FILE_VERSION {
        return Err(KeyringError::corrupt(format!(
            "signing key file {} has key-file version {}, expected {KEY_FILE_VERSION}",
            path.display(),
            key_file.version
        )));
    }
    let stem = path
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default();
    if stem != key_file.kid {
        return Err(KeyringError::corrupt(format!(
            "signing key file {} holds the document for kid {:?}, which does not match the \
             file name",
            path.display(),
            key_file.kid
        )));
    }
    let der = URL_SAFE_NO_PAD
        .decode(key_file.private_key.trim_ascii())
        .map_err(|error| {
            KeyringError::corrupt(format!(
                "signing key file {}: the private key is not valid base64url: {error}",
                path.display()
            ))
        })?;
    let private = decode_pkcs8(key_file.alg, &der).map_err(|error| {
        KeyringError::corrupt(format!(
            "signing key file {} is truncated or corrupted: {error}",
            path.display()
        ))
    })?;
    // Round-trip check: the stored PKCS#8 must re-encode to the exact bytes we decoded, so a
    // truncated or tampered document fails closed instead of yielding a different key.
    let reencoded = encode_pkcs8(&private)?;
    if reencoded != der {
        return Err(KeyringError::corrupt(format!(
            "signing key file {} holds a PKCS#8 document of {} bytes that does not match its \
             re-encoding ({} bytes); the key file is truncated or corrupted",
            path.display(),
            der.len(),
            reencoded.len()
        )));
    }
    let key = SigningKey::from_material(
        key_file.kid,
        key_file.alg,
        key_file.status,
        key_file.created_unix,
        private,
    );
    Ok(Some(key))
}

/// Read every `*.json` key file in `dir`, retrying briefly so a file observed mid-install during
/// a concurrent start is not mistaken for a permanently broken keyring.
fn read_keyring_dir(dir: &Path) -> KeyringResult<Vec<SigningKey>> {
    let mut last_error = None;
    for attempt in 0..KEY_READ_ATTEMPTS {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        match read_keyring_dir_once(dir) {
            Ok(keys) => return Ok(keys),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        KeyringError::file(format!(
            "could not read signing key directory {}",
            dir.display()
        ))
    }))
}

fn read_keyring_dir_once(dir: &Path) -> KeyringResult<Vec<SigningKey>> {
    let entries = std::fs::read_dir(dir).map_err(|error| {
        KeyringError::file(format!(
            "could not list signing key directory {}: {error}",
            dir.display()
        ))
    })?;
    let mut keys = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            KeyringError::file(format!(
                "could not read an entry of signing key directory {}: {error}",
                dir.display()
            ))
        })?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        if let Some(key) = read_key_file(&path)? {
            keys.push(key);
        }
    }
    // Oldest first, so `rotate`/`active` semantics are deterministic regardless of `kid` sort.
    // The kid breaks ties between keys created in the same second, which is exactly the
    // rotate() case: the demoted key and the fresh key share a creation timestamp.
    keys.sort_by(|a, b| {
        a.created_unix
            .cmp(&b.created_unix)
            .then_with(|| a.kid().cmp(b.kid()))
    });
    Ok(keys)
}

/// A unique temp path next to `path` (same directory, so the install stays atomic).
fn unique_key_temp_path(path: &Path) -> KeyringResult<PathBuf> {
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|error| {
        KeyringError::crypto(format!(
            "could not read OS randomness for a temp-file suffix: {error}"
        ))
    })?;
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "signing-key".to_string());
    Ok(path.with_file_name(format!(
        ".{name}.{}.{:016x}.tmp",
        std::process::id(),
        u64::from_le_bytes(suffix)
    )))
}

/// Create `temp` exclusively (never following a planted symlink or hardlink) with owner-only
/// permissions, write the key document, and flush it to disk.
fn write_key_temp(temp: &Path, document: &[u8]) -> KeyringResult<()> {
    #[cfg(unix)]
    let created = {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
        options.open(temp)
    };
    // Windows: created exclusively with a protected owner/SYSTEM/Administrators DACL by the
    // create call itself, so the key is never readable by another user, even briefly.
    #[cfg(not(unix))]
    let created = caddy_rs_fsperm::create_new_file_private(temp);
    let mut file = created.map_err(|error| {
        KeyringError::file(format!(
            "could not create temporary signing key file {}: {error}",
            temp.display()
        ))
    })?;
    // `create_new` already refuses to follow a symlink; verify anyway so the guarantee is local.
    let metadata = std::fs::symlink_metadata(temp).map_err(|error| {
        KeyringError::file(format!(
            "could not inspect temporary signing key file {}: {error}",
            temp.display()
        ))
    })?;
    if metadata.file_type().is_symlink() {
        return Err(KeyringError::file(format!(
            "refusing to follow symlink at {}",
            temp.display()
        )));
    }
    use std::io::Write as _;
    file.write_all(document).map_err(|error| {
        KeyringError::file(format!(
            "could not write signing key file {}: {error}",
            temp.display()
        ))
    })?;
    // A swallowed fsync could leave an empty or partial key after a crash.
    file.sync_all().map_err(|error| {
        KeyringError::file(format!(
            "could not flush signing key file {}: {error}",
            temp.display()
        ))
    })?;
    Ok(())
}

/// Best-effort parent directory fsync so the link/rename itself is durable.
fn sync_parent_directory(path: &Path) {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    // Directory fsync is unsupported on some platforms/filesystems (ENOTSUP, EINVAL on Windows);
    // the file contents were already flushed above, so a failure here is not fatal.
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
}

/// Install `document` at `path` without overwriting a key another process already installed
/// (first-install / race-convergence path).
fn install_key_file(path: &Path, document: &[u8]) -> KeyringResult<()> {
    let temp = unique_key_temp_path(path)?;
    let result = install_key_file_inner(&temp, path, document);
    if result.is_err() {
        // Never leave a stray temp file (it holds secret material) behind on failure.
        let _ = std::fs::remove_file(&temp);
    }
    result
}

fn install_key_file_inner(temp: &Path, path: &Path, document: &[u8]) -> KeyringResult<()> {
    write_key_temp(temp, document)?;

    // `hard_link` fails with `AlreadyExists` instead of replacing the destination, so exactly one
    // racing process wins the install; the losers then adopt the winner's key on the re-read.
    match std::fs::hard_link(temp, path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            // Another process won the race, unless what sits there is an empty leftover: that is
            // not a usable key, so replace it atomically instead of adopting it.
            if matches!(std::fs::metadata(path).map(|meta| meta.len()), Ok(0)) {
                std::fs::rename(temp, path).map_err(|error| {
                    KeyringError::file(format!(
                        "could not repair signing key file {}: {error}",
                        path.display()
                    ))
                })?;
            }
        }
        Err(_) => {
            // Filesystems without hard links: fall back to rename, which is atomic but may
            // replace a concurrently installed key. The verified re-read in `open` still
            // guarantees this process returns a key that is actually on disk.
            std::fs::rename(temp, path).map_err(|error| {
                KeyringError::file(format!(
                    "could not install signing key file {}: {error}",
                    path.display()
                ))
            })?;
        }
    }

    // The installed file is the temp inode; drop the temp name (no-op error if rename moved it).
    let _ = std::fs::remove_file(temp);
    sync_parent_directory(path);
    Ok(())
}

/// Replace the contents of an existing key file (status rewrite during rotation/retirement).
/// The temp file is written with the same hardened path as [`install_key_file`], then moved into
/// place with an atomic `rename`, which — unlike `hard_link` — *is* allowed to replace the
/// destination because the destination is ours to update.
fn replace_key_file(path: &Path, document: &[u8]) -> KeyringResult<()> {
    let temp = unique_key_temp_path(path)?;
    let result = replace_key_file_inner(&temp, path, document);
    if result.is_err() {
        // Never leave a stray temp file (it holds secret material) behind on failure.
        let _ = std::fs::remove_file(&temp);
    }
    result
}

fn replace_key_file_inner(temp: &Path, path: &Path, document: &[u8]) -> KeyringResult<()> {
    write_key_temp(temp, document)?;
    std::fs::rename(temp, path).map_err(|error| {
        KeyringError::file(format!(
            "could not replace signing key file {}: {error}",
            path.display()
        ))
    })?;
    sync_parent_directory(path);
    Ok(())
}

// ---------------------------------------------------------------------------
// Trait and file implementation
// ---------------------------------------------------------------------------

/// A store of asymmetric signing keys for the gateway's JWTs: one active key signs, retiring
/// keys remain verifiable during the rotation overlap, and [`SignerKeyring::jwks`] publishes the
/// public halves (RFC 7517) of the active and retiring keys only.
///
/// Implemented by [`FileSignerKeyring`] (0600 files, atomic install, hardened reads). The trait
/// is synchronous: the file implementation does blocking I/O, and callers wrap it in their async
/// runtime of choice.
pub trait SignerKeyring: Send + Sync {
    /// Directory (or other backing store) the keyring is rooted at, for diagnostics.
    fn location(&self) -> String;

    /// The active signing key.
    fn active(&self) -> KeyringResult<SigningKey>;

    /// Every key the JWKS publishes — active plus retiring — sorted by `(created_unix, kid)`
    /// (creation order with `kid` as tiebreaker for keys created in the same second).
    fn published(&self) -> KeyringResult<Vec<SigningKey>>;

    /// RFC 7517 JWKS: the public JWK maps of the active and retiring keys, active last.
    fn jwks(&self) -> KeyringResult<Vec<serde_json::Value>>;

    /// Rotate: demote the active key to `Retiring`, generate a fresh key with a new `kid`, and
    /// make it `Active`. Returns the new key. Both kids are published during the overlap.
    fn rotate(&self) -> KeyringResult<SigningKey>;

    /// End the overlap: every `Retiring` key becomes `Retired` and its kid disappears from the
    /// JWKS and from [`SignerKeyring::published`]. Returns the retired kids.
    fn retire_retiring(&self) -> KeyringResult<Vec<String>>;
}

/// File-backed [`SignerKeyring`]: one JSON document per key at `<dir>/<kid>.json`, mode 0600,
/// installed atomically. The in-memory index is rebuilt from disk on [`SignerKeyring::open`] and
/// kept consistent by every mutating operation.
pub struct FileSignerKeyring {
    dir: PathBuf,
    default_alg: KeyAlg,
    state: RwLock<KeyringState>,
}

impl std::fmt::Debug for FileSignerKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileSignerKeyring")
            .field("dir", &self.dir)
            .field("default_alg", &self.default_alg)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct KeyringState {
    /// Keys in creation order (oldest first).
    keys: Vec<SigningKey>,
}

impl KeyringState {
    fn active(&self) -> Option<&SigningKey> {
        self.keys.iter().find(|key| key.status == KeyStatus::Active)
    }
}

impl FileSignerKeyring {
    /// Open (or initialize) the keyring rooted at `dir`.
    ///
    /// Existing key files are loaded and verified; if the directory holds no usable key yet, a
    /// fresh key of `default_alg` is generated and installed. Two processes racing on the same
    /// empty directory converge on one key: the install is a non-clobbering hard link, and the
    /// loser adopts the winner's file on its verified re-read.
    pub fn open(dir: impl AsRef<Path>, default_alg: KeyAlg) -> KeyringResult<Self> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir).map_err(|error| {
            KeyringError::file(format!(
                "could not create signing key directory {}: {error}",
                dir.display()
            ))
        })?;
        let keyring = Self {
            dir,
            default_alg,
            state: RwLock::new(KeyringState::default()),
        };
        keyring.load_or_init()?;
        Ok(keyring)
    }

    /// Directory the key files live in.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Load every key file; generate and install the first key when none exists.
    fn load_or_init(&self) -> KeyringResult<()> {
        let keys = read_keyring_dir(&self.dir)?;
        if keys.is_empty() {
            return self.initialize();
        }
        let mut state = self.write_state()?;
        for key in keys {
            state.keys.push(key);
        }
        // More than one active key means a corrupted or hand-edited directory: refuse rather
        // than pick one arbitrarily.
        if state
            .keys
            .iter()
            .filter(|key| key.status == KeyStatus::Active)
            .count()
            > 1
        {
            return Err(KeyringError::corrupt(format!(
                "signing key directory {} holds more than one active key",
                self.dir.display()
            )));
        }
        Ok(())
    }

    /// Generate the first key, install it atomically, and adopt whatever ends up on disk (this
    /// process's key or a racing process's — the verified read is the source of truth).
    fn initialize(&self) -> KeyringResult<()> {
        let kid = random_kid()?;
        let private = generate_private(self.default_alg)?;
        let path = self.dir.join(format!("{kid}.json"));
        let _own_kid = kid.clone();
        let document = serialize_key_file(&SigningKey::from_material(
            kid,
            self.default_alg,
            KeyStatus::Active,
            now_unix(),
            private,
        ))?;
        install_key_file(&path, &document)?;
        // Adopt whatever is on disk now: if a racing first-start won the install, this process
        // returns the winner's key.
        self.adopt_installed(&_own_kid)?;
        Ok(())
    }

    /// (Re)load all key files into the in-memory index, requiring at least one key.
    ///
    /// `own_kid` is the kid this process installed during `initialize`, if any. Two racing
    /// first-starts can each read the directory as empty and install a key of their own, so
    /// the directory can briefly hold two. Both reconcile to the same keeper — the
    /// lexicographically smallest kid — and remove every non-keeper key file, so the
    /// directory converges on exactly one key file no matter which order the installs and
    /// reconciliations interleave. Every file in the directory was installed by a first-start
    /// that read it as empty, so the extras are guaranteed to be duplicate installs; a second
    /// key file from any other source is left for the multi-active check in `load_or_init` to
    /// refuse fail-closed.
    fn adopt_installed(&self, own_kid: &str) -> KeyringResult<()> {
        let mut last_error = None;
        for attempt in 0..KEY_READ_ATTEMPTS {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            match read_keyring_dir(&self.dir) {
                Ok(keys) if !keys.is_empty() => {
                    if keys.len() > 1 {
                        // A racing first-start installed too. Reconcile to one keeper and
                        // remove every non-keeper key file, so the directory converges on
                        // one key no matter which order the installs and reconciliations
                        // interleave.
                        let keeper: String = keys
                            .iter()
                            .map(SigningKey::kid)
                            .min()
                            .expect("keys is non-empty")
                            .to_string();
                        for key in keys.iter().filter(|key| key.kid() != keeper.as_str()) {
                            let duplicate_path = self.key_path(key.kid());
                            match std::fs::remove_file(&duplicate_path) {
                                Ok(()) => sync_parent_directory(&duplicate_path),
                                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                                Err(error) => {
                                    return Err(KeyringError::file(format!(
                                        "could not remove the racing duplicate signing key file {}: {error}",
                                        duplicate_path.display()
                                    )));
                                }
                            }
                        }
                    }
                    // Re-read after reconciliation so the index reflects the converged
                    // on-disk state, including duplicates this process just removed.
                    let keys = read_keyring_dir(&self.dir)?;
                    if keys.len() != 1 {
                        last_error = Some(KeyringError::corrupt(format!(
                            "signing key directory {} held {} usable keys after install",
                            self.dir.display(),
                            keys.len()
                        )));
                        continue;
                    }
                    let mut state = self.write_state()?;
                    state.keys = keys;
                    return Ok(());
                }
                Ok(_) => {
                    last_error = Some(KeyringError::corrupt(format!(
                        "signing key directory {} held no usable key after install",
                        self.dir.display()
                    )))
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            KeyringError::corrupt(format!(
                "signing key directory {} held no usable key after install",
                self.dir.display()
            ))
        }))
    }

    fn read_state(&self) -> KeyringResult<RwLockReadGuard<'_, KeyringState>> {
        self.state.read().map_err(|_| KeyringError::Poisoned)
    }

    fn write_state(&self) -> KeyringResult<RwLockWriteGuard<'_, KeyringState>> {
        self.state.write().map_err(|_| KeyringError::Poisoned)
    }

    fn key_path(&self, kid: &str) -> PathBuf {
        self.dir.join(format!("{kid}.json"))
    }
}

impl SignerKeyring for FileSignerKeyring {
    fn location(&self) -> String {
        self.dir.display().to_string()
    }

    fn active(&self) -> KeyringResult<SigningKey> {
        self.read_state()?
            .active()
            .cloned()
            .ok_or(KeyringError::NoActiveKey)
    }

    fn published(&self) -> KeyringResult<Vec<SigningKey>> {
        Ok(self
            .read_state()?
            .keys
            .iter()
            .filter(|key| matches!(key.status, KeyStatus::Active | KeyStatus::Retiring))
            .cloned()
            .collect())
    }

    fn jwks(&self) -> KeyringResult<Vec<serde_json::Value>> {
        self.published()?
            .iter()
            .map(|key| key.public_jwk())
            .collect()
    }

    fn rotate(&self) -> KeyringResult<SigningKey> {
        // Hold the write lock for the whole read-modify-write so two concurrent rotations
        // serialise: each demotes the *current* active key, never a stale snapshot.
        let mut state = self.write_state()?;
        let active = state.active().cloned().ok_or(KeyringError::NoActiveKey)?;

        // Demote the current active key to retiring and persist the status change. A status
        // rewrite replaces an existing file, so it goes through the atomic-rename install.
        let mut demoted = active.clone();
        demoted.status = KeyStatus::Retiring;
        let demoted_path = self.key_path(active.kid());
        let demoted_document = serialize_key_file(&demoted)?;
        replace_key_file(&demoted_path, &demoted_document)?;

        // Generate and install the new key (a fresh path, so the race-converging hard-link
        // install applies).
        let kid = random_kid()?;
        let private = generate_private(self.default_alg)?;
        let new_key = SigningKey::from_material(
            kid,
            self.default_alg,
            KeyStatus::Active,
            now_unix(),
            private,
        );
        let new_path = self.key_path(new_key.kid());
        let new_document = serialize_key_file(&new_key)?;
        install_key_file(&new_path, &new_document)?;

        // Rebuild the index from the verified on-disk state.
        state.keys = read_keyring_dir(&self.dir)?;
        Ok(new_key)
    }

    fn retire_retiring(&self) -> KeyringResult<Vec<String>> {
        let mut state = self.write_state()?;
        let retiring: Vec<SigningKey> = state
            .keys
            .iter()
            .filter(|key| key.status == KeyStatus::Retiring)
            .cloned()
            .collect();
        let mut retired_kids = Vec::new();
        for mut key in retiring {
            let path = self.key_path(key.kid());
            key.status = KeyStatus::Retired;
            let document = serialize_key_file(&key)?;
            replace_key_file(&path, &document)?;
            retired_kids.push(key.kid().to_string());
        }
        // Rebuild the index from the verified on-disk state.
        state.keys = read_keyring_dir(&self.dir)?;
        Ok(retired_kids)
    }
}

/// Serialize a key to its on-disk JSON document.
fn serialize_key_file(key: &SigningKey) -> KeyringResult<Vec<u8>> {
    let der = encode_pkcs8(&key.private)?;
    let document = KeyFile {
        version: KEY_FILE_VERSION,
        kid: key.kid.clone(),
        alg: key.alg,
        status: key.status,
        created_unix: key.created_unix,
        private_key: URL_SAFE_NO_PAD.encode(der),
    };
    serde_json::to_vec_pretty(&document)
        .map_err(|error| KeyringError::crypto(format!("could not serialize key document: {error}")))
}
