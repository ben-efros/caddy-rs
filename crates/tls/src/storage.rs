//! Pluggable certificate storage.
//!
//! Caddy's storage abstraction is one of its most operationally important interfaces: certificates
//! must not be tied to a local filesystem. This module defines the async storage trait, an
//! in-memory backend for tests, and a filesystem backend.
//!
//! # Caddy-compatible file layout
//!
//! The filesystem backend ([`FileStorage`]) uses the same on-disk layout as Caddy/CertMagic, so an
//! existing `$XDG_DATA_HOME/caddy`, `~/.local/share/caddy` (or `/var/lib/caddy/.local/share/caddy`)
//! data directory can be reused without conversion:
//!
//! ```text
//! <root>/certificates/<issuer-key>/<name>/<name>.crt   full PEM chain, leaf first
//! <root>/certificates/<issuer-key>/<name>/<name>.key   PEM private key
//! <root>/certificates/<issuer-key>/<name>/<name>.json  CertMagic `CertificateResource`
//!                                                  metadata (see below)
//! ```
//!
//! `<issuer-key>` identifies the issuing CA rather than the issuer module name (Caddy's
//! CertMagic `IssuerKey`): the internal issuer uses the CA ID (`local` by default) and the ACME
//! issuer uses its CA directory URL with the scheme removed and `/` replaced by `-`, e.g.
//! `https://acme-v02.api.letsencrypt.org/directory` becomes
//! `acme-v02.api.letsencrypt.org-directory`. [`caddy_issuer_key`] implements that transform.
//!
//! Wildcard certificate names are stored with `*` replaced by `wildcard_`
//! (`*.example.com` becomes `wildcard_.example.com`), matching CertMagic's filesystem-safe name.
//!
//! A [`CertificateStorage`] key is `<issuer-key>/<certificate-name>` (the part below
//! `certificates/`). Backends are expected to reject keys that would escape the storage root.
//!
//! On load, the domains come from the CertMagic `.json` metadata when present (falling back to the
//! directory name) and `not_after_unix` is recovered from the leaf certificate's validity period.
//! PEM strings returned by [`FileStorage`] are normalised: one block per entry, no trailing
//! newline.
//!
//! # CertMagic metadata document (`CertificateResource`)
//!
//! CertMagic serialises `CertificateResource` with `json.MarshalIndent(cert, "", "\t")`
//! (`certmagic/crypto.go:147-149`). The Go struct (`certmagic/certmagic.go:401-419`) has exactly
//! two JSON fields, in this order:
//!
//! ```json
//! {
//!     "sans": ["example.com"],
//!     "issuer_data": {
//!         "url": "https://acme.test/certificate/1",
//!         "ca": "https://acme.test/directory",
//!         "account": "https://acme.test/account/1",
//!         "renewal_info": {
//!             "suggestedWindow": {
//!                 "start": "2027-01-07T22:19:39Z",
//!                 "end": "2027-01-09T22:19:39Z"
//!             },
//!             "explanationURL": "https://example.test/why",
//!             "_uniqueIdentifier": "JBtT3CKXUylISOQIUeqByyeDUEg.CNEAsJavqfI",
//!             "_retryAfter": "2026-11-09T20:19:40.546459079-08:00",
//!             "_selectedTime": "2027-01-08T21:30:28Z"
//!         }
//!     }
//! }
//! ```
//!
//! * `sans` is a Go `[]string` with `omitempty`, so an empty name set omits the key.
//! * `issuer_data` is a Go `json.RawMessage` with `omitempty`. CertMagic fills it with
//!   `json.Marshal(issuedCert.Metadata)` (`certmagic/config.go:784-791`); a nil metadata value
//!   marshals to the four bytes `null`, so the key is present (with value `null`) even for issuers
//!   that supply no metadata (for example the internal CA). An ACME certificate's `issuer_data` is
//!   acmez's `acme.Certificate` (`mholt/acmez/v3/acme/certificate.go:34-64`): `url` (always
//!   written), `ca`, `account` and `renewal_info`.
//! * `renewal_info` is acmez's `acme.RenewalInfo` (`mholt/acmez/v3/acme/ari.go:40-89`):
//!   `suggestedWindow` (always written) with `start`/`end` RFC 3339 timestamps, `explanationURL`,
//!   `_uniqueIdentifier` (the ARI certificate identifier), `_retryAfter` and `_selectedTime` (the
//!   selected renewal time, always written by Go's marshaller).
//!
//! [`FileStorage`] reproduces that document exactly: Go field order at every level, tab
//! indentation, no trailing newline, `null` for absent `issuer_data`, and unknown fields preserved
//! at the top level and inside `issuer_data`, `renewal_info` and `suggestedWindow`. A `.json`
//! written by a real Caddy data directory therefore round-trips byte-for-byte through a caddy-rs
//! rewrite. caddy-rs does not synthesise ARI: `renewal_info` is persisted when the issuer supplies
//! it, and the ACME issuer currently supplies `url`/`ca`/`account`.
//!
//! # Divergences from CertMagic (T-TLS-068)
//!
//! * **Locks:** CertMagic guards multi-instance writes with `locks/` entries; this backend uses
//!   atomic write-then-rename for single-process safety only and does not implement distributed
//!   locks. Running several caddy-rs instances on one data directory is therefore unsupported
//!   (reported as a gap, not silently approximated).
//! * **Storage cleanup:** `apps.tls.automation.storage_clean_interval` is preserved in the typed
//!   config but no background cleanup task runs; expired assets stay on disk until rewritten.
//! * **Account JSON:** accounts live at CertMagic's `acme/<ca-dir>/users/<user>/account.{key,json}`
//!   paths, but the JSON body is caddy-rs's own `StoredAccount` serialisation (it is not
//!   byte-compatible with certmagic's Go `Account` JSON); the account key is PKCS#8 PEM.
//! * **Certificate metadata:** the `.json` document is byte-compatible with CertMagic's
//!   `CertificateResource` as described above (T-TLS-084, closes the DIV-0051 storage-format gap);
//!   ARI generation at issuance remains a residual, not a serialisation difference.
//! * **`apps.tls.storage`:** upstream Caddy v2.11.7 has no such field; storage is selected by the
//!   top-level `storage` module and per-automation-policy `apps.tls.automation.policies[].storage`.
//!   This build wires the top-level module; per-policy storage is a located unsupported error
//!   (`T-TLS-068`) and `apps.tls.cache` (CertMagic cache tuning: capacity/shards) is preserved but
//!   not applied because caddy-rs uses its own resolver cache.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine as _;
use serde::ser::SerializeMap as _;
use serde::{Deserialize, Serialize};
use tokio::fs;

use crate::{Error, Result};

/// Directory below the storage root that contains certificates (CertMagic's `certificates`).
pub const CERTIFICATES_DIRECTORY: &str = "certificates";

/// A certificate in storage form (PEM, so it can be inspected with standard tooling).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCertificate {
    /// PEM-encoded certificate chain, leaf first.
    pub certificate_pem: Vec<String>,
    /// PEM-encoded private key. Empty for token-held keys, which are never serialised.
    pub private_key_pem: String,
    /// Token-held certificate key identity, when the private key lives in a PKCS#11 token.
    ///
    /// A record with `token_key` set is refused by [`CertificateStorage::store`]: token-held keys
    /// are never written as PKCS#8 PEM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_key: Option<crate::certificate::TokenKeyRef>,
    /// Domains covered.
    pub domains: Vec<String>,
    /// Unix timestamp (seconds) after which the certificate is not valid.
    pub not_after_unix: u64,
    /// CertMagic's opaque `issuer_data` metadata (for ACME: certificate URL, CA directory and
    /// account URL). Preserved verbatim when a certificate is rewritten.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_data: Option<serde_json::Value>,
    /// Any other metadata fields written by Caddy/CertMagic. Preserved verbatim on rewrite so a
    /// newer Caddy metadata field survives a caddy-rs renewal.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata_extra: BTreeMap<String, serde_json::Value>,
}

/// Manual `Debug` that redacts `private_key_pem` (SEC-MEDIUM D4).
///
/// The derived implementation printed the PKCS#8 PEM, so any `{:?}` of a record — a `tracing`
/// field, an `unwrap()`/`expect()` message, `dbg!`, an error chain, or the derived `Debug` of
/// [`MemoryStorage`] — leaked the private key into logs. Same approach as
/// [`TokenCertificateKey`](crate::certificate::TokenCertificateKey)'s manual `Debug`. A token-held
/// record carries no PEM, which is shown as `<empty>` so it stays distinguishable.
impl std::fmt::Debug for StoredCertificate {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let private_key = if self.private_key_pem.is_empty() {
            "<empty>"
        } else {
            "<redacted>"
        };
        formatter
            .debug_struct("StoredCertificate")
            .field("certificate_pem", &self.certificate_pem)
            .field("private_key_pem", &private_key)
            .field("token_key", &self.token_key)
            .field("domains", &self.domains)
            .field("not_after_unix", &self.not_after_unix)
            .field("issuer_data", &self.issuer_data)
            .field("metadata_extra", &self.metadata_extra)
            .finish()
    }
}

/// Async certificate storage backend.
#[async_trait]
pub trait CertificateStorage: Send + Sync {
    /// Backend name (for `list-modules` and diagnostics).
    fn name(&self) -> &'static str;

    /// Load a value by key.
    async fn load(&self, key: &str) -> Result<Option<StoredCertificate>>;

    /// Store a value under a key.
    async fn store(&self, key: &str, certificate: &StoredCertificate) -> Result<()>;

    /// Delete a value.
    async fn delete(&self, key: &str) -> Result<()>;

    /// List keys under a prefix.
    async fn list(&self, prefix: &str) -> Result<Vec<String>>;
}

/// Refuse to serialise a token-held certificate key as PKCS#8 PEM.
///
/// Token-held keys never leave the PKCS#11 token, so there is nothing to write: a record that
/// names a token key is rejected with a located error instead of silently writing an empty or
/// fabricated PEM file.
pub fn ensure_writable_private_key(key: &str, certificate: &StoredCertificate) -> Result<()> {
    if let Some(token) = &certificate.token_key {
        return Err(Error::Storage(format!(
            "certificate key {key}: token-held keys are never written as PKCS#8 PEM (source: \
             pkcs11 token {})",
            token.label.trim()
        )));
    }
    Ok(())
}

/// In-memory storage, used by tests and ephemeral deployments.
#[derive(Debug, Default)]
pub struct MemoryStorage {
    values: RwLock<BTreeMap<String, StoredCertificate>>,
}

impl MemoryStorage {
    /// Create empty storage.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl CertificateStorage for MemoryStorage {
    fn name(&self) -> &'static str {
        "memory"
    }

    async fn load(&self, key: &str) -> Result<Option<StoredCertificate>> {
        Ok(self
            .values
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(key)
            .cloned())
    }

    async fn store(&self, key: &str, certificate: &StoredCertificate) -> Result<()> {
        ensure_writable_private_key(key, certificate)?;
        self.values
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(key.to_string(), certificate.clone());
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<()> {
        self.values
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(key);
        Ok(())
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        Ok(self
            .values
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .keys()
            .filter(|key| key.starts_with(prefix))
            .cloned()
            .collect())
    }
}

/// Filesystem-backed storage using Caddy's certificate layout.
///
/// `root` is the Caddy data directory (the directory that contains `certificates/`, `acme/`,
/// `pki/`, ...). See the module documentation for the exact layout.
#[derive(Debug, Clone)]
pub struct FileStorage {
    root: PathBuf,
    #[cfg(test)]
    fail_private_key_chmod: bool,
    #[cfg(test)]
    fail_private_key_rename: bool,
    #[cfg(test)]
    pub(crate) fail_account_key_rename: bool,
}

/// The on-disk paths for one certificate in the Caddy layout.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CertificatePaths {
    /// `certificates/<issuer>/<name>` directory.
    directory: PathBuf,
    /// `<name>.crt`.
    certificate: PathBuf,
    /// `<name>.key`.
    private_key: PathBuf,
    /// `<name>.json`.
    metadata: PathBuf,
}

impl FileStorage {
    /// Create storage rooted at a Caddy data directory.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            #[cfg(test)]
            fail_private_key_chmod: false,
            #[cfg(test)]
            fail_private_key_rename: false,
            #[cfg(test)]
            fail_account_key_rename: false,
        }
    }

    /// Root directory (the Caddy data directory).
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[cfg(test)]
    pub(crate) fn with_private_key_chmod_failure(mut self) -> Self {
        self.fail_private_key_chmod = true;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_private_key_rename_failure(mut self) -> Self {
        self.fail_private_key_rename = true;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_account_key_rename_failure(mut self) -> Self {
        self.fail_account_key_rename = true;
        self
    }

    /// Paths used for a storage key, validating the key first.
    fn certificate_paths(&self, key: &str) -> Result<CertificatePaths> {
        let (issuer, name) = split_storage_key(key)?;
        let stored_name = caddy_certificate_storage_name(&name);
        let directory = self
            .root
            .join(CERTIFICATES_DIRECTORY)
            .join(issuer)
            .join(&stored_name);
        Ok(CertificatePaths {
            certificate: directory.join(format!("{stored_name}.crt")),
            private_key: directory.join(format!("{stored_name}.key")),
            metadata: directory.join(format!("{stored_name}.json")),
            directory,
        })
    }
}

#[async_trait]
impl CertificateStorage for FileStorage {
    fn name(&self) -> &'static str {
        "file_system"
    }

    async fn load(&self, key: &str) -> Result<Option<StoredCertificate>> {
        let paths = self.certificate_paths(key)?;
        #[cfg(unix)]
        verify_private_key_load_path(&self.root, &paths.private_key).await?;
        let certificate_pem = match fs::read_to_string(&paths.certificate).await {
            Ok(text) => certificate_chain_pem(&text)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(Error::Io(error)),
        };
        let private_key_pem = match fs::read_to_string(&paths.private_key).await {
            Ok(text) => private_key_pem(&text)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::Storage(format!(
                    "certificate `{key}` has no private key at `{}`",
                    paths.private_key.display()
                )))
            }
            Err(error) => return Err(Error::Io(error)),
        };

        let (_, name) = split_storage_key(key)?;
        let (domains, issuer_data, metadata_extra) = match fs::read(&paths.metadata).await {
            Ok(data) => {
                let metadata: CaddyCertificateMetadata =
                    serde_json::from_slice(&data).map_err(|error| {
                        Error::Storage(format!(
                            "cannot decode certificate metadata `{}`: {error}",
                            paths.metadata.display()
                        ))
                    })?;
                let domains = match metadata.sans {
                    Some(sans) if !sans.is_empty() => sans,
                    _ => vec![caddy_certificate_name_from_storage(&name)],
                };
                (domains, metadata.issuer_data, metadata.extra)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (
                vec![caddy_certificate_name_from_storage(&name)],
                None,
                BTreeMap::new(),
            ),
            Err(error) => return Err(Error::Io(error)),
        };

        let not_after_unix = certificate_not_after_unix(&certificate_pem[0])?;

        Ok(Some(StoredCertificate {
            certificate_pem,
            private_key_pem,
            token_key: None,
            domains,
            not_after_unix,
            issuer_data,
            metadata_extra,
        }))
    }

    async fn store(&self, key: &str, certificate: &StoredCertificate) -> Result<()> {
        ensure_writable_private_key(key, certificate)?;
        if certificate.certificate_pem.is_empty() {
            return Err(Error::Storage(format!(
                "certificate `{key}` has an empty PEM chain"
            )));
        }
        let paths = self.certificate_paths(key)?;
        ensure_private_directory(&self.root, &paths.directory).await?;

        let mut chain = String::new();
        for block in &certificate.certificate_pem {
            chain.push_str(block.trim_end());
            chain.push('\n');
        }
        atomic_write(&paths.certificate, chain.as_bytes()).await?;

        let mut key_pem = certificate.private_key_pem.trim_end().to_string();
        key_pem.push('\n');
        atomic_write_private_key(
            &paths.private_key,
            key_pem.as_bytes(),
            #[cfg(test)]
            self.fail_private_key_chmod,
            #[cfg(test)]
            self.fail_private_key_rename,
        )
        .await?;

        // CertMagic serialises `CertificateResource` with `json.MarshalIndent(cert, "", "\t")`:
        // tab indentation, Go struct field order (`sans`, then `issuer_data`), no trailing
        // newline. `issuer_data` is always present (`null` when the issuer supplied no metadata)
        // and unknown fields at every level are preserved after the known ones.
        let data = serialize_certificate_metadata(
            &certificate.domains,
            certificate.issuer_data.as_ref(),
            &certificate.metadata_extra,
        )?;
        atomic_write(&paths.metadata, &data).await?;
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<()> {
        let paths = self.certificate_paths(key)?;
        for path in [&paths.certificate, &paths.private_key, &paths.metadata] {
            match fs::remove_file(path).await {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(Error::Io(error)),
            }
        }
        // Remove the now-empty certificate directory; a leftover non-empty directory is fine.
        let _ = fs::remove_dir(&paths.directory).await;
        Ok(())
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let certificates_root = self.root.join(CERTIFICATES_DIRECTORY);
        let mut keys = Vec::new();
        let mut issuers = match fs::read_dir(&certificates_root).await {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(keys),
            Err(error) => return Err(Error::Io(error)),
        };
        while let Some(issuer_entry) = issuers.next_entry().await? {
            if !issuer_entry.file_type().await?.is_dir() {
                continue;
            }
            let issuer = issuer_entry.file_name().to_string_lossy().into_owned();
            if !is_issuer_component(&issuer) {
                continue;
            }
            let mut certificates = match fs::read_dir(issuer_entry.path()).await {
                Ok(entries) => entries,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(Error::Io(error)),
            };
            while let Some(certificate_entry) = certificates.next_entry().await? {
                if !certificate_entry.file_type().await?.is_dir() {
                    continue;
                }
                let stored_name = certificate_entry.file_name().to_string_lossy().into_owned();
                if !is_certificate_component(&stored_name) {
                    continue;
                }
                let expected = format!("{stored_name}.crt");
                if fs::metadata(certificate_entry.path().join(&expected))
                    .await
                    .map(|metadata| metadata.is_file())
                    .unwrap_or(false)
                {
                    let name = caddy_certificate_name_from_storage(&stored_name);
                    let key = format!("{issuer}/{name}");
                    if key.starts_with(prefix) {
                        keys.push(key);
                    }
                }
            }
        }
        keys.sort();
        Ok(keys)
    }
}

#[async_trait]
impl<T: CertificateStorage + ?Sized> CertificateStorage for Arc<T> {
    fn name(&self) -> &'static str {
        (**self).name()
    }

    async fn load(&self, key: &str) -> Result<Option<StoredCertificate>> {
        (**self).load(key).await
    }

    async fn store(&self, key: &str, certificate: &StoredCertificate) -> Result<()> {
        (**self).store(key, certificate).await
    }

    async fn delete(&self, key: &str) -> Result<()> {
        (**self).delete(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        (**self).list(prefix).await
    }
}

/// Metadata file written by CertMagic alongside `<name>.crt` / `<name>.key`.
///
/// This is CertMagic's `CertificateResource` (`certmagic/certmagic.go:401-419`): `sans`, then
/// `issuer_data` (for ACME the `acme.Certificate` document including optional ARI
/// `renewal_info`). A JSON `null` `issuer_data` — what CertMagic writes for an issuer that
/// supplies no metadata, such as the internal CA — decodes to `None`. Unknown fields are
/// preserved at every level so a metadata document written by a newer Caddy survives a caddy-rs
/// rewrite.
#[derive(Debug, Deserialize)]
pub(crate) struct CaddyCertificateMetadata {
    #[serde(default)]
    pub(crate) sans: Option<Vec<String>>,
    /// CertMagic's issuer-specific metadata (`acme.Certificate` for ACME: url/ca/account/ARI).
    #[serde(default)]
    pub(crate) issuer_data: Option<serde_json::Value>,
    /// Other fields preserved for forward compatibility (for example future CertMagic keys).
    #[serde(flatten)]
    pub(crate) extra: BTreeMap<String, serde_json::Value>,
}

/// Go struct field order of acmez's `acme.Certificate`
/// (`mholt/acmez/v3@v3.1.7/acme/certificate.go:34-64`).
const ACME_CERTIFICATE_FIELDS: &[&str] = &["url", "ca", "account", "renewal_info"];

/// Go struct field order of acmez's `acme.RenewalInfo`
/// (`mholt/acmez/v3@v3.1.7/acme/ari.go:40-89`).
const RENEWAL_INFO_FIELDS: &[&str] = &[
    "suggestedWindow",
    "explanationURL",
    "_uniqueIdentifier",
    "_retryAfter",
    "_selectedTime",
];

/// Go struct field order of the `suggestedWindow` object (`ari.go:45-50`).
const SUGGESTED_WINDOW_FIELDS: &[&str] = &["start", "end"];

/// One of the Go structs nested inside a `CertificateResource` metadata document.
#[derive(Clone, Copy)]
enum CertMagicObject {
    AcmeCertificate,
    RenewalInfo,
    SuggestedWindow,
}

impl CertMagicObject {
    /// Go struct field order for this object.
    fn fields(self) -> &'static [&'static str] {
        match self {
            Self::AcmeCertificate => ACME_CERTIFICATE_FIELDS,
            Self::RenewalInfo => RENEWAL_INFO_FIELDS,
            Self::SuggestedWindow => SUGGESTED_WINDOW_FIELDS,
        }
    }

    /// The object's field for `key`, when that field is itself an ordered Go struct.
    fn child(self, key: &str) -> Option<Self> {
        match (self, key) {
            (Self::AcmeCertificate, "renewal_info") => Some(Self::RenewalInfo),
            (Self::RenewalInfo, "suggestedWindow") => Some(Self::SuggestedWindow),
            _ => None,
        }
    }
}

/// Serialise a metadata value in Go struct order, keeping unknown keys after the known ones.
struct CertMagicValue<'a> {
    value: &'a serde_json::Value,
    object: CertMagicObject,
}

impl Serialize for CertMagicValue<'_> {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let serde_json::Value::Object(map) = self.value else {
            // A non-object value (for example `null`) is preserved verbatim.
            return self.value.serialize(serializer);
        };
        let fields = self.object.fields();
        let mut object = serializer.serialize_map(Some(map.len()))?;
        for field in fields {
            if let Some(value) = map.get(*field) {
                match self.object.child(field) {
                    Some(child) => object.serialize_entry(
                        field,
                        &CertMagicValue {
                            value,
                            object: child,
                        },
                    )?,
                    None => object.serialize_entry(field, value)?,
                }
            }
        }
        for (key, value) in map {
            if !fields.contains(&key.as_str()) {
                object.serialize_entry(key, value)?;
            }
        }
        object.end()
    }
}

/// Serialise `issuer_data` the way Go marshals a `json.RawMessage`: a missing/nil value becomes
/// `null` (CertMagic marshals a nil `IssuedCertificate.Metadata` to `null` before storing it), and
/// object keys follow acmez's Go struct order with unknown keys preserved.
fn serialize_issuer_data<S>(
    issuer_data: &Option<&serde_json::Value>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match issuer_data {
        Some(value) => CertMagicValue {
            value,
            object: CertMagicObject::AcmeCertificate,
        }
        .serialize(serializer),
        None => serializer.serialize_none(),
    }
}

/// Go `omitempty` for a `[]string` field: an empty SAN list omits `sans`.
fn sans_is_empty(sans: &&[String]) -> bool {
    sans.is_empty()
}

/// Serialize CertMagic's `CertificateResource` metadata exactly as CertMagic's file-system
/// backend does: tab-indented Go field order (`sans` then `issuer_data`), `issuer_data` always
/// present (`null` when there is none), unknown fields preserved at every level, no trailing
/// newline. Shared with the S3-compatible backend (T-TLS-022).
pub(crate) fn serialize_certificate_metadata(
    domains: &[String],
    issuer_data: Option<&serde_json::Value>,
    extra: &BTreeMap<String, serde_json::Value>,
) -> Result<Vec<u8>> {
    #[derive(Serialize)]
    struct CertMagicMetadata<'a> {
        #[serde(skip_serializing_if = "sans_is_empty")]
        sans: &'a [String],
        #[serde(serialize_with = "serialize_issuer_data")]
        issuer_data: Option<&'a serde_json::Value>,
        #[serde(flatten)]
        extra: &'a BTreeMap<String, serde_json::Value>,
    }
    let metadata = CertMagicMetadata {
        sans: domains,
        issuer_data,
        extra,
    };
    let mut data = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b"\t");
    let mut serializer = serde_json::Serializer::with_formatter(&mut data, formatter);
    metadata
        .serialize(&mut serializer)
        .map_err(|error| Error::Storage(error.to_string()))?;
    Ok(data)
}

/// Convert an issuer identity to Caddy's on-disk issuer directory name.
///
/// * ACME issuer: the CA directory URL with its scheme removed and `/` replaced by `-`
///   (`https://acme-v02.api.letsencrypt.org/directory` ->
///   `acme-v02.api.letsencrypt.org-directory`).
/// * Internal issuer: the CA ID unchanged (`local`, `my-ca`, ...).
///
/// In both cases a `:` becomes `-` (`http://localhost:14000/dir` -> `localhost-14000-dir`). CertMagic
/// does this on every platform when it builds the path (`KeyBuilder.Safe`), so a CA reached on a
/// port is stored in the same directory as under Caddy. It also keeps the name valid on Windows,
/// where `:` is reserved and a directory called `localhost:14000-dir` cannot be created.
///
/// Beyond `:`, the remaining `KeyBuilder.Safe` substitutions are applied (` ` -> `_`, `+` ->
/// `_plus_`, `*` -> `wildcard_`, `..` removed, any other character outside `[A-Za-z0-9_.-]` (CertMagic also keeps `@`, which this crate's
/// issuer-directory rule does not allow)
/// dropped), so the result is always a valid issuer directory component, including for an IPv6
/// literal (`https://[::1]:14000/dir` -> `--1-14000-dir`).
///
/// Deliberate difference: CertMagic also lower-cases the key and parses the URL (dropping
/// userinfo, query and fragment, and trimming a trailing `/`); this function does not, so an
/// existing upper-case directory such as `acme.zerossl.com-v2-DV90` keeps its name.
pub fn caddy_issuer_key(ca: &str) -> String {
    let key = match ca.find("://") {
        Some(scheme_end) => ca[scheme_end + 3..].replace('/', "-"),
        None => ca.to_string(),
    };
    key.trim()
        .replace(' ', "_")
        .replace('+', "_plus_")
        .replace('*', "wildcard_")
        .replace(':', "-")
        .replace("..", "")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        .collect()
}

/// Convert a certificate name (possibly a wildcard) to CertMagic's filesystem-safe name.
pub fn caddy_certificate_storage_name(name: &str) -> String {
    name.replace('*', "wildcard_")
}

/// Recover the certificate name from a filesystem-safe directory name.
pub(crate) fn caddy_certificate_name_from_storage(stored_name: &str) -> String {
    match stored_name.strip_prefix("wildcard_") {
        Some(rest) => format!("*{rest}"),
        None => stored_name.to_string(),
    }
}

/// Split and validate a `<issuer-key>/<certificate-name>` storage key.
pub(crate) fn split_storage_key(key: &str) -> Result<(&str, String)> {
    if key.is_empty() || key.contains('\0') || key.contains('\\') || key.starts_with('/') {
        return Err(Error::InvalidKey(key.to_string()));
    }
    let mut parts = key.split('/');
    let issuer = parts.next().unwrap_or_default();
    let name = parts.next().unwrap_or_default();
    if parts.next().is_some() {
        return Err(Error::InvalidKey(key.to_string()));
    }
    if !is_issuer_component(issuer) || !is_certificate_component(name) {
        return Err(Error::InvalidKey(key.to_string()));
    }
    Ok((issuer, name.to_string()))
}

/// Issuer directory components: ASCII letters/digits plus `.`, `_`, `-`, `:`. `/` is the key
/// separator and is rejected by construction.
fn is_issuer_component(component: &str) -> bool {
    !component.is_empty()
        && component != "."
        && component != ".."
        && component
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':'))
}

/// Certificate name components: ASCII letters/digits plus `.`, `_`, `-`, `*`.
fn is_certificate_component(component: &str) -> bool {
    !component.is_empty()
        && component != "."
        && component != ".."
        && component
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'*'))
}

/// Write `data` to `path` atomically: write a temporary sibling, then rename over the target.
async fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    static TEMPORARY_COUNTER: AtomicU64 = AtomicU64::new(0);

    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error::Storage(format!("invalid storage path `{}`", path.display())))?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let counter = TEMPORARY_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temporary = path.with_file_name(format!(".{file_name}.{nonce}.{counter}.tmp"));
    let mut file = match create_new_private_file(&temporary).await {
        Ok(file) => file,
        Err(error) => return Err(Error::Io(error)),
    };
    use tokio::io::AsyncWriteExt;
    if let Err(error) = async {
        file.write_all(data).await?;
        file.flush().await?;
        file.sync_all().await?;
        Ok::<(), std::io::Error>(())
    }
    .await
    {
        let _ = fs::remove_file(&temporary).await;
        return Err(Error::Io(error));
    }
    if let Err(error) = fs::rename(&temporary, path).await {
        let _ = fs::remove_file(&temporary).await;
        return Err(Error::Io(error));
    }
    Ok(())
}

#[cfg(unix)]
async fn reject_symlink_components(root: &Path, target: &Path) -> Result<()> {
    let canonical_root = fs::canonicalize(root).await.map_err(Error::Io)?;
    let absolute_target = if target.is_absolute() {
        target.to_path_buf()
    } else {
        std::env::current_dir().map_err(Error::Io)?.join(target)
    };
    let canonical_target = if absolute_target.exists() {
        fs::canonicalize(&absolute_target)
            .await
            .map_err(Error::Io)?
    } else {
        let parent = absolute_target.parent().ok_or_else(|| {
            Error::Io(std::io::Error::other(format!(
                "private storage path `{}` has no parent",
                absolute_target.display()
            )))
        })?;
        let canonical_parent = fs::canonicalize(parent).await.map_err(Error::Io)?;
        canonical_parent.join(absolute_target.file_name().ok_or_else(|| {
            Error::Io(std::io::Error::other(format!(
                "private storage path `{}` has no file name",
                absolute_target.display()
            )))
        })?)
    };
    let target = canonical_target
        .strip_prefix(&canonical_root)
        .map_err(|_| {
            Error::Io(std::io::Error::other(format!(
                "private storage path `{}` escapes storage root `{}`",
                canonical_target.display(),
                canonical_root.display()
            )))
        })?;

    let mut current = canonical_root;
    for component in target.components() {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current).await {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(Error::Io(std::io::Error::other(format!(
                    "private storage path component `{}` is a symlink",
                    current.display()
                ))));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => return Err(Error::Io(error)),
        }
    }
    Ok(())
}

#[cfg(unix)]
async fn verify_private_key_load_path(root: &Path, key_path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    match fs::symlink_metadata(key_path).await {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(Error::Io(error)),
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(Error::Io(std::io::Error::other(format!(
                "private key `{}` is a symlink",
                key_path.display()
            ))));
        }
        Ok(metadata) => {
            reject_symlink_components(root, key_path).await?;
            let mode = metadata.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600)).await?;
            }
            let metadata = fs::symlink_metadata(key_path).await?;
            if metadata.file_type().is_symlink() {
                return Err(Error::Io(std::io::Error::other(format!(
                    "private key `{}` became a symlink",
                    key_path.display()
                ))));
            }
            let mode = metadata.permissions().mode() & 0o777;
            if mode != 0o600 {
                return Err(Error::Io(std::io::Error::other(format!(
                    "private key `{}` has unsafe mode {mode:o}; expected 0600",
                    key_path.display()
                ))));
            }
        }
    }
    Ok(())
}

/// Exclusively create `path` readable only by its owner: mode 0600 on Unix, a protected
/// owner/SYSTEM/Administrators DACL on Windows (which has no mode bits and otherwise inherits the
/// parent's access list, often granting every local user read access).
pub(crate) async fn create_new_private_file(path: &Path) -> std::io::Result<fs::File> {
    #[cfg(unix)]
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        options.mode(0o600);
        options.open(path).await
    }
    #[cfg(not(unix))]
    {
        let path = path.to_path_buf();
        let file =
            tokio::task::spawn_blocking(move || caddy_rs_fsperm::create_new_file_private(&path))
                .await
                .map_err(std::io::Error::other)??;
        Ok(fs::File::from_std(file))
    }
}

/// Create `directory` (and missing parents) owner-only on platforms without mode bits.
#[cfg(not(unix))]
pub(crate) async fn create_private_directories(directory: &Path) -> std::io::Result<()> {
    let directory = directory.to_path_buf();
    tokio::task::spawn_blocking(move || caddy_rs_fsperm::create_dir_all_private(&directory))
        .await
        .map_err(std::io::Error::other)?
}

/// Create private directories owner-only, tightening existing key-containing directories.
async fn ensure_private_directory(root: &Path, directory: &Path) -> Result<()> {
    #[cfg(not(unix))]
    create_private_directories(directory).await?;
    let mut root_builder = fs::DirBuilder::new();
    root_builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        root_builder.mode(0o700);
    }
    root_builder.create(root).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).await?;
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        builder.mode(0o700);
    }
    builder.create(directory).await?;
    #[cfg(unix)]
    reject_symlink_components(root, directory).await?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let canonical_root = fs::canonicalize(root).await.map_err(Error::Io)?;
        let canonical_directory = fs::canonicalize(directory).await.map_err(Error::Io)?;
        canonical_directory
            .strip_prefix(&canonical_root)
            .map_err(|_| {
                Error::Io(std::io::Error::other(format!(
                    "private key directory `{}` escapes storage root `{}`",
                    canonical_directory.display(),
                    canonical_root.display()
                )))
            })?;
        let mut current = Some(canonical_directory.as_path());
        while let Some(path) = current {
            if path == canonical_root {
                break;
            }
            let metadata = fs::symlink_metadata(path).await?;
            if metadata.file_type().is_symlink() {
                return Err(Error::Io(std::io::Error::other(format!(
                    "private storage path `{}` is a symlink",
                    path.display()
                ))));
            }
            let mode = metadata.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).await?;
            }
            let metadata = fs::symlink_metadata(path).await?;
            let mode = metadata.permissions().mode() & 0o777;
            if mode != 0o700 {
                return Err(Error::Io(std::io::Error::other(format!(
                    "private key directory `{}` has unsafe mode {mode:o}; expected 0700",
                    path.display()
                ))));
            }
            current = path.parent();
        }
    }
    Ok(())
}

/// Write a private key exclusively through a 0600 temporary and atomically rename it.
async fn atomic_write_private_key(
    path: &Path,
    data: &[u8],
    #[cfg(test)] fail_chmod: bool,
    #[cfg(test)] fail_rename: bool,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match fs::symlink_metadata(path).await {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(Error::Io(std::io::Error::other(format!(
                    "refusing to replace symlinked private key `{}`",
                    path.display()
                ))));
            }
            Ok(metadata) => {
                if metadata.permissions().mode() & 0o777 != 0o600 {
                    fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).await?;
                    let metadata = fs::symlink_metadata(path).await?;
                    let mode = metadata.permissions().mode() & 0o777;
                    if mode != 0o600 {
                        return Err(Error::Io(std::io::Error::other(format!(
                            "existing private key `{}` remains at unsafe mode {mode:o}",
                            path.display()
                        ))));
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(Error::Io(error)),
        }
    }

    static PRIVATE_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error::Storage(format!("invalid storage path `{}`", path.display())))?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let counter = PRIVATE_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temporary = path.with_file_name(format!(
        ".{}.{}.{}.{}.key.tmp",
        file_name,
        nonce,
        counter,
        std::process::id()
    ));

    let mut file = create_new_private_file(&temporary).await?;
    #[cfg(all(test, unix))]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::metadata(&temporary).await?;
        assert_eq!(
            metadata.permissions().mode() & 0o777,
            0o600,
            "private-key temp must be 0600 at creation"
        );
    }
    let written = async {
        file.write_all(data).await?;
        file.flush().await?;
        file.sync_all().await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600)).await?;
            let metadata = fs::metadata(&temporary).await?;
            let mode = metadata.permissions().mode() & 0o777;
            if mode != 0o600 {
                return Err(std::io::Error::other(format!(
                    "private key temporary `{}` has unsafe mode {mode:o}; expected 0600",
                    temporary.display()
                )));
            }
        }
        #[cfg(test)]
        if fail_rename {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                "test-injected private-key rename failure",
            ));
        }
        fs::rename(&temporary, path).await?;
        Ok::<(), std::io::Error>(())
    }
    .await;
    if let Err(error) = written {
        let _ = fs::remove_file(&temporary).await;
        return Err(Error::Io(error));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        #[cfg(test)]
        if fail_chmod {
            let _ = fs::remove_file(path).await;
            let _ = fs::remove_file(&temporary).await;
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "test-injected private-key chmod failure",
            )));
        }
        if let Err(error) = fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).await
        {
            let _ = fs::remove_file(path).await;
            let _ = fs::remove_file(&temporary).await;
            return Err(Error::Io(error));
        }
        let metadata = match fs::symlink_metadata(path).await {
            Ok(metadata) => metadata,
            Err(error) => {
                let _ = fs::remove_file(path).await;
                let _ = fs::remove_file(&temporary).await;
                return Err(Error::Io(error));
            }
        };
        if metadata.file_type().is_symlink() {
            let _ = fs::remove_file(path).await;
            return Err(Error::Io(std::io::Error::other(format!(
                "private key `{}` became a symlink",
                path.display()
            ))));
        }
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 || mode & 0o700 != 0o600 {
            let _ = fs::remove_file(path).await;
            let _ = fs::remove_file(&temporary).await;
            return Err(Error::Io(std::io::Error::other(format!(
                "private key `{}` has unsafe mode {mode:o}; expected 0600",
                path.display()
            ))));
        }
    }
    Ok(())
}

/// Split a PEM document into blocks with the given label.
///
/// Returned blocks keep their `-----BEGIN ...-----` / `-----END ...-----` lines, joined with `\n`,
/// and have no trailing newline.
fn pem_blocks(document: &str, label: &str) -> Result<Vec<String>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut blocks = Vec::new();
    let mut current: Option<Vec<String>> = None;
    for line in document.lines() {
        let line = line.trim_end_matches('\r');
        match &mut current {
            None => {
                if line.trim() == begin {
                    current = Some(vec![begin.clone()]);
                }
            }
            Some(lines) => {
                lines.push(line.to_string());
                if line.trim() == end {
                    blocks.push(lines.join("\n"));
                    current = None;
                }
            }
        }
    }
    if current.is_some() {
        return Err(Error::Storage(format!(
            "unterminated PEM block `{label}` (missing `{end}`)"
        )));
    }
    Ok(blocks)
}

/// PEM certificate chain blocks from a `.crt` document.
pub(crate) fn certificate_chain_pem(document: &str) -> Result<Vec<String>> {
    let blocks = pem_blocks(document, "CERTIFICATE")?;
    if blocks.is_empty() {
        return Err(Error::Storage(
            "certificate file contains no PEM CERTIFICATE block".to_string(),
        ));
    }
    Ok(blocks)
}

/// PEM private key block from a `.key` document.
///
/// Caddy stores PKCS#8 (`PRIVATE KEY`) keys, but imported certificates may use `RSA PRIVATE KEY`
/// or `EC PRIVATE KEY`; all are accepted here.
pub(crate) fn private_key_pem(document: &str) -> Result<String> {
    for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"] {
        let blocks = pem_blocks(document, label)?;
        if let Some(block) = blocks.into_iter().next() {
            return Ok(block);
        }
    }
    Err(Error::Storage(
        "private key file contains no PEM private key block".to_string(),
    ))
}

/// Decode the first PEM block with `label` into DER bytes.
///
/// Used by the ACME issuer to turn downloaded PEM chains and generated PKCS#8 keys into the DER
/// representation held by [`crate::certificate::Certificate`].
pub(crate) fn pem_block_der(pem: &str, label: &str) -> Result<Vec<u8>> {
    let blocks = pem_blocks(pem, label)?;
    let block = blocks
        .first()
        .ok_or_else(|| Error::Storage(format!("PEM document contains no `{label}` block")))?;
    let body: String = block
        .lines()
        .filter(|line| !line.trim_start().starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .map_err(|error| Error::Storage(format!("invalid PEM base64: {error}")))
}

/// Convert PEM certificate-chain blocks (leaf first) into DER.
pub(crate) fn certificate_chain_der(chain_pem: &[String]) -> Result<Vec<Vec<u8>>> {
    chain_pem
        .iter()
        .map(|block| pem_block_der(block, "CERTIFICATE"))
        .collect()
}

/// Convert a PEM private key (PKCS#8, PKCS#1 or SEC1) into DER.
pub(crate) fn private_key_der(pem: &str) -> Result<Vec<u8>> {
    for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"] {
        if !pem_blocks(pem, label)?.is_empty() {
            return pem_block_der(pem, label);
        }
    }
    Err(Error::Storage(
        "private key PEM contains no private key block".to_string(),
    ))
}

/// The leaf certificate's `(notBefore, notAfter)` as Unix seconds.
pub(crate) fn certificate_validity_unix(pem: &str) -> Result<(u64, u64)> {
    let der = pem_block_der(pem, "CERTIFICATE")?;
    validity_unix_from_der(&der)
}

/// Decode a PEM certificate block and return its `notAfter` as Unix seconds.
pub(crate) fn certificate_not_after_unix(pem: &str) -> Result<u64> {
    Ok(certificate_validity_unix(pem)?.1)
}

/// Minimal DER reader for the small part of X.509 needed to read validity times.
struct DerReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> DerReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn read_tlv(&mut self) -> Result<(u8, &'a [u8])> {
        let tag = *self
            .bytes
            .get(self.offset)
            .ok_or_else(|| Error::Storage("truncated DER: missing tag".to_string()))?;
        self.offset += 1;
        if tag & 0x1f == 0x1f {
            return Err(Error::Storage(
                "unsupported DER high-tag-number encoding".to_string(),
            ));
        }
        let first = *self
            .bytes
            .get(self.offset)
            .ok_or_else(|| Error::Storage("truncated DER: missing length".to_string()))?;
        self.offset += 1;
        let length = if first < 0x80 {
            first as usize
        } else {
            let count = (first & 0x7f) as usize;
            if count == 0 || count > 4 {
                return Err(Error::Storage(
                    "unsupported DER indefinite or oversized length".to_string(),
                ));
            }
            let mut length = 0usize;
            for _ in 0..count {
                let byte = *self.bytes.get(self.offset).ok_or_else(|| {
                    Error::Storage("truncated DER: missing length byte".to_string())
                })?;
                self.offset += 1;
                length = (length << 8) | byte as usize;
            }
            length
        };
        let end = self
            .offset
            .checked_add(length)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| Error::Storage("truncated DER: value out of bounds".to_string()))?;
        let value = &self.bytes[self.offset..end];
        self.offset = end;
        Ok((tag, value))
    }

    fn expect(&mut self, tag: u8, what: &str) -> Result<&'a [u8]> {
        let (actual, value) = self.read_tlv()?;
        if actual != tag {
            return Err(Error::Storage(format!(
                "unexpected DER tag 0x{actual:02x} for {what} (expected 0x{tag:02x})"
            )));
        }
        Ok(value)
    }
}

const DER_SEQUENCE: u8 = 0x30;
const DER_INTEGER: u8 = 0x02;
const DER_UTC_TIME: u8 = 0x17;
const DER_GENERALIZED_TIME: u8 = 0x18;
const DER_CONTEXT_0: u8 = 0xa0;

/// Extract `(notBefore, notAfter)` (Unix seconds) from a DER-encoded X.509 certificate.
fn validity_unix_from_der(der: &[u8]) -> Result<(u64, u64)> {
    let mut outer = DerReader::new(der);
    let certificate = outer.expect(DER_SEQUENCE, "Certificate")?;
    let mut certificate_reader = DerReader::new(certificate);
    let tbs_certificate = certificate_reader.expect(DER_SEQUENCE, "TBSCertificate")?;

    let mut tbs = DerReader::new(tbs_certificate);
    let mut field = tbs.read_tlv()?;
    if field.0 == DER_CONTEXT_0 {
        // version [0] EXPLICIT, optional for v1 certificates.
        field = tbs.read_tlv()?;
    }
    if field.0 != DER_INTEGER {
        return Err(Error::Storage(
            "invalid X.509 TBSCertificate: serialNumber is not an INTEGER".to_string(),
        ));
    }
    tbs.expect(DER_SEQUENCE, "signature AlgorithmIdentifier")?;
    tbs.expect(DER_SEQUENCE, "issuer Name")?;
    let validity = tbs.expect(DER_SEQUENCE, "validity")?;

    let mut validity = DerReader::new(validity);
    let not_before = validity.read_tlv()?;
    let not_after = validity.read_tlv()?;
    Ok((
        parse_asn1_time(not_before.0, not_before.1)?,
        parse_asn1_time(not_after.0, not_after.1)?,
    ))
}

/// Parse an ASN.1 `UTCTime` or `GeneralizedTime` value (`YYMMDDHHMMSSZ` / `YYYYMMDDHHMMSSZ`).
fn parse_asn1_time(tag: u8, value: &[u8]) -> Result<u64> {
    let text = std::str::from_utf8(value)
        .map_err(|error| Error::Storage(format!("invalid ASN.1 time encoding: {error}")))?;
    if !text.ends_with('Z') {
        return Err(Error::Storage(format!(
            "invalid ASN.1 time `{text}`: only UTC (`Z`) times are supported"
        )));
    }
    let digits = &text[..text.len() - 1];
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::Storage(format!(
            "invalid ASN.1 time `{text}`: expected digits"
        )));
    }
    let (year, rest) = match tag {
        DER_UTC_TIME => {
            if digits.len() != 12 {
                return Err(Error::Storage(format!(
                    "invalid UTCTime `{text}`: expected YYMMDDHHMMSSZ"
                )));
            }
            let yy: i64 = digits[0..2].parse().map_err(|_| invalid_time(text))?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &digits[2..])
        }
        DER_GENERALIZED_TIME => {
            if digits.len() != 14 {
                return Err(Error::Storage(format!(
                    "invalid GeneralizedTime `{text}`: expected YYYYMMDDHHMMSSZ"
                )));
            }
            let year: i64 = digits[0..4].parse().map_err(|_| invalid_time(text))?;
            (year, &digits[4..])
        }
        other => {
            return Err(Error::Storage(format!(
                "unsupported ASN.1 time tag 0x{other:02x} (expected UTCTime or GeneralizedTime)"
            )))
        }
    };
    let month: u32 = parse_time_field(&rest[0..2], text)?;
    let day: u32 = parse_time_field(&rest[2..4], text)?;
    let hour: u64 = parse_time_field(&rest[4..6], text)?;
    let minute: u64 = parse_time_field(&rest[6..8], text)?;
    let second: u64 = parse_time_field(&rest[8..10], text)?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(Error::Storage(format!(
            "invalid ASN.1 time `{text}`: component out of range"
        )));
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return Err(Error::Storage(format!(
            "invalid ASN.1 time `{text}`: before the Unix epoch"
        )));
    }
    let seconds = (days as u64)
        .checked_mul(86_400)
        .and_then(|base| base.checked_add(hour * 3_600 + minute * 60 + second))
        .ok_or_else(|| Error::Storage(format!("ASN.1 time `{text}` is out of range")))?;
    Ok(seconds)
}

fn parse_time_field<T: std::str::FromStr>(value: &str, whole: &str) -> Result<T> {
    value
        .parse()
        .map_err(|_| Error::Storage(format!("invalid ASN.1 time `{whole}`")))
}

fn invalid_time(value: &str) -> Error {
    Error::Storage(format!("invalid ASN.1 time `{value}`"))
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let shifted_month = if month > 2 { month - 3 } else { month + 9 } as i64;
    let day_of_year = (153 * shifted_month + 2) / 5 + day as i64 - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Build a certificate storage backend from Caddy storage module JSON.
pub fn from_config(config: &serde_json::Value) -> Result<Box<dyn CertificateStorage>> {
    let object = config
        .as_object()
        .ok_or_else(|| Error::Storage("storage config must be an object".to_string()))?;
    let module = object
        .get("module")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("file_system");
    match module {
        "file_system" => {
            let root = object
                .get("root")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(".caddy-rs");
            Ok(Box::new(FileStorage::new(root)))
        }
        other => Err(Error::Storage(format!(
            "storage module `{other}` is not implemented by this build"
        ))),
    }
}

/// Convenience: staleness check for a stored certificate.
pub fn stored_certificate_expiring(certificate: &StoredCertificate, within: Duration) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    certificate.not_after_unix.saturating_sub(now) <= within.as_secs()
}

/// A storage backend selected from Caddy configuration.
///
/// Caddy v2.11.7 selects storage through the top-level `storage` module object (and, per
/// automation policy, `apps.tls.automation.policies[].storage`); there is no `apps.tls.storage`
/// field in upstream Caddy. This enum is the tls-crate selection result used by the automatic
/// HTTPS provisioner and embedders.
#[derive(Debug, Clone)]
pub enum SelectedStorage {
    /// Caddy's `file_system` storage module rooted at a data directory.
    FileSystem {
        /// Data directory containing `certificates/`, `acme/`, `pki/`, ... .
        root: PathBuf,
    },
    /// In-memory caddy-rs extension (tests/ephemeral deployments only; not a Caddy module).
    Memory,
    /// S3-compatible caddy-rs extension (`caddy.storage.s3` is a Caddy plugin, not built in).
    S3(std::sync::Arc<crate::s3::S3Storage>),
}

impl SelectedStorage {
    /// Select the storage backend from a configuration.
    ///
    /// * absent configuration -> the `default_root` data directory;
    /// * `file_system` -> its `root` (environment placeholders expanded) or `default_root`;
    /// * `memory` -> caddy-rs extension, for tests/embedders only;
    /// * any other module -> located error (never silently ignored).
    pub fn from_config(
        config: &caddy_rs_core::Config,
        default_root: Option<&Path>,
    ) -> Result<Self> {
        match config.storage() {
            None => match default_root {
                Some(root) => Ok(Self::FileSystem {
                    root: root.to_path_buf(),
                }),
                None => Err(Error::Storage(
                    "no `storage` module is configured and no Caddy data directory is available"
                        .to_string(),
                )),
            },
            Some(storage) => Self::from_storage_config(storage, default_root),
        }
    }

    /// Select from one Caddy `storage` module object (`{"module":"file_system","root":"..."}`).
    pub fn from_storage_config(
        storage: &caddy_rs_core::config::StorageConfig,
        default_root: Option<&Path>,
    ) -> Result<Self> {
        let module = storage.module_name().unwrap_or("file_system");
        match module {
            "file_system" => {
                let root = match storage.root() {
                    Some(root) => resolve_storage_root(root)?,
                    None => match default_root {
                        Some(root) => root.to_path_buf(),
                        None => {
                            return Err(Error::Storage(
                                "storage module `file_system` has no `root` and no Caddy data \
                                 directory is available"
                                    .to_string(),
                            ))
                        }
                    },
                };
                Ok(Self::FileSystem { root })
            }
            // caddy-rs extension for tests/embedders; Caddy itself has no memory storage module.
            "memory" => Ok(Self::Memory),
            // caddy-rs extension: Caddy v2.11.7 ships only the file_system storage module; the
            // well-known `caddy.storage.s3` module is a community plugin.
            "s3" => {
                let settings = crate::s3::S3Settings::from_storage_config(storage, "storage")?;
                let transport = crate::acme::HyperTransport::new().map_err(|error| {
                    Error::Storage(format!("cannot construct the S3 HTTP transport: {error}"))
                })?;
                Ok(Self::S3(std::sync::Arc::new(crate::s3::S3Storage::new(
                    settings,
                    std::sync::Arc::new(transport),
                ))))
            }
            other => Err(Error::Storage(format!(
                "storage module `{other}` is not implemented by this build (T-TLS-068)"
            ))),
        }
    }

    /// The data directory for a file-system backend, if any.
    pub fn root(&self) -> Option<&Path> {
        match self {
            Self::FileSystem { root } => Some(root),
            Self::Memory | Self::S3(_) => None,
        }
    }

    /// The certificate storage backend.
    pub fn certificate_storage(&self) -> Arc<dyn CertificateStorage> {
        match self {
            Self::FileSystem { root } => Arc::new(FileStorage::new(root)),
            Self::Memory => Arc::new(MemoryStorage::new()),
            Self::S3(storage) => Arc::clone(storage) as Arc<dyn CertificateStorage>,
        }
    }

    /// The ACME account storage backend.
    ///
    /// CertMagic keeps accounts under `acme/<ca-dir>/users/...` below the same Caddy data
    /// directory; the in-memory extension mirrors that with [`crate::acme::MemoryAcmeStorage`].
    pub fn account_storage(&self) -> Arc<dyn crate::acme::AcmeStorage> {
        match self {
            Self::FileSystem { root } => Arc::new(FileStorage::new(root)),
            Self::Memory => Arc::new(crate::acme::MemoryAcmeStorage::new()),
            Self::S3(storage) => Arc::clone(storage) as Arc<dyn crate::acme::AcmeStorage>,
        }
    }
}

/// Parse a storage configuration from a JSON value.
pub fn parse_storage_config(
    value: serde_json::Value,
) -> Result<caddy_rs_core::config::StorageConfig> {
    let config: caddy_rs_core::config::StorageConfig = serde_json::from_value(value)
        .map_err(|e| Error::Storage(format!("invalid storage configuration: {e}")))?;
    Ok(config)
}

/// Expand Caddy environmental placeholders in a storage root (`{env.VAR}` or `{$VAR}`).
fn resolve_storage_root(root: &str) -> Result<PathBuf> {
    let mut output = String::with_capacity(root.len());
    let mut rest = root;
    while let Some(open) = rest.find('{') {
        output.push_str(&rest[..open]);
        rest = &rest[open..];
        if let Some(close) = rest.find('}') {
            let token = &rest[1..close];
            let name = token
                .strip_prefix("env.")
                .or_else(|| token.strip_prefix('$'));
            match name {
                Some(name) if !name.is_empty() => match std::env::var(name) {
                    Ok(value) => output.push_str(&value),
                    Err(_) => {
                        return Err(Error::Storage(format!(
                            "storage root placeholder `{{{token}}}` cannot be resolved: \
                             environment variable `{name}` is not set"
                        )))
                    }
                },
                _ => {
                    // Not an environment placeholder: Caddy leaves unrecognised placeholders for
                    // the replacer; a storage root depending on request data is invalid.
                    return Err(Error::Storage(format!(
                        "storage root `{root}` contains an unsupported placeholder `{{{token}}}`"
                    )));
                }
            }
            rest = &rest[close + 1..];
        } else {
            return Err(Error::Storage(format!(
                "storage root `{root}` contains an unterminated placeholder"
            )));
        }
    }
    output.push_str(rest);
    if output.is_empty() {
        return Err(Error::Storage("storage root is empty".to_string()));
    }
    Ok(PathBuf::from(output))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn private_key_rename_failure_preserves_old_key() {
        use std::os::unix::fs::PermissionsExt;
        let temporary = tempfile::tempdir().unwrap();
        let directory = temporary.path().join("certificates/local/preserve.example");
        std::fs::create_dir_all(&directory).unwrap();
        let key_path = directory.join("preserve.example.key");
        std::fs::write(&key_path, b"old-key").unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let storage = FileStorage::new(temporary.path()).with_private_key_rename_failure();
        let result = storage.store("local/preserve.example", &example()).await;

        assert!(result.is_err());
        assert_eq!(std::fs::read(&key_path).unwrap(), b"old-key");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn injected_private_key_chmod_failure_removes_key_and_temp() {
        let temporary = tempfile::tempdir().unwrap();
        let storage = FileStorage::new(temporary.path()).with_private_key_chmod_failure();
        let result = storage.store("local/failure.example", &example()).await;

        assert!(result.is_err());
        assert!(!temporary
            .path()
            .join("certificates/local/failure.example/failure.example.key")
            .exists());
        let directory = temporary.path().join("certificates/local/failure.example");
        assert!(
            std::fs::read_dir(directory).unwrap().all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".key.tmp")),
            "private-key temporary must be removed"
        );
    }

    fn example() -> StoredCertificate {
        StoredCertificate {
            certificate_pem: vec![
                "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----".to_string(),
            ],
            private_key_pem: "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----"
                .to_string(),
            token_key: None,
            domains: vec!["example.com".to_string()],
            not_after_unix: 4_000_000_000,
            issuer_data: None,
            metadata_extra: BTreeMap::new(),
        }
    }

    /// SEC-MEDIUM D4: `{:?}` of a stored certificate (a `tracing` field, an `unwrap()`/`expect`
    /// message, a `dbg!`, an error chain, or the derived `Debug` of `MemoryStorage`) must never
    /// print the private key.
    #[tokio::test]
    async fn debug_output_never_contains_private_key_material() {
        let mut certificate = example();
        certificate.private_key_pem =
            "-----BEGIN PRIVATE KEY-----\nTOP-SECRET-KEY-BODY\n-----END PRIVATE KEY-----\n"
                .to_string();
        let debug = format!("{certificate:?}");
        let pretty = format!("{certificate:#?}");
        for text in [&debug, &pretty] {
            assert!(!text.contains("TOP-SECRET-KEY-BODY"), "{text}");
            assert!(!text.contains("PRIVATE KEY"), "{text}");
            // The rest stays useful for diagnostics.
            assert!(text.contains("StoredCertificate"), "{text}");
            assert!(text.contains("example.com"), "{text}");
            assert!(text.contains("4000000000"), "{text}");
            assert!(text.contains("private_key_pem"), "{text}");
        }
        // The derived Debug of the in-memory backend prints its stored values.
        let storage = MemoryStorage::new();
        storage.store("k", &certificate).await.unwrap();
        let debug = format!("{storage:?}");
        assert!(!debug.contains("TOP-SECRET-KEY-BODY"), "{debug}");
        // A record without a key (token-held) is visibly distinguishable from a redacted key.
        certificate.private_key_pem = String::new();
        assert!(
            format!("{certificate:?}").contains("<empty>"),
            "{certificate:?}"
        );
    }

    const ACME_ISSUER: &str = "acme-v02.api.letsencrypt.org-directory";

    fn fixture_chain() -> Vec<String> {
        certificate_chain_pem(include_str!("../tests/fixtures/caddy-data/certificates/acme-v02.api.letsencrypt.org-directory/example.com/example.com.crt"))
            .unwrap()
    }

    fn fixture_key() -> String {
        private_key_pem(include_str!("../tests/fixtures/caddy-data/certificates/acme-v02.api.letsencrypt.org-directory/example.com/example.com.key")).unwrap()
    }

    fn fixture_certificate() -> StoredCertificate {
        StoredCertificate {
            certificate_pem: fixture_chain(),
            private_key_pem: fixture_key(),
            token_key: None,
            domains: vec!["example.com".to_string(), "www.example.com".to_string()],
            not_after_unix: 1_775_001_600, // 2026-04-01T00:00:00Z
            issuer_data: None,
            metadata_extra: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn memory_storage_round_trips() {
        let storage = MemoryStorage::new();
        storage
            .store("certs/example.com", &example())
            .await
            .unwrap();
        assert_eq!(
            storage.load("certs/example.com").await.unwrap(),
            Some(example())
        );
        assert_eq!(storage.list("certs/").await.unwrap().len(), 1);
        storage.delete("certs/example.com").await.unwrap();
        assert!(storage.load("certs/example.com").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn file_storage_writes_caddy_layout_and_round_trips() {
        let directory = tempfile::tempdir().unwrap();
        let storage = FileStorage::new(directory.path());
        let key = format!("{ACME_ISSUER}/example.com");
        let certificate = fixture_certificate();
        storage.store(&key, &certificate).await.unwrap();

        let expected_directory = directory
            .path()
            .join("certificates")
            .join(ACME_ISSUER)
            .join("example.com");
        assert!(expected_directory.join("example.com.crt").is_file());
        assert!(expected_directory.join("example.com.key").is_file());
        assert!(expected_directory.join("example.com.json").is_file());

        // Atomic writes must not leave temporary files behind.
        let mut entries = std::fs::read_dir(&expected_directory).unwrap();
        let mut names: Vec<String> = entries
            .by_ref()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec!["example.com.crt", "example.com.json", "example.com.key"]
        );

        let loaded = storage.load(&key).await.unwrap().unwrap();
        assert_eq!(loaded.domains, certificate.domains);
        assert_eq!(loaded.certificate_pem, certificate.certificate_pem);
        assert_eq!(
            loaded.private_key_pem.trim_end(),
            certificate.private_key_pem.trim_end()
        );
        assert_eq!(loaded.not_after_unix, certificate.not_after_unix);
        assert_eq!(loaded.certificate_pem.len(), 2, "leaf plus CA chain");
    }

    #[tokio::test]
    async fn file_storage_reads_existing_caddy_data_directory() {
        let directory = tempfile::tempdir().unwrap();
        // Recreate the CertMagic data directory layout in a temp dir.
        let certificate_directory = directory
            .path()
            .join("certificates")
            .join(ACME_ISSUER)
            .join("example.com");
        std::fs::create_dir_all(&certificate_directory).unwrap();
        std::fs::write(
            certificate_directory.join("example.com.crt"),
            include_str!("../tests/fixtures/caddy-data/certificates/acme-v02.api.letsencrypt.org-directory/example.com/example.com.crt"),
        )
        .unwrap();
        std::fs::write(
            certificate_directory.join("example.com.key"),
            include_str!("../tests/fixtures/caddy-data/certificates/acme-v02.api.letsencrypt.org-directory/example.com/example.com.key"),
        )
        .unwrap();
        std::fs::write(
            certificate_directory.join("example.com.json"),
            r#"{"sans":["example.com","www.example.com"]}"#,
        )
        .unwrap();

        let storage = FileStorage::new(directory.path());
        let loaded = storage
            .load(&format!("{ACME_ISSUER}/example.com"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.domains, vec!["example.com", "www.example.com"]);
        assert_eq!(loaded.not_after_unix, 1_775_001_600);
        assert!(loaded.private_key_pem.contains("PRIVATE KEY"));
    }

    #[tokio::test]
    async fn file_storage_lists_certificate_keys() {
        let directory = tempfile::tempdir().unwrap();
        let storage = FileStorage::new(directory.path());
        let certificate = fixture_certificate();
        storage
            .store(&format!("{ACME_ISSUER}/example.com"), &certificate)
            .await
            .unwrap();
        storage
            .store("local/example.net", &certificate)
            .await
            .unwrap();
        assert_eq!(
            storage.list("").await.unwrap(),
            vec![
                format!("{ACME_ISSUER}/example.com"),
                "local/example.net".to_string()
            ]
        );
        assert_eq!(
            storage.list("local/").await.unwrap(),
            vec!["local/example.net".to_string()]
        );
        assert!(storage.list("other/").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn file_storage_maps_wildcards_to_wildcard_directories() {
        let directory = tempfile::tempdir().unwrap();
        let storage = FileStorage::new(directory.path());
        let mut certificate = fixture_certificate();
        certificate.domains = vec!["*.example.net".to_string()];
        storage
            .store("local/*.example.net", &certificate)
            .await
            .unwrap();
        let stored = directory
            .path()
            .join("certificates")
            .join("local")
            .join("wildcard_.example.net")
            .join("wildcard_.example.net.crt");
        assert!(stored.is_file(), "expected `{}`", stored.display());
        assert_eq!(
            storage.list("local/").await.unwrap(),
            vec!["local/*.example.net".to_string()]
        );
        let loaded = storage.load("local/*.example.net").await.unwrap().unwrap();
        assert_eq!(loaded.domains, vec!["*.example.net"]);
    }

    #[tokio::test]
    async fn file_storage_delete_removes_every_shipped_file() {
        let directory = tempfile::tempdir().unwrap();
        let storage = FileStorage::new(directory.path());
        let key = format!("{ACME_ISSUER}/example.com");
        storage.store(&key, &fixture_certificate()).await.unwrap();
        storage.delete(&key).await.unwrap();
        assert!(storage.load(&key).await.unwrap().is_none());
        assert!(storage.list("").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn file_storage_refuses_traversal_keys() {
        let directory = tempfile::tempdir().unwrap();
        let storage = FileStorage::new(directory.path());
        for key in [
            "../escape",
            "a/../../escape",
            "/absolute/path",
            "issuer/name/extra",
            "issuer//name",
            "",
            "issuer/./name",
            "issuer/..",
            "issuer/na\\me",
        ] {
            let error = storage.store(key, &example()).await.unwrap_err();
            assert!(
                matches!(error, Error::InvalidKey(_)),
                "key `{key}` should be rejected, got {error:?}"
            );
        }
    }

    #[tokio::test]
    async fn file_storage_reports_missing_private_key() {
        let directory = tempfile::tempdir().unwrap();
        let storage = FileStorage::new(directory.path());
        let key = format!("{ACME_ISSUER}/example.com");
        storage.store(&key, &fixture_certificate()).await.unwrap();
        std::fs::remove_file(
            directory
                .path()
                .join("certificates")
                .join(ACME_ISSUER)
                .join("example.com")
                .join("example.com.key"),
        )
        .unwrap();
        let error = storage.load(&key).await.unwrap_err();
        assert!(error.to_string().contains("no private key"), "{error}");
    }

    #[test]
    fn caddy_issuer_key_matches_certmagic_directory_names() {
        assert_eq!(
            caddy_issuer_key("https://acme-v02.api.letsencrypt.org/directory"),
            "acme-v02.api.letsencrypt.org-directory"
        );
        assert_eq!(
            caddy_issuer_key("https://acme-staging-v02.api.letsencrypt.org/directory"),
            "acme-staging-v02.api.letsencrypt.org-directory"
        );
        assert_eq!(
            caddy_issuer_key("https://acme.zerossl.com/v2/DV90"),
            "acme.zerossl.com-v2-DV90"
        );
        // A port's colon becomes a hyphen, as in CertMagic's `KeyBuilder.Safe`; a colon cannot
        // appear in a Windows directory name.
        assert_eq!(
            caddy_issuer_key("http://localhost:14000/dir"),
            "localhost-14000-dir"
        );
        assert_eq!(
            caddy_issuer_key("https://127.0.0.1:14000/directory"),
            "127.0.0.1-14000-directory"
        );
        assert_eq!(caddy_issuer_key("https://[::1]:14000/dir"), "--1-14000-dir");
        // Every result is a valid issuer directory component.
        for ca in [
            "https://[::1]:14000/dir",
            "https://u:p@host:1/dir?x=1#f",
            "host\\x",
            "host/dir+x",
            "my ca",
            "https://a/..",
        ] {
            let key = caddy_issuer_key(ca);
            assert!(is_issuer_component(&key), "{ca} -> {key}");
        }
        assert_eq!(caddy_issuer_key("https://host/dir+x"), "host-dir_plus_x");
        assert_eq!(caddy_issuer_key("my ca"), "my_ca");
        // Internal issuers use the CA ID unchanged.
        assert_eq!(caddy_issuer_key("local"), "local");
        assert_eq!(caddy_issuer_key("my-ca"), "my-ca");
    }

    #[test]
    fn wildcard_storage_names_round_trip() {
        assert_eq!(
            caddy_certificate_storage_name("*.example.com"),
            "wildcard_.example.com"
        );
        assert_eq!(
            caddy_certificate_name_from_storage("wildcard_.example.com"),
            "*.example.com"
        );
        assert_eq!(
            caddy_certificate_name_from_storage("example.com"),
            "example.com"
        );
    }

    #[test]
    fn pem_splitting_keeps_chain_order() {
        let pem = include_str!("../tests/fixtures/caddy-data/certificates/acme-v02.api.letsencrypt.org-directory/example.com/example.com.crt");
        let blocks = certificate_chain_pem(pem).unwrap();
        assert_eq!(blocks.len(), 2);
        assert!(blocks[0].starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(blocks[0].ends_with("-----END CERTIFICATE-----"));
        assert!(blocks[1].starts_with("-----BEGIN CERTIFICATE-----"));
    }

    #[test]
    fn pem_parsing_rejects_malformed_documents() {
        let error = certificate_chain_pem("not pem at all").unwrap_err();
        assert!(error.to_string().contains("no PEM CERTIFICATE"));
        let error = certificate_chain_pem("-----BEGIN CERTIFICATE-----\nAA==\n").unwrap_err();
        assert!(error.to_string().contains("unterminated"));
        let error = private_key_pem("-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----")
            .unwrap_err();
        assert!(error.to_string().contains("no PEM private key"));
    }

    #[test]
    fn der_not_after_matches_certificate_validity() {
        let pem = include_str!("../tests/fixtures/caddy-data/certificates/local/wildcard_.example.net/wildcard_.example.net.crt");
        assert_eq!(
            certificate_not_after_unix(pem).unwrap(),
            1_784_073_600 // 2026-07-15T00:00:00Z
        );
    }

    #[test]
    fn asn1_times_handle_utc_century_boundary() {
        // UTCTime years 50-99 are 19xx, 00-49 are 20xx.
        assert_eq!(
            parse_asn1_time(DER_UTC_TIME, b"491231235959Z").unwrap(),
            days_from_civil(2049, 12, 31) as u64 * 86_400 + 23 * 3_600 + 59 * 60 + 59
        );
        assert_eq!(
            parse_asn1_time(DER_UTC_TIME, b"991231235959Z").unwrap(),
            days_from_civil(1999, 12, 31) as u64 * 86_400 + 23 * 3_600 + 59 * 60 + 59
        );
        // Unix timestamps cannot represent 1950 here, so the parser reports a located error.
        assert!(parse_asn1_time(DER_UTC_TIME, b"500101000000Z").is_err());
        assert_eq!(
            parse_asn1_time(DER_GENERALIZED_TIME, b"20500101000000Z").unwrap(),
            days_from_civil(2050, 1, 1) as u64 * 86_400
        );
        assert!(parse_asn1_time(DER_UTC_TIME, b"49123123595").is_err());
        assert!(parse_asn1_time(DER_UTC_TIME, b"49123123595+Z").is_err());
        assert!(parse_asn1_time(DER_INTEGER, b"49123123595Z").is_err());
    }

    #[test]
    fn days_from_civil_matches_known_dates() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 1, 1), 10_957);
        assert_eq!(days_from_civil(2026, 4, 1), 20_544);
    }

    #[tokio::test]
    async fn writes_full_certmagic_certificate_resource_and_preserves_unknown_fields() {
        let temporary = tempfile::tempdir().unwrap();
        let storage = FileStorage::new(temporary.path());
        let stored = StoredCertificate {
            certificate_pem: fixture_chain(),
            private_key_pem: fixture_key(),
            token_key: None,
            domains: vec!["example.com".to_string(), "www.example.com".to_string()],
            not_after_unix: 1_775_001_600,
            issuer_data: Some(serde_json::json!({
                "url": "https://acme.test/certificate/1",
                "ca": "https://acme.test/directory",
                "account": "https://acme.test/account/1",
                "renewal_info": {
                    "suggestedWindow": {
                        "start": "2027-01-07T22:19:39Z",
                        "end": "2027-01-09T22:19:39Z",
                        "future_window": 7
                    },
                    "explanationURL": "https://acme.test/why",
                    "_uniqueIdentifier": "JBtT3CKXUylISOQIUeqByyeDUEg.CNEAsJavqfI",
                    "_retryAfter": "2026-11-09T20:19:40.546459079-08:00",
                    "_selectedTime": "2027-01-08T21:30:28Z",
                    "future_ari": "kept"
                },
                "future_issuer": "kept"
            })),
            metadata_extra: BTreeMap::from([(
                "future_field".to_string(),
                serde_json::json!("kept"),
            )]),
        };
        let key = "acme-v02.api.letsencrypt.org-directory/example.com";
        storage.store(key, &stored).await.unwrap();
        let metadata_path = temporary
            .path()
            .join("certificates")
            .join("acme-v02.api.letsencrypt.org-directory")
            .join(caddy_certificate_storage_name("example.com"))
            .join("example.com.json");
        let metadata = std::fs::read_to_string(&metadata_path).unwrap();
        // CertMagic uses `json.MarshalIndent(cert, "", "\t")`: tab indentation, Go struct field
        // order, no trailing newline. The ACME `issuer_data` object follows acmez's
        // `acme.Certificate` order (`url`, `ca`, `account`, `renewal_info`) and `renewal_info`
        // follows `acme.RenewalInfo` order (`suggestedWindow`, `explanationURL`,
        // `_uniqueIdentifier`, `_retryAfter`, `_selectedTime`); unknown fields stay after the
        // known fields at every level.
        let expected = concat!(
            "{\n",
            "\t\"sans\": [\n\t\t\"example.com\",\n\t\t\"www.example.com\"\n\t],\n",
            "\t\"issuer_data\": {\n",
            "\t\t\"url\": \"https://acme.test/certificate/1\",\n",
            "\t\t\"ca\": \"https://acme.test/directory\",\n",
            "\t\t\"account\": \"https://acme.test/account/1\",\n",
            "\t\t\"renewal_info\": {\n",
            "\t\t\t\"suggestedWindow\": {\n",
            "\t\t\t\t\"start\": \"2027-01-07T22:19:39Z\",\n",
            "\t\t\t\t\"end\": \"2027-01-09T22:19:39Z\",\n",
            "\t\t\t\t\"future_window\": 7\n",
            "\t\t\t},\n",
            "\t\t\t\"explanationURL\": \"https://acme.test/why\",\n",
            "\t\t\t\"_uniqueIdentifier\": \"JBtT3CKXUylISOQIUeqByyeDUEg.CNEAsJavqfI\",\n",
            "\t\t\t\"_retryAfter\": \"2026-11-09T20:19:40.546459079-08:00\",\n",
            "\t\t\t\"_selectedTime\": \"2027-01-08T21:30:28Z\",\n",
            "\t\t\t\"future_ari\": \"kept\"\n",
            "\t\t},\n",
            "\t\t\"future_issuer\": \"kept\"\n",
            "\t},\n",
            "\t\"future_field\": \"kept\"\n",
            "}"
        );
        assert_eq!(metadata, expected);
        assert!(
            !metadata.ends_with('\n'),
            "CertMagic metadata has no trailing newline"
        );

        let loaded = storage
            .load(key)
            .await
            .unwrap()
            .expect("stored certificate");
        assert_eq!(loaded.issuer_data, stored.issuer_data);
        assert_eq!(loaded.metadata_extra, stored.metadata_extra);
        assert_eq!(loaded.domains, stored.domains);
        assert_eq!(loaded.not_after_unix, stored.not_after_unix);

        // Rewriting the loaded record keeps the CertMagic metadata byte-for-byte.
        storage.store(key, &loaded).await.unwrap();
        assert_eq!(std::fs::read_to_string(&metadata_path).unwrap(), expected);
    }

    #[tokio::test]
    async fn writes_null_issuer_data_for_issuers_without_metadata_like_caddy() {
        let temporary = tempfile::tempdir().unwrap();
        let storage = FileStorage::new(temporary.path());
        // The internal issuer supplies no `IssuedCertificate.Metadata`, which CertMagic marshals
        // as `null`; the pinned Caddy v2.11.9 oracle writes exactly this document for an internal
        // certificate.
        let certificate = fixture_certificate();
        storage
            .store("local/example.com", &certificate)
            .await
            .unwrap();
        let metadata_path = temporary
            .path()
            .join("certificates")
            .join("local")
            .join("example.com")
            .join("example.com.json");
        let metadata = std::fs::read_to_string(&metadata_path).unwrap();
        let expected = concat!(
            "{\n",
            "\t\"sans\": [\n\t\t\"example.com\",\n\t\t\"www.example.com\"\n\t],\n",
            "\t\"issuer_data\": null\n",
            "}"
        );
        assert_eq!(metadata, expected);
        let loaded = storage
            .load("local/example.com")
            .await
            .unwrap()
            .expect("stored certificate");
        assert_eq!(loaded.issuer_data, None);
        assert!(loaded.metadata_extra.is_empty());
    }

    #[tokio::test]
    async fn missing_certificate_metadata_loads_documented_defaults() {
        let temporary = tempfile::tempdir().unwrap();
        let directory = temporary
            .path()
            .join(CERTIFICATES_DIRECTORY)
            .join("local")
            .join("example.com");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join("example.com.crt"),
            fixture_chain().join("\n"),
        )
        .unwrap();
        std::fs::write(directory.join("example.com.key"), fixture_key()).unwrap();

        let storage = FileStorage::new(temporary.path());
        let loaded = storage
            .load("local/example.com")
            .await
            .unwrap()
            .expect("certificate without metadata loads");
        // Documented defaults: the directory name is the SAN set, there is no issuer metadata and
        // no unknown fields, and the metadata is re-created in Caddy's shape on rewrite.
        assert_eq!(loaded.domains, vec!["example.com".to_string()]);
        assert_eq!(loaded.issuer_data, None);
        assert!(loaded.metadata_extra.is_empty());
        storage.store("local/example.com", &loaded).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(directory.join("example.com.json")).unwrap(),
            "{\n\t\"sans\": [\n\t\t\"example.com\"\n\t],\n\t\"issuer_data\": null\n}"
        );
    }

    #[tokio::test]
    async fn partial_certificate_metadata_loads_documented_defaults() {
        let temporary = tempfile::tempdir().unwrap();
        let directory = temporary
            .path()
            .join(CERTIFICATES_DIRECTORY)
            .join("local")
            .join("example.com");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join("example.com.crt"),
            fixture_chain().join("\n"),
        )
        .unwrap();
        std::fs::write(directory.join("example.com.key"), fixture_key()).unwrap();

        let storage = FileStorage::new(temporary.path());
        // Sans-only (the pre-T-TLS-084 caddy-rs shape): no issuer_data key.
        std::fs::write(
            directory.join("example.com.json"),
            "{\"sans\":[\"example.com\",\"www.example.com\"]}",
        )
        .unwrap();
        let loaded = storage.load("local/example.com").await.unwrap().unwrap();
        assert_eq!(loaded.domains, vec!["example.com", "www.example.com"]);
        assert_eq!(loaded.issuer_data, None);
        assert!(loaded.metadata_extra.is_empty());

        // Issuer-data-only: the SAN set falls back to the directory name.
        std::fs::write(
            directory.join("example.com.json"),
            r#"{"issuer_data":{"url":"https://acme.test/cert/1"}}"#,
        )
        .unwrap();
        let loaded = storage.load("local/example.com").await.unwrap().unwrap();
        assert_eq!(loaded.domains, vec!["example.com".to_string()]);
        assert_eq!(
            loaded.issuer_data,
            Some(serde_json::json!({"url": "https://acme.test/cert/1"}))
        );
    }

    #[test]
    fn builds_file_storage_from_caddy_json() {
        let storage = from_config(&serde_json::json!({
            "module": "file_system",
            "root": "/tmp/certs"
        }))
        .unwrap();
        assert_eq!(storage.name(), "file_system");
        let error = match from_config(&serde_json::json!({"module": "s3"})) {
            Ok(_) => panic!("unsupported storage modules must fail"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("s3"));
    }

    #[test]
    fn selects_file_system_storage_from_config() {
        let config = caddy_rs_core::Config::from_value(serde_json::json!({
            "storage": {"module": "file_system", "root": "/srv/caddy-data"}
        }))
        .unwrap();
        let storage = SelectedStorage::from_config(&config, None).expect("configured storage");
        assert_eq!(storage.root(), Some(Path::new("/srv/caddy-data")));
        assert_eq!(storage.certificate_storage().name(), "file_system");
    }

    #[test]
    fn storage_defaults_to_the_data_directory_and_reports_a_missing_root() {
        let config = caddy_rs_core::Config::from_value(serde_json::json!({})).unwrap();
        let storage = SelectedStorage::from_config(&config, Some(Path::new("/data")))
            .expect("default data directory");
        assert_eq!(storage.root(), Some(Path::new("/data")));
        let error = SelectedStorage::from_config(&config, None)
            .expect_err("no storage and no data directory must be loud");
        assert!(error.to_string().contains("data directory"), "{error}");

        // `file_system` without `root` falls back to the data directory, but is loud when none is
        // available.
        let configured = caddy_rs_core::Config::from_value(serde_json::json!({
            "storage": {"module": "file_system"}
        }))
        .unwrap();
        assert_eq!(
            SelectedStorage::from_config(&configured, Some(Path::new("/data")))
                .unwrap()
                .root(),
            Some(Path::new("/data"))
        );
        let error = SelectedStorage::from_config(&configured, None)
            .expect_err("missing file_system root must be loud");
        assert!(error.to_string().contains("root"), "{error}");
    }

    #[test]
    fn unknown_storage_modules_are_located_errors() {
        let config = caddy_rs_core::Config::from_value(serde_json::json!({
            "storage": {"module": "redis", "address": "localhost:6379"}
        }))
        .unwrap();
        let error = SelectedStorage::from_config(&config, Some(Path::new("/data")))
            .expect_err("unknown storage module");
        assert!(error.to_string().contains("redis"), "{error}");
        assert!(error.to_string().contains("T-TLS-068"), "{error}");

        // The S3 extension is selectable from the top-level storage module; missing bucket/
        // credentials are located errors from the S3 settings parser.
        let incomplete = caddy_rs_core::Config::from_value(serde_json::json!({
            "storage": {"module": "s3", "endpoint": "https://s3.example.test"}
        }))
        .unwrap();
        let error = SelectedStorage::from_config(&incomplete, Some(Path::new("/data")))
            .expect_err("incomplete s3 settings");
        assert!(error.to_string().contains("bucket"), "{error}");
    }

    #[test]
    fn storage_root_environment_placeholders_are_expanded_and_invalid_ones_loud() {
        std::env::set_var("CADDY_RS_W16_STORAGE_ROOT", "/tmp/w16-data");
        assert_eq!(
            resolve_storage_root("{env.CADDY_RS_W16_STORAGE_ROOT}").unwrap(),
            PathBuf::from("/tmp/w16-data")
        );
        std::env::remove_var("CADDY_RS_W16_STORAGE_ROOT");
        assert!(resolve_storage_root("{env.CADDY_RS_W16_STORAGE_ROOT}").is_err());
        assert!(resolve_storage_root("{http.request.host}").is_err());
    }

    #[test]
    fn certmagic_certificate_metadata_fixture_round_trips_unchanged() {
        let directory = tempfile::tempdir().unwrap();
        let issuer_dir = directory
            .path()
            .join(CERTIFICATES_DIRECTORY)
            .join("acme.test-directory")
            .join("example.com");
        std::fs::create_dir_all(&issuer_dir).unwrap();
        std::fs::write(
            issuer_dir.join("example.com.crt"),
            include_str!("../testdata/https/example.com.pem"),
        )
        .unwrap();
        std::fs::write(
            issuer_dir.join("example.com.key"),
            include_str!("../testdata/https/example.com.key"),
        )
        .unwrap();
        // A `CertificateResource` document in exactly the shape Caddy v2.11.9/certmagic v0.25.6
        // writes (Go struct order, tab indentation, no trailing newline), plus unknown fields at
        // the top level and inside `issuer_data`/`renewal_info` to prove forward compatibility.
        let fixture = concat!(
            "{\n",
            "\t\"sans\": [\n\t\t\"example.com\"\n\t],\n",
            "\t\"issuer_data\": {\n",
            "\t\t\"url\": \"https://acme.test/cert/1\",\n",
            "\t\t\"ca\": \"https://acme.test/directory\",\n",
            "\t\t\"account\": \"https://acme.test/account/1\",\n",
            "\t\t\"renewal_info\": {\n",
            "\t\t\t\"suggestedWindow\": {\n",
            "\t\t\t\t\"start\": \"2027-01-07T22:19:39Z\",\n",
            "\t\t\t\t\"end\": \"2027-01-09T22:19:39Z\"\n",
            "\t\t\t},\n",
            "\t\t\t\"_uniqueIdentifier\": \"JBtT3CKXUylISOQIUeqByyeDUEg.CNEAsJavqfI\",\n",
            "\t\t\t\"_retryAfter\": \"2026-11-09T20:19:40.546459079-08:00\",\n",
            "\t\t\t\"_selectedTime\": \"2027-01-08T21:30:28Z\",\n",
            "\t\t\t\"future_ari\": \"kept\"\n",
            "\t\t},\n",
            "\t\t\"future_issuer\": \"kept\"\n",
            "\t},\n",
            "\t\"future_field\": \"kept\"\n",
            "}"
        );
        std::fs::write(issuer_dir.join("example.com.json"), fixture).unwrap();

        let storage = FileStorage::new(directory.path());
        let key = "acme.test-directory/example.com";
        let stored = tokio_test_block_on(CertificateStorage::load(&storage, key)).unwrap();
        let stored = stored.expect("fixture loads");
        assert_eq!(stored.domains, vec!["example.com".to_string()]);
        let issuer_data = stored.issuer_data.as_ref().expect("issuer_data preserved");
        assert_eq!(issuer_data["url"], "https://acme.test/cert/1");
        assert_eq!(issuer_data["ca"], "https://acme.test/directory");
        assert_eq!(issuer_data["account"], "https://acme.test/account/1");
        assert_eq!(
            issuer_data["renewal_info"]["suggestedWindow"],
            serde_json::json!({
                "start": "2027-01-07T22:19:39Z",
                "end": "2027-01-09T22:19:39Z"
            })
        );
        assert_eq!(
            issuer_data["renewal_info"]["_uniqueIdentifier"],
            "JBtT3CKXUylISOQIUeqByyeDUEg.CNEAsJavqfI"
        );
        assert_eq!(
            issuer_data["renewal_info"]["_retryAfter"],
            "2026-11-09T20:19:40.546459079-08:00"
        );
        assert_eq!(
            issuer_data["renewal_info"]["_selectedTime"],
            "2027-01-08T21:30:28Z"
        );
        assert_eq!(issuer_data["renewal_info"]["future_ari"], "kept");
        assert_eq!(issuer_data["future_issuer"], "kept");
        assert_eq!(stored.metadata_extra["future_field"], "kept");

        // Rewriting the untouched record reproduces Caddy's document byte-for-byte: no known or
        // unknown field is lost or reordered, and there is no trailing newline.
        tokio_test_block_on(CertificateStorage::store(&storage, key, &stored)).unwrap();
        let rewritten = std::fs::read_to_string(issuer_dir.join("example.com.json")).unwrap();
        assert_eq!(rewritten, fixture);
    }

    /// Tiny blocking executor for the storage tests (the rest of this module is async-tested).
    fn tokio_test_block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }
    #[tokio::test]
    async fn token_held_keys_are_never_written_as_pem() {
        let directory =
            std::env::temp_dir().join(format!("caddy-rs-token-held-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let storage = FileStorage::new(&directory);
        let mut stored = example();
        stored.private_key_pem = String::new();
        stored.token_key = Some(crate::certificate::TokenKeyRef::new(
            "softHSM",
            "example.com",
        ));

        let error = storage
            .store("acme.test-directory/example.com", &stored)
            .await
            .expect_err("token-held keys must never be serialised");
        assert_eq!(
            error.to_string(),
            "certificate storage error: certificate key acme.test-directory/example.com: \
             token-held keys are never written as PKCS#8 PEM (source: pkcs11 token softHSM)"
        );
        let paths = storage
            .certificate_paths("acme.test-directory/example.com")
            .expect("storage paths");
        assert!(
            !paths.private_key.exists(),
            "a token-held key must not create a key file"
        );
        assert!(
            !paths.certificate.exists(),
            "a refused token-held certificate must not be persisted"
        );

        let memory = MemoryStorage::new();
        let error = memory
            .store("acme.test-directory/example.com", &stored)
            .await
            .expect_err("memory storage refuses token-held keys too");
        assert!(error
            .to_string()
            .contains("token-held keys are never written"));

        let _ = std::fs::remove_dir_all(&directory);
    }
}
