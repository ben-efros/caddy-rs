//! TLS leaf certificate loaders (`tls.leaf_cert_loader.*`).
//!
//! Caddy v2.11.9 provides four modules to load leaf certificates for client
//! authentication verification (`tls.client_auth.verifier.leaf`):
//! - `tls.leaf_cert_loader.file` - load from file paths
//! - `tls.leaf_cert_loader.folder` - load from folders (recursive)
//! - `tls.leaf_cert_loader.pem` - load from inline PEM blocks
//! - `tls.leaf_cert_loader.storage` - load from Caddy storage module
//!
//! This module defines the trait and implementations that mirror Caddy's
//! `LeafCertificateLoader` interface.

use std::path::PathBuf;

use rustls::pki_types::CertificateDer;

use crate::{storage::SelectedStorage, Error, Result};

/// Trait for loading leaf certificates, mirroring Caddy's `LeafCertificateLoader`.
///
/// The trait is implemented by the four standard loaders. The returned certificates
/// are used by the `tls.client_auth.verifier.leaf` verifier to build an allowlist
/// of trusted leaf certificates (exact DER match).
pub trait LeafCertificateLoader: Send + Sync {
    /// Load all leaf certificates from this loader.
    fn load_leaf_certificates(&self) -> Result<Vec<CertificateDer<'static>>>;
}

/// `tls.leaf_cert_loader.file` - Load certificates from file paths.
///
/// Configuration:
/// ```json
/// {
///   "loader": "file",
///   "files": ["/path/to/cert1.pem", "/path/to/cert2.pem"]
/// }
/// ```
/// Each file may contain multiple PEM-encoded certificates.
#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
pub struct FileLoader {
    /// List of file paths to load certificates from.
    #[serde(default)]
    pub files: Vec<PathBuf>,
}

impl LeafCertificateLoader for FileLoader {
    fn load_leaf_certificates(&self) -> Result<Vec<CertificateDer<'static>>> {
        let mut certs = Vec::new();
        for path in &self.files {
            let pem = std::fs::read_to_string(path).map_err(|e| {
                Error::TlsConfig {
                    path: path.display().to_string(),
                    message: format!("cannot read leaf certificate file: {e}"),
                }
            })?;
            certs.extend(certificate_chain_from_pem(&pem)?);
        }
        Ok(certs)
    }
}

/// `tls.leaf_cert_loader.folder` - Load certificates from folders recursively.
///
/// Configuration:
/// ```json
/// {
///   "loader": "folder",
///   "folders": ["/path/to/certs"]
/// }
/// ```
/// Recursively walks each folder, loading all `.pem` files.
#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
pub struct FolderLoader {
    /// List of folder paths to recursively load certificates from.
    #[serde(default)]
    pub folders: Vec<PathBuf>,
}

impl LeafCertificateLoader for FolderLoader {
    fn load_leaf_certificates(&self) -> Result<Vec<CertificateDer<'static>>> {
        let mut certs = Vec::new();
        for folder in &self.folders {
            walk_folder_for_pem(folder, &mut certs)?;
        }
        Ok(certs)
    }
}

/// `tls.leaf_cert_loader.pem` - Load certificates from inline PEM blocks.
///
/// Configuration:
/// ```json
/// {
///   "loader": "pem",
///   "certificates": ["-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"]
/// }
/// ```
#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
pub struct PemLoader {
    /// List of PEM-encoded certificate strings.
    #[serde(default)]
    pub certificates: Vec<String>,
}

impl LeafCertificateLoader for PemLoader {
    fn load_leaf_certificates(&self) -> Result<Vec<CertificateDer<'static>>> {
        let mut certs = Vec::new();
        for (i, pem) in self.certificates.iter().enumerate() {
            certs.extend(certificate_chain_from_pem(pem).map_err(|e| {
                Error::TlsConfig {
                    path: format!("certificates[{i}]"),
                    message: format!("PEM leaf certificate loader, cert {i}: {e}"),
                }
            })?);
        }
        Ok(certs)
    }
}

/// `tls.leaf_cert_loader.storage` - Load certificates from Caddy storage.
///
/// Configuration:
/// ```json
/// {
///   "loader": "storage",
///   "certificates": ["certs/leaf1.pem", "certs/leaf2.pem"],
///   "storage": { "module": "file_system", "root": "/data/caddy" }
/// }
/// ```
/// The `storage` field is optional; if omitted, uses the default Caddy storage.
#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
pub struct StorageLoader {
    /// List of certificate keys/paths within storage.
    #[serde(default)]
    pub certificates: Vec<String>,

    /// Optional storage module configuration (raw JSON).
    #[serde(default)]
    pub storage: Option<serde_json::Value>,
}

impl LeafCertificateLoader for StorageLoader {
    fn load_leaf_certificates(&self) -> Result<Vec<CertificateDer<'static>>> {
        // Build the storage from config or use default (Memory for config-only usage)
        let storage = if let Some(storage_config) = &self.storage {
            crate::storage::SelectedStorage::from_storage_config(
                &crate::storage::parse_storage_config(storage_config.clone())?,
                None,
            )?
        } else {
            crate::storage::SelectedStorage::Memory
        };

        let cert_store = storage.certificate_storage();

        let mut certs = Vec::new();
        for path in &self.certificates {
            // Use a blocking runtime to call the async load method
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| crate::Error::Storage(format!("failed to create runtime: {e}")))?;

            let stored = rt.block_on(cert_store.load(path)).map_err(|e| {
                crate::Error::TlsConfig {
                    path: path.clone(),
                    message: format!("cannot load leaf certificate from storage: {e}"),
                }
            })?;

            let stored = stored.ok_or_else(|| crate::Error::TlsConfig {
                path: path.clone(),
                message: "certificate not found in storage".to_string(),
            })?;

            // The stored certificate has a PEM chain, leaf first
            for pem in &stored.certificate_pem {
                certs.extend(certificate_chain_from_pem(pem)?);
            }
        }
        Ok(certs)
    }
}

/// Parse PEM data and extract all CERTIFICATE blocks as DER-encoded certificates.
pub fn certificate_chain_from_pem(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let mut certs = Vec::new();
    let mut data = pem.as_bytes();

    while !data.is_empty() {
        // Find the next PEM block boundaries
        let block = find_next_pem_block(data);
        let block = match block {
            Some((block, rest)) => {
                data = rest;
                block
            }
            None => break,
        };

        // Decode this single PEM block
        let mut decoder = pem_rfc7468::Decoder::new(block)
            .map_err(|e| Error::TlsConfig {
                path: "pem".to_string(),
                message: format!("PEM decode error: {e}"),
            })?;

        let label = decoder.type_label().to_string();
        let mut buf = Vec::new();
        decoder
            .decode_to_end(&mut buf)
            .map_err(|e| Error::TlsConfig {
                path: "pem".to_string(),
                message: format!("PEM decode error: {e}"),
            })?;

        if label == "CERTIFICATE" {
            let der = CertificateDer::from(buf);
            certs.push(der);
        }
    }

    if certs.is_empty() {
        return Err(Error::TlsConfig {
            path: "pem".to_string(),
            message: "no CERTIFICATE PEM block found".to_string(),
        });
    }

    Ok(certs)
}

/// Find the next PEM block in the data, returning (block, remaining_data) or None if no block found.
fn find_next_pem_block(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let data_str = std::str::from_utf8(data).ok()?;
    // Look for BEGIN boundary
    let begin_pos = data_str.find("-----BEGIN ")?;
    // Look for END boundary after the BEGIN
    let end_marker = "-----END ";
    let end_pos = data_str[begin_pos..].find(end_marker)?;
    let end_pos = begin_pos + end_pos + end_marker.len();
    // Find the end of the END line (the closing -----)
    let rest = &data_str[end_pos..];
    let line_end = rest.find('\n').unwrap_or(rest.len());
    // Include the newline if present, otherwise stop at the end of data
    let block_end = end_pos + line_end + if line_end < rest.len() { 1 } else { 0 };

    let block = &data[..block_end];
    let rest = &data[block_end..];
    Some((block, rest))
}

/// Recursively walk a folder and load all .pem files as certificates.
fn walk_folder_for_pem(folder: &PathBuf, certs: &mut Vec<CertificateDer<'static>>) -> Result<()> {
    if !folder.exists() {
        return Err(Error::TlsConfig {
            path: folder.display().to_string(),
            message: "folder does not exist".to_string(),
        });
    }

    for entry in walkdir::WalkDir::new(folder)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        if path.is_file() {
            if let Some(ext) = path.extension() {
                if ext.to_string_lossy().to_lowercase() == "pem" {
                    let pem = std::fs::read_to_string(path).map_err(|e| {
                        Error::TlsConfig {
                            path: path.display().to_string(),
                            message: format!("cannot read leaf certificate file: {e}"),
                        }
                    })?;
                    certs.extend(certificate_chain_from_pem(&pem)?);
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIICUTCCAfugAwIBAgIBADANBgkqhkiG9w0BAQQFADBXMQswCQYDVQQGEwJDTjEL\nMAkGA1UECBMCUE4xCzAJBgNVBAcTAkNOMQswCQYDVQQKEwJPTjELMAkGA1UECxMC\nVU4xFDASBgNVBAMTC0hlcm9uZyBZYW5nMB4XDTA1MDcxNTIxMTk0N1oXDTA1MDgx\nNDIxMTk0N1owVzELMAkGA1UEBhMCQ04xCzAJBgNVBAgTAlBOMQswCQYDVQQHEwJD\nTjELMAkGA1UEChMCT04xCzAJBgNVBAsTAlVOMRQwEgYDVQQDEwtIZXJvbmcgWWFu\nZzBcMA0GCSqGSIb3DQEBAQUAA0sAMEgCQQCp5hnG7ogBhtlynpOS21cBewKE/B7j\nV14qeyslnr26xZUsSVko36ZnhiaO/zbMOoRcKK9vEcgMtcLFuQTWDl3RAgMBAAGj\ngbEwga4wHQYDVR0OBBYEFFXI70krXeQDxZgbaCQoR4jUDncEMH8GA1UdIwR4MHaA\nFFXI70krXeQDxZgbaCQoR4jUDncEoVukWTBXMQswCQYDVQQGEwJDTjELMAkGA1UE\nCBMCUE4xCzAJBgNVBAcTAkNOMQswCQYDVQQKEwJPTjELMAkGA1UECxMCVU4xFDAS\nBgNVBAMTC0hlcm9uZyBZYW5nggEAMAwGA1UdEwQFMAMBAf8wDQYJKoZIhvcNAQEE\nBQADQQA/ugzBrjjK9jcWnDVfGHlk3icNRq0oV7Ri32z/+HQX67aRfgZu7KWdI+Ju\nWm7DCfrPNGVwFWUQOmsPue9rZBgO\n-----END CERTIFICATE-----";

    #[test]
    fn file_loader_works() {
        let mut tmp = NamedTempFile::new().unwrap();
        write!(tmp, "{}", TEST_CERT_PEM).unwrap();
        let path = tmp.path().to_path_buf();

        let loader = FileLoader { files: vec![path] };
        let certs = loader.load_leaf_certificates().unwrap();
        assert!(!certs.is_empty());
    }

    #[test]
    fn folder_loader_works() {
        let tmpdir = tempfile::tempdir().unwrap();
        let cert_file = tmpdir.path().join("cert.pem");
        std::fs::write(&cert_file, TEST_CERT_PEM).unwrap();

        let loader = FolderLoader {
            folders: vec![tmpdir.path().to_path_buf()],
        };
        let certs = loader.load_leaf_certificates().unwrap();
        assert!(!certs.is_empty());
    }

    #[test]
    fn pem_loader_works() {
        let loader = PemLoader {
            certificates: vec![TEST_CERT_PEM.to_string()],
        };
        let certs = loader.load_leaf_certificates().unwrap();
        assert!(!certs.is_empty());
    }

    #[test]
    fn certificate_chain_from_pem_multiple() {
        let pem = format!("{}\n\n{}", TEST_CERT_PEM, TEST_CERT_PEM);
        let certs = certificate_chain_from_pem(&pem).unwrap();
        assert_eq!(certs.len(), 2);
    }

    #[test]
    fn certificate_chain_from_pem_rejects_garbage() {
        let error = certificate_chain_from_pem("not a certificate").unwrap_err();
        assert!(
            error.to_string().contains("no CERTIFICATE PEM block found"),
            "{error}"
        );
    }

    #[test]
    fn storage_loader_loads_from_file_system_storage() {
        use crate::storage::{
            parse_storage_config, CertificateStorage, SelectedStorage, StoredCertificate,
        };

        const CLIENT_KEY: &str = include_str!("../testdata/client-auth/client.key");

        let dir = tempfile::tempdir().unwrap();
        let storage_config =
            serde_json::json!({"module": "file_system", "root": dir.path().to_string_lossy()});
        let storage = SelectedStorage::from_storage_config(
            &parse_storage_config(storage_config.clone()).expect("storage config parses"),
            None,
        )
        .expect("file_system storage builds");
        let cert_store = storage.certificate_storage();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime
            .block_on(cert_store.store(
                "certs/leaf",
                &StoredCertificate {
                    certificate_pem: vec![TEST_CERT_PEM.to_string()],
                    private_key_pem: CLIENT_KEY.to_string(),
                    token_key: None,
                    domains: vec!["leaf.example".to_string()],
                    not_after_unix: 2_000_000_000,
                    issuer_data: None,
                    metadata_extra: Default::default(),
                },
            ))
            .expect("certificate stores");

        let loader = StorageLoader {
            certificates: vec!["certs/leaf".to_string()],
            storage: Some(storage_config),
        };
        let certs = loader
            .load_leaf_certificates()
            .expect("storage loader loads the stored certificate");
        assert!(!certs.is_empty());
    }

    #[test]
    fn storage_loader_without_storage_reports_a_missing_key() {
        // No `storage` config means the in-memory default store, which is empty; the miss must
        // be a located error naming the key, not a silent empty pool.
        let loader = StorageLoader {
            certificates: vec!["certs/missing".to_string()],
            storage: None,
        };
        let error = loader.load_leaf_certificates().unwrap_err();
        assert!(
            error.to_string().contains("certificate not found in storage"),
            "{error}"
        );
    }
}