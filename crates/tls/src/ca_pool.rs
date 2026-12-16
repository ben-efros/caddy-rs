//! CA pool sources (`tls.ca_pool.source.*`) for client-authentication trust pools (T-TLS-079).
//!
//! The pool loader and its external-material context, extracted from `client_auth.rs`
//! (T-IMPL-TLS-CA-POOLS) into the CA-pool module home named by the task row. `client_auth`
//! re-exports [`CaPoolContext`] and [`load_ca_pool_source`] so existing `crate::client_auth::*`
//! paths keep resolving.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use rustls::pki_types::CertificateDer;

use crate::Error;

/// External material needed to load a configured CA pool source.
///
/// Caddy's pool source modules are provisioned with the running app context; caddy-rs keeps the
/// loading logic in this module (per the T-TLS-079 scope) and takes the available context
/// explicitly so the `tls_server` connection-policy parser can delegate to it without owning the
/// PKI/storage/http plumbing:
///
/// * `pki_authorities`: configured `apps.pki` CA id → authority directory (the directory holding
///   `root.crt`/`intermediate.crt`, caddy-rs's data-directory layout).
/// * `implicit_authority_root`: data-directory root for Caddy's implicit default `local` CA; when
///   set, `pki_root`/`pki_intermediate` sources naming `local` provision it on first use instead
///   of reporting it as unconfigured.
/// * `storage_root`: root of the configured `file_system` storage (Caddy's default storage), used
///   to resolve `storage.pem_keys`.
/// * `system_roots`: platform roots override for tests/embedders; `None` loads the real platform
///   bundle via the ACME transport's bundle discovery.
/// * `http_timeout`: timeout for each `http` source URL.
#[derive(Debug, Clone, Default)]
pub struct CaPoolContext {
    /// Configured `apps.pki` CA id → authority directory (`pki/authorities/<id>`).
    pub pki_authorities: BTreeMap<String, PathBuf>,
    /// Data-directory root used to provision Caddy's implicit default `local` PKI authority.
    ///
    /// Caddy's PKI app provisions `local` on demand (`ProvisionDefaultCA`/`GetCA`) under
    /// `<data-dir>/pki/authorities/local`, including during `caddy validate`. The runtime sets
    /// this when the configuration does not explicitly declare a `local` authority, so a
    /// `pki_root`/`pki_intermediate` source naming `local` loads (and, on first use, generates)
    /// the material at the same location. `None` keeps the strict "not configured in apps.pki"
    /// error.
    pub implicit_authority_root: Option<PathBuf>,
    /// Root directory of the `file_system` storage backend used for `storage` pool sources.
    pub storage_root: Option<PathBuf>,
    /// Platform roots override; `None` loads the host CA bundle.
    pub system_roots: Option<Vec<CertificateDer<'static>>>,
    /// Per-URL timeout for `http` pool sources.
    pub http_timeout: Duration,
}

impl CaPoolContext {
    /// Default HTTP timeout (10s), matching Caddy's HTTP client timeout.
    pub fn new() -> Self {
        Self {
            http_timeout: Duration::from_secs(10),
            ..Self::default()
        }
    }
}

/// `<data-dir>/pki/authorities/local`, the directory Caddy's PKI app uses for the implicit
/// default `local` authority.
fn default_local_authority_directory(root: &std::path::Path) -> PathBuf {
    root.join("pki")
        .join("authorities")
        .join(crate::internal_ca::DEFAULT_CA_ID)
}

/// Provision — generate on first use, otherwise reuse — Caddy's implicit default `local` CA.
///
/// Caddy's PKI app does this lazily in `ProvisionDefaultCA`/`GetCA`, including during
/// `caddy validate`. The loader here is synchronous, so the async issuer runs on a dedicated
/// current-thread runtime; that also works when the caller is already inside a Tokio runtime.
/// [`InternalIssuer::load_ca`](crate::internal_ca::InternalIssuer::load_ca) loads existing
/// `root.crt`/`intermediate.crt` material instead of replacing it.
fn provision_default_local_authority(root: &std::path::Path, path: &str) -> Result<(), Error> {
    let directory = default_local_authority_directory(root);
    let data_directory = root.to_path_buf();
    let joined = std::thread::Builder::new()
        .name("caddy-rs-default-ca".to_string())
        .spawn(move || -> Result<(), String> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| error.to_string())?;
            runtime
                .block_on(
                    crate::internal_ca::InternalIssuer::from_data_directory(data_directory)
                        .with_name(crate::internal_ca::DEFAULT_CA_ID)
                        .load_ca(),
                )
                .map(|_| ())
                .map_err(|error| error.to_string())
        })
        .map_err(|error| Error::TlsConfig {
            path: path.to_string(),
            message: format!(
                "provisioning the implicit default PKI authority `local` under `{}`: {error}",
                directory.display()
            ),
        })?;
    joined
        .join()
        .map_err(|_| Error::TlsConfig {
            path: path.to_string(),
            message: format!(
                "provisioning the implicit default PKI authority `local` under `{}` failed",
                directory.display()
            ),
        })?
        .map_err(|error| Error::TlsConfig {
            path: path.to_string(),
            message: format!(
                "provisioning the implicit default PKI authority `local` under `{}`: {error}",
                directory.display()
            ),
        })
}

/// Load one `tls.ca_pool.source.*` provider value (Caddy `modules/caddytls/capools.go`).
///
/// Supports `inline`, `file`, `system`, `pki_root`, `pki_intermediate`, `storage` (file_system
/// storage), `http` (`http://` endpoints; https needs an HTTP client hook) and `combined`.
/// Unknown providers and missing material are located errors; nothing silently falls back.
pub fn load_ca_pool_source(
    value: &serde_json::Value,
    path: &str,
    context: &CaPoolContext,
) -> Result<Vec<CertificateDer<'static>>, Error> {
    let object = value.as_object().ok_or_else(|| Error::TlsConfig {
        path: path.to_string(),
        message: "CA pool source must be an object".to_string(),
    })?;
    let provider = object
        .get("provider")
        .or_else(|| object.get("module"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| Error::TlsConfig {
            path: path.to_string(),
            message: "CA pool source must name a `provider`".to_string(),
        })?;
    let provider = provider
        .strip_prefix("tls.ca_pool.source.")
        .unwrap_or(provider);
    let field_path = |name: &str| format!("{path}.{name}");
    let strings = |field: &str| -> Result<Vec<String>, Error> {
        match object.get(field) {
            None => Ok(Vec::new()),
            Some(serde_json::Value::Array(items)) => {
                let mut values = Vec::with_capacity(items.len());
                for (index, item) in items.iter().enumerate() {
                    let value = item.as_str().ok_or_else(|| Error::TlsConfig {
                        path: format!("{}.{field}[{index}]", path),
                        message: "must be a string".to_string(),
                    })?;
                    values.push(value.to_string());
                }
                Ok(values)
            }
            Some(serde_json::Value::String(value)) => Ok(vec![value.clone()]),
            Some(_) => Err(Error::TlsConfig {
                path: field_path(field),
                message: "must be an array of strings".to_string(),
            }),
        }
    };
    match provider {
        "inline" => {
            let mut certificates = Vec::new();
            for key in ["trusted_ca_certs", "trusted_ca_pool"] {
                if let Some(values) = object.get(key) {
                    certificates.extend(parse_base64_der_certificates(
                        values,
                        &field_path(key),
                    )?);
                }
            }
            if certificates.is_empty() {
                return Err(Error::TlsConfig {
                    path: path.to_string(),
                    message: "inline CA pool source requires `trusted_ca_certs`".to_string(),
                });
            }
            Ok(certificates)
        }
        "file" => {
            let mut paths = Vec::new();
            for key in [
                "pem_files",
                "trusted_ca_pem_files",
                "trusted_ca_certs_pem_files",
            ] {
                let values = strings(key)?;
                if !values.is_empty() {
                    paths.extend(values);
                }
            }
            if paths.is_empty() {
                return Err(Error::TlsConfig {
                    path: path.to_string(),
                    message: "file CA pool source requires `pem_files`".to_string(),
                });
            }
            let mut certificates = Vec::new();
            for file in paths {
                let pem = std::fs::read_to_string(&file).map_err(|error| Error::TlsConfig {
                    path: path.to_string(),
                    message: format!("reading CA pool PEM file `{file}`: {error}"),
                })?;
                certificates.extend(crate::tls_server::certificates_from_pem(&pem).map_err(
                    |error| Error::TlsConfig {
                        path: path.to_string(),
                        message: format!("parsing CA pool PEM file `{file}`: {error}"),
                    },
                )?);
            }
            Ok(certificates)
        }
        "system" => match &context.system_roots {
            Some(roots) if !roots.is_empty() => Ok(roots.clone()),
            Some(_) => Err(Error::TlsConfig {
                path: path.to_string(),
                message: "system CA pool has no roots".to_string(),
            }),
            None => crate::acme::transport::load_system_root_certificates().map_err(|error| {
                Error::TlsConfig {
                    path: path.to_string(),
                    message: format!("loading system CA pool: {error}"),
                }
            }),
        },
        "pki_root" | "pki_intermediate" => {
            let authorities = strings("authority")?;
            if authorities.is_empty() {
                return Err(Error::TlsConfig {
                    path: path.to_string(),
                    message: format!("{provider} CA pool source requires `authority`"),
                });
            }
            let file = if provider == "pki_root" {
                "root.crt"
            } else {
                "intermediate.crt"
            };
            let mut certificates = Vec::new();
            for authority in authorities {
                let directory = match context.pki_authorities.get(&authority) {
                    Some(directory) => directory.clone(),
                    // Caddy's `GetCA` provisions the default `local` authority on demand when the
                    // configuration did not declare it. Generate/persist it under the data
                    // directory before reading, so a first `validate` succeeds exactly like
                    // Caddy and later calls reuse the same material.
                    None if authority == crate::internal_ca::DEFAULT_CA_ID => {
                        let root = context.implicit_authority_root.as_ref().ok_or_else(|| {
                            Error::TlsConfig {
                                path: field_path("authority"),
                                message: format!(
                                    "PKI authority `{authority}` is not configured in apps.pki"
                                ),
                            }
                        })?;
                        let directory = default_local_authority_directory(root);
                        // Reuse existing certificates as-is: a trust-anchor loader does not need
                        // the CA signing keys, and a data directory provisioned by real Caddy
                        // stores them in a PEM encoding this crate does not parse for a pool.
                        if !directory.join(file).is_file() {
                            provision_default_local_authority(root, path)?;
                        }
                        directory
                    }
                    None => {
                        return Err(Error::TlsConfig {
                            path: field_path("authority"),
                            message: format!(
                                "PKI authority `{authority}` is not configured in apps.pki"
                            ),
                        })
                    }
                };
                let pem_path = directory.join(file);
                let pem = std::fs::read_to_string(&pem_path).map_err(|error| {
                    Error::TlsConfig {
                        path: path.to_string(),
                        message: format!(
                            "reading {provider} certificate for authority `{authority}` from `{}`: {error}",
                            pem_path.display()
                        ),
                    }
                })?;
                certificates.extend(crate::tls_server::certificates_from_pem(&pem).map_err(
                    |error| Error::TlsConfig {
                        path: path.to_string(),
                        message: format!(
                            "parsing {provider} certificate for authority `{authority}`: {error}"
                        ),
                    },
                )?);
            }
            Ok(certificates)
        }
        "storage" => {
            let keys = strings("pem_keys")?;
            if keys.is_empty() {
                return Err(Error::TlsConfig {
                    path: path.to_string(),
                    message: "storage CA pool source requires `pem_keys`".to_string(),
                });
            }
            let root = context.storage_root.as_ref().ok_or_else(|| Error::Unsupported {
                path: path.to_string(),
                feature: "storage CA pool source without a configured file_system storage root"
                    .to_string(),
                tracking_id: "T-TLS-079",
            })?;
            let mut certificates = Vec::new();
            for key in keys {
                let file = root.join(&key);
                let pem = std::fs::read_to_string(&file).map_err(|error| Error::TlsConfig {
                    path: field_path("pem_keys"),
                    message: format!("reading storage PEM key `{key}` from `{}`: {error}", file.display()),
                })?;
                certificates.extend(crate::tls_server::certificates_from_pem(&pem).map_err(
                    |error| Error::TlsConfig {
                        path: field_path("pem_keys"),
                        message: format!("parsing storage PEM key `{key}`: {error}"),
                    },
                )?);
            }
            Ok(certificates)
        }
        "http" => {
            let endpoints = strings("endpoints")?;
            if endpoints.is_empty() {
                return Err(Error::TlsConfig {
                    path: path.to_string(),
                    message: "http CA pool source requires `endpoints`".to_string(),
                });
            }
            let mut certificates = Vec::new();
            for endpoint in endpoints {
                if !endpoint.starts_with("http://") {
                    return Err(Error::Unsupported {
                        path: field_path("endpoints"),
                        feature: format!(
                            "https CA pool endpoint `{endpoint}` (an HTTP client hook is needed; only http:// endpoints are loaded in-process)"
                        ),
                        tracking_id: "T-TLS-079",
                    });
                }
                let body = http_get(&endpoint, context.http_timeout)?;
                certificates.extend(crate::tls_server::certificates_from_pem(&body).map_err(
                    |error| Error::TlsConfig {
                        path: field_path("endpoints"),
                        message: format!("parsing CA pool PEM from `{endpoint}`: {error}"),
                    },
                )?);
            }
            Ok(certificates)
        }
        "combined" => {
            let sources = object
                .get("sources")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| Error::TlsConfig {
                    path: path.to_string(),
                    message: "combined CA pool source requires a non-empty `sources` array"
                        .to_string(),
                })?;
            if sources.is_empty() {
                return Err(Error::TlsConfig {
                    path: path.to_string(),
                    message: "no sources specified for combined CA pool".to_string(),
                });
            }
            let mut certificates = Vec::new();
            for (index, source) in sources.iter().enumerate() {
                let source_path = format!("{}.sources[{index}]", path);
                // Caddy's SystemCAPool does not implement CertificateProvider, so it cannot be a
                // `combined` source; reject it with a located error instead of silently merging.
                if source
                    .get("provider")
                    .or_else(|| source.get("module"))
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|provider| provider.trim_end_matches('.').ends_with("system")) {
                    return Err(Error::Unsupported {
                        path: source_path,
                        feature: "system CA pool source inside `combined` (Caddy's SystemCAPool cannot provide its certificate list)"
                            .to_string(),
                        tracking_id: "T-TLS-079",
                    });
                }
                certificates.extend(load_ca_pool_source(source, &source_path, context)?);
            }
            Ok(certificates)
        }
        other => Err(Error::Unsupported {
            path: path.to_string(),
            feature: format!(
                "client authentication CA pool provider `{other}` (supported: inline, file, system, pki_root, pki_intermediate, storage, http, combined)"
            ),
            tracking_id: "T-TLS-079",
        }),
    }
}

fn parse_base64_der_certificates(
    value: &serde_json::Value,
    path: &str,
) -> Result<Vec<CertificateDer<'static>>, Error> {
    use base64::Engine as _;
    let values: Vec<&serde_json::Value> = match value {
        serde_json::Value::Array(items) => items.iter().collect(),
        serde_json::Value::String(_) => vec![value],
        _ => {
            return Err(Error::TlsConfig {
                path: path.to_string(),
                message: "must be an array of base64 DER certificates".to_string(),
            })
        }
    };
    let mut certificates = Vec::with_capacity(values.len());
    for (index, item) in values.iter().enumerate() {
        let encoded = item.as_str().ok_or_else(|| Error::TlsConfig {
            path: format!("{path}[{index}]"),
            message: "certificate must be a base64 DER string".to_string(),
        })?;
        let der = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|error| Error::TlsConfig {
                path: format!("{path}[{index}]"),
                message: format!("invalid base64 DER certificate: {error}"),
            })?;
        if der.is_empty() {
            return Err(Error::TlsConfig {
                path: format!("{path}[{index}]"),
                message: "certificate is empty".to_string(),
            });
        }
        certificates.push(CertificateDer::from(der));
    }
    Ok(certificates)
}

/// Minimal blocking `http://` GET used for `tls.ca_pool.source.http` (Caddy supports https too;
/// caddy-rs reports the HTTP-client hook for those rather than silently skipping them).
fn http_get(url: &str, timeout: Duration) -> Result<String, Error> {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| Error::TlsConfig {
            path: "tls.ca_pool.source.http.endpoints".to_string(),
            message: format!("unsupported CA pool URL `{url}`"),
        })?;
    let (authority, target) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/".to_string()),
    };
    let mut stream = TcpStream::connect(authority).map_err(|error| Error::TlsConfig {
        path: "tls.ca_pool.source.http.endpoints".to_string(),
        message: format!("connecting to CA pool URL `{url}`: {error}"),
    })?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|error| Error::TlsConfig {
            path: "tls.ca_pool.source.http.endpoints".to_string(),
            message: format!("setting timeout for CA pool URL `{url}`: {error}"),
        })?;
    let request =
        format!("GET {target} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|error| Error::TlsConfig {
            path: "tls.ca_pool.source.http.endpoints".to_string(),
            message: format!("requesting CA pool URL `{url}`: {error}"),
        })?;
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .map_err(|error| Error::TlsConfig {
            path: "tls.ca_pool.source.http.endpoints".to_string(),
            message: format!("reading CA pool URL `{url}`: {error}"),
        })?;
    let text = String::from_utf8_lossy(&response);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| Error::TlsConfig {
            path: "tls.ca_pool.source.http.endpoints".to_string(),
            message: format!("malformed HTTP response from CA pool URL `{url}`"),
        })?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    if status != 200 {
        return Err(Error::TlsConfig {
            path: "tls.ca_pool.source.http.endpoints".to_string(),
            message: format!("CA pool URL `{url}` returned HTTP {status}"),
        });
    }
    Ok(body.to_string())
}

#[cfg(test)]
mod ca_pool_tests {
    use super::*;
    use base64::Engine as _;
    use serde_json::json;
    use std::io::{Read, Write};

    const CERT: &str = include_str!("../testdata/https/example.com.pem");
    const OTHER: &str = include_str!("../testdata/https/other.example.pem");

    fn certs(pem: &str) -> Vec<CertificateDer<'static>> {
        crate::tls_server::certificates_from_pem(pem).expect("fixture parses")
    }

    fn default_context() -> CaPoolContext {
        CaPoolContext::new()
    }

    #[test]
    fn loads_inline_and_file_sources() {
        let inline = json!({"provider": "inline", "trusted_ca_certs": [base64::engine::general_purpose::STANDARD.encode(certs(CERT)[0].as_ref())]});
        assert_eq!(
            load_ca_pool_source(&inline, "ca", &default_context())
                .unwrap()
                .len(),
            1
        );

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ca.pem");
        std::fs::write(&file, CERT).unwrap();
        let file_source = json!({"provider": "file", "pem_files": [file]});
        assert_eq!(
            load_ca_pool_source(&file_source, "ca", &default_context())
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn loads_system_roots_from_injected_or_platform_bundle() {
        let mut context = default_context();
        context.system_roots = Some(certs(CERT));
        assert_eq!(
            load_ca_pool_source(&json!({"provider": "system"}), "ca", &context)
                .unwrap()
                .len(),
            1
        );
        // The real platform bundle is used when no override is supplied; it must either load
        // roots or produce a located error, never silently return an empty pool.
        match load_ca_pool_source(&json!({"provider": "system"}), "ca", &default_context()) {
            Ok(roots) => assert!(!roots.is_empty()),
            Err(Error::TlsConfig { .. }) => {}
            Err(other) => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn loads_pki_root_and_intermediate_from_authority_directories() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("local");
        std::fs::create_dir_all(&local).unwrap();
        std::fs::write(local.join("root.crt"), CERT).unwrap();
        std::fs::write(local.join("intermediate.crt"), OTHER).unwrap();
        let mut context = default_context();
        context.pki_authorities.insert("local".to_string(), local);

        let root = load_ca_pool_source(
            &json!({"provider": "pki_root", "authority": ["local"]}),
            "ca",
            &context,
        )
        .unwrap();
        assert_eq!(root, certs(CERT));
        let intermediate = load_ca_pool_source(
            &json!({"provider": "pki_intermediate", "authority": ["local"]}),
            "ca",
            &context,
        )
        .unwrap();
        assert_eq!(intermediate, certs(OTHER));

        let missing = load_ca_pool_source(
            &json!({"provider": "pki_root", "authority": ["nope"]}),
            "ca",
            &context,
        )
        .unwrap_err();
        assert!(
            missing.to_string().contains("not configured in apps.pki"),
            "{missing}"
        );
    }

    #[test]
    fn provisions_the_implicit_local_authority_once_and_reuses_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut context = default_context();
        context.implicit_authority_root = Some(dir.path().to_path_buf());
        let root_source = json!({"provider": "pki_root", "authority": ["local"]});
        let intermediate_source = json!({"provider": "pki_intermediate", "authority": ["local"]});

        let root = load_ca_pool_source(&root_source, "ca", &context).unwrap();
        assert_eq!(root.len(), 1, "the generated root loads as a trust anchor");
        let intermediate = load_ca_pool_source(&intermediate_source, "ca", &context).unwrap();
        assert_eq!(intermediate.len(), 1);

        let authority = dir.path().join("pki").join("authorities").join("local");
        for file in [
            "root.crt",
            "root.key",
            "intermediate.crt",
            "intermediate.key",
        ] {
            assert!(
                authority.join(file).is_file(),
                "expected Caddy's `{}` layout at `{}`",
                file,
                authority.display()
            );
        }
        let root_pem = std::fs::read_to_string(authority.join("root.crt")).unwrap();
        let intermediate_pem = std::fs::read_to_string(authority.join("intermediate.crt")).unwrap();

        // A second load must reuse the persisted material, not regenerate it.
        assert_eq!(
            load_ca_pool_source(&root_source, "ca", &context).unwrap(),
            root
        );
        assert_eq!(
            std::fs::read_to_string(authority.join("root.crt")).unwrap(),
            root_pem
        );
        assert_eq!(
            std::fs::read_to_string(authority.join("intermediate.crt")).unwrap(),
            intermediate_pem
        );
    }

    #[test]
    fn implicit_local_without_a_data_root_stays_a_located_error() {
        let error = load_ca_pool_source(
            &json!({"provider": "pki_root", "authority": ["local"]}),
            "ca",
            &default_context(),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("not configured in apps.pki"),
            "{error}"
        );
    }

    #[test]
    fn explicitly_configured_local_authority_is_never_generated() {
        // An `apps.pki.certificate_authorities.local` entry is resolved from its configured
        // location; only the implicit default is provisioned on demand.
        let explicit = tempfile::tempdir().unwrap();
        let implicit = tempfile::tempdir().unwrap();
        let mut context = default_context();
        context
            .pki_authorities
            .insert("local".to_string(), explicit.path().to_path_buf());
        context.implicit_authority_root = Some(implicit.path().to_path_buf());

        let error = load_ca_pool_source(
            &json!({"provider": "pki_root", "authority": ["local"]}),
            "ca",
            &context,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("root.crt"),
            "explicit authorities keep the loud missing-material error: {error}"
        );
        assert!(
            !implicit.path().join("pki").exists(),
            "the implicit root must not be touched for an explicitly configured authority"
        );
    }

    #[test]
    fn reuses_certificates_from_a_real_caddy_data_directory_without_its_keys() {
        // The oracle runs real Caddy first against the same data directory. Caddy writes its CA
        // keys as `EC PRIVATE KEY` (SEC1); a trust-anchor pool only needs the certificates, so
        // pre-existing `root.crt`/`intermediate.crt` must be reused without touching the keys.
        let dir = tempfile::tempdir().unwrap();
        let authority = dir.path().join("pki").join("authorities").join("local");
        std::fs::create_dir_all(&authority).unwrap();
        std::fs::write(authority.join("root.crt"), CERT).unwrap();
        std::fs::write(authority.join("intermediate.crt"), OTHER).unwrap();
        let mut context = default_context();
        context.implicit_authority_root = Some(dir.path().to_path_buf());

        let root = load_ca_pool_source(
            &json!({"provider": "pki_root", "authority": ["local"]}),
            "ca",
            &context,
        )
        .unwrap();
        assert_eq!(root, certs(CERT));
        let intermediate = load_ca_pool_source(
            &json!({"provider": "pki_intermediate", "authority": ["local"]}),
            "ca",
            &context,
        )
        .unwrap();
        assert_eq!(intermediate, certs(OTHER));
        assert!(
            !authority.join("root.key").exists() && !authority.join("intermediate.key").exists(),
            "pre-existing certificates must not trigger key loading or generation"
        );
    }

    #[test]
    fn loads_storage_backed_and_combined_sources_and_rejects_system_in_combined() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ca.pem"), CERT).unwrap();
        let mut context = default_context();
        context.storage_root = Some(dir.path().to_path_buf());
        let storage = json!({"provider": "storage", "pem_keys": ["ca.pem"]});
        assert_eq!(
            load_ca_pool_source(&storage, "ca", &context).unwrap().len(),
            1
        );

        let inline = json!({"provider": "inline", "trusted_ca_certs": [base64::engine::general_purpose::STANDARD.encode(certs(OTHER)[0].as_ref())]});
        let combined = json!({"provider": "combined", "sources": [inline, storage]});
        assert_eq!(
            load_ca_pool_source(&combined, "ca", &context)
                .unwrap()
                .len(),
            2
        );

        let system_combined =
            json!({"provider": "combined", "sources": [{"provider": "system"}, inline]});
        let error = load_ca_pool_source(&system_combined, "ca", &context).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cannot provide its certificate list"),
            "{error}"
        );

        let missing_key = load_ca_pool_source(
            &json!({"provider": "storage", "pem_keys": ["missing.pem"]}),
            "ca",
            &context,
        )
        .unwrap_err();
        assert!(
            missing_key.to_string().contains("missing.pem"),
            "{missing_key}"
        );
    }

    #[test]
    fn loads_http_backed_pem_and_rejects_https_and_unknown_providers() {
        // Local plain-HTTP test server (one request, direct PEM response).
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer);
            let body = CERT.as_bytes();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.write_all(body).unwrap();
        });
        let source = json!({"provider": "http", "endpoints": [format!("http://{address}/ca.pem")]});
        assert_eq!(
            load_ca_pool_source(&source, "ca", &default_context())
                .unwrap()
                .len(),
            1
        );
        server.join().unwrap();

        let https = json!({"provider": "http", "endpoints": ["https://example.com/ca.pem"]});
        let error = load_ca_pool_source(&https, "ca", &default_context()).unwrap_err();
        assert!(error.to_string().contains("HTTP client hook"), "{error}");

        let unknown = json!({"provider": "vault"});
        let error = load_ca_pool_source(&unknown, "ca", &default_context()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("supported: inline, file, system"),
            "{error}"
        );
        assert!(error.to_string().contains("T-TLS-079"), "{error}");
    }

    #[test]
    fn combined_sources_concatenate_without_dedup_like_the_oracle() {
        // Oracle `CombinedCAPool.Provision` (capools.go :849+) adds every source certificate to
        // one `x509.CertPool` — where duplicates collapse inside the pool — and appends all of
        // them to `allCerts` unconditionally. caddy-rs mirrors that by concatenating the
        // per-source certificate lists; the rustls root store does the dedup at verification
        // time, so a repeated CA must appear once per source here.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ca.pem"), CERT).unwrap();
        let mut context = default_context();
        context.storage_root = Some(dir.path().to_path_buf());

        let storage = json!({"provider": "storage", "pem_keys": ["ca.pem"]});
        let inline = json!({"provider": "inline", "trusted_ca_certs": [base64::engine::general_purpose::STANDARD.encode(certs(CERT)[0].as_ref())]});
        let file = json!({"provider": "file", "pem_files": [dir.path().join("ca.pem")]});
        let combined = json!({"provider": "combined", "sources": [storage, inline, file]});

        let merged = load_ca_pool_source(&combined, "ca", &context).unwrap();
        let one = certs(CERT);
        assert_eq!(
            merged,
            vec![one[0].clone(), one[0].clone(), one[0].clone()],
            "every source contributes its certificates, duplicates included"
        );

        // A combined source with an empty `sources` array is the oracle's "no sources specified"
        // error, located at the combined source itself.
        let empty = json!({"provider": "combined", "sources": []});
        let error = load_ca_pool_source(&empty, "ca", &context).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("no sources specified for combined CA pool"),
            "{error}"
        );
    }
}
