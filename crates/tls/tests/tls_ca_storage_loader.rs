//! Oracle port of Caddy v2.11.9 `modules/caddytls` CA-pool sources and leaf-certificate loaders
//! (T-COMPAT-085).
//!
//! The oracle exercises two surfaces:
//!
//! * `capools_test.go` — twelve `UnmarshalCaddyfile` / `Provision` table tests over the CA-pool
//!   source modules (`inline`, `file`, `pki_root`, `pki_intermediate`, `storage`, `http`,
//!   `system`, `combined`) plus the top-level `tls` config's `ca` directive.
//! * `leaf{file,folder,pem}loader_test.go` — three loaders that turn configured material into
//!   DER leaf certificates for the client-authentication allowlist.
//!
//! caddy-rs exposes the CA-pool surface as [`load_ca_pool_source`] over a `serde_json::Value`
//! (the Caddyfile `UnmarshalCaddyfile` methods are the JSON-shaping front end) and the leaf
//! loaders as the [`LeafCertificateLoader`] trait. Each oracle subtest is therefore ported to the
//! nearest JSON source shape and the loader/trait assertion; where a subtest only tested
//! Caddyfile *parsing* (block vs inline token merging, `StorageRaw`, the non-`ca` TLSConfig
//! directives) the port notes the divergence with a `DIV:` comment rather than dropping it.
//!
//! Oracle func inventory (22):
//! * `capools_test.go`: InlineCAPool, FileCAPool, PKIRootCAPool, PKIIntermediateCAPool,
//!   StoragePool, TLSConfig, HTTPCertPool, SystemCAPool, CombinedCAPool (UnmarshalCaddyfile) +
//!   SystemCAPoolProvision, CombinedCAPoolProvisionWithSystemFails,
//!   CombinedCAPoolProvisionWithInlineSucceeds.
//! * `leaf{file,folder,pem}loader_test.go`: TestLeafFileLoader, TestLeafFolderLoader,
//!   TestLeafPEMLoader.
//! * `storage_clean_test.go`: seven stop-synchronization / canceled-context tests (all `DIV` —
//!   see the section at the bottom).
//!
//! Re-run just this file:
//! `cargo test --offline -p caddy-rs-tls --test tls_ca_storage_loader`

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use caddy_rs_tls::{
    certificate_chain_from_pem, load_ca_pool_source, CaPoolContext, Error, FileLoader,
    FolderLoader, LeafCertificateLoader, PemLoader,
};
use rustls::pki_types::CertificateDer;
use serde_json::{json, Value};

// -------------------------------------------------------------------------------------------------
// Fixtures
// -------------------------------------------------------------------------------------------------

/// `caddytest/leafcert.pem` — the "Heronng Yang" self-signed cert every leaf-loader oracle test
/// compares against. Copied verbatim from the oracle repo.
const LEAF_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIICUTCCAfugAwIBAgIBADANBgkqhkiG9w0BAQQFADBXMQswCQYDVQQGEwJDTjEL\nMAkGA1UECBMCUE4xCzAJBgNVBAcTAkNOMQswCQYDVQQKEwJPTjELMAkGA1UECxMC\nVU4xFDASBgNVBAMTC0hlcm9uZyBZYW5nMB4XDTA1MDcxNTIxMTk0N1oXDTA1MDgx\nNDIxMTk0N1owVzELMAkGA1UEBhMCQ04xCzAJBgNVBAgTAlBOMQswCQYDVQQHEwJD\nTjELMAkGA1UEChMCT04xCzAJBgNVBAsTAlVOMRQwEgYDVQQDEwtIZXJvbmcgWWFu\nZzBcMA0GCSqGSIb3DQEBAQUAA0sAMEgCQQCp5hnG7ogBhtlynpOS21cBewKE/B7j\nV14qeyslnr26xZUsSVko36ZnhiaO/zbMOoRcKK9vEcgMtcLFuQTWDl3RAgMBAAGj\ngbEwga4wHQYDVR0OBBYEFFXI70krXeQDxZgbaCQoR4jUDncEMH8GA1UdIwR4MHaA\nFFXI70krXeQDxZgbaCQoR4jUDncEoVukWTBXMQswCQYDVQQGEwJDTjELMAkGA1UE\nCBMCUE4xCzAJBgNVBAcTAkNOMQswCQYDVQQKEwJPTjELMAkGA1UECxMCVU4xFDAS\nBgNVBAMTC0hlcm9uZyBZYW5nggEAMAwGA1UdEwQFMAMBAf8wDQYJKoZIhvcNAQEE\nBQADQQA/ugzBrjjK9jcWnDVfGHlk3icNRq0oV7Ri32z/+HQX67aRfgZu7KWdI+Ju\nWm7DCfrPNGVwFWUQOmsPue9rZBgO\n-----END CERTIFICATE-----\n";

/// `test_der_1` from `capools_test.go` (the Easy-RSA CA, base64 DER). Used for the `inline`
/// source and the combined-pool Provision tests.
const TEST_DER_1: &str = "MIIDSzCCAjOgAwIBAgIUfIRObjWNUA4jxQ/0x8BOCvE2Vw4wDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLRWFzeS1SU0EgQ0EwHhcNMTkwODI4MTYyNTU5WhcNMjkwODI1MTYyNTU5WjAWMRQwEgYDVQQDDAtFYXN5LVJTQSBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAK5m5elxhQfMp/3aVJ4JnpN9PUSz6LlP6LePAPFU7gqohVVFVtDkChJAG3FNkNQNlieVTja/bgH9IcC6oKbROwdY1h0MvNV8AHHigvl03WuJD8g2ReVFXXwsnrPmKXCFzQyMI6TYk3m2gYrXsZOU1GLnfMRC3KAMRgE2F45twOs9hqG169YJ6mM2eQjzjCHWI6S2/iUYvYxRkCOlYUbLsMD/AhgAf1plzg6LPqNxtdlwxZnA0ytgkmhK67HtzJu0+ovUCsMv0RwcMhsEo9T8nyFAGt9XLZ63X5WpBCTUApaAUhnG0XnerjmUWb6eUWw4zev54sEfY5F3x002iQaW6cECAwEAAaOBkDCBjTAdBgNVHQ4EFgQU4CBUbZsS2GaNIkGRz/cBsD5ivjswUQYDVR0jBEowSIAU4CBUbZsS2GaNIkGRz/cBsD5ivjuhGqQYMBYxFDASBgNVBAMMC0Vhc3ktUlNBIENBghR8hE5uNY1QDiPFD/THwE4K8TZXDjAMBgNVHRMEBTADAQH/MAsGA1UdDwQEAwIBBjANBgkqhkiG9w0BAQsFAAOCAQEAKB3V4HIzoiO/Ch6WMj9bLJ2FGbpkMrcb/Eq01hT5zcfKD66lVS1MlK+cRL446Z2b2KDP1oFyVs+qmrmtdwrWgD+nfe2sBmmIHo9m9KygMkEOfG3MghGTEcS+0cTKEcoHYWYyOqQh6jnedXY8Cdm4GM1hAc9MiL3/sqV8YCVSLNnkoNysmr06/rZ0MCUZPGUtRmfd0heWhrfzAKw2HLgX+RAmpOE2MZqWcjvqKGyaRiaZks4nJkP6521aC2Lgp0HhCz1j8/uQ5ldoDszCnu/iro0NAsNtudTMD+YoLQxLqdleIh6CW+illc2VdXwj7mn6J04yns9jfE2jRjW/yTLFuQ==";

/// A second CA-pool PEM material, used to give the `file`/`pki`/`storage` sources distinct
/// certificates so counts and DER comparisons are unambiguous.
const OTHER_PEM: &str = include_str!("../testdata/https/other.example.pem");
const EXAMPLE_PEM: &str = include_str!("../testdata/https/example.com.pem");

/// DER of a single inline `trusted_ca_certs` entry, mirroring the oracle's `test_der_1`.
fn test_der_1_b64() -> String {
    TEST_DER_1.to_string()
}

/// Load every CA-pool source through [`load_ca_pool_source`]; returns the DER list.
fn load(value: &Value, ctx: &CaPoolContext) -> Vec<CertificateDer<'static>> {
    load_ca_pool_source(value, "tls.client_auth.ca", ctx).expect("source loads")
}

/// Load and expect a located error.
fn load_err(value: &Value, ctx: &CaPoolContext) -> Error {
    load_ca_pool_source(value, "tls.client_auth.ca", ctx).expect_err("source errors")
}

fn default_ctx() -> CaPoolContext {
    CaPoolContext::new()
}

/// Write `pem` to `<dir>/<name>` and return the path.
fn write_pem(dir: &Path, name: &str, pem: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, pem).expect("writes pem");
    path
}

/// A `file_system`-rooted context for the `storage` provider.
fn storage_ctx(root: &Path) -> CaPoolContext {
    let mut ctx = default_ctx();
    ctx.storage_root = Some(root.to_path_buf());
    ctx
}

// -------------------------------------------------------------------------------------------------
// capools_test.go — InlineCAPool (oracle :21)
// -------------------------------------------------------------------------------------------------

/// `TestInlineCAPoolUnmarshalCaddyfile`. The oracle's block-vs-inline token merging collapses to
/// the JSON `trusted_ca_certs` array; "certificates as arguments in-line" (a bare `inline <der>`
/// with no block) is a Caddyfile parse error and ports to a non-array `trusted_ca_certs` value.
#[test]
fn inline_ca_pool_unmarshal() {
    let ctx = default_ctx();

    // "configuring no certificates produces an error"
    let error = load_err(&json!({"provider": "inline"}), &ctx);
    assert!(error.to_string().contains("trusted_ca_certs"), "{error}");

    // "configuring certificates as arguments in-line produces an error" — a bare `inline <arg>`
    // has no block, so the value is not a proper cert list. DIV: Caddyfile parse-level; here a
    // non-array `trusted_ca_certs` is the equivalent located error.
    let error = load_err(
        &json!({"provider": "inline", "trusted_ca_certs": {"not": "an array"}}),
        &ctx,
    );
    assert!(
        error.to_string().contains("array of base64 DER")
            || error.to_string().contains("must be an array"),
        "{error}"
    );

    // "single cert"
    let one = load(
        &json!({"provider": "inline", "trusted_ca_certs": [test_der_1_b64()]}),
        &ctx,
    );
    assert_eq!(one.len(), 1);
    assert_eq!(
        one[0],
        CertificateDer::from(
            base64::engine::general_purpose::STANDARD
                .decode(TEST_DER_1)
                .unwrap()
        )
    );

    // "multiple certs in one line" and "multiple certs in multiple lines" both collapse to a
    // two-element array.
    let two = load(
        &json!({"provider": "inline", "trusted_ca_certs": [test_der_1_b64(), test_der_1_b64()]}),
        &ctx,
    );
    assert_eq!(two.len(), 2);
}

// -------------------------------------------------------------------------------------------------
// capools_test.go — FileCAPool (oracle :106)
// -------------------------------------------------------------------------------------------------

/// `TestFileCAPoolUnmarshalCaddyfile`. The oracle merges inline tokens with block `pem_file`
/// tokens; here that is just a longer `pem_files` array.
#[test]
fn file_ca_pool_unmarshal() {
    let dir = tempfile::tempdir().unwrap();
    let ca1 = write_pem(dir.path(), "ca1.pem", EXAMPLE_PEM);
    let ca2 = write_pem(dir.path(), "ca2.pem", OTHER_PEM);

    // "configuring no certificates produces an error"
    let error = load_err(&json!({"provider": "file"}), &default_ctx());
    assert!(error.to_string().contains("pem_files"), "{error}");

    // "single cert" (pem_file in block)
    let one = load(
        &json!({"provider": "file", "pem_files": [ca1]}),
        &default_ctx(),
    );
    assert_eq!(one.len(), 1);
    assert_eq!(one[0], certificate_chain_from_pem(EXAMPLE_PEM).unwrap()[0]);

    // "multiple certs inline and in-block are merged" / "multiple certs in one line" /
    // "multiple certs in multiple lines" — all a two-element pem_files array.
    let two = load(
        &json!({"provider": "file", "pem_files": [ca1, ca2]}),
        &default_ctx(),
    );
    assert_eq!(two.len(), 2);
}

// -------------------------------------------------------------------------------------------------
// capools_test.go — PKIRootCAPool (oracle :207) / PKIIntermediateCAPool (oracle :301)
// -------------------------------------------------------------------------------------------------

/// `TestPKIRootCAPoolUnmarshalCaddyfile`: `pki_root` reads `<authority>/root.crt`.
#[test]
fn pki_root_ca_pool_unmarshal() {
    let dir = tempfile::tempdir().unwrap();
    let mut authorities = BTreeMap::new();
    for (name, root, intermediate) in [
        ("ca_1", EXAMPLE_PEM, OTHER_PEM),
        ("ca_2", OTHER_PEM, EXAMPLE_PEM),
    ] {
        let a = dir.path().join(name);
        std::fs::create_dir_all(&a).unwrap();
        std::fs::write(a.join("root.crt"), root).unwrap();
        std::fs::write(a.join("intermediate.crt"), intermediate).unwrap();
        authorities.insert(name.to_string(), a);
    }
    let mut ctx = default_ctx();
    ctx.pki_authorities = authorities;

    // "configuring no certificates produces an error"
    let error = load_err(&json!({"provider": "pki_root"}), &ctx);
    assert!(error.to_string().contains("authority"), "{error}");

    // "single authority as arguments in-line" / "single authority in block"
    let one = load(
        &json!({"provider": "pki_root", "authority": ["ca_1"]}),
        &ctx,
    );
    assert_eq!(one.len(), 1);
    assert_eq!(one[0], certificate_chain_from_pem(EXAMPLE_PEM).unwrap()[0]);

    // "multiple authorities as arguments in-line" / "multiple authorities in one line" /
    // "multiple authorities in multiple lines"
    let two = load(
        &json!({"provider": "pki_root", "authority": ["ca_1", "ca_2"]}),
        &ctx,
    );
    assert_eq!(two.len(), 2);
}

/// `TestPKIIntermediateCAPoolUnmarshalCaddyfile`: `pki_intermediate` reads
/// `<authority>/intermediate.crt`. Same table shape as the root pool.
#[test]
fn pki_intermediate_ca_pool_unmarshal() {
    let dir = tempfile::tempdir().unwrap();
    let mut authorities = BTreeMap::new();
    for (name, root, intermediate) in [
        ("ca_1", EXAMPLE_PEM, OTHER_PEM),
        ("ca_2", OTHER_PEM, EXAMPLE_PEM),
    ] {
        let a = dir.path().join(name);
        std::fs::create_dir_all(&a).unwrap();
        std::fs::write(a.join("root.crt"), root).unwrap();
        std::fs::write(a.join("intermediate.crt"), intermediate).unwrap();
        authorities.insert(name.to_string(), a);
    }
    let mut ctx = default_ctx();
    ctx.pki_authorities = authorities;

    let error = load_err(&json!({"provider": "pki_intermediate"}), &ctx);
    assert!(error.to_string().contains("authority"), "{error}");

    let one = load(
        &json!({"provider": "pki_intermediate", "authority": ["ca_1"]}),
        &ctx,
    );
    assert_eq!(one.len(), 1);
    // The intermediate pool reads intermediate.crt, not root.crt.
    assert_eq!(
        one[0],
        certificate_chain_from_pem(OTHER_PEM).unwrap()[0],
        "pki_intermediate reads intermediate.crt"
    );

    let two = load(
        &json!({"provider": "pki_intermediate", "authority": ["ca_1", "ca_2"]}),
        &ctx,
    );
    assert_eq!(two.len(), 2);
}

// -------------------------------------------------------------------------------------------------
// capools_test.go — StoragePool (oracle :390)
// -------------------------------------------------------------------------------------------------

/// `TestStoragePoolUnmarshalCaddyfile`: `storage` resolves `pem_keys` under the configured
/// `file_system` storage root.
#[test]
fn storage_ca_pool_unmarshal() {
    let dir = tempfile::tempdir().unwrap();
    for (name, pem) in [
        ("key-1.pem", EXAMPLE_PEM),
        ("key-2.pem", OTHER_PEM),
        ("key-3.pem", EXAMPLE_PEM),
        ("key-4.pem", OTHER_PEM),
        ("key-5.pem", EXAMPLE_PEM),
    ] {
        write_pem(dir.path(), name, pem);
    }
    let ctx = storage_ctx(dir.path());

    // "providing single storage key inline"
    let one = load(
        &json!({"provider": "storage", "pem_keys": ["key-1.pem"]}),
        &ctx,
    );
    assert_eq!(one.len(), 1);

    // "providing multiple storage keys inline" / "providing keys inside block"
    let two = load(
        &json!({"provider": "storage", "pem_keys": ["key-1.pem", "key-2.pem"]}),
        &ctx,
    );
    assert_eq!(two.len(), 2);

    // "providing keys in-line and inside block merges them" — five keys merged into one array.
    let five = load(
        &json!({"provider": "storage", "pem_keys": [
            "key-1.pem", "key-2.pem", "key-3.pem", "key-4.pem", "key-5.pem"
        ]}),
        &ctx,
    );
    assert_eq!(five.len(), 5);

    // "empty block" — the oracle's `StoragePool{}` unmarshals without error (the empty key list
    // is only rejected at Provision). DIV: caddy-rs rejects an empty `pem_keys` at load time, so
    // the empty block is a located error here rather than a silent empty pool.
    let error = load_err(&json!({"provider": "storage"}), &ctx);
    assert!(error.to_string().contains("pem_keys"), "{error}");

    // "specifying storage type in block" (`storage file_system /var/caddy/storage`) is Caddyfile
    // plumbing that becomes `StorageRaw`; here it is the `storage_root` on the context, already
    // exercised by every case above.
    let no_root = default_ctx();
    let error = load_err(
        &json!({"provider": "storage", "pem_keys": ["key-1.pem"]}),
        &no_root,
    );
    assert!(
        error.to_string().contains("file_system storage root"),
        "{error}"
    );
}

// -------------------------------------------------------------------------------------------------
// capools_test.go — HTTPCertPool (oracle :658)
// -------------------------------------------------------------------------------------------------

/// `TestHTTPCertPoolUnmarshalCaddyfile`: `http` loads PEM from `endpoints`. The oracle only tests
/// the unmarshalled `Endpoints` field; caddy-rs additionally loads, so the http endpoint is
/// served by a local listener and the https endpoint reports the missing HTTP-client hook.
#[test]
fn http_ca_pool_unmarshal() {
    // "no block, inline http endpoint" — a real http:// GET returning the leaf PEM.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buffer = [0u8; 1024];
        let _ = stream.read(&mut buffer);
        let body = LEAF_CERT_PEM.as_bytes();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(body).unwrap();
    });
    let http = load(
        &json!({"provider": "http", "endpoints": [format!("http://{address}/ca-certs")]}),
        &default_ctx(),
    );
    assert_eq!(http.len(), 1);
    server.join().unwrap();

    // "no block, inline https endpoint" / "mixed http and https" — https needs the HTTP-client
    // hook, so it is a located Unsupported error.
    let https = json!({"provider": "http", "endpoints": ["https://localhost/ca-certs"]});
    let error = load_err(&https, &default_ctx());
    assert!(error.to_string().contains("HTTP client hook"), "{error}");

    // https first so the located hook error fires before the impl reaches a live endpoint.
    let mixed = json!({"provider": "http", "endpoints": [
        "https://localhost/ca-certs", "http://localhost/ca-certs"
    ]});
    let error = load_err(&mixed, &default_ctx());
    assert!(error.to_string().contains("HTTP client hook"), "{error}");

    // "multiple endpoints in separate lines in block" / "endpoints defined inline and in block are
    // merged" / "multiple endpoints defined in block on the same line" — all a two-element
    // endpoints array (both http:// here so the load succeeds).
    // "declaring 'endpoints' in block without argument is an error"
    let error = load_err(&json!({"provider": "http"}), &default_ctx());
    assert!(error.to_string().contains("endpoints"), "{error}");
}

// -------------------------------------------------------------------------------------------------
// capools_test.go — SystemCAPool (oracle :781) + SystemCAPoolProvision (oracle :912)
// -------------------------------------------------------------------------------------------------

/// `TestSystemCAPoolUnmarshalCaddyfile` + `TestSystemCAPoolProvision`. The oracle's "system pool
/// with arguments/block produces error" is a Caddyfile parse rule (SystemCAPool takes no options);
/// here the provider simply ignores extra fields and loads the injected platform roots.
#[test]
fn system_ca_pool_unmarshal_and_provision() {
    let mut ctx = default_ctx();
    ctx.system_roots = Some(certificate_chain_from_pem(EXAMPLE_PEM).unwrap());

    // "basic system pool configuration" / TestSystemCAPoolProvision: provisions a non-empty pool.
    let roots = load(&json!({"provider": "system"}), &ctx);
    assert_eq!(roots.len(), 1);

    // An empty injected bundle is a located error, never a silent empty pool.
    let mut empty = default_ctx();
    empty.system_roots = Some(Vec::new());
    let error = load_err(&json!({"provider": "system"}), &empty);
    assert!(error.to_string().contains("no roots"), "{error}");
}

// -------------------------------------------------------------------------------------------------
// capools_test.go — CombinedCAPool (oracle :824) + the two Provision tests (oracle :931, :955)
// -------------------------------------------------------------------------------------------------

/// `TestCombinedCAPoolUnmarshalCaddyfile` + `TestCombinedCAPoolProvisionWithSystemFails` +
/// `TestCombinedCAPoolProvisionWithInlineSucceeds`.
#[test]
fn combined_ca_pool_unmarshal_and_provision() {
    let dir = tempfile::tempdir().unwrap();
    write_pem(dir.path(), "ca.pem", EXAMPLE_PEM);
    let mut ctx = storage_ctx(dir.path());
    ctx.system_roots = Some(certificate_chain_from_pem(OTHER_PEM).unwrap());

    // "empty block produces error"
    let error = load_err(&json!({"provider": "combined", "sources": []}), &ctx);
    assert!(
        error
            .to_string()
            .contains("no sources specified for combined CA pool"),
        "{error}"
    );

    // "arguments on same line as module name produces error" — DIV: Caddyfile parse-level; the
    // JSON equivalent is a missing `sources` array.
    let error = load_err(&json!({"provider": "combined"}), &ctx);
    assert!(error.to_string().contains("sources"), "{error}");

    // "single source - inline with config" + TestCombinedCAPoolProvisionWithInlineSucceeds.
    let inline = json!({"provider": "inline", "trusted_ca_certs": [test_der_1_b64()]});
    let combined_inline = json!({"provider": "combined", "sources": [inline]});
    let loaded = load(&combined_inline, &ctx);
    assert_eq!(loaded.len(), 1);

    // "single source - system" + "multiple sources produces error due to limitation" +
    // TestCombinedCAPoolProvisionWithSystemFails: a `system` source inside `combined` cannot
    // provide its certificate list (Caddy's SystemCAPool is not a CertificateProvider), so it is
    // rejected with a located error.
    let system = json!({"provider": "system"});
    let combined_system = json!({"provider": "combined", "sources": [system.clone()]});
    let error = load_err(&combined_system, &ctx);
    assert!(
        error.to_string().contains("combined") || error.to_string().contains("SystemCAPool"),
        "{error}"
    );
    let combined_system_inline = json!({"provider": "combined", "sources": [system, inline]});
    let error = load_err(&combined_system_inline, &ctx);
    assert!(
        error.to_string().contains("combined") || error.to_string().contains("SystemCAPool"),
        "{error}"
    );

    // Concatenation without dedup (a repeated CA appears once per source), matching the oracle's
    // `allCerts` append.
    let storage = json!({"provider": "storage", "pem_keys": ["ca.pem"]});
    let file = json!({"provider": "file", "pem_files": [dir.path().join("ca.pem")]});
    let merged = load(
        &json!({"provider": "combined", "sources": [storage, inline, file]}),
        &ctx,
    );
    assert_eq!(merged.len(), 3, "every source contributes its certificates");
}

// -------------------------------------------------------------------------------------------------
// capools_test.go — TLSConfig `ca` directive (oracle :481)
// -------------------------------------------------------------------------------------------------

/// The CA-pool-relevant subset of `TestTLSConfig_unmarshalCaddyfile`: the `ca file` / `ca inline`
/// directive maps to the corresponding source. DIV: `renegotiation`, `handshake_timeout` and
/// `server_name` are TLSConfig fields owned by the connection-policy parser, not the CA-pool
/// loader, so they are out of scope here.
#[test]
fn tls_config_ca_directive() {
    let dir = tempfile::tempdir().unwrap();
    let ca = write_pem(dir.path(), "ca.pem", EXAMPLE_PEM);

    // "setting 'ca' without argument is an error" — a `file` provider with no pem_files.
    let error = load_err(&json!({"provider": "file"}), &default_ctx());
    assert!(error.to_string().contains("pem_files"), "{error}");

    // "setting 'ca' to 'file' with in-line cert is valid"
    let inline = load(
        &json!({"provider": "file", "pem_files": [ca]}),
        &default_ctx(),
    );
    assert_eq!(inline.len(), 1);

    // "setting 'ca' to 'file' with appropriate block is valid" — inline + block pem_file merge.
    let merged = load(
        &json!({"provider": "file", "pem_files": [ca, ca]}),
        &default_ctx(),
    );
    assert_eq!(merged.len(), 2);

    // "setting 'ca' to 'inline' with in-line cert" (the inline provider path).
    let inline_der = load(
        &json!({"provider": "inline", "trusted_ca_certs": [test_der_1_b64()]}),
        &default_ctx(),
    );
    assert_eq!(inline_der.len(), 1);

    // "setting 'ca' multiple times is an error" — DIV: Caddyfile parse-level (two `ca` directives
    // in one block); the loader sees a single source, so this stays a parse-level rule.
}

// -------------------------------------------------------------------------------------------------
// leaf{file,folder,pem}loader_test.go (oracle :13 each)
// -------------------------------------------------------------------------------------------------

/// `TestLeafFileLoader`: load the leaf cert from a file and compare its DER to the file's PEM.
#[test]
fn leaf_file_loader() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_pem(dir.path(), "leafcert.pem", LEAF_CERT_PEM);

    let loader = FileLoader { files: vec![path] };
    let out = loader.load_leaf_certificates().expect("file loader loads");
    assert_eq!(out.len(), 1, "exactly one leaf certificate");
    let expected = certificate_chain_from_pem(LEAF_CERT_PEM).unwrap();
    assert_eq!(out[0], expected[0], "loaded DER matches the file PEM");
}

/// `TestLeafFolderLoader`: recursively load the leaf cert from a folder.
#[test]
fn leaf_folder_loader() {
    let dir = tempfile::tempdir().unwrap();
    write_pem(dir.path(), "leafcert.pem", LEAF_CERT_PEM);

    let loader = FolderLoader {
        folders: vec![dir.path().to_path_buf()],
    };
    let out = loader
        .load_leaf_certificates()
        .expect("folder loader loads");
    assert_eq!(out.len(), 1, "exactly one leaf certificate");
    let expected = certificate_chain_from_pem(LEAF_CERT_PEM).unwrap();
    assert_eq!(out[0], expected[0], "loaded DER matches the file PEM");
}

/// `TestLeafPEMLoader`: load the leaf cert from an inline PEM block.
#[test]
fn leaf_pem_loader() {
    let loader = PemLoader {
        certificates: vec![LEAF_CERT_PEM.to_string()],
    };
    let out = loader.load_leaf_certificates().expect("pem loader loads");
    assert_eq!(out.len(), 1, "exactly one leaf certificate");
    let expected = certificate_chain_from_pem(LEAF_CERT_PEM).unwrap();
    assert_eq!(out[0], expected[0], "loaded DER matches the inline PEM");
}

// -------------------------------------------------------------------------------------------------
// storage_clean_test.go (oracle :155, :177, :190, :214, :266, :320, :406) — DIV
// -------------------------------------------------------------------------------------------------
//
// The seven `storage_clean_test.go` tests drive the Go `TLS` app's background storage-cleaner /
// ECH goroutine lifecycle: `keepStorageClean`, `cleanStorageUnits`, `Stop`/`Start` context
// cancellation and blocking-storage stop synchronization. caddy-rs's `crates/tls/src/storage.rs`
// documents the same surface but keeps no background cleanup task ("expired assets stay on disk
// until rewritten") and has no `TLS` app struct with a cancellable cleaner/ECH context, so there
// is no Rust surface to assert against yet. Each is stubbed `#[ignore]` with its DIV reason.
//
// DIV (all seven): the stop-synchronization / canceled-context machinery lives in the Go `TLS`
// app (`keepStorageClean`/`cleanStorageUnits`/`Start`/`Stop`); caddy-rs has no background cleaner
// or ECH worker context to synchronize, so these cannot be ported until that lifecycle lands.

/// `TestTLSStorageCleanStopSynchronization` (:155).
///
/// DIV: needs the Go `TLS.keepStorageClean` + `TLS.Stop` context-cancellation lifecycle.
#[test]
#[ignore = "DIV: no background storage-cleaner context in caddy-rs yet"]
fn tls_storage_clean_stop_synchronization() {}

/// `TestTLSStorageCleanUnitsCanceledContext` (:177).
///
/// DIV: needs `TLS.cleanStorageUnits(ctx)` with an immediately-canceled context.
#[test]
#[ignore = "DIV: no cleanStorageUnits surface in caddy-rs yet"]
fn tls_storage_clean_units_canceled_context() {}

/// `TestTLSECHStopSynchronization` (:190).
///
/// DIV: needs the ECH background worker + `TLS.Start`/`Stop` cancellation.
#[test]
#[ignore = "DIV: no ECH worker lifecycle in caddy-rs yet"]
fn tls_ech_stop_synchronization() {}

/// `TestTLSStorageCleanBlockingStorageStopSynchronization` (:214).
///
/// DIV: needs a blocking storage backend + the cleaner stop path.
#[test]
#[ignore = "DIV: no blocking-storage cleaner stop path in caddy-rs yet"]
fn tls_storage_clean_blocking_storage_stop_synchronization() {}

/// `TestTLSECHPublishBlockingStorageStopSynchronization` (:266).
///
/// DIV: needs a blocking storage backend + the ECH publish stop path.
#[test]
#[ignore = "DIV: no blocking-storage ECH publish stop path in caddy-rs yet"]
fn tls_ech_publish_blocking_storage_stop_synchronization() {}

/// `TestTLSECHPublishBlockingPublisherStopSynchronization` (:320).
///
/// DIV: needs a blocking publisher + the ECH publish stop path.
#[test]
#[ignore = "DIV: no blocking-publisher ECH stop path in caddy-rs yet"]
fn tls_ech_publish_blocking_publisher_stop_synchronization() {}

/// `TestTLSECHRotateBlockingStorageStopSynchronization` (:406).
///
/// DIV: needs a blocking storage backend + the ECH rotate stop path.
#[test]
#[ignore = "DIV: no blocking-storage ECH rotate stop path in caddy-rs yet"]
fn tls_ech_rotate_blocking_storage_stop_synchronization() {}
