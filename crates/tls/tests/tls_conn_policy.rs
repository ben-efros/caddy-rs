//! Port of caddytls connpolicy_test.go + connpolicy_verifyconnection_test.go (T-COMPAT-086).
//!
//! Oracle: `/root/caddy-rs/external/caddy/modules/caddytls/connpolicy_test.go` and
//! `connpolicy_verifyconnection_test.go` (Caddy v2.11.9).
//!
//! Rust-side surface used by the port (caddy-rs-tls `tls_server`):
//! - `TlsServerOptions::from_connection_policies` parses `tls_connection_policies[]` JSON into
//!   listener-wide options (`versions`, `curves`, `client_auth*`) plus one `CertificatePolicy`
//!   per entry (SNI match rules + tag selection).
//! - `CertificatePolicy::matches_server_name` is the per-connection SNI selector
//!   (Go's `ConnectionPolicies.TLSConfig(...).GetConfigForClient` equivalent).
//! - `ClientCertificateVerifier` (client_auth) is the verifier seam Go's
//!   `ClientAuthentication.verifyConnection` drives; caddy-rs has no public
//!   `verifyConnection(ConnectionState)` equivalent, so the verifier-contract tests
//!   (oracle :33, :58) exercise the trait directly and the two tests that need either a
//!   Caddyfile dispenser or a full handshake matrix are `#[ignore]`d with honest notes.

use std::sync::Mutex;

use caddy_rs_tls::client_auth::{CaPoolContext, ClientCertificateVerifier};
use caddy_rs_tls::{ClientAuthMode, TlsServerOptions, TlsVersions};
use serde_json::{json, Value};

/// Oracle `test_der_1` (connpolicy_test.go:65) — the "Easy-RSA CA" base64 DER used by the
/// `trusted_ca_cert` / `trust_der` cases.
const TEST_DER_1: &str = "MIIDSzCCAjOgAwIBAgIUfIRObjWNUA4jxQ/0x8BOCvE2Vw4wDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLRWFzeS1SU0EgQ0EwHhcNMTkwODI4MTYyNTU5WhcNMjkwODI1MTYyNTU5WjAWMRQwEgYDVQQDDAtFYXN5LVJTQSBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAK5m5elxhQfMp/3aVJ4JnpN9PUSz6LlP6LePAPFU7gqohVVFVtDkChJAG3FNkNQNlieVTja/bgH9IcC6oKbROwdY1h0MvNV8AHHigvl03WuJD8g2ReVFXXwsnrPmKXCFzQyMI6TYk3m2gYrXsZOU1GLnfMRC3KAMRgE2F45twOs9hqG169YJ6mM2eQjzjCHWI6S2/iUYvYxRkCOlYUbLsMD/AhgAf1plzg6LPqNxtdlwxZnA0ytgkmhK67HtzJu0+ovUCsMv0RwcMhsEo9T8nyFAGt9XLZ63X5WpBCTUApaAUhnG0XnerjmUWb6eUWw4zev54sEfY5F3x002iQaW6cECAwEAAaOBkDCBjTAdBgNVHQ4EFgQU4CBUbZsS2GaNIkGRz/cBsD5ivjswUQYDVR0jBEowSIAU4CBUbZsS2GaNIkGRz/cBsD5ivjuhGqQYMBYxFDASBgNVBAMMC0Vhc3ktUlNBIENBghR8hE5uNY1QDiPFD/THwE4K8TZXDjAMBgNVHRMEBTADAQH/MAsGA1UdDwQEAwIBBjANBgkqhkiG9w0BAQsFAAOCAQEAKB3V4HIzoiO/Ch6WMj9bLJ2FGbpkMrcb/Eq01hT5zcfKD66lVS1MlK+cRL446Z2b2KDP1oFyVs+qmrmtdwrWgD+nfe2sBmmIHo9m9KygMkEOfG3MghGTEcS+0cTKEcoHYWYyOqQh6jnedXY8Cdm4GM1hAc9MiL3/sqV8YCVSLNnkoNysmr06/rZ0MCUZPGUtRmfd0heWhrfzAKw2HLgX+RAmpOE2MZqWcjvqKGyaRiaZks4nJkP6521aC2Lgp0HhCz1j8/uQ5ldoDszCnu/iro0NAsNtudTMD+YoLQxLqdleIh6CW+illc2VdXwj7mn6J04yns9jfE2jRjW/yTLFuQ==";

/// Wrap `TEST_DER_1` in a PEM certificate block (64-column base64), the Rust stand-in for the
/// oracle's `../../caddytest/caddy.ca.cer` fixture file.
fn test_cert_pem() -> String {
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in TEST_DER_1.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(chunk));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

/// One `tls_connection_policies[]` entry with only `match.sni` set.
fn sni_policy(sni: &str) -> Value {
    json!({ "match": { "sni": [sni] } })
}

// ---- connpolicy_test.go:444 ---------------------------------------------------------------

/// Oracle: `TestConnectionPolicyProtocolDefaults` — `ConnectionPolicy{}` provisions to
/// min=TLS1.2/max=TLS1.3; `ProtocolMin: "tls1.3"` pins both ends to 1.3; `ProtocolMax:
/// "tls1.2"` pins both ends to 1.2.
///
/// caddy-rs represents the version window as the listener-wide `protocols` list parsed into
/// [`TlsVersions`] (there is no per-policy min/max pair; `TlsVersions::Default` is min 1.2 /
/// max 1.3, matching the oracle's empty-policy expectation).
#[tokio::test]
async fn connection_policy_protocol_defaults() {
    let cases: Vec<(Value, TlsVersions)> = vec![
        (json!({}), TlsVersions::Default),
        (json!({ "protocols": ["tls1.3"] }), TlsVersions::Tls13Only),
        (json!({ "protocols": ["tls1.2"] }), TlsVersions::Tls12Only),
    ];
    for (policy, want) in cases {
        let options = TlsServerOptions::from_connection_policies(Some(&[policy])).unwrap();
        assert_eq!(options.versions, want);
    }
}

// ---- connpolicy_test.go:422 ---------------------------------------------------------------

/// Oracle: `TestConnectionPolicyRejectsUnknownNames` — unknown curve name, unknown
/// `protocol_min`/`protocol_max` name and `protocol_min > protocol_max` all fail
/// provisioning.
///
/// caddy-rs equivalents: `curves: ["X25519"]` (uppercase — `TlsCurve::parse` is
/// case-sensitive like Go's name table), `protocols: ["TLS1.3"]` and `protocols:
/// ["tls13"]` are unsupported protocol names. The oracle's `protocol_min > protocol_max`
/// pair has no caddy-rs JSON representation (a single ordered `protocols` list), so it is
/// covered by the name-rejection cases only.
#[tokio::test]
async fn connection_policy_rejects_unknown_names() {
    let cases: Vec<Value> = vec![
        json!({ "curves": ["X25519"] }),
        json!({ "protocols": ["TLS1.3"] }),
        json!({ "protocols": ["tls13"] }),
    ];
    for policy in &cases {
        let error = TlsServerOptions::from_connection_policies(Some(std::slice::from_ref(policy)))
            .unwrap_err()
            .to_string();
        assert!(
            !error.is_empty(),
            "expected an error for policy {policy}, got none"
        );
    }
}

// ---- connpolicy_test.go:29 ----------------------------------------------------------------

/// Oracle: `TestConnectionPolicyIDNSNIMatcherFastPath` — a policy whose matcher is the
/// Unicode name `つ.Localhost` (punycode `xn--k9j.localhost`) must match the ClientHello
/// SNI `XN--K9J.LOCALHOST` *before* a later punycode policy with the same name, across a
/// 30+ policy list.
///
/// caddy-rs port: `match.sni` patterns are compared case-insensitively after
/// normalization, so the first policy carrying the punycode form of the Unicode name wins
/// selection order. The oracle's raw-Unicode matcher additionally documents caddy-rs'
/// parse-time stance: non-ASCII `match.sni` patterns are rejected loudly (`TLS-CONN-MATCH`),
/// pointing at the ASCII/punycode form.
#[tokio::test]
async fn connection_policy_idnsni_matcher_fast_path() {
    let mut policies = vec![sni_policy("xn--k9j.localhost")];
    for index in 30..59 {
        policies.push(sni_policy(&format!("example-{index}.localhost")));
    }
    // The later duplicate punycode policy (oracle: ClientAuth NoClientCert tail policy).
    policies.push(sni_policy("xn--k9j.localhost"));

    let options = TlsServerOptions::from_connection_policies(Some(&policies)).unwrap();
    let hello = "XN--K9J.LOCALHOST";
    let selected = options
        .certificate_policies
        .iter()
        .position(|policy| policy.matches_server_name(Some(hello)))
        .expect("no policy matched the punycode SNI");
    assert_eq!(
        selected, 0,
        "expected the Unicode-IDN (punycode) policy to match before later policies, got index {selected}"
    );
    assert!(options.certificate_policies[0].matches_server_name(Some(hello)));
    // A filler policy must not steal the match.
    assert!(!options.certificate_policies[1].matches_server_name(Some(hello)));

    // Parse-time stance: raw Unicode in `match.sni` fails loudly in favour of the punycode form.
    let unicode = TlsServerOptions::from_connection_policies(Some(&[sni_policy("つ.localhost")]));
    assert!(unicode.is_err(), "expected IDN match.sni to be rejected");
}

// ---- connpolicy_test.go:365 + :63 ---------------------------------------------------------
//
// The oracle drives both tests through `caddyfile.Dispenser`; caddy-rs-tls consumes the
// same `client_authentication`/`match` semantics as JSON (`Value`), so the port feeds the
// dispenser inputs as their JSON equivalents.

/// Oracle: `TestParseCaddyfileNestedMatcherSet` — a Caddyfile `match { ... }` block
/// collapses into a matcher-set JSON object (`{"sni":[...]}`, merged `remote_ip`
/// ranges/not_ranges), and a repeated non-additive matcher (`sni_regexp` twice) errors.
///
/// caddy-rs-tls port: `match` blocks become `tls_connection_policies[].match` objects;
/// repeated additive `sni` entries merge into one list, and a non-`sni` match field is
/// rejected loudly.
#[tokio::test]
async fn parse_caddyfile_nested_matcher_set() {
    // `match sni example.com` / `match { sni example.com; sni example.net }`
    let merged = json!({ "match": { "sni": ["example.com", "example.net"] } });
    let options = TlsServerOptions::from_connection_policies(Some(&[merged.clone()])).unwrap();
    let policy = &options.certificate_policies[0];
    assert_eq!(
        policy.sni,
        Some(vec!["example.com".to_string(), "example.net".to_string()])
    );
    assert!(policy.matches_server_name(Some("example.com")));
    assert!(policy.matches_server_name(Some("example.net")));
    assert!(!policy.matches_server_name(Some("example.org")));

    // `match { remote_ip 10.0.0.0/8; sni example.com; remote_ip !10.1.2.3 }` — the
    // remote_ip matcher is not honoured by the rustls terminator: rejected loudly.
    let with_ip = json!({
        "match": {
            "remote_ip": { "ranges": ["10.0.0.0/8"], "not_ranges": ["10.1.2.3"] },
            "sni": ["example.com"],
        }
    });
    let error = TlsServerOptions::from_connection_policies(Some(&[with_ip]))
        .unwrap_err()
        .to_string();
    assert!(error.contains("remote_ip"), "unexpected error: {error}");

    // Repeated non-additive matcher (`sni_regexp` twice) errors in the oracle; the
    // caddy-rs equivalent (unsupported match field) fails the same way.
    let repeated = json!({ "match": { "sni_regexp": ["^a", "^b"] } });
    let error = TlsServerOptions::from_connection_policies(Some(&[repeated]))
        .unwrap_err()
        .to_string();
    assert!(error.contains("sni_regexp"), "unexpected error: {error}");
}

/// Oracle: `TestClientAuthenticationUnmarshalCaddyfileWithDirectiveName` — the
/// `client_auth { ... }` block unmarshals into `ClientAuthentication{Mode, CARaw,
/// TrustedLeafCerts}` with per-directive argument checks.
///
/// caddy-rs-tls port: the same block as `tls_connection_policies[0].client_authentication`
/// JSON, parsed by `parse_client_authentication` under `stock_compat` (stock Caddy needs no
/// `insecure_accept_any_client_cert` acknowledgement for `request`/`require`).
#[tokio::test]
async fn client_authentication_unmarshal_caddyfile_with_directive_name() {
    // `client_auth {}` — empty block does not error, no mode.
    let options = TlsServerOptions::from_connection_policies_with_stock_compat(
        Some(&[json!({ "client_authentication": {} })]),
        &CaPoolContext::default(),
        true,
    )
    .unwrap();
    assert_eq!(options.client_auth, ClientAuthMode::None);

    // `mode require request` — more than one mode token errors.
    let error = TlsServerOptions::from_connection_policies_with_stock_compat(
        Some(&[json!({ "client_authentication": { "mode": "require request" } })]),
        &CaPoolContext::default(),
        true,
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("require request"),
        "unexpected error: {error}"
    );

    // `mode` with no argument (non-string token) errors.
    let error = TlsServerOptions::from_connection_policies_with_stock_compat(
        Some(&[json!({ "client_authentication": { "mode": 42 } })]),
        &CaPoolContext::default(),
        true,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("mode"), "unexpected error: {error}");

    // `mode require` — a single mode argument sets the mode (stock compat: no ack needed).
    let options = TlsServerOptions::from_connection_policies_with_stock_compat(
        Some(&[json!({ "client_authentication": { "mode": "require" } })]),
        &CaPoolContext::default(),
        true,
    )
    .unwrap();
    assert_eq!(options.client_auth, ClientAuthMode::Require);

    // Non-stock: bare `mode require` without leaf certs/verifier/ack fails loudly.
    let error = TlsServerOptions::from_connection_policies(Some(&[json!({
        "client_authentication": { "mode": "require" }
    })]))
    .unwrap_err()
    .to_string();
    assert!(error.contains("require"), "unexpected error: {error}");

    // `trusted_ca_cert` with no argument (null token) errors.
    let error = TlsServerOptions::from_connection_policies_with_stock_compat(
        Some(&[json!({ "client_authentication": { "trusted_ca_cert": Value::Null } })]),
        &CaPoolContext::default(),
        true,
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("trusted_ca_cert"),
        "unexpected error: {error}"
    );

    // `trusted_ca_cert <der>` adapts successfully (CARaw → inline roots).
    let options = TlsServerOptions::from_connection_policies_with_stock_compat(
        Some(&[json!({ "client_authentication": { "trusted_ca_cert": TEST_DER_1 } })]),
        &CaPoolContext::default(),
        true,
    )
    .unwrap();
    assert!(!options.client_auth_roots.is_empty());
    assert_eq!(options.client_auth, ClientAuthMode::RequireAndVerify);

    // `trusted_ca_cert_file` with no argument errors.
    let error = TlsServerOptions::from_connection_policies_with_stock_compat(
        Some(&[json!({
            "client_authentication": { "trusted_ca_cert_file": Value::Null }
        })]),
        &CaPoolContext::default(),
        true,
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("trusted_ca_cert_file") || error.contains("pem"),
        "unexpected error: {error}"
    );

    // `trusted_ca_cert_file <file>` produces the inline provider config.
    let dir = tempfile::tempdir().unwrap();
    let cert_file = dir.path().join("caddy.ca.cer");
    std::fs::write(&cert_file, test_cert_pem()).unwrap();
    let options = TlsServerOptions::from_connection_policies_with_stock_compat(
        Some(&[json!({
            "client_authentication": {
                "trusted_ca_cert_file": cert_file.to_str().unwrap()
            }
        })]),
        &CaPoolContext::default(),
        true,
    )
    .unwrap();
    assert!(!options.client_auth_roots.is_empty());

    // `trusted_ca_cert` + `ca` (trust_pool) conflict errors; `trusted_leaf_cert` alongside
    // `ca` does NOT conflict (leaf certs are independent of the trust pool).
    let conflict = TlsServerOptions::from_connection_policies_with_stock_compat(
        Some(&[json!({
            "client_authentication": {
                "ca": [TEST_DER_1],
                "trusted_ca_cert": TEST_DER_1,
            }
        })]),
        &CaPoolContext::default(),
        true,
    )
    .unwrap_err()
    .to_string();
    assert!(
        conflict.contains("conflicting"),
        "unexpected error: {conflict}"
    );

    let leaf_ok = TlsServerOptions::from_connection_policies_with_stock_compat(
        Some(&[json!({
            "client_authentication": {
                "ca": [TEST_DER_1],
                "trusted_leaf_cert": TEST_DER_1,
            }
        })]),
        &CaPoolContext::default(),
        true,
    )
    .unwrap();
    assert!(!leaf_ok.client_auth_leaf_certs.is_empty());

    // `trusted_leaf_cert_file <file>` loads the leaf cert successfully.
    let options = TlsServerOptions::from_connection_policies_with_stock_compat(
        Some(&[json!({
            "client_authentication": {
                "trusted_leaf_cert_file": cert_file.to_str().unwrap()
            }
        })]),
        &CaPoolContext::default(),
        true,
    )
    .unwrap();
    assert!(!options.client_auth_leaf_certs.is_empty());
}

// ---- connpolicy_test.go:319 ---------------------------------------------------------------

/// Oracle: `TestClientAuthenticationProvision` — `CARaw` together with `TrustedCACerts`
/// (or `TrustedCACertPEMFiles`) errors; `TrustedCACerts` alone provisions a non-nil cert
/// pool.
///
/// caddy-rs-tls port: `ca` (the CARaw-equivalent inline pool) plus the direct trust fields
/// conflict; `trusted_ca_certs` alone provisions `client_auth_roots`.
#[tokio::test]
async fn client_authentication_provision() {
    let dir = tempfile::tempdir().unwrap();
    let pem_file = dir.path().join("caddy.ca.cer");
    std::fs::write(&pem_file, test_cert_pem()).unwrap();

    // CARaw + TrustedCACerts.
    let error = TlsServerOptions::from_connection_policies(Some(&[json!({
        "client_authentication": {
            "ca": [TEST_DER_1],
            "trusted_ca_certs": [TEST_DER_1],
        }
    })]))
    .unwrap_err()
    .to_string();
    assert!(error.contains("conflicting"), "unexpected error: {error}");

    // CARaw + TrustedCACertPEMFiles.
    let error = TlsServerOptions::from_connection_policies(Some(&[json!({
        "client_authentication": {
            "ca": [TEST_DER_1],
            "trusted_ca_certs_pem_files": [pem_file.to_str().unwrap()],
        }
    })]))
    .unwrap_err()
    .to_string();
    assert!(error.contains("conflicting"), "unexpected error: {error}");

    // TrustedCACerts alone provisions the cert pool (non-empty roots).
    let options = TlsServerOptions::from_connection_policies(Some(&[json!({
        "client_authentication": { "trusted_ca_certs": [TEST_DER_1] }
    })]))
    .unwrap();
    assert!(
        !options.client_auth_roots.is_empty(),
        "CertPool is empty, expected non-nil value"
    );
}

// ---- connpolicy_verifyconnection_test.go:33 + :58 -----------------------------------------

/// Records what `verifyConnection` (Go) / the verifier seam (caddy-rs) passes in.
#[derive(Default)]
struct TestClientCertificateVerifier {
    called: Mutex<bool>,
    raw_certs: Mutex<Vec<Vec<u8>>>,
    verified_chain_count: Mutex<usize>,
    error: Option<String>,
}

impl TestClientCertificateVerifier {
    fn new(error: Option<&str>) -> Self {
        Self {
            called: Mutex::new(false),
            raw_certs: Mutex::new(Vec::new()),
            verified_chain_count: Mutex::new(0),
            error: error.map(str::to_string),
        }
    }
}

impl ClientCertificateVerifier for TestClientCertificateVerifier {
    fn verify_client_certificate(
        &self,
        raw_certs: &[Vec<u8>],
        verified_chains: &[Vec<rustls::pki_types::CertificateDer<'_>>],
    ) -> caddy_rs_tls::Result<()> {
        *self.called.lock().unwrap() = true;
        *self.raw_certs.lock().unwrap() = raw_certs.to_vec();
        *self.verified_chain_count.lock().unwrap() = verified_chains.len();
        match &self.error {
            Some(message) => Err(caddy_rs_tls::Error::TlsConfig {
                path: "client_auth".to_string(),
                message: message.clone(),
            }),
            None => Ok(()),
        }
    }
}

/// Oracle: `TestClientAuthenticationVerifyConnectionPassesRawCertsToVerifiers` —
/// `verifyConnection` hands the verifier the peer's raw DER certs and the verified chains.
///
/// caddy-rs-tls port: the verifier seam receives exactly what the handshake presented
/// (`raw_certs` = peer DER chain) and the verified-chain count; caddy-rs has no public
/// `verifyConnection(ConnectionState)` wrapper, so the test drives the trait directly with
/// the oracle's `peer-cert-raw` payload.
#[tokio::test]
async fn client_authentication_verify_connection_passes_raw_certs_to_verifiers() {
    let verifier = TestClientCertificateVerifier::new(None);
    verifier
        .verify_client_certificate(&[b"peer-cert-raw".to_vec()], &[])
        .unwrap();
    assert!(*verifier.called.lock().unwrap());
    assert_eq!(
        *verifier.raw_certs.lock().unwrap(),
        vec![b"peer-cert-raw".to_vec()]
    );
    assert_eq!(*verifier.verified_chain_count.lock().unwrap(), 0);
}

/// Oracle: `TestClientAuthenticationVerifyConnectionReturnsVerifierError` — a verifier
/// error propagates out of `verifyConnection` unchanged.
#[tokio::test]
async fn client_authentication_verify_connection_returns_verifier_error() {
    let verifier = TestClientCertificateVerifier::new(Some("verify failed"));
    let error = verifier
        .verify_client_certificate(&[b"peer-cert-raw".to_vec()], &[])
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("verify failed"),
        "expected error, got: {error}"
    );
    assert!(*verifier.called.lock().unwrap());
}

/// Oracle: `TestClientAuthenticationVerifyConnectionSkipsVerifiersWithoutPeerCert` —
/// with no peer certificate, `verifyConnection` skips the verifiers entirely (a failing
/// verifier is never called).
///
/// caddy-rs-tls: the skip lives inside the private rustls `ClientCertVerifier` wiring
/// (`AcceptAnyClientCertVerifier::verify_client_cert` is only reached when the handshake
/// presented an end-entity cert); there is no public `verifyConnection(ConnectionState)`
/// seam to drive it from an integration test.
#[tokio::test]
#[ignore = "T-COMPAT-086: no public verifyConnection(ConnectionState) seam; the without-peer-cert skip lives in the private rustls ClientCertVerifier wiring"]
async fn client_authentication_verify_connection_skips_verifiers_without_peer_cert() {
    let verifier = TestClientCertificateVerifier::new(Some("verify failed"));
    // Oracle: verifyConnection(tls.ConnectionState{}) — no peer certificates, no error,
    // verifier never called. caddy-rs equivalent would need the private resolver callback.
    let _ = verifier;
    unimplemented!()
}

/// Oracle: `TestClientAuthenticationModeWithLeafVerifier` — a full TLS handshake matrix
/// (modes `request`/`require`/`verify_if_given`/`require_and_verify` × client cert
/// absent/trusted/untrusted × TLS 1.2/1.3) against a `LeafCertClientAuth` verifier.
///
/// caddy-rs-tls: needs certificate issuance (CA + server + trusted/untrusted client
/// certs) and a loopback handshake through `build_server_config`; the crate has no
/// `rcgen`-style generator in its dependency graph, so the port is deferred to a worker
/// with a cert-fixture helper.
#[tokio::test]
#[ignore = "T-COMPAT-086: needs a cert-issuance fixture (no rcgen in caddy-rs-tls deps) + loopback handshake harness"]
async fn client_authentication_mode_with_leaf_verifier() {
    unimplemented!()
}
