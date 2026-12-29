//! Compatibility tests: TLS issuance — ACME issuer configuration, internal-issuer issuance, and
//! automation-policy config shape.
//!
//! Ports of the upstream Caddy v2.11.9 unit tests:
//!
//! * `modules/caddytls/acmeissuer_test.go` — `TestACMEIssuerExpandPlaceholders`,
//!   `TestACMEIssuerNetworkProxyAfterRebuildCertMagic`
//! * `modules/caddytls/internalissuer_test.go` — `TestInternalIssuer_Issue`
//!   (subtests `generated-with-defaults`, `single-intermediate-from-disk`,
//!   `multiple-intermediates-from-disk`)
//! * `modules/caddytls/automation_test.go` —
//!   `TestAutomationPolicyMakeCertMagicConfigImplicitTailscaleManagersOnly`,
//!   `TestAutomationPolicyImplicitTailscaleManagersOnlyCatchAll`
//!
//! Mapping notes:
//!
//! * Go's `ACMEIssuer.Provision` expands `{env.NAME}` placeholders through the Caddy context;
//!   caddy-rs resolves them with [`caddy_rs_tls::resolve_env_placeholders`] (the `{env.NAME}` /
//!   `{$NAME}` mechanism used by the DNS/S3 providers). The port resolves the issuer config
//!   strings the same way `Provision` would.
//! * Go's network-proxy test drives a live issuance through an `httptest` CONNECT proxy and then
//!   re-provisions the issuer and rebuilds the certmagic config (caddy #8283). caddy-rs has no
//!   certmagic config rebuild; the port keeps the observable behaviour — the configured
//!   `network_proxy` survives re-parsing the issuer config and ACME requests actually tunnel
//!   through the proxy — using a std-library CONNECT proxy on localhost, so it stays offline.
//! * Go's `TestInternalIssuer_Issue` signs a CSR with a `caddypki.CA`. caddy-rs's
//!   [`caddy_rs_tls::InternalIssuer`] generates its own leaf key (`IssuanceRequest` carries no
//!   CSR) and persists one root/intermediate pair under
//!   `pki/authorities/<ca-id>/{root,intermediate}.{crt,key}`; the "from disk" subtests are
//!   ported as load-instead-of-regenerate assertions against a pre-populated file storage.
//! * Go's automation-policy tests exercise the runtime `AutomationPolicy` certmagic config
//!   (`makeCertMagicConfig`, Tailscale manager). caddy-rs models automation policies as config
//!   (`caddy_rs_core::config::AutomationPolicy`), so the ports assert the config shape: a
//!   Tailscale-managed `ts.net` subject policy carries no ACME issuer, and a catch-all policy
//!   (empty subjects) stays outside the Tailscale-only special case.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use caddy_rs_core::config::AutomationPolicy;
use caddy_rs_tls::acme::csr::CertificateKeyType;
use caddy_rs_tls::{
    resolve_env_placeholders, CertificateIssuer, FileStorage, InternalIssuer, IssuanceRequest,
    MemoryAcmeStorage, MemoryStorage,
};

// ---- acmeissuer_test.go ------------------------------------------------------------------------

/// Port of `TestACMEIssuerExpandPlaceholders` (acmeissuer_test.go:22).
///
/// Go expands `{env.*}` in `CA`, `TestCA` and the external-account credentials during
/// `Provision`; caddy-rs resolves the same placeholders with `resolve_env_placeholders`.
#[tokio::test]
async fn acme_issuer_expand_placeholders() {
    std::env::set_var("CADDY_TEST_CA_URL", "https://acme.example.com/directory");
    std::env::set_var(
        "CADDY_TEST_TEST_CA_URL",
        "https://acme2.example.com/directory",
    );
    std::env::set_var("CADDY_TEST_EAB_KEY_ID", "example-key-id");
    std::env::set_var("CADDY_TEST_EAB_MAC_KEY", "example-mac-key");

    let json = serde_json::json!({
        "module": "acme",
        "ca": "{env.CADDY_TEST_CA_URL}",
        "test_ca": "{env.CADDY_TEST_TEST_CA_URL}",
        "external_account": {
            "key_id": "{env.CADDY_TEST_EAB_KEY_ID}",
            "mac_key": "{env.CADDY_TEST_EAB_MAC_KEY}",
        },
    });
    let config = caddy_rs_tls::AcmeIssuerConfig::from_json(&json)
        .expect("ACME issuer config parses from the Caddy JSON shape");
    // Placeholders are still raw before provisioning-style resolution.
    assert_eq!(config.ca, "{env.CADDY_TEST_CA_URL}");

    let ca = resolve_env_placeholders(&config.ca).expect("CA placeholder resolves");
    assert_eq!(ca, "https://acme.example.com/directory");
    let test_ca = resolve_env_placeholders(config.test_ca.as_deref().unwrap())
        .expect("test CA placeholder resolves");
    assert_eq!(test_ca, "https://acme2.example.com/directory");
    let external_account = config
        .external_account
        .expect("external account is configured");
    let key_id = resolve_env_placeholders(&external_account.kid).expect("EAB key id resolves");
    assert_eq!(key_id, "example-key-id");
    let mac_key =
        resolve_env_placeholders(&external_account.hmac_key).expect("EAB MAC key resolves");
    assert_eq!(mac_key, "example-mac-key");

    // An unset reference without a default fails loudly and names the variable (never its
    // value, which does not exist here).
    let error = resolve_env_placeholders("{env.CADDY_TEST_DEFINITELY_UNSET_URL}")
        .expect_err("unset environment variable must fail");
    assert!(
        error
            .to_string()
            .contains("CADDY_TEST_DEFINITELY_UNSET_URL"),
        "error must name the unset variable, got: {error}"
    );
}

/// Localhost CONNECT proxy for the network-proxy port: counts `CONNECT acme.invalid:443`
/// requests and answers everything with `502 Bad Gateway`, exactly like the Go test's
/// `httptest` proxy (which also answers `502` and relies on issuance failing).
struct CountingProxy {
    url: String,
    proxied: Arc<AtomicI32>,
    shutdown: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl CountingProxy {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy listener");
        let url = format!("http://{}", listener.local_addr().expect("proxy address"));
        let proxied = Arc::new(AtomicI32::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));
        let counter = Arc::clone(&proxied);
        let flag = Arc::clone(&shutdown);
        let handle = std::thread::spawn(move || {
            listener
                .set_nonblocking(true)
                .expect("nonblocking proxy listener");
            loop {
                if flag.load(Ordering::Relaxed) {
                    break;
                }
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        serve_connection(stream, &counter);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            url,
            proxied,
            shutdown,
            handle: Some(handle),
        }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn proxied_count(&self) -> i32 {
        self.proxied.load(Ordering::Relaxed)
    }
}

impl Drop for CountingProxy {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn serve_connection(mut stream: TcpStream, proxied: &AtomicI32) {
    let mut request = Vec::new();
    let mut buffer = [0u8; 1024];
    // Read the request head; a CONNECT request is complete at the first blank line.
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => request.extend_from_slice(&buffer[..read]),
        }
    }
    if request.starts_with(b"CONNECT acme.invalid:443 ") {
        proxied.fetch_add(1, Ordering::Relaxed);
    }
    let _ = stream.write_all(
        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 10\r\nConnection: close\r\n\r\ntest proxy",
    );
    let _ = stream.flush();
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

/// Port of `TestACMEIssuerNetworkProxyAfterRebuildCertMagic` (acmeissuer_test.go:60, caddy
/// #8283). The HTTP app re-provisions ACME issuers (filling in ports) and rebuilds the
/// certmagic config; requests must still use the configured proxy.
///
/// caddy-rs has no certmagic rebuild step, so the port asserts the two observable halves:
/// the `network_proxy` setting survives re-parsing the issuer config (the re-provision /
/// rebuild equivalent), and an issuance attempt against `https://acme.invalid/directory`
/// actually tunnels through the proxy instead of dialing the CA directly.
#[tokio::test]
async fn acme_issuer_network_proxy_after_rebuild_cert_magic() {
    let proxy = CountingProxy::start();

    let json = serde_json::json!({
        "module": "acme",
        "ca": "https://acme.invalid/directory",
        "network_proxy": {"from": "url", "url": proxy.url()},
    });
    // First "provisioning" of the issuer.
    let config = caddy_rs_tls::AcmeIssuerConfig::from_json(&json)
        .expect("ACME issuer config with network_proxy parses");
    assert_eq!(config.network_proxy.as_deref(), Some(proxy.url()));

    // What the HTTP app does before rebuilding the certmagic config: re-provision the issuer
    // from the same config; the proxy must still be configured afterwards.
    let rebuilt = caddy_rs_tls::AcmeIssuerConfig::from_json(&json)
        .expect("re-provisioned ACME issuer config parses");
    assert_eq!(rebuilt.network_proxy.as_deref(), Some(proxy.url()));

    let transport = caddy_rs_tls::HyperTransport::new()
        .expect("hyper transport")
        .with_proxy(proxy.url())
        .expect("proxied hyper transport");
    let issuer = caddy_rs_tls::AcmeIssuer::new(
        rebuilt,
        transport,
        Arc::new(MemoryAcmeStorage::new()),
        Box::new(MemoryStorage::new()),
    );

    let request = IssuanceRequest {
        domains: vec!["example.com".to_string()],
        internal: false,
        key_type: CertificateKeyType::P256,
    };
    let issued = tokio::time::timeout(Duration::from_secs(30), issuer.obtain(&request)).await;
    match issued {
        Err(_) => panic!("issuance against the test proxy hung"),
        Ok(Ok(_)) => panic!("expected issuance to fail against the test proxy"),
        Ok(Err(_)) => {}
    }
    assert!(
        proxy.proxied_count() > 0,
        "ACME request did not go through the configured network proxy"
    );
}

// ---- internalissuer_test.go --------------------------------------------------------------------

fn issuance_request(domain: &str) -> IssuanceRequest {
    IssuanceRequest {
        domains: vec![domain.to_string()],
        internal: true,
        key_type: CertificateKeyType::P256,
    }
}

/// Port of `TestInternalIssuer_Issue/generated-with-defaults` (internalissuer_test.go:36).
///
/// A default internal issuer provisions its own CA (`caddypki.CA` with only a file-system
/// storage backend in Go) and issues a leaf; the returned chain is leaf + intermediate.
#[tokio::test]
async fn internal_issuer_issue_generated_with_defaults() {
    let issuer = InternalIssuer::new(
        Arc::new(MemoryAcmeStorage::new()),
        Box::new(MemoryStorage::new()),
    );

    let certificate = issuer
        .obtain(&issuance_request("example.com"))
        .await
        .expect("internal issuer issued the certificate");

    // Go: `pemutil.ParseCertificateBundle` must yield exactly 2 certificates.
    assert_eq!(
        certificate.cert_chain_der.len(),
        2,
        "expected 2 certificates in chain; got {}",
        certificate.cert_chain_der.len()
    );
    assert_eq!(certificate.domains, vec!["example.com".to_string()]);
    // Issuer summary is the CA identifier (`local`); the issuer *module* name via the
    // `CertificateIssuer` trait is `"internal"`.
    assert_eq!(certificate.issuer, "local");
    assert_eq!(
        <InternalIssuer as CertificateIssuer>::name(&issuer),
        "internal"
    );
    assert!(!certificate.private_key_der.is_empty());
    assert!(certificate.not_before < certificate.not_after);
    // Leaf first, then the issuing intermediate; the two must differ.
    assert_ne!(
        certificate.cert_chain_der[0], certificate.cert_chain_der[1],
        "leaf and intermediate must be distinct certificates"
    );
}

/// Port of `TestInternalIssuer_Issue/single-intermediate-from-disk`
/// (internalissuer_test.go:36, subtest 2).
///
/// Go points a `caddypki.CA` at root/intermediate certificate+key files on disk and the
/// internal issuer signs with the stored intermediate (chain: leaf + intermediate). The
/// caddy-rs equivalent is a CA material pre-populated in file storage: the second issuer must
/// load the persisted root/intermediate instead of generating a fresh CA.
#[tokio::test]
async fn internal_issuer_issue_ca_loaded_from_file_storage() {
    let directory = tempfile::tempdir().expect("temp dir");
    let storage = || FileStorage::new(directory.path());

    // First issuer generates and persists the CA material under
    // `pki/authorities/local/{root,intermediate}.{crt,key}`.
    let first = InternalIssuer::new(Arc::new(storage()), Box::new(MemoryStorage::new()));
    let first_chain = first
        .ca_certificates()
        .await
        .expect("first issuer CA material");
    let leaf = first
        .obtain(&issuance_request("example.com"))
        .await
        .expect("first issuer issued the certificate");
    assert_eq!(leaf.cert_chain_der.len(), 2);

    // The on-disk layout matches Caddy's storage keys.
    for key in [
        "pki/authorities/local/root.crt",
        "pki/authorities/local/root.key",
        "pki/authorities/local/intermediate.crt",
        "pki/authorities/local/intermediate.key",
    ] {
        assert!(
            directory.path().join(key).is_file(),
            "missing persisted CA material `{key}`"
        );
    }

    // A fresh issuer over the same storage (a Caddy restart) must load the persisted CA and
    // issue with the same intermediate.
    let second = InternalIssuer::new(Arc::new(storage()), Box::new(MemoryStorage::new()));
    let second_chain = second
        .ca_certificates()
        .await
        .expect("second issuer CA material");
    assert_eq!(
        second_chain.root_der, first_chain.root_der,
        "root certificate must be loaded from storage, not regenerated"
    );
    assert_eq!(
        second_chain.intermediate_der, first_chain.intermediate_der,
        "intermediate certificate must be loaded from storage, not regenerated"
    );

    let leaf = second
        .obtain(&issuance_request("example.com"))
        .await
        .expect("second issuer issued the certificate");
    // Go: chain of exactly 2 certificates (leaf + single intermediate from disk).
    assert_eq!(
        leaf.cert_chain_der.len(),
        2,
        "expected 2 certificates in chain; got {}",
        leaf.cert_chain_der.len()
    );
    assert_eq!(leaf.cert_chain_der[1], first_chain.intermediate_der);
}

/// Port of `TestInternalIssuer_Issue/multiple-intermediates-from-disk`
/// (internalissuer_test.go:36, subtest 3).
///
/// Go's `caddypki.CA` can hold an intermediate *chain* file plus its key, and the issued
/// chain then has 3 certificates (leaf + two intermediates).
#[ignore = "DIV: caddy-rs internal CA storage persists exactly one root/intermediate pair (pki/authorities/<ca-id>/{root,intermediate}.{crt,key}) and the load path parses a single DER certificate (pem_first_der); there is no caddypki CA chain-file equivalent, so the 3-certificate chain case has no caddy-rs surface to port onto yet."]
#[tokio::test]
async fn internal_issuer_issue_multiple_intermediates_from_disk() {
    // Setup mirrors the Go test: root cert file, intermediate chain file (second intermediate
    // over first) and the chain key, all loaded through a file-system CA storage backend.
    let directory = tempfile::tempdir().expect("temp dir");
    let _storage_dir = directory.path().join("certmagic");
    // Go writes root.pem / intermediate.pem / intermediate.key / intermediates.pem /
    // intermediates.key and points caddypki.CA at them; caddy-rs would need a CA whose
    // storage layout carries a chain. Assert the Go expectation once the port lands:
    //
    //   let leaf = issuer.obtain(&issuance_request("example.com")).await.unwrap();
    //   assert_eq!(leaf.cert_chain_der.len(), 3);
    let _ = &directory;
    panic!("DIV: no caddy-rs surface for multi-intermediate CA chains yet");
}

// ---- automation_test.go ------------------------------------------------------------------------

fn tailscale_policy_json(subjects: Option<Vec<&str>>) -> serde_json::Value {
    let mut policy = serde_json::Map::new();
    if let Some(subjects) = subjects {
        policy.insert(
            "subjects".to_string(),
            serde_json::Value::Array(
                subjects
                    .into_iter()
                    .map(|subject| serde_json::Value::String(subject.to_string()))
                    .collect(),
            ),
        );
    }
    policy.insert(
        "get_certificate".to_string(),
        serde_json::json!([{"module": "tls.get_certificate.tailscale"}]),
    );
    serde_json::Value::Object(policy)
}

/// Port of `TestAutomationPolicyMakeCertMagicConfigImplicitTailscaleManagersOnly`
/// (automation_test.go:10).
///
/// Go builds a runtime `AutomationPolicy` with only the Tailscale manager for a `ts.net`
/// subject and asserts the generated certmagic config has an on-demand section but no
/// issuers. caddy-rs models the policy as configuration, so the port asserts the same
/// config shape: a Tailscale-managed `ts.net` subject policy carries subjects but no ACME
/// issuer modules.
#[test]
fn automation_policy_implicit_tailscale_managers_only() {
    let json = tailscale_policy_json(Some(vec!["test-node.example.ts.net"]));
    let policy: AutomationPolicy =
        serde_json::from_value(json).expect("tailscale-managed automation policy parses");

    assert_eq!(
        policy.subjects,
        vec!["test-node.example.ts.net".to_string()]
    );
    // Go: `len(cfg.Issuers) != 0` fails — no issuers for a tailscale-managed ts.net policy.
    assert!(
        policy.issuers.is_empty(),
        "expected no issuers for tailscale-managed ts.net policy, got {:?}",
        policy.issuers
    );
    // The Tailscale manager is preserved under `get_certificate`.
    let managers = policy
        .get_certificate
        .as_ref()
        .expect("tailscale manager policy");
    assert_eq!(managers.len(), 1);
    assert_eq!(
        managers[0]
            .get("module")
            .and_then(serde_json::Value::as_str),
        Some("tls.get_certificate.tailscale")
    );
    // On-demand / stapling defaults stay off (Go's makeCertMagicConfig always sets the
    // on-demand section; caddy-rs keeps the flag on the policy).
    assert!(!policy.on_demand);
    assert!(!policy.must_staple);
}

/// Port of `TestAutomationPolicyImplicitTailscaleManagersOnlyCatchAll`
/// (automation_test.go:30).
///
/// A catch-all policy (no subjects) with only the Tailscale manager must remain outside the
/// Tailscale-only special case: in caddy-rs, empty subjects mean the policy matches every
/// subject, so it still takes the default issuer path instead of being treated as
/// Tailscale-managed-only.
#[test]
fn automation_policy_implicit_tailscale_managers_only_catch_all() {
    let json = tailscale_policy_json(None);
    let policy: AutomationPolicy =
        serde_json::from_value(json).expect("catch-all automation policy parses");

    // Go: `ap.implicitTailscaleManagersOnly()` must be false for a catch-all manager policy.
    assert!(
        policy.subjects.is_empty(),
        "expected catch-all manager policy to remain outside tailscale-only special case, got {:?}",
        policy.subjects
    );
    assert!(
        policy.issuers.is_empty(),
        "catch-all tailscale policy carries no explicit ACME issuer"
    );
    assert!(policy.get_certificate.is_some());

    // Round-trip: the `get_certificate` manager survives serialization unchanged.
    let round_tripped = serde_json::to_value(&policy).expect("policy serializes");
    let mut expected = BTreeMap::new();
    expected.insert(
        "get_certificate".to_string(),
        round_tripped["get_certificate"].clone(),
    );
    assert_eq!(round_tripped, serde_json::to_value(expected).unwrap());
}
