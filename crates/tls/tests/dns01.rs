//! Integration tests for DNS-01: configuration → solver → mock transport, end to end.
//!
//! The solver is built from Caddy's `challenges.dns` configuration
//! ([`caddy_rs_tls::dns_providers::build_dns01_solver`]) and driven against a scripted
//! transport that impersonates the Cloudflare API and a DNS-over-HTTPS resolver, so no
//! network access is required.

use caddy_rs_tls::acme::{Challenge, ChallengeStatus, HttpMethod, HttpRequest, HttpResponse};
use caddy_rs_tls::dns::DnsChallengeConfig;
use caddy_rs_tls::dns_providers::build_dns01_solver;
use caddy_rs_tls::solver::{ChallengeHandle, ChallengeSolver, Dns01Solver};
use caddy_rs_tls::{dns01_txt_value, Error, Result};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const CLOUDFLARE_API: &str = "https://api.cloudflare.com/client/v4";
const DOH_ENDPOINT: &str = "https://cloudflare-dns.com/dns-query";

/// One TXT record accepted by the mock provider.
#[derive(Clone, Debug, Default)]
struct TxtRecord {
    fqdn: String,
    value: String,
}

/// Scripted Cloudflare API + DNS-over-HTTPS transport.
#[derive(Debug, Default)]
struct MockTransport {
    requests: Mutex<Vec<HttpRequest>>,
    records: Mutex<Vec<TxtRecord>>,
    doh_visible: Mutex<bool>,
}

impl MockTransport {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            doh_visible: Mutex::new(true),
            ..Default::default()
        })
    }

    fn set_doh_visible(&self, visible: bool) {
        *self.doh_visible.lock().unwrap() = visible;
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().unwrap().clone()
    }

    fn records(&self) -> Vec<TxtRecord> {
        self.records.lock().unwrap().clone()
    }
}

fn json_response(status: u16, body: &Value) -> HttpResponse {
    HttpResponse::with_json(status, body).expect("mock response JSON")
}

fn query_param(url: &str, name: &str) -> Option<String> {
    url.split_once('?')?.1.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == name).then(|| value.to_string())
    })
}

#[async_trait::async_trait]
impl caddy_rs_tls::acme::AcmeTransport for MockTransport {
    async fn request(&self, request: HttpRequest) -> Result<HttpResponse> {
        self.requests.lock().unwrap().push(request.clone());
        let url = &request.url;
        let method = request.method;

        // ---- Cloudflare API -------------------------------------------------------
        if url.starts_with(&format!("{CLOUDFLARE_API}/zones?")) {
            // Any zone lookup resolves to `example.com`, so the provider's longest-suffix
            // candidate walk exercises the fallback to the parent zone.
            return Ok(json_response(
                200,
                &json!({
                    "success": true,
                    "errors": [],
                    "result": [{"id": "zone-1", "name": "example.com"}],
                    "result_info": {"count": 1, "total_pages": 1},
                }),
            ));
        }
        if url.contains("/dns_records/") && method == HttpMethod::Delete {
            self.records.lock().unwrap().clear();
            return Ok(json_response(200, &json!({"success": true})));
        }
        if url.contains("/dns_records") && method == HttpMethod::Post {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or_default();
            self.records.lock().unwrap().push(TxtRecord {
                fqdn: body["name"].as_str().unwrap_or_default().to_string(),
                value: body["content"].as_str().unwrap_or_default().to_string(),
            });
            let fqdn = body["name"].as_str().unwrap_or_default().to_string();
            let value = body["content"].as_str().unwrap_or_default().to_string();
            return Ok(json_response(
                200,
                &json!({"success": true, "errors": [], "result": {"id": "rec-1", "name": fqdn, "content": value, "type": "TXT"}}),
            ));
        }

        // ---- DNS-over-HTTPS -------------------------------------------------------
        if url.starts_with(DOH_ENDPOINT) {
            let name = query_param(url, "name").unwrap_or_default();
            let visible = *self.doh_visible.lock().unwrap();
            let answers: Vec<Value> = if visible {
                self.records
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|record| record.fqdn == name)
                    .map(|record| {
                        json!({"name": record.fqdn, "type": 16, "TTL": 5, "data": format!("\"{}\"", record.value)})
                    })
                    .collect()
            } else {
                Vec::new()
            };
            return Ok(json_response(200, &json!({"Status": 0, "Answer": answers})));
        }

        Err(Error::Issuer(format!("unexpected mock request {method} {url}")))
    }
}

fn dns01_challenge() -> Challenge {
    Challenge {
        challenge_type: "dns-01".to_string(),
        url: "https://acme.test/challenge/1".to_string(),
        status: ChallengeStatus::Pending,
        token: "token-1".to_string(),
        validated: None,
        error: None,
    }
}

fn solver_from_config(config: Value, transport: Arc<MockTransport>) -> Dns01Solver {
    let challenge = DnsChallengeConfig::from_caddy_json(&config).expect("challenge config");
    build_dns01_solver(&challenge, Arc::clone(&transport) as Arc<dyn caddy_rs_tls::acme::AcmeTransport>).expect("solver builds")
}

#[tokio::test]
async fn dns01_presentation_creates_txt_and_waits_for_doh_then_withdraws() {
    let transport = MockTransport::new();
    let solver = solver_from_config(
        json!({
            "provider": {"name": "cloudflare", "api_token": "secret-token"},
            "propagation_timeout": 5_000_000_000_i64,
        }),
        Arc::clone(&transport),
    );

    let handle = solver
        .present("example.com", &dns01_challenge(), "token-1.thumbprint")
        .await
        .expect("DNS-01 presentation should succeed once DoH shows the record");

    let record = match &handle {
        ChallengeHandle::Dns01 { record } => record.clone(),
        other => panic!("unexpected handle {other:?}"),
    };
    assert_eq!(record.fqdn, "_acme-challenge.example.com");
    assert_eq!(record.value, dns01_txt_value("token-1.thumbprint"));

    let requests = transport.requests();
    assert!(
        requests.iter().any(|request| {
            request.url.starts_with(&format!("{CLOUDFLARE_API}/zones?"))
                && query_param(&request.url, "name").as_deref() == Some("example.com")
        }),
        "zone discovery must consult the authoritative zone for the record name: {requests:?}"
    );
    assert!(
        requests.iter().any(|request| request.url.starts_with(DOH_ENDPOINT)),
        "propagation must be checked via DNS-over-HTTPS: {requests:?}"
    );

    solver.withdraw(&handle).await.expect("withdrawal deletes the TXT record");
    assert!(transport.records().is_empty(), "record must be removed on withdrawal");
    assert!(
        transport
            .requests()
            .iter()
            .any(|request| request.method == HttpMethod::Delete && request.url.contains("/dns_records/")),
        "withdrawal must issue a delete request: {:?}",
        transport.requests()
    );
}

#[tokio::test]
async fn dns01_propagation_timeout_deletes_the_txt_record() {
    let transport = MockTransport::new();
    transport.set_doh_visible(false);
    let solver = solver_from_config(
        json!({
            "provider": {"name": "cloudflare", "api_token": "secret-token"},
            "propagation_timeout": 500_000_000_i64,
        }),
        Arc::clone(&transport),
    );

    let error = solver
        .present("example.com", &dns01_challenge(), "token-1.thumbprint")
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("timed out"),
        "expected a propagation timeout, got {error}"
    );
    assert!(transport.records().is_empty(), "record must be removed on timeout");
    assert!(
        transport.requests().iter().any(|request| request.url.starts_with(DOH_ENDPOINT)),
        "DoH must be polled before timing out: {:?}",
        transport.requests()
    );
}
