//! Real-router tests for `http.handlers.acme_server` (T-TLS-085).
//!
//! These exercise the module through [`RouterBuilder`], so the registry wiring, the data-directory
//! contract and the pass-through behaviour of a handler that only owns `<path_prefix>*` are
//! covered in addition to the protocol unit tests in `src/acme_server.rs`.

use std::path::Path;

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::Bytes;
use caddy_rs_http::{Request, Response, Router, RouterBuilder};
use caddy_rs_http::acme_server::{AcmeServerHandler, Http01Transport};
use caddy_rs_http::types::Handler;
use caddy_rs_tls::{
    dns01_record_name, dns01_txt_value, AccountKey, CertificateRequest, InternalIssuer,
    MemoryAcmeStorage, MemoryStorage,
};
use caddy_rs_tls::acme::sign_jws;
use http::{header, HeaderValue, Method, StatusCode, Uri};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

fn request(method: Method, path: &str, host: &str) -> Request {
    let mut request = Request::new(method, path.parse::<Uri>().expect("request URI"));
    request
        .headers
        .insert(header::HOST, host.parse().expect("host header"));
    request
}

fn routes(handler: Value) -> Value {
    json!([{
        "handle": [
            handler,
            {"handler": "static_response", "body": "next handler"}
        ]
    }])
}

fn build(routes: &Value, data_root: Option<&Path>) -> caddy_rs_http::Result<Router> {
    let mut builder = RouterBuilder::new();
    if let Some(root) = data_root {
        builder = builder.with_acme_server_data_root(root);
    }
    builder.build(routes.as_array().expect("routes array"))
}

#[tokio::test]
async fn undeclared_authority_ids_are_rejected_like_caddy() {
    // Caddy resolves `acme_server.ca` through the PKI app: `local` is provisioned on demand, any
    // other id must be declared in `apps.pki.certificate_authorities`, otherwise validation fails
    // with "no certificate authority configured with id".
    let directory = tempfile::tempdir().expect("data directory");
    let declared = |ids: &[&str]| {
        ids.iter()
            .map(|id| {
                (
                    (*id).to_string(),
                    caddy_rs_http::router::AcmeServerAuthority::default(),
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let build_with = |ca: &str,
                      authorities: std::collections::BTreeMap<
        String,
        caddy_rs_http::router::AcmeServerAuthority,
    >| {
        RouterBuilder::new()
            .with_acme_server_data_root(directory.path())
            .with_acme_server_authorities(authorities)
            .build(
                routes(json!({"handler": "acme_server", "ca": ca}))
                    .as_array()
                    .expect("routes array"),
            )
    };

    let error = match build_with("nested-ca", declared(&[])) {
        Ok(_) => panic!("an undeclared authority id must be rejected"),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("no certificate authority configured with id: nested-ca"),
        "{error}"
    );

    build_with("nested-ca", declared(&["nested-ca"])).expect("a declared authority is accepted");
    build_with("local", declared(&[])).expect("`local` is always provisioned on demand");
    // An empty `ca` means the default `local` authority in Caddy, so it must not be treated as an
    // undeclared id.
    build_with("", declared(&[])).expect("an empty `ca` is the default local authority");
}

async fn body_text(response: &Response) -> String {
    String::from_utf8_lossy(&response.body).into_owned()
}

#[tokio::test]
async fn router_serves_the_directory_and_passes_other_paths_through() {
    let directory = tempfile::tempdir().expect("data directory");
    let router = build(
        &routes(json!({"handler": "acme_server"})),
        Some(directory.path()),
    )
    .expect("acme_server builds");

    let response = router
        .handle(request(Method::GET, "/acme/local/directory", "acme.test"))
        .await
        .expect("router serves");
    assert_eq!(response.status, StatusCode::OK);
    let body: Value = serde_json::from_slice(&response.body).expect("directory JSON");
    assert_eq!(body["newNonce"], "https://acme.test/acme/local/new-nonce");
    assert_eq!(body["newOrder"], "https://acme.test/acme/local/new-order");

    // Requests outside the configured prefix are passed to the next handler in the chain.
    let response = router
        .handle(request(Method::GET, "/not-acme", "acme.test"))
        .await
        .expect("router serves");
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(body_text(&response).await, "next handler");
}

#[tokio::test]
async fn router_build_contract_for_dns_01() {
    let error = build(&routes(json!({"handler": "acme_server"})), None)
        .err()
        .expect("a router without a data directory must not build acme_server");
    assert!(
        error
            .to_string()
            .contains("requires a Caddy filesystem data directory"),
        "{error}"
    );

    let directory = tempfile::tempdir().expect("data directory");
    // dns-01 is now offered at configuration load; resolver-based validation uses a fixed
    // DNS-over-HTTPS endpoint, so `resolvers` is accepted (and unused for routing).
    let _router = build(
        &routes(json!({"handler": "acme_server", "challenges": ["dns-01"]})),
        Some(directory.path()),
    )
    .expect("dns-01 is accepted at configuration load");
    let _router = build(
        &routes(json!({"handler": "acme_server", "resolvers": ["1.1.1.1:53"]})),
        Some(directory.path()),
    )
    .expect("resolvers are accepted");
    let _router = build(
        &routes(json!({"handler": "acme_server", "challenges": ["dns-01"], "resolvers": ["1.1.1.1:53"]})),
        Some(directory.path()),
    )
    .expect("dns-01 with resolvers is accepted");
}

/// A scripted transport: every fetch returns the configured status/body and records the URL.
#[derive(Debug, Default)]
struct MockTransport {
    requests: Mutex<Vec<String>>,
    status: Mutex<u16>,
    body: Mutex<Option<String>>,
}

impl MockTransport {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            status: Mutex::new(200),
            ..Default::default()
        })
    }

    fn set_body(&self, body: impl Into<String>) {
        *self.body.lock().unwrap() = Some(body.into());
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

#[async_trait]
impl Http01Transport for MockTransport {
    async fn fetch_with_headers(
        &self,
        url: &str,
        _headers: &[(&str, &str)],
    ) -> std::result::Result<caddy_rs_http::acme_server::Http01Fetch, String> {
        self.requests.lock().unwrap().push(url.to_string());
        Ok(caddy_rs_http::acme_server::Http01Fetch {
            status: *self.status.lock().unwrap(),
            body: self.body.lock().unwrap().clone().unwrap_or_default().into_bytes(),
        })
    }
}

/// Minimal ACME client talking to the handler directly (no network, real JWS signatures).
struct AcmeClient<'a> {
    handler: &'a AcmeServerHandler,
    key: AccountKey,
    kid: Option<String>,
    nonce: Option<String>,
}

impl<'a> AcmeClient<'a> {
    async fn new(handler: &'a AcmeServerHandler) -> Self {
        let mut client = Self {
            handler,
            key: AccountKey::generate().expect("account key"),
            kid: None,
            nonce: None,
        };
        client.refresh_nonce().await;
        client
    }

    fn thumbprint(&self) -> String {
        self.key.thumbprint().expect("jwk thumbprint")
    }

    async fn refresh_nonce(&mut self) {
        let response = self.get("/new-nonce").await;
        self.nonce = replay_nonce(&response);
        assert!(self.nonce.is_some(), "new-nonce must return Replay-Nonce");
    }

    /// POST a JWS body to `path` (which includes the `/acme/local` prefix), recording the
    /// replay nonce and account location the handler advertises.
    async fn post(&mut self, path: &str, payload: &Value) -> Response {
        let bytes = serde_json::to_vec(payload).expect("payload JSON");
        self.post_raw(path, &bytes).await
    }

    /// POST with an empty body (used for `POST-as-GET` endpoints).
    async fn post_as_get(&mut self, path: &str) -> Response {
        self.post_raw(path, &[]).await
    }

    async fn get(&mut self, path: &str) -> Response {
        let url = format!("{BASE}{PREFIX}{path}").parse::<Uri>().expect("request URI");
        let mut request = Request::new(Method::GET, url);
        request
            .headers
            .insert(header::HOST, HeaderValue::from_static("acme.test"));
        let outcome = self.handler.handle(request).await.expect("handler serves");
        let response = match outcome {
            caddy_rs_http::Outcome::Respond(response) => response,
            other => panic!("unexpected outcome {other:?}"),
        };
        self.nonce = replay_nonce(&response);
        response
    }

    async fn post_raw(&mut self, path: &str, body: &[u8]) -> Response {
        let url = format!("{BASE}{PREFIX}{path}").parse::<Uri>().expect("request URI");
        let url_str = url.to_string();
        let signed = sign_jws(
            &self.key,
            self.kid.as_deref(),
            self.nonce.as_deref(),
            &url_str,
            body,
        )
        .expect("sign JWS");
        let mut request = Request::new(Method::POST, url);
        request
            .headers
            .insert(header::HOST, HeaderValue::from_static("acme.test"));
        request.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/jose+json"),
        );
        request.body = Bytes::from(signed);
        let outcome = self.handler.handle(request).await.expect("handler serves");
        let response = match outcome {
            caddy_rs_http::Outcome::Respond(response) => response,
            other => panic!("unexpected outcome {other:?}"),
        };
        self.nonce = replay_nonce(&response);
        if self.kid.is_none() {
            self.kid = response
                .headers
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .map(str::to_string);
        }
        response
    }
}

fn replay_nonce(response: &Response) -> Option<String> {
    response
        .headers
        .get(header::HeaderName::from_static("replay-nonce"))
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

const BASE: &str = "https://acme.test";
const PREFIX: &str = "/acme/local";

/// Path of an ACME URL advertised by the handler (the advertised origin is `BASE`, including
/// the `/acme/local` prefix).
fn acme_path(url: &str) -> &str {
    url.strip_prefix(BASE)
        .and_then(|path| path.strip_prefix(PREFIX))
        .expect("advertised ACME origin")
}

#[tokio::test]
async fn dns_01_issuance_through_mock_ca() {
    let issuer = Arc::new(InternalIssuer::new(
        Arc::new(MemoryAcmeStorage::new()),
        Box::new(MemoryStorage::new()),
    ));
    let transport = MockTransport::new();
    let handler = AcmeServerHandler::from_json_with(
        &json!({"handler": "acme_server", "challenges": ["dns-01"]}),
        "test",
        Arc::clone(&issuer),
        Arc::clone(&transport) as Arc<dyn Http01Transport>,
    )
    .expect("dns-01 configuration loads");

    let mut client = AcmeClient::new(&handler).await;

    // Register an account.
    let response = client
        .post("/new-account", &json!({"termsOfServiceAgreed": true}))
        .await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", body_text(&response).await);
    assert!(client.kid.is_some(), "new-account must advertise the account URL");

    // Create an order for `example.com`: only the dns-01 challenge is offered.
    let response = client
        .post(
            "/new-order",
            &json!({"identifiers": [{"type": "dns", "value": "example.com"}]}),
        )
        .await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", body_text(&response).await);
    let order: Value = serde_json::from_slice(&response.body).expect("order JSON");
    let authorization_url = order["authorizations"][0]
        .as_str()
        .expect("authorization URL");

    // Follow the authorization: the offered challenge must be dns-01.
    let response = client.post_as_get(acme_path(authorization_url)).await;
    assert_eq!(response.status, StatusCode::OK, "{}", body_text(&response).await);
    let authorization: Value = serde_json::from_slice(&response.body).expect("authorization JSON");
    let challenge = &authorization["challenges"][0];
    assert_eq!(challenge["type"], "dns-01");
    let token = challenge["token"].as_str().expect("challenge token");
    let challenge_url = challenge["url"].as_str().expect("challenge URL");

    // Publish the TXT value the CA expects, then let the CA validate via DNS-over-HTTPS.
    let key_authorization = format!("{token}.{}", client.thumbprint());
    let expected_txt = dns01_txt_value(&key_authorization);
    let fqdn = dns01_record_name("example.com");
    transport.set_body(
        serde_json::to_string(&json!({
            "Status": 0,
            "Answer": [
                {"name": fqdn, "type": 16, "TTL": 5, "data": format!("\"{expected_txt}\"")}
            ]
        }))
        .unwrap(),
    );
    let response = client.post(acme_path(challenge_url), &json!({})).await;
    assert_eq!(response.status, StatusCode::OK, "{}", body_text(&response).await);
    let challenge: Value = serde_json::from_slice(&response.body).expect("challenge JSON");
    assert_eq!(challenge["status"], "valid", "{}", body_text(&response).await);

    // The order is ready once the authorization is valid.
    let order_id = order["id"].as_str().expect("order id");
    let response = client.post_as_get(&format!("/order/{order_id}")).await;
    let order: Value = serde_json::from_slice(&response.body).expect("order JSON");
    assert_eq!(order["status"], "ready", "{}", body_text(&response).await);

    // Finalize with a CSR for the same identifier.
    let csr = CertificateRequest::generate(&["example.com".to_string()]).unwrap();
    let response = client
        .post(
            &format!("/order/{order_id}/finalize"),
            &json!({"csr": URL_SAFE_NO_PAD.encode(csr.der())}),
        )
        .await;
    assert_eq!(response.status, StatusCode::OK, "{}", body_text(&response).await);
    let order: Value = serde_json::from_slice(&response.body).expect("order JSON");
    assert_eq!(order["status"], "valid", "{}", body_text(&response).await);

    // Download the issued certificate.
    let certificate_url = order["certificate"].as_str().expect("certificate URL");
    let response = client.post_as_get(acme_path(certificate_url)).await;
    assert_eq!(response.status, StatusCode::OK, "{}", body_text(&response).await);
    let certificate_pem = String::from_utf8_lossy(&response.body);
    assert!(
        certificate_pem.contains("BEGIN CERTIFICATE"),
        "expected a PEM certificate, got {}",
        certificate_pem
    );

    // The CA validated via DNS-over-HTTPS for the ACME record name.
    let requests = transport.requests();
    assert!(
        requests.iter().any(|url| {
            url.contains("cloudflare-dns.com/dns-query")
                && url.contains("_acme-challenge.example.com")
                && url.contains("type=TXT")
        }),
        "expected a DNS-over-HTTPS lookup for the TXT record, got {requests:?}"
    );
}

#[tokio::test]
async fn optional_data_root_none_fails_closed_for_non_filesystem_storage() {
    let error = RouterBuilder::new()
        .with_optional_acme_server_data_root(None)
        .build(
            routes(json!({"handler": "acme_server"}))
                .as_array()
                .unwrap(),
        )
        .err()
        .expect("None must not fall back to a relative path");
    assert!(
        error
            .to_string()
            .contains("requires a Caddy filesystem data directory"),
        "{error}"
    );
}
