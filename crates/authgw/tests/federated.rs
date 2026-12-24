//! Integration tests for the federated OIDC source (T-AUTHGW-020).
//!
//! A fixture IdP runs in-process behind [`UpstreamHttp`]: it serves a
//! discovery document, a JWKS set built from a freshly generated RSA key, and
//! a token response injected per test. Every upstream fetch passes through
//! the fetch-policy gate, so the redirect and private-IP defences, the
//! discovery/JWKS caches, and the PKCE + RFC 9207 `iss` validation are all
//! exercised end to end.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use caddy_rs_authgw::federated::{
    AuthorizationRequest, AuthorizationResponse, FederatedError, FederatedIdentity,
    FederatedSource, IdentityMapper, OidcClient, OidcConfig,
};
use caddy_rs_authgw::fetch_policy::{
    FetchError, FetchPolicy, FetchResponse, HostResolver, ManualClock, TimeSource, UpstreamHttp,
};
use getrandom::SysRng;
// Same path keyring.rs uses: `rsa` re-exports only `BoxedUint`, while `ByteOrder` and the
// `Encoding` trait come through the elliptic-curve stack (crypto-bigint 0.7 either way).
use p256::elliptic_curve::bigint::{ByteOrder, Encoding as _};
use rsa::{traits::PublicKeyParts as _, PrivateKey};
use url::Url;

const ISSUER: &str = "https://idp.example.com";
const DISCOVERY_URL: &str = "https://idp.example.com/.well-known/openid-configuration";
const JWKS_URL: &str = "https://idp.example.com/.well-known/jwks.json";
const TOKEN_URL: &str = "https://idp.example.com/token";
const AUTH_URL: &str = "https://idp.example.com/authorize";
const KID: &str = "idp-kid";
const CLIENT_ID: &str = "my-client";
const REDIRECT_URI: &str = "https://gw.example.com/callback";
const SUBJECT: &str = "user-42";
const CLOCK_START: u64 = 1_700_000_000;

// ---------------------------------------------------------------------------
// Fixture IdP
// ---------------------------------------------------------------------------

/// In-process IdP: routes requests by URL, records every hit, and serves a
/// token response injected by the test under test.
struct FixtureIdP {
    discovery: Mutex<String>,
    jwks: Mutex<String>,
    token: Mutex<Option<String>>,
    discovery_redirects: Mutex<bool>,
    hits: Mutex<Vec<String>>,
}

impl FixtureIdP {
    fn new(jwks: String) -> Self {
        Self {
            discovery: Mutex::new(discovery_body()),
            jwks: Mutex::new(jwks),
            token: Mutex::new(None),
            discovery_redirects: Mutex::new(false),
            hits: Mutex::new(Vec::new()),
        }
    }

    fn set_token(&self, body: &str) {
        *self.token.lock().expect("token lock") = Some(body.to_string());
    }

    /// Make the discovery endpoint answer with a redirect (must NOT be
    /// followed by the fetch policy).
    fn redirect_discovery(&self) {
        *self.discovery_redirects.lock().expect("redirect lock") = true;
    }

    fn hits(&self) -> Vec<String> {
        self.hits.lock().expect("hits lock").clone()
    }
}

#[async_trait]
impl UpstreamHttp for FixtureIdP {
    async fn get(&self, url: &Url) -> Result<FetchResponse, FetchError> {
        self.hits
            .lock()
            .expect("hits lock")
            .push(format!("GET {url}"));
        if url.as_str() == DISCOVERY_URL {
            if *self.discovery_redirects.lock().expect("redirect lock") {
                return Ok(FetchResponse {
                    status: 302,
                    location: Some(format!("{DISCOVERY_URL}?moved=1")),
                    body: Vec::new(),
                });
            }
            return Ok(ok(self.discovery.lock().expect("discovery lock").clone()));
        }
        if url.as_str() == JWKS_URL {
            return Ok(ok(self.jwks.lock().expect("jwks lock").clone()));
        }
        Err(FetchError::Transport(format!(
            "fixture: no route for GET {url}"
        )))
    }

    async fn post(
        &self,
        url: &Url,
        _content_type: &str,
        _body: &[u8],
    ) -> Result<FetchResponse, FetchError> {
        self.hits
            .lock()
            .expect("hits lock")
            .push(format!("POST {url}"));
        if url.as_str() == TOKEN_URL {
            let token = self
                .token
                .lock()
                .expect("token lock")
                .clone()
                .expect("fixture: token response not injected");
            return Ok(ok(token));
        }
        Err(FetchError::Transport(format!(
            "fixture: no route for POST {url}"
        )))
    }
}

#[async_trait]
impl UpstreamHttp for FixtureBackend {
    async fn get(&self, url: &Url) -> Result<FetchResponse, FetchError> {
        self.0.get(url).await
    }

    async fn post(
        &self,
        url: &Url,
        content_type: &str,
        body: &[u8],
    ) -> Result<FetchResponse, FetchError> {
        self.0.post(url, content_type, body).await
    }
}

/// Newtype backend: lets tests keep an [`Arc<FixtureIdP>`] handle for
/// injecting token responses while the client owns the transport.
struct FixtureBackend(Arc<FixtureIdP>);

fn ok(body: String) -> FetchResponse {
    FetchResponse {
        status: 200,
        location: None,
        body: body.into_bytes(),
    }
}

fn discovery_body() -> String {
    serde_json::json!({
        "issuer": ISSUER,
        "authorization_endpoint": AUTH_URL,
        "token_endpoint": TOKEN_URL,
        "jwks_uri": JWKS_URL,
        "id_token_signing_alg_values_supported": ["RS256"],
        "code_challenge_methods_supported": ["S256"],
    })
    .to_string()
}

// ---------------------------------------------------------------------------
// Resolver, keys, token signing
// ---------------------------------------------------------------------------

struct FixedResolver(Vec<IpAddr>);

#[async_trait]
impl HostResolver for FixedResolver {
    async fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, FetchError> {
        Ok(self.0.clone())
    }
}

/// Fixture RSA key material: PKCS#1 DER for signing, base64url components
/// for the JWKS document.
struct FixtureKeys {
    private: PrivateKey,
    n_b64: String,
    e_b64: String,
}

fn generate_keys() -> FixtureKeys {
    let mut rng = SysRng;
    let private = PrivateKey::new(&mut rng, 2048).expect("RSA-2048 keygen");
    let n = private.n().to_bytes(ByteOrder::BigEndian);
    let e = private.e().to_bytes(ByteOrder::BigEndian);
    FixtureKeys {
        n_b64: URL_SAFE_NO_PAD.encode(strip_leading_zeros(&n)),
        e_b64: URL_SAFE_NO_PAD.encode(strip_leading_zeros(&e)),
        private,
    }
}

/// JWK `n`/`e` are the unsigned big-endian magnitude with no leading zero bytes
/// (same convention as the keyring's JWKS export).
fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

fn jwks_body(kid: &str, n: &str, e: &str) -> String {
    serde_json::json!({
        "keys": [{ "kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": n, "e": e }],
    })
    .to_string()
}

fn sign_id_token(keys: &FixtureKeys, nonce: &str, amr: &[&str], acr: Option<&str>) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs();
    let mut claims = serde_json::json!({
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": SUBJECT,
        "iat": now,
        "exp": now + 3600,
        "nonce": nonce,
    });
    claims["amr"] = serde_json::json!(amr);
    if let Some(acr) = acr {
        claims["acr"] = serde_json::json!(acr);
    }
    use rsa::pkcs1::EncodeRsaPrivateKey as _;
    let der = keys.private.to_pkcs1_der().expect("PKCS#1 encode");
    let key = jsonwebtoken::EncodingKey::from_rsa_der(der.as_bytes());
    let header = jsonwebtoken::Header {
        alg: jsonwebtoken::Algorithm::RS256,
        kid: Some(KID.to_string()),
        ..Default::default()
    };
    jsonwebtoken::encode(&header, &claims, &key).expect("id_token signing")
}

fn token_body(id_token: &str) -> String {
    serde_json::json!({
        "access_token": "fixture-access-token",
        "token_type": "Bearer",
        "expires_in": 3600,
        "id_token": id_token,
    })
    .to_string()
}

/// PKCE S256 challenge of a verifier (recomputed here to prove `begin` did
/// the same).
fn s256(verifier: &str) -> String {
    use sha2::Digest as _;
    URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(verifier.as_bytes()))
}

// ---------------------------------------------------------------------------
// Client assembly
// ---------------------------------------------------------------------------

fn client(
    fixture: &Arc<FixtureIdP>,
    clock: ManualClock,
    addrs: Vec<IpAddr>,
) -> OidcClient<FixtureBackend> {
    let clock: Arc<dyn TimeSource> = Arc::new(clock);
    OidcClient::new(
        OidcConfig {
            issuer: ISSUER.to_string(),
            client_id: CLIENT_ID.to_string(),
            scopes: vec!["openid".to_string()],
        },
        FetchPolicy::new(Duration::from_secs(3000), 1),
        FixtureBackend(Arc::clone(fixture)),
        Box::new(FixedResolver(addrs)),
        clock,
    )
}

fn public_addrs() -> Vec<IpAddr> {
    vec!["93.184.216.34".parse().expect("public ip")]
}

fn public_client(fixture: &Arc<FixtureIdP>) -> OidcClient<FixtureBackend> {
    client(
        &fixture,
        ManualClock::new(Duration::from_secs(CLOCK_START)),
        public_addrs(),
    )
}

fn ok_response(req: &AuthorizationRequest) -> AuthorizationResponse {
    AuthorizationResponse {
        code: Some("auth-code".into()),
        state: Some(req.state.clone()),
        iss: Some(ISSUER.into()),
        error: None,
    }
}

fn query(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn begin_mints_pkce_authorization_url() {
    let keys = generate_keys();
    let fixture = Arc::new(FixtureIdP::new(jwks_body(KID, &keys.n_b64, &keys.e_b64)));
    let client = public_client(&fixture);

    assert_eq!(client.source_id(), ISSUER);
    let req = client.begin(REDIRECT_URI).await.expect("begin");

    let url = Url::parse(&req.url).expect("begin url parses");
    assert_eq!(url.scheme(), "https");
    assert_eq!(url.host_str(), Some("idp.example.com"));
    assert_eq!(url.path(), "/authorize");
    assert_eq!(query(&url, "client_id").as_deref(), Some(CLIENT_ID));
    assert_eq!(query(&url, "redirect_uri").as_deref(), Some(REDIRECT_URI));
    assert_eq!(query(&url, "response_type").as_deref(), Some("code"));
    assert_eq!(query(&url, "scope").as_deref(), Some("openid"));
    assert_eq!(query(&url, "state").as_deref(), Some(req.state.as_str()));
    assert_eq!(query(&url, "nonce").as_deref(), Some(req.nonce.as_str()));
    assert_eq!(
        query(&url, "code_challenge").as_deref(),
        Some(s256(&req.pkce_verifier).as_str())
    );
    assert_eq!(
        query(&url, "code_challenge_method").as_deref(),
        Some("S256")
    );
    // State/nonce/verifier are distinct 32-byte random values.
    assert_ne!(req.state, req.nonce);
    assert_ne!(req.state, req.pkce_verifier);
}

#[tokio::test]
async fn happy_path_round_trip() {
    let keys = generate_keys();
    let fixture = Arc::new(FixtureIdP::new(jwks_body(KID, &keys.n_b64, &keys.e_b64)));
    let client = public_client(&fixture);

    let req = client.begin(REDIRECT_URI).await.expect("begin");
    let id_token = sign_id_token(&keys, &req.nonce, &["pwd", "swk", "mfa"], Some("2"));
    fixture.set_token(&token_body(&id_token));

    let identity: FederatedIdentity = client.complete(ok_response(&req)).await.expect("complete");

    assert_eq!(identity.subject, SUBJECT);
    assert_eq!(identity.issuer, ISSUER);
    // Standard table: pwd->password, swk->passkey, mfa->otp; unknown passthrough.
    assert_eq!(identity.amr, vec!["password", "passkey", "otp"]);
    assert_eq!(identity.acr.as_deref(), Some("2"));
    assert_eq!(identity.claims["sub"], serde_json::json!(SUBJECT));
    assert_eq!(identity.claims["nonce"], serde_json::json!(req.nonce));

    // Discovery is cached across begin+complete: exactly one discovery GET.
    let hits = fixture.hits();
    let discoveries = hits
        .iter()
        .filter(|h| h.starts_with("GET https://idp.example.com/.well-known/openid-configuration"))
        .count();
    assert_eq!(discoveries, 1, "hits: {hits:?}");
    assert!(hits.iter().any(|h| h == &format!("POST {TOKEN_URL}")));
    assert!(hits.iter().any(|h| h == &format!("GET {JWKS_URL}")));
}

#[tokio::test]
async fn wrong_state_rejected() {
    let keys = generate_keys();
    let fixture = Arc::new(FixtureIdP::new(jwks_body(KID, &keys.n_b64, &keys.e_b64)));
    let client = public_client(&fixture);

    client.begin(REDIRECT_URI).await.expect("begin");
    let resp = AuthorizationResponse {
        code: Some("auth-code".into()),
        state: Some("attacker-state".into()),
        iss: Some(ISSUER.into()),
        error: None,
    };
    let err = client.complete(resp).await.expect_err("forged state");
    match err {
        FederatedError::UnknownState { state } => assert_eq!(state, "attacker-state"),
        other => panic!("expected UnknownState, got {other:?}"),
    }
}

#[tokio::test]
async fn state_is_single_use() {
    let keys = generate_keys();
    let fixture = Arc::new(FixtureIdP::new(jwks_body(KID, &keys.n_b64, &keys.e_b64)));
    let client = public_client(&fixture);

    let req = client.begin(REDIRECT_URI).await.expect("begin");
    let id_token = sign_id_token(&keys, &req.nonce, &["pwd"], None);
    fixture.set_token(&token_body(&id_token));

    client
        .complete(ok_response(&req))
        .await
        .expect("first complete");
    let err = client
        .complete(ok_response(&req))
        .await
        .expect_err("replayed state");
    assert!(matches!(err, FederatedError::UnknownState { .. }));
}

#[tokio::test]
async fn state_expires_after_ttl() {
    let keys = generate_keys();
    let fixture = Arc::new(FixtureIdP::new(jwks_body(KID, &keys.n_b64, &keys.e_b64)));
    let clock = ManualClock::new(Duration::from_secs(CLOCK_START));
    let client = client(&fixture, clock.clone(), public_addrs());

    let req = client.begin(REDIRECT_URI).await.expect("begin");
    clock.advance(Duration::from_secs(601)); // PENDING_TTL is 600s.

    let err = client
        .complete(ok_response(&req))
        .await
        .expect_err("expired state");
    match err {
        FederatedError::StateExpired { state } => assert_eq!(state, req.state),
        other => panic!("expected StateExpired, got {other:?}"),
    }
}

#[tokio::test]
async fn wrong_nonce_rejected() {
    let keys = generate_keys();
    let fixture = Arc::new(FixtureIdP::new(jwks_body(KID, &keys.n_b64, &keys.e_b64)));
    let client = public_client(&fixture);

    let req = client.begin(REDIRECT_URI).await.expect("begin");
    let id_token = sign_id_token(&keys, "wrong-nonce", &["pwd"], None);
    fixture.set_token(&token_body(&id_token));

    let err = client
        .complete(ok_response(&req))
        .await
        .expect_err("wrong nonce");
    assert!(matches!(err, FederatedError::NonceMismatch));
}

#[tokio::test]
async fn missing_iss_rejected() {
    let keys = generate_keys();
    let fixture = Arc::new(FixtureIdP::new(jwks_body(KID, &keys.n_b64, &keys.e_b64)));
    let client = public_client(&fixture);

    let req = client.begin(REDIRECT_URI).await.expect("begin");
    let mut resp = ok_response(&req);
    resp.iss = None;
    let err = client.complete(resp).await.expect_err("missing iss");
    assert!(matches!(err, FederatedError::MissingIss));
}

#[tokio::test]
async fn wrong_iss_rejected() {
    let keys = generate_keys();
    let fixture = Arc::new(FixtureIdP::new(jwks_body(KID, &keys.n_b64, &keys.e_b64)));
    let client = public_client(&fixture);

    let req = client.begin(REDIRECT_URI).await.expect("begin");
    let mut resp = ok_response(&req);
    resp.iss = Some("https://evil.example.com".into());
    let err = client.complete(resp).await.expect_err("mix-up iss");
    match err {
        FederatedError::IssMismatch { expected, got } => {
            assert_eq!(expected, ISSUER);
            assert_eq!(got, "https://evil.example.com");
        }
        other => panic!("expected IssMismatch, got {other:?}"),
    }
}

#[tokio::test]
async fn upstream_error_param_rejected() {
    let keys = generate_keys();
    let fixture = Arc::new(FixtureIdP::new(jwks_body(KID, &keys.n_b64, &keys.e_b64)));
    let client = public_client(&fixture);

    let req = client.begin(REDIRECT_URI).await.expect("begin");
    let resp = AuthorizationResponse {
        code: None,
        state: Some(req.state.clone()),
        iss: Some(ISSUER.into()),
        error: Some("access_denied".into()),
    };
    let err = client.complete(resp).await.expect_err("upstream error");
    match err {
        FederatedError::AuthorizationError { error } => assert_eq!(error, "access_denied"),
        other => panic!("expected AuthorizationError, got {other:?}"),
    }
}

#[tokio::test]
async fn missing_code_and_state_rejected() {
    let keys = generate_keys();
    let fixture = Arc::new(FixtureIdP::new(jwks_body(KID, &keys.n_b64, &keys.e_b64)));
    let client = public_client(&fixture);

    let req = client.begin(REDIRECT_URI).await.expect("begin");

    let no_code = AuthorizationResponse {
        code: None,
        state: Some(req.state.clone()),
        iss: Some(ISSUER.into()),
        error: None,
    };
    let err = client.complete(no_code).await.expect_err("missing code");
    match err {
        FederatedError::AuthorizationError { error } => assert_eq!(error, "missing code"),
        other => panic!("expected AuthorizationError, got {other:?}"),
    }

    let no_state = AuthorizationResponse {
        code: Some("auth-code".into()),
        state: None,
        iss: Some(ISSUER.into()),
        error: None,
    };
    let err = client.complete(no_state).await.expect_err("missing state");
    match err {
        FederatedError::AuthorizationError { error } => assert_eq!(error, "missing state"),
        other => panic!("expected AuthorizationError, got {other:?}"),
    }
}

#[tokio::test]
async fn token_endpoint_error_rejected() {
    let keys = generate_keys();
    let fixture = Arc::new(FixtureIdP::new(jwks_body(KID, &keys.n_b64, &keys.e_b64)));
    let client = public_client(&fixture);

    let req = client.begin(REDIRECT_URI).await.expect("begin");
    fixture.set_token(r#"{"error":"invalid_grant","error_description":"expired code"}"#);

    let err = client
        .complete(ok_response(&req))
        .await
        .expect_err("token error");
    match err {
        FederatedError::TokenExchange { status, body } => {
            assert_eq!(status, 200);
            assert_eq!(body, "expired code");
        }
        other => panic!("expected TokenExchange, got {other:?}"),
    }
}

#[tokio::test]
async fn missing_id_token_rejected() {
    let keys = generate_keys();
    let fixture = Arc::new(FixtureIdP::new(jwks_body(KID, &keys.n_b64, &keys.e_b64)));
    let client = public_client(&fixture);

    let req = client.begin(REDIRECT_URI).await.expect("begin");
    fixture.set_token(r#"{"access_token":"at","token_type":"Bearer"}"#);

    let err = client
        .complete(ok_response(&req))
        .await
        .expect_err("no id_token");
    assert!(matches!(err, FederatedError::MissingIdToken));
}

#[tokio::test]
async fn discovery_redirect_not_followed() {
    let keys = generate_keys();
    let fixture = Arc::new(FixtureIdP::new(jwks_body(KID, &keys.n_b64, &keys.e_b64)));
    fixture.redirect_discovery();
    let client = public_client(&fixture);

    let err = client.begin(REDIRECT_URI).await.expect_err("redirect");
    match err {
        FederatedError::Fetch(FetchError::Redirect { status, location }) => {
            assert_eq!(status, 302);
            assert!(location.starts_with(DISCOVERY_URL), "location: {location}");
        }
        other => panic!("expected Fetch(Redirect), got {other:?}"),
    }
}

#[tokio::test]
async fn private_ip_fetch_blocked() {
    let keys = generate_keys();
    let fixture = Arc::new(FixtureIdP::new(jwks_body(KID, &keys.n_b64, &keys.e_b64)));
    // Resolver answers with the loopback address: the SSRF gate must fire
    // before the transport is touched.
    let client = client(
        &fixture,
        ManualClock::new(Duration::from_secs(CLOCK_START)),
        loopback(),
    );

    let err = client.begin(REDIRECT_URI).await.expect_err("private ip");
    match err {
        FederatedError::Fetch(FetchError::NonPublicIp { host, ip }) => {
            assert_eq!(host, "idp.example.com");
            assert!(ip.is_loopback());
        }
        other => panic!("expected Fetch(NonPublicIp), got {other:?}"),
    }
}

fn loopback() -> Vec<IpAddr> {
    vec![IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))]
}

#[tokio::test]
async fn custom_mapper_applied() {
    let keys = generate_keys();
    let fixture = Arc::new(FixtureIdP::new(jwks_body(KID, &keys.n_b64, &keys.e_b64)));
    let client = public_client(&fixture);
    let client = client.with_mapper(IdentityMapper::new(
        HashMap::from([("pwd".to_string(), "pw".to_string())]),
        HashMap::from([("2".to_string(), "high".to_string())]),
    ));

    let req = client.begin(REDIRECT_URI).await.expect("begin");
    let id_token = sign_id_token(&keys, &req.nonce, &["pwd", "mfa"], Some("2"));
    fixture.set_token(&token_body(&id_token));

    let identity = client.complete(ok_response(&req)).await.expect("complete");
    // "pwd" maps to "pw"; unknown "mfa" passes through unchanged.
    assert_eq!(identity.amr, vec!["pw", "mfa"]);
    assert_eq!(identity.acr.as_deref(), Some("high"));
}

#[tokio::test]
async fn unknown_kid_refetches_then_fails() {
    // JWKS serves only a different kid: the gate refetches once under the cap
    // and then reports KeyNotFound.
    let keys = generate_keys();
    let fixture = Arc::new(FixtureIdP::new(jwks_body(
        "other-kid",
        &keys.n_b64,
        &keys.e_b64,
    )));
    let client = public_client(&fixture);

    let req = client.begin(REDIRECT_URI).await.expect("begin");
    let id_token = sign_id_token(&keys, &req.nonce, &["pwd"], None);
    fixture.set_token(&token_body(&id_token));

    let err = client
        .complete(ok_response(&req))
        .await
        .expect_err("unknown kid");
    match err {
        FederatedError::KeyNotFound(kid) => assert_eq!(kid, KID),
        other => panic!("expected KeyNotFound, got {other:?}"),
    }
    // One initial fetch + one capped refetch.
    let jwks_hits = fixture
        .hits()
        .iter()
        .filter(|h| h.starts_with(&format!("GET {JWKS_URL}")))
        .count();
    assert_eq!(jwks_hits, 2);
}
