//! FederatedSource plugin trait and the federated OIDC client.
//!
//! [`FederatedSource`] is the plugin seam the auth gateway uses for upstream
//! identity: `begin()` mints an authorization request (URL + state + nonce +
//! PKCE verifier), `complete()` finishes a callback (code exchange, state/nonce
//! verification, issuer validation, JWKS signature verification) and returns a
//! [`FederatedIdentity`] whose upstream `amr`/`acr` claims are normalized
//! through an [`IdentityMapper`] table.
//!
//! [`OidcClient`] is the reference implementation: OpenID Connect Core +
//! OAuth 2.0 (code flow with PKCE S256) against an upstream IdP.
//!
//! * **Discovery** — `{issuer}/.well-known/openid-configuration`, fetched and
//!   cached through the [`fetch_policy`] gate.
//! * **State/nonce** — per-`state` pending records (nonce, PKCE verifier,
//!   redirect URI, issue time) with a bounded TTL; state is single-use.
//! * **iss response parameter (RFC 9207 §2.3–§2.4)** — the authorization
//!   response must carry `iss` and it must equal the *discovered* issuer
//!   (mix-up defence); the ID token's `iss` claim is checked against the same
//!   discovered issuer.
//! * **Upstream JWKS verify** — the ID token signature is verified against the
//!   upstream JWKS fetched through the policy gate; a kid miss triggers at
//!   most [`FetchPolicy::max_refetches_per_key`](fetch_policy::FetchPolicy::max_refetches_per_key)
//!   refetches.
//!
//! Every upstream HTTP interaction goes through [`UpstreamHttp`] +
//! [`PolicyFetch`], so the whole client is testable against an in-process
//! fixture IdP with no network (`tests/federated.rs`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use getrandom::{fill, SysRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use crate::fetch_policy::{
    FetchError, FetchPolicy, FetchResponse, HostResolver, PolicyFetch, SystemTimeSource,
    TimeSource, UpstreamHttp,
};

/// How long a pending authorization record (state) lives before it is
/// considered stale.
pub const PENDING_TTL: Duration = Duration::from_secs(600);

/// Errors from the federated source boundary.
#[derive(Debug, Error)]
pub enum FederatedError {
    /// Upstream discovery failed or returned a malformed document.
    #[error("oidc discovery failed: {0}")]
    Discovery(String),
    /// The upstream fetch policy / transport refused or failed.
    #[error("upstream fetch failed: {0}")]
    Fetch(#[from] FetchError),
    /// The token endpoint rejected the code exchange.
    #[error("token endpoint rejected the exchange (status {status}): {body}")]
    TokenExchange { status: u16, body: String },
    /// The token response carried no `id_token`.
    #[error("token response missing id_token")]
    MissingIdToken,
    /// The authorization response carried an upstream `error` parameter.
    #[error("authorization response error: {error}")]
    AuthorizationError { error: String },
    /// No pending authorization record for the returned `state` (unknown,
    /// replayed, or expired state).
    #[error("unknown or expired state: {state}")]
    UnknownState { state: String },
    /// The pending record expired before completion.
    #[error("state {state} expired")]
    StateExpired { state: String },
    /// The authorization response omitted the RFC 9207 `iss` parameter.
    #[error("authorization response missing iss parameter (RFC 9207)")]
    MissingIss,
    /// The RFC 9207 `iss` parameter did not match the discovered issuer.
    #[error("iss mismatch (mix-up defence): response {got:?}, discovered {expected:?}")]
    IssMismatch { expected: String, got: String },
    /// The ID token `iss` claim did not match the discovered issuer.
    #[error("id_token iss mismatch: token {got:?}, discovered {expected:?}")]
    IdTokenIssMismatch { expected: String, got: String },
    /// The ID token `aud` claim did not match this client.
    #[error("id_token aud mismatch: token {got:?}, client {expected:?}")]
    AudMismatch { expected: String, got: String },
    /// The ID token `nonce` claim did not match the pending record.
    #[error("id_token nonce mismatch (mix-up defence)")]
    NonceMismatch,
    /// The ID token had no `sub` claim.
    #[error("id_token missing sub claim")]
    MissingSub,
    /// The ID token `exp` claim was missing or in the past.
    #[error("id_token expired or missing exp")]
    Expired,
    /// The ID token header algorithm was not supported by the discovery
    /// document.
    #[error("unsupported id_token algorithm: {0}")]
    UnsupportedAlg(String),
    /// The ID token header was malformed.
    #[error("malformed id_token header: {0}")]
    BadHeader(String),
    /// No JWKS entry matched the token `kid`, even after the refetch budget.
    #[error("no upstream key for kid {0}")]
    KeyNotFound(String),
    /// A JWKS entry could not be turned into a decoding key.
    #[error("unusable jwk: {0}")]
    BadJwk(String),
    /// JWT signature/claim verification failed.
    #[error("id_token verification failed: {0}")]
    Verify(String),
}

impl From<FederatedError> for FetchError {
    fn from(e: FederatedError) -> Self {
        match e {
            FederatedError::Fetch(f) => f,
            other => FetchError::Transport(other.to_string()),
        }
    }
}

/// An authorization request minted by [`FederatedSource::begin`].
#[derive(Debug, Clone, Serialize)]
pub struct AuthorizationRequest {
    /// The upstream authorization endpoint URL (with query parameters).
    pub url: String,
    /// Opaque state bound to this ceremony (RFC 9207 §2.1 correlation).
    pub state: String,
    /// The nonce embedded in the request and checked on the ID token.
    pub nonce: String,
    /// The PKCE code verifier (S256); the client keeps it until `complete`.
    pub pkce_verifier: String,
}

/// An authorization-server response delivered back to the gateway (the
/// gateway's callback handler maps the query parameters onto it).
#[derive(Debug, Clone, Deserialize)]
pub struct AuthorizationResponse {
    /// Authorization code (absent when `error` is set).
    #[serde(default)]
    pub code: Option<String>,
    /// State echoed by the upstream.
    #[serde(default)]
    pub state: Option<String>,
    /// RFC 9207 `iss` parameter: which upstream issued this response.
    #[serde(default)]
    pub iss: Option<String>,
    /// Upstream error parameter, if the response is an error.
    #[serde(default)]
    pub error: Option<String>,
}

/// A verified federated identity.
#[derive(Debug, Clone, Serialize)]
pub struct FederatedIdentity {
    /// Upstream subject (`sub` claim).
    pub subject: String,
    /// Discovered upstream issuer.
    pub issuer: String,
    /// Normalized authentication methods from the upstream `amr` claim.
    pub amr: Vec<String>,
    /// Normalized Authentication Context Class from the upstream `acr` claim.
    pub acr: Option<String>,
    /// The full verified ID token claims.
    pub claims: serde_json::Value,
}

/// Plugin trait for federated identity sources. Object-safe; third-party
/// sources (SAML bridges, non-OIDC IdPs) may implement it directly.
#[async_trait]
pub trait FederatedSource: Send + Sync {
    /// Error type of this source.
    type Error: std::error::Error + Send + Sync;

    /// Stable identifier for this source (used in audit records).
    fn source_id(&self) -> &str;

    /// Begin a ceremony: mint the authorization URL plus state/nonce/PKCE.
    async fn begin(&self, redirect_uri: &str) -> Result<AuthorizationRequest, Self::Error>;

    /// Complete a ceremony from the upstream authorization response.
    async fn complete(
        &self,
        response: AuthorizationResponse,
    ) -> Result<FederatedIdentity, Self::Error>;
}

/// Configuration for [`OidcClient`].
#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// Upstream issuer URL (discovery base; trailing slash tolerated).
    pub issuer: String,
    /// OAuth client id registered at the upstream.
    pub client_id: String,
    /// Requested scopes (default `["openid"]` when empty).
    pub scopes: Vec<String>,
}

/// OIDC discovery document (the fields this client consumes).
#[derive(Debug, Clone, Deserialize)]
pub struct DiscoveryDocument {
    /// Issuer identifier (compared against RFC 9207 `iss` and `iss` claim).
    pub issuer: String,
    /// Authorization endpoint.
    pub authorization_endpoint: String,
    /// Token endpoint.
    pub token_endpoint: String,
    /// JWKS URI.
    pub jwks_uri: String,
    /// Algorithms the upstream signs ID tokens with.
    #[serde(default = "default_algs")]
    pub id_token_signing_alg_values_supported: Vec<String>,
    /// PKCE methods supported (S256 required by this client).
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,
}

fn default_algs() -> Vec<String> {
    vec!["RS256".into(), "ES256".into()]
}

/// One entry of a JWKS document.
#[derive(Debug, Clone, Deserialize)]
pub struct Jwk {
    /// Key type (`RSA` or `EC`).
    pub kty: String,
    /// Key id.
    #[serde(default)]
    pub kid: Option<String>,
    /// RSA modulus (base64url).
    #[serde(default)]
    pub n: Option<String>,
    /// RSA exponent (base64url).
    #[serde(default)]
    pub e: Option<String>,
    /// EC curve (`P-256`, `P-384`, `P-521`).
    #[serde(default)]
    pub crv: Option<String>,
    /// EC x coordinate (base64url).
    #[serde(default)]
    pub x: Option<String>,
    /// EC y coordinate (base64url).
    #[serde(default)]
    pub y: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct JwkSet {
    keys: Vec<Jwk>,
}

/// Normalization table for upstream `amr`/`acr` claim values.
///
/// Known values map to gateway-normalized labels; unknown values pass through
/// unchanged so no upstream information is lost.
#[derive(Debug, Clone)]
pub struct IdentityMapper {
    amr: HashMap<String, String>,
    acr: HashMap<String, String>,
}

impl IdentityMapper {
    /// The default mapping table: common `amr` values (pwd/otp/mfa/tel/sms/
    /// sw/swk/rpk/hwk) and numeric `acr` values.
    pub fn standard() -> Self {
        let mut amr = HashMap::new();
        amr.insert("pwd".into(), "password".into());
        amr.insert("otp".into(), "otp".into());
        amr.insert("totp".into(), "otp".into());
        amr.insert("tel".into(), "otp".into());
        amr.insert("sms".into(), "otp".into());
        amr.insert("mfa".into(), "otp".into());
        amr.insert("swk".into(), "passkey".into());
        amr.insert("rpk".into(), "passkey".into());
        amr.insert("hwk".into(), "passkey".into());
        amr.insert("sw".into(), "software".into());
        let mut acr = HashMap::new();
        acr.insert("0".into(), "0".into());
        acr.insert("1".into(), "1".into());
        acr.insert("2".into(), "2".into());
        acr.insert("3".into(), "3".into());
        Self { amr, acr }
    }

    /// A fully custom table.
    pub fn new(amr: HashMap<String, String>, acr: HashMap<String, String>) -> Self {
        Self { amr, acr }
    }

    /// Normalize one upstream `amr` value (unknown values pass through).
    pub fn map_amr(&self, value: &str) -> String {
        self.amr
            .get(value)
            .cloned()
            .unwrap_or_else(|| value.to_string())
    }

    /// Normalize the whole upstream `amr` claim.
    pub fn map_amr_list(&self, values: &[String]) -> Vec<String> {
        values.iter().map(|v| self.map_amr(v)).collect()
    }

    /// Normalize one upstream `acr` value (unknown values pass through).
    pub fn map_acr(&self, value: &str) -> String {
        self.acr
            .get(value)
            .cloned()
            .unwrap_or_else(|| value.to_string())
    }
}

impl Default for IdentityMapper {
    fn default() -> Self {
        Self::standard()
    }
}

/// A pending authorization ceremony keyed by `state`.
#[derive(Debug, Clone)]
struct PendingAuth {
    nonce: String,
    pkce_verifier: String,
    redirect_uri: String,
    created: Duration,
}

/// Adapter so one [`Arc`] clock can serve both the policy gate and the client.
struct ArcClock(Arc<dyn TimeSource>);

impl TimeSource for ArcClock {
    fn now(&self) -> Duration {
        self.0.now()
    }
}

/// Reference [`FederatedSource`]: OpenID Connect code flow + PKCE against an
/// upstream IdP, with discovery, JWKS verification, RFC 9207 iss validation,
/// and amr/acr normalization.
pub struct OidcClient<B: UpstreamHttp> {
    config: OidcConfig,
    source_id: String,
    gate: PolicyFetch<B>,
    clock: Arc<dyn TimeSource>,
    discovery: Mutex<Option<DiscoveryDocument>>,
    pending: Mutex<HashMap<String, PendingAuth>>,
    mapper: IdentityMapper,
}

impl<B: UpstreamHttp> OidcClient<B> {
    /// Build a client from config, a policy-gated transport, and a clock.
    ///
    /// `resolver` backs the public-IP gate; `clock` drives TTL accounting for
    /// both the fetch cache and pending-state expiry.
    pub fn new(
        config: OidcConfig,
        policy: FetchPolicy,
        backend: B,
        resolver: Box<dyn HostResolver>,
        clock: Arc<dyn TimeSource>,
    ) -> Self {
        let gate = PolicyFetch::new(
            policy,
            backend,
            resolver,
            Box::new(ArcClock(Arc::clone(&clock))),
        );
        Self {
            source_id: config.issuer.clone(),
            config,
            gate,
            clock,
            discovery: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
            mapper: IdentityMapper::standard(),
        }
    }

    /// Replace the amr/acr normalization table.
    pub fn with_mapper(mut self, mapper: IdentityMapper) -> Self {
        self.mapper = mapper;
        self
    }

    /// The fetch-policy gate (discovery/JWKS/token fetches all pass through it).
    pub fn gate(&self) -> &PolicyFetch<B> {
        &self.gate
    }

    fn discovery_url(config: &OidcConfig) -> Result<Url, FederatedError> {
        let base = config.issuer.trim_end_matches('/');
        Url::parse(&format!("{base}/.well-known/openid-configuration")).map_err(|e| {
            FederatedError::Discovery(format!("bad issuer url {:?}: {e}", config.issuer))
        })
    }

    /// Fetch (or serve from cache) the discovery document.
    async fn discover(&self) -> Result<DiscoveryDocument, FederatedError> {
        if let Some(doc) = self.discovery.lock().expect("discovery lock").clone() {
            return Ok(doc);
        }
        let url = Self::discovery_url(&self.config)?;
        let body = self.gate.fetch("discovery", &url).await?;
        let doc: DiscoveryDocument = serde_json::from_slice(&body)
            .map_err(|e| FederatedError::Discovery(format!("malformed document: {e}")))?;
        *self.discovery.lock().expect("discovery lock") = Some(doc.clone());
        Ok(doc)
    }

    /// Exchange `code` at the token endpoint with the PKCE verifier.
    async fn exchange_code(
        &self,
        doc: &DiscoveryDocument,
        code: &str,
        redirect_uri: &str,
        pkce_verifier: &str,
    ) -> Result<serde_json::Value, FederatedError> {
        let url = Url::parse(&doc.token_endpoint)
            .map_err(|e| FederatedError::Discovery(format!("bad token endpoint: {e}")))?;
        let mut form = vec![
            ("grant_type", "authorization_code".to_string()),
            ("code", code.to_string()),
            ("redirect_uri", redirect_uri.to_string()),
            ("client_id", self.config.client_id.clone()),
            ("code_verifier", pkce_verifier.to_string()),
        ];
        let body: String = form
            .drain(..)
            .map(|(k, v)| format!("{}={}", urlencode(&k), urlencode(&v)))
            .collect::<Vec<_>>()
            .join("&");
        let resp = self
            .gate
            .post(&url, "application/x-www-form-urlencoded", body.as_bytes())
            .await?;
        let parsed: serde_json::Value =
            serde_json::from_slice(&resp).map_err(|e| FederatedError::TokenExchange {
                status: 200,
                body: format!("malformed: {e}"),
            })?;
        if parsed.get("error").is_some() {
            return Err(FederatedError::TokenExchange {
                status: 200,
                body: parsed
                    .get("error_description")
                    .and_then(|v| v.as_str())
                    .or_else(|| parsed.get("error").and_then(|v| v.as_str()))
                    .unwrap_or("error")
                    .to_string(),
            });
        }
        Ok(parsed)
    }

    /// Fetch the upstream JWKS through the policy gate.
    async fn fetch_jwks(&self, doc: &DiscoveryDocument) -> Result<JwkSet, FederatedError> {
        let url = Url::parse(&doc.jwks_uri)
            .map_err(|e| FederatedError::Discovery(format!("bad jwks uri: {e}")))?;
        let body = self.gate.fetch("jwks", &url).await?;
        serde_json::from_slice(&body)
            .map_err(|e| FederatedError::BadJwk(format!("malformed jwks: {e}")))
    }

    /// Find `kid` in the set; on miss, refetch once under the policy cap and
    /// look again.
    async fn key_for_kid(&self, doc: &DiscoveryDocument, kid: &str) -> Result<Jwk, FederatedError> {
        let set = self.fetch_jwks(doc).await?;
        if let Some(jwk) = set.keys.iter().find(|k| k.kid.as_deref() == Some(kid)) {
            return Ok(jwk.clone());
        }
        // Kid miss: refetch under the cap (a rotated key may have appeared).
        let url = Url::parse(&doc.jwks_uri)
            .map_err(|e| FederatedError::Discovery(format!("bad jwks uri: {e}")))?;
        let body = self.gate.refetch("jwks", &url).await?;
        let set: JwkSet = serde_json::from_slice(&body)
            .map_err(|e| FederatedError::BadJwk(format!("malformed jwks: {e}")))?;
        set.keys
            .into_iter()
            .find(|k| k.kid.as_deref() == Some(kid))
            .ok_or_else(|| FederatedError::KeyNotFound(kid.to_string()))
    }

    /// Build a jsonwebtoken decoding key from a JWK.
    fn decoding_key(jwk: &Jwk) -> Result<jsonwebtoken::DecodingKey, FederatedError> {
        match jwk.kty.as_str() {
            "RSA" => {
                let (n, e) = (jwk.n.as_deref(), jwk.e.as_deref());
                match (n, e) {
                    (Some(n), Some(e)) => jsonwebtoken::DecodingKey::from_rsa_components(n, e)
                        .map_err(|e| FederatedError::BadJwk(format!("rsa components: {e}"))),
                    _ => Err(FederatedError::BadJwk("rsa jwk missing n/e".into())),
                }
            }
            "EC" => {
                let (x, y) = (jwk.x.as_deref(), jwk.y.as_deref());
                match (x, y) {
                    (Some(x), Some(y)) => jsonwebtoken::DecodingKey::from_ec_components(x, y)
                        .map_err(|e| FederatedError::BadJwk(format!("ec components: {e}"))),
                    _ => Err(FederatedError::BadJwk("ec jwk missing x/y".into())),
                }
            }
            other => Err(FederatedError::BadJwk(format!("unsupported kty {other:?}"))),
        }
    }

    /// Map a supported alg name to a jsonwebtoken algorithm.
    fn algorithm(name: &str) -> Option<jsonwebtoken::Algorithm> {
        match name {
            "RS256" => Some(jsonwebtoken::Algorithm::RS256),
            "RS384" => Some(jsonwebtoken::Algorithm::RS384),
            "RS512" => Some(jsonwebtoken::Algorithm::RS512),
            "ES256" => Some(jsonwebtoken::Algorithm::ES256),
            "ES384" => Some(jsonwebtoken::Algorithm::ES384),
            // jsonwebtoken 12 has no ES512 variant; ES512 algs fall through to
            // `UnsupportedAlg` via the None arm.
            _ => None,
        }
    }

    /// Verify the ID token: header/kid/alg, signature, iss/aud/nonce/exp/sub.
    async fn verify_id_token(
        &self,
        doc: &DiscoveryDocument,
        id_token: &str,
        expected_nonce: &str,
    ) -> Result<serde_json::Value, FederatedError> {
        let (header_b64, payload, sig) = split_jwt(id_token)?;
        let header: serde_json::Value = b64json(header_b64)?;
        let alg = header
            .get("alg")
            .and_then(|v| v.as_str())
            .ok_or_else(|| FederatedError::BadHeader("no alg".into()))?;
        if !doc
            .id_token_signing_alg_values_supported
            .iter()
            .any(|a| a == alg)
        {
            return Err(FederatedError::UnsupportedAlg(alg.to_string()));
        }
        let algorithm =
            Self::algorithm(alg).ok_or_else(|| FederatedError::UnsupportedAlg(alg.to_string()))?;
        let kid = header
            .get("kid")
            .and_then(|v| v.as_str())
            .ok_or_else(|| FederatedError::BadHeader("no kid".into()))?;
        let jwk = self.key_for_kid(doc, kid).await?;
        let key = Self::decoding_key(&jwk)?;

        let mut validation = jsonwebtoken::Validation::new(algorithm);
        validation.set_audience(&[self.config.client_id.as_str()]);
        validation.validate_exp = true;
        let claims: jsonwebtoken::TokenData<serde_json::Value> =
            jsonwebtoken::decode(id_token, &key, &validation)
                .map_err(|e| FederatedError::Verify(e.to_string()))?;

        // iss: ID token claim vs discovered issuer (RFC 9207 §2.4 correlation).
        let got_iss = claims
            .claims
            .get("iss")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if got_iss != doc.issuer {
            return Err(FederatedError::IdTokenIssMismatch {
                expected: doc.issuer.clone(),
                got: got_iss.to_string(),
            });
        }
        // aud: already validated by jsonwebtoken, but re-check explicitly for
        // the error surface (mix-up defence).
        match claims.claims.get("aud") {
            Some(serde_json::Value::String(a)) if a == &self.config.client_id => {}
            Some(serde_json::Value::Array(list))
                if list
                    .iter()
                    .any(|v| v.as_str() == Some(self.config.client_id.as_str())) => {}
            other => {
                return Err(FederatedError::AudMismatch {
                    expected: self.config.client_id.clone(),
                    got: other
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "none".into()),
                })
            }
        }
        // nonce: ID token claim vs the pending record's nonce.
        match claims.claims.get("nonce").and_then(|v| v.as_str()) {
            Some(n) if n == expected_nonce => {}
            _ => return Err(FederatedError::NonceMismatch),
        }
        // sub
        if claims.claims.get("sub").and_then(|v| v.as_str()).is_none() {
            return Err(FederatedError::MissingSub);
        }
        // exp must be present (jsonwebtoken only enforces it when present).
        if claims.claims.get("exp").is_none() {
            return Err(FederatedError::Expired);
        }
        let _ = payload;
        let _ = sig;
        Ok(claims.claims)
    }

    /// Consume the pending record for `state` (single use), checking TTL.
    fn take_pending(&self, state: &str) -> Result<PendingAuth, FederatedError> {
        let mut pending = self.pending.lock().expect("pending lock");
        let entry = pending
            .remove(state)
            .ok_or_else(|| FederatedError::UnknownState {
                state: state.to_string(),
            })?;
        if self.clock.now().saturating_sub(entry.created) > PENDING_TTL {
            return Err(FederatedError::StateExpired {
                state: state.to_string(),
            });
        }
        Ok(entry)
    }
}

#[async_trait]
impl<B: UpstreamHttp> FederatedSource for OidcClient<B> {
    type Error = FederatedError;

    fn source_id(&self) -> &str {
        &self.source_id
    }

    async fn begin(&self, redirect_uri: &str) -> Result<AuthorizationRequest, FederatedError> {
        let doc = self.discover().await?;
        if !doc.code_challenge_methods_supported.is_empty()
            && !doc
                .code_challenge_methods_supported
                .iter()
                .any(|m| m == "S256")
        {
            return Err(FederatedError::Discovery(
                "upstream does not support PKCE S256".into(),
            ));
        }
        let state = random_b64url(32)?;
        let nonce = random_b64url(32)?;
        let verifier = random_b64url(32)?;
        let challenge = s256(&verifier);

        let mut url = Url::parse(&doc.authorization_endpoint)
            .map_err(|e| FederatedError::Discovery(format!("bad authorization endpoint: {e}")))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("client_id", &self.config.client_id);
            pairs.append_pair("redirect_uri", redirect_uri);
            pairs.append_pair("response_type", "code");
            let scopes = if self.config.scopes.is_empty() {
                vec!["openid".to_string()]
            } else {
                self.config.scopes.clone()
            };
            pairs.append_pair("scope", &scopes.join(" "));
            pairs.append_pair("state", &state);
            pairs.append_pair("nonce", &nonce);
            pairs.append_pair("code_challenge", &challenge);
            pairs.append_pair("code_challenge_method", "S256");
        }

        self.pending.lock().expect("pending lock").insert(
            state.clone(),
            PendingAuth {
                nonce: nonce.clone(),
                pkce_verifier: verifier.clone(),
                redirect_uri: redirect_uri.to_string(),
                created: self.clock.now(),
            },
        );

        Ok(AuthorizationRequest {
            url: url.to_string(),
            state,
            nonce,
            pkce_verifier: verifier,
        })
    }

    async fn complete(
        &self,
        response: AuthorizationResponse,
    ) -> Result<FederatedIdentity, FederatedError> {
        // Upstream error parameter (RFC 9207 §2.3 applies to errors too).
        if let Some(error) = response.error.as_deref() {
            return Err(FederatedError::AuthorizationError {
                error: error.to_string(),
            });
        }
        let code = response
            .code
            .as_deref()
            .ok_or_else(|| FederatedError::AuthorizationError {
                error: "missing code".into(),
            })?;
        let state =
            response
                .state
                .as_deref()
                .ok_or_else(|| FederatedError::AuthorizationError {
                    error: "missing state".into(),
                })?;

        let doc = self.discover().await?;

        // RFC 9207 §2.3: the response MUST carry `iss`, and it MUST equal the
        // issuer this gateway discovered (§2.4 mix-up defence).
        match response.iss.as_deref() {
            None => return Err(FederatedError::MissingIss),
            Some(got) if got == doc.issuer => {}
            Some(got) => {
                return Err(FederatedError::IssMismatch {
                    expected: doc.issuer.clone(),
                    got: got.to_string(),
                })
            }
        }

        // Single-use state, bound nonce + PKCE verifier.
        let pending = self.take_pending(state)?;

        let token = self
            .exchange_code(&doc, code, &pending.redirect_uri, &pending.pkce_verifier)
            .await?;
        let id_token = token
            .get("id_token")
            .and_then(|v| v.as_str())
            .ok_or(FederatedError::MissingIdToken)?;

        let claims = self.verify_id_token(&doc, id_token, &pending.nonce).await?;

        let amr = claims
            .get("amr")
            .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
            .unwrap_or_default();
        let acr = claims.get("acr").map(|v| match v {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        });

        Ok(FederatedIdentity {
            subject: claims
                .get("sub")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            issuer: doc.issuer.clone(),
            amr: self.mapper.map_amr_list(&amr),
            acr: acr.as_deref().map(|a| self.mapper.map_acr(a)),
            claims,
        })
    }
}

/// Split a compact JWT into its three base64url segments.
fn split_jwt(token: &str) -> Result<(&str, &str, &str), FederatedError> {
    let mut parts = token.split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(s), None) if !h.is_empty() && !p.is_empty() && !s.is_empty() => {
            Ok((h, p, s))
        }
        _ => Err(FederatedError::BadHeader("not a compact JWS".into())),
    }
}

/// Decode a base64url JSON segment.
fn b64json(segment: &str) -> Result<serde_json::Value, FederatedError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|e| FederatedError::BadHeader(format!("base64url: {e}")))?;
    serde_json::from_slice(&bytes).map_err(|e| FederatedError::BadHeader(format!("json: {e}")))
}

/// PKCE S256 challenge for a verifier.
fn s256(verifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

/// Random base64url string of `len` bytes.
fn random_b64url(len: usize) -> Result<String, FederatedError> {
    let mut buf = vec![0u8; len];
    getrandom::fill(&mut buf).map_err(|e| FederatedError::Discovery(format!("getrandom: {e}")))?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

/// Percent-encode an `application/x-www-form-urlencoded` value.
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// Re-export so callers can build clients without naming the fetch module.
pub use crate::fetch_policy::SystemResolver as OidcSystemResolver;

/// Convenience: system clock adapter.
pub fn system_clock() -> Arc<dyn TimeSource> {
    Arc::new(SystemTimeSource)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urlencode_basics() {
        assert_eq!(urlencode("authorization_code"), "authorization_code");
        assert_eq!(urlencode("a b&c=d"), "a+b%26c%3Dd");
        assert_eq!(urlencode("https://x/y?q=1"), "https%3A%2F%2Fx%2Fy%3Fq%3D1");
    }

    #[test]
    fn s256_known_vector() {
        // RFC 7636 Appendix B: verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        let challenge = s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn identity_mapper_standard_table() {
        let m = IdentityMapper::standard();
        assert_eq!(m.map_amr("pwd"), "password");
        assert_eq!(m.map_amr("swk"), "passkey");
        assert_eq!(
            m.map_amr_list(&["pwd".into(), "otp".into()]),
            vec!["password", "otp"]
        );
        assert_eq!(m.map_amr("custom-value"), "custom-value"); // passthrough
        assert_eq!(m.map_acr("2"), "2");
        assert_eq!(m.map_acr("urn:custom"), "urn:custom");
    }

    #[test]
    fn identity_mapper_custom_table() {
        let mut amr = HashMap::new();
        amr.insert("pwd".into(), "pw".into());
        let mut acr = HashMap::new();
        acr.insert("2".into(), "high".into());
        let m = IdentityMapper::new(amr, acr);
        assert_eq!(m.map_amr("pwd"), "pw");
        assert_eq!(m.map_acr("2"), "high");
        assert_eq!(m.map_amr("otp"), "otp"); // not in custom table: passthrough
    }

    #[test]
    fn split_jwt_rejects_malformed() {
        assert!(split_jwt("a.b").is_err());
        assert!(split_jwt("a.b.c.d").is_err());
        assert!(split_jwt("a..c").is_err());
        assert!(split_jwt("a.b.c").is_ok());
    }
}
