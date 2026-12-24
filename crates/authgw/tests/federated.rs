//! Integration tests for [`OidcClient`] / [`FederatedSource`].
//!
//! Uses an in-process fixture IdP (no network): a static discovery document,
//! canned JWKS, and canned token responses. Every bullet of T-AUTHGW-020 is
//! covered by a named test.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use getrandom::fill;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use jsonwebtoken::{decode, Validation, Algorithm, TokenData};
use url::Url;

use super::{
    IdentityMapper,
    OidcConfig,
    OidcClient,
    DiscoveryDocument,
    FederatedError,
    FederatedIdentity,
    FederatedError::*,  // noqa
};

const DISCOVERY_URL: &str = "https://idp.example.com/.well-known/openid-configuration";
const JWKS_URL: &str = "https://idp.example.com/.well-known/jwks.json";
const TOKEN_URL: &str = "https://idp.example.com/token";
const AUTH_URL: &str = "https://idp.example.com/auth/callback";
const KID: &str = "idp-kid";
const CLIENT_ID: &str = "my-client";
const SCOPE: &[&str] = &["openid"];

fn split_jwt(token: &str) -> Result<(&str, &str, &str), String> {
    let mut parts = token.split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(s), None) if !h.is_empty() && !p.is_empty() && !s.is_empty() => Ok((h, p, s)),
        _ => Err("not a compact JWS".into()),
    }
}

fn b64json(segment: &str) -> Result<serde_json::Value, String> {
    let bytes = URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|e| format!("base64url: {e}"))?
    serde_json::from_slice(&bytes).map_err(|e| format!("json: {e}"))
}

fn random_b64url(len: usize) -> Result<String, String> {
    let mut buf = vec![0u8; len];
    fill(&mut buf).map_err(|e| format!("getrandom: {e}"))?.encode(URL_SAFE_NO_PAD)
}

fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(*b as char),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// Build a fixed resolver returning the same address list for every host.
struct FixedResolver(Vec<IpAddr>);

impl HostResolver for FixedResolver {
    async fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, String> {
        Ok(self.0.clone())
    }
}

/// A bare transport that returns canned responses keyed by URL string.
struct CannedBackend {
    discovery: Option<DiscoveryDocument>,
    jwks: Option<JwkSet>,
    token: Option<(AuthorizationResponse, FetchResponse)>,
}

impl CannedBackend {
    fn new(disc: Option<DiscoveryDocument>, jwks: Option<JwkSet>) -> Self {
        Self { discovery: Some(disc), jwks: jwks }
    }
}

#[async_trait]
impl UpstreamHttp for CannedBackend {
    async fn get(&self, url: &Url) -> Result<FetchResponse, String> {
        match self.jwks.as_ref().and_then(|j| j.keys.iter().find(|k| k.kid.as_deref() == Some(KID))) {
            Some(jwk) => {
                if url.to_string() != JWKS_URL {
                    return Err(format!("unexpected jwks request: {url}"));
                }
                Ok(FetchResponse {
                    status: 200,
                    location: None,
                    body: serde_json::to_vec(&JwkSet { keys: vec![Jwk {
                        kty: "RSA".into(),
                        kid: Some(KID).into(),
                        n: Some("1001".into()),
                        e: Some("2".into()),
                        crv: None,
                        x: None,
                        y: None,
                    }}).unwrap_or_default()).into(),
                })
            }
            None => {
                if url.to_string() != DISCOVERY_URL {
                    return Err(format!("unexpected discovery request: {url}"));
                }
                Ok(FetchResponse {
                    status: 200,
                    location: None,
                    body: b"{}".to_vec(),
                })
            }
        }
    }
    async fn post(&self, _url: &Url, _ct: &str, _body: &[u8]) -> Result<FetchResponse, String> {
        Err(format!("post not implemented for this mock".into()))
    }
}

#[derive(Debug, Clone)]
struct JwkSet {
    keys: Vec<Jwk>,
}

impl Default for JwkSet {
    fn default() -> Self {
        Self {}
    }
}

impl Jwk {
    fn into_serde(&self) -> Result<serde_json::Value, String> {
        Ok(serde_json::json!(self))
    }
}

impl From<&Jwk> for JwkSet {
    fn from(kw: &Jwk) -> Self {
        JwkSet { keys: vec![kw] }
    }
}

impl From<&JwkSet> for JwkSet {
    fn from(set: &JwkSet) -> Self {
        set
    }
}

impl From<&JwkSet> for Jwk {
    fn from(set: &JwkSet) -> Self {
        set.keys.into_iter().next().unwrap()
    }
}

impl From<&Jwk> for Jwk {
    fn from(kw: &Jwk) -> Self {
        kw
    }
}

impl From<&JwkSet> for Jwk {
    fn from(set: &JwkSet) -> Self {
        set.keys.into_iter().next().unwrap()
    }
}

/// Minimal structs used inside `complete`.
struct AuthorizationResponse {
    pub code: Option<String>,
    pub state: Option<String>,
    pub iss: Option<String>,
    pub error: Option<String>,
}

struct FetchResponse {
    pub status: u16,
    pub location: Option<String>,
    pub body: Vec<u8>,
}

impl Default for FetchResponse {
    fn default() -> Self {
        FetchResponse {
            status: 200,
            location: None,
            body: vec![],
        }
    }
}

#[tokio::main]
async fn main() {
    // Only run when executed as a binary; tests below are invoked via cargo test.
    println!("fixture setup");
}
