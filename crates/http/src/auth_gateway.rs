//! The `auth_gateway` route handler (T-AUTHGW-012).
//!
//! The gateway sits in front of site routes and turns an authenticated authgw session into
//! trusted identity headers for the upstream application:
//!
//! 1. **Reserved-prefix OP/sign-in routing.** Requests whose path is under the configured
//!    reserved prefix (default `/.authgw/`) belong to the gateway's own OpenID-Provider and
//!    sign-in surface. They are passed through with [`Outcome::Continue`] untouched by the
//!    policy check — the OP/sign-in handler chain downstream serves them. Everything else is
//!    a *site route* and goes through the policy check below.
//! 2. **Identity-header strip.** Every request that enters the handler — reserved-prefix or
//!    site — has the client-supplied identity headers removed **case-insensitively**
//!    ([`IDENTITY_STRIP_HEADERS`], plus the optional `X-Authn-Jwt`), so a client can never
//!    smuggle identity past the gateway. Unauthenticated requests that continue (OP/sign-in
//!    routes, and site routes configured to pass through) therefore reach upstream with zero
//!    identity headers.
//! 3. **Policy check.** The session payload is evaluated against the [`AuthPolicy`]:
//!    `require_group` (any-of), `require_acr` (minimum level), `require_amr` (any-of),
//!    `max_age` (authentication freshness), and `allow_break_glass` (whether a session
//!    established with [`AuthMethod::BreakGlass`](caddy_rs_authgw::AuthMethod::BreakGlass)
//!    may satisfy this route at all).
//! 4. **Header injection.** On [`PolicyDecision::Allow`] the gateway injects `Remote-User`,
//!    `Remote-Groups` (comma-joined), `Remote-Email`, `Remote-Name`, `X-Authn-Session`, and
//!    `X-Authn-Method`, plus `X-Authn-Jwt` when `inject_jwt` is set and the session carries a
//!    JWT. The request continues to the upstream handler.
//! 5. **Unauthenticated site routes** get `302 Found` to the configured `authorize_uri`
//!    (missing cookie, unknown session, expired session, epoch mismatch). **Policy denials**
//!    get `403 Forbidden` with a located reason. Both are [`Outcome::Respond`]; authenticated
//!    passes are [`Outcome::Continue`], per the [`Handler`] trait (the
//!    [`ForwardAuthHandler`](crate::auth::ForwardAuthHandler) continue/respond precedent).
//!
//! The session payload is the JSON document the sign-in flows store via
//! [`SessionManager::create`](caddy_rs_authgw::SessionManager::create):
//!
//! ```json
//! {
//!   "user": "alice",
//!   "groups": ["staff"],
//!   "email": "alice@example.com",
//!   "name": "Alice Example",
//!   "amr": ["passkey"],
//!   "acr": "2",
//!   "auth_time": 1735000000,
//!   "method": "passkey",
//!   "jwt": "eyJ..."
//! }
//! ```
//!
//! `user` is required; everything else is optional and degrades to "not injected".

use std::time::Duration;

use http::header::{HeaderValue, COOKIE};
use http::StatusCode;

use caddy_rs_authgw::csrf::SESSION_COOKIE_NAME;
use caddy_rs_authgw::session::SessionManager;
use caddy_rs_core::duration::parse_caddy_duration_string;
use caddy_rs_core::validate::validate_op_prefix;

use crate::types::{Error, Handler, Outcome, Request, Response};

/// Reserved path prefix (inclusive) for the gateway's OP/sign-in surface.
///
/// A request path equal to or starting with this prefix is routed to the OP/sign-in handler
/// chain instead of the site-route policy check.
pub const DEFAULT_OP_PREFIX: &str = "/.authgw/";

/// Default 302 target for unauthenticated site-route requests.
pub const DEFAULT_AUTHORIZE_URI: &str = "/.authgw/authorize";

/// Identity headers the gateway owns. A client-supplied value of any of these — in any
/// casing, since [`http::HeaderMap`] is case-insensitive by spec — is stripped from every
/// request before the gateway decides what (if anything) to inject.
pub const IDENTITY_STRIP_HEADERS: [&str; 7] = [
    "Remote-User",
    "Remote-Groups",
    "Remote-Email",
    "Remote-Name",
    "X-Authn-Session",
    "X-Authn-Method",
    "X-Authn-Jwt",
];

/// Session `method` value for break-glass sessions (mirrors
/// [`AuthMethod::BreakGlass`](caddy_rs_authgw::AuthMethod::BreakGlass)).
pub const METHOD_BREAK_GLASS: &str = "break_glass";

/// Session `method` value for passkey sessions.
pub const METHOD_PASSKEY: &str = "passkey";

/// Session `method` value for legacy (password + TOTP) sessions.
pub const METHOD_LEGACY: &str = "legacy";

/// Session `method` value for federated (OAuth/OIDC) sessions.
pub const METHOD_FEDERATED: &str = "federated";

fn invalid(path: impl Into<String>, message: impl Into<String>) -> Error {
    Error::InvalidConfig {
        path: path.into(),
        message: message.into(),
    }
}

/// The site-route policy an [`AuthGatewayHandler`] enforces.
///
/// Empty `require_group`/`require_amr`, absent `require_acr`/`max_age`, and
/// `allow_break_glass = false` with no break-glass sessions in play are all no-ops.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthPolicy {
    /// Groups the session must intersect (any-of): at least one required group must appear
    /// in the session's `groups` list. Empty means "any group passes".
    pub require_group: Vec<String>,
    /// Minimum required ACR level. When both the required value and the session's `acr`
    /// parse as integers the comparison is numeric (`>=`); otherwise it is exact equality.
    /// `None` means "no ACR requirement".
    pub require_acr: Option<String>,
    /// Authentication methods the session must satisfy (any-of): at least one required
    /// `amr` value must appear in the session's `amr` list. Empty means "any method passes".
    pub require_amr: Vec<String>,
    /// Maximum age of the authentication event (`auth_time`) at request time.
    /// `None` means "no freshness requirement" (session idle/absolute timeouts still apply).
    pub max_age: Option<Duration>,
    /// Whether a session established via break-glass may satisfy this route. When false,
    /// break-glass sessions are denied even though they are otherwise valid sessions.
    pub allow_break_glass: bool,
}

impl AuthPolicy {
    /// A policy with no constraints.
    pub fn new() -> Self {
        Self::default()
    }
}

/// The gateway configuration: reserved OP prefix, 302 target, policy, JWT injection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthGatewayConfig {
    /// Reserved path prefix for the OP/sign-in surface (see [`DEFAULT_OP_PREFIX`]).
    pub op_prefix: String,
    /// `Location` for the 302 sent to unauthenticated site-route requests.
    pub authorize_uri: String,
    /// The site-route policy check.
    pub policy: AuthPolicy,
    /// Inject `X-Authn-Jwt` when the session payload carries a `jwt` value.
    pub inject_jwt: bool,
}

impl Default for AuthGatewayConfig {
    fn default() -> Self {
        Self {
            op_prefix: DEFAULT_OP_PREFIX.to_string(),
            authorize_uri: DEFAULT_AUTHORIZE_URI.to_string(),
            policy: AuthPolicy::default(),
            inject_jwt: false,
        }
    }
}

impl AuthGatewayConfig {
    /// Config with the default OP prefix and JWT injection off, for the given 302 target.
    pub fn new(authorize_uri: impl Into<String>) -> Self {
        Self {
            authorize_uri: authorize_uri.into(),
            ..Self::default()
        }
    }

    /// Whether `path` falls under the reserved OP/sign-in prefix.
    pub fn is_reserved(&self, path: &str) -> bool {
        path == self.op_prefix || path.starts_with(&self.op_prefix)
    }
}

/// Why a session was denied by [`evaluate_policy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDenial {
    /// No required group appeared in the session's groups.
    Group,
    /// The session's ACR level did not meet `require_acr`.
    Acr {
        /// The configured requirement.
        required: String,
        /// The session's `acr` value, if it carried one.
        actual: Option<String>,
    },
    /// None of the required AMR values appeared in the session's methods.
    Amr {
        /// The configured requirement.
        required: Vec<String>,
    },
    /// The authentication event is older than `max_age`.
    MaxAge {
        /// The configured limit.
        max_age: Duration,
    },
    /// The session was established via break-glass and the policy disallows it.
    BreakGlass,
}

impl PolicyDenial {
    /// Human-readable reason for the 403 body and audit logs.
    pub fn reason(&self) -> String {
        match self {
            PolicyDenial::Group => "require_group: no required group in session".to_string(),
            PolicyDenial::Acr { required, actual } => format!(
                "require_acr: session acr {} below required `{required}`",
                actual.as_deref().unwrap_or("(absent)")
            ),
            PolicyDenial::Amr { required } => {
                format!("require_amr: none of [{required:?}] in session amr")
            }
            PolicyDenial::MaxAge { max_age } => {
                format!("max_age: authentication older than {}s", max_age.as_secs())
            }
            PolicyDenial::BreakGlass => "break-glass session not allowed by policy".to_string(),
        }
    }
}

/// The outcome of the gateway's decision for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    /// Session present and policy satisfied: strip + inject, continue upstream.
    Allow,
    /// No usable session (cookie missing, session unknown/expired/epoch-mismatched, or an
    /// unparseable payload): 302 to the authorize URI.
    Unauthenticated,
    /// Session present but the policy denied it: 403 with [`PolicyDenial::reason`].
    Deny(PolicyDenial),
}

/// The identity attributes the gateway lifts out of a session payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionIdentity {
    /// `Remote-User` value (the session's `user`; required).
    pub user: String,
    /// `Remote-Groups` values, comma-joined when injected.
    pub groups: Vec<String>,
    /// `Remote-Email` value, when the session carries one.
    pub email: Option<String>,
    /// `Remote-Name` value, when the session carries one.
    pub name: Option<String>,
    /// The session's `amr` claim list.
    pub amr: Vec<String>,
    /// The session's `acr` claim, when present.
    pub acr: Option<String>,
    /// Unix seconds of the authentication event (`auth_time`).
    pub auth_time: u64,
    /// The session's `method` (`passkey`/`legacy`/`federated`/`break_glass`).
    pub method: String,
    /// The session's `jwt`, when present (injected as `X-Authn-Jwt` under `inject_jwt`).
    pub jwt: Option<String>,
}

impl SessionIdentity {
    /// Parse a session payload. `user` (non-empty string) is required; the remaining fields
    /// default to absent/empty. Wrong-typed fields are treated as absent rather than failing
    /// the whole session — the gateway never trusts a payload it cannot read over one it can.
    pub fn from_json(value: &serde_json::Value) -> Option<Self> {
        let user = value.get("user")?.as_str()?.trim();
        if user.is_empty() {
            return None;
        }
        let string_list = |key: &str| -> Vec<String> {
            value
                .get(key)
                .and_then(serde_json::Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        let optional_str = |key: &str| -> Option<String> {
            value
                .get(key)
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        };
        Some(Self {
            user: user.to_string(),
            groups: string_list("groups"),
            email: optional_str("email"),
            name: optional_str("name"),
            amr: string_list("amr"),
            acr: optional_str("acr"),
            auth_time: value
                .get("auth_time")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            method: optional_str("method").unwrap_or_else(|| METHOD_PASSKEY.to_string()),
            jwt: optional_str("jwt"),
        })
    }
}

/// Whether the session's ACR meets `required` (numeric `>=` when both parse as integers,
/// exact string equality otherwise).
fn acr_meets(actual: Option<&str>, required: &str) -> bool {
    match (actual, required.parse::<u64>().ok()) {
        (Some(actual), Some(required)) => match actual.parse::<u64>() {
            Ok(actual) => actual >= required,
            Err(_) => actual == required.to_string(),
        },
        (Some(actual), None) => actual == required,
        (None, _) => false,
    }
}

/// Evaluate a session identity against the policy.
///
/// `now` is Unix seconds; subtract it from `identity.auth_time` for the `max_age` check.
/// Pure function — the handler wrapper and the tests share it.
pub fn evaluate_policy(
    identity: Option<&SessionIdentity>,
    policy: &AuthPolicy,
    now: u64,
) -> PolicyDecision {
    let Some(identity) = identity else {
        return PolicyDecision::Unauthenticated;
    };

    // Break-glass sessions only count where the policy says so.
    if identity.method == METHOD_BREAK_GLASS && !policy.allow_break_glass {
        return PolicyDecision::Deny(PolicyDenial::BreakGlass);
    }

    if !policy.require_group.is_empty()
        && !identity.groups.iter().any(|group| {
            policy
                .require_group
                .iter()
                .any(|required| required == group)
        })
    {
        return PolicyDecision::Deny(PolicyDenial::Group);
    }

    if let Some(required) = &policy.require_acr {
        if !acr_meets(identity.acr.as_deref(), required) {
            return PolicyDecision::Deny(PolicyDenial::Acr {
                required: required.clone(),
                actual: identity.acr.clone(),
            });
        }
    }

    if !policy.require_amr.is_empty()
        && !identity
            .amr
            .iter()
            .any(|method| policy.require_amr.iter().any(|required| required == method))
    {
        return PolicyDecision::Deny(PolicyDenial::Amr {
            required: policy.require_amr.clone(),
        });
    }

    if let Some(max_age) = policy.max_age {
        let age = now.saturating_sub(identity.auth_time);
        if age > max_age.as_secs() {
            return PolicyDecision::Deny(PolicyDenial::MaxAge { max_age });
        }
    }

    PolicyDecision::Allow
}

/// The session ID carried by the `__Host-authgw_session` cookie, when present.
///
/// Parses every `Cookie` request header (a client may split cookies across headers); the
/// first occurrence of [`SESSION_COOKIE_NAME`] wins.
fn session_cookie_value(request: &Request) -> Option<String> {
    for value in request.headers.get_all(COOKIE) {
        let Ok(text) = value.to_str() else {
            continue;
        };
        for pair in text.split(';') {
            let mut pair = pair.trim();
            if let Some(rest) = pair.strip_prefix(SESSION_COOKIE_NAME) {
                // Drop the `=` separator that follows the cookie name.
                pair = rest.strip_prefix('=').unwrap_or(rest);
            } else {
                // Guard against a prefix collision (e.g. `x__Host-authgw_session`).
                let Some((name, rest)) = pair.split_once('=') else {
                    continue;
                };
                if name.trim() != SESSION_COOKIE_NAME {
                    continue;
                }
                pair = rest;
            }
            let id = pair.trim();
            if !id.is_empty() {
                return Some(id.to_string());
            }
        }
    }
    None
}

/// Remove every client-supplied identity header, case-insensitively.
///
/// `HeaderMap` normalises names, so removing the canonical-cased names covers `remote-user`,
/// `REMOTE-GROUPS`, `X-AUTHN-Method`, and friends alike.
fn strip_identity_headers(request: &mut Request) {
    for name in IDENTITY_STRIP_HEADERS {
        if let Ok(header_name) = http::HeaderName::from_bytes(name.to_ascii_lowercase().as_bytes())
        {
            request.headers.remove(&header_name);
        }
    }
}

/// Inject the identity headers for an allowed session.
fn inject_identity_headers(
    request: &mut Request,
    identity: &SessionIdentity,
    session_id: &str,
    config: &AuthGatewayConfig,
) -> Result<(), Error> {
    let mut set = |name: &str, value: &str| -> Result<(), Error> {
        let header_name = http::HeaderName::from_bytes(name.to_ascii_lowercase().as_bytes())
            .map_err(|error| invalid("auth_gateway.inject", format!("header `{name}`: {error}")))?;
        let header_value = HeaderValue::from_str(value).map_err(|error| {
            invalid(
                "auth_gateway.inject",
                format!("header `{name}` value is not representable: {error}"),
            )
        })?;
        request.headers.insert(header_name, header_value);
        Ok(())
    };

    set("Remote-User", &identity.user)?;
    if !identity.groups.is_empty() {
        set("Remote-Groups", &identity.groups.join(","))?;
    }
    if let Some(email) = &identity.email {
        set("Remote-Email", email)?;
    }
    if let Some(name) = &identity.name {
        set("Remote-Name", name)?;
    }
    set("X-Authn-Session", session_id)?;
    set("X-Authn-Method", &identity.method)?;
    if config.inject_jwt {
        if let Some(jwt) = &identity.jwt {
            set("X-Authn-Jwt", jwt)?;
        }
    }
    Ok(())
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn redirect_response(location: &str) -> Result<Outcome, Error> {
    let value = HeaderValue::from_str(location).map_err(|error| {
        invalid(
            "auth_gateway.authorize_uri",
            format!("302 location `{location}` is not representable: {error}"),
        )
    })?;
    let mut response = Response::text(StatusCode::FOUND, format!("Redirecting to {location}"));
    response.headers.insert(http::header::LOCATION, value);
    Ok(Outcome::Respond(response))
}

fn denial_response(denial: &PolicyDenial) -> Outcome {
    Outcome::Respond(Response::text(
        StatusCode::FORBIDDEN,
        format!("auth_gateway: {}", denial.reason()),
    ))
}

/// The `auth_gateway` handler: reserved-prefix OP/sign-in pass-through, site-route policy
/// check, identity-header strip/inject.
pub struct AuthGatewayHandler {
    sessions: std::sync::Arc<SessionManager>,
    config: AuthGatewayConfig,
}

impl AuthGatewayHandler {
    /// Build a handler over a session manager with the given configuration.
    pub fn new(sessions: std::sync::Arc<SessionManager>, config: AuthGatewayConfig) -> Self {
        Self { sessions, config }
    }

    /// The handler's configuration (read-only view for tests and wiring).
    pub fn config(&self) -> &AuthGatewayConfig {
        &self.config
    }

    /// Build from the flat Caddy JSON object the adapter emits for the caddy-rs `auth_gateway`
    /// Caddyfile directive: every option is a key next to `"handler"` (all optional except
    /// `handler`). `stock_compat` is the generation's effective stock-compatibility switch
    /// (ADR-0010 / DIV-0130): `true` rejects the handler, because `auth_gateway` is a caddy-rs
    /// extension with no stock Caddyfile counterpart.
    ///
    /// The session manager is built **directive-local** here (1 h idle, 24 h absolute timeout,
    /// auth epoch 0): the gate only reads sessions, and OP-side epoch binding plus a shared
    /// session store across gate instances are future work.
    pub fn from_json_with_stock_compat(
        value: &serde_json::Value,
        path: &str,
        stock_compat: bool,
    ) -> Result<Self, Error> {
        if stock_compat {
            return Err(gateway_invalid(
                format!("{path}/handler"),
                "`auth_gateway` is a caddy-rs extension directive; stock-compatibility mode \
                 rejects it (no stock Caddyfile counterpart, ADR-0010 / DIV-0130)",
            ));
        }
        let object = value
            .as_object()
            .ok_or_else(|| gateway_invalid(path, "auth_gateway handler must be a JSON object"))?;
        for key in object.keys() {
            if key != "handler" && !GATEWAY_JSON_KEYS.contains(&key.as_str()) {
                return Err(gateway_invalid(
                    format!("{path}.{key}"),
                    format!("unknown auth_gateway field `{key}`"),
                ));
            }
        }

        let authorize_uri = match object.get("authorize_uri") {
            None | Some(serde_json::Value::Null) => DEFAULT_AUTHORIZE_URI.to_string(),
            Some(serde_json::Value::String(uri)) => uri.clone(),
            Some(other) => {
                return Err(gateway_invalid(
                    format!("{path}.authorize_uri"),
                    format!(
                        "auth_gateway field `authorize_uri` must be a string, got {}",
                        json_kind(other)
                    ),
                ))
            }
        };
        let op_prefix = match object.get("op_prefix") {
            None | Some(serde_json::Value::Null) => DEFAULT_OP_PREFIX.to_string(),
            Some(serde_json::Value::String(prefix)) => {
                // T-AUTHGW-OPPREFIX-VALIDATE: `starts_with` decides the reserved-path
                // boundary, so an empty or non-boundary prefix must fail at parse time,
                // not silently reserve every path at request time.
                if let Err(reason) = validate_op_prefix(prefix) {
                    return Err(gateway_invalid(
                        format!("{path}.op_prefix"),
                        format!("auth_gateway field `op_prefix` {reason}"),
                    ));
                }
                prefix.clone()
            }
            Some(other) => {
                return Err(gateway_invalid(
                    format!("{path}.op_prefix"),
                    format!(
                        "auth_gateway field `op_prefix` must be a string, got {}",
                        json_kind(other)
                    ),
                ))
            }
        };
        let inject_jwt = match object.get("inject_jwt") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Bool(flag)) => *flag,
            Some(other) => {
                return Err(gateway_invalid(
                    format!("{path}.inject_jwt"),
                    format!(
                        "auth_gateway field `inject_jwt` must be a boolean, got {}",
                        json_kind(other)
                    ),
                ))
            }
        };
        let require_group = gateway_string_list(object, "require_group", path)?;
        let require_acr = match object.get("require_acr") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::Number(number)) => match number.as_i64() {
                Some(level) if level >= 0 => Some(level.to_string()),
                _ => {
                    return Err(gateway_invalid(
                        format!("{path}.require_acr"),
                        "auth_gateway field `require_acr` must be a non-negative integer",
                    ))
                }
            },
            Some(other) => {
                return Err(gateway_invalid(
                    format!("{path}.require_acr"),
                    format!(
                        "auth_gateway field `require_acr` must be a non-negative integer, got {}",
                        json_kind(other)
                    ),
                ))
            }
        };
        let require_amr = gateway_string_list(object, "require_amr", path)?;
        let max_age = match object.get("max_age") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::Number(number)) => {
                match number.as_i64() {
                    Some(secs) if secs >= 0 => Some(Duration::from_secs(secs as u64)),
                    _ => return Err(gateway_invalid(
                        format!("{path}.max_age"),
                        "auth_gateway field `max_age` must be a non-negative integer number of \
                         seconds or a duration string",
                    )),
                }
            }
            Some(serde_json::Value::String(text)) => match parse_caddy_duration_string(text) {
                Ok(nanos) if nanos >= 0 => Some(Duration::from_nanos(nanos as u64)),
                Ok(nanos) => {
                    return Err(gateway_invalid(
                        format!("{path}.max_age"),
                        format!("auth_gateway field `max_age` must not be negative, got {nanos}"),
                    ))
                }
                Err(message) => {
                    return Err(gateway_invalid(
                        format!("{path}.max_age"),
                        format!("auth_gateway field `max_age`: invalid duration: {message}"),
                    ))
                }
            },
            Some(other) => {
                return Err(gateway_invalid(
                    format!("{path}.max_age"),
                    format!(
                        "auth_gateway field `max_age` must be a non-negative integer number of \
                         seconds or a duration string, got {}",
                        json_kind(other)
                    ),
                ))
            }
        };
        let allow_break_glass = match object.get("allow_break_glass") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Bool(flag)) => *flag,
            Some(other) => {
                return Err(gateway_invalid(
                    format!("{path}.allow_break_glass"),
                    format!(
                        "auth_gateway field `allow_break_glass` must be a boolean, got {}",
                        json_kind(other)
                    ),
                ))
            }
        };

        let config = AuthGatewayConfig {
            op_prefix,
            authorize_uri,
            policy: AuthPolicy {
                require_group,
                require_acr,
                require_amr,
                max_age,
                allow_break_glass,
            },
            inject_jwt,
        };
        Ok(Self {
            sessions: std::sync::Arc::new(SessionManager::new(
                Duration::from_secs(3600),
                Duration::from_secs(86_400),
                0,
            )),
            config,
        })
    }
}

/// The flat JSON keys [`AuthGatewayHandler::from_json_with_stock_compat`] accepts next to
/// `"handler"` (everything else is an unknown field).
const GATEWAY_JSON_KEYS: &[&str] = &[
    "authorize_uri",
    "op_prefix",
    "inject_jwt",
    "require_group",
    "require_acr",
    "require_amr",
    "max_age",
    "allow_break_glass",
];

fn gateway_invalid(path: impl Into<String>, message: impl Into<String>) -> Error {
    Error::InvalidConfig {
        path: path.into(),
        message: message.into(),
    }
}

/// A `require_group`/`require_amr` value: one string or an array of strings, absent means empty.
fn gateway_string_list(
    object: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &str,
) -> Result<Vec<String>, Error> {
    match object.get(key) {
        None | Some(serde_json::Value::Null) => Ok(Vec::new()),
        Some(serde_json::Value::String(item)) => Ok(vec![item.clone()]),
        Some(serde_json::Value::Array(items)) => {
            let mut values = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                match item {
                    serde_json::Value::String(value) => values.push(value.clone()),
                    other => {
                        return Err(gateway_invalid(
                            format!("{path}.{key}[{index}]"),
                            format!(
                                "auth_gateway field `{key}` entries must be strings, got {}",
                                json_kind(other)
                            ),
                        ))
                    }
                }
            }
            Ok(values)
        }
        Some(other) => Err(gateway_invalid(
            format!("{path}.{key}"),
            format!(
                "auth_gateway field `{key}` must be a string or an array of strings, got {}",
                json_kind(other)
            ),
        )),
    }
}

fn json_kind(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "a boolean",
        serde_json::Value::Number(_) => "a number",
        serde_json::Value::String(_) => "a string",
        serde_json::Value::Array(_) => "an array",
        serde_json::Value::Object(_) => "an object",
    }
}

impl std::fmt::Debug for AuthGatewayHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `SessionManager` does not implement `Debug`; show the config only.
        f.debug_struct("AuthGatewayHandler")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

#[async_trait::async_trait]
impl Handler for AuthGatewayHandler {
    fn name(&self) -> &'static str {
        "auth_gateway"
    }

    async fn handle(&self, mut request: Request) -> Result<Outcome, Error> {
        // 1. Strip first, on every path: OP/sign-in routes continue with a clean request,
        //    site routes continue only with gateway-injected headers.
        strip_identity_headers(&mut request);

        // 2. Reserved-prefix OP/sign-in routing: hand the clean request to the OP/sign-in
        //    chain downstream; no policy check, no injection.
        if self.config.is_reserved(request.uri.path()) {
            return Ok(Outcome::Continue(request));
        }

        // 3. Site route: resolve the session.
        let session_id = session_cookie_value(&request);
        let identity = match &session_id {
            Some(id) => self
                .sessions
                .get(id)
                .ok()
                .and_then(|data| SessionIdentity::from_json(&data)),
            None => None,
        };

        match evaluate_policy(identity.as_ref(), &self.config.policy, now_secs()) {
            PolicyDecision::Allow => {
                let id = session_id.expect("allow implies a session ID");
                let identity = identity.expect("allow implies a parsed identity");
                inject_identity_headers(&mut request, &identity, &id, &self.config)?;
                Ok(Outcome::Continue(request))
            }
            PolicyDecision::Unauthenticated => redirect_response(&self.config.authorize_uri),
            PolicyDecision::Deny(denial) => Ok(denial_response(&denial)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Uri;

    /// Build a request with the given headers (`Request::new` is public).
    fn request_with(
        method: http::Method,
        uri: &str,
        headers: http::HeaderMap<HeaderValue>,
    ) -> Request {
        let mut request = Request::new(method, uri.parse::<Uri>().expect("uri parses"));
        request.headers = headers;
        request
    }

    fn identity(json: serde_json::Value) -> SessionIdentity {
        SessionIdentity::from_json(&json).expect("parse")
    }

    fn base() -> serde_json::Value {
        serde_json::json!({
            "user": "alice",
            "groups": ["staff", "admin"],
            "email": "alice@example.com",
            "name": "Alice Example",
            "amr": ["passkey"],
            "acr": "2",
            "auth_time": 1000,
            "method": "passkey",
        })
    }

    #[test]
    fn parse_requires_user() {
        assert!(SessionIdentity::from_json(&serde_json::json!({})).is_none());
        assert!(SessionIdentity::from_json(&serde_json::json!({"user": "  "})).is_none());
        let id = identity(serde_json::json!({"user": "bob"}));
        assert_eq!(id.user, "bob");
        assert!(id.groups.is_empty());
        assert_eq!(id.method, METHOD_PASSKEY);
    }

    #[test]
    fn empty_policy_allows() {
        let id = identity(base());
        assert_eq!(
            evaluate_policy(Some(&id), &AuthPolicy::new(), 1000),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn no_session_is_unauthenticated() {
        assert_eq!(
            evaluate_policy(None, &AuthPolicy::new(), 1000),
            PolicyDecision::Unauthenticated
        );
    }

    #[test]
    fn require_group_any_of() {
        let id = identity(base());
        let policy = AuthPolicy {
            require_group: vec!["ops".into(), "staff".into()],
            ..AuthPolicy::new()
        };
        assert_eq!(
            evaluate_policy(Some(&id), &policy, 1000),
            PolicyDecision::Allow
        );
        let policy = AuthPolicy {
            require_group: vec!["ops".into(), "infra".into()],
            ..AuthPolicy::new()
        };
        assert_eq!(
            evaluate_policy(Some(&id), &policy, 1000),
            PolicyDecision::Deny(PolicyDenial::Group)
        );
    }

    #[test]
    fn require_acr_numeric_and_string() {
        let id = identity(base()); // acr "2"
        let policy = AuthPolicy {
            require_acr: Some("1".into()),
            ..AuthPolicy::new()
        };
        assert_eq!(
            evaluate_policy(Some(&id), &policy, 1000),
            PolicyDecision::Allow
        );
        let policy = AuthPolicy {
            require_acr: Some("3".into()),
            ..AuthPolicy::new()
        };
        assert_eq!(
            evaluate_policy(Some(&id), &policy, 1000),
            PolicyDecision::Deny(PolicyDenial::Acr {
                required: "3".into(),
                actual: Some("2".into()),
            })
        );
        // Non-numeric: exact equality.
        let policy = AuthPolicy {
            require_acr: Some("urn:mace:2".into()),
            ..AuthPolicy::new()
        };
        let id2 = identity(serde_json::json!({"user": "a", "acr": "urn:mace:2"}));
        assert_eq!(
            evaluate_policy(Some(&id2), &policy, 1000),
            PolicyDecision::Allow
        );
        // Absent acr never meets a requirement.
        let policy = AuthPolicy {
            require_acr: Some("0".into()),
            ..AuthPolicy::new()
        };
        assert!(matches!(
            evaluate_policy(
                Some(&id),
                &AuthPolicy {
                    require_acr: Some("9".into()),
                    ..AuthPolicy::new()
                },
                1000
            ),
            PolicyDecision::Deny(PolicyDenial::Acr { .. })
        ));
    }

    #[test]
    fn require_amr_any_of() {
        let id = identity(base());
        let policy = AuthPolicy {
            require_amr: vec!["otp".into(), "passkey".into()],
            ..AuthPolicy::new()
        };
        assert_eq!(
            evaluate_policy(Some(&id), &policy, 1000),
            PolicyDecision::Allow
        );
        let policy = AuthPolicy {
            require_amr: vec!["otp".into(), "pwd".into()],
            ..AuthPolicy::new()
        };
        assert_eq!(
            evaluate_policy(Some(&id), &policy, 1000),
            PolicyDecision::Deny(PolicyDenial::Amr {
                required: vec!["otp".into(), "pwd".into()],
            })
        );
    }

    #[test]
    fn max_age_boundary() {
        let id = identity(base()); // auth_time 1000
        let policy = AuthPolicy {
            max_age: Some(Duration::from_secs(5)),
            ..AuthPolicy::new()
        };
        // Exactly at the boundary: allowed.
        assert_eq!(
            evaluate_policy(Some(&id), &policy, 1005),
            PolicyDecision::Allow
        );
        assert_eq!(
            evaluate_policy(Some(&id), &policy, 1006),
            PolicyDecision::Deny(PolicyDenial::MaxAge {
                max_age: Duration::from_secs(5)
            })
        );
    }

    #[test]
    fn break_glass_gate() {
        let bg = identity(serde_json::json!({
            "user": "root",
            "method": "break_glass",
            "auth_time": 1000,
        }));
        let strict = AuthPolicy::new();
        assert_eq!(
            evaluate_policy(Some(&bg), &strict, 1000),
            PolicyDecision::Deny(PolicyDenial::BreakGlass)
        );
        let lenient = AuthPolicy {
            allow_break_glass: true,
            ..AuthPolicy::new()
        };
        assert_eq!(
            evaluate_policy(Some(&bg), &lenient, 1000),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn strip_is_case_insensitive() {
        let mut headers = http::HeaderMap::new();
        headers.insert("remote-user", HeaderValue::from_static("mallory"));
        headers.insert("REMOTE-GROUPS", HeaderValue::from_static("root"));
        headers.insert("X-authn-method", HeaderValue::from_static("passkey"));
        headers.insert("X-Authn-Jwt", HeaderValue::from_static("forged"));
        headers.insert("X-Authn-Session", HeaderValue::from_static("stolen"));
        headers.insert("Remote-Email", HeaderValue::from_static("m@l.co"));
        headers.insert("Remote-Name", HeaderValue::from_static("Mallory"));
        headers.insert("Content-Type", HeaderValue::from_static("text/plain"));
        let mut request = request_with(http::Method::GET, "/site", headers);
        strip_identity_headers(&mut request);
        assert_eq!(request.headers.len(), 1);
        assert!(request.headers.contains_key("content-type"));
    }

    #[test]
    fn injection_sets_all_headers() {
        let id = identity(base());
        let mut request = request_with(http::Method::GET, "/site", http::HeaderMap::new());
        inject_identity_headers(&mut request, &id, "sid-123", &AuthGatewayConfig::default())
            .expect("inject");
        assert_eq!(request.headers["remote-user"], "alice");
        assert_eq!(request.headers["remote-groups"], "staff,admin");
        assert_eq!(request.headers["remote-email"], "alice@example.com");
        assert_eq!(request.headers["remote-name"], "Alice Example");
        assert_eq!(request.headers["x-authn-session"], "sid-123");
        assert_eq!(request.headers["x-authn-method"], "passkey");
        assert!(!request.headers.contains_key("x-authn-jwt"));
    }

    #[test]
    fn inject_jwt_is_opt_in() {
        let json = serde_json::json!({"user": "alice", "jwt": "eyJhb"});
        let id = identity(json);
        let config = AuthGatewayConfig {
            inject_jwt: true,
            ..AuthGatewayConfig::default()
        };
        let mut request = request_with(http::Method::GET, "/site", http::HeaderMap::new());
        inject_identity_headers(&mut request, &id, "sid", &config).expect("inject");
        assert_eq!(request.headers["x-authn-jwt"], "eyJhb");
    }

    #[test]
    fn cookie_parsing() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            COOKIE,
            HeaderValue::from_static("theme=dark; __Host-authgw_session=abc.def; other=1"),
        );
        let request = request_with(http::Method::GET, "/", headers);
        assert_eq!(session_cookie_value(&request).as_deref(), Some("abc.def"));

        // Prefix-collision guard.
        let mut headers = http::HeaderMap::new();
        headers.insert(
            COOKIE,
            HeaderValue::from_static("x__Host-authgw_session=nope; __Host-authgw_session=yes"),
        );
        let request = request_with(http::Method::GET, "/", headers);
        assert_eq!(session_cookie_value(&request).as_deref(), Some("yes"));

        // Split across two Cookie headers.
        let mut headers = http::HeaderMap::new();
        headers.append(COOKIE, HeaderValue::from_static("a=1"));
        headers.append(
            COOKIE,
            HeaderValue::from_static("__Host-authgw_session=sid2"),
        );
        let request = request_with(http::Method::GET, "/", headers);
        assert_eq!(session_cookie_value(&request).as_deref(), Some("sid2"));
    }

    // --- T-AUTHGW-013: flat JSON construction (`from_json_with_stock_compat`) ---

    const ROUTE_PATH: &str = "routes[0]/handle[0]";

    fn from_json(
        value: serde_json::Value,
        stock_compat: bool,
    ) -> Result<AuthGatewayHandler, Error> {
        AuthGatewayHandler::from_json_with_stock_compat(&value, ROUTE_PATH, stock_compat)
    }

    /// The located `InvalidConfig` error of a failed construction.
    fn invalid_parts(error: Error) -> (String, String) {
        match error {
            Error::InvalidConfig { path, message } => (path, message),
            other => panic!("expected InvalidConfig, got {other:?}"),
        }
    }

    #[test]
    fn from_json_handler_only_applies_defaults() {
        let handler = from_json(serde_json::json!({"handler": "auth_gateway"}), false)
            .expect("defaults construct");
        let config = handler.config();
        assert_eq!(config.authorize_uri, DEFAULT_AUTHORIZE_URI);
        assert_eq!(config.op_prefix, DEFAULT_OP_PREFIX);
        assert!(!config.inject_jwt);
        assert!(config.policy.require_group.is_empty());
        assert_eq!(config.policy.require_acr, None);
        assert!(config.policy.require_amr.is_empty());
        assert_eq!(config.policy.max_age, None);
        assert!(!config.policy.allow_break_glass);
    }

    #[test]
    fn from_json_full_flat_object_parses_every_field() {
        let handler = from_json(
            serde_json::json!({
                "handler": "auth_gateway",
                "authorize_uri": "/gw/login",
                "op_prefix": "/.gw/",
                "inject_jwt": true,
                "require_group": ["staff", "admin"],
                "require_acr": 2,
                "require_amr": "passkey",
                "max_age": "15m",
                "allow_break_glass": true,
            }),
            false,
        )
        .expect("full object parses");
        let config = handler.config();
        assert_eq!(config.authorize_uri, "/gw/login");
        assert_eq!(config.op_prefix, "/.gw/");
        assert!(config.inject_jwt);
        assert_eq!(config.policy.require_group, ["staff", "admin"]);
        // The policy field is the string form of the ACR level.
        assert_eq!(config.policy.require_acr.as_deref(), Some("2"));
        // A bare string is the one-element list form.
        assert_eq!(config.policy.require_amr, ["passkey"]);
        assert_eq!(config.policy.max_age, Some(Duration::from_secs(15 * 60)));
        assert!(config.policy.allow_break_glass);
    }

    #[test]
    fn from_json_max_age_accepts_seconds_and_duration_strings() {
        let seconds = from_json(
            serde_json::json!({"handler": "auth_gateway", "max_age": 90}),
            false,
        )
        .expect("seconds parse");
        assert_eq!(
            seconds.config().policy.max_age,
            Some(Duration::from_secs(90))
        );
        let duration = from_json(
            serde_json::json!({"handler": "auth_gateway", "max_age": "1h30m"}),
            false,
        )
        .expect("duration string parses");
        assert_eq!(
            duration.config().policy.max_age,
            Some(Duration::from_secs(5400))
        );
    }

    #[test]
    fn from_json_op_prefix_accepts_boundary_safe_values() {
        // T-AUTHGW-OPPREFIX-VALIDATE: a bare `/` reserves the whole site (an operator
        // writing `/` means exactly that); trailing-slash prefixes match whole segments.
        for prefix in ["/", "/.authgw/", "/gw/"] {
            let handler = from_json(
                serde_json::json!({"handler": "auth_gateway", "op_prefix": prefix}),
                false,
            )
            .unwrap_or_else(|error| panic!("{prefix:?} must parse: {error:?}"));
            assert_eq!(handler.config().op_prefix, prefix);
            assert!(handler.config().is_reserved(&format!("{prefix}authorize")));
        }
    }

    #[test]
    fn from_json_empty_op_prefix_is_a_located_error() {
        // An empty prefix is a prefix of every path: without this rejection every route
        // would be reserved and enforcement would silently disable.
        let error = from_json(
            serde_json::json!({"handler": "auth_gateway", "op_prefix": ""}),
            false,
        )
        .expect_err("empty op_prefix rejected");
        let (path, message) = invalid_parts(error);
        assert_eq!(path, format!("{ROUTE_PATH}.op_prefix"));
        assert!(
            message.starts_with("auth_gateway field `op_prefix` must not be empty"),
            "{message}"
        );
        assert!(
            message.contains("enforcement would silently disable"),
            "{message}"
        );
    }

    #[test]
    fn from_json_non_boundary_op_prefix_is_a_located_error() {
        // `/gw` also reserves `/gwoffice`: the colliding-prefix case from the retroactive
        // review of T-AUTHGW-013-IMPL.
        let error = from_json(
            serde_json::json!({"handler": "auth_gateway", "op_prefix": "/gw"}),
            false,
        )
        .expect_err("non-boundary op_prefix rejected");
        let (path, message) = invalid_parts(error);
        assert_eq!(path, format!("{ROUTE_PATH}.op_prefix"));
        assert!(
            message.contains("auth_gateway field `op_prefix` must end with `/`"),
            "{message}"
        );
        assert!(
            message.contains("sibling paths such as `/gwoffice`"),
            "{message}"
        );
    }

    #[test]
    fn from_json_relative_op_prefix_is_a_located_error() {
        let error = from_json(
            serde_json::json!({"handler": "auth_gateway", "op_prefix": "gw"}),
            false,
        )
        .expect_err("relative op_prefix rejected");
        let (path, message) = invalid_parts(error);
        assert_eq!(path, format!("{ROUTE_PATH}.op_prefix"));
        assert!(
            message.contains("auth_gateway field `op_prefix` must start with `/`"),
            "{message}"
        );
    }

    #[test]
    fn from_json_unknown_field_is_a_located_error() {
        let error = from_json(
            serde_json::json!({"handler": "auth_gateway", "nope": true}),
            false,
        )
        .expect_err("unknown field rejected");
        let (path, message) = invalid_parts(error);
        assert_eq!(path, format!("{ROUTE_PATH}.nope"));
        assert!(
            message.contains("unknown auth_gateway field `nope`"),
            "{message}"
        );
    }

    #[test]
    fn from_json_wrong_typed_field_is_a_located_error() {
        let error = from_json(
            serde_json::json!({"handler": "auth_gateway", "authorize_uri": 5}),
            false,
        )
        .expect_err("wrong-typed field rejected");
        let (path, message) = invalid_parts(error);
        assert_eq!(path, format!("{ROUTE_PATH}.authorize_uri"));
        assert!(
            message.contains("`authorize_uri` must be a string"),
            "{message}"
        );

        let error = from_json(
            serde_json::json!({"handler": "auth_gateway", "require_group": [1, 2]}),
            false,
        )
        .expect_err("non-string list entry rejected");
        let (path, message) = invalid_parts(error);
        assert_eq!(path, format!("{ROUTE_PATH}.require_group[0]"));
        assert!(
            message.contains("`require_group` entries must be strings"),
            "{message}"
        );
    }

    #[test]
    fn from_json_stock_compat_rejects_the_extension_directive() {
        let error = from_json(
            serde_json::json!({"handler": "auth_gateway", "authorize_uri": "/gw/login"}),
            true,
        )
        .expect_err("stock compat rejects auth_gateway");
        let (path, message) = invalid_parts(error);
        assert_eq!(path, format!("{ROUTE_PATH}/handler"));
        assert!(
            message.contains("`auth_gateway` is a caddy-rs extension directive"),
            "{message}"
        );
    }
}
