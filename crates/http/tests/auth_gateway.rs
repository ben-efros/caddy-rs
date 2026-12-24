//! Integration tests for the `auth_gateway` route handler (T-AUTHGW-012): reserved-prefix
//! OP/sign-in routing, site-route policy check, case-insensitive identity-header strip, and
//! header injection. Mirrors the unit+integration split the 011/020 stories used; the pure
//! policy decisions have unit tests in `src/auth_gateway.rs`, this file drives the full
//! [`Handler`] surface over a real [`SessionManager`].

use std::sync::Arc;
use std::time::Duration;

use http::header::{HeaderValue, COOKIE, LOCATION};
use http::{HeaderMap, Method, StatusCode};
use serde_json::json;

use caddy_rs_authgw::session::SessionManager;
use caddy_rs_http::{AuthGatewayConfig, AuthGatewayHandler, AuthPolicy, Handler, Outcome, Request};

fn session_manager() -> Arc<SessionManager> {
    Arc::new(SessionManager::new(
        Duration::from_secs(3600),
        Duration::from_secs(86_400),
        1,
    ))
}

fn handler(config: AuthGatewayConfig) -> (AuthGatewayHandler, Arc<SessionManager>) {
    let sessions = session_manager();
    (
        AuthGatewayHandler::new(Arc::clone(&sessions), config),
        sessions,
    )
}

fn request(path: &str, cookie: Option<&str>) -> Request {
    let mut request = Request::new(Method::GET, path.parse().expect("uri parses"));
    if let Some(cookie) = cookie {
        request.headers.insert(
            COOKIE,
            HeaderValue::from_str(&format!("__Host-authgw_session={cookie}"))
                .expect("cookie header"),
        );
    }
    request
}

/// A full session payload: user alice in groups staff/admin, passkey, acr 2.
fn session_payload() -> serde_json::Value {
    json!({
        "user": "alice",
        "groups": ["staff", "admin"],
        "email": "alice@example.com",
        "name": "Alice Example",
        "amr": ["passkey"],
        "acr": "2",
        "auth_time": 1_735_000_000u64,
        "method": "passkey",
        "jwt": "eyJhbGciOiJFUzI1NiJ9.payload.sig",
    })
}

fn create_session(sessions: &SessionManager, payload: serde_json::Value) -> String {
    sessions.create(payload).expect("create session").session_id
}

fn expect_continue(outcome: Outcome) -> Request {
    match outcome {
        Outcome::Continue(request) => request,
        other => panic!("expected Continue, got {:?}", status_of(&other)),
    }
}

fn expect_respond(outcome: Outcome) -> caddy_rs_http::Response {
    match outcome {
        Outcome::Respond(response) => response,
        other => panic!("expected Respond, got Continue"),
    }
}

fn status_of(outcome: &Outcome) -> StatusCode {
    match outcome {
        Outcome::Continue(_) => StatusCode::OK,
        Outcome::Respond(response) => response.status,
    }
}

/// Mixed-case client-supplied identity headers (the strip list in every casing flavour).
fn forged_identity_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("remote-user", HeaderValue::from_static("mallory"));
    headers.insert("REMOTE-GROUPS", HeaderValue::from_static("root"));
    headers.insert("Remote-Email", HeaderValue::from_static("m@l.lan"));
    headers.insert("remote-name", HeaderValue::from_static("Mallory"));
    headers.insert("X-Authn-Session", HeaderValue::from_static("stolen-id"));
    headers.insert("x-authn-method", HeaderValue::from_static("passkey"));
    headers.insert("X-AUTHN-JWT", HeaderValue::from_static("forged-jwt"));
    headers
}

// ---------------------------------------------------------------------------
// Reserved-prefix OP/sign-in routing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn reserved_prefix_op_route_continues_with_zero_identity_headers() {
    let (handler, sessions) = handler(AuthGatewayConfig::default());
    // Even a valid session on an OP path must not inject: the OP chain serves it.
    let sid = create_session(&sessions, session_payload());

    let mut req = request("/.authgw/sign-in", Some(&sid));
    req.headers = forged_identity_headers();

    let req = expect_continue(handler.handle(req).await.expect("handle"));
    for name in [
        "remote-user",
        "remote-groups",
        "remote-email",
        "remote-name",
        "x-authn-session",
        "x-authn-method",
        "x-authn-jwt",
    ] {
        assert!(
            !req.headers.contains_key(name),
            "`{name}` survived the strip on an OP route"
        );
    }
    assert_eq!(
        req.headers.len(),
        0,
        "OP route must reach upstream with zero identity headers"
    );
}

#[tokio::test]
async fn reserved_prefix_boundaries() {
    let (handler, _sessions) = handler(AuthGatewayConfig::default());

    // Exact prefix and a nested path: both OP routes.
    for path in [
        "/.authgw/",
        "/.authgw/authorize",
        "/.authgw/.well-known/jwks.json",
    ] {
        let outcome = handler.handle(request(path, None)).await.expect("handle");
        assert!(
            matches!(outcome, Outcome::Continue(_)),
            "`{path}` should route to the OP chain"
        );
    }

    // "/.authgw" (no trailing slash) is a site route: unauthenticated → 302.
    let outcome = handler
        .handle(request("/.authgw", None))
        .await
        .expect("handle");
    let response = expect_respond(outcome);
    assert_eq!(response.status, StatusCode::FOUND);
}

#[tokio::test]
async fn custom_op_prefix_routes() {
    let config = AuthGatewayConfig {
        op_prefix: "/__gw/".to_string(),
        ..AuthGatewayConfig::default()
    };
    let (handler, _sessions) = handler(config);

    let outcome = handler
        .handle(request("/__gw/sign-in", None))
        .await
        .expect("handle");
    assert!(matches!(outcome, Outcome::Continue(_)));
    // The default prefix is no longer reserved once overridden.
    let outcome = handler
        .handle(request("/.authgw/authorize", None))
        .await
        .expect("handle");
    assert!(matches!(outcome, Outcome::Respond(_)));
}

// ---------------------------------------------------------------------------
// Unauthenticated site routes → 302
// ---------------------------------------------------------------------------

#[tokio::test]
async fn site_route_without_cookie_redirects_to_authorize() {
    let (handler, _sessions) = handler(AuthGatewayConfig::default());
    let response = expect_respond(
        handler
            .handle(request("/site", None))
            .await
            .expect("handle"),
    );
    assert_eq!(response.status, StatusCode::FOUND);
    assert_eq!(
        response.headers[LOCATION], "/.authgw/authorize",
        "302 must point at the configured authorize URI"
    );
}

#[tokio::test]
async fn site_route_with_unknown_session_redirects() {
    let (handler, _sessions) = handler(AuthGatewayConfig::new("/login?rd={ui}"));
    let response = expect_respond(
        handler
            .handle(request("/site", Some("no-such-session-id")))
            .await
            .expect("handle"),
    );
    assert_eq!(response.status, StatusCode::FOUND);
    assert_eq!(response.headers[LOCATION], "/login?rd={ui}");
}

#[tokio::test]
async fn site_route_with_epoch_rotated_session_redirects() {
    // Create the session under epoch 7, then rotate the epoch before the handler looks
    // the session up: `SessionManager::get` must report EpochMismatch → 302.
    let mut sessions =
        SessionManager::new(Duration::from_secs(3600), Duration::from_secs(86_400), 7);
    let sid = create_session(&sessions, session_payload());
    sessions.set_auth_epoch(8);
    let handler = AuthGatewayHandler::new(Arc::new(sessions), AuthGatewayConfig::default());

    let response = expect_respond(
        handler
            .handle(request("/site", Some(&sid)))
            .await
            .expect("handle"),
    );
    assert_eq!(response.status, StatusCode::FOUND);
}

// ---------------------------------------------------------------------------
// Authenticated site routes: strip + inject
// ---------------------------------------------------------------------------

#[tokio::test]
async fn site_route_happy_path_strips_forged_and_injects_all_headers() {
    let (handler, sessions) = handler(AuthGatewayConfig::default());
    let sid = create_session(&sessions, session_payload());

    let mut req = request("/site", Some(&sid));
    // Append (not replace) the forged headers so the session cookie survives: the
    // handler strips identity headers before injecting, so no duplicates remain.
    for (name, value) in forged_identity_headers().iter() {
        req.headers.append(name, value.clone());
    }

    let req = expect_continue(handler.handle(req).await.expect("handle"));
    assert_eq!(req.headers["remote-user"], "alice");
    assert_eq!(req.headers["remote-groups"], "staff,admin");
    assert_eq!(req.headers["remote-email"], "alice@example.com");
    assert_eq!(req.headers["remote-name"], "Alice Example");
    assert_eq!(req.headers["x-authn-session"], sid);
    assert_eq!(req.headers["x-authn-method"], "passkey");
    assert!(
        !req.headers.contains_key("x-authn-jwt"),
        "X-Authn-Jwt is opt-in and must be absent by default"
    );
    // No duplicates: the forged values were replaced, not appended to.
    assert_eq!(req.headers.get_all("remote-user").into_iter().count(), 1);
}

#[tokio::test]
async fn site_route_injects_jwt_when_enabled() {
    let config = AuthGatewayConfig {
        inject_jwt: true,
        ..AuthGatewayConfig::default()
    };
    let (handler, sessions) = handler(config);
    let sid = create_session(&sessions, session_payload());

    let req = expect_continue(
        handler
            .handle(request("/site", Some(&sid)))
            .await
            .expect("handle"),
    );
    assert_eq!(
        req.headers["x-authn-jwt"],
        "eyJhbGciOiJFUzI1NiJ9.payload.sig"
    );
}

#[tokio::test]
async fn site_route_without_optional_claims_injects_only_required() {
    let (handler, sessions) = handler(AuthGatewayConfig::default());
    let sid = create_session(
        &sessions,
        json!({"user": "bob", "method": "legacy", "auth_time": 1_735_000_000u64}),
    );

    let req = expect_continue(
        handler
            .handle(request("/site", Some(&sid)))
            .await
            .expect("handle"),
    );
    assert_eq!(req.headers["remote-user"], "bob");
    assert_eq!(req.headers["x-authn-method"], "legacy");
    assert_eq!(req.headers["x-authn-session"], sid);
    assert!(!req.headers.contains_key("remote-groups"));
    assert!(!req.headers.contains_key("remote-email"));
    assert!(!req.headers.contains_key("remote-name"));
}

// ---------------------------------------------------------------------------
// Policy denials → 403
// ---------------------------------------------------------------------------

#[tokio::test]
async fn policy_group_denial_is_403() {
    let config = AuthGatewayConfig {
        policy: AuthPolicy {
            require_group: vec!["ops".to_string()],
            ..AuthPolicy::default()
        },
        ..AuthGatewayConfig::default()
    };
    let (handler, sessions) = handler(config);
    let sid = create_session(&sessions, session_payload()); // groups: staff/admin

    let response = expect_respond(
        handler
            .handle(request("/site", Some(&sid)))
            .await
            .expect("handle"),
    );
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    let body = String::from_utf8(response.body.to_vec()).expect("utf8 body");
    assert!(body.contains("require_group"), "body was: {body}");
}

#[tokio::test]
async fn policy_group_passes_on_intersection() {
    let config = AuthGatewayConfig {
        policy: AuthPolicy {
            require_group: vec!["admin".to_string(), "ops".to_string()],
            ..AuthPolicy::default()
        },
        ..AuthGatewayConfig::default()
    };
    let (handler, sessions) = handler(config);
    let sid = create_session(&sessions, session_payload());
    let outcome = handler
        .handle(request("/site", Some(&sid)))
        .await
        .expect("handle");
    assert!(matches!(outcome, Outcome::Continue(_)));
}

#[tokio::test]
async fn break_glass_session_denied_unless_allowed() {
    let payload = json!({
        "user": "root",
        "groups": ["staff"],
        "amr": ["break_glass"],
        "auth_time": 1_735_000_000u64,
        "method": "break_glass",
    });

    // Strict policy: break-glass sessions are denied.
    let (strict_handler, strict_sessions) = handler(AuthGatewayConfig::default());
    let sid = create_session(&strict_sessions, payload.clone());
    let response = expect_respond(
        strict_handler
            .handle(request("/site", Some(&sid)))
            .await
            .expect("handle"),
    );
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    let body = String::from_utf8(response.body.to_vec()).expect("utf8 body");
    assert!(body.contains("break-glass"), "body was: {body}");

    // Lenient policy: the same session passes and is injected.
    let config = AuthGatewayConfig {
        policy: AuthPolicy {
            allow_break_glass: true,
            ..AuthPolicy::default()
        },
        ..AuthGatewayConfig::default()
    };
    let (lenient_handler, lenient_sessions) = handler(config);
    let sid = create_session(&lenient_sessions, payload);
    let req = expect_continue(
        lenient_handler
            .handle(request("/site", Some(&sid)))
            .await
            .expect("handle"),
    );
    assert_eq!(req.headers["remote-user"], "root");
    assert_eq!(req.headers["x-authn-method"], "break_glass");
}

#[tokio::test]
async fn max_age_denial_is_403() {
    let config = AuthGatewayConfig {
        policy: AuthPolicy {
            max_age: Some(Duration::from_secs(60)),
            ..AuthPolicy::default()
        },
        ..AuthGatewayConfig::default()
    };
    let (handler, sessions) = handler(config);
    // auth_time far in the past.
    let sid = create_session(
        &sessions,
        json!({"user": "alice", "auth_time": 1_000u64, "method": "passkey"}),
    );
    let response = expect_respond(
        handler
            .handle(request("/site", Some(&sid)))
            .await
            .expect("handle"),
    );
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    let body = String::from_utf8(response.body.to_vec()).expect("utf8 body");
    assert!(body.contains("max_age"), "body was: {body}");
}
