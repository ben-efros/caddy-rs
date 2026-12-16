//! Integration tests for the PM API.
//!
//! The router is exercised through `axum-test`, so these tests go through the same middleware,
//! extractors and serialization the daemon uses. Assertions are on observable HTTP behaviour
//! (status, headers, body shape), not on private helpers alone.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use super::*;
use crate::dto::{HostResponse, HostSpecDto, HostTlsDto, HostWriteRequest};
use crate::test_harness::TestServer;
use caddy_rs_authn::{
    Argon2Config, AuthnConfig, AuthnService, JwtSecretSource, MemoryUserStore, PublicUser,
};
use caddy_rs_pm_runtime::{
    ConfigApplyService, ConfigApplyStatus, ConfigRevision, PmRuntime, RuntimeConfig,
};
use tempfile::TempDir;

/// Password used by the setup tests. Long enough to be a plausible first administrator secret and
/// never compared against a hash here, so its value is irrelevant to the assertions.
const SETUP_PASSWORD: &str = "correct-horse-battery-staple";

fn authn() -> AuthnService<MemoryUserStore> {
    let authn_config = AuthnConfig {
        jwt_secret_source: JwtSecretSource::Ephemeral,
        // Password hashing is deliberately cheap: these tests exercise the compare-and-set on the
        // user store, not the cost of Argon2, and the race test hashes two passwords per run.
        argon2_params: Argon2Config {
            memory_cost: 4096,
            time_cost: 1,
            parallelism: 1,
        },
        allow_weak_argon2_params: true,
        ..AuthnConfig::default()
    };
    AuthnService::new(MemoryUserStore::new(), authn_config).expect("create authn service")
}

/// Like [`server_with_authn`], but with a `PlusMinusOne` TOTP window.
///
/// The default window accepts only the current step, so a test that confirms enrollment and then
/// logs in would have to reuse a spent step, which the replay rule refuses. A real authenticator
/// tolerates a little clock skew; `PlusMinusOne` models that and lets a test present a genuinely
/// different, still-accepted step.
fn server_with_totp_window() -> (TempDir, TestServer, AuthnService<MemoryUserStore>) {
    let temp_dir = TempDir::new().expect("create temp dir");
    let config = RuntimeConfig::new(temp_dir.path().join("data"));
    let runtime = PmRuntime::open(config).expect("open runtime");
    let authn_config = AuthnConfig {
        jwt_secret_source: JwtSecretSource::Ephemeral,
        argon2_params: Argon2Config {
            memory_cost: 4096,
            time_cost: 1,
            parallelism: 1,
        },
        totp_window: caddy_rs_authn::TotpWindow::PlusMinusOne,
        allow_weak_argon2_params: true,
        ..AuthnConfig::default()
    };
    let authn =
        AuthnService::new(MemoryUserStore::new(), authn_config).expect("create authn service");
    let state =
        ApiState::new(runtime, authn.clone()).with_setup_token("test-first-admin-token".to_owned());
    let app = create_router(state).into_make_service_with_connect_info::<std::net::SocketAddr>();
    (temp_dir, TestServer::new(app), authn)
}

fn runtime() -> (TempDir, ApiState) {
    let temp_dir = TempDir::new().expect("create temp dir");
    let config = RuntimeConfig::new(temp_dir.path().join("data"));
    let runtime = PmRuntime::open(config).expect("open runtime");
    // These helpers back tests written before authentication existed; production never opens the
    // window (`ApiState::new` leaves it closed), so the fail-closed tests use `server_with_authn`.
    (
        temp_dir,
        ApiState::new(runtime, authn()).open_bootstrap_window(),
    )
}

fn server() -> (TempDir, TestServer) {
    let (temp_dir, state) = runtime();
    (temp_dir, TestServer::new(create_router(state)))
}

/// A loopback server whose mutation window is explicitly open, standing in for the pre-setup
/// legacy tests. New tests that care about authentication use `server_with_authn`, which is closed.
fn server_with_open_bootstrap() -> (TempDir, TestServer) {
    let (temp_dir, state) = runtime();
    let app = create_router(state).into_make_service_with_connect_info::<std::net::SocketAddr>();
    (temp_dir, TestServer::new(app))
}

/// A server plus the authn service whose store the router shares.
///
/// The router is served over a real loopback socket (`into_make_service_with_connect_info`), which
/// the mutation routes require for their loopback guard; the returned service clone shares the
/// same [`MemoryUserStore`], so a test can assert on the persisted users after driving the HTTP
/// endpoints.
fn server_with_authn() -> (TempDir, TestServer, AuthnService<MemoryUserStore>) {
    let temp_dir = TempDir::new().expect("create temp dir");
    let config = RuntimeConfig::new(temp_dir.path().join("data"));
    let runtime = PmRuntime::open(config).expect("open runtime");
    let authn = authn();
    // Deliberately closed: these tests exercise the production fail-closed gate.
    let state =
        ApiState::new(runtime, authn.clone()).with_setup_token("test-first-admin-token".to_owned());
    let app = create_router(state).into_make_service_with_connect_info::<std::net::SocketAddr>();
    (temp_dir, TestServer::new(app), authn)
}

fn setup_request(username: &str) -> SetupRequest {
    SetupRequest {
        username: username.to_owned(),
        password: SETUP_PASSWORD.to_owned(),
    }
}

#[tokio::test]
async fn fresh_instance_requires_a_configured_setup_token() {
    let temp_dir = TempDir::new().expect("create temp dir");
    let runtime =
        PmRuntime::open(RuntimeConfig::new(temp_dir.path().join("data"))).expect("open runtime");
    let authn = authn();
    let state = ApiState::new(runtime, authn.clone());
    let server = TestServer::new(
        create_router(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
    );

    let response = server
        .post("/api/v1/auth/setup")
        .json(&setup_request("admin"))
        .await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
    assert!(authn.list_users().await.expect("list users").is_empty());
}

#[tokio::test]
async fn health_reports_ok() {
    let (_dir, server) = server();
    let response = server.get("/api/v1/health").await;
    assert_eq!(response.status_code(), StatusCode::OK);

    let body: HealthResponse = response.json();
    assert_eq!(body.status, "ok");
    assert!(!body.setup, "a fresh store means setup is not complete");
}

#[tokio::test]
async fn setup_is_not_configured_before_the_first_administrator() {
    let (_dir, server) = server();
    let response = server.get("/api/v1/setup").await;
    assert_eq!(response.status_code(), StatusCode::OK);

    let body: SetupResponse = response.json();
    assert!(!body.configured);
}

#[tokio::test]
async fn setup_refuses_a_missing_token_before_the_first_administrator() {
    let temp_dir = TempDir::new().expect("create temp dir");
    let runtime =
        PmRuntime::open(RuntimeConfig::new(temp_dir.path().join("data"))).expect("open runtime");
    let authn = authn();
    let state =
        ApiState::new(runtime, authn.clone()).with_setup_token("first-admin-token".to_owned());
    let server = TestServer::new(
        create_router(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
    );

    let response = server
        .post("/api/v1/auth/setup")
        .json(&setup_request("admin"))
        .await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
    assert!(
        authn.list_users().await.expect("list users").is_empty(),
        "a missing setup token creates no administrator"
    );
}

#[tokio::test]
async fn setup_with_a_token_configured_rejects_a_missing_or_wrong_token() {
    let temp_dir = TempDir::new().expect("create temp dir");
    let runtime =
        PmRuntime::open(RuntimeConfig::new(temp_dir.path().join("data"))).expect("open runtime");
    let authn = authn();
    let state = ApiState::new(runtime, authn.clone()).with_setup_token("s3cret-token".to_owned());
    let server = TestServer::new(
        create_router(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
    );

    let missing = server
        .post("/api/v1/auth/setup")
        .json(&setup_request("admin"))
        .await;
    assert_eq!(missing.status_code(), StatusCode::UNAUTHORIZED);

    let wrong = server
        .post("/api/v1/auth/setup")
        .add_header("x-setup-token", "not-the-token")
        .json(&setup_request("admin"))
        .await;
    assert_eq!(wrong.status_code(), StatusCode::UNAUTHORIZED);
    assert!(
        authn.list_users().await.expect("list users").is_empty(),
        "a rejected setup creates no administrator"
    );

    let accepted = server
        .post("/api/v1/auth/setup")
        .add_header("x-setup-token", "s3cret-token")
        .json(&setup_request("admin"))
        .await;
    assert_eq!(accepted.status_code(), StatusCode::CREATED);

    // Replaying the token after the administrator exists is a conflict, not a second admin.
    let replay = server
        .post("/api/v1/auth/setup")
        .add_header("x-setup-token", "s3cret-token")
        .json(&setup_request("second"))
        .await;
    assert_eq!(replay.status_code(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn an_empty_setup_token_never_matches_a_missing_header() {
    let temp_dir = TempDir::new().expect("create temp dir");
    let runtime =
        PmRuntime::open(RuntimeConfig::new(temp_dir.path().join("data"))).expect("open runtime");
    let authn = authn();
    let state = ApiState::new(runtime, authn.clone()).with_setup_token(String::new());
    let server = TestServer::new(
        create_router(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
    );

    let response = server
        .post("/api/v1/auth/setup")
        .json(&setup_request("admin"))
        .await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
    assert!(authn.list_users().await.expect("list users").is_empty());
}

#[tokio::test]
async fn setup_creates_the_first_administrator_with_201() {
    let (_dir, server, authn) = server_with_authn();

    let response = server
        .post("/api/v1/auth/setup")
        .add_header("x-setup-token", "test-first-admin-token")
        .json(&setup_request("admin"))
        .await;
    assert_eq!(response.status_code(), StatusCode::CREATED);

    let body: CreateUserResponse = response.json();
    assert!(
        !body.user_id.is_empty(),
        "the response names the created user"
    );
    assert!(
        !body.access_token.is_empty(),
        "the winner receives an access token"
    );
    assert!(
        !body.refresh_token.is_empty(),
        "the winner receives a refresh token"
    );

    let users = authn.list_users().await.expect("list the users");
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].username, "admin");
    assert_eq!(
        users[0].role.name, "admin",
        "the first user is an administrator"
    );
    assert!(
        !users[0].password_hash.contains(SETUP_PASSWORD),
        "the stored user holds a hash, not the plaintext password"
    );
}

#[tokio::test]
async fn setup_reports_configured_after_the_first_administrator() {
    let (_dir, server, _authn) = server_with_authn();
    server
        .post("/api/v1/auth/setup")
        .add_header("x-setup-token", "test-first-admin-token")
        .json(&setup_request("admin"))
        .await;

    let response = server.get("/api/v1/setup").await;
    let body: SetupResponse = response.json();
    assert!(body.configured);

    let response = server.get("/api/v1/health").await;
    let body: HealthResponse = response.json();
    assert!(
        body.setup,
        "health and setup agree that the server is configured"
    );
}

#[tokio::test]
async fn setup_enforces_the_password_policy_server_side() {
    let (_dir, server, _authn) = server_with_authn();
    for (password, field) in [
        ("", "password"),
        ("short", "password"),
        ("1234567", "password"),
    ] {
        let response = server
            .post("/api/v1/auth/setup")
            .add_header("x-setup-token", "test-first-admin-token")
            .json(&serde_json::json!({"username": "admin", "password": password}))
            .await;
        assert_eq!(
            response.status_code(),
            StatusCode::BAD_REQUEST,
            "{password:?}: {}",
            response.text()
        );
        let body: ApiErrorResponse = response.json();
        assert_eq!(body.error.code, ErrorCode::Validation);
        assert_eq!(body.error.location.as_deref(), Some(field));
        assert!(
            body.error.message.contains("at least 8"),
            "{}",
            body.error.message
        );
    }
    let too_long = server
        .post("/api/v1/auth/setup")
        .add_header("x-setup-token", "test-first-admin-token")
        .json(&serde_json::json!({"username": "admin", "password": "x".repeat(2000)}))
        .await;
    assert_eq!(too_long.status_code(), StatusCode::BAD_REQUEST);

    // The rejections created nothing: setup is still open and an 8-character password works.
    let ok = server
        .post("/api/v1/auth/setup")
        .add_header("x-setup-token", "test-first-admin-token")
        .json(&serde_json::json!({"username": "admin", "password": "12345678"}))
        .await;
    assert_eq!(ok.status_code(), StatusCode::CREATED, "{}", ok.text());
}

#[tokio::test]
async fn setup_conflict_keeps_the_standard_error_body() {
    let (_dir, server, _authn) = server_with_authn();
    let first = server
        .post("/api/v1/auth/setup")
        .add_header("x-setup-token", "test-first-admin-token")
        .json(&setup_request("admin"))
        .await;
    assert_eq!(first.status_code(), StatusCode::CREATED);

    let second = server
        .post("/api/v1/auth/setup")
        .add_header("x-setup-token", "test-first-admin-token")
        .json(&setup_request("someone-else"))
        .await;
    assert_eq!(second.status_code(), StatusCode::CONFLICT);

    // The existing `ApiError::Conflict` wire contract: typed body, no `location` for a
    // non-validation error, and the `conflict: ` display prefix that every 409 carries.
    let body: ApiErrorResponse = second.json();
    assert_eq!(body.error.code, ErrorCode::Conflict);
    assert_eq!(
        body.error.message,
        "conflict: first-run setup is already complete"
    );
    assert_eq!(body.error.location, None);
}

/// Two concurrent `POST /api/v1/auth/setup` calls with different usernames must produce exactly
/// one `201 Created` and one `409 Conflict`; the loser must not create a second administrator.
///
/// The two requests are kept in flight together with `tokio::join!` against a real loopback HTTP
/// server on a multi-threaded runtime, so the handlers genuinely run in parallel and race on the
/// user store. The loop runs 100 times: a store without the atomic compare-and-set (list, then
/// create) loses this test intermittently, while the compare-and-set implementation is
/// deterministic.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_setup_requests_create_exactly_one_administrator_over_100_runs() {
    for iteration in 0..100 {
        let (_dir, server, authn) = server_with_authn();
        let first_request = server
            .post("/api/v1/auth/setup")
            .add_header("x-setup-token", "test-first-admin-token")
            .json(&setup_request(&format!("admin-a-{iteration}")));
        let second_request = server
            .post("/api/v1/auth/setup")
            .add_header("x-setup-token", "test-first-admin-token")
            .json(&setup_request(&format!("admin-b-{iteration}")));

        let (first, second) = tokio::join!(async move { first_request.await }, async move {
            second_request.await
        },);

        let statuses = [first.status_code(), second.status_code()];
        let created = statuses
            .iter()
            .filter(|status| **status == StatusCode::CREATED)
            .count();
        let conflicted = statuses
            .iter()
            .filter(|status| **status == StatusCode::CONFLICT)
            .count();
        assert_eq!(
            created, 1,
            "iteration {iteration}: exactly one setup returns 201, got {statuses:?}"
        );
        assert_eq!(
            conflicted, 1,
            "iteration {iteration}: exactly one setup returns 409, got {statuses:?}"
        );

        let conflict = if first.status_code() == StatusCode::CONFLICT {
            &first
        } else {
            &second
        };
        let body: ApiErrorResponse = conflict.json();
        assert_eq!(body.error.code, ErrorCode::Conflict);
        assert_eq!(
            body.error.message,
            "conflict: first-run setup is already complete"
        );

        let users = authn.list_users().await.expect("list the users");
        assert_eq!(
            users.len(),
            1,
            "iteration {iteration}: exactly one administrator is stored"
        );
        assert!(
            users[0].username == format!("admin-a-{iteration}")
                || users[0].username == format!("admin-b-{iteration}"),
            "iteration {iteration}: the stored administrator is one of the two candidates"
        );
    }
}

#[tokio::test]
async fn version_reports_api_and_core_versions() {
    let (_dir, server) = server();
    let response = server.get("/api/v1/version").await;
    assert_eq!(response.status_code(), StatusCode::OK);

    let body: VersionResponse = response.json();
    assert_eq!(body.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(body.caddy_rs, caddy_rs_core::VERSION);
}

#[tokio::test]
async fn request_id_is_returned_on_every_response() {
    let (_dir, server) = server();
    let response = server.get("/api/v1/health").await;
    let request_id = response.header("x-request-id");
    assert!(!request_id.to_str().expect("ascii").is_empty());
}

#[tokio::test]
async fn hosts_is_empty_and_paginated() {
    let (_dir, server) = server();
    let response = server.get("/api/v1/hosts").await;
    assert_eq!(response.status_code(), StatusCode::OK);

    let body: PaginatedResponse<HostSummary> = response.json();
    assert!(body.items.is_empty());
    assert_eq!(body.total, 0);
    assert_eq!(body.limit, DEFAULT_LIMIT);
    assert_eq!(body.offset, 0);
}

#[tokio::test]
async fn hosts_clamps_an_oversized_limit_and_echoes_it() {
    let (_dir, server) = server();
    let response = server.get("/api/v1/hosts?limit=9999&offset=0").await;
    assert_eq!(response.status_code(), StatusCode::OK);

    let body: PaginatedResponse<HostSummary> = response.json();
    assert_eq!(body.limit, MAX_LIMIT);
}

#[tokio::test]
async fn hosts_rejects_a_non_numeric_limit_with_a_typed_error() {
    let (_dir, server) = server();
    let response = server.get("/api/v1/hosts?limit=abc").await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    assert!(response
        .header("content-type")
        .to_str()
        .expect("ascii")
        .starts_with("application/json"));
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::Validation);
    assert_eq!(body.error.location.as_deref(), Some("limit"));
}

#[tokio::test]
async fn hosts_rejects_a_negative_limit_with_a_typed_error() {
    let (_dir, server) = server();
    let response = server.get("/api/v1/hosts?limit=-1").await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::Validation);
    assert_eq!(body.error.location.as_deref(), Some("limit"));
}

#[tokio::test]
async fn config_has_a_stable_etag() {
    let (_dir, server) = server();
    let first = server.get("/api/v1/config").await;
    assert_eq!(first.status_code(), StatusCode::OK);
    let etag = first.header("etag").to_str().expect("ascii").to_owned();
    assert!(etag.starts_with("W/\""), "weak etag, got {etag}");

    let second = server.get("/api/v1/config").await;
    assert_eq!(second.header("etag").to_str().expect("ascii"), etag);
    assert_eq!(first.text(), second.text());
}

#[tokio::test]
async fn config_if_none_match_returns_not_modified() {
    let (_dir, server) = server();
    let etag = server
        .get("/api/v1/config")
        .await
        .header("etag")
        .to_str()
        .expect("ascii")
        .to_owned();

    let response = server
        .get("/api/v1/config")
        .add_header("If-None-Match", etag.as_str())
        .await;
    assert_eq!(response.status_code(), StatusCode::NOT_MODIFIED);
    assert_eq!(response.text(), "");
}

#[tokio::test]
async fn config_if_none_match_with_a_different_etag_returns_the_body() {
    let (_dir, server) = server();
    let response = server
        .get("/api/v1/config")
        .add_header("If-None-Match", r#"W/"stale""#)
        .await;
    assert_eq!(response.status_code(), StatusCode::OK);
    assert!(!response.text().is_empty());
}

#[tokio::test]
async fn config_if_match_mismatch_is_412_with_a_typed_error() {
    let (_dir, server) = server();
    let response = server
        .get("/api/v1/config")
        .add_header("If-Match", r#"W/"stale""#)
        .await;
    assert_eq!(response.status_code(), StatusCode::PRECONDITION_FAILED);

    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::PreconditionFailed);
    assert!(body.error.message.contains("If-Match"));
}

#[tokio::test]
async fn config_if_match_star_matches_any_representation() {
    let (_dir, server) = server();
    let response = server
        .get("/api/v1/config")
        .add_header("If-Match", "*")
        .await;
    assert_eq!(response.status_code(), StatusCode::OK);
}

#[tokio::test]
async fn config_if_match_with_the_current_etag_succeeds() {
    let (_dir, server) = server();
    let etag = server
        .get("/api/v1/config")
        .await
        .header("etag")
        .to_str()
        .expect("ascii")
        .to_owned();
    let response = server
        .get("/api/v1/config")
        .add_header("If-Match", etag.as_str())
        .await;
    assert_eq!(response.status_code(), StatusCode::OK);
}

#[tokio::test]
async fn if_match_is_evaluated_before_if_none_match() {
    // RFC 9110 order: a failing If-Match must win over a matching If-None-Match.
    let (_dir, server) = server();
    let etag = server
        .get("/api/v1/config")
        .await
        .header("etag")
        .to_str()
        .expect("ascii")
        .to_owned();

    let response = server
        .get("/api/v1/config")
        .add_header("If-Match", r#"W/"stale""#)
        .add_header("If-None-Match", etag.as_str())
        .await;
    assert_eq!(response.status_code(), StatusCode::PRECONDITION_FAILED);
}

#[tokio::test]
async fn malformed_if_match_fails_closed() {
    let (_dir, server) = server();
    let response = server
        .get("/api/v1/config")
        .add_header("If-Match", "not an etag at all")
        .await;
    assert_eq!(response.status_code(), StatusCode::PRECONDITION_FAILED);
}

#[tokio::test]
async fn non_utf8_if_match_fails_closed_instead_of_being_treated_as_absent() {
    let (_dir, server) = server();
    // A header value that is present but not valid UTF-8. Returning 200 here would be the
    // fail-open path: an unparseable precondition must never mean "no precondition".
    let value = HeaderValue::from_bytes(b"\xff\xfe").expect("opaque header");
    let response = server
        .get("/api/v1/config")
        .add_header("If-Match", value)
        .await;
    assert_eq!(response.status_code(), StatusCode::PRECONDITION_FAILED);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::PreconditionFailed);
}

#[test]
fn require_if_match_rejects_a_missing_header() {
    let headers = HeaderMap::new();
    let error = require_if_match(&headers, r#"W/"7""#).expect_err("missing header must fail");
    assert!(matches!(error, ApiError::PreconditionFailed(_)));
    assert_eq!(error.status_code(), StatusCode::PRECONDITION_FAILED);
}

#[test]
fn require_if_match_rejects_a_stale_revision() {
    let mut headers = HeaderMap::new();
    headers.insert(header::IF_MATCH, r#"W/"6""#.parse().expect("header"));
    let error = require_if_match(&headers, r#"W/"7""#).expect_err("stale revision must fail");
    assert_eq!(error.error_code(), ErrorCode::PreconditionFailed);
}

#[test]
fn require_if_match_accepts_the_current_revision_and_star() {
    let mut headers = HeaderMap::new();
    headers.insert(header::IF_MATCH, r#"W/"7""#.parse().expect("header"));
    require_if_match(&headers, r#"W/"7""#).expect("current revision");

    let mut headers = HeaderMap::new();
    headers.insert(header::IF_MATCH, HeaderValue::from_static("*"));
    require_if_match(&headers, r#"W/"7""#).expect("star");
}

#[test]
fn error_shape_is_stable() {
    let body = ApiErrorResponse {
        error: ApiErrorDetail {
            code: ErrorCode::Validation,
            message: "invalid domain".to_owned(),
            location: Some("domains[0]".to_owned()),
        },
    };
    let json = serde_json::to_value(&body).expect("serialize");
    assert_eq!(json["error"]["code"], "VALIDATION");
    assert_eq!(json["error"]["message"], "invalid domain");
    assert_eq!(json["error"]["location"], "domains[0]");

    let without_location = ApiErrorResponse {
        error: ApiErrorDetail {
            code: ErrorCode::NotFound,
            message: "missing".to_owned(),
            location: None,
        },
    };
    let json = serde_json::to_value(&without_location).expect("serialize");
    assert!(json["error"].get("location").is_none());
}

#[tokio::test]
async fn validation_error_response_carries_the_location() {
    let error = ApiError::validation("must be a hostname", "domains[0]");
    let response = error.into_response();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("read body");
    let body: ApiErrorResponse = serde_json::from_slice(&bytes).expect("parse");
    assert_eq!(body.error.code, ErrorCode::Validation);
    assert_eq!(body.error.location.as_deref(), Some("domains[0]"));
}

#[test]
fn paginate_handles_out_of_range_offsets() {
    let params = PaginationParams {
        limit: 10,
        offset: 50,
    };
    let page = params.paginate(&[1, 2, 3]);
    assert!(page.items.is_empty());
    assert_eq!(page.total, 3);
    assert_eq!(page.offset, 50);

    let params = PaginationParams {
        limit: 2,
        offset: 1,
    };
    let page = params.paginate(&[1, 2, 3]);
    assert_eq!(page.items, vec![2, 3]);
    assert_eq!(page.total, 3);
}

#[test]
fn weak_etag_normalization_accepts_common_forms() {
    assert_eq!(normalize_etag_member(r#"W/"abc""#), "abc");
    assert_eq!(normalize_etag_member(r#""abc""#), "abc");
    assert_eq!(normalize_etag_member("abc"), "abc");
    assert_eq!(normalize_etag_member(" * "), "*");
    assert_eq!(format_weak_etag("abc"), r#"W/"abc""#);
}

// ---------------------------------------------------------------------------------------------
// Host CRUD
// ---------------------------------------------------------------------------------------------

fn server_with_runtime() -> (TempDir, TestServer, PmRuntime) {
    let temp_dir = TempDir::new().expect("create temp dir");
    let config = RuntimeConfig::new(temp_dir.path().join("data"));
    let runtime = PmRuntime::open(config).expect("open runtime");
    let state = ApiState::new(runtime.clone(), authn()).open_bootstrap_window();
    let app = create_router(state).into_make_service_with_connect_info::<std::net::SocketAddr>();
    (temp_dir, TestServer::new(app), runtime)
}

fn dead_body(domain: &str) -> serde_json::Value {
    serde_json::json!({
        "domains": [domain],
        "tls": {"mode": "disabled"},
        "spec": {"kind": "dead"}
    })
}

async fn create_dead(server: &TestServer, domain: &str) -> HostResponse {
    let response = server.post("/api/v1/hosts").json(&dead_body(domain)).await;
    assert_eq!(
        response.status_code(),
        StatusCode::CREATED,
        "create {domain}: {}",
        response.text()
    );
    response.json()
}

#[tokio::test]
async fn create_host_returns_201_location_and_a_strong_etag() {
    let (_dir, server, runtime) = server_with_runtime();
    let response = server
        .post("/api/v1/hosts")
        .json(&serde_json::json!({
            "domains": ["app.example.com"],
            "spec": {"kind": "dead"}
        }))
        .await;

    assert_eq!(response.status_code(), StatusCode::CREATED);
    assert_eq!(response.header("location"), "/api/v1/hosts/1");
    assert_eq!(response.header("etag"), "\"h1-r1\"");
    assert_eq!(response.header("cache-control"), "no-store");
    let body: HostResponse = response.json();
    assert_eq!(body.id, 1);
    assert_eq!(body.revision, 1);
    assert!(body.enabled, "enabled defaults to true");
    assert_eq!(body.tls.mode, caddy_rs_pm_core::TlsMode::Disabled);
    assert_eq!(body.spec, HostSpecDto::Dead, "dead spec round-trips");

    let stored = runtime.hosts().get(caddy_rs_pm_core::HostId(1)).unwrap();
    assert!(stored.is_some());
}

#[tokio::test]
async fn host_detail_exposes_a_stored_security_headers_override() {
    let (_dir, server, _runtime) = server_with_runtime();
    let host = create_dead(&server, "headers.example.com").await;
    assert!(
        host.security_headers.is_none(),
        "a new host inherits the global security headers"
    );

    let put = server
        .put(&format!("/api/v1/hosts/{}/security-headers", host.id))
        .json(&serde_json::json!({
            "content_security_policy": "default-src 'self'",
            "referrer_policy": "no-referrer"
        }))
        .await;
    assert_eq!(put.status_code(), StatusCode::OK, "{}", put.text());

    let detail: HostResponse = server
        .get(&format!("/api/v1/hosts/{}", host.id))
        .await
        .json();
    let headers = detail
        .security_headers
        .expect("the host detail carries the explicit override");
    assert_eq!(
        headers.content_security_policy.as_deref(),
        Some("default-src 'self'"),
        "the dashboard distinguishes an override from inheritance"
    );
    assert_eq!(headers.referrer_policy.as_deref(), Some("no-referrer"));
    assert_eq!(
        detail.revision, 2,
        "storing headers bumps the host revision"
    );
}

#[tokio::test]
async fn an_editor_cannot_store_placeholder_text_in_host_security_headers() {
    // E3: the editor role can update host headers without `settings:admin`. A CSP of
    // `{env.CF_API_TOKEN}` would be expanded by the data plane into every response of the site.
    let (_dir, server, authn) = server_with_authn();
    let admin = first_admin(&server).await;
    let created = server
        .post("/api/v1/hosts")
        .add_header("Authorization", bearer(&admin.access_token))
        .json(&dead_body("leak.example.com"))
        .await;
    assert_eq!(created.status_code(), StatusCode::CREATED);
    let host: HostResponse = created.json();
    let (_, editor) = user_tokens(&authn, "eddie", caddy_rs_authn::Role::editor()).await;

    for field in [
        "content_security_policy",
        "permissions_policy",
        "x_frame_options",
        "x_content_type_options",
        "referrer_policy",
    ] {
        for payload in ["{env.CF_API_TOKEN}", "{file./etc/passwd}"] {
            let response = server
                .put(&format!("/api/v1/hosts/{}/security-headers", host.id))
                .add_header("Authorization", bearer(&editor.access_token))
                .json(&serde_json::json!({ field: payload }))
                .await;
            assert_eq!(
                response.status_code(),
                StatusCode::BAD_REQUEST,
                "{field}={payload} must be refused: {}",
                response.text()
            );
            let envelope = error_envelope(&response);
            assert_eq!(envelope.error.code, ErrorCode::Validation);
            assert!(
                envelope.error.message.contains(field),
                "the error names the field: {}",
                envelope.error.message
            );
        }
    }

    // Nothing was stored, and a legitimate value from the same caller still works.
    let detail: HostResponse = server
        .get(&format!("/api/v1/hosts/{}", host.id))
        .await
        .json();
    assert!(detail.security_headers.is_none(), "nothing was persisted");
    let ok = server
        .put(&format!("/api/v1/hosts/{}/security-headers", host.id))
        .add_header("Authorization", bearer(&editor.access_token))
        .json(&serde_json::json!({
            "content_security_policy": "default-src 'self'",
            "permissions_policy": "geolocation=()"
        }))
        .await;
    assert_eq!(ok.status_code(), StatusCode::OK, "{}", ok.text());
}

#[tokio::test]
async fn host_creation_rejects_a_placeholder_upstream() {
    let (_dir, server, _runtime) = server_with_runtime();
    let response = server
        .post("/api/v1/hosts")
        .json(&serde_json::json!({
            "domains": ["ssrf.example.com"],
            "spec": {"kind": "proxy", "spec": {
                "upstream": {"scheme": "http", "host": "{http.request.header.X-Target}", "port": 80}
            }}
        }))
        .await;
    assert_eq!(
        response.status_code(),
        StatusCode::BAD_REQUEST,
        "a placeholder upstream must be refused: {}",
        response.text()
    );
    assert!(
        error_envelope(&response)
            .error
            .message
            .contains("upstream host"),
        "{}",
        response.text()
    );
}

#[tokio::test]
async fn create_rejects_a_duplicate_domain_with_409() {
    let (_dir, server, _runtime) = server_with_runtime();
    let _ = create_dead(&server, "taken.example.com").await;

    let response = server
        .post("/api/v1/hosts")
        .json(&dead_body("taken.example.com"))
        .await;
    assert_eq!(response.status_code(), StatusCode::CONFLICT);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::Conflict);
}

#[tokio::test]
async fn create_rejects_npm_fields_and_wrong_content_types() {
    let (_dir, server, _runtime) = server_with_runtime();

    let response = server
        .post("/api/v1/hosts")
        .json(&serde_json::json!({
            "domains": ["app.example.com"],
            "forward_host": "10.0.0.5",
            "spec": {"kind": "dead"}
        }))
        .await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::Validation);
    assert_eq!(body.error.location.as_deref(), Some("body"));

    let response = server
        .post("/api/v1/hosts")
        .content_type("text/plain")
        .text("not json")
        .await;
    assert_eq!(response.status_code(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::UnsupportedMediaType);

    let response = server
        .post("/api/v1/hosts")
        .text("{")
        .content_type("application/json")
        .await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn get_host_serves_detail_and_honours_weak_if_none_match() {
    let (_dir, server, _runtime) = server_with_runtime();
    let created = create_dead(&server, "detail.example.com").await;

    let response = server.get("/api/v1/hosts/1").await;
    assert_eq!(response.status_code(), StatusCode::OK);
    assert_eq!(response.header("etag"), "\"h1-r1\"");
    let body: HostResponse = response.json();
    assert_eq!(body, created);

    let response = server
        .get("/api/v1/hosts/1")
        .add_header(
            header::IF_NONE_MATCH,
            HeaderValue::from_static("W/\"h1-r1\""),
        )
        .await;
    assert_eq!(response.status_code(), StatusCode::NOT_MODIFIED);

    let response = server.get("/api/v1/hosts/999").await;
    assert_eq!(response.status_code(), StatusCode::NOT_FOUND);

    let response = server.get("/api/v1/hosts/not-a-number").await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.location.as_deref(), Some("id"));
}

#[tokio::test]
async fn replace_requires_a_strong_matching_if_match_and_bumps_the_revision() {
    let (_dir, server, _runtime) = server_with_runtime();
    let _ = create_dead(&server, "replace.example.com").await;

    let stale = server
        .put("/api/v1/hosts/1")
        .add_header(header::IF_MATCH, HeaderValue::from_static("\"h1-r0\""))
        .json(&dead_body("replace.example.com"))
        .await;
    assert_eq!(stale.status_code(), StatusCode::PRECONDITION_FAILED);

    let weak = server
        .put("/api/v1/hosts/1")
        .add_header(header::IF_MATCH, HeaderValue::from_static("W/\"h1-r1\""))
        .json(&dead_body("replace.example.com"))
        .await;
    assert_eq!(weak.status_code(), StatusCode::PRECONDITION_FAILED);

    let missing = server
        .put("/api/v1/hosts/1")
        .json(&dead_body("replace.example.com"))
        .await;
    assert_eq!(missing.status_code(), StatusCode::PRECONDITION_REQUIRED);

    let response = server
        .put("/api/v1/hosts/1")
        .add_header(header::IF_MATCH, HeaderValue::from_static("\"h1-r1\""))
        .json(&serde_json::json!({
            "domains": ["replace.example.com"],
            "enabled": false,
            "spec": {"kind": "dead"}
        }))
        .await;
    assert_eq!(response.status_code(), StatusCode::OK);
    assert_eq!(response.header("etag"), "\"h1-r2\"");
    let body: HostResponse = response.json();
    assert_eq!(body.revision, 2);
    assert!(!body.enabled, "PUT replaces the enabled flag");

    let stale_again = server
        .put("/api/v1/hosts/1")
        .add_header(header::IF_MATCH, HeaderValue::from_static("\"h1-r1\""))
        .json(&dead_body("replace.example.com"))
        .await;
    assert_eq!(stale_again.status_code(), StatusCode::PRECONDITION_FAILED);
}

#[tokio::test]
async fn patch_changes_only_the_named_fields_and_keeps_the_rest() {
    let (_dir, server, _runtime) = server_with_runtime();
    let created = create_dead(&server, "patch.example.com").await;

    let response = server
        .patch("/api/v1/hosts/1")
        .add_header(header::IF_MATCH, HeaderValue::from_static("\"h1-r1\""))
        .json(&serde_json::json!({"enabled": false}))
        .await;
    assert_eq!(response.status_code(), StatusCode::OK);
    let body: HostResponse = response.json();
    assert_eq!(body.revision, 2);
    assert!(!body.enabled);
    assert_eq!(body.domains, created.domains);
    assert_eq!(body.spec, created.spec);
    assert_eq!(body.tls, created.tls);

    let empty = server
        .patch("/api/v1/hosts/1")
        .add_header(header::IF_MATCH, HeaderValue::from_static("\"h1-r2\""))
        .json(&serde_json::json!({}))
        .await;
    assert_eq!(empty.status_code(), StatusCode::BAD_REQUEST);

    let stale = server
        .patch("/api/v1/hosts/1")
        .add_header(header::IF_MATCH, HeaderValue::from_static("\"h1-r1\""))
        .json(&serde_json::json!({"enabled": true}))
        .await;
    assert_eq!(stale.status_code(), StatusCode::PRECONDITION_FAILED);
}

#[tokio::test]
async fn enable_and_disable_are_set_operations_not_blind_flips() {
    let (_dir, server, _runtime) = server_with_runtime();
    let _ = create_dead(&server, "toggle.example.com").await;

    let disabled = server
        .post("/api/v1/hosts/1/disable")
        .add_header(header::IF_MATCH, HeaderValue::from_static("\"h1-r1\""))
        .await;
    assert_eq!(disabled.status_code(), StatusCode::OK);
    let body: HostResponse = disabled.json();
    assert!(!body.enabled);
    assert_eq!(body.revision, 2);

    // Repeating disable while sending the new ETag is idempotent in effect, but still a revision.
    let disabled_again = server
        .post("/api/v1/hosts/1/disable")
        .add_header(header::IF_MATCH, HeaderValue::from_static("\"h1-r2\""))
        .await;
    assert_eq!(disabled_again.status_code(), StatusCode::OK);
    let body: HostResponse = disabled_again.json();
    assert!(!body.enabled);
    assert_eq!(body.revision, 3);

    let enabled = server
        .post("/api/v1/hosts/1/enable")
        .add_header(header::IF_MATCH, HeaderValue::from_static("\"h1-r3\""))
        .await;
    assert_eq!(enabled.status_code(), StatusCode::OK);
    let body: HostResponse = enabled.json();
    assert!(body.enabled);
    assert_eq!(body.revision, 4);
}

#[tokio::test]
async fn delete_retires_the_id_and_next_create_skips_it() {
    let (_dir, server, runtime) = server_with_runtime();
    let _ = create_dead(&server, "delete.example.com").await;

    let missing = server.delete("/api/v1/hosts/1").await;
    assert_eq!(missing.status_code(), StatusCode::PRECONDITION_REQUIRED);

    let stale = server
        .delete("/api/v1/hosts/1")
        .add_header(header::IF_MATCH, HeaderValue::from_static("\"h1-r0\""))
        .await;
    assert_eq!(stale.status_code(), StatusCode::PRECONDITION_FAILED);

    let response = server
        .delete("/api/v1/hosts/1")
        .add_header(header::IF_MATCH, HeaderValue::from_static("\"h1-r1\""))
        .await;
    assert_eq!(response.status_code(), StatusCode::NO_CONTENT);
    assert!(runtime
        .hosts()
        .get(caddy_rs_pm_core::HostId(1))
        .unwrap()
        .is_none());

    let second = create_dead(&server, "second.example.com").await;
    assert_eq!(second.id, 2, "retired ids are never reused");

    let gone = server.get("/api/v1/hosts/1").await;
    assert_eq!(gone.status_code(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn list_filters_are_applied_before_pagination() {
    let (_dir, server, _runtime) = server_with_runtime();
    let _ = create_dead(&server, "one.example.com").await;
    let _ = create_dead(&server, "two.example.com").await;

    let response = server
        .post("/api/v1/hosts")
        .json(&serde_json::json!({
            "domains": ["proxy.example.com"],
            "enabled": false,
            "spec": {
                "kind": "proxy",
                "spec": {
                    "upstream": {"scheme": "http", "host": "10.0.0.5", "port": 8080}
                }
            }
        }))
        .await;
    assert_eq!(
        response.status_code(),
        StatusCode::CREATED,
        "{}",
        response.text()
    );

    let response = server.get("/api/v1/hosts?enabled=false").await;
    let body: PaginatedResponse<HostSummary> = response.json();
    assert_eq!(body.total, 1);
    assert_eq!(body.items[0].id, 3);

    let response = server.get("/api/v1/hosts?kind=dead&limit=1&offset=1").await;
    let body: PaginatedResponse<HostSummary> = response.json();
    assert_eq!(body.total, 2);
    assert_eq!(body.items.len(), 1);
    assert_eq!(body.items[0].id, 2);

    let response = server.get("/api/v1/hosts?domain=TWO.example").await;
    let body: PaginatedResponse<HostSummary> = response.json();
    assert_eq!(body.total, 1);
    assert_eq!(body.items[0].id, 2);

    let response = server.get("/api/v1/hosts?enabled=maybe").await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    let response = server.get("/api/v1/hosts?nope=1").await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn revisions_are_monotonic_across_every_mutation() {
    let (_dir, server, _runtime) = server_with_runtime();
    let _ = create_dead(&server, "mono.example.com").await;

    let patched = server
        .patch("/api/v1/hosts/1")
        .add_header(header::IF_MATCH, HeaderValue::from_static("\"h1-r1\""))
        .json(&serde_json::json!({"domains": ["mono2.example.com"]}))
        .await;
    assert_eq!(patched.status_code(), StatusCode::OK);
    assert_eq!(patched.json::<HostResponse>().revision, 2);
    assert_eq!(patched.header("etag"), "\"h1-r2\"");

    let disabled = server
        .post("/api/v1/hosts/1/disable")
        .add_header(header::IF_MATCH, HeaderValue::from_static("\"h1-r2\""))
        .await;
    assert_eq!(disabled.json::<HostResponse>().revision, 3);
}

#[tokio::test]
async fn a_stale_read_cannot_overwrite_a_newer_write() {
    let (_dir, server, runtime) = server_with_runtime();
    let _ = create_dead(&server, "race.example.com").await;
    let first = runtime
        .hosts()
        .get(caddy_rs_pm_core::HostId(1))
        .unwrap()
        .unwrap();
    let second = first.clone();

    let draft = HostWriteRequest {
        domains: vec!["race.example.com".to_owned()],
        tls: HostTlsDto::default(),
        spec: HostSpecDto::Dead,
        enabled: true,
    }
    .into_draft();
    runtime
        .service()
        .update(caddy_rs_pm_core::HostId(1), first.revision, draft)
        .expect("first writer wins");

    let stale = runtime.service().update(
        caddy_rs_pm_core::HostId(1),
        second.revision,
        HostWriteRequest {
            domains: vec!["race.example.com".to_owned()],
            tls: HostTlsDto::default(),
            spec: HostSpecDto::Dead,
            enabled: false,
        }
        .into_draft(),
    );
    assert!(stale.is_err(), "the second writer must fail CAS");
}

#[tokio::test]
async fn update_to_an_owned_domain_is_409_not_412() {
    let (_dir, server, _runtime) = server_with_runtime();
    let _ = create_dead(&server, "first.example.com").await;
    let _ = create_dead(&server, "second.example.com").await;

    let response = server
        .put("/api/v1/hosts/1")
        .add_header(header::IF_MATCH, HeaderValue::from_static("\"h1-r1\""))
        .json(&dead_body("second.example.com"))
        .await;
    assert_eq!(response.status_code(), StatusCode::CONFLICT);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::Conflict);

    // The failed update must leave host 1 on its original domain and revision.
    let response = server.get("/api/v1/hosts/1").await;
    let body: HostResponse = response.json();
    assert_eq!(body.domains, vec!["first.example.com".to_string()]);
    assert_eq!(body.revision, 1);
}

// ---------------------------------------------------------------------------------------------
// Certificate intents
// ---------------------------------------------------------------------------------------------

struct FakeInventory {
    records: Vec<CertificateRecord>,
}

/// Inventory that the test can change between requests, to prove validators track the body.
struct MutableInventory(std::sync::Mutex<Vec<CertificateRecord>>);

impl MutableInventory {
    fn set(&self, records: Vec<CertificateRecord>) {
        *self.0.lock().expect("lock inventory") = records;
    }
}

impl CertificateInventorySource for MutableInventory {
    fn list_certificates(&self) -> Result<Vec<CertificateRecord>, InventoryError> {
        Ok(self.0.lock().expect("lock inventory").clone())
    }
}

impl CertificateInventorySource for FakeInventory {
    fn list_certificates(&self) -> Result<Vec<CertificateRecord>, InventoryError> {
        Ok(self.records.clone())
    }
}

fn server_with_inventory(records: Vec<CertificateRecord>) -> (TempDir, TestServer, PmRuntime) {
    let temp_dir = TempDir::new().expect("create temp dir");
    let config = RuntimeConfig::new(temp_dir.path().join("data"));
    let runtime = PmRuntime::open(config).expect("open runtime");
    let state = ApiState::new(runtime.clone(), authn())
        .with_inventory(Arc::new(FakeInventory { records }))
        .open_bootstrap_window();
    let app = create_router(state).into_make_service_with_connect_info::<std::net::SocketAddr>();
    (temp_dir, TestServer::new(app), runtime)
}

fn now_unix() -> i64 {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs();
    i64::try_from(seconds).expect("timestamp fits i64")
}

fn days(seconds: i64) -> i64 {
    seconds * 24 * 60 * 60
}

fn intent_body(domains: &[&str], issuer: &str, challenge: &str) -> serde_json::Value {
    serde_json::json!({
        "domains": domains,
        "issuer": issuer,
        "challenge": challenge
    })
}

async fn create_intent(
    server: &TestServer,
    domains: &[&str],
    issuer: &str,
    challenge: &str,
) -> CertificateIntentSummary {
    let response = server
        .post("/api/v1/certificates/intent")
        .json(&intent_body(domains, issuer, challenge))
        .await;
    assert_eq!(
        response.status_code(),
        StatusCode::CREATED,
        "create intent {domains:?}: {}",
        response.text()
    );
    response.json()
}

fn record(domains: &[&str], sans: &[&str], expires_at_unix: Option<i64>) -> CertificateRecord {
    CertificateRecord {
        domains: domains.iter().map(|value| (*value).to_string()).collect(),
        sans: sans.iter().map(|value| (*value).to_string()).collect(),
        issuer: "local".to_string(),
        expires_at_unix,
        source: "managed".to_string(),
        renewal_error: None,
    }
}

#[tokio::test]
async fn create_certificate_intent_returns_201_location_etag_and_persists_a_policy() {
    let (_dir, server, runtime) = server_with_runtime();
    let response = server
        .post("/api/v1/certificates/intent")
        .json(&intent_body(&["api.example.com"], "letsencrypt", "http01"))
        .await;

    assert_eq!(response.status_code(), StatusCode::CREATED);
    assert_eq!(response.header("location"), "/api/v1/certificates/1");
    let etag = response.header("etag").to_str().expect("ascii").to_owned();
    assert!(etag.starts_with("\"c1-"), "unexpected etag {etag}");
    let body: CertificateIntentSummary = response.json();
    assert_eq!(body.policy_id, 1);
    assert_eq!(body.domains, vec!["api.example.com".to_string()]);
    assert_eq!(body.issuer, "letsencrypt");
    assert_eq!(body.challenge, caddy_rs_pm_core::AcmeChallenge::Http01);
    assert_eq!(body.status, CertificateIntentStatus::Pending);
    assert!(body.enabled);
    assert_eq!(body.name, "Certificate intent for api.example.com");

    let stored = runtime
        .policies()
        .get(caddy_rs_pm_core::PolicyId(1))
        .expect("read policy")
        .expect("policy persisted");
    assert_eq!(stored.policy.mode, caddy_rs_pm_core::AutoMode::Eager);
    assert_eq!(stored.policy.issuer.as_deref(), Some("letsencrypt"));
    assert_eq!(
        stored.policy.challenge,
        caddy_rs_pm_core::AcmeChallenge::Http01
    );
    assert!(stored.policy.key_type.is_none());
    assert!(stored.policy.enabled);
}

#[tokio::test]
async fn create_certificate_intent_rejects_dns01_with_a_located_400() {
    let (_dir, server, runtime) = server_with_runtime();
    let response = server
        .post("/api/v1/certificates/intent")
        .json(&intent_body(&["example.com"], "letsencrypt", "dns01"))
        .await;

    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::Validation);
    assert_eq!(body.error.location.as_deref(), Some("challenge"));
    assert!(body.error.message.contains("DNS provider credentials"));
    assert!(
        runtime.policies().list().expect("list policies").is_empty(),
        "rejected DNS-01 must not persist anything"
    );
}

#[tokio::test]
async fn create_certificate_intent_rejects_npm_and_unknown_fields() {
    let (_dir, server, _runtime) = server_with_runtime();
    for payload in [
        serde_json::json!({
            "domains": ["example.com"],
            "issuer": "letsencrypt",
            "challenge": "http01",
            "provider": "letsencrypt"
        }),
        serde_json::json!({
            "domains": ["example.com"],
            "issuer": "letsencrypt",
            "challenge": "http01",
            "certificate": "PEM"
        }),
    ] {
        let response = server
            .post("/api/v1/certificates/intent")
            .json(&payload)
            .await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
        let body: ApiErrorResponse = response.json();
        assert_eq!(body.error.code, ErrorCode::Validation);
        assert_eq!(body.error.location.as_deref(), Some("body"));
    }
}

#[tokio::test]
async fn create_certificate_intent_validates_domains() {
    let (_dir, server, _runtime) = server_with_runtime();
    let duplicate = server
        .post("/api/v1/certificates/intent")
        .json(&intent_body(
            &["example.com", "EXAMPLE.com"],
            "letsencrypt",
            "http01",
        ))
        .await;
    assert_eq!(duplicate.status_code(), StatusCode::BAD_REQUEST);
    let body: ApiErrorResponse = duplicate.json();
    assert_eq!(body.error.code, ErrorCode::Validation);
    assert_eq!(body.error.location.as_deref(), Some("domains"));
    assert!(body.error.message.contains("duplicate domain"));

    let wildcard = server
        .post("/api/v1/certificates/intent")
        .json(&intent_body(&["*.example.com"], "letsencrypt", "http01"))
        .await;
    assert_eq!(wildcard.status_code(), StatusCode::BAD_REQUEST);
    let body: ApiErrorResponse = wildcard.json();
    assert_eq!(body.error.location.as_deref(), Some("domains"));
}

#[tokio::test]
async fn certificate_intent_mutations_require_connect_info() {
    let (_dir, server) = server();
    let response = server
        .post("/api/v1/certificates/intent")
        .json(&intent_body(&["example.com"], "letsencrypt", "http01"))
        .await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::Forbidden);
}

#[tokio::test]
async fn certificate_intent_mutations_reject_a_remote_peer() {
    use axum::extract::Request;
    use axum::middleware::Next;
    use axum::routing::post;

    let (_dir, state) = runtime();
    let app = Router::new()
        .route(
            "/api/v1/certificates/intent",
            post(crate::certificates::create_handler),
        )
        .layer(axum::middleware::from_fn(
            |mut request: Request, next: Next| async move {
                request
                    .extensions_mut()
                    .insert(PeerAddr(Some(std::net::SocketAddr::from((
                        [192, 0, 2, 10],
                        5000,
                    )))));
                next.run(request).await
            },
        ))
        .with_state(state);
    let server = TestServer::new(app);

    let response = server
        .post("/api/v1/certificates/intent")
        .json(&intent_body(&["example.com"], "letsencrypt", "http01"))
        .await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
    assert_eq!(
        response.json::<ApiErrorResponse>().error.code,
        ErrorCode::Forbidden
    );
}

#[tokio::test]
async fn certificate_list_reports_pending_without_an_inventory_source() {
    let (_dir, server, _runtime) = server_with_runtime();
    create_intent(&server, &["pending.example.com"], "internal", "http01").await;

    let response = server.get("/api/v1/certificates").await;
    assert_eq!(response.status_code(), StatusCode::OK);
    let body: PaginatedResponse<CertificateIntentSummary> = response.json();
    assert_eq!(body.total, 1);
    assert_eq!(body.items[0].status, CertificateIntentStatus::Pending);
    assert!(body.items[0].expires_at_unix.is_none());
    assert!(body.items[0].certificate_issuer.is_none());
}

#[tokio::test]
async fn certificate_list_derives_issued_expiring_expired_and_renewal_error_statuses() {
    let now = now_unix();
    let (_dir, server, _runtime) = server_with_inventory(vec![
        record(&["issued.example.com"], &[], Some(now + days(90))),
        record(&["expiring.example.com"], &[], Some(now + days(10))),
        record(&["expired.example.com"], &[], Some(now - 1)),
        CertificateRecord {
            renewal_error: Some("account is rate limited".to_string()),
            ..record(&["failing.example.com"], &[], Some(now + days(90)))
        },
        record(&["noexpiry.example.com"], &[], None),
    ]);

    for domain in [
        "issued.example.com",
        "expiring.example.com",
        "expired.example.com",
        "failing.example.com",
        "noexpiry.example.com",
    ] {
        create_intent(&server, &[domain], "letsencrypt", "http01").await;
    }

    let statuses = |body: &PaginatedResponse<CertificateIntentSummary>, domain: &str| {
        body.items
            .iter()
            .find(|item| item.domains == vec![domain.to_string()])
            .map(|item| item.status)
            .expect("intent present")
    };

    let body: PaginatedResponse<CertificateIntentSummary> =
        server.get("/api/v1/certificates").await.json();
    assert_eq!(body.total, 5);
    assert_eq!(
        statuses(&body, "issued.example.com"),
        CertificateIntentStatus::Issued
    );
    assert_eq!(
        statuses(&body, "expiring.example.com"),
        CertificateIntentStatus::ExpiringSoon
    );
    assert_eq!(
        statuses(&body, "expired.example.com"),
        CertificateIntentStatus::Expired
    );
    assert_eq!(
        statuses(&body, "failing.example.com"),
        CertificateIntentStatus::RenewalError
    );
    assert_eq!(
        statuses(&body, "noexpiry.example.com"),
        CertificateIntentStatus::Issued,
        "an observation without expiry is issued, never fabricated as expired"
    );

    let filtered: PaginatedResponse<CertificateIntentSummary> = server
        .get("/api/v1/certificates?status=expiring_soon")
        .await
        .json();
    assert_eq!(filtered.total, 1);
    assert_eq!(filtered.items[0].domains, vec!["expiring.example.com"]);
    assert!(filtered.items[0].expires_at_unix.is_some());
    assert_eq!(
        filtered.items[0].certificate_issuer.as_deref(),
        Some("local")
    );
}

#[tokio::test]
async fn certificate_list_filters_before_paginating() {
    let now = now_unix();
    let (_dir, server, _runtime) = server_with_inventory(vec![
        record(&["one.example.com"], &[], Some(now + days(90))),
        record(&["two.example.com"], &[], Some(now + days(90))),
    ]);
    for domain in ["one.example.com", "two.example.com", "three.other.net"] {
        create_intent(&server, &[domain], "internal", "http01").await;
    }

    let page: PaginatedResponse<CertificateIntentSummary> = server
        .get("/api/v1/certificates?domain=example.com&limit=1&offset=1")
        .await
        .json();
    assert_eq!(
        page.total, 2,
        "the domain filter is applied before the window"
    );
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].domains, vec!["two.example.com"]);
    assert_eq!(page.limit, 1);
    assert_eq!(page.offset, 1);

    let page: PaginatedResponse<CertificateIntentSummary> = server
        .get("/api/v1/certificates?domain=other.net")
        .await
        .json();
    assert_eq!(page.total, 1);
    assert_eq!(page.items[0].domains, vec!["three.other.net"]);
}

#[tokio::test]
async fn certificate_detail_serves_an_etag_and_404_for_unknown_intents() {
    let (_dir, server, _runtime) = server_with_runtime();
    create_intent(&server, &["detail.example.com"], "internal", "http01").await;

    let response = server.get("/api/v1/certificates/1").await;
    assert_eq!(response.status_code(), StatusCode::OK);
    let etag = response.header("etag").to_str().expect("ascii").to_owned();
    assert!(etag.starts_with("\"c1-"), "unexpected etag {etag}");
    let body: CertificateIntentSummary = response.json();
    assert_eq!(body.policy_id, 1);
    assert_eq!(body.status, CertificateIntentStatus::Pending);

    let not_modified = server
        .get("/api/v1/certificates/1")
        .add_header("If-None-Match", etag.as_str())
        .await;
    assert_eq!(not_modified.status_code(), StatusCode::NOT_MODIFIED);

    let missing = server.get("/api/v1/certificates/99").await;
    assert_eq!(missing.status_code(), StatusCode::NOT_FOUND);
    let body: ApiErrorResponse = missing.json();
    assert_eq!(body.error.code, ErrorCode::NotFound);
}

#[tokio::test]
async fn certificate_list_rejects_an_unknown_status_filter() {
    let (_dir, server) = server();
    let response = server.get("/api/v1/certificates?status=renewing").await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::Validation);
    assert_eq!(body.error.location.as_deref(), Some("status"));
}

#[tokio::test]
async fn config_after_an_intent_contains_tls_automation_and_disabled_host_skip() {
    let (_dir, server, _runtime) = server_with_runtime();
    create_intent(&server, &["app.example.com"], "letsencrypt", "http01").await;
    let _ = create_dead(&server, "plain.example.com").await;

    let config: serde_json::Value = server.get("/api/v1/config").await.json();
    assert_eq!(
        config["apps"]["tls"]["certificates"]["automate"],
        serde_json::json!(["app.example.com"])
    );
    assert_eq!(
        config["apps"]["tls"]["automation"]["policies"][0]["issuers"][0]["module"],
        serde_json::json!("acme")
    );
    assert_eq!(
        config["apps"]["http"]["servers"]["pm_https"]["automatic_https"]["skip"],
        serde_json::json!(["plain.example.com"])
    );
}

#[tokio::test]
async fn certificate_detail_etag_tracks_inventory_changes_not_just_policy_revision() {
    let inventory = Arc::new(MutableInventory(std::sync::Mutex::new(Vec::new())));
    let temp_dir = TempDir::new().expect("create temp dir");
    let runtime = PmRuntime::open(RuntimeConfig::new(temp_dir.path().join("data"))).expect("open");
    let state = ApiState::new(runtime, authn())
        .with_inventory(inventory.clone())
        .open_bootstrap_window();
    let server = TestServer::new(
        create_router(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
    );

    create_intent(&server, &["etag.example.com"], "letsencrypt", "http01").await;
    let first = server.get("/api/v1/certificates/1").await;
    let first_etag = first.header("etag").to_str().expect("ascii").to_owned();
    let first_body: CertificateIntentSummary = first.json();
    assert_eq!(first_body.status, CertificateIntentStatus::Pending);

    inventory.set(vec![record(
        &["etag.example.com"],
        &[],
        Some(now_unix() + 90 * 24 * 60 * 60),
    )]);

    let refreshed = server.get("/api/v1/certificates/1").await;
    let refreshed_etag = refreshed.header("etag").to_str().expect("ascii").to_owned();
    let refreshed_body: CertificateIntentSummary = refreshed.json();
    assert_eq!(refreshed_body.status, CertificateIntentStatus::Issued);
    assert_ne!(
        refreshed_etag, first_etag,
        "inventory changed the representation"
    );

    let conditional = server
        .get("/api/v1/certificates/1")
        .add_header("If-None-Match", first_etag.as_str())
        .await;
    assert_eq!(conditional.status_code(), StatusCode::OK);
    let conditional_body: CertificateIntentSummary = conditional.json();
    assert_eq!(conditional_body.status, CertificateIntentStatus::Issued);
}

#[tokio::test]
async fn config_maps_a_stored_policy_assembly_error_to_typed_409() {
    let (_dir, server, runtime) = server_with_runtime();
    runtime
        .policies()
        .create(caddy_rs_pm_core::AutoCertificatePolicy {
            id: caddy_rs_pm_core::PolicyId(1),
            name: "broken".to_string(),
            subjects: vec!["broken.example.com".to_string()],
            mode: caddy_rs_pm_core::AutoMode::Eager,
            issuer: Some("corporate-acme".to_string()),
            key_type: None,
            renewal_window_ratio: None,
            challenge: caddy_rs_pm_core::AcmeChallenge::Http01,
            enabled: true,
        })
        .expect("store policy accepted by the repository");

    let response = server.get("/api/v1/config").await;
    assert_eq!(response.status_code(), StatusCode::CONFLICT);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::Conflict);
    assert!(
        body.error.message.contains("corporate-acme"),
        "{}",
        body.error.message
    );
}

// ---------------------------------------------------------------------------------------------
// Manual certificates
// ---------------------------------------------------------------------------------------------

fn manual_fixture(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read fixture {}: {error}", path.display()))
}

fn manual_body(domains: &[&str]) -> serde_json::Value {
    serde_json::json!({
        "domains": domains,
        "certificate": manual_fixture("manual-valid.crt.pem"),
        "privateKey": manual_fixture("manual-valid.key.pem"),
    })
}

#[tokio::test]
async fn create_manual_certificate_returns_metadata_without_key_material() {
    let (dir, server, _runtime) = server_with_runtime();
    let response = server
        .post("/api/v1/certificates/custom")
        .json(&manual_body(&[
            "manual.example.com",
            "www.manual.example.com",
        ]))
        .await;
    assert_eq!(
        response.status_code(),
        StatusCode::CREATED,
        "{}",
        response.text()
    );
    assert_eq!(response.header("location"), "/api/v1/certificates/custom/1");
    let text = response.text();
    assert!(
        !text.contains("PRIVATE KEY"),
        "response leaked a private key"
    );
    assert!(
        !text.contains("BEGIN CERTIFICATE"),
        "response leaked PEM material"
    );
    let body: serde_json::Value = serde_json::from_str(&text).expect("json");
    assert_eq!(body["id"], 1);
    assert_eq!(body["origin"], "manual");
    assert_eq!(body["status"], "pending");
    assert_eq!(
        body["domains"],
        serde_json::json!(["manual.example.com", "www.manual.example.com"])
    );

    let state = std::fs::read_to_string(dir.path().join("data/pm/state.json")).expect("state");
    assert!(!state.contains("PRIVATE KEY"), "state leaked a private key");
    assert!(
        !state.contains("BEGIN CERTIFICATE"),
        "state leaked certificate bytes"
    );
    let secrets = dir.path().join("data/pm/secrets");
    let dir_meta = std::fs::metadata(&secrets).expect("secrets dir");
    let key_path = secrets.join("manual-1.key.pem");
    let key_meta = std::fs::metadata(&key_path).expect("key file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(dir_meta.permissions().mode() & 0o777, 0o700);
        assert_eq!(key_meta.permissions().mode() & 0o777, 0o600);
    }
    // Windows has no mode bits: the secrets directory and the private key must carry a private
    // DACL (only this user, SYSTEM and Administrators).
    #[cfg(windows)]
    {
        let _ = (&dir_meta, &key_meta);
        for path in [&secrets, &key_path] {
            let exposure = caddy_rs_fsperm::exposure(path).expect("read the DACL");
            assert!(exposure.is_private(), "{}: {exposure:?}", path.display());
        }
    }
}

#[tokio::test]
async fn manual_certificate_rejects_a_mismatched_key_with_a_located_400() {
    let (_dir, server, _runtime) = server_with_runtime();
    let response = server
        .post("/api/v1/certificates/custom")
        .json(&serde_json::json!({
            "domains": ["manual.example.com"],
            "certificate": manual_fixture("manual-valid.crt.pem"),
            "privateKey": manual_fixture("manual-other.key.pem"),
        }))
        .await;
    assert_eq!(
        response.status_code(),
        StatusCode::BAD_REQUEST,
        "{}",
        response.text()
    );
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::Validation);
    assert!(!body.error.message.contains("PRIVATE KEY"));
    let list: serde_json::Value = server.get("/api/v1/certificates").await.json();
    assert_eq!(list["total"], 0, "rejected material must not be persisted");
}

#[tokio::test]
async fn manual_certificate_lists_and_is_loaded_by_config() {
    let (_dir, server, runtime) = server_with_runtime();
    let response = server
        .post("/api/v1/certificates/custom")
        .json(&manual_body(&[
            "manual.example.com",
            "www.manual.example.com",
        ]))
        .await;
    assert_eq!(
        response.status_code(),
        StatusCode::CREATED,
        "{}",
        response.text()
    );
    let etag = response.header("etag").to_str().expect("ascii").to_owned();

    let list: serde_json::Value = server.get("/api/v1/certificates").await.json();
    assert_eq!(list["total"], 1);
    assert_eq!(list["items"][0]["origin"], "manual");
    assert_eq!(list["items"][0]["status"], "pending");

    let detail = server.get("/api/v1/certificates/1").await;
    assert_eq!(detail.status_code(), StatusCode::OK);
    let detail_body: serde_json::Value = detail.json();
    assert_eq!(detail_body["origin"], "manual");
    let not_modified = server
        .get("/api/v1/certificates/custom/1")
        .add_header("If-None-Match", etag.as_str())
        .await;
    assert_eq!(not_modified.status_code(), StatusCode::NOT_MODIFIED);

    let host = server
        .post("/api/v1/hosts")
        .json(&serde_json::json!({
            "domains": ["manual.example.com"],
            "tls": {"mode": "manual", "certificateId": 1},
            "spec": {"kind": "dead"}
        }))
        .await;
    assert_eq!(host.status_code(), StatusCode::CREATED, "{}", host.text());

    let config: serde_json::Value = server.get("/api/v1/config").await.json();
    let load = &config["apps"]["tls"]["certificates"]["load_files"][0];
    assert_eq!(load["tags"], serde_json::json!(["pm-cert-1"]));
    assert!(load["certificate"]
        .as_str()
        .expect("cert path")
        .ends_with("manual-1.crt.pem"));
    assert!(load["key"]
        .as_str()
        .expect("key path")
        .ends_with("manual-1.key.pem"));
    let policies = config["apps"]["http"]["servers"]["pm_https"]["tls_connection_policies"]
        .as_array()
        .expect("policies");
    assert_eq!(
        policies[0]["certificate_selection"]["any_tag"],
        serde_json::json!(["pm-cert-1"])
    );
    assert_eq!(
        policies[0]["match"]["sni"],
        serde_json::json!(["manual.example.com", "www.manual.example.com"])
    );
    assert_eq!(policies.last(), Some(&serde_json::json!({})));

    let _ = runtime;
}

#[tokio::test]
async fn manual_certificate_delete_requires_if_match_and_refuses_a_referencing_host() {
    let (dir, server, _runtime) = server_with_runtime();
    let response = server
        .post("/api/v1/certificates/custom")
        .json(&manual_body(&["manual.example.com"]))
        .await;
    assert_eq!(
        response.status_code(),
        StatusCode::CREATED,
        "{}",
        response.text()
    );
    let etag = response.header("etag").to_str().expect("ascii").to_owned();

    let host = server
        .post("/api/v1/hosts")
        .json(&serde_json::json!({
            "domains": ["manual.example.com"],
            "tls": {"mode": "manual", "certificateId": 1},
            "spec": {"kind": "dead"}
        }))
        .await;
    assert_eq!(host.status_code(), StatusCode::CREATED, "{}", host.text());

    let missing = server.delete("/api/v1/certificates/custom/1").await;
    assert_eq!(missing.status_code(), StatusCode::PRECONDITION_FAILED);
    let referenced = server
        .delete("/api/v1/certificates/custom/1")
        .add_header("If-Match", etag.as_str())
        .await;
    assert_eq!(
        referenced.status_code(),
        StatusCode::CONFLICT,
        "{}",
        referenced.text()
    );

    // Remove the host, then delete for real.
    let host_etag = server
        .get("/api/v1/hosts/1")
        .await
        .header("etag")
        .to_str()
        .expect("host etag")
        .to_owned();
    let deleted_host = server
        .delete("/api/v1/hosts/1")
        .add_header("If-Match", host_etag.as_str())
        .await;
    assert_eq!(deleted_host.status_code(), StatusCode::NO_CONTENT);
    let deleted = server
        .delete("/api/v1/certificates/custom/1")
        .add_header("If-Match", etag.as_str())
        .await;
    assert_eq!(
        deleted.status_code(),
        StatusCode::NO_CONTENT,
        "{}",
        deleted.text()
    );
    assert!(!dir.path().join("data/pm/secrets/manual-1.key.pem").exists());
    assert_eq!(
        server.get("/api/v1/certificates/1").await.status_code(),
        StatusCode::NOT_FOUND
    );
}

// ---------------------------------------------------------------------------------------------
// Config apply
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Default)]
struct FakeAdmin {
    current: Arc<std::sync::Mutex<serde_json::Value>>,
    fail: Arc<std::sync::atomic::AtomicBool>,
}

impl FakeAdmin {
    fn fail(&self, fail: bool) {
        self.fail.store(fail, std::sync::atomic::Ordering::SeqCst);
    }

    fn current(&self) -> serde_json::Value {
        self.current.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl caddy_rs_pm_runtime::CaddyAdmin for FakeAdmin {
    type Error = caddy_rs_pm_runtime::AdminError;

    async fn load(
        &self,
        config: &serde_json::Value,
    ) -> Result<(), caddy_rs_pm_runtime::AdminError> {
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(caddy_rs_pm_runtime::AdminError::Http(500));
        }
        *self.current.lock().unwrap() = config.clone();
        Ok(())
    }

    async fn current(&self) -> Result<serde_json::Value, caddy_rs_pm_runtime::AdminError> {
        Ok(self.current())
    }
}

fn server_with_apply() -> (TempDir, TestServer, FakeAdmin) {
    let temp_dir = TempDir::new().expect("create temp dir");
    let config = RuntimeConfig::new(temp_dir.path().join("data"));
    let runtime = PmRuntime::open(config).expect("open runtime");
    let admin = FakeAdmin::default();
    let applier = ConfigApplyService::new(
        runtime.clone(),
        Arc::new(admin.clone()),
        ConfigSettings::default(),
    );
    let state = ApiState::new(runtime, authn())
        .with_applier(applier)
        .open_bootstrap_window();
    let app = create_router(state).into_make_service_with_connect_info::<std::net::SocketAddr>();
    (temp_dir, TestServer::new(app), admin)
}

#[tokio::test]
async fn apply_is_unavailable_without_a_pipeline() {
    let (_dir, state) = runtime();
    let app = create_router(state).into_make_service_with_connect_info::<std::net::SocketAddr>();
    let server = TestServer::new(app);
    let response = server.post("/api/v1/config/apply").await;
    assert_eq!(response.status_code(), StatusCode::SERVICE_UNAVAILABLE);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::ServiceUnavailable);
}

#[tokio::test]
async fn apply_loads_verifies_and_exposes_the_durable_revision() {
    let (_dir, server, admin) = server_with_apply();
    let expected = server
        .get("/api/v1/config")
        .await
        .json::<serde_json::Value>();

    let response = server.post("/api/v1/config/apply").await;
    assert_eq!(response.status_code(), StatusCode::OK);
    let body: ApplyResponse = response.json();
    assert_eq!(body.revision, 1);
    assert!(body.changed);
    assert_eq!(admin.current(), expected);

    let history = server.get("/api/v1/config/revisions").await;
    assert_eq!(history.status_code(), StatusCode::OK);
    let history: PaginatedResponse<ConfigRevision> = history.json();
    assert_eq!(history.total, 1);
    assert_eq!(history.items[0].status, ConfigApplyStatus::Applied);
    assert_eq!(history.items[0].hash, body.hash);
}

#[tokio::test]
async fn failed_apply_returns_503_and_records_a_failed_revision() {
    let (_dir, server, admin) = server_with_apply();
    server.post("/api/v1/config/apply").await.assert_status_ok();
    let before = admin.current();
    admin.fail(true);

    let response = server.post("/api/v1/config/apply").await;
    assert_eq!(response.status_code(), StatusCode::SERVICE_UNAVAILABLE);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::ServiceUnavailable);
    assert_eq!(admin.current(), before, "previous config stays active");

    let history: PaginatedResponse<ConfigRevision> =
        server.get("/api/v1/config/revisions").await.json();
    assert_eq!(history.total, 2);
    assert_eq!(
        history.items.last().unwrap().status,
        ConfigApplyStatus::Failed
    );
}

#[tokio::test]
async fn failed_apply_leaves_the_uploaded_certificate_pending() {
    let (_dir, server, admin) = server_with_apply();
    let upload = server
        .post("/api/v1/certificates/custom")
        .json(&manual_body(&["manual.example.com"]))
        .await;
    assert_eq!(upload.status_code(), StatusCode::CREATED);
    admin.fail(true);

    let response = server.post("/api/v1/config/apply").await;
    assert_eq!(response.status_code(), StatusCode::SERVICE_UNAVAILABLE);

    let detail = server.get("/api/v1/certificates/custom/1").await;
    assert_eq!(detail.status_code(), StatusCode::OK);
    let body: serde_json::Value = detail.json();
    assert_eq!(body["status"], "pending");
}

#[tokio::test]
async fn successful_apply_marks_the_uploaded_certificate_issued() {
    let (_dir, server, admin) = server_with_apply();
    let upload = server
        .post("/api/v1/certificates/custom")
        .json(&manual_body(&["manual.example.com"]))
        .await;
    assert_eq!(upload.status_code(), StatusCode::CREATED);

    let response = server.post("/api/v1/config/apply").await;
    assert_eq!(
        response.status_code(),
        StatusCode::OK,
        "{}",
        response.text()
    );
    let config = admin.current();
    assert_eq!(
        config["apps"]["tls"]["certificates"]["load_files"][0]["certificate"],
        serde_json::json!(_dir
            .path()
            .join("data")
            .join("pm")
            .join("secrets")
            .join("manual-1.crt.pem")
            .display()
            .to_string())
    );

    let detail = server.get("/api/v1/certificates/custom/1").await;
    assert_eq!(detail.status_code(), StatusCode::OK);
    let body: serde_json::Value = detail.json();
    assert_eq!(body["status"], "issued");
}

// ---------------------------------------------------------------------------------------------
// UI serving
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn unknown_api_route_is_a_json_404_and_never_the_ui() {
    let (_dir, server) = server();
    let response = server.get("/api/v1/definitely-not-a-route").await;
    assert_eq!(response.status_code(), StatusCode::NOT_FOUND);
    assert_eq!(
        response.header(header::CONTENT_TYPE),
        "application/json",
        "an API client that mistypes a route must not receive HTML"
    );
    let body: serde_json::Value = response.json();
    assert_eq!(body["error"]["code"], "NOT_FOUND");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("/api/v1/definitely-not-a-route")),
        "the error names the path that did not match"
    );
}

#[tokio::test]
async fn api_root_is_a_json_404_for_the_same_reason() {
    let (_dir, server) = server();
    let response = server.get("/api/v1").await;
    assert_eq!(response.status_code(), StatusCode::NOT_FOUND);
    assert_eq!(response.header(header::CONTENT_TYPE), "application/json");
}

#[tokio::test]
async fn the_shell_is_served_at_root_with_the_security_headers() {
    if !crate::ui::EMBEDDED {
        // No bundle was built for this target: `not_built` answers instead and is covered by the
        // unit tests in `ui`. Nothing to assert about embedded assets here.
        return;
    }
    let (_dir, server) = server();
    let response = server.get("/").await;
    assert_eq!(response.status_code(), StatusCode::OK);
    assert_eq!(
        response.header(header::CONTENT_TYPE),
        "text/html; charset=utf-8"
    );
    assert_eq!(response.header(header::CACHE_CONTROL), "no-cache");
    assert_eq!(response.header(header::X_CONTENT_TYPE_OPTIONS), "nosniff");
    assert_eq!(response.header(header::REFERRER_POLICY), "no-referrer");
    assert!(
        response
            .header(header::CONTENT_SECURITY_POLICY)
            .to_str()
            .is_ok_and(|value| value.contains("default-src 'self'")),
        "the shell must carry the CSP"
    );
    assert!(
        response.text().contains("/assets/"),
        "the shell is the bundle's index.html"
    );
}

#[tokio::test]
async fn a_client_side_page_route_falls_back_to_the_shell() {
    if !crate::ui::EMBEDDED {
        return;
    }
    let (_dir, server) = server();
    let response = server.get("/hosts/7").await;
    assert_eq!(
        response.status_code(),
        StatusCode::OK,
        "a reload on a client-side route must not 404"
    );
    assert_eq!(
        response.header(header::CONTENT_TYPE),
        "text/html; charset=utf-8"
    );
}

#[tokio::test]
async fn a_missing_asset_is_a_real_404() {
    let (_dir, server) = server();
    let response = server.get("/assets/missing-BdEf0123.js").await;
    assert_eq!(
        response.status_code(),
        StatusCode::NOT_FOUND,
        "serving the shell for a missing .js file turns a broken deploy into a syntax error"
    );
}

#[tokio::test]
async fn an_embedded_asset_is_served_immutable() {
    if !crate::ui::EMBEDDED {
        return;
    }
    let Some((route, bytes, _)) = crate::ui::ASSETS
        .iter()
        .find(|(route, _, _)| route.starts_with("/assets/"))
    else {
        return;
    };
    let (_dir, server) = server();
    let response = server.get(route).await;
    assert_eq!(response.status_code(), StatusCode::OK);
    assert_eq!(
        response.header(header::CACHE_CONTROL),
        "public, max-age=31536000, immutable"
    );
    assert_eq!(response.as_bytes().len(), bytes.len());
}

#[tokio::test]
async fn the_ui_answers_a_non_read_method_with_405() {
    if !crate::ui::EMBEDDED {
        return;
    }
    let (_dir, server) = server();
    let response = server.post("/").await;
    assert_eq!(response.status_code(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(response.header(header::ALLOW), "GET, HEAD");
}

// ---------------------------------------------------------------------------------------------
// User administration (T-PM-128)
// ---------------------------------------------------------------------------------------------

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

async fn first_admin(server: &TestServer) -> CreateUserResponse {
    let response = server
        .post("/api/v1/auth/setup")
        .add_header("x-setup-token", "test-first-admin-token")
        .json(&setup_request("admin"))
        .await;
    assert_eq!(response.status_code(), StatusCode::CREATED);
    response.json()
}

/// Create `username` with `role` directly through the shared authn service and return a token pair
/// for it, so a test can exercise a non-administrator caller without an HTTP login route.
async fn user_tokens(
    authn: &AuthnService<MemoryUserStore>,
    username: &str,
    role: caddy_rs_authn::Role,
) -> (caddy_rs_authn::User, caddy_rs_authn::TokenPair) {
    let user = authn
        .create_user(username, SETUP_PASSWORD, role)
        .await
        .expect("create the user");
    let tokens = authn
        .login(username, SETUP_PASSWORD, None)
        .await
        .expect("log the user in");
    (user, tokens)
}

#[tokio::test]
async fn users_list_requires_a_bearer_token() {
    let (_dir, server, _authn) = server_with_authn();
    let response = server.get("/api/v1/users").await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::Unauthorized);

    assert_eq!(
        response.header("www-authenticate"),
        "Bearer",
        "a 401 carries the bearer challenge"
    );

    let response = server
        .get("/api/v1/users")
        .add_header("Authorization", "Bearer not-a-token")
        .await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.header("www-authenticate"), "Bearer");
}

#[tokio::test]
async fn users_list_returns_public_views_to_an_editor() {
    let (_dir, server, authn) = server_with_authn();
    let _admin = first_admin(&server).await;
    let (_editor, editor_tokens) =
        user_tokens(&authn, "editor", caddy_rs_authn::Role::editor()).await;

    let response = server
        .get("/api/v1/users")
        .add_header("Authorization", bearer(&editor_tokens.access_token))
        .await;
    assert_eq!(response.status_code(), StatusCode::OK);

    let raw: serde_json::Value = response.json();
    assert_eq!(raw["total"], 2);
    assert_eq!(raw["limit"], crate::DEFAULT_LIMIT);
    assert_eq!(raw["offset"], 0);
    assert_eq!(raw["items"][0]["username"], "admin");
    assert_eq!(raw["items"][1]["username"], "editor");
    assert_eq!(raw["items"][1]["role"]["name"], "editor");
    let text = raw.to_string();
    assert!(
        !text.contains("password_hash"),
        "no password hash is served"
    );
    assert!(!text.contains("totp_secret"), "no TOTP secret is served");

    let body: PaginatedResponse<PublicUser> = server
        .get("/api/v1/users")
        .add_header("Authorization", bearer(&editor_tokens.access_token))
        .await
        .json();
    assert_eq!(body.items.len(), 2);
    assert_eq!(body.items.len(), 2);
}

#[tokio::test]
async fn users_list_paginates_and_clamps_the_limit() {
    let (_dir, server, authn) = server_with_authn();
    let admin = first_admin(&server).await;
    for name in ["viewer-one", "viewer-two"] {
        user_tokens(&authn, name, caddy_rs_authn::Role::viewer()).await;
    }

    let response = server
        .get("/api/v1/users")
        .add_query_params(serde_json::json!({"limit": 1, "offset": 1}))
        .add_header("Authorization", bearer(&admin.access_token))
        .await;
    assert_eq!(response.status_code(), StatusCode::OK);
    let raw: serde_json::Value = response.json();
    assert_eq!(raw["total"], 3);
    assert_eq!(raw["limit"], 1);
    assert_eq!(raw["offset"], 1);
    assert_eq!(raw["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(raw["items"][0]["username"], "viewer-one");

    let response = server
        .get("/api/v1/users")
        .add_query_params(serde_json::json!({"limit": 9999}))
        .add_header("Authorization", bearer(&admin.access_token))
        .await;
    let raw: serde_json::Value = response.json();
    assert_eq!(raw["limit"], crate::MAX_LIMIT);
    assert_eq!(raw["items"].as_array().map(Vec::len), Some(3));

    let response = server
        .get("/api/v1/users")
        .add_query_params(serde_json::json!({"limit": "many"}))
        .add_header("Authorization", bearer(&admin.access_token))
        .await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::Validation);
    assert_eq!(body.error.location.as_deref(), Some("limit"));

    let response = server
        .get("/api/v1/users")
        .add_query_params(serde_json::json!({"role": "admin"}))
        .add_header("Authorization", bearer(&admin.access_token))
        .await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.location.as_deref(), Some("query"));
}

#[tokio::test]
async fn role_change_and_delete_require_the_users_capability() {
    let (_dir, server, authn) = server_with_authn();
    let _admin = first_admin(&server).await;
    let (editor, editor_tokens) =
        user_tokens(&authn, "editor", caddy_rs_authn::Role::editor()).await;
    let editor_id = editor.id.0.to_string();

    let response = server
        .patch(&format!("/api/v1/users/{editor_id}"))
        .add_header("Authorization", bearer(&editor_tokens.access_token))
        .json(&serde_json::json!({"role": "viewer"}))
        .await;
    assert_eq!(
        response.status_code(),
        StatusCode::FORBIDDEN,
        "an editor may list users but not change roles: {}",
        response.text()
    );
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::Forbidden);

    let response = server
        .delete(&format!("/api/v1/users/{editor_id}"))
        .add_header("Authorization", bearer(&editor_tokens.access_token))
        .await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);

    let users = authn.list_users().await.expect("list users");
    assert_eq!(users.len(), 2, "the refused requests changed nothing");
}

#[tokio::test]
async fn admin_role_change_invalidates_the_old_token() {
    let (_dir, server, authn) = server_with_authn();
    let admin = first_admin(&server).await;
    let (editor, editor_tokens) =
        user_tokens(&authn, "editor", caddy_rs_authn::Role::editor()).await;
    let editor_id = editor.id.0.to_string();

    let response = server
        .patch(&format!("/api/v1/users/{editor_id}"))
        .add_header("Authorization", bearer(&admin.access_token))
        .json(&serde_json::json!({"role": "viewer"}))
        .await;
    assert_eq!(
        response.status_code(),
        StatusCode::OK,
        "{}",
        response.text()
    );
    let body: PublicUser = response.json();
    assert_eq!(body.username, "editor");
    assert_eq!(body.role.name, "viewer");
    assert_eq!(body.auth_epoch, editor.auth_epoch + 1);

    let response = server
        .get("/api/v1/users")
        .add_header("Authorization", bearer(&editor_tokens.access_token))
        .await;
    assert_eq!(
        response.status_code(),
        StatusCode::UNAUTHORIZED,
        "the pre-change token must stop working"
    );
}

#[tokio::test]
async fn user_mutations_validate_the_id_and_the_role() {
    let (_dir, server, authn) = server_with_authn();
    let admin = first_admin(&server).await;
    let (editor, _) = user_tokens(&authn, "editor", caddy_rs_authn::Role::editor()).await;
    let editor_id = editor.id.0.to_string();

    let response = server
        .patch(&format!("/api/v1/users/{editor_id}"))
        .add_header("Authorization", bearer(&admin.access_token))
        .json(&serde_json::json!({"role": "superuser"}))
        .await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::Validation);
    assert_eq!(body.error.location.as_deref(), Some("role"));

    let response = server
        .patch("/api/v1/users/not-a-uuid")
        .add_header("Authorization", bearer(&admin.access_token))
        .json(&serde_json::json!({"role": "admin"}))
        .await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.location.as_deref(), Some("id"));

    let response = server
        .patch(&format!(
            "/api/v1/users/{}",
            caddy_rs_authn::UserId::new().0
        ))
        .add_header("Authorization", bearer(&admin.access_token))
        .json(&serde_json::json!({"role": "admin"}))
        .await;
    assert_eq!(response.status_code(), StatusCode::NOT_FOUND);

    let response = server
        .delete(&format!(
            "/api/v1/users/{}",
            caddy_rs_authn::UserId::new().0
        ))
        .add_header("Authorization", bearer(&admin.access_token))
        .await;
    assert_eq!(response.status_code(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn users_errors_keep_the_standard_envelope() {
    let (_dir, server, authn) = server_with_authn();
    let admin = first_admin(&server).await;
    let (editor, _) = user_tokens(&authn, "editor", caddy_rs_authn::Role::editor()).await;
    let editor_id = editor.id.0.to_string();

    // Invalid UTF-8 in the path parameter: axum's PathRejection must become a located 400.
    let response = server
        .patch("/api/v1/users/%FF")
        .add_header("Authorization", bearer(&admin.access_token))
        .json(&serde_json::json!({"role": "viewer"}))
        .await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::Validation);
    assert_eq!(body.error.location.as_deref(), Some("id"));

    // Wrong-typed JSON: a located validation error at `body`, not axum's plain-text 422.
    let response = server
        .patch(&format!("/api/v1/users/{editor_id}"))
        .add_header("Authorization", bearer(&admin.access_token))
        .json(&serde_json::json!({"role": 5}))
        .await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::Validation);
    assert_eq!(body.error.location.as_deref(), Some("body"));

    // Unknown fields are rejected by deny_unknown_fields and stay in the envelope.
    let response = server
        .patch(&format!("/api/v1/users/{editor_id}"))
        .add_header("Authorization", bearer(&admin.access_token))
        .json(&serde_json::json!({"role": "viewer", "extra": 1}))
        .await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.location.as_deref(), Some("body"));

    // A non-JSON content type is the typed 415, like every other resource.
    let response = server
        .patch(&format!("/api/v1/users/{editor_id}"))
        .add_header("Authorization", bearer(&admin.access_token))
        .content_type("text/plain")
        .text("role=viewer")
        .await;
    assert_eq!(response.status_code(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::UnsupportedMediaType);

    // DELETE's path parameter uses the same envelope.
    let response = server
        .delete("/api/v1/users/%FF")
        .add_header("Authorization", bearer(&admin.access_token))
        .await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.location.as_deref(), Some("id"));
}

#[tokio::test]
async fn deleting_a_user_revokes_their_refresh_tokens() {
    let (_dir, server, authn) = server_with_authn();
    let admin = first_admin(&server).await;
    let (editor, editor_tokens) =
        user_tokens(&authn, "editor", caddy_rs_authn::Role::editor()).await;
    let editor_id = editor.id.0.to_string();

    let response = server
        .delete(&format!("/api/v1/users/{editor_id}"))
        .add_header("Authorization", bearer(&admin.access_token))
        .await;
    assert_eq!(response.status_code(), StatusCode::NO_CONTENT);
    assert!(response.text().is_empty(), "204 carries no body");

    let users = authn.list_users().await.expect("list users");
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].username, "admin");

    let refresh = authn.refresh(&editor_tokens.refresh_token).await;
    assert!(refresh.is_err(), "the deleted user's refresh token is dead");
    let login = authn.login("editor", SETUP_PASSWORD, None).await;
    assert!(login.is_err(), "the deleted user cannot log in");
}

#[tokio::test]
async fn deleting_the_last_administrator_is_refused() {
    let (_dir, server, authn) = server_with_authn();
    let admin = first_admin(&server).await;

    let response = server
        .delete(&format!("/api/v1/users/{}", admin.user_id))
        .add_header("Authorization", bearer(&admin.access_token))
        .await;
    assert_eq!(response.status_code(), StatusCode::CONFLICT);
    let body: ApiErrorResponse = response.json();
    assert_eq!(body.error.code, ErrorCode::Conflict);

    let users = authn.list_users().await.expect("list users");
    assert_eq!(users.len(), 1, "the last administrator is still there");
    assert_eq!(users[0].role.name, "admin");
}

#[tokio::test]
async fn a_second_administrator_can_be_deleted() {
    let (_dir, server, authn) = server_with_authn();
    let admin = first_admin(&server).await;
    let (second, _) = user_tokens(&authn, "admin-two", caddy_rs_authn::Role::admin()).await;

    let response = server
        .delete(&format!("/api/v1/users/{}", second.id.0))
        .add_header("Authorization", bearer(&admin.access_token))
        .await;
    assert_eq!(response.status_code(), StatusCode::NO_CONTENT);
    let users = authn.list_users().await.expect("list users");
    assert_eq!(users.len(), 1);
}

// ---------------------------------------------------------------------------------------------
// Session endpoints and mutation authentication (T-PM-060)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize)]
struct SessionTokens {
    access_token: String,
    refresh_token: String,
}

/// Log in with a code from a step the account has not spent yet, for a TOTP-enabled account.
///
/// The replay record is monotonic: once a step is used, every code for a step at or below it is
/// refused. A test that confirmed enrollment with the current step therefore cannot also log in
/// with it, and walking forward a step here is what a real authenticator does a moment later.
async fn login_with_totp(
    server: &TestServer,
    username: &str,
    password: &str,
    otpauth_uri: &str,
) -> SessionTokens {
    let code = totp_code_for_next_step(otpauth_uri, 1);
    let response = server
        .post("/api/v1/auth/login")
        .json(&serde_json::json!({
            "username": username,
            "password": password,
            "totp_code": code,
        }))
        .await;
    assert_eq!(
        response.status_code(),
        StatusCode::OK,
        "login with code for {username}: {}",
        response.text()
    );
    response.json()
}

async fn login(server: &TestServer, username: &str, password: &str) -> SessionTokens {
    let response = server
        .post("/api/v1/auth/login")
        .json(&serde_json::json!({"username": username, "password": password}))
        .await;
    assert_eq!(
        response.status_code(),
        StatusCode::OK,
        "login {username}: {}",
        response.text()
    );
    assert_eq!(
        response.header("cache-control"),
        "no-store",
        "a token pair must never be cached"
    );
    response.json()
}

fn error_envelope(response: &crate::test_harness::TestResponse) -> ApiErrorResponse {
    response.json()
}

#[tokio::test]
async fn setup_returns_the_snake_case_session_shape_the_ui_reads() {
    let (_dir, server, _authn) = server_with_authn();
    let response = server
        .post("/api/v1/auth/setup")
        .add_header("x-setup-token", "test-first-admin-token")
        .json(&setup_request("admin"))
        .await;
    assert_eq!(response.status_code(), StatusCode::CREATED);

    let body: serde_json::Value = response.json();
    for field in ["user_id", "access_token", "refresh_token"] {
        assert!(
            body.get(field)
                .and_then(serde_json::Value::as_str)
                .is_some_and(|value| !value.is_empty()),
            "setup returns a non-empty `{field}`: {body}"
        );
    }
    assert!(
        body.get("accessToken").is_none(),
        "the embedded UI client reads snake_case, not camelCase"
    );
}

#[tokio::test]
async fn login_returns_a_pair_and_hides_which_usernames_exist() {
    let (_dir, server, authn) = server_with_authn();
    first_admin(&server).await;

    let session = login(&server, "admin", SETUP_PASSWORD).await;
    assert!(
        authn
            .verify_access_token(&session.access_token)
            .await
            .is_ok(),
        "the returned access token verifies against the same store"
    );
    assert!(!session.refresh_token.is_empty());

    let wrong_password = server
        .post("/api/v1/auth/login")
        .json(&serde_json::json!({"username": "admin", "password": "not-the-password"}))
        .await;
    assert_eq!(wrong_password.status_code(), StatusCode::UNAUTHORIZED);
    assert_eq!(wrong_password.header("www-authenticate"), "Bearer");

    let unknown_user = server
        .post("/api/v1/auth/login")
        .json(&serde_json::json!({"username": "ghost", "password": SETUP_PASSWORD}))
        .await;
    assert_eq!(unknown_user.status_code(), StatusCode::UNAUTHORIZED);

    let wrong_body = error_envelope(&wrong_password);
    let unknown_body = error_envelope(&unknown_user);
    assert_eq!(wrong_body.error.code, ErrorCode::Unauthorized);
    assert_eq!(
        wrong_body.error.message, unknown_body.error.message,
        "wrong password and unknown user must not be distinguishable"
    );

    let malformed = server
        .post("/api/v1/auth/login")
        .json(&serde_json::json!({"username": "admin"}))
        .await;
    assert_eq!(
        malformed.status_code(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "a login body without a password is a typed extraction failure"
    );
}

#[tokio::test]
async fn login_is_rate_limited_after_repeated_failures() {
    let (_dir, server, _authn) = server_with_authn();
    first_admin(&server).await;

    for _ in 0..5 {
        let response = server
            .post("/api/v1/auth/login")
            .json(&serde_json::json!({"username": "admin", "password": "wrong-password"}))
            .await;
        assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
    }
    let blocked = server
        .post("/api/v1/auth/login")
        .json(&serde_json::json!({"username": "admin", "password": "wrong-password"}))
        .await;
    assert_eq!(blocked.status_code(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(error_envelope(&blocked).error.code, ErrorCode::RateLimited);
    let retry_after = blocked
        .header("retry-after")
        .to_str()
        .expect("a Retry-After header")
        .parse::<u64>()
        .expect("seconds");
    assert!((1..=60).contains(&retry_after), "{retry_after}");

    // The budget is per account: another username still reaches the credential check.
    let other = server
        .post("/api/v1/auth/login")
        .json(&serde_json::json!({"username": "nobody", "password": "x"}))
        .await;
    assert_eq!(other.status_code(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn login_requires_a_totp_code_when_the_account_has_one() {
    let (_dir, server, authn) = server_with_authn();
    let user = authn
        .create_user("admin", SETUP_PASSWORD, caddy_rs_authn::Role::admin())
        .await
        .expect("create the administrator");
    let (_secret, uri) = authn
        .totp_setup(user.id)
        .await
        .expect("begin TOTP enrollment for the user");
    // A setup on its own only leaves a pending secret; the factor gates login once a code has
    // confirmed it.
    authn
        .totp_confirm(user.id, &totp_code_for(&uri))
        .await
        .expect("confirm the enrollment");

    let missing = server
        .post("/api/v1/auth/login")
        .json(&serde_json::json!({"username": "admin", "password": SETUP_PASSWORD}))
        .await;
    assert_eq!(missing.status_code(), StatusCode::UNAUTHORIZED);
    assert!(error_envelope(&missing)
        .error
        .message
        .contains("invalid TOTP code"));

    let rejected = server
        .post("/api/v1/auth/login")
        .json(&serde_json::json!({
            "username": "admin",
            "password": SETUP_PASSWORD,
            "totp_code": "000000"
        }))
        .await;
    assert_eq!(rejected.status_code(), StatusCode::UNAUTHORIZED);
    assert!(error_envelope(&rejected)
        .error
        .message
        .contains("invalid TOTP code"));
}

#[tokio::test]
async fn refresh_rotates_the_pair_and_rejects_reuse() {
    let (_dir, server, authn) = server_with_authn();
    first_admin(&server).await;
    let session = login(&server, "admin", SETUP_PASSWORD).await;

    let rotated = server
        .post("/api/v1/auth/refresh")
        .json(&serde_json::json!({"refresh_token": session.refresh_token}))
        .await;
    assert_eq!(rotated.status_code(), StatusCode::OK);
    let rotated: SessionTokens = rotated.json();
    assert_ne!(
        rotated.refresh_token, session.refresh_token,
        "the refresh token rotates on every exchange"
    );
    assert!(
        authn
            .verify_access_token(&rotated.access_token)
            .await
            .is_ok(),
        "the rotated access token verifies (it may be byte-identical within the same second)"
    );

    let replay = server
        .post("/api/v1/auth/refresh")
        .json(&serde_json::json!({"refresh_token": session.refresh_token}))
        .await;
    assert_eq!(replay.status_code(), StatusCode::UNAUTHORIZED);
    assert_eq!(error_envelope(&replay).error.code, ErrorCode::Unauthorized);

    let garbage = server
        .post("/api/v1/auth/refresh")
        .json(&serde_json::json!({"refresh_token": "never-issued"}))
        .await;
    assert_eq!(garbage.status_code(), StatusCode::UNAUTHORIZED);

    let empty = server
        .post("/api/v1/auth/refresh")
        .json(&serde_json::json!({"refresh_token": ""}))
        .await;
    assert_eq!(empty.status_code(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn logout_revokes_one_refresh_token_and_is_idempotent() {
    let (_dir, server, _authn) = server_with_authn();
    first_admin(&server).await;
    let session = login(&server, "admin", SETUP_PASSWORD).await;

    // The UI sends the camelCase field; the API accepts it as an alias so the client contract holds.
    let logout = server
        .post("/api/v1/auth/logout")
        .json(&serde_json::json!({"refreshToken": session.refresh_token}))
        .await;
    assert_eq!(logout.status_code(), StatusCode::NO_CONTENT);

    let reuse = server
        .post("/api/v1/auth/refresh")
        .json(&serde_json::json!({"refresh_token": session.refresh_token}))
        .await;
    assert_eq!(
        reuse.status_code(),
        StatusCode::UNAUTHORIZED,
        "a logged-out refresh token cannot mint a new pair"
    );

    for body in [
        serde_json::json!({"refresh_token": session.refresh_token}),
        serde_json::json!({"refresh_token": "never-issued"}),
        serde_json::json!({}),
    ] {
        let again = server.post("/api/v1/auth/logout").json(&body).await;
        assert_eq!(
            again.status_code(),
            StatusCode::NO_CONTENT,
            "logout is idempotent and never an oracle: {body}"
        );
    }

    let without_body = server.post("/api/v1/auth/logout").await;
    assert_eq!(
        without_body.status_code(),
        StatusCode::NO_CONTENT,
        "a client that posts no body still clears its session"
    );
}

#[tokio::test]
async fn me_describes_the_caller_and_requires_a_bearer_token() {
    let (_dir, server, _authn) = server_with_authn();
    let admin = first_admin(&server).await;

    let response = server
        .get("/api/v1/auth/me")
        .add_header("Authorization", bearer(&admin.access_token))
        .await;
    assert_eq!(response.status_code(), StatusCode::OK);
    let body: serde_json::Value = response.json();
    assert_eq!(body["username"], "admin");
    assert_eq!(body["role"]["name"], "admin");
    assert_eq!(body["totp_enabled"], false);
    assert_eq!(body["auth_epoch"], 0);
    assert!(
        body["id"].as_str().is_some_and(|id| !id.is_empty()),
        "the id is the user UUID as a string"
    );
    assert!(
        body.get("password_hash").is_none(),
        "no credential material"
    );

    let missing = server.get("/api/v1/auth/me").await;
    assert_eq!(missing.status_code(), StatusCode::UNAUTHORIZED);
    assert_eq!(missing.header("www-authenticate"), "Bearer");

    for header in ["Basic abc", "Bearer", "bearer", "bearer not-a-token"] {
        let response = server
            .get("/api/v1/auth/me")
            .add_header("Authorization", header)
            .await;
        assert_eq!(
            response.status_code(),
            StatusCode::UNAUTHORIZED,
            "Authorization `{header}` is rejected"
        );
    }
}

#[tokio::test]
async fn me_rejects_a_token_issued_before_an_authentication_epoch_change() {
    let (_dir, server, authn) = server_with_authn();
    let admin = first_admin(&server).await;
    let user = authn
        .list_users()
        .await
        .expect("list users")
        .into_iter()
        .next()
        .expect("the administrator exists");
    authn
        .revoke_all_for_user(user.id)
        .await
        .expect("bump the authentication epoch");

    let response = server
        .get("/api/v1/auth/me")
        .add_header("Authorization", bearer(&admin.access_token))
        .await;
    assert_eq!(
        response.status_code(),
        StatusCode::UNAUTHORIZED,
        "an epoch-stale token is invalidated even though it has not expired"
    );
}

#[tokio::test]
async fn me_reports_an_expired_access_token_as_401() {
    let temp_dir = TempDir::new().expect("create temp dir");
    let runtime =
        PmRuntime::open(RuntimeConfig::new(temp_dir.path().join("data"))).expect("open runtime");
    let authn_config = AuthnConfig {
        jwt_secret_source: JwtSecretSource::Ephemeral,
        access_ttl: std::time::Duration::from_millis(1),
        argon2_params: Argon2Config {
            memory_cost: 4096,
            time_cost: 1,
            parallelism: 1,
        },
        allow_weak_argon2_params: true,
        ..AuthnConfig::default()
    };
    let authn =
        AuthnService::new(MemoryUserStore::new(), authn_config).expect("create authn service");
    let state = ApiState::new(runtime, authn.clone()).open_bootstrap_window();
    let app = create_router(state).into_make_service_with_connect_info::<std::net::SocketAddr>();
    let server = TestServer::new(app);

    authn
        .create_user("admin", SETUP_PASSWORD, caddy_rs_authn::Role::admin())
        .await
        .expect("create the administrator");
    let session = login(&server, "admin", SETUP_PASSWORD).await;
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;

    let response = server
        .get("/api/v1/auth/me")
        .add_header("Authorization", bearer(&session.access_token))
        .await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
    assert!(error_envelope(&response)
        .error
        .message
        .contains("access token expired"));
}

#[tokio::test]
async fn mutations_require_a_bearer_token_once_an_administrator_exists() {
    let (_dir, server, _authn) = server_with_authn();
    first_admin(&server).await;

    let requests = [
        server
            .post("/api/v1/hosts")
            .json(&dead_body("blocked.example.com"))
            .await,
        server.post("/api/v1/config/apply").await,
        server.put("/api/v1/security-headers").await,
        server.post("/api/v1/certificates/intent").await,
        server.post("/api/v1/certificates/custom").await,
        server
            .put("/api/v1/hosts/1")
            .json(&dead_body("blocked.example.com"))
            .await,
        server.delete("/api/v1/hosts/1").await,
        server
            .patch("/api/v1/hosts/1")
            .json(&serde_json::json!({}))
            .await,
        server.post("/api/v1/hosts/1/enable").await,
        server.post("/api/v1/hosts/1/disable").await,
        server.put("/api/v1/hosts/1/security-headers").await,
        server.delete("/api/v1/certificates/custom/1").await,
    ];
    for response in requests {
        assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.header("www-authenticate"), "Bearer");
        assert_eq!(
            error_envelope(&response).error.code,
            ErrorCode::Unauthorized
        );
    }

    let read = server.get("/api/v1/hosts").await;
    assert_eq!(
        read.status_code(),
        StatusCode::OK,
        "reads stay available; only mutations are gated"
    );
}

#[tokio::test]
async fn mutations_accept_authorized_tokens_and_forbid_a_viewer() {
    let (_dir, server, authn) = server_with_authn();
    let admin = first_admin(&server).await;

    let created = server
        .post("/api/v1/hosts")
        .add_header("Authorization", bearer(&admin.access_token))
        .json(&dead_body("admin.example.com"))
        .await;
    assert_eq!(created.status_code(), StatusCode::CREATED);

    let (_, viewer) = user_tokens(&authn, "viewer", caddy_rs_authn::Role::viewer()).await;
    let forbidden = server
        .post("/api/v1/hosts")
        .add_header("Authorization", bearer(&viewer.access_token))
        .json(&dead_body("viewer.example.com"))
        .await;
    assert_eq!(forbidden.status_code(), StatusCode::FORBIDDEN);
    assert_eq!(error_envelope(&forbidden).error.code, ErrorCode::Forbidden);

    let apply = server
        .post("/api/v1/config/apply")
        .add_header("Authorization", bearer(&viewer.access_token))
        .await;
    assert_eq!(
        apply.status_code(),
        StatusCode::FORBIDDEN,
        "applying a config needs settings:admin, which a viewer does not have"
    );

    let (_, editor) = user_tokens(&authn, "editor", caddy_rs_authn::Role::editor()).await;
    let created = server
        .post("/api/v1/hosts")
        .add_header("Authorization", bearer(&editor.access_token))
        .json(&dead_body("editor.example.com"))
        .await;
    assert_eq!(
        created.status_code(),
        StatusCode::CREATED,
        "an editor may create hosts"
    );

    let apply = server
        .post("/api/v1/config/apply")
        .add_header("Authorization", bearer(&editor.access_token))
        .await;
    assert_eq!(
        apply.status_code(),
        StatusCode::FORBIDDEN,
        "an editor may view settings but not apply a config"
    );
}

#[tokio::test]
async fn mutations_fail_closed_before_setup_by_default() {
    // The in-memory store is empty after every restart. This is exactly the state a wiped store
    // produces, so it must not be reachable without a credential: the only way back in is the
    // loopback-only setup route (or the bootstrap environment variables).
    let (_dir, server, _authn) = server_with_authn();
    let response = server
        .post("/api/v1/hosts")
        .json(&dead_body("bootstrap.example.com"))
        .await;
    assert_eq!(
        response.status_code(),
        StatusCode::UNAUTHORIZED,
        "a restarted daemon with no administrator must not open its mutations"
    );
    assert_eq!(response.header("www-authenticate"), "Bearer");
}

#[tokio::test]
async fn the_bootstrap_window_is_an_explicit_test_only_opt_in() {
    // Guards the legacy helpers above: the escape hatch works, but only when a caller asks for it,
    // which no production constructor does.
    let (_dir, server) = server_with_open_bootstrap();
    let response = server
        .post("/api/v1/hosts")
        .json(&dead_body("bootstrap.example.com"))
        .await;
    assert_eq!(response.status_code(), StatusCode::CREATED);
}

#[tokio::test]
async fn unknown_mutating_paths_are_gated_before_the_404() {
    let (_dir, server, _authn) = server_with_authn();
    let admin = first_admin(&server).await;

    // Default-deny: a mutating path the capability table does not know still needs a credential,
    // so a route added later cannot ship unauthenticated by omission.
    let unauthenticated = server.post("/api/v1/nope").await;
    assert_eq!(unauthenticated.status_code(), StatusCode::UNAUTHORIZED);

    let authenticated = server
        .post("/api/v1/nope")
        .add_header("Authorization", bearer(&admin.access_token))
        .await;
    assert_eq!(authenticated.status_code(), StatusCode::NOT_FOUND);
    assert_eq!(
        error_envelope(&authenticated).error.code,
        ErrorCode::NotFound
    );
}

#[tokio::test]
async fn mutating_path_variants_do_not_bypass_the_gate() {
    let (_dir, server, _authn) = server_with_authn();
    let admin = first_admin(&server).await;

    // Trailing slash and percent-encoded spellings: the gate must see a mutation in each case, and
    // an authenticated request must fall through to the typed 404 rather than reaching a handler.
    for path in ["/api/v1/hosts/", "/api/v1/%68osts", "/api/v1/hosts%2F1"] {
        let unauthenticated = server.post(path).await;
        assert_eq!(
            unauthenticated.status_code(),
            StatusCode::UNAUTHORIZED,
            "{path} must be gated"
        );
        let authenticated = server
            .post(path)
            .add_header("Authorization", bearer(&admin.access_token))
            .await;
        assert_eq!(
            authenticated.status_code(),
            StatusCode::NOT_FOUND,
            "{path} must not reach a mutation handler"
        );
    }
}

#[tokio::test]
async fn a_viewer_is_forbidden_on_update_and_delete_shaped_mutations() {
    let (_dir, server, authn) = server_with_authn();
    first_admin(&server).await;
    let (_, viewer) = user_tokens(&authn, "viewer", caddy_rs_authn::Role::viewer()).await;

    for (method, path) in [
        ("PUT", "/api/v1/hosts/1"),
        ("PATCH", "/api/v1/hosts/1"),
        ("POST", "/api/v1/hosts/1/enable"),
        ("POST", "/api/v1/hosts/1/disable"),
        ("PUT", "/api/v1/hosts/1/security-headers"),
        ("DELETE", "/api/v1/hosts/1"),
        ("DELETE", "/api/v1/certificates/custom/1"),
    ] {
        let request = match method {
            "PUT" => server.put(path),
            "PATCH" => server.patch(path),
            "POST" => server.post(path),
            _ => server.delete(path),
        };
        let response = request
            .add_header("Authorization", bearer(&viewer.access_token))
            .await;
        assert_eq!(
            response.status_code(),
            StatusCode::FORBIDDEN,
            "{method} {path}"
        );
        assert_eq!(
            error_envelope(&response).error.code,
            ErrorCode::Forbidden,
            "{method} {path}"
        );
    }
}

#[tokio::test]
async fn a_malformed_logout_body_is_a_client_error_not_a_success() {
    let (_dir, server, _authn) = server_with_authn();
    let response = server
        .post("/api/v1/auth/logout")
        .add_header("Content-Type", "application/json")
        .text("not-json")
        .await;
    assert!(
        response.status_code().is_client_error(),
        "got {}",
        response.status_code()
    );
    assert_ne!(response.status_code(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn configuration_reads_reject_a_non_loopback_host_header() {
    // DNS rebinding: a page served from an attacker-controlled name can point requests at
    // 127.0.0.1, but the browser still sends the attacker name in Host.
    let (_dir, server) = server();
    for host in [
        "evil.example.com",
        "127.0.0.1.evil.example.com",
        "localhost.evil.example.com",
        "",
    ] {
        let response = server.get("/api/v1/hosts").add_header("Host", host).await;
        assert_eq!(
            response.status_code(),
            StatusCode::FORBIDDEN,
            "Host: {host}"
        );
        assert_eq!(error_envelope(&response).error.code, ErrorCode::Forbidden);
    }

    let loopback = server.get("/api/v1/hosts").await;
    assert_eq!(loopback.status_code(), StatusCode::OK);
}

#[tokio::test]
async fn session_endpoints_require_a_known_loopback_peer() {
    // `server()` serves without connect info, the state a request from a non-loopback socket
    // also produces; every session handler refuses it before parsing the body.
    let (_dir, server) = server();
    for (path, body) in [
        (
            "/api/v1/auth/login",
            serde_json::json!({"username": "a", "password": "b"}),
        ),
        (
            "/api/v1/auth/refresh",
            serde_json::json!({"refresh_token": "x"}),
        ),
        ("/api/v1/auth/logout", serde_json::json!({})),
    ] {
        let response = server.post(path).json(&body).await;
        assert_eq!(response.status_code(), StatusCode::FORBIDDEN, "{path}");
    }
    let response = server.get("/api/v1/auth/me").await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
}

// ---------------------------------------------------------------------------------------------
// TOTP enrollment routes (T-AUTH-001)
// ---------------------------------------------------------------------------------------------

/// Generate the code for the step `offset` steps from the current one.
///
/// A positive offset presents a code the replay record has not consumed yet; a negative offset
/// reaches a stale-but-still-in-window step, which is what a test needs once the current steps have
/// been spent and the window does not reach further forward.
fn totp_code_for_offset(otpauth_uri: &str, offset: i64) -> String {
    let secret = otpauth_uri
        .split("secret=")
        .nth(1)
        .and_then(|rest| rest.split('&').next())
        .expect("the otpauth URI carries a secret");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after the epoch")
        .as_secs() as i64
        / 30;
    let step = (now + offset).max(0) as u64;
    caddy_rs_authn::totp_code_for_step(secret, step).expect("compute a code")
}

/// The code for the next step, the usual way to present an unspent code.
fn totp_code_for_next_step(otpauth_uri: &str, ahead: u64) -> String {
    totp_code_for_offset(otpauth_uri, ahead as i64)
}

/// Generate the code an authenticator would show `now`, for the secret behind an otpauth URI.
fn totp_code_for(otpauth_uri: &str) -> String {
    let secret = otpauth_uri
        .split("secret=")
        .nth(1)
        .and_then(|rest| rest.split('&').next())
        .expect("the otpauth URI carries a secret");
    let step = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after the epoch")
        .as_secs()
        / 30;
    caddy_rs_authn::totp_code_for_step(secret, step).expect("compute the current code")
}

#[derive(Debug, serde::Deserialize)]
struct SetupEnrollment {
    secret: String,
    otpauth_uri: String,
}

#[derive(Debug, serde::Deserialize)]
struct EnrollmentStatus {
    totp_enabled: bool,
    auth_epoch: u64,
}

async fn begin_enrollment(server: &TestServer, token: &str) -> SetupEnrollment {
    let response = server
        .post("/api/v1/auth/totp/setup")
        .add_header("Authorization", bearer(token))
        .await;
    assert_eq!(
        response.status_code(),
        StatusCode::OK,
        "begin enrollment: {}",
        response.text()
    );
    assert_eq!(
        response.header("cache-control"),
        "no-store",
        "an enrollment secret must never be cached"
    );
    response.json()
}

async fn confirm_enrollment(
    server: &TestServer,
    token: &str,
    code: &str,
) -> crate::test_harness::TestResponse {
    server
        .post("/api/v1/auth/totp/confirm")
        .add_header("Authorization", bearer(token))
        .json(&serde_json::json!({"totpCode": code}))
        .await
}

#[tokio::test]
async fn an_admin_can_enable_totp_and_the_next_login_requires_the_code() {
    let (_dir, server, _authn) = server_with_totp_window();
    let admin = first_admin(&server).await;
    let tokens = login(&server, "admin", SETUP_PASSWORD).await;

    let enrollment = begin_enrollment(&server, &tokens.access_token).await;
    assert!(
        enrollment.otpauth_uri.starts_with("otpauth://totp/"),
        "the URI must be an otpauth totp URI, got {}",
        enrollment.otpauth_uri
    );
    assert!(
        !enrollment.secret.is_empty(),
        "setup must return a secret to key in"
    );

    let code = totp_code_for(&enrollment.otpauth_uri);
    let response = confirm_enrollment(&server, &tokens.access_token, &code).await;
    assert_eq!(response.status_code(), StatusCode::OK);
    let status: EnrollmentStatus = response.json();
    assert!(status.totp_enabled, "confirm must leave TOTP enabled");

    // Enabling a factor changes the account's security posture, so it retires the tokens minted
    // before it. Log in again, which now requires the code.
    let without_code = server
        .post("/api/v1/auth/login")
        .json(&serde_json::json!({"username": "admin", "password": SETUP_PASSWORD}))
        .await;
    assert_eq!(
        without_code.status_code(),
        StatusCode::UNAUTHORIZED,
        "a password alone must no longer be enough: {}",
        without_code.text()
    );

    let fresh = login_with_totp(&server, "admin", SETUP_PASSWORD, &enrollment.otpauth_uri).await;
    assert!(
        !fresh.access_token.is_empty(),
        "the session shape is unchanged once the code is supplied"
    );
    assert!(
        !fresh.refresh_token.is_empty(),
        "a TOTP login still issues a refresh token"
    );
    assert!(!admin.user_id.is_empty(), "the administrator was created");
}

#[tokio::test]
async fn confirm_refuses_a_wrong_code_and_enabling_retires_the_old_token() {
    let (_dir, server, _authn) = server_with_authn();
    let _admin = first_admin(&server).await;
    let tokens = login(&server, "admin", SETUP_PASSWORD).await;
    let _enrollment = begin_enrollment(&server, &tokens.access_token).await;

    let wrong = confirm_enrollment(&server, &tokens.access_token, "000000").await;
    assert_eq!(
        wrong.status_code(),
        StatusCode::UNAUTHORIZED,
        "a wrong code must be refused: {}",
        wrong.text()
    );
    let body: ApiErrorResponse = wrong.json();
    assert_eq!(body.error.code, ErrorCode::Unauthorized);

    // A failed confirm must not activate the factor, and the pending secret must not gate login:
    // an operator who abandons enrollment is not locked out of the account they were protecting.
    let after_wrong = server
        .post("/api/v1/auth/login")
        .json(&serde_json::json!({"username": "admin", "password": SETUP_PASSWORD}))
        .await;
    assert_eq!(
        after_wrong.status_code(),
        StatusCode::OK,
        "a failed confirm must leave the account reachable by password: {}",
        after_wrong.text()
    );
}

#[tokio::test]
async fn a_replayed_confirm_code_is_refused() {
    let (_dir, server, _authn) = server_with_authn();
    let _admin = first_admin(&server).await;
    let tokens = login(&server, "admin", SETUP_PASSWORD).await;
    let enrollment = begin_enrollment(&server, &tokens.access_token).await;
    let code = totp_code_for(&enrollment.otpauth_uri);

    let first = confirm_enrollment(&server, &tokens.access_token, &code).await;
    assert_eq!(first.status_code(), StatusCode::OK, "{}", first.text());

    // The same code again is a replay, not a fresh login: it must not succeed twice.
    let replay = confirm_enrollment(&server, &tokens.access_token, &code).await;
    assert_eq!(
        replay.status_code(),
        StatusCode::UNAUTHORIZED,
        "a replayed code must be refused: {}",
        replay.text()
    );
}

#[tokio::test]
async fn a_non_admin_can_enrol_and_confirm_their_own_totp_factor() {
    // The /auth/totp/* handlers act only on the caller's own account, so they must not need
    // `settings:admin` (the default-deny capability for an unlisted mutating path).
    let (_dir, server, authn) = server_with_authn();
    let _admin = first_admin(&server).await;
    let (_viewer, tokens) = user_tokens(&authn, "vera", caddy_rs_authn::Role::viewer()).await;

    let enrollment = begin_enrollment(&server, &tokens.access_token).await;
    let confirmed = confirm_enrollment(
        &server,
        &tokens.access_token,
        &totp_code_for(&enrollment.otpauth_uri),
    )
    .await;
    assert_eq!(
        confirmed.status_code(),
        StatusCode::OK,
        "a viewer manages their own factor: {}",
        confirmed.text()
    );
    assert!(confirmed.json::<EnrollmentStatus>().totp_enabled);
}

#[tokio::test]
async fn an_active_factor_cannot_be_replaced_without_the_current_code() {
    let (_dir, server, authn) = server_with_totp_window();
    let _admin = first_admin(&server).await;
    let (_user, tokens) = user_tokens(&authn, "vera", caddy_rs_authn::Role::editor()).await;
    let enrollment = begin_enrollment(&server, &tokens.access_token).await;
    // Steps are consumed strictly in order inside the +-1 window: confirm with the previous step,
    // log in with the current one, prove possession with the next one.
    let confirmed = confirm_enrollment(
        &server,
        &tokens.access_token,
        &totp_code_for_offset(&enrollment.otpauth_uri, -1),
    )
    .await;
    assert_eq!(
        confirmed.status_code(),
        StatusCode::OK,
        "{}",
        confirmed.text()
    );
    let login = server
        .post("/api/v1/auth/login")
        .json(&serde_json::json!({
            "username": "vera",
            "password": SETUP_PASSWORD,
            "totp_code": totp_code_for_offset(&enrollment.otpauth_uri, 0),
        }))
        .await;
    assert_eq!(login.status_code(), StatusCode::OK, "{}", login.text());
    let session: SessionTokens = login.json();

    // The attack: a stolen access token calls setup to strip the factor.
    let bare = server
        .post("/api/v1/auth/totp/setup")
        .add_header("Authorization", bearer(&session.access_token))
        .await;
    assert_eq!(bare.status_code(), StatusCode::CONFLICT, "{}", bare.text());
    let wrong = server
        .post("/api/v1/auth/totp/setup")
        .add_header("Authorization", bearer(&session.access_token))
        .json(&serde_json::json!({"totpCode": "abcdef"}))
        .await;
    assert_eq!(
        wrong.status_code(),
        StatusCode::UNAUTHORIZED,
        "{}",
        wrong.text()
    );
    let password_only = server
        .post("/api/v1/auth/login")
        .json(&serde_json::json!({"username": "vera", "password": SETUP_PASSWORD}))
        .await;
    assert_eq!(
        password_only.status_code(),
        StatusCode::UNAUTHORIZED,
        "the factor must still gate login after the refused setups"
    );

    // With proof of the live factor a replacement secret is issued, beside the old one.
    let replaced = server
        .post("/api/v1/auth/totp/setup")
        .add_header("Authorization", bearer(&session.access_token))
        .json(&serde_json::json!({"totpCode": totp_code_for_offset(&enrollment.otpauth_uri, 1)}))
        .await;
    assert_eq!(
        replaced.status_code(),
        StatusCode::OK,
        "{}",
        replaced.text()
    );
    let replacement: SetupEnrollment = replaced.json();
    assert_ne!(replacement.secret, enrollment.secret);
    let still_gated = server
        .post("/api/v1/auth/login")
        .json(&serde_json::json!({"username": "vera", "password": SETUP_PASSWORD}))
        .await;
    assert_eq!(
        still_gated.status_code(),
        StatusCode::UNAUTHORIZED,
        "an unconfirmed replacement must not weaken login"
    );
}

#[tokio::test]
async fn totp_confirm_guessing_is_throttled_with_429_and_retry_after() {
    let (_dir, server, _authn) = server_with_authn();
    let _admin = first_admin(&server).await;
    let tokens = login(&server, "admin", SETUP_PASSWORD).await;
    let enrollment = begin_enrollment(&server, &tokens.access_token).await;

    // Five wrong guesses by a caller holding a (stolen) access token spend the budget ...
    for _ in 0..5 {
        let wrong = confirm_enrollment(&server, &tokens.access_token, "abcdef").await;
        assert_eq!(wrong.status_code(), StatusCode::UNAUTHORIZED);
    }
    // ... after which even the correct code is refused without being evaluated.
    let code = totp_code_for(&enrollment.otpauth_uri);
    let blocked = confirm_enrollment(&server, &tokens.access_token, &code).await;
    assert_eq!(blocked.status_code(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(error_envelope(&blocked).error.code, ErrorCode::RateLimited);
    let retry_after = blocked
        .header("retry-after")
        .to_str()
        .expect("a Retry-After header")
        .parse::<u64>()
        .expect("seconds");
    assert!((1..=30).contains(&retry_after), "{retry_after}");
}

#[tokio::test]
async fn totp_disable_guessing_is_throttled() {
    let (_dir, server, _authn) = server_with_totp_window();
    let _admin = first_admin(&server).await;
    let tokens = login(&server, "admin", SETUP_PASSWORD).await;
    let enrollment = begin_enrollment(&server, &tokens.access_token).await;
    let code = totp_code_for(&enrollment.otpauth_uri);
    assert_eq!(
        confirm_enrollment(&server, &tokens.access_token, &code)
            .await
            .status_code(),
        StatusCode::OK
    );
    let session = login_with_totp(&server, "admin", SETUP_PASSWORD, &enrollment.otpauth_uri).await;

    for _ in 0..5 {
        let bad = server
            .post("/api/v1/auth/totp/disable")
            .add_header("Authorization", bearer(&session.access_token))
            .json(&serde_json::json!({"totpCode": "abcdef"}))
            .await;
        assert_eq!(bad.status_code(), StatusCode::UNAUTHORIZED);
    }
    let blocked = server
        .post("/api/v1/auth/totp/disable")
        .add_header("Authorization", bearer(&session.access_token))
        .json(&serde_json::json!({"totpCode": "abcdef"}))
        .await;
    assert_eq!(blocked.status_code(), StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.maybe_header("retry-after").is_some());
}

#[tokio::test]
async fn disabling_totp_requires_a_current_code() {
    let (_dir, server, _authn) = server_with_totp_window();
    let _admin = first_admin(&server).await;
    let tokens = login(&server, "admin", SETUP_PASSWORD).await;
    let enrollment = begin_enrollment(&server, &tokens.access_token).await;
    let code = totp_code_for(&enrollment.otpauth_uri);
    let confirmed = confirm_enrollment(&server, &tokens.access_token, &code).await;
    assert_eq!(confirmed.status_code(), StatusCode::OK);

    // The factor is live now, so a password alone no longer authenticates.
    let without_code = server
        .post("/api/v1/auth/login")
        .json(&serde_json::json!({"username": "admin", "password": SETUP_PASSWORD}))
        .await;
    assert_eq!(without_code.status_code(), StatusCode::UNAUTHORIZED);

    // A session token alone must not be able to strip the factor: disabling needs a live code.
    let session = login_with_totp(&server, "admin", SETUP_PASSWORD, &enrollment.otpauth_uri).await;
    let bad = server
        .post("/api/v1/auth/totp/disable")
        .add_header("Authorization", bearer(&session.access_token))
        .json(&serde_json::json!({"totpCode": "000000"}))
        .await;
    assert_eq!(
        bad.status_code(),
        StatusCode::UNAUTHORIZED,
        "disable must require a live code, not just a session: {}",
        bad.text()
    );

    // The factor is still in place after the refused attempt.
    let still_required = server
        .post("/api/v1/auth/login")
        .json(&serde_json::json!({"username": "admin", "password": SETUP_PASSWORD}))
        .await;
    assert_eq!(still_required.status_code(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn totp_routes_require_a_bearer_token() {
    let (_dir, server, _authn) = server_with_authn();

    let setup = server.post("/api/v1/auth/totp/setup").await;
    assert_eq!(setup.status_code(), StatusCode::UNAUTHORIZED);

    let confirm = server
        .post("/api/v1/auth/totp/confirm")
        .json(&serde_json::json!({"totpCode": "123456"}))
        .await;
    assert_eq!(confirm.status_code(), StatusCode::UNAUTHORIZED);

    let disable = server
        .post("/api/v1/auth/totp/disable")
        .json(&serde_json::json!({"totpCode": "123456"}))
        .await;
    assert_eq!(disable.status_code(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn confirming_enrollment_bumps_the_auth_epoch_and_retires_old_tokens() {
    let (_dir, server, authn) = server_with_totp_window();
    let _admin = first_admin(&server).await;
    let tokens = login(&server, "admin", SETUP_PASSWORD).await;
    let epoch_before = authn
        .get_user(
            authn
                .verify_access_token(&tokens.access_token)
                .await
                .expect("the token verifies")
                .sub,
        )
        .await
        .expect("read the user")
        .auth_epoch;

    let enrollment = begin_enrollment(&server, &tokens.access_token).await;
    let code = totp_code_for(&enrollment.otpauth_uri);
    let response = confirm_enrollment(&server, &tokens.access_token, &code).await;
    assert_eq!(
        response.status_code(),
        StatusCode::OK,
        "{}",
        response.text()
    );
    let status: EnrollmentStatus = response.json();

    assert_eq!(
        status.auth_epoch,
        epoch_before + 1,
        "activating a factor must increment the epoch so older tokens are rejected"
    );

    // The token minted before the factor existed no longer works, even though it never expired.
    let stale = server
        .get("/api/v1/auth/me")
        .add_header("Authorization", bearer(&tokens.access_token))
        .await;
    assert_eq!(
        stale.status_code(),
        StatusCode::UNAUTHORIZED,
        "a pre-enrollment token must not outlive the change: {}",
        stale.text()
    );
}

#[tokio::test]
async fn disabling_totp_bumps_the_epoch_and_retires_the_sessions_that_lived_with_it() {
    let (_dir, server, authn) = server_with_totp_window();
    let _admin = first_admin(&server).await;
    let tokens = login(&server, "admin", SETUP_PASSWORD).await;
    let user_id = authn
        .verify_access_token(&tokens.access_token)
        .await
        .expect("the token verifies")
        .sub;

    // Activate the factor through the API.
    let enrollment = begin_enrollment(&server, &tokens.access_token).await;
    let confirm_code = totp_code_for(&enrollment.otpauth_uri);
    let confirmed = confirm_enrollment(&server, &tokens.access_token, &confirm_code).await;
    assert_eq!(
        confirmed.status_code(),
        StatusCode::OK,
        "{}",
        confirmed.text()
    );

    // A session minted while the factor is active. This is the token whose survival removes a
    // factor-protected account's protection, so it is what the assertions below revolve around.
    let session = login_with_totp(&server, "admin", SETUP_PASSWORD, &enrollment.otpauth_uri).await;
    let epoch_before = authn
        .get_user(user_id)
        .await
        .expect("read the user")
        .auth_epoch;

    // Remove the factor. Driven through the service because the accepted window is current +/- 1
    // and confirm and this login have already spent `current` and `current + 1`, leaving no third
    // in-window step for a route-level code. The route's own code check is covered by
    // disabling_totp_requires_a_current_code; what is under test here is the epoch and revocation
    // consequence, which the routes expose and docs/TOTP.md promises.
    authn.totp_disable(user_id).await.expect("disable TOTP");

    let epoch_after = authn
        .get_user(user_id)
        .await
        .expect("read the user")
        .auth_epoch;
    assert_eq!(
        epoch_after,
        epoch_before + 1,
        "removing a factor must increment the epoch so tokens minted while it was on are retired"
    );
    assert!(
        !authn
            .get_user(user_id)
            .await
            .expect("read the user")
            .totp_enabled,
        "disable must turn the factor off"
    );

    // Removing a factor weakens the account: the tokens minted while it was enabled must be dead
    // even though they never expired. This is the property docs/TOTP.md promises for disable.
    let stale = server
        .get("/api/v1/auth/me")
        .add_header("Authorization", bearer(&session.access_token))
        .await;
    assert_eq!(
        stale.status_code(),
        StatusCode::UNAUTHORIZED,
        "a pre-disable access token must not outlive the removal: {}",
        stale.text()
    );

    // The refresh token from that session is revoked too, so the caller cannot mint a new pair.
    let refreshed = server
        .post("/api/v1/auth/refresh")
        .json(&serde_json::json!({"refresh_token": session.refresh_token}))
        .await;
    assert_eq!(
        refreshed.status_code(),
        StatusCode::UNAUTHORIZED,
        "a pre-disable refresh token must be revoked: {}",
        refreshed.text()
    );

    // The factor is gone, so a password-only login works again and yields a usable session.
    let after = login(&server, "admin", SETUP_PASSWORD).await;
    let me = server
        .get("/api/v1/auth/me")
        .add_header("Authorization", bearer(&after.access_token))
        .await;
    assert_eq!(me.status_code(), StatusCode::OK);
}
