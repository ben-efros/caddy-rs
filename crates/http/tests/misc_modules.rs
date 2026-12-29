//! Port of misc caddyhttp module tests (T-COMPAT-083).
//!
//! Ports uncovered unit/module tests from Caddy v2.11.9
//! (`external/caddy/modules/caddyhttp/`) into Rust integration tests.
//!
//! Module map (oracle fn names -> Rust test names):
//!   M1 requestbody/requestbody_test.go (4): SetKeepsUnknownPlaceholders,
//!      SetStillReplacesKnownPlaceholders, SetHeaderPlaceholders, MaxSize.
//!   M2 errors_randstring_test.go (2): RandString_NotSameCaseExcludedChars,
//!      RandString_SameCaseExcludedChars — IGNORED: no crate API.
//!   M3 push/link_test.go (1): ParseLinkHeader — IGNORED: no crate API.
//!   M4 caddyauth/basicauth_test.go (6): provision username placeholder
//!      policy + hash-cache fns, ported through the `basic_auth` handler.
//!   M5 encode/encode_test.go (7): IsSSE, PreferOrder, Validate, and the
//!      ServeHTTP* fns.
//!   M6 encode/sse_test.go (6): SSE/Incremental header-flush semantics.
//!   M7 caddyauth/caddyauth_test.go (5): authentication candidate/user
//!      placeholder policy.
//!
//! Deferred (T-COMPAT-083):
//!   - metrics (metrics_test.go, 9 fns) — OTLP/metrics receiver infra, deferred.
//!   - encode_conformance (encode/encode_conformance_test.go, 6 fns) — contract/harness
//!     corpus; partially covered by existing crates/http/tests/encode.rs; deferred.
//!   - command (caddyauth/command_test.go, 1 fn TestHashPasswordFromStdin) —
//!     subprocess/stdin harness; deferred.
//!   - map (map/map_test.go, 3 fns Validate/Provision/Handler) — config-validation unit
//!     tests; existing crates/http/tests/map.rs covers map e2e; deferred.
//!   - caddyauth buffered-writer + provider-stack (caddyauth_test.go :280/:305/:358/:387/
//!     :444/:468) — complex writer buffering; deferred.

use base64::Engine as _;
use bytes::Bytes;
use caddy_rs_http::{Handler, Outcome, Request, Response, Router, RouterBuilder};
use http::{header, Method, StatusCode};
use serde_json::{json, Value};

/// bcrypt (cost 4) hash of "correct horse" — the oracle's `testBasicAuthHash`.
const BASIC_AUTH_HASH: &str = "$2a$04$XziKIb5ayw0suaNwlK.1vOqOj9gEveGnkq.anOrdVrnkN5z1bA2A.";

fn basic_auth(username: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"))
    )
}

fn build_router(routes: &Value) -> Router {
    RouterBuilder::new()
        .build(routes.as_array().expect("routes array"))
        .expect("routes build")
}

fn build_router_result(routes: Value) -> Result<Router, String> {
    RouterBuilder::new()
        .build(routes.as_array().expect("routes array"))
        .map_err(|e| format!("{e:?}"))
}

fn serve(
    router: &Router,
    request: Request,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = caddy_rs_http::Response> + Send + '_>> {
    Box::pin(async move {
        match router.handle_outcome(request).await.expect("serves") {
            Outcome::Respond(response) => response,
            Outcome::Continue(_) => panic!("router returned Continue"),
        }
    })
}

fn post_request(path: &str) -> Request {
    Request::new(Method::POST, path.parse().unwrap())
}

fn body_of(response: &Response) -> String {
    String::from_utf8_lossy(&response.body).into_owned()
}

// ============================ M1: requestbody ============================
//
// Oracle: requestbody/requestbody_test.go (v2.11.9): SetKeepsUnknownPlaceholders,
// SetStillReplacesKnownPlaceholders, SetHeaderPlaceholders, MaxSize.
// Ported against `RequestBodyHandler` (caddy_rs_http::handlers), mirroring the
// crate's own unit-test pattern: `handle()` always Continues; max_size is recorded
// as a body limit the router enforces lazily (413) before a body-consuming handler.

fn request_body_handler(config: Value) -> caddy_rs_http::handlers::RequestBodyHandler {
    caddy_rs_http::handlers::RequestBodyHandler::from_json(&config, "handle[0]")
        .expect("request_body config builds")
}

async fn handled_body(
    handler: &caddy_rs_http::handlers::RequestBodyHandler,
    request: Request,
) -> Request {
    let Outcome::Continue(request) = handler.handle(request).await.expect("continues") else {
        panic!("request_body always continues");
    };
    request
}

/// TestRequestBodySetKeepsUnknownPlaceholders: user-supplied JSON braces the replacer
/// does not recognize must survive expansion instead of being blanked.
#[tokio::test]
async fn test_request_body_set_keeps_unknown_placeholders() {
    const JSON_BODY: &str = r#"{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}"#;
    let handler = request_body_handler(json!({"handler": "request_body", "set": JSON_BODY}));
    let request = handled_body(&handler, post_request("/upload")).await;
    assert_eq!(request.body, Bytes::from_static(JSON_BODY.as_bytes()));
}

/// TestRequestBodySetStillReplacesKnownPlaceholders: keeping unknown braces intact
/// must not stop real placeholders from being replaced. The oracle uses a custom
/// replacer value; the crate exposes the same policy through request-header
/// placeholders, so the known placeholder is a header here (adaptation noted).
#[tokio::test]
async fn test_request_body_set_still_replaces_known_placeholders() {
    let handler = request_body_handler(json!({
        "handler": "request_body",
        "set": r#"{"token":"{http.request.header.X-Api-Key}"}"#
    }));
    let mut request = post_request("/upload");
    request.headers.insert(
        "x-api-key".parse::<http::HeaderName>().unwrap(),
        "s3cret".parse::<http::HeaderValue>().unwrap(),
    );
    let request = handled_body(&handler, request).await;
    assert_eq!(request.body, Bytes::from_static(br#"{"token":"s3cret"}"#));
    assert_eq!(
        request.headers[http::header::CONTENT_LENGTH],
        "18".parse::<http::HeaderValue>().unwrap()
    );
}

/// TestRequestBodySetHeaderPlaceholders: an absent header placeholder resolves to the
/// empty string under ReplaceKnown; a present one expands to the header value.
#[tokio::test]
async fn test_request_body_set_header_placeholders() {
    // Absent header resolves to empty string.
    let handler = request_body_handler(json!({
        "handler": "request_body",
        "set": r#"{"api_key":"{http.request.header.X-Api-Key}"}"#
    }));
    let request = handled_body(&handler, post_request("/upload")).await;
    assert_eq!(request.body, Bytes::from_static(br#"{"api_key":""}"#));

    // Present header resolves to its value.
    let mut request = post_request("/upload");
    request.headers.insert(
        "x-api-key".parse::<http::HeaderName>().unwrap(),
        "secret-token".parse::<http::HeaderValue>().unwrap(),
    );
    let request = handled_body(&handler, request).await;
    assert_eq!(
        request.body,
        Bytes::from_static(br#"{"api_key":"secret-token"}"#)
    );
}

/// TestRequestBodyMaxSize: a limit is recorded on the request; streamed bodies over
/// the limit fail lazily on read with a TooLarge error carrying the limit (Caddy's
/// 413 / *http.MaxBytesError semantics), bodies within it pass through.
#[tokio::test]
async fn test_request_body_max_size() {
    const MAX_SIZE: u64 = 8;
    let handler = request_body_handler(json!({"handler": "request_body", "max_size": MAX_SIZE}));

    // Declared length over the limit: the limit is recorded and the buffered body is
    // left untouched; the router turns it into a 413 just before dispatching to a
    // body-consuming handler (Caddy's lazy MaxBytesReader).
    let mut request = post_request("/upload");
    request.body = Bytes::from_static(b"0123456789");
    let request = handled_body(&handler, request).await;
    assert_eq!(request.body_limit(), Some(MAX_SIZE));
    assert_eq!(request.body, Bytes::from_static(b"0123456789"));

    // Declared length within the limit: unchanged, limit recorded.
    let mut request = post_request("/upload");
    request.body = Bytes::from_static(b"01234567");
    let request = handled_body(&handler, request).await;
    assert_eq!(request.body_limit(), Some(MAX_SIZE));
    assert_eq!(request.body, Bytes::from_static(b"01234567"));

    // Unknown length over the limit (chunked => streaming): fails on read.
    let (sender, receiver) =
        tokio::sync::mpsc::channel::<std::result::Result<Bytes, caddy_rs_http::body::BodyError>>(4);
    sender
        .send(Ok(Bytes::from_static(b"01234567")))
        .await
        .unwrap();
    sender.send(Ok(Bytes::from_static(b"89"))).await.unwrap();
    drop(sender);
    let request = post_request("/upload").with_streaming_body(
        caddy_rs_http::RequestBody::streaming(caddy_rs_http::StreamingBody::from_chunks(receiver)),
    );
    let mut request = handled_body(&handler, request).await;
    let error = request
        .take_body()
        .collect(None)
        .await
        .expect_err("reading past max_size must fail");
    assert!(
        matches!(error, caddy_rs_http::body::BodyError::TooLarge { limit } if limit == MAX_SIZE),
        "{error:?}"
    );

    // Unknown length within the limit: delivered unchanged.
    let (sender, receiver) =
        tokio::sync::mpsc::channel::<std::result::Result<Bytes, caddy_rs_http::body::BodyError>>(4);
    sender
        .send(Ok(Bytes::from_static(b"01234567")))
        .await
        .unwrap();
    drop(sender);
    let request = post_request("/upload").with_streaming_body(
        caddy_rs_http::RequestBody::streaming(caddy_rs_http::StreamingBody::from_chunks(receiver)),
    );
    let mut request = handled_body(&handler, request).await;
    let body = request
        .take_body()
        .collect(None)
        .await
        .expect("within limit");
    assert_eq!(body, Bytes::from_static(b"01234567"));
}

// ========================= M2: errors_randstring =========================
//
// Oracle: errors_randstring_test.go: RandString_NotSameCaseExcludedChars (:25),
// RandString_SameCaseExcludedChars (:53). Both ignored: caddy-rs has no
// `randString`/errors module yet (grep of crates/http/src finds no rand-string
// fn outside acme_server), so there is no crate API to call. The oracle tables
// are kept here so the port is mechanical once the crate grows the fn:
//   - randString(5000, sameCase=false): dictionary of 55 chars must not emit
//     'l', 'I', 'O', 'S', '0', '1'.
//   - randString(5000, sameCase=true): dictionary of 32 chars must be all-lowercase
//     and must not emit 'l', 'o', '0', '1'.

#[tokio::test]
#[ignore = "T-COMPAT-083: no crate API for caddyhttp.randString (no errors module); port blocked on crate API — oracle TestRandString_NotSameCaseExcludedChars"]
async fn test_rand_string_not_same_case_excluded_chars() {
    // let s = rand_string(5000, false);
    // for c in ['l', 'I', 'O', 'S', '0', '1'] { assert!(!s.contains(c)); }
    unreachable!("ignored until caddy-rs grows randString");
}

#[tokio::test]
#[ignore = "T-COMPAT-083: no crate API for caddyhttp.randString (no errors module); port blocked on crate API — oracle TestRandString_SameCaseExcludedChars"]
async fn test_rand_string_same_case_excluded_chars() {
    // let s = rand_string(5000, true);
    // assert!(s == s.to_lowercase());
    // for c in ['l', 'o', '0', '1'] { assert!(!s.contains(c)); }
    unreachable!("ignored until caddy-rs grows randString");
}

// ============================= M3: push/link =============================
//
// Oracle: push/link_test.go:21 TestParseLinkHeader. Ignored: the crate has no
// `push` module and no Link-header parser (grep of crates/http/src finds none),
// so there is no crate API to call. Oracle cases kept for the mechanical port:
//   "</resource>; as=script"      -> {uri: "/resource", params: {as: script}}
//   "</resource>"                 -> {uri: "/resource", params: {}}
//   "</resource>; nopush"         -> {uri: "/resource", params: {nopush: nopush}}
//   "</resource>;nopush;rel=next" -> {uri: "/resource", params: {nopush, rel: next}}
//   two comma-separated resources parse independently
//   "malformed" / "<malformed" / "," / ";" -> no resources
//   "</resource> ; "              -> {uri: "/resource", params: {}}

#[tokio::test]
#[ignore = "T-COMPAT-083: no crate API for push parseLinkHeader (no push module in crate); port blocked on crate API — oracle TestParseLinkHeader"]
async fn test_parse_link_header() {
    unreachable!("ignored until caddy-rs grows the push Link-header parser");
}

// ========================= M4: caddyauth basicauth ========================
//
// Oracle: caddyauth/basicauth_test.go: provision username-placeholder policy
// (:31/:61/:86/:103) and hash-cache fns (:159/:176). Ported through the
// `basic_auth` handler + router: on success the handler sets `http.auth.user.id`
// (exposed as `{http.auth.user.id}`) and continues; on failure it responds 401.
// A `static_response` echoing `{http.auth.user.id}` observes the authenticated
// username exactly as the oracle's `user.ID` assertion does.

fn basic_auth_routes(accounts: Value) -> Value {
    json!([{
        "handle": [
            {"handler": "basic_auth", "accounts": accounts},
            {"handler": "static_response", "body": "{http.auth.user.id}"}
        ]
    }])
}

fn get_request_with_basic_auth(user: &str, password: &str) -> Request {
    let mut request = Request::new(Method::GET, "/".parse().unwrap());
    request.headers.insert(
        header::AUTHORIZATION,
        header::HeaderValue::from_str(&basic_auth(user, password)).unwrap(),
    );
    request
}

/// TestBasicAuthProvisionKeepsUnknownPlaceholdersInUsername: an unrecognized
/// placeholder in the username survives provisioning and authenticates as configured.
#[tokio::test]
async fn test_basic_auth_provision_keeps_unknown_placeholders_in_username() {
    let router = build_router(&basic_auth_routes(json!([
        {"username": "alice-{not-a-placeholder}", "password": BASIC_AUTH_HASH}
    ])));
    let response = serve(
        &router,
        get_request_with_basic_auth("alice-{not-a-placeholder}", "correct horse"),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(body_of(&response), "alice-{not-a-placeholder}");
}

/// TestBasicAuthProvisionExpandsKnownPlaceholdersInUsername: a known placeholder
/// ({env.*}) expands at provision time; the expanded username authenticates.
#[tokio::test]
async fn test_basic_auth_provision_expands_known_placeholders_in_username() {
    std::env::set_var("CADDYTEST_BASICAUTH_USER", "bob");
    let router = build_router(&basic_auth_routes(json!([
        {"username": "{env.CADDYTEST_BASICAUTH_USER}", "password": BASIC_AUTH_HASH}
    ])));
    let response = serve(&router, get_request_with_basic_auth("bob", "correct horse")).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(body_of(&response), "bob");
}

/// TestBasicAuthProvisionRejectsBracedPasswordInsteadOfRewritingIt: a password
/// field carries a hash (MCF or base64), neither of which can contain braces, so
/// a braced value is a mistake and must be rejected, not quietly rewritten.
#[tokio::test]
async fn test_basic_auth_provision_rejects_braced_password_instead_of_rewriting_it() {
    let error = match build_router_result(basic_auth_routes(json!([
        {"username": "alice", "password": "ab{cd}ef"}
    ]))) {
        Ok(_) => panic!("braced password must be rejected at provision time"),
        Err(error) => error,
    };
    assert!(
        error.contains("password") || error.contains("braces") || error.contains("hash"),
        "{error}"
    );
}

/// TestBasicAuthProvisionRejectsUsernamesThatCollideAfterExpansion.
#[tokio::test]
async fn test_basic_auth_provision_rejects_usernames_that_collide_after_expansion() {
    std::env::set_var("CADDYTEST_BASICAUTH_X", "carol");
    std::env::set_var("CADDYTEST_BASICAUTH_Y", "carol");
    std::env::set_var("CADDYTEST_BASICAUTH_Z", "dave");

    let cases: [(&str, &str, bool); 5] = [
        ("carol", "carol", true),
        (
            "{env.CADDYTEST_BASICAUTH_X}",
            "{env.CADDYTEST_BASICAUTH_Y}",
            true,
        ),
        ("carol", "{env.CADDYTEST_BASICAUTH_Y}", true),
        (
            "{env.CADDYTEST_BASICAUTH_X}",
            "{env.CADDYTEST_BASICAUTH_X}",
            true,
        ),
        (
            "{env.CADDYTEST_BASICAUTH_X}",
            "{env.CADDYTEST_BASICAUTH_Z}",
            false,
        ),
    ];
    for (first, second, want_err) in cases {
        let result = build_router_result(basic_auth_routes(json!([
            {"username": first, "password": BASIC_AUTH_HASH},
            {"username": second, "password": BASIC_AUTH_HASH}
        ])));
        if want_err {
            assert!(
                result.is_err(),
                "{first} + {second}: expected a duplicate username error"
            );
        } else {
            assert!(result.is_ok(), "{first} + {second}: unexpected error");
        }
    }
}

/// TestBasicAuthHashCacheDoesNotModifyStoredHash: ignored — the oracle inspects
/// the private `Account.password` backing buffer while building the cache key;
/// caddy-rs exposes no account-level accessor. The crate's HashCache is keyed by
/// a secret-keyed MAC over the stored hash instead.
#[tokio::test]
#[ignore = "T-COMPAT-083: oracle inspects the private Account.password buffer; no crate API exposes stored hashes — port blocked on crate API"]
async fn test_basic_auth_hash_cache_does_not_modify_stored_hash() {
    unreachable!("ignored until the crate exposes stored-hash inspection");
}

/// TestBasicAuthHashCacheConcurrentRequests: 64 concurrent authentications over a
/// cached basic_auth handler; every result must agree (bcrypt cost 4 keeps it fast).
#[tokio::test]
async fn test_basic_auth_hash_cache_concurrent_requests() {
    let router = build_router(&basic_auth_routes(json!([
        {"username": "alice", "password": BASIC_AUTH_HASH}
    ])));
    let passwords = ["correct horse", "aaa", "bbb", "ccc"];
    let mut tasks = Vec::new();
    let router = std::sync::Arc::new(router);
    for i in 0..64 {
        let router = std::sync::Arc::clone(&router);
        let password = passwords[i % passwords.len()];
        tasks.push(tokio::spawn(async move {
            let response = serve(&router, get_request_with_basic_auth("alice", password)).await;
            (password, response.status)
        }));
    }
    for task in tasks {
        let (password, status) = task.await.expect("task joins");
        let want = if password == "correct horse" {
            StatusCode::OK
        } else {
            StatusCode::UNAUTHORIZED
        };
        assert_eq!(
            status, want,
            "password {password:?}: status {status}, want {want}"
        );
    }
}

// ========================== M5: encode unit fns ==========================
//
// Oracle: encode/encode_test.go (v2.11.9): IsSSE (:87), PreferOrder/AcceptedEncodings
// (:109), Validate (:217), ServeHTTPResponseNoTransform (:344),
// ServeHTTPDefaultEncodingPreference (:398), AcceptedEncodingsMultipleFieldLines
// (:463), ServeHTTPMultipleAcceptEncodingLines (:485).
//
// `isSSE` and `AcceptedEncodings` are private to the oracle's encode package and
// the crate exposes no equivalent (grep of crates/http/src/encode.rs finds only
// `EncodeHandler::from_json`), so those three table fns are ignored with their
// tables kept; `Validate` and the three ServeHTTP fns port through the handler.

fn encode_routes(encodings: Value, extra: Value) -> Value {
    let mut encode = json!({"handler": "encode", "encodings": encodings, "minimum_length": 1});
    if let Some(object) = extra.as_object() {
        for (key, value) in object {
            encode[key.clone()] = value.clone();
        }
    }
    json!([{
        "handle": [
            encode,
            {"handler": "static_response", "body": "hello world this is long enough",
             "headers": {"Content-Type": ["text/plain"]}}
        ]
    }])
}

fn get_request(accept_encoding: Option<&str>) -> Request {
    let mut request = Request::new(Method::GET, "/".parse().unwrap());
    if let Some(value) = accept_encoding {
        request
            .headers
            .insert(header::ACCEPT_ENCODING, value.parse().unwrap());
    }
    request
}

/// TestIsSSE — oracle table (private `isSSE`; no crate API):
///   "" -> false, "text/plain" -> false, "text/event-stream" -> true,
///   "Text/Event-Stream" -> true, "text/event-stream; charset=utf-8" -> true,
///   "text/event-stream ; charset=utf-8" -> true, "text/event-stream  " -> true,
///   "text/event-streamfoo" -> false, "text/event-stream nonsense" -> false,
///   "text/event-stream x; charset=utf-8" -> false.
#[tokio::test]
#[ignore = "T-COMPAT-083: oracle isSSE is private and the crate exposes no equivalent; port blocked on crate API"]
async fn test_is_sse() {
    unreachable!("ignored until the crate exposes isSSE");
}

/// TestPreferOrder — oracle table for `AcceptedEncodings(request, prefer)`
/// (private in the oracle; the crate's `accepted_encodings` at encode.rs:815 is
/// private too). Cases: q-factor sort + prefer hoisting, duplicate retention
/// ("br, br"), q=0 filtering, invalid q=2 treated as 1, empty accept. Full table
/// lives in the oracle at encode_test.go:109.
#[tokio::test]
#[ignore = "T-COMPAT-083: oracle AcceptedEncodings is private and the crate's accepted_encodings is private; port blocked on crate API"]
async fn test_prefer_order() {
    unreachable!("ignored until the crate exposes accepted_encodings");
}

/// TestValidate: prefer-list validation against the enabled encoders — valid
/// orders pass; a duplicate encoder, or an encoder not in the enabled set, fails.
/// Oracle groups (zstd/br/gzip enabled, then zstd/gzip enabled) collapse onto the
/// crate's gzip+zstd encoder set; the duplicate and not-enabled cases carry over.
#[tokio::test]
async fn test_validate() {
    let encodings = json!({"gzip": {}, "zstd": {}});
    let cases: [(Vec<&str>, bool); 8] = [
        (vec!["zstd", "gzip"], false),        // valid order, 2 of 2
        (vec!["gzip"], false),                // valid order, 1 of 2
        (vec![], false),                      // no prefer list
        (vec!["gzip", "zstd", "gzip"], true), // duplicate encoder
        (vec!["zstd", "zstd"], true),         // duplicate encoder
        (vec!["gzip", "br"], true),           // br not enabled
        (vec!["br", "gzip"], true),           // br not enabled
        (vec!["gzip", "deflate"], true),      // deflate not enabled
    ];
    for (prefer, want_err) in cases {
        let extra = json!({"prefer": prefer});
        let result = build_router_result(encode_routes(encodings.clone(), extra));
        if want_err {
            assert!(result.is_err(), "prefer {prefer:?}: expected an error");
        } else {
            assert!(result.is_ok(), "prefer {prefer:?}: unexpected error");
        }
    }
}

/// TestServeHTTPResponseNoTransform: a `no-transform` Cache-Control directive on
/// the response disables compression; extension values, longer tokens, and
/// semicolon-separated lists are not the directive.
#[tokio::test]
async fn test_serve_http_response_no_transform() {
    let cases: [(Option<&str>, bool); 7] = [
        (None, true),
        (Some("no-cache, no-transform"), false),
        (Some("max-age=0, No-Transform"), false),
        (Some("community=\"no-transform\""), true),
        (Some("community=no-transform"), true),
        (Some("x-no-transform-ext, no-transformation"), true),
        (Some("no-cache; no-transform"), true),
    ];
    for (cache_control, encoded) in cases {
        let headers = match cache_control {
            None => json!({"Content-Type": ["text/plain"]}),
            Some(value) => json!({"Content-Type": ["text/plain"], "Cache-Control": [value]}),
        };
        let routes = json!([{
            "handle": [
                {"handler": "encode", "encodings": {"gzip": {}}, "minimum_length": 1},
                {"handler": "static_response", "body": "hello", "headers": headers}
            ]
        }]);
        let router = build_router(&routes);
        let response = serve(&router, get_request(Some("gzip"))).await;
        let has_encoding = response.headers.contains_key(header::CONTENT_ENCODING);
        assert_eq!(
            has_encoding, encoded,
            "Cache-Control {cache_control:?}: encoded = {has_encoding}, want {encoded}"
        );
    }
}

/// TestServeHTTPDefaultEncodingPreference: with gzip and zstd both enabled and no
/// prefer list, zstd wins by default; an explicit prefer list reorders the choice.
#[tokio::test]
async fn test_serve_http_default_encoding_preference() {
    let encodings = json!({"gzip": {}, "zstd": {}});

    // Default preference: zstd over gzip.
    let router = build_router(&encode_routes(encodings.clone(), json!({})));
    let response = serve(&router, get_request(Some("gzip, deflate, br, zstd"))).await;
    assert_eq!(
        response.headers[header::CONTENT_ENCODING],
        "zstd",
        "expected zstd by default"
    );

    // Explicit user preference: gzip over zstd.
    let router = build_router(&encode_routes(
        encodings,
        json!({"prefer": ["gzip", "zstd"]}),
    ));
    let response = serve(&router, get_request(Some("gzip, deflate, br, zstd"))).await;
    assert_eq!(
        response.headers[header::CONTENT_ENCODING],
        "gzip",
        "expected gzip when explicitly preferred"
    );
}

/// TestAcceptedEncodingsMultipleFieldLines — oracle table for `AcceptedEncodings`
/// across multiple Accept-Encoding field lines (RFC 9110 5.3); private fn, no
/// crate API. Cases: ["gzip","br"]->["br","gzip"]; ["identity","br"]->["br","identity"];
/// ["gzip;q=0","br"]->["br"]; ["","gzip"]->["gzip"];
/// ["gzip;q=0.5","zstd;q=0.8, br;q=0"]->["zstd","gzip"].
#[tokio::test]
#[ignore = "T-COMPAT-083: oracle AcceptedEncodings is private and the crate's accepted_encodings is private; port blocked on crate API"]
async fn test_accepted_encodings_multiple_field_lines() {
    unreachable!("ignored until the crate exposes accepted_encodings");
}

/// TestServeHTTPMultipleAcceptEncodingLines: multiple Accept-Encoding field lines
/// are joined with commas before selection. Oracle uses `br`; the crate build's
/// enabled set here is zstd, so the second line is zstd (adaptation noted).
#[tokio::test]
async fn test_serve_http_multiple_accept_encoding_lines() {
    let routes = encode_routes(json!({"zstd": {}}), json!({}));
    let router = build_router(&routes);
    let mut request = Request::new(Method::GET, "/".parse().unwrap());
    request
        .headers
        .append(header::ACCEPT_ENCODING, "identity".parse().unwrap());
    request
        .headers
        .append(header::ACCEPT_ENCODING, "zstd".parse().unwrap());
    let response = serve(&router, request).await;
    assert_eq!(
        response
            .headers
            .get(header::CONTENT_ENCODING)
            .map(|v| v.to_str().ok()),
        Some(Some("zstd")),
        "expected Content-Encoding zstd"
    );
}

// =============================== M6: sse ================================
//
// Oracle: encode/sse_test.go (v2.11.9): TestSSEHeadersFlushedBeforeBody (:89),
// TestNonSSESmallResponseStillBuffersHeader (:126),
// TestIncrementalHeadersFlushedBeforeBody (:150),
// TestIncrementalImplicitWriteFlushes (:179), TestIncrementalReadFromFlushes
// (:203), TestIncrementalInformationalResponseDoesNotAffectFinalResponse (:227).
//
// All six ignored: the oracle tests an encode middleware that bypasses
// minimum-length header buffering for `text/event-stream` responses and for
// responses carrying the `Incremental` field (upstream #6293 / RFC 10036).
// crates/http/src/encode.rs (v2.11.7 parity) has no SSE/Incremental flush
// bypass — grep finds no `sse`/`incremental`/flush-before-body logic — so there
// is no crate behaviour to assert yet. Oracle semantics kept here:
//   1. SSE handshake (headers + flush, no body yet) reaches the client before
//      any body byte, bypassing min_length buffering.
//   2. A normal small non-SSE response still buffers its header (scope guard).
//   3. `Incremental: ?1` response headers flush before the body.
//   4. An implicit write on an incremental response flushes.
//   5. io.Copy/ReadFrom data on an incremental response flushes.
//   6. An informational (103) response carrying `Incremental` must not force the
//      final response to flush.

#[tokio::test]
#[ignore = "T-COMPAT-083: crate encode has no SSE header-flush bypass (upstream #6293); port blocked on crate API — oracle TestSSEHeadersFlushedBeforeBody"]
async fn test_sse_headers_flushed_before_body() {
    unreachable!("ignored until the crate grows the SSE flush bypass");
}

#[tokio::test]
#[ignore = "T-COMPAT-083: crate encode has no SSE/Incremental flush bypass; port blocked on crate API — oracle TestNonSSESmallResponseStillBuffersHeader"]
async fn test_non_sse_small_response_still_buffers_header() {
    unreachable!("ignored until the crate grows the SSE flush bypass");
}

#[tokio::test]
#[ignore = "T-COMPAT-083: crate encode has no Incremental header-flush bypass (RFC 10036); port blocked on crate API — oracle TestIncrementalHeadersFlushedBeforeBody"]
async fn test_incremental_headers_flushed_before_body() {
    unreachable!("ignored until the crate grows the Incremental flush bypass");
}

#[tokio::test]
#[ignore = "T-COMPAT-083: crate encode has no Incremental write-flush bypass; port blocked on crate API — oracle TestIncrementalImplicitWriteFlushes"]
async fn test_incremental_implicit_write_flushes() {
    unreachable!("ignored until the crate grows the Incremental flush bypass");
}

#[tokio::test]
#[ignore = "T-COMPAT-083: crate encode has no Incremental ReadFrom-flush bypass; port blocked on crate API — oracle TestIncrementalReadFromFlushes"]
async fn test_incremental_read_from_flushes() {
    unreachable!("ignored until the crate grows the Incremental flush bypass");
}

#[tokio::test]
#[ignore = "T-COMPAT-083: crate encode has no Incremental informational-response handling; port blocked on crate API — oracle TestIncrementalInformationalResponseDoesNotAffectFinalResponse"]
async fn test_incremental_informational_response_does_not_affect_final_response() {
    unreachable!("ignored until the crate grows the Incremental flush bypass");
}

// ====================== M7: caddyauth authentication =====================
//
// Oracle: caddyauth/caddyauth_test.go (v2.11.9): candidate/user placeholder
// policy (:34/:75/:110/:148) and TestFailingProviderDoesNotClobberSuccess (:231).
// The oracle drives `Authentication.ServeHTTP` with mock `staticAuthenticator`/
// `writingAuthenticator` providers and inspects the replacer for
// `http.auth.candidate.*` / `http.auth.user.*`. The crate's `authentication`
// handler implements only the `http_basic` provider and sets `http.auth.user.id`
// on success (401 otherwise); there is no mock-provider hook and no
// `http.auth.candidate.*` placeholder surface yet.
//   - :75  ported through basic_auth: a successful authentication continues and
//     exposes the user id placeholder (echoed by static_response).
//   - :34  partial: rejected authentication answers 401 without reaching next;
//     the candidate-placeholder assertions are blocked on the crate API.
//   - :148 partial: a request with no credentials is rejected (401).
//   - :110/:231 ignored: they need two providers (reject-then-accept, and a
//     writing provider that must not clobber a later success); the crate wires
//     only one `http_basic` provider.

fn auth_routes(accounts: Value) -> Value {
    basic_auth_routes(accounts)
}

/// TestAuthenticationSuccessfulUserSetsUserPlaceholdersOnly: a successful
/// authentication reaches the next handler and sets the user placeholders; the
/// oracle additionally asserts the candidate placeholders are absent, which the
/// crate never sets (no candidate surface), so the echo assertion covers the
/// user side.
#[tokio::test]
async fn test_authentication_successful_user_sets_user_placeholders_only() {
    let router = build_router(&auth_routes(json!([
        {"username": "alice", "password": BASIC_AUTH_HASH}
    ])));
    let response = serve(
        &router,
        get_request_with_basic_auth("alice", "correct horse"),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(body_of(&response), "alice");
}

/// TestAuthenticationRejectedUserSetsCandidatePlaceholders (partial port): a
/// provider that rejects the request yields a 401 HandlerError and the next
/// handler is not called. The oracle also asserts
/// `http.auth.candidate.{id,role}` were set and `http.auth.user.*` absent; the
/// candidate assertions are blocked on the crate API.
#[tokio::test]
async fn test_authentication_rejected_user_sets_candidate_placeholders() {
    let router = build_router(&auth_routes(json!([
        {"username": "alice", "password": BASIC_AUTH_HASH}
    ])));
    let response = serve(
        &router,
        get_request_with_basic_auth("alice", "wrong password"),
    )
    .await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
}

/// TestAuthenticationRejectedEmptyUserDoesNotSetCandidatePlaceholders (partial
/// port): a request carrying no credentials at all is rejected. The oracle also
/// asserts no candidate placeholder was set for an empty User; blocked on crate
/// API like :34.
#[tokio::test]
async fn test_authentication_rejected_empty_user_does_not_set_candidate_placeholders() {
    let router = build_router(&auth_routes(json!([
        {"username": "alice", "password": BASIC_AUTH_HASH}
    ])));
    let response = serve(&router, Request::new(Method::GET, "/".parse().unwrap())).await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
}

/// TestAuthenticationSuccessfulProviderDoesNotExposeEarlierCandidate: needs a
/// reject-then-accept provider pair; the crate wires only one http_basic
/// provider.
#[tokio::test]
#[ignore = "T-COMPAT-083: needs two authentication providers (reject-then-accept); crate implements only http_basic — oracle TestAuthenticationSuccessfulProviderDoesNotExposeEarlierCandidate"]
async fn test_authentication_successful_provider_does_not_expose_earlier_candidate() {
    unreachable!("ignored until the crate grows multi-provider authentication");
}

/// TestFailingProviderDoesNotClobberSuccess: needs a writing provider that emits
/// a redirect on failure plus a succeeding provider, run 20x over randomized
/// provider order (#5190); the crate wires only one http_basic provider.
#[tokio::test]
#[ignore = "T-COMPAT-083: needs a writing provider that must not clobber a later success (#5190); crate implements only http_basic — oracle TestFailingProviderDoesNotClobberSuccess"]
async fn test_failing_provider_does_not_clobber_success() {
    unreachable!("ignored until the crate grows multi-provider authentication");
}
