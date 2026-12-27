//! Configurable HTTP `Server` response header (T-CONF-060), plus the ported server/app lifecycle
//! parity tests (T-COMPAT-077).
//!
//! `apps.http.servers.<name>.server_identity` is a caddy-rs extension with five modes. These tests
//! drive a real listener and assert the emitted header (or its absence) per mode, and that a
//! malformed value fails configuration load with a located error.
//!
//! T-COMPAT-077 ports the seven upstream `modules/caddyhttp` lifecycle test files to integration
//! parity level (oracle files live in `external/caddy/modules/caddyhttp/`). Per-file coverage map:
//!
//! * `app_test.go` — `stop_waits_for_inflight_response` (TestStopWaitsForPreviousConfiguration)
//!   and `stop_grace_period_ends_termination_while_response_is_pending`
//!   (TestStopPreviousConfigurationGracePeriod), driven through the graceful `run(shutdown_rx)`
//!   drain loop that DIV-0020 models; `TestServerErrorLoggerLevels` is a Go logger-level mechanic
//!   with no caddy-rs HTTP surface (logging goes through `tracing`) — classified not-portable,
//!   not silently skipped.
//! * `caddyhttp_test.go` — `file_server_path_join_normalizes_and_refuses_escape` ports
//!   TestSanitizedPathJoin/TestCleanPath at integration level; the exhaustive vector corpus lives
//!   in `crates/http/tests/file_server_path_validation.rs` on trunk.
//! * `idletimeout_test.go` — `idle_connection_is_closed_after_idle_timeout` asserts the behaviour
//!   contract (idle keep-alive connections are closed after `idle_timeout`); the Go
//!   `IdleTimeoutReader` unit mechanics (deadline clearing at EOF, terminal-error cleanup, drain
//!   arming) have no Rust counterpart — hyper owns per-I/O deadlines (DIV-0021).
//! * `incremental_test.go` — `incremental_header_is_parsed_and_readable` (acceptance level; the
//!   pure `IsIncremental` predicate has no caddy-rs surface).
//! * `responsewriter_test.go` — Go `http.ResponseWriter` wrapper mechanics (ReadFrom/Unwrap,
//!   ResponseRecorder); a hyper-based caddy-rs has no such wrapper — classified not-portable.
//! * `server_test.go` — `access_log_receives_request_core_fields` (TestServer_LogRequest) and the
//!   six `trusted_client_ip_*` tests (TestServer_TrustedRealClientIP variants: no listed header,
//!   invalid value, port in value, first-listed wins, list order, missing headers).
//! * `staticresp_test.go` — the three `static_response_*` tests.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use caddy_rs_core::{Config, GenerationStore};
use caddy_rs_server::ServerRuntime;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

fn config(identity: Option<serde_json::Value>) -> Config {
    let mut server = serde_json::json!({
        "listen": ["127.0.0.1:0"],
        // A small body limit lets a test force a response the router never sees (a pre-routing
        // 413), which is the path DIV-0126 covers.
        "max_request_body_size": 8,
        "routes": [{"handle": [{"handler": "static_response", "body": "ok"}]}]
    });
    if let Some(identity) = identity {
        server["server_identity"] = identity;
    }
    Config::from_value(serde_json::json!({
        "admin": {"disabled": true},
        "apps": {"http": {"servers": {"srv0": server}}}
    }))
    .expect("test config decodes")
}

async fn start(identity: Option<serde_json::Value>) -> (ServerRuntime, SocketAddr) {
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store.load(config(identity)).expect("test config validates");
    let mut runtime = ServerRuntime::new(store);
    runtime.apply().await.expect("runtime applies");
    let address = runtime
        .listener_address("127.0.0.1:0")
        .expect("listener bound");
    (runtime, address)
}

async fn server_header(identity: Option<serde_json::Value>) -> Option<String> {
    let (runtime, address) = start(identity).await;
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let request = hyper::Request::builder()
        .uri(format!("http://{address}/probe"))
        .header(http::header::HOST, "example.com")
        .body(Full::new(Bytes::new()))
        .expect("request builds");
    let response = client.request(request).await.expect("request succeeds");
    assert_eq!(response.status(), 200);
    let header = response
        .headers()
        .get(http::header::SERVER)
        .map(|value| value.to_str().expect("ascii header").to_string());
    runtime.shutdown().await;
    header
}

#[tokio::test]
async fn default_mode_identifies_caddy_rs_with_build_version() {
    let header = server_header(None).await;
    assert_eq!(header, Some(format!("caddy-rs/{}", caddy_rs_core::VERSION)));
}

#[tokio::test]
async fn name_only_mode_emits_the_bare_product_name() {
    assert_eq!(
        server_header(Some(serde_json::json!("name-only"))).await,
        Some("Caddy".to_string())
    );
}

#[tokio::test]
async fn compatible_mode_emits_caddy() {
    assert_eq!(
        server_header(Some(serde_json::json!("compatible"))).await,
        Some("Caddy".to_string())
    );
}

#[tokio::test]
async fn custom_mode_emits_the_operator_string() {
    assert_eq!(
        server_header(Some(serde_json::json!("Acme Server/2"))).await,
        Some("Acme Server/2".to_string())
    );
}

#[tokio::test]
async fn none_mode_omits_the_header() {
    assert_eq!(server_header(Some(serde_json::json!("none"))).await, None);
}

async fn pre_router_413_server_header(identity: Option<serde_json::Value>) -> Option<String> {
    let (runtime, address) = start(identity).await;
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let request = hyper::Request::builder()
        .method(http::Method::POST)
        .uri(format!("http://{address}/probe"))
        .header(http::header::HOST, "example.com")
        .body(Full::new(Bytes::from_static(&[b'x'; 64])))
        .expect("request builds");
    let response = client.request(request).await.expect("request succeeds");
    // The body limit is enforced before routing, so this response never reaches a handler.
    assert_eq!(response.status(), 413);
    let header = response
        .headers()
        .get(http::header::SERVER)
        .map(|value| value.to_str().expect("ascii header").to_string());
    runtime.shutdown().await;
    header
}

#[tokio::test]
async fn pre_router_413_carries_the_configured_identity() {
    assert_eq!(
        pre_router_413_server_header(Some(serde_json::json!("Acme Server/2"))).await,
        Some("Acme Server/2".to_string()),
        "a pre-routing 413 must carry the configured `Server` header like Caddy's pre-routing one"
    );
}

#[tokio::test]
async fn pre_router_413_in_none_mode_emits_no_header() {
    assert_eq!(
        pre_router_413_server_header(Some(serde_json::json!("none"))).await,
        None,
        "`none` mode must stay silent on pre-routing responses too"
    );
}

#[test]
fn malformed_identity_is_a_located_error() {
    for value in [
        serde_json::json!(""),
        serde_json::json!(42),
        serde_json::json!(null),
        // DIV-0126: a custom value that cannot be a header value is a config error, not a silent
        // drop at response time.
        serde_json::json!("Acme\u{7}Server"),
        serde_json::json!("Acme\u{0}Server"),
        serde_json::json!("Acme\u{7f}Server"),
        serde_json::json!("Acme\tServer"),
        serde_json::json!("caf\u{e9}"),
    ] {
        let store = Arc::new(GenerationStore::with_builtin_registry());
        let error = store
            .load(config(Some(value.clone())))
            .err()
            .unwrap_or_else(|| panic!("{value:?} must be rejected"));
        let message = error.to_string();
        assert!(
            message.contains("apps.http.servers.srv0.server_identity"),
            "{value:?} must be located, got {message}"
        );
    }
}

// ── T-COMPAT-077: server/app lifecycle ports ──────────────────────────────────────────────
//
// Ports of upstream oracle tests from `external/caddy/modules/caddyhttp` (v2.11.9):
//
// - `app_test.go`: `TestStopWaitsForPreviousConfiguration` (stop must not return while a
//   response is in flight), `TestStopPreviousConfigurationGracePeriod` (a configured grace
//   period ends termination even while a response is pending), and `TestServer_LogRequest`
//   (the access log receives the request's core fields).
// - `server_test.go`: the `TestTrustedRealClientIP` suite (client IP comes from the first
//   present `client_ip_headers` entry, list order wins, missing headers are skipped).
// - `idletimeout_test.go`: the `IdleTimeoutReader`/`IdleTimeoutWriter` behaviour at the
//   integration level (an idle keep-alive connection is closed after `idle_timeout`).
// - `staticresp_test.go`: `TestStaticResponseHandler` and the placeholder variants
//   (`HeadersWithAbsentRequestData`, `KeepUnknownPlaceholders`, `StillReplaceKnownPlaceholders`).
// - `incremental_test.go`: `TestIsIncremental` header acceptance at the parse level. caddy-rs
//   has no `IsIncremental` consumer of its own (upstream feeds the FastCGI transport only), so
//   the port asserts the header survives request parsing and is readable through request vars.
//
// Not reached from this file, recorded here for the task report: `responsewriter_test.go`
// (internal `ResponseWriterWrapper` spy tests with no caddy-rs equivalent surface) and the
// `server_test.go` underscore/dot header allowlist integration port (already covered by the
// T-HTTP-155 unit tests in `crates/server/src/http.rs`).

/// Merge `extra`'s fields into `object` (a shallow object merge for test configs).
fn merge_fields(object: &mut serde_json::Value, extra: serde_json::Value) {
    if let serde_json::Value::Object(fields) = extra {
        for (key, value) in fields {
            object[key.as_str()] = value;
        }
    }
}

/// Build a one-server config with `server_extra` merged into `srv0` and `app_extra` merged into
/// `apps.http` (e.g. `grace_period`), serving `routes`.
fn ports_config(
    server_extra: serde_json::Value,
    app_extra: serde_json::Value,
    routes: serde_json::Value,
) -> Config {
    let mut server = serde_json::json!({
        "listen": ["127.0.0.1:0"],
        "routes": routes
    });
    merge_fields(&mut server, server_extra);
    let mut app = serde_json::json!({"servers": {"srv0": server}});
    merge_fields(&mut app, app_extra);
    Config::from_value(serde_json::json!({
        "admin": {"disabled": true},
        "apps": {"http": app}
    }))
    .expect("test config decodes")
}

async fn start_ports(
    server_extra: serde_json::Value,
    app_extra: serde_json::Value,
    routes: serde_json::Value,
) -> (ServerRuntime, SocketAddr) {
    start_ports_config(ports_config(server_extra, app_extra, routes)).await
}

async fn start_ports_config(config: Config) -> (ServerRuntime, SocketAddr) {
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store.load(config).expect("test config validates");
    let mut runtime = ServerRuntime::new(store);
    runtime.apply().await.expect("runtime applies");
    let address = runtime
        .listener_address("127.0.0.1:0")
        .expect("listener is bound");
    (runtime, address)
}

/// One cleartext GET; returns the response body.
async fn get_body(address: SocketAddr, path: &str, headers: &[(&str, &str)]) -> String {
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let mut builder = hyper::Request::builder().uri(format!("http://{address}{path}"));
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = builder
        .body(Full::new(Bytes::new()))
        .expect("request builds");
    let response = client.request(request).await.expect("request succeeds");
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body collects")
        .to_bytes();
    String::from_utf8_lossy(&body).into_owned()
}

/// Spawn a raw HTTP/1.1 upstream that accepts one request, reports through `seen` that it read
/// the request, then holds the response open until `release` fires. Ports the pending-response
/// half of `app_test.go`'s stop tests: the client's response cannot finish until the test says so.
fn spawn_holding_upstream() -> (
    String,
    std::sync::mpsc::Receiver<()>,
    std::sync::mpsc::Sender<()>,
) {
    use std::io::{Read as _, Write as _};
    let (seen_tx, seen_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("upstream binds");
    let address = listener.local_addr().expect("upstream address");
    std::thread::spawn(move || {
        let Ok((mut stream, _peer)) = listener.accept() else {
            return;
        };
        let mut buffer = [0u8; 8192];
        let _ = stream.read(&mut buffer);
        let _ = seen_tx.send(());
        // Hold the response until the test releases it.
        let _ = release_rx.recv();
        let response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
    });
    (address.to_string(), seen_rx, release_tx)
}

fn reverse_proxy_routes(upstream: &str) -> serde_json::Value {
    serde_json::json!([{
        "handle": [{
            "handler": "reverse_proxy",
            "upstreams": [{"dial": upstream}]
        }]
    }])
}

/// Stop must not return while a response is in flight (oracle `TestStopWaitsForPreviousConfiguration`).
///
/// Driven through `run(shutdown_rx)` — the graceful-drain loop DIV-0020 models, the same entry
/// point `http_graceful_shutdown.rs` uses — because `ServerRuntime::shutdown()` is the forced
/// teardown path and force-closes active connections; calling it here would test the wrong API.
#[tokio::test]
async fn stop_waits_for_inflight_response() {
    let (upstream, seen_rx, release_tx) = spawn_holding_upstream();
    let (runtime, address) = start_ports(
        serde_json::json!({}),
        serde_json::json!({}),
        reverse_proxy_routes(&upstream),
    )
    .await;

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let stopping = tokio::spawn(async move {
        runtime
            .run(shutdown_rx)
            .await
            .expect("runtime run returns Ok");
    });
    // Give the run loop its first pass before the request arrives, as the DIV-0020 tests do.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let pending = tokio::spawn(async move { get_body(address, "/", &[]).await });

    // The upstream has the request; the response is still pending upstream. The blocking channel
    // wait runs off the runtime thread so the pending request can actually reach the upstream.
    let seen = tokio::task::spawn_blocking(move || {
        seen_rx.recv_timeout(std::time::Duration::from_secs(5))
    })
    .await;
    assert!(
        matches!(seen, Ok(Ok(()))),
        "upstream never saw the request: {seen:?}"
    );

    shutdown_tx.send(true).expect("signal shutdown");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(
        !stopping.is_finished(),
        "shutdown returned while a response was still in flight"
    );

    release_tx.send(()).expect("release received");
    let body = tokio::time::timeout(std::time::Duration::from_secs(10), pending)
        .await
        .expect("pending response completes after release")
        .expect("request task finishes");
    assert_eq!(body, "ok");

    tokio::time::timeout(std::time::Duration::from_secs(2), stopping)
        .await
        .expect("shutdown completes within 2s of release")
        .expect("shutdown task joins");
}

/// A configured grace period ends termination even while a response is pending
/// (oracle `TestStopPreviousConfigurationGracePeriod`).
///
/// Also driven through `run(shutdown_rx)`: with the forced `ServerRuntime::shutdown()` path the
/// `grace_period` setting would be irrelevant and this test would pass vacuously. The elapsed-time
/// floor tells an honoured grace period apart from an immediate forced return.
#[tokio::test]
async fn stop_grace_period_ends_termination_while_response_is_pending() {
    let (upstream, seen_rx, _release_tx) = spawn_holding_upstream();
    let (runtime, address) = start_ports(
        serde_json::json!({}),
        serde_json::json!({"grace_period": "100ms"}),
        reverse_proxy_routes(&upstream),
    )
    .await;

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let stopping = tokio::spawn(async move {
        runtime
            .run(shutdown_rx)
            .await
            .expect("runtime run returns Ok");
    });
    // Give the run loop its first pass before the request arrives, as the DIV-0020 tests do.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let pending = tokio::spawn(async move { get_body(address, "/", &[]).await });
    // Off-runtime blocking wait: the single-threaded test runtime would otherwise starve
    // the pending request before the upstream ever sees it.
    let seen = tokio::task::spawn_blocking(move || {
        seen_rx.recv_timeout(std::time::Duration::from_secs(5))
    })
    .await;
    assert!(
        matches!(seen, Ok(Ok(()))),
        "upstream never saw the request: {seen:?}"
    );

    let signalled = std::time::Instant::now();
    shutdown_tx.send(true).expect("signal shutdown");
    // The grace period must end termination without waiting for the held response.
    tokio::time::timeout(std::time::Duration::from_secs(2), stopping)
        .await
        .expect("grace period ended termination within 2s")
        .expect("shutdown task joins");
    assert!(
        signalled.elapsed() >= std::time::Duration::from_millis(75),
        "termination returned before the 100ms grace period could expire: {:?}",
        signalled.elapsed()
    );

    // The held request is cut off; whatever the client observes, it must not hang forever.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), pending).await;
}

/// The access log receives the request's core fields (oracle `TestServer_LogRequest` and the
/// `LogRequest` entry shape).
#[tokio::test]
async fn access_log_receives_request_core_fields() {
    use std::io::Read as _;
    let directory = tempfile::tempdir().expect("tempdir");
    let log_path = directory.path().join("access.log");
    let config = ports_config(
        serde_json::json!({}),
        serde_json::json!({}),
        serde_json::json!([{"handle": [{"handler": "static_response", "body": "ok"}]}]),
    );
    // The logging app is a sibling of `http`; rebuild through the value form.
    let mut value = config.to_value().expect("config has a value form");
    value["logging"] = serde_json::json!({
        "logs": {
            "default": {
                "writer": {"output": "file", "filename": log_path.to_string_lossy()},
                "encoder": {"format": "json"},
                "level": "INFO"
            }
        }
    });
    let config = Config::from_value(value).expect("config with logging");

    let (runtime, address) = start_ports_config(config).await;
    let body = get_body(address, "/hello", &[]).await;
    assert_eq!(body, "ok");
    runtime.shutdown().await;

    let mut file = std::fs::File::open(&log_path).expect("access log exists");
    let mut raw = String::new();
    file.read_to_string(&mut raw).expect("log reads");
    let mut entries = Vec::new();
    for line in raw.lines().filter(|line| !line.trim().is_empty()) {
        entries.push(serde_json::from_str::<serde_json::Value>(line).expect("log line is JSON"));
    }
    assert_eq!(
        entries.len(),
        1,
        "one access entry per request: {entries:?}"
    );
    let entry = &entries[0];
    assert_eq!(entry["request"]["method"], "GET", "{entry}");
    assert_eq!(entry["request"]["uri"], "/hello", "{entry}");
    assert_eq!(entry["status"], 200, "{entry}");
    assert!(entry["duration"].is_number(), "{entry}");
    assert_eq!(entry["request"]["remote_ip"], "127.0.0.1", "{entry}");
}

/// Issue one request through a trusted-proxy server configured with `client_ip_headers` order
/// and request headers `headers`, and return the client IP the access log recorded.
///
/// Ports the oracle's `TestTrustedRealClientIP` observation point (the handler sees the resolved
/// client IP) through the access log's `request.client_ip` field instead of a test handler.
async fn client_ip_for(headers: &[(&str, &str)], order: &[&str]) -> String {
    use std::io::Read as _;
    let directory = tempfile::tempdir().expect("tempdir");
    let log_path = directory.path().join("access.log");
    let mut value = ports_config(
        serde_json::json!({
            "trusted_proxies": {"source": "static", "ranges": ["127.0.0.1/32"]},
            "client_ip_headers": order
        }),
        serde_json::json!({}),
        serde_json::json!([{"handle": [{"handler": "static_response", "body": "ok"}]}]),
    )
    .to_value()
    .expect("config has a value form");
    value["logging"] = serde_json::json!({
        "logs": {
            "default": {
                "writer": {"output": "file", "filename": log_path.to_string_lossy()},
                "encoder": {"format": "json"},
                "level": "INFO"
            }
        }
    });
    let config = Config::from_value(value).expect("config with logging");

    let (runtime, address) = start_ports_config(config).await;
    get_body(address, "/", headers).await;
    runtime.shutdown().await;

    let mut raw = String::new();
    std::fs::File::open(&log_path)
        .expect("access log exists")
        .read_to_string(&mut raw)
        .expect("log reads");
    let entries: Vec<serde_json::Value> = raw
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("log line is JSON"))
        .collect();
    assert_eq!(
        entries.len(),
        1,
        "one access entry per request: {entries:?}"
    );
    entries[0]["request"]["client_ip"]
        .as_str()
        .expect("client_ip is a string")
        .to_string()
}

#[tokio::test]
async fn trusted_client_ip_first_header_in_list_order_wins() {
    // X-Forwarded-For is listed first, so it wins even though X-Real-IP is present.
    let ip = client_ip_for(
        &[("X-Forwarded-For", "3.3.3.3"), ("X-Real-IP", "1.1.1.1")],
        &["X-Forwarded-For", "X-Real-IP"],
    )
    .await;
    assert_eq!(ip, "3.3.3.3");
}

#[tokio::test]
async fn trusted_client_ip_list_order_reversed_changes_the_winner() {
    let ip = client_ip_for(
        &[("X-Forwarded-For", "3.3.3.3"), ("X-Real-IP", "1.1.1.1")],
        &["X-Real-IP", "X-Forwarded-For"],
    )
    .await;
    assert_eq!(ip, "1.1.1.1");
}

#[tokio::test]
async fn trusted_client_ip_missing_headers_are_skipped() {
    // Only the second-listed header is present; it is used rather than failing over to the peer.
    let ip = client_ip_for(
        &[("X-Real-IP", "1.1.1.1")],
        &["X-Forwarded-For", "X-Real-IP"],
    )
    .await;
    assert_eq!(ip, "1.1.1.1");
}

/// No listed header is present: the peer address is the client IP
/// (oracle `TestServer_TrustedRealClientIP_NoTrustedHeaders`).
#[tokio::test]
async fn trusted_client_ip_no_listed_headers_falls_back_to_peer() {
    let ip = client_ip_for(&[], &["X-Forwarded-For", "X-Real-IP"]).await;
    assert_eq!(
        ip, "127.0.0.1",
        "no usable header: the peer address is the client IP"
    );
}

/// A listed header whose value is not a parseable IP is skipped rather than used
/// (oracle `TestServer_TrustedRealClientIP_OneTrustedHeaderInvalid`).
#[tokio::test]
async fn trusted_client_ip_invalid_values_are_skipped() {
    let ip = client_ip_for(&[("X-Forwarded-For", "not-an-ip")], &["X-Forwarded-For"]).await;
    assert_eq!(
        ip, "127.0.0.1",
        "an invalid value is skipped; the peer remains the client IP"
    );
}

/// The resolved client IP is a bare address: a port on the header value is stripped
/// (oracle `TestServer_TrustedRealClientIP_IncludesPort`).
#[tokio::test]
async fn trusted_client_ip_strips_a_port_from_the_header_value() {
    let ip = client_ip_for(&[("X-Forwarded-For", "3.3.3.3:8080")], &["X-Forwarded-For"]).await;
    assert_eq!(ip, "3.3.3.3", "the port is not part of the client IP");
}

/// An idle keep-alive connection is closed after `idle_timeout`
/// (integration level of `idletimeout_test.go`'s `IdleTimeoutReader`).
#[tokio::test]
async fn idle_connection_is_closed_after_idle_timeout() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let (runtime, address) = start_ports(
        serde_json::json!({"idle_timeout": "150ms"}),
        serde_json::json!({}),
        serde_json::json!([{"handle": [{"handler": "static_response", "body": "ok"}]}]),
    )
    .await;

    let mut stream = tokio::net::TcpStream::connect(address)
        .await
        .expect("connect");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n")
        .await
        .expect("request writes");

    // Read the response (headers plus the 2-byte body) until the body arrives.
    let mut buffer = [0u8; 4096];
    let mut response = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !response.ends_with(b"ok") {
        assert!(
            std::time::Instant::now() < deadline,
            "response never completed"
        );
        match tokio::time::timeout(
            std::time::Duration::from_millis(500),
            stream.read(&mut buffer),
        )
        .await
        {
            Ok(Ok(0)) => break,
            Ok(Ok(read)) => response.extend_from_slice(&buffer[..read]),
            Ok(Err(error)) => panic!("read fails: {error}"),
            Err(_) => continue,
        }
    }
    assert!(response.ends_with(b"ok"), "response body: {response:?}");

    // The connection is now idle; after the idle timeout the server closes it.
    let mut probe = [0u8; 16];
    let closed =
        tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut probe)).await;
    match closed {
        Ok(Ok(0)) => {}
        Ok(Ok(read)) => panic!("idle connection sent data instead of closing: {read} bytes"),
        Ok(Err(error)) => panic!("idle read fails: {error}"),
        Err(_) => panic!("idle connection was never closed after 5s"),
    }
    runtime.shutdown().await;
}

/// `static_response` serves status, body and headers (oracle `TestStaticResponseHandler`).
#[tokio::test]
async fn static_response_serves_status_body_and_headers() {
    let (runtime, address) = start_ports(
        serde_json::json!({}),
        serde_json::json!({}),
        serde_json::json!([{"handle": [{
            "handler": "static_response",
            "status_code": 201,
            "body": "hello",
            "headers": {"X-Test": ["yes"], "Content-Type": ["text/plain"]}
        }]}]),
    )
    .await;

    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let request = hyper::Request::builder()
        .uri(format!("http://{address}/"))
        .header(hyper::header::HOST, "example.com")
        .body(Full::new(Bytes::new()))
        .expect("request builds");
    let response = client.request(request).await.expect("request succeeds");
    assert_eq!(response.status(), hyper::StatusCode::CREATED);
    assert_eq!(
        response.headers()["x-test"],
        "yes",
        "custom header is emitted"
    );
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body collects")
        .to_bytes();
    assert_eq!(&body[..], b"hello");
    runtime.shutdown().await;
}

/// Placeholders for request data that is absent render empty, not literally
/// (oracle `HeadersWithAbsentRequestData`).
#[tokio::test]
async fn static_response_headers_with_absent_request_data_are_empty() {
    let (runtime, address) = start_ports(
        serde_json::json!({}),
        serde_json::json!({}),
        serde_json::json!([{"handle": [{
            "handler": "static_response",
            "body": "ok",
            "headers": {
                "X-Method": ["{http.request.method}"],
                "X-Uri": ["{http.request.uri}"],
                "X-Missing": ["{http.request.header.X-Missing}"]
            }
        }]}]),
    )
    .await;

    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let request = hyper::Request::builder()
        .uri(format!("http://{address}/probe?q=1"))
        .header(hyper::header::HOST, "example.com")
        .body(Full::new(Bytes::new()))
        .expect("request builds");
    let response = client.request(request).await.expect("request succeeds");
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["x-method"], "GET");
    assert_eq!(response.headers()["x-uri"], "/probe?q=1");
    assert_eq!(
        response.headers()["x-missing"],
        "",
        "an absent request header renders empty"
    );
    runtime.shutdown().await;
}

/// Unknown placeholders are kept verbatim while known ones are replaced
/// (oracle `KeepUnknownPlaceholders` + `StillReplaceKnownPlaceholders`).
#[tokio::test]
async fn static_response_keeps_unknown_and_replaces_known_placeholders() {
    let (runtime, address) = start_ports(
        serde_json::json!({}),
        serde_json::json!({}),
        serde_json::json!([{"handle": [{
            "handler": "static_response",
            "body": "{http.request.method} {http.request.uri} {not.a.placeholder} {http.request.header.X-Marker}",
            "headers": {
                "X-Kept": ["{not.a.placeholder}"],
                "X-Replaced": ["{http.request.method}"]
            }
        }]}]),
    )
    .await;

    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let request = hyper::Request::builder()
        .uri(format!("http://{address}/kept"))
        .header(hyper::header::HOST, "example.com")
        .header("X-Marker", "marker-value")
        .body(Full::new(Bytes::new()))
        .expect("request builds");
    let response = client.request(request).await.expect("request succeeds");
    let headers = response.headers().clone();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body collects")
        .to_bytes();
    assert_eq!(
        &body[..],
        b"GET /kept {not.a.placeholder} marker-value",
        "known placeholders are replaced, unknown ones kept verbatim"
    );
    assert_eq!(headers["x-kept"], "{not.a.placeholder}");
    assert_eq!(headers["x-replaced"], "GET");
    runtime.shutdown().await;
}

/// The `Incremental` header survives request parsing and is readable through request vars
/// (oracle `TestIsIncremental` acceptance level; see the section note above for why the pure
/// `IsIncremental` predicate has no caddy-rs surface).
#[tokio::test]
async fn incremental_header_is_parsed_and_readable() {
    let (runtime, address) = start_ports(
        serde_json::json!({}),
        serde_json::json!({}),
        serde_json::json!([{"handle": [{
            "handler": "static_response",
            "body": "incremental={http.request.header.Incremental}"
        }]}]),
    )
    .await;

    for value in ["?1", "?0", "?1;q=0.5"] {
        let body = get_body(address, "/", &[("Incremental", value)]).await;
        assert_eq!(body, format!("incremental={value}"), "header value {value}");
    }
    runtime.shutdown().await;
}

/// Sanitized path joining for `file_server` (oracle `TestSanitizedPathJoin` / `TestCleanPath`,
/// integration level).
///
/// The Go tests exercise the pure helpers (`SanitizedPathJoin` normalises `/foo/../bar` to `bar`;
/// `CleanPath` normalises dot segments). caddy-rs's HTTP boundary is STRICTER: any `..` component
/// is refused with 403 before any join happens (the trunk corpus
/// `crates/http/tests/file_server_path_validation.rs` documents this as following Caddy's
/// fileserver refusal), so the helpers' in-root normalisation expectation has no caddy-rs surface
/// and the port asserts the boundary contract instead: a plain in-root path serves, a `.`-only
/// path normalises, and every `..` — in-root or escaping — is refused with 403.
#[tokio::test]
async fn file_server_path_join_normalizes_and_refuses_escape() {
    let directory = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(directory.path().join("nested")).expect("nested dir");
    std::fs::write(directory.path().join("nested").join("inner.txt"), b"inner")
        .expect("nested file writes");

    let (runtime, address) = start_ports(
        serde_json::json!({}),
        serde_json::json!({}),
        serde_json::json!([{"handle": [{
            "handler": "file_server",
            "root": directory.path().to_string_lossy()
        }]}]),
    )
    .await;

    // Baseline: a plain in-root path serves.
    let body = get_body(address, "/nested/inner.txt", &[]).await;
    assert_eq!(body, "inner", "a plain in-root path serves");

    // A `.`-only path normalises inside the root (CleanPath acceptance level).
    let body = get_body(address, "/nested/./inner.txt", &[]).await;
    assert_eq!(body, "inner", "a dot-only path normalises inside the root");

    // Every `..` component is refused with 403, in-root or escaping (SanitizedPathJoin refuses;
    // caddy-rs's boundary is stricter than the Go helper's in-root normalisation). Sent over a
    // raw socket so no client can normalise the segments away before the server sees them.
    for path in ["/nested/../nested/inner.txt", "/../../etc/passwd"] {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        stream
            .write_all(
                format!("GET {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .expect("request writes");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.expect("response reads");
        let head = String::from_utf8_lossy(&raw[..raw.len().min(64)]).into_owned();
        assert!(
            head.starts_with("HTTP/1.1 403"),
            "GET {path}: a `..` component is refused with 403, got: {head}"
        );
    }
    runtime.shutdown().await;
}
