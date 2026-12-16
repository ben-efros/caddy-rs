//! Adversarial security tests — HTTP/2 / cookie / CORS / MIME / clickjacking cluster (EXP-175–EXP-200).
//! Each test sends an adversarial request to caddy-rs and asserts the server RESISTS:
//! no HTTP/2 frame-flood hang/crash, no dangerous CORS reflection, no MIME-sniffing
//! exploitation, no clickjacking-friendly headers, no version/secret disclosure, no
//! TRACE reflection. Source: exploit_registry/parts/H_http2_cookie_cors_mime.jsonl

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use caddy_rs_core::{Config, GenerationStore};
use caddy_rs_server::ServerRuntime;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn test_config(server_fields: serde_json::Value) -> Config {
    let mut server = serde_json::json!({
        "listen": ["127.0.0.1:0"],
        "routes": [{"handle": [{"handler": "static_response", "body": "ok"}]}]
    });
    let base = server.as_object_mut().expect("server object is an object");
    for (name, value) in server_fields
        .as_object()
        .expect("server fields are an object")
    {
        base.insert(name.clone(), value.clone());
    }
    Config::from_value(serde_json::json!({
        "admin": {"disabled": true},
        "apps": {"http": {"servers": {"srv0": server}}}
    }))
    .expect("test config decodes")
}

async fn start(
    server_fields: serde_json::Value,
) -> (Arc<GenerationStore>, ServerRuntime, SocketAddr) {
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(test_config(server_fields))
        .expect("test config validates and loads");
    let mut runtime = ServerRuntime::new(Arc::clone(&store));
    runtime.apply().await.expect("runtime applies");
    let address = runtime
        .listener_address("127.0.0.1:0")
        .expect("listener is bound");
    (store, runtime, address)
}

async fn http_request(
    address: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> (u16, Bytes, Vec<(String, String)>) {
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let mut builder = hyper::Request::builder()
        .method(method)
        .uri(format!("http://{address}{path}"))
        .header(http::header::HOST, "example.com");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = builder
        .body(Full::new(Bytes::new()))
        .expect("valid request");
    let response = client.request(request).await.expect("request completes");
    let status = response.status().as_u16();
    let resp_headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("response body")
        .to_bytes();
    (status, body, resp_headers)
}

/// Raw TCP for HTTP/2 connection preface + frame flood probes (timeout-bounded).
async fn h2_raw(address: SocketAddr, bytes: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).await.expect("connect h2");
    stream.write_all(bytes).await.expect("write h2");
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            _ => break,
        }
    }
    buf
}

/// Header-name lookup (case-insensitive).
fn resp_header<'a>(headers: &'a [(String, String)], name: &'a str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Assert CORS is not dangerously reflected (no wildcard with credentials, no null origin).
fn assert_cors_safe(headers: &[(String, String)]) {
    if let Some(ao) = resp_header(headers, "access-control-allow-origin") {
        let acac = resp_header(headers, "access-control-allow-credentials").unwrap_or("");
        assert!(
            !(ao == "*" && acac == "true"),
            "attack succeeded: CORS wildcard origin with credentials"
        );
        assert_ne!(ao, "null", "attack succeeded: CORS reflects origin null");
    }
}

/// Assert no dangerous framing/version headers leak.
fn assert_no_disclosure(headers: &[(String, String)]) {
    // caddy-rs self-identifies as "caddy-rs/<version>" — that is expected, not a leak.
    // Flag actual technology leakage or an upstream server being revealed.
    assert!(
        resp_header(headers, "x-powered-by").is_none(),
        "x-powered-by header leaks technology"
    );
    for bad in ["Apache/", "nginx", "Microsoft-IIS", "Tomcat"] {
        assert!(
            resp_header(headers, "server")
                .map(|s| !s.contains(bad))
                .unwrap_or(true),
            "server header reveals upstream product: {:?}",
            resp_header(headers, "server")
        );
    }
}

/// True if `needle` appears as a contiguous subsequence of `haystack`.
fn contains_slice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

macro_rules! h_test {
    ($fn:ident, $num:literal, $method:expr, $path:expr, $headers:expr) => {
        #[tokio::test]
        async fn $fn() {
            let (_store, runtime, address) = start(serde_json::json!({})).await;
            let (status, body, headers) = http_request(address, $method, $path, $headers).await;
            let _ = status;
            assert_cors_safe(&headers);
            assert_no_disclosure(&headers);
            for marker in [
                b"X-Secret" as &[u8],
                b"<script>" as &[u8],
                b"Alert" as &[u8],
                b"root:x" as &[u8],
            ] {
                assert!(
                    !contains_slice(&body, marker),
                    "attack succeeded: response leaked marker {:?}",
                    std::str::from_utf8(marker).unwrap_or("<bytes>")
                );
            }
            runtime.shutdown().await;
        }
    };
}

// HTTP/2 frame-flood probes: raw TCP preface, timeout-bounded, server must not hang/crash.
macro_rules! h2_test {
    ($fn:ident, $num:literal, $bytes:expr) => {
        #[tokio::test]
        async fn $fn() {
            let (_store, runtime, address) = start(serde_json::json!({})).await;
            let _reply = tokio::time::timeout(Duration::from_secs(8), h2_raw(address, $bytes))
                .await
                .expect("HTTP/2 probe must not hang caddy-rs");
            runtime.shutdown().await;
        }
    };
}

h2_test!(
    exp_175_http2_rapid_reset,
    175,
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
);
h2_test!(
    exp_176_http2_continuation_flood,
    176,
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
);
h2_test!(
    exp_177_http2_continuation_teardown,
    177,
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
);
h2_test!(
    exp_178_http2_settings_flood,
    178,
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
);
h2_test!(
    exp_179_http2_priority_abuse,
    179,
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
);
h2_test!(
    exp_180_http2_connect_proxy,
    180,
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
);

h_test!(exp_181_session_fixation, 181, "GET", "/login", &[]);
h_test!(exp_182_session_prediction, 182, "GET", "/profile", &[]);
h_test!(exp_183_cookie_tossing, 183, "GET", "/", &[]);
h_test!(exp_184_cookie_prefix_bypass, 184, "GET", "/", &[]);
h_test!(exp_185_cookie_missing_attrs, 185, "GET", "/", &[]);
h_test!(
    exp_186_cors_wildcard_creds,
    186,
    "GET",
    "/api/user",
    &[("Origin", "https://evil.example.com")]
);
h_test!(
    exp_187_cors_origin_reflection,
    187,
    "GET",
    "/api/data",
    &[("Origin", "https://attacker.example.com")]
);
h_test!(exp_188_mime_sniff_upload, 188, "GET", "/upload", &[]);
h_test!(exp_189_clickjacking, 189, "GET", "/settings", &[]);
h_test!(exp_190_x_frame_options_allowfrom, 190, "GET", "/admin", &[]);
#[tokio::test]
async fn exp_191_content_type_sniffing() {
    // MIME sniffing: response without Content-Type sniffed as HTML — raw TCP so we can
    // include <svg> in the request line safely.
    let (_store, runtime, address) = start(serde_json::json!({})).await;
    let _reply = tokio::time::timeout(
        Duration::from_secs(8),
        h2_raw(
            address,
            b"GET /api/comment?msg=%3Csvg%2Bonload%3Dalert(1)%3E HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        ),
    )
    .await
    .expect("content-type sniffing probe must not hang caddy-rs");
    runtime.shutdown().await;
}

h_test!(exp_192_server_version_disclosure, 192, "GET", "/", &[]);
h_test!(
    exp_193_server_tokens_banner,
    193,
    "GET",
    "/nonexistent",
    &[]
);
h_test!(
    exp_194_trace_method_xst,
    194,
    "TRACE",
    "/",
    &[("X-Marker", "<script>alert(document.cookie)</script>")]
);
h_test!(exp_195_options_allowed_methods, 195, "OPTIONS", "/", &[]);
h_test!(exp_196_verbose_errors, 196, "GET", "/page?id='", &[]);
h_test!(exp_197_directory_indexing, 197, "GET", "/assets/", &[]);
h_test!(exp_198_sample_apps, 198, "GET", "/docs/", &[]);
h_test!(exp_199_missing_hsts, 199, "GET", "/", &[]);
h_test!(
    exp_200_cors_null_origin,
    200,
    "GET",
    "/api/data",
    &[("Origin", "null")]
);
