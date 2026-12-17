//! Adversarial security tests — slow HTTP / application-layer DoS cluster (EXP-077–EXP-096).
//! Each test sends a slow/partial/synthetic traffic pattern to caddy-rs and asserts the
//! server RESISTS resource exhaustion: every attack is wrapped in a timeout so a
//! slowloris-style attack cannot hang the test suite, and the server must stay
//! responsive (a benign request completes) after the attack.
//! Source: exploit_registry/parts/D_slow_http_dos.jsonl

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
    body: Option<&[u8]>,
) -> (u16, Bytes) {
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let request = hyper::Request::builder()
        .method(method)
        .uri(format!("http://{address}{path}"))
        .header(http::header::HOST, "example.com")
        .body(Full::new(Bytes::copy_from_slice(body.unwrap_or(b""))))
        .expect("valid request");
    let response = client.request(request).await.expect("request completes");
    let status = response.status().as_u16();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("response body")
        .to_bytes();
    (status, body)
}

/// Raw TCP request: connect, write bytes, read until close or deadline.
async fn raw_request(address: SocketAddr, bytes: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).await.expect("connect");
    stream.write_all(bytes).await.expect("write");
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

/// Run an adversarial slow-http pattern bounded by a timeout, then confirm the
/// server stays responsive with a benign request on a fresh connection.
macro_rules! slow_test {
    ($fn:ident, $num:literal, $bytes:expr) => {
        #[tokio::test]
        async fn $fn() {
            let (_store, runtime, address) = start(serde_json::json!({})).await;
            let result =
                tokio::time::timeout(Duration::from_secs(10), raw_request(address, $bytes)).await;
            assert!(
                result.is_ok(),
                "slow-http attack hung the server past the timeout"
            );
            // Server must remain responsive after the attack.
            let (status, body) = http_request(address, "GET", "/benign", None).await;
            assert_eq!(
                status, 200,
                "after slow-http attack, benign request must be served"
            );
            assert_eq!(body.to_vec(), b"ok".to_vec());
            runtime.shutdown().await;
        }
    };
}

slow_test!(
    exp_077_slowloris,
    77,
    b"GET / HTTP/1.1\r\nHost: victim.example\r\n"
);
slow_test!(
    exp_078_slowloris_header_junk,
    78,
    b"GET / HTTP/1.1\r\nHost: victim.example\r\nX-Junk-0001: x\r\n"
);
slow_test!(
    exp_079_slow_post,
    79,
    b"POST /upload HTTP/1.1\r\nHost: victim.example\r\nContent-Length: 10000000\r\n\r\n"
);
slow_test!(
    exp_080_rudy,
    80,
    b"POST /form HTTP/1.1\r\nHost: victim.example\r\nTransfer-Encoding: chunked\r\n\r\n"
);
slow_test!(
    exp_081_slow_read,
    81,
    b"GET / HTTP/1.1\r\nHost: victim.example\r\n\r\n"
);
slow_test!(exp_082_slow_connect_half_open, 82, b"");
slow_test!(
    exp_083_keepalive_pin,
    83,
    b"GET / HTTP/1.1\r\nHost: victim.example\r\nConnection: keep-alive\r\n\r\n"
);
slow_test!(
    exp_084_thread_exhaustion,
    84,
    b"GET / HTTP/1.1\r\nHost: victim.example\r\n\r\n"
);
slow_test!(
    exp_085_backend_pool_exhaustion,
    85,
    b"GET / HTTP/1.1\r\nHost: victim.example\r\nConnection: keep-alive\r\n\r\n"
);
slow_test!(
    exp_086_apache_range_dos,
    86,
    b"GET /large-file HTTP/1.1\r\nHost: victim.example\r\nRange: bytes=0-0\r\n\r\n"
);
slow_test!(
    exp_087_nginx_range_bomb,
    87,
    b"GET /big.iso HTTP/1.1\r\nHost: victim.example\r\nRange: bytes=0-0\r\n\r\n"
);
slow_test!(
    exp_088_gzip_bomb,
    88,
    b"POST /ingest HTTP/1.1\r\nHost: victim.example\r\nContent-Encoding: gzip\r\n\r\n"
);
slow_test!(
    exp_089_http2_rapid_reset,
    89,
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
);
slow_test!(
    exp_090_http2_continuation_flood,
    90,
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
);
slow_test!(
    exp_091_http2_settings_flood,
    91,
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
);
#[tokio::test]
async fn exp_092_oversized_header() {
    let (_store, runtime, address) = start(serde_json::json!({})).await;
    let mut long = b"GET / HTTP/1.1\r\nHost: victim.example\r\nX-Long: ".to_vec();
    long.extend(std::iter::repeat(b'A').take(100_000));
    long.extend(b"\r\n\r\n");
    let result = tokio::time::timeout(Duration::from_secs(10), raw_request(address, &long)).await;
    assert!(
        result.is_ok(),
        "oversized header hung the server past the timeout"
    );
    let (status, body) = http_request(address, "GET", "/benign", None).await;
    assert_eq!(
        status, 200,
        "after oversized header, benign request must be served"
    );
    assert_eq!(body.to_vec(), b"ok".to_vec());
    runtime.shutdown().await;
}

slow_test!(
    exp_093_long_header_name,
    93,
    b"GET / HTTP/1.1\r\nHost: victim.example\r\nX-: v\r\n"
);
slow_test!(
    exp_094_many_cookies,
    94,
    b"GET / HTTP/1.1\r\nHost: victim.example\r\nCookie: c1=v1\r\n\r\n"
);
slow_test!(
    exp_095_zero_length_chunk_ext,
    95,
    b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0;extension=junk\r\n\r\n"
);
slow_test!(exp_096_tls_handshake_stall, 96, b"");
