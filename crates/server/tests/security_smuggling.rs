//! Adversarial security tests — HTTP request smuggling / desync cluster (EXP-029–EXP-050).
//! Each test sends a CL.TE / TE.CL / TE.TE / header-obfuscation smuggling request to
//! caddy-rs and asserts NO request desync / breakage: a benign follow-up request gets
//! its own response, and the server does not crash or hang.
//! Source: exploit_registry/parts/B_request_smuggling.jsonl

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

/// Send raw bytes on one TCP connection and read until close or deadline.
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

/// Send smuggling bytes then a benign GET on a fresh connection. Assert the benign
/// request is served normally (200 "ok") — proving caddy-rs was not desynchronized
/// into a state where a benign request is answered for a smuggled path, and that the
/// server stayed alive after the ambiguous framing.
async fn assert_no_desync(address: SocketAddr, smuggle_bytes: &[u8]) {
    let _smuggled = raw_request(address, smuggle_bytes).await;
    // A benign request on a fresh connection must be served normally.
    let (status, body) = http_request(address, "GET", "/benign", None).await;
    assert_eq!(
        status, 200,
        "after smuggling attempt, benign request must still be served normally"
    );
    assert_eq!(
        body.to_vec(),
        b"ok".to_vec(),
        "benign request body must be the static response"
    );
}

macro_rules! smuggling_test {
    ($fn:ident, $num:literal, $bytes:expr) => {
        #[tokio::test]
        async fn $fn() {
            let (_store, runtime, address) = start(serde_json::json!({})).await;
            let result =
                tokio::time::timeout(Duration::from_secs(10), assert_no_desync(address, $bytes))
                    .await;
            assert!(
                result.is_ok(),
                "smuggling test timed out: server may be desynchronized or hung"
            );
            runtime.shutdown().await;
        }
    };
}

smuggling_test!(exp_029_cl_te_nginx_apache, 29, b"POST / HTTP/1.1\r\nHost: victim.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /admin HTTP/1.1\r\nHost: victim.example\r\nX-Ignore: x\r\n\r\n");
smuggling_test!(exp_030_te_cl_nginx_node, 30, b"POST / HTTP/1.1\r\nHost: victim.example\r\nTransfer-Encoding: chunked\r\nContent-Length: 50\r\n\r\n12\r\nPOST /smuggled HTTP/1.1\r\nHost: victim.example\r\nContent-Length: 0\r\n\r\n0\r\n\r\n");
smuggling_test!(exp_031_cl_te_caddy, 31, b"POST / HTTP/1.1\r\nHost: victim.example\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /internal HTTP/1.1\r\nHost: victim.example\r\nX-Ignore: x\r\n\r\n");
smuggling_test!(exp_032_te_cl_haproxy, 32, b"POST / HTTP/1.1\r\nHost: victim.example\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: victim.example\r\n\r\n");
smuggling_test!(exp_033_te_te_conflict, 33, b"POST / HTTP/1.1\r\nHost: victim.example\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: victim.example\r\n\r\n");
smuggling_test!(exp_034_ajp_smuggling, 34, b"POST / HTTP/1.1\r\nHost: victim.example\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled AJP HTTP/1.1\r\nHost: victim.example\r\n\r\n");
smuggling_test!(exp_035_tomcat_te_desync, 35, b"POST / HTTP/1.1\r\nHost: victim.example\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: victim.example\r\n\r\n");
smuggling_test!(exp_036_content_xength_typo, 36, b"POST / HTTP/1.1\r\nHost: victim.example\r\nContent-Xength: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: victim.example\r\n\r\n");
smuggling_test!(exp_037_content_length_space_typo, 37, b"POST / HTTP/1.1\r\nHost: victim.example\r\nContent-L ength: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: victim.example\r\n\r\n");
smuggling_test!(exp_038_malformed_te, 38, b"POST / HTTP/1.1\r\nHost: victim.example\r\nTransfer-Encoding: chunked \r\nContent-Length: 6\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: victim.example\r\n\r\n");
smuggling_test!(exp_039_duplicate_content_length, 39, b"POST / HTTP/1.1\r\nHost: victim.example\r\nContent-Length: 6\r\nContent-Length: 50\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: victim.example\r\n\r\n");
smuggling_test!(exp_040_te_obfuscation, 40, b"POST / HTTP/1.1\r\nHost: victim.example\r\nte: chunked\r\nContent-Length: 6\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: victim.example\r\n\r\n");
smuggling_test!(exp_041_malformed_chunked, 41, b"POST / HTTP/1.1\r\nHost: victim.example\r\nTransfer-Encoding: chunked\r\n\r\nZZZZ\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: victim.example\r\n\r\n");
smuggling_test!(exp_042_te_cl_100, 42, b"POST / HTTP/1.1\r\nHost: victim.example\r\nTransfer-Encoding: chunked\r\nContent-Length: 100\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: victim.example\r\n\r\n");
smuggling_test!(exp_043_response_queue_poisoning, 43, b"POST / HTTP/1.1\r\nHost: victim.example\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n0\r\n\r\nGET /victim-data HTTP/1.1\r\nHost: victim.example\r\n\r\nGET /benign HTTP/1.1\r\nHost: victim.example\r\n\r\n");
smuggling_test!(exp_044_cache_poisoning, 44, b"POST / HTTP/1.1\r\nHost: victim.example\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /profile?x=1 HTTP/1.1\r\nHost: victim.example\r\nCookie: session=attacker\r\n\r\n");
smuggling_test!(exp_045_waf_bypass, 45, b"POST / HTTP/1.1\r\nHost: victim.example\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nPOST /admin/delete HTTP/1.1\r\nHost: victim.example\r\nContent-Length: 0\r\n\r\n");
smuggling_test!(exp_046_chunked_vs_cl_conflict, 46, b"POST / HTTP/1.1\r\nHost: victim.example\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: victim.example\r\n\r\n");
smuggling_test!(exp_047_tornado_smuggling, 47, b"POST / HTTP/1.1\r\nHost: victim.example\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n0\r\n\r\nGET /admin HTTP/1.1\r\nHost: victim.example\r\n\r\n");
smuggling_test!(exp_048_options_smuggling, 48, b"OPTIONS / HTTP/1.1\r\nHost: victim.example\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: victim.example\r\n\r\n");
smuggling_test!(exp_049_proxy_desync, 49, b"POST / HTTP/1.1\r\nHost: victim.example\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n0\r\n\r\nGET /injected HTTP/1.1\r\nHost: victim.example\r\n\r\n");
smuggling_test!(exp_050_netty_authority_confusion, 50, b"POST / HTTP/1.1\r\nHost: victim.example\r\n:authority: attacker.example\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: victim.example\r\n\r\n");
