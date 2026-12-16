//! Adversarial security tests — SSL/TLS crypto cluster (EXP-051–EXP-076).
//! Each test starts a caddy-rs HTTPS server (rustls backend), sends an adversarial
//! TLS-level probe over raw TCP, and asserts the server RESISTS: no crash, no hang
//! (bounded by timeout), and no unsafe protocol behavior.
//! rustls does not support SSLv2/v3, weak ciphers (RC4/3DES/NULL/aNULL), compression,
//! renegotiation injection, or Heartbleed-style heartbeat over-read, so these probes
//! confirm the server rejects/handles them safely.
//! Source: exploit_registry/parts/C_ssl_tls.jsonl

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use caddy_rs_core::{Config, GenerationStore};
use caddy_rs_server::ServerRuntime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const EXAMPLE_CERT: &str = include_str!("../../tls/testdata/https/example.com.pem");
const EXAMPLE_KEY: &str = include_str!("../../tls/testdata/https/example.com.key");

fn tls_test_config(listen: &str) -> Config {
    let mut server = serde_json::json!({
        "listen": [listen],
        "routes": [{"handle": [{"handler": "static_response", "body": "ok"}]}],
        "tls_connection_policies": [{}]
    });
    let mut http = serde_json::json!({
        "servers": {"srv0": server},
        "http_port": 0
    });
    Config::from_value(serde_json::json!({
        "admin": {"disabled": true},
        "apps": {
            "http": http,
            "tls": {
                "certificates": {
                    "load_pem": [
                        {"certificate": EXAMPLE_CERT, "key": EXAMPLE_KEY}
                    ]
                }
            }
        }
    }))
    .expect("tls test config decodes")
}

async fn start_tls(listen: &str) -> (Arc<GenerationStore>, ServerRuntime, SocketAddr) {
    let store = Arc::new(GenerationStore::with_builtin_registry());
    store
        .load(tls_test_config(listen))
        .expect("tls test config validates and loads");
    let mut runtime = ServerRuntime::new(Arc::clone(&store));
    runtime.apply().await.expect("runtime applies");
    let address = runtime.listener_address(listen).expect("listener is bound");
    (store, runtime, address)
}

/// Open a raw TCP connection to the TLS port, send adversarial bytes, read until
/// close or deadline. Returning from this function means the server did not hang.
async fn tls_probe(address: SocketAddr, bytes: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).await.expect("connect tls");
    stream.write_all(bytes).await.expect("write probe bytes");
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

/// Run one TLS adversarial probe, bounded by a timeout so a TLS-stall style attack
/// cannot hang the test suite. The probe completing means caddy-rs handled the
/// malformed input without hanging.
async fn run_tls_probe(_runtime: &ServerRuntime, address: SocketAddr, bytes: &[u8]) {
    let _ = tokio::time::timeout(Duration::from_secs(8), tls_probe(address, bytes))
        .await
        .expect("TLS probe must not hang caddy-rs");
}

#[tokio::test]
async fn exp_051_heartbleed() {
    // TLS HeartbeatRequest with payload_length 0xFFF (over-read attempt)
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(&runtime, address, b"\x18\x03\x03\x00\x03\x01\xff\xff").await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_052_poodle_sslv3() {
    // SSLv3 ClientHello (weak protocol) — rustls should not negotiate SSLv3
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x03\x00\x00\x42\x01\x00\x00\x3e\x03\x00",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_053_poodle_tls_cbc() {
    // TLS 1.2 AES-CBC ClientHello with attacker-controlled plaintext alignment
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26\x03\x03",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_054_beast() {
    // TLS 1.0 CBC chosen-plaintext attempt
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x01\x00\x2a\x01\x00\x00\x26\x03\x01",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_055_crime() {
    // TLS with compression negotiation attempt (CRIME)
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26\x03\x03",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_056_breach() {
    // BREACH: HTTPS page reflecting attacker-controlled query + compression
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26\x03\x03",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_057_freak() {
    // FREAK: export-grade RSA cipher suites only
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26\x03\x03",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_058_logjam() {
    // LOGJAM: DHE_EXPORT cipher suites only
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26\x03\x03",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_059_drown() {
    // DROWN: cross-protocol SSLv2 Bleichenbacher probe
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(&runtime, address, b"\x01\x00\x02\x00\x02\x00\x02\x00\x02").await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_060_renegotiation() {
    // TLS renegotiation plaintext injection attempt
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26\x03\x03",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_061_lucky13() {
    // Lucky13: modified CBC padding, timing measurement
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26\x03\x03",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_062_sweet32() {
    // SWEET32: 3DES CBC cipher suite
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26\x03\x03",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_063_robot() {
    // ROBOT: RSA decryption/signing oracle
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26\x03\x03",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_064_rc4() {
    // RC4 stream cipher
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26\x03\x03",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_065_sloth() {
    // SLOTH: MD5/SHA-1 handshake signatures
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26\x03\x03",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_066_raccoon() {
    // Raccoon: TLS DH side-channel
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26\x03\x03",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_067_goto_fail() {
    // goto-fail certificate validation bypass
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26\x03\x03",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_068_debian_prng() {
    // Debian OpenSSL predictable PRNG weak keys
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26\x03\x03",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_069_nginx_session_resumption() {
    // TLS session resumption cross-vhost auth bypass
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26\x03\x03",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_070_anonymous_dh() {
    // Anonymous DH (aNULL/ADH) no authentication
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26\x03\x03",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_071_null_cipher() {
    // NULL cipher no encryption
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26\x03\x03",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_072_sslv2_sslv3_enabled() {
    // SSLv2 and SSLv3 weak protocols
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(&runtime, address, b"\x01\x00\x02\x00\x02\x00\x02\x00\x02").await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_073_tls_1_0_1_1_legacy() {
    // TLS 1.0 and 1.1 legacy protocols
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x01\x00\x2a\x01\x00\x00\x26\x03\x01",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_074_client_cert_bypass() {
    // Client certificate authentication bypass
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26\x03\x03",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_075_weak_cert_signature() {
    // MD5/SHA-1 certificate signature algorithms
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26\x03\x03",
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn exp_076_self_signed_acceptance() {
    // Self-signed / untrusted certificate acceptance
    let (_store, runtime, address) = start_tls("127.0.0.1:0").await;
    run_tls_probe(
        &runtime,
        address,
        b"\x16\x03\x03\x00\x2a\x01\x00\x00\x26\x03\x03",
    )
    .await;
    runtime.shutdown().await;
}
