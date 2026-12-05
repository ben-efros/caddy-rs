//! L4 TCP parity test: pins caddy-rs's TCP stream handling (peek, SNI route, byte replay).
//!
//! Upstream Caddy v2.11.9 core has no `layer4` app and no L4/TCP support, so there is no upstream
//! L4 oracle to match — caddy-rs's L4/TCP is a caddy-l4-equivalent extension (see DIV-0162 and
//! the `apps.layer4` row in docs/compatibility/CONFIGURATION.md, tracking T-L4-004/T-L4-011 and
//! reviewed by T-COMPAT-069). This test pins caddy-rs's own documented ADR-030 TCP behaviour:
//! peek the leading bytes, route by SNI, and replay every byte to the handler exactly once.

use caddy_rs_l4::actions::{FallbackConfig, FallbackReason, PassthroughConfig, SniAction};
use caddy_rs_l4::context::{sniff, Sniffed, StreamContext};
use caddy_rs_l4::router::{RouteDefinition, SniRouter};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn passthrough(upstream: &str) -> SniAction {
    SniAction::Passthrough(PassthroughConfig::new(upstream).unwrap())
}

fn fallback() -> SniAction {
    SniAction::Fallback(FallbackConfig::new(FallbackReason::NoRoute))
}

fn router() -> SniRouter {
    SniRouter::new(
        vec![RouteDefinition::new("example.com", passthrough("127.0.0.1:443")).unwrap()],
        fallback(),
    )
    .unwrap()
}

/// Builds a minimal TLS ClientHello record carrying `sni` (empty = no SNI extension).
fn client_hello(sni: &str) -> Vec<u8> {
    let mut extensions = Vec::new();
    if !sni.is_empty() {
        let host = sni.as_bytes();
        let mut names = vec![0u8];
        names.extend_from_slice(&(host.len() as u16).to_be_bytes());
        names.extend_from_slice(host);
        let mut ext = Vec::new();
        ext.extend_from_slice(&(names.len() as u16).to_be_bytes());
        ext.extend_from_slice(&names);
        extensions.extend_from_slice(&0u16.to_be_bytes()); // extension type: server_name
        extensions.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&ext);
    }
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&[0x11u8; 32]); // random
    body.push(0); // empty session id
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // one cipher suite
    body.push(1); // one compression method
    body.push(0); // null compression
    if !extensions.is_empty() {
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
    }
    let mut handshake = vec![1u8]; // client_hello
    handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]); // u24
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16u8]; // handshake
    record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record version
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[tokio::test]
async fn tcp_peek_routes_by_sni_and_replays_every_byte() {
    let (mut client, server) = tokio::io::duplex(4096);
    let payload = client_hello("example.com");
    let tail = b"more tcp payload after the client hello";
    client.write_all(&payload).await.unwrap();
    client.write_all(tail).await.unwrap();
    drop(client);

    let mut ctx = StreamContext::new(server);
    let seen = ctx.peek_tls_record().await.expect("peek tls record");
    assert_eq!(seen, payload.as_slice());
    assert!(matches!(sniff(seen), Sniffed::Tls { .. }));

    let route = router().lookup(Some("example.com"));
    assert_eq!(route.action_kind(), "passthrough");

    // The handler must observe the connection from its first byte: prefix replayed, then the rest.
    let mut stream = ctx.into_prefixed_stream();
    let mut got = Vec::new();
    stream.read_to_end(&mut got).await.expect("read stream");
    let mut expected = payload.clone();
    expected.extend_from_slice(tail);
    assert_eq!(got, expected);
}

#[tokio::test]
async fn tcp_missing_or_unknown_sni_goes_to_fallback() {
    let router = router();
    assert_eq!(router.lookup(None).action_kind(), "fallback");
    assert_eq!(router.lookup(Some("")).action_kind(), "fallback");
    assert_eq!(
        router.lookup(Some("nope.example")).action_kind(),
        "fallback"
    );
}

#[tokio::test]
async fn tcp_non_tls_prefix_is_classified_and_preserved() {
    let (mut client, server) = tokio::io::duplex(4096);
    let request = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    client.write_all(request).await.unwrap();
    drop(client);

    let mut ctx = StreamContext::new(server);
    let seen = ctx.peek_tls_record().await.expect("peek prefix");
    assert!(matches!(sniff(seen), Sniffed::NonTls { .. }));

    let mut stream = ctx.into_prefixed_stream();
    let mut got = Vec::new();
    stream.read_to_end(&mut got).await.expect("read stream");
    assert_eq!(got, request);
}
