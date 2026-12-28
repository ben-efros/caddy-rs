//! Parity tests for automatic-HTTPS HTTPS-RR ALPN advertisement (T-COMPAT-078).
//!
//! Port of upstream Caddy's `modules/caddyhttp/autohttps_test.go` (47 lines, three test cases)
//! against the caddy-rs port in [`caddy_rs_http::autohttps`]:
//!
//! * `TestHTTPSRRALPNsDefaultProtocols` (autohttps_test.go:8) — a default server advertises
//!   `["h3", "h2", "http/1.1"]` in HTTPS resource records.
//! * `TestHTTPSRRALPNsListenProtocolOverrides` (autohttps_test.go:19) — `listen_protocols`
//!   overrides are consulted per listener, with empty entries inheriting the server defaults.
//! * `TestHTTPSRRALPNsIgnoresH2COnly` (autohttps_test.go:38) — an `h2c`-only server advertises
//!   nothing (cleartext h2c never contributes an HTTPS-RR ALPN).
//!
//! Upstream calls the private `httpsRRALPNs(srv)` with a `*caddyhttp.Server`; the caddy-rs seam is
//! [`ServerProtocols`], the protocol-selection fields of that server. Classification: stock_compat
//! match — no stock_compat gating.

use std::collections::BTreeSet;

use caddy_rs_http::autohttps::{
    https_rr_alpns, ordered_https_rr_alpn, ServerProtocols, DEFAULT_PROTOCOLS,
};

/// Upstream `TestHTTPSRRALPNsDefaultProtocols`
/// (`external/caddy/modules/caddyhttp/autohttps_test.go:8-17`): `srv := &Server{}` — no
/// `protocols`, no `listen_protocols` — must advertise the full default set.
#[test]
fn https_rr_alpns_default_protocols() {
    let server = ServerProtocols::default();

    let got = https_rr_alpns(&server);
    let want = vec!["h3", "h2", "http/1.1"];

    assert_eq!(
        got, want,
        "unexpected ALPN values: got {got:?} want {want:?}"
    );
    // The defaults themselves come from upstream `defaultProtocols`
    // (modules/caddyhttp/server.go:546).
    assert_eq!(
        server.protocols_with_defaults(),
        DEFAULT_PROTOCOLS
            .iter()
            .map(|p| (*p).to_string())
            .collect::<Vec<_>>()
    );
}

/// Upstream `TestHTTPSRRALPNsListenProtocolOverrides`
/// (`external/caddy/modules/caddyhttp/autohttps_test.go:19-36`): server `protocols: [h1, h2]`
/// with `listen_protocols: [[h1], nil, {}, [h3, ""]]` — the `""` entry makes that listener
/// inherit the remaining server defaults, so `h3` comes back on and the advertisement is the
/// full default set again.
#[test]
fn https_rr_alpns_listen_protocol_overrides() {
    let server = ServerProtocols {
        protocols: Some(vec!["h1".to_string(), "h2".to_string()]),
        listen_protocols: Some(vec![
            vec!["h1".to_string()],
            vec![], // nil listener override: inherits the server list
            vec![], // empty listener override: same
            vec!["h3".to_string(), String::new()], // "" entry: inherit mode
        ]),
    };

    let got = https_rr_alpns(&server);
    let want = vec!["h3", "h2", "http/1.1"];

    assert_eq!(
        got, want,
        "unexpected ALPN values: got {got:?} want {want:?}"
    );
}

/// Upstream `TestHTTPSRRALPNsIgnoresH2COnly`
/// (`external/caddy/modules/caddyhttp/autohttps_test.go:38-47`): a server offering only cleartext
/// `h2c` contributes no HTTPS-RR ALPN at all.
#[test]
fn https_rr_alpns_ignores_h2c_only() {
    let server = ServerProtocols {
        protocols: Some(vec!["h2c".to_string()]),
        listen_protocols: None,
    };

    let got = https_rr_alpns(&server);
    assert!(
        got.is_empty(),
        "unexpected ALPN values: got {got:?} want none"
    );
}

/// Supplementary coverage of the ordering helper the ported tests funnel through:
/// `caddytls.OrderedHTTPSRRALPN` (`external/caddy/modules/caddytls/tls.go:769-800`) — `h3` first,
/// then Caddy's `defaultALPN` (`h2`, `http/1.1`; connpolicy.go:1109), then unknown values sorted.
#[test]
fn ordered_https_rr_alpn_matches_upstream_ordering() {
    let set =
        |values: &[&str]| -> BTreeSet<String> { values.iter().map(|v| (*v).to_string()).collect() };

    assert_eq!(
        ordered_https_rr_alpn(&set(&["http/1.1", "h2", "h3"])),
        Some(vec![
            "h3".to_string(),
            "h2".to_string(),
            "http/1.1".to_string()
        ])
    );
    assert_eq!(ordered_https_rr_alpn(&BTreeSet::new()), None);
    assert_eq!(
        ordered_https_rr_alpn(&set(&["zeta", "alpha", "h2"])),
        Some(vec![
            "h2".to_string(),
            "alpha".to_string(),
            "zeta".to_string()
        ])
    );
}
