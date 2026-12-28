//! Automatic-HTTPS ALPN advertisement for HTTPS DNS resource records.
//!
//! Port of upstream Caddy's `httpsRRALPNs` (`modules/caddyhttp/autohttps.go:577`), which decides
//! the ALPN values a server advertises in HTTPS (SVCB type 65) resource records, together with
//! the protocol-resolution helpers it builds on:
//!
//! * [`ServerProtocols::protocol`] — Caddy's `Server.protocol` (`modules/caddyhttp/server.go:1330`),
//!   which consults `protocols` and per-listener `listen_protocols` overrides;
//! * [`ServerProtocols::protocols_with_defaults`] — Caddy's `protocolsWithDefaults`
//!   (`modules/caddyhttp/server.go:1344`);
//! * [`ServerProtocols::listener_protocols_with_defaults`] — Caddy's
//!   `listenerProtocolsWithDefaults` (`modules/caddyhttp/server.go:1351`);
//! * [`ordered_https_rr_alpn`] — `caddytls.OrderedHTTPSRRALPN`
//!   (`modules/caddytls/tls.go:770`), which orders the ALPN set h3-first, then Caddy's
//!   `defaultALPN` (`h2`, `http/1.1`; `modules/caddytls/connpolicy.go:1109`), then any
//!   remaining values sorted lexicographically.
//!
//! Upstream calls these from the automatic-HTTPS provisioning path
//! (`app.tlsApp.RegisterServerNames(echDomains, httpsRRALPNs(srv))`,
//! `modules/caddyhttp/autohttps.go:176`); this module owns the pure computation so the behaviour
//! is unit-testable without a live TLS app (parity port of
//! `modules/caddyhttp/autohttps_test.go`, T-COMPAT-078).

use std::collections::BTreeSet;

/// Caddy's default server `protocols` (`modules/caddyhttp/server.go:546`).
pub const DEFAULT_PROTOCOLS: [&str; 3] = ["h1", "h2", "h3"];

/// Caddy's default TLS ALPN list (`modules/caddytls/connpolicy.go:1109`); `OrderedHTTPSRRALPN`
/// appends it after `h3` to form its preferred order.
const DEFAULT_TLS_ALPN: [&str; 2] = ["h2", "http/1.1"];

/// The protocol-selection fields of an upstream `caddyhttp.Server`, reduced to what
/// [`https_rr_alpns`] consumes.
///
/// `protocols` mirrors `Server.Protocols` (Caddy `protocols`); an absent or empty list means Caddy's
/// defaults ([`DEFAULT_PROTOCOLS`]). `listen_protocols` mirrors `Server.ListenProtocols` (Caddy
/// `listen_protocols`); `None` means the field is unset (Caddy `nil`), which makes
/// [`ServerProtocols::protocol`] fall back to the server-wide protocol list. Each inner list is one
/// listener's protocol override; an empty entry means "inherit the server defaults".
#[derive(Debug, Clone, Default)]
pub struct ServerProtocols {
    /// Server-wide `protocols` option; `None`/empty means Caddy's defaults.
    pub protocols: Option<Vec<String>>,
    /// Per-listener `listen_protocols` overrides; `None` means the option is unset.
    pub listen_protocols: Option<Vec<Vec<String>>>,
}

impl ServerProtocols {
    /// Caddy's `protocolsWithDefaults` (`modules/caddyhttp/server.go:1344`): an absent or empty
    /// `protocols` list resolves to [`DEFAULT_PROTOCOLS`].
    pub fn protocols_with_defaults(&self) -> Vec<String> {
        match self.protocols.as_deref() {
            Some(protocols) if !protocols.is_empty() => protocols.to_vec(),
            _ => DEFAULT_PROTOCOLS.iter().map(|p| (*p).to_string()).collect(),
        }
    }

    /// Caddy's `listenerProtocolsWithDefaults` (`modules/caddyhttp/server.go:1351`): one
    /// listener's effective protocol list.
    ///
    /// An empty override inherits the server list. Otherwise the listed protocols are kept (in
    /// order, duplicates removed against the server list), and a non-empty entry selects the
    /// "inherit the defaults too" mode: every remaining server protocol is appended, preserving
    /// the server list's order.
    pub fn listener_protocols_with_defaults(&self, listen_protocols: &[String]) -> Vec<String> {
        let server_protocols = self.protocols_with_defaults();
        if listen_protocols.is_empty() {
            return server_protocols;
        }

        let mut inherit_defaults = false;
        let mut effective: Vec<String> =
            Vec::with_capacity(listen_protocols.len() + server_protocols.len());
        let mut remaining: BTreeSet<String> = server_protocols.iter().cloned().collect();
        for protocol in listen_protocols {
            if protocol.is_empty() {
                inherit_defaults = true;
                continue;
            }
            effective.push(protocol.clone());
            remaining.remove(protocol);
        }

        if inherit_defaults {
            for protocol in &server_protocols {
                if remaining.contains(protocol) {
                    effective.push(protocol.clone());
                }
            }
        }

        effective
    }

    /// Caddy's `Server.protocol` (`modules/caddyhttp/server.go:1330`): whether `proto` is
    /// configured/enabled on this server.
    ///
    /// With `listen_protocols` unset, only the server-wide list (or its defaults) is consulted.
    /// With `listen_protocols` set, the protocol is enabled if **any** listener offers it under
    /// [`Self::listener_protocols_with_defaults`].
    pub fn protocol(&self, proto: &str) -> bool {
        let Some(listeners) = self.listen_protocols.as_deref() else {
            return self.protocols_with_defaults().iter().any(|p| p == proto);
        };
        listeners.iter().any(|listen| {
            self.listener_protocols_with_defaults(listen)
                .iter()
                .any(|p| p == proto)
        })
    }
}

/// Upstream `httpsRRALPNs(srv)` (`modules/caddyhttp/autohttps.go:577`): the ALPN values this
/// server advertises in HTTPS DNS resource records.
///
/// Builds the enabled set from `h3`, `h2`, and `http/1.1` (the ALPN token for `h1`) via
/// [`ServerProtocols::protocol`], then orders it with [`ordered_https_rr_alpn`]. Cleartext-only
/// protocols such as `h2c` never contribute (they are not checked), so a server offering only
/// `h2c` yields an empty advertisement.
pub fn https_rr_alpns(protocols: &ServerProtocols) -> Vec<String> {
    let mut alpn: BTreeSet<String> = BTreeSet::new();
    if protocols.protocol("h3") {
        alpn.insert("h3".to_string());
    }
    if protocols.protocol("h2") {
        alpn.insert("h2".to_string());
    }
    if protocols.protocol("h1") {
        alpn.insert("http/1.1".to_string());
    }
    ordered_https_rr_alpn(&alpn).unwrap_or_default()
}

/// `caddytls.OrderedHTTPSRRALPN` (`modules/caddytls/tls.go:770`): order an ALPN set for HTTPS RR
/// advertisement — `h3` first, then [`DEFAULT_TLS_ALPN`] (`h2`, `http/1.1`), then any remaining
/// values sorted lexicographically. Returns `None` for an empty set (Caddy's `nil`).
pub fn ordered_https_rr_alpn(alpn: &BTreeSet<String>) -> Option<Vec<String>> {
    if alpn.is_empty() {
        return None;
    }

    let mut known_order: Vec<&str> = vec!["h3"];
    known_order.extend(DEFAULT_TLS_ALPN);
    let mut ordered: Vec<String> = Vec::with_capacity(alpn.len());
    for candidate in &known_order {
        if alpn.contains(*candidate) {
            ordered.push((*candidate).to_string());
        }
    }

    if ordered.len() == alpn.len() {
        return Some(ordered);
    }

    for candidate in alpn {
        if !known_order.contains(&candidate.as_str()) {
            ordered.push(candidate.clone());
        }
    }

    Some(ordered)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn ordered_rr_alpn_prefers_h3_then_h2_then_http_1_1() {
        // Upstream `OrderedHTTPSRRALPN` (modules/caddytls/tls.go:769-800).
        assert_eq!(
            ordered_https_rr_alpn(&set(&["http/1.1", "h2", "h3"])),
            Some(vec![
                "h3".to_string(),
                "h2".to_string(),
                "http/1.1".to_string()
            ])
        );
        assert_eq!(ordered_https_rr_alpn(&BTreeSet::new()), None);
    }

    #[test]
    fn ordered_rr_alpn_appends_unknown_values_sorted() {
        assert_eq!(
            ordered_https_rr_alpn(&set(&["zeta", "alpha", "h2"])),
            Some(vec![
                "h2".to_string(),
                "alpha".to_string(),
                "zeta".to_string()
            ])
        );
    }

    #[test]
    fn protocol_with_unset_listen_protocols_uses_defaults() {
        let server = ServerProtocols::default();
        assert!(server.protocol("h1") && server.protocol("h2") && server.protocol("h3"));
        assert!(!server.protocol("h2c"));

        let server = ServerProtocols {
            protocols: Some(vec!["h2c".to_string()]),
            listen_protocols: None,
        };
        assert_eq!(server.protocols_with_defaults(), vec!["h2c"]);
        assert!(server.protocol("h2c"));
        assert!(!server.protocol("h1"));
    }

    #[test]
    fn listen_protocols_empty_entry_inherits_server_defaults() {
        let server = ServerProtocols {
            protocols: Some(vec!["h1".to_string(), "h2".to_string()]),
            listen_protocols: Some(vec![vec!["".to_string(), "h3".to_string()]]),
        };
        // ["", "h3"] -> inherit mode: h3 kept, then remaining server protocols in order.
        assert_eq!(
            server.listener_protocols_with_defaults(&["".to_string(), "h3".to_string()]),
            vec!["h3".to_string(), "h1".to_string(), "h2".to_string()]
        );
    }
}
