//! Automatic HTTPS: derive certificate subjects, provision certificates with the ACME issuer,
//! and describe the HTTP→HTTPS redirect/challenge listener requirements.
//!
//! This module is the policy/provisioning layer between Caddy's typed configuration and the
//! rustls server boundary in [`crate::tls_server`]. It deliberately stops at *plans* and
//! *certificates*: the server supervisor owns listener binding and HTTP request handling.
//!
//! # Default-on policy
//!
//! Like Caddy, automatic HTTPS is **on by default**: host matchers on a server that terminates
//! TLS are managed automatically, and HTTP requests for those hosts are redirected to HTTPS,
//! without requiring `apps.tls.automation` or `tls_connection_policies`. A server signals TLS by
//! listening on the effective HTTPS port (`apps.http.https_port`, default 443), by declaring
//! `tls_connection_policies`, or implicitly by listening on any non-HTTP port (Caddy treats a
//! host matcher on a non-HTTP listener port as HTTPS on that port; the redirect destination uses
//! the listener's own port, e.g. `https://example.com:8443`). Multiple non-standard HTTPS ports in
//! one server block and mixed cleartext/TLS listener ports fail loudly as ambiguous.
//!
//! Opt-outs mirror Caddy and are read from the typed server-level `automatic_https` before any
//! inference: `disable` (also emitted by the Caddyfile `auto_https off` global option),
//! `disable_redirects`, `disable_certificates`, `ignore_loaded_certificates`, `skip`, and
//! `skip_certificates`. `skip` is applied first, so a host listed there is neither certificate
//! subject nor redirect host and does not demand TLS; this is how adapted
//! `http://host:port` sites stay plaintext. The Caddyfile adapter/parser still lacks the global
//! `auto_https disable_certs` spelling, and the typed JSON field is `disable_certificates`.
//!
//! **No-CA policy:** ordinary public names use the default ACME issuer (Let's Encrypt). Local
//! names (localhost/*.local/*.internal/private IPs and other non-public subjects) use the
//! built-in internal CA automatically, so they work offline; `localhost`-style certificates are
//! self-signed by that CA. A public-name configuration with no reachable CA fails the apply
//! loudly and rolls back to the previous generation (Caddy instead keeps retrying in the
//! background). Tests inject a fake ACME transport through the server runtime's
//! `with_acme_transport` seam (or the provisioner seam) and never touch the network.
//!
//! # What is derived
//!
//! * **subjects**: host matchers of HTTP servers that terminate TLS (`tls_connection_policies`,
//!   the effective HTTPS port, or a non-HTTP listener port) plus
//!   `apps.tls.certificates.automate`, minus `automatic_https.skip`/`skip_certificates`;
//!   manually loaded certificates suppress automatic management unless
//!   `automatic_https.ignore_loaded_certificates` is set. Servers with `automatic_https.disable`
//!   are manual.
//! * **TLS ports**: listener ports the plan terminates TLS on, including implicitly-HTTPS
//!   non-standard ports, so the server supervisor can derive TLS without mutating the config.
//! * **policies**: `apps.tls.automation.policies` in order, matched by subject (empty subjects =
//!   catch-all, `*` wildcards supported). The first issuer in a policy becomes either an ACME
//!   issuer ([`crate::issuer::AcmeIssuerConfig`]) or Caddy's local internal CA
//!   ([`crate::internal_ca::InternalIssuer`]).
//! * **redirects**: HTTPS subjects of servers that do not disable redirects, plus a catch-all
//!   marker when an HTTPS server has a route without a host matcher.
//! * **HTTP listener requirement**: when redirects or managed subjects exist and the configuration
//!   has no cleartext listener on the HTTP port, the supervisor derives one (`:<http_port>`).
//!
//! # Provisioning
//!
//! Issuers configured with `trusted_roots_pem_files` (emitted from Caddy's `acme_ca_root`) get a
//! transport that trusts exactly those PEM roots for the CA HTTPS connection; unreadable/empty
//! files fail the generation loudly and explicit roots never fall back to the platform bundle.
//!
//! [`AutomaticHttpsProvisioner`] loads already-valid certificates from [`CertificateStorage`],
//! then obtains every missing subject through the policy's issuer: ACME ([`AcmeIssuer`], HTTP-01
//! via the shared [`Http01TokenStore`], or the configured DNS-01 provider) or the local internal
//! CA ([`InternalIssuer`], material persisted under Caddy's `pki/authorities/<ca-id>/` layout and
//! leaves under `certificates/<ca-id>/`). Results are added to a [`CertificateResolver`].
//!
//! For `tls internal` sites the provisioner exposes the local CA certificates through
//! [`AutomaticHttpsProvisioner::ca_certificates`] so a server can serve or install trust later;
//! trust installation itself is not done here (see the divergence register). The transport is
//! injectable, so tests (and embedders) drive the ACME path against a local fake CA without
//! network access.
//!
//! # Renewal
//!
//! After provisioning, [`AutomaticHttpsProvisioner::provision`] starts a generation-scoped
//! [`RenewalScheduler`] for the managed certificates (issuer-issued *and* reused from storage)
//! unless disabled with [`AutomaticHttpsProvisioner::with_renewal_scheduler`]. The scheduler is
//! wired to the returned [`CertificateResolver`] through a [`SharedCertificateStore`] publisher:
//!
//! * each due certificate is renewed through the automation policy's ACME or internal issuer
//!   (see the private renewal issuer router), persisted with [`CertificateStorage`] and only then
//!   swapped in;
//! * the publisher replaces the resolver's `Arc<CertifiedKey>` atomically, so a handshake already
//!   in flight keeps the certificate it resolved and new handshakes see the renewed one;
//! * failed renewals keep the old certificate serving and retry with exponential backoff;
//! * the scheduler lives in [`ProvisionedCertificates::renewals`]. It is owned by the generation:
//!   stop it with [`AutomaticHttpsRenewals::stop`]/[`AutomaticHttpsRenewals::abort`] (or simply
//!   drop it) when the generation is retired. Dropping aborts the background task so reloads cannot
//!   leak schedulers.
//!
//! Server adoption of this lifecycle (keeping `ProvisionedCertificates::renewals` alongside the
//! generation's listeners and stopping it on drain) is a follow-up wiring step. ARI-driven renewal
//! and on-demand TLS are not implemented.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde_json::Value;

use caddy_rs_core::config::{AutomationPolicy, Config, HttpApp, TlsApp};
use caddy_rs_core::listen::{ListenAddr, Network};

use crate::acme::ari::RenewalInfo;
use crate::acme::csr::CertificateKeyType;
use crate::acme::{AcmeClock, AcmeStorage, AcmeTransport, PollPolicy, TokioClock};
use crate::certificate::{Certificate, RenewalItem};
use crate::internal_ca::{CaCertificates, CaStorage, InternalIssuer, DEFAULT_CA_ID};
use crate::issuer::{AcmeIssuer, AcmeIssuerConfig, CertificateIssuer, IssuanceRequest};
use crate::renewal::{
    CertificatePublisher, RenewalClock, RenewalOutcome, RenewalPolicy, RenewalScheduler,
    RenewalSchedulerHandle, SharedCertificateStore, SystemClock,
};
use crate::solver::Http01TokenStore;
use crate::solver::{Http01Solver, TlsAlpn01Solver};
use crate::storage::{CertificateStorage, SelectedStorage, StoredCertificate};
use crate::tls_alpn::TlsAlpn01TokenStore;
use crate::tls_server::{CertificateResolver, TlsCertificate};
use crate::{Error, Result};
use tokio::sync::Mutex as AsyncMutex;

/// Caddy's default HTTP port for automatic HTTPS redirects/challenges.
pub const DEFAULT_HTTP_PORT: u16 = 80;

/// One automation policy that applies to the planned subjects.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AutomaticHttpsPolicy {
    /// Caddy subject patterns (empty = catch-all; `*` wildcards supported).
    pub subjects: Vec<String>,
    /// Issuer that should obtain certificates for these subjects.
    pub issuer: AutomaticHttpsIssuer,
    /// Whether the matching policy uses on-demand TLS (not supported by this build).
    pub on_demand: bool,
    /// Certificate key type from Caddy's automation policy `key_type` (default P-256).
    pub key_type: CertificateKeyType,
    /// Token-held certificate key named by the policy's `certificate_key`
    /// (`{"token": {"label": ..., "key_id": ...}}`); `None` = a fresh process-held key per
    /// issuance (T-TLS-101).
    pub certificate_key: Option<crate::certificate::TokenKeyRef>,
    /// Caddy's policy-level `disable_ocsp_stapling` (T-TLS-051).
    pub disable_ocsp_stapling: bool,
    /// Caddy's policy-level `must_staple` (requires a staple; validated by the OCSP stapler).
    pub must_staple: bool,
}

/// The issuer selected by an automation policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutomaticHttpsIssuer {
    /// Use an ACME issuer with this configuration.
    Acme(Box<AcmeIssuerConfig>),
    /// Caddy's internal/local CA (`tls internal`, `local_certs`).
    Internal,
}

impl Default for AutomaticHttpsIssuer {
    fn default() -> Self {
        AutomaticHttpsIssuer::Acme(Box::default())
    }
}

/// The automatic-HTTPS plan for one configuration generation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AutomaticHttpsPlan {
    /// Effective HTTP port (`apps.http.http_port`, default 80).
    pub http_port: u16,
    /// Effective HTTPS port (`apps.http.https_port`, default 443).
    pub https_port: u16,
    /// Certificate subjects to manage, lowercased and deduplicated.
    pub subjects: Vec<String>,
    /// Hosts that HTTP requests should be redirected to HTTPS for.
    pub redirect_hosts: Vec<String>,
    /// Whether a hostless HTTPS site exists, so every HTTP host should be redirected.
    pub redirect_all: bool,
    /// Whether HTTP→HTTPS redirects are enabled by this configuration.
    pub redirects_enabled: bool,
    /// Whether the supervisor must derive at least one HTTP listener on `http_port`
    /// (challenge/redirect serving) because the configuration does not already cover it.
    /// Equivalent to `!http_listeners.is_empty()`.
    pub needs_http_listener: bool,
    /// Derived cleartext redirect/challenge listener addresses, one per TLS bind address
    /// (`<bind-host>:<http_port>`, sorted, deduplicated).
    ///
    /// Mirrors Caddy's `autohttps.go`: every listen address of an automatic-HTTPS server gets a
    /// redirect server on the same network and host with the port replaced by `http_port`, so a
    /// site bound to `10.0.0.5:443` never opens a wildcard `:80`. Addresses already served by a
    /// configured cleartext listener on `http_port` are omitted (see [`derive_http_listeners`]).
    pub http_listeners: Vec<String>,
    /// Redirect bindings: for each redirect domain, the normalized bind hosts (`""` is the
    /// wildcard) of the sites that redirect it, restricted to the winning HTTPS port (T-TLS-109).
    /// Each derived or configured cleartext listener redirects only the domains bound to it.
    pub redirect_bindings: BTreeMap<String, Vec<String>>,
    /// Every normalized bind host a domain's site listens on (any port), used to scope the ACME
    /// HTTP-01 challenge answers per listener.
    pub site_bindings: BTreeMap<String, Vec<String>>,
    /// Bind hosts (with the HTTPS destination port) of servers that ask for a catch-all redirect
    /// (a hostless TLS site). Only listeners overlapping these answer unknown hosts.
    pub catch_all_bindings: Vec<(String, u16)>,
    /// Redirect hosts that come only from `apps.tls.certificates.automate` and so have no bind
    /// address: they derive no listener and are neither redirected nor challenged on any listener
    /// unless a catch-all site is configured (DIV-0172).
    pub unbound_hosts: Vec<String>,
    /// Listener ports that this plan terminates TLS on.
    ///
    /// Includes the configured HTTPS port and any implicitly-HTTPS non-standard listener port
    /// (Caddy treats a host matcher on a non-HTTP listener port as HTTPS on that port).
    pub tls_ports: Vec<u16>,
    /// HTTPS destination port per redirect host.
    ///
    /// Implicit HTTPS on a non-standard port redirects to that same port; ordinary sites redirect
    /// to [`Self::https_port`].
    pub redirect_ports: BTreeMap<String, u16>,
    /// HTTPS destination port for hostless/catch-all redirects.
    pub redirect_all_port: u16,
    /// Subjects whose loaded certificates must be ignored: renewals/issuance are forced even when
    /// a matching certificate is already loaded (`automatic_https.ignore_loaded_certificates`).
    pub force_reissue: Vec<String>,
    /// Automation policies in evaluation order.
    pub policies: Vec<AutomaticHttpsPolicy>,
    /// OCSP freshness scan interval from `apps.tls.automation.ocsp_interval` (default 1h).
    pub ocsp_check_interval: Duration,
    /// `apps.tls.disable_ocsp_stapling`: disables stapling for manually-managed certificates.
    pub manual_disable_ocsp_stapling: bool,
}

impl AutomaticHttpsPlan {
    /// The policy that applies to `subject` (first match, catch-all last by declaration order).
    pub fn policy_for(&self, subject: &str) -> Option<&AutomaticHttpsPolicy> {
        self.policies
            .iter()
            .find(|policy| policy_matches(&policy.subjects, subject))
    }

    /// The effective OCSP policy for a managed `subject` (T-TLS-051).
    ///
    /// Manual certificates loaded from `apps.tls.certificates` use
    /// `apps.tls.disable_ocsp_stapling` instead of the automation policy.
    pub fn ocsp_policy_for(&self, subject: &str) -> crate::ocsp::OcspPolicy {
        match self.policy_for(subject) {
            Some(policy) => crate::ocsp::OcspPolicy {
                enabled: !policy.disable_ocsp_stapling,
                must_staple: policy.must_staple,
                check_interval: self.ocsp_check_interval,
            },
            None => crate::ocsp::OcspPolicy {
                enabled: !self.manual_disable_ocsp_stapling,
                must_staple: false,
                check_interval: self.ocsp_check_interval,
            },
        }
    }

    /// Whether `host` should be redirected from HTTP to HTTPS.
    pub fn redirects_host(&self, host: &str) -> bool {
        if !self.redirects_enabled {
            return false;
        }
        if self.redirect_all {
            return true;
        }
        let host = normalize_host(host);
        self.redirect_hosts
            .iter()
            .any(|candidate| candidate == &host)
    }

    /// Caddy's automatic HTTP->HTTPS redirect `Location` for `host` and `path_and_query`.
    ///
    /// Mirrors `makeRedirRoute` in Caddy's `autohttps.go`: an explicit port is emitted only when
    /// the destination is not the configured HTTP/HTTPS port and is neither 80 nor 443. This is
    /// the location contract the server's redirect responder should use; it keeps the
    /// `redirect_ports` map as the actual HTTPS listener destination.
    pub fn redirect_location(&self, host: &str, path_and_query: &str) -> String {
        let host = normalize_host(host);
        let destination = self.redirect_ports.get(&host).copied().unwrap_or_else(|| {
            if self.redirect_all {
                self.redirect_all_port
            } else {
                self.https_port
            }
        });
        let mut location = format!("https://{host}");
        if destination != self.http_port
            && destination != self.https_port
            && destination != DEFAULT_HTTP_PORT
            && destination != 443
        {
            location.push(':');
            location.push_str(&destination.to_string());
        }
        location.push_str(path_and_query);
        location
    }

    /// The supervisor's derived HTTP listener keys (one per bind address), possibly empty.
    pub fn http_listeners(&self) -> &[String] {
        &self.http_listeners
    }

    /// Whether answers for a cleartext listener on `listen` must be scoped per connection by the
    /// connection's local address (a wildcard or `localhost` listener is reachable through
    /// several addresses), instead of once per listener.
    pub fn listener_needs_local_addr(listen: &str) -> bool {
        ListenAddr::parse(listen)
            .ok()
            .filter(|address| address.network == Network::Tcp)
            .and_then(|address| BindKey::parse(address.host()).ok())
            .is_some_and(|key| key.spans_addresses())
    }

    /// What a cleartext listener bound to one specific address (`listen`) may answer (T-TLS-109).
    ///
    /// Only sites bound to that address are redirected or challenged; everything else is left to
    /// the router, so a client cannot tell a site bound to a different address from an unknown
    /// host. Non-TCP, undecidable and multi-address listeners (see
    /// [`Self::listener_needs_local_addr`]) get an empty scope: those must use
    /// [`Self::scope_for_local_addr`] per connection.
    pub fn scope_for_listen(&self, listen: &str) -> RedirectScope {
        let Ok(address) = ListenAddr::parse(listen) else {
            return RedirectScope::default();
        };
        if address.network != Network::Tcp {
            return RedirectScope::default();
        }
        let Ok(listener) = BindKey::parse(address.host()) else {
            return RedirectScope::default();
        };
        if listener.spans_addresses() {
            return RedirectScope::default();
        }
        self.scope_where(|bound| {
            BindKey::parse(bound)
                .ok()
                .and_then(|key| listener.overlaps(&key))
                .unwrap_or(false)
        })
    }

    /// What a connection that arrived on the local address `local` may be answered with, for a
    /// wildcard or `localhost` listener. Sites bound to a wildcard answer everywhere; sites bound
    /// to an IP only on that IP; sites bound to `localhost` only on loopback. A site bound to a
    /// name is never matched (what it resolves to is unknown), so it fails closed. An IPv4-mapped
    /// IPv6 local address is treated as its IPv4 address.
    pub fn scope_for_local_addr(&self, local: IpAddr) -> RedirectScope {
        let local = match local {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            v4 => v4,
        };
        self.scope_where(|bound| {
            BindKey::parse(bound)
                .ok()
                .is_some_and(|key| key.serves_local(&local))
        })
    }

    /// Build a scope from a "does this site bind overlap the listener/connection" predicate.
    ///
    /// Hosts known only from `apps.tls.certificates.automate` have no bind address and are never
    /// included: they are answered only where a catch-all is configured.
    fn scope_where(&self, overlaps: impl Fn(&str) -> bool) -> RedirectScope {
        let mut scope = RedirectScope::default();
        if self.redirects_enabled {
            for (domain, binds) in &self.redirect_bindings {
                if binds.iter().any(|bound| overlaps(bound)) {
                    scope.redirect_hosts.push(domain.clone());
                    let port = self
                        .redirect_ports
                        .get(domain)
                        .copied()
                        .unwrap_or(self.https_port);
                    scope.host_ports.insert(domain.clone(), port);
                }
            }
            if let Some((_, port)) = self
                .catch_all_bindings
                .iter()
                .find(|(bound, _)| overlaps(bound))
            {
                scope.catch_all = true;
                scope.catch_all_port = *port;
            }
        }
        for (domain, binds) in &self.site_bindings {
            if binds.iter().any(|bound| overlaps(bound)) {
                scope.challenge_hosts.push(domain.clone());
            }
        }
        scope.challenge_any = scope.catch_all;
        scope.redirect_hosts.sort();
        scope.redirect_hosts.dedup();
        scope.challenge_hosts.sort();
        scope.challenge_hosts.dedup();
        scope
    }
}

/// The hosts one cleartext listener answers for (see [`AutomaticHttpsPlan::scope_for_listen`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RedirectScope {
    /// Hosts redirected to HTTPS on this listener.
    pub redirect_hosts: Vec<String>,
    /// HTTPS destination port per redirected host.
    pub host_ports: BTreeMap<String, u16>,
    /// Whether this listener redirects every host (a catch-all site is bound here).
    pub catch_all: bool,
    /// HTTPS destination port for catch-all redirects.
    pub catch_all_port: u16,
    /// Hosts whose ACME HTTP-01 challenge this listener may answer.
    pub challenge_hosts: Vec<String>,
    /// Whether this listener answers challenges for any host (a catch-all site is bound here).
    pub challenge_any: bool,
}

/// A TCP bind address reduced to its normalized host and port, as Caddy's `NetworkAddress`
/// carries them. The host is [`BindKey::listen_host`] (`""` for every wildcard spelling).
type BindAddr = (String, u16);

/// A normalized TCP bind host (T-TLS-109).
///
/// Every spelling of the wildcard (`""`, `0.0.0.0`, `::`, `[::]`, `::ffff:0.0.0.0`) is one
/// [`BindKey::Wildcard`]; IP literals compare as addresses (IPv4-mapped IPv6 collapses to IPv4);
/// `localhost` is modelled as the loopback pair it resolves to; any other name cannot be compared
/// statically against an address.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BindKey {
    Wildcard,
    Localhost,
    Ip(IpAddr),
    Name(String),
}

impl BindKey {
    fn parse(host: &str) -> std::result::Result<Self, String> {
        let host = host.trim().to_ascii_lowercase();
        let inner = match host.strip_prefix('[') {
            Some(rest) => rest
                .strip_suffix(']')
                .ok_or_else(|| format!("unterminated IPv6 literal `{host}`"))?,
            None => host.as_str(),
        };
        if inner.is_empty() {
            return Ok(BindKey::Wildcard);
        }
        if inner.contains('%') {
            return Err(format!(
                "zone-scoped IPv6 address `{inner}` is not supported for automatic HTTPS \
                 redirect derivation; bind the site to a plain IP literal or a wildcard"
            ));
        }
        if let Ok(ip) = inner.parse::<IpAddr>() {
            let ip = match ip {
                IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                    Some(v4) => IpAddr::V4(v4),
                    None => IpAddr::V6(v6),
                },
                v4 => v4,
            };
            if ip.is_unspecified() {
                return Ok(BindKey::Wildcard);
            }
            return Ok(BindKey::Ip(ip));
        }
        let name = inner.trim_end_matches('.');
        if name == "localhost" {
            Ok(BindKey::Localhost)
        } else {
            Ok(BindKey::Name(name.to_string()))
        }
    }

    /// The canonical host text of a listen address (`""` wildcard, IPv6 bracketed).
    fn listen_host(&self) -> String {
        match self {
            BindKey::Wildcard => String::new(),
            BindKey::Localhost => "localhost".to_string(),
            BindKey::Ip(IpAddr::V4(ip)) => ip.to_string(),
            BindKey::Ip(IpAddr::V6(ip)) => format!("[{ip}]"),
            BindKey::Name(name) => name.clone(),
        }
    }

    fn is_loopback_pair(ip: &IpAddr) -> bool {
        *ip == IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
            || *ip == IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
    }

    /// Whether the two binds share an address on one port; `None` when that cannot be decided
    /// statically (any name that is not identical: it resolves at bind time, where a real
    /// collision is a loud `EADDRINUSE`).
    fn overlaps(&self, other: &BindKey) -> Option<bool> {
        match (self, other) {
            (a, b) if a == b => Some(true),
            (BindKey::Name(_), _) | (_, BindKey::Name(_)) => None,
            (BindKey::Wildcard, _) | (_, BindKey::Wildcard) => Some(true),
            (BindKey::Ip(_), BindKey::Ip(_)) => Some(false),
            (BindKey::Localhost, BindKey::Ip(ip)) | (BindKey::Ip(ip), BindKey::Localhost) => {
                Some(BindKey::is_loopback_pair(ip))
            }
            _ => None,
        }
    }

    /// Whether a listener on `self` also serves everything a listener on `other` would. A
    /// wildcard does not cover a name: what the name resolves to is not known statically.
    fn covers(&self, other: &BindKey) -> bool {
        match (self, other) {
            (a, b) if a == b => true,
            (BindKey::Wildcard, BindKey::Name(_)) => false,
            (BindKey::Wildcard, _) => true,
            (BindKey::Localhost, BindKey::Ip(ip)) => BindKey::is_loopback_pair(ip),
            _ => false,
        }
    }

    /// Whether a listener on this bind can be reached through several local addresses, so its
    /// answers must be scoped per connection rather than per listener.
    fn spans_addresses(&self) -> bool {
        matches!(self, BindKey::Wildcard | BindKey::Localhost)
    }

    /// Whether a site bound to `self` is reachable on the local address `local`.
    fn serves_local(&self, local: &IpAddr) -> bool {
        match self {
            BindKey::Wildcard => true,
            BindKey::Localhost => BindKey::is_loopback_pair(local),
            BindKey::Ip(ip) => ip == local,
            BindKey::Name(_) => false,
        }
    }
}

fn http_port_error(message: String) -> Error {
    Error::TlsConfig {
        path: "apps.http.http_port".to_string(),
        message,
    }
}

/// One TCP listen address of a server before bind normalization: (index, parse result, port).
type RawBind = (usize, std::result::Result<BindKey, String>, u16);

/// Normalize a server's TCP binds, failing with the offending `listen[index]` path.
///
/// `strict` is set only where redirect/challenge listeners are actually derived from these binds;
/// elsewhere (`disable_redirects`, ephemeral `http_port` 0) an unsupported bind (zone-scoped or
/// malformed IPv6) is skipped, so it fails closed (no scope) instead of failing the whole plan.
fn resolve_binds(server_name: &str, raw: &[RawBind], strict: bool) -> Result<Vec<(BindKey, u16)>> {
    let mut out: Vec<(BindKey, u16)> = Vec::new();
    for (index, key, port) in raw {
        let key = match key.clone() {
            Ok(key) => key,
            Err(_) if !strict => continue,
            Err(message) => {
                return Err(Error::TlsConfig {
                    path: format!("apps.http.servers.{server_name}.listen[{index}]"),
                    message,
                })
            }
        };
        if !out.contains(&(key.clone(), *port)) {
            out.push((key, *port));
        }
    }
    Ok(out)
}

/// Caddy's `recordAutoHTTPSRedirectAddress` over bind addresses: a domain keeps the addresses of
/// one winning port (the first port seen, replaced by the HTTPS port once it appears) and every
/// distinct bind address on that port.
fn record_redirect_addr(
    addrs: &mut BTreeMap<String, Vec<BindAddr>>,
    domain: &str,
    addr: &BindAddr,
    https_port: u16,
) {
    let existing = addrs.entry(domain.to_string()).or_default();
    let Some(first) = existing.first() else {
        existing.push(addr.clone());
        return;
    };
    if addr.1 != first.1 {
        if addr.1 == https_port && first.1 != https_port {
            *existing = vec![addr.clone()];
        }
        return;
    }
    if !existing.contains(addr) {
        existing.push(addr.clone());
    }
}

/// Existing cleartext TCP listeners on `http_port` and whether an ephemeral (`http_port` 0)
/// cleartext listener exists.
///
/// At runtime every concrete-`http_port` TCP listener is cleartext (Caddy excludes the HTTP port
/// from TLS even with explicit policies) and runs the automatic-HTTPS pre-router, so each counts
/// as a configured redirect/challenge listener. Port 0 is an ephemeral test-harness value and
/// keeps the historical "any cleartext server" rule.
fn configured_http_listeners(http: &HttpApp, http_port: u16) -> Result<(Vec<BindKey>, bool)> {
    let mut configured = Vec::new();
    let mut ephemeral_cleartext = false;
    for server in http.servers.values() {
        let policies_present = server
            .tls_connection_policies
            .as_ref()
            .is_some_and(|policies| !policies.is_empty());
        for listen in &server.listen {
            let Ok(address) = ListenAddr::parse(listen) else {
                continue;
            };
            if address.network != Network::Tcp || address.port() != Some(http_port) {
                continue;
            }
            if http_port == 0 {
                if !policies_present {
                    ephemeral_cleartext = true;
                }
                continue;
            }
            // An unparseable (zone-scoped) cleartext listener has an empty scope at runtime, so
            // it cannot stand in for a derived listener and is not counted as one.
            if let Ok(key) = BindKey::parse(address.host()) {
                configured.push(key);
            }
        }
    }
    Ok((configured, ephemeral_cleartext))
}

/// Derive the per-bind-address redirect/challenge listeners (T-TLS-109).
///
/// `bind_hosts` are canonical bind hosts (`""` wildcard) of sites that need redirects/challenges;
/// `configured` are the existing cleartext listeners on `http_port`. A derived bind covered by
/// another derived bind (a wildcard covers every IP literal, `localhost` covers its loopback
/// pair) is dropped: the covering listener serves it, and the server scopes a covering listener's
/// answers per connection by local address so nothing leaks between addresses. A derived address
/// is suppressed only when a configured listener fully covers it; a partial overlap (a configured
/// `10.0.0.9:80` next to a derived `:80`) is a located error because sites on the other
/// addresses would silently lose their redirect/challenge service. Names are never compared
/// statically: a collision between names/addresses is a loud `EADDRINUSE` at bind time.
fn derive_http_listeners(
    bind_hosts: &BTreeSet<String>,
    configured: &[BindKey],
    http_port: u16,
) -> Result<Vec<String>> {
    let all: Vec<BindKey> = bind_hosts
        .iter()
        .map(|host| BindKey::parse(host).map_err(http_port_error))
        .collect::<Result<_>>()?;
    let derived: Vec<&BindKey> = all
        .iter()
        .filter(|key| !all.iter().any(|other| other != *key && other.covers(key)))
        .collect();
    let label = |key: &BindKey| format!("`{}:{http_port}`", key.listen_host());
    let mut out: Vec<String> = Vec::new();
    for key in derived {
        if configured.iter().any(|existing| existing.covers(key)) {
            continue;
        }
        if matches!(key, BindKey::Name(_)) && configured.contains(&BindKey::Wildcard) {
            // A configured wildcard listener answers by local IP address and never matches a
            // name-bound site, so suppressing the derived `<name>:<http_port>` listener would
            // silently drop that site's redirects, while binding it would collide with the
            // wildcard (`EADDRINUSE`). Refuse with a located error instead.
            return Err(http_port_error(format!(
                "the site bound to the name {} cannot be answered by the configured wildcard \
                 cleartext listener (it matches by IP address, not by name) and its own \
                 redirect listener would collide with it; bind the site to an IP literal or \
                 remove the wildcard listener",
                label(key)
            )));
        }
        if let Some(existing) = configured
            .iter()
            .find(|existing| existing.overlaps(key) == Some(true))
        {
            return Err(http_port_error(format!(
                "configured cleartext listener {} partially overlaps the derived redirect \
                 listener {}; make the configured listener cover it or use matching addresses",
                label(existing),
                label(key)
            )));
        }
        out.push(format!("{}:{http_port}", key.listen_host()));
    }
    out.sort();
    Ok(out)
}

/// Caddy's `recordAutoHTTPSRedirectAddress`: keep the first listener port for a name, but replace
/// it when the configured HTTPS port later appears (the canonical port wins).
fn record_redirect_port(ports: &mut BTreeMap<String, u16>, name: &str, port: u16, https_port: u16) {
    match ports.get(name) {
        None => {
            ports.insert(name.to_string(), port);
        }
        Some(existing) if *existing == port => {}
        Some(existing) if port == https_port && *existing != https_port => {
            ports.insert(name.to_string(), port);
        }
        Some(_) => {}
    }
}

/// Apply [`record_redirect_port`] over a listener list in declaration order.
fn caddy_redirect_port(ports: &[u16], https_port: u16) -> u16 {
    let mut winner: Option<u16> = None;
    for port in ports {
        match winner {
            None => winner = Some(*port),
            Some(existing) if existing == *port => {}
            Some(existing) if *port == https_port && existing != https_port => {
                winner = Some(*port);
            }
            Some(_) => {}
        }
    }
    winner.unwrap_or(https_port)
}

/// Derive the automatic-HTTPS plan for `config`.
///
/// Returns `Ok(None)` when there are no HTTP servers, every server disables automatic HTTPS, or
/// nothing qualifies (for example plain HTTP-only sites or fully skipped hosts).
pub fn plan(config: &Config) -> Result<Option<AutomaticHttpsPlan>> {
    let Some(http) = config.http() else {
        return Ok(None);
    };
    let tls = config.tls();
    let http_port = http.http_port.unwrap_or(DEFAULT_HTTP_PORT);
    let https_port = http
        .https_port
        .unwrap_or(crate::tls_server::DEFAULT_HTTPS_PORT);

    let mut policies = tls.map(parse_policies).transpose()?.unwrap_or_default();
    let explicit_policies = !policies.is_empty();
    let explicit_automate: Vec<String> = tls
        .and_then(tls_automate)
        .map(Vec::as_slice)
        .unwrap_or(&[])
        .to_vec();

    // Manually configured certificates suppress automatic management unless the server opts out
    // with `ignore_loaded_certificates` (Caddy checks its loaded-certificate cache; storage-loaded
    // certificates are additionally consulted during provisioning).
    let loaded_resolver = crate::tls_server::resolver_from_config(config)?;

    let mut subjects: Vec<String> = Vec::new();
    let mut redirect_hosts: Vec<String> = Vec::new();
    let mut redirect_all = false;
    let mut redirect_all_port = https_port;
    let mut redirect_ports: BTreeMap<String, u16> = BTreeMap::new();
    // Per-domain winning bind addresses ("" is Caddy's hostless catch-all), T-TLS-109.
    let mut redirect_addrs: BTreeMap<String, Vec<BindAddr>> = BTreeMap::new();
    let mut site_bindings: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut catch_all_bindings: Vec<(String, u16)> = Vec::new();
    let mut unbound_hosts: Vec<String> = Vec::new();
    let mut tls_ports: Vec<u16> = Vec::new();
    let mut force_reissue: Vec<String> = Vec::new();
    let mut internal_subjects: Vec<String> = Vec::new();
    let mut public_subjects: Vec<String> = Vec::new();
    let mut enabled_servers = 0usize;
    let mut explicit_skip_patterns: Vec<String> = Vec::new();

    for (server_name, server) in &http.servers {
        let auto = server.automatic_https.clone().unwrap_or_default();
        if auto.disable {
            continue;
        }
        enabled_servers += 1;
        explicit_skip_patterns.extend(auto.skip.iter().cloned());

        let mut ports: Vec<u16> = Vec::new();
        let mut raw_binds: Vec<RawBind> = Vec::new();
        for (index, listen) in server.listen.iter().enumerate() {
            let Ok(address) = ListenAddr::parse(listen) else {
                continue;
            };
            if address.network == Network::Tcp {
                if let Some(port) = address.port() {
                    if !ports.contains(&port) {
                        ports.push(port);
                    }
                    raw_binds.push((index, BindKey::parse(address.host()), port));
                }
            }
        }
        let policies_present = server
            .tls_connection_policies
            .as_ref()
            .is_some_and(|policies| !policies.is_empty());
        // Upstream (`modules/caddyhttp/autohttps.go:142-146`) installs an implicit TLS connection
        // policy when a server has no explicit policies and every listener is on the HTTPS port:
        // "it should be obvious that they want to use TLS without needing to specify one empty
        // policy to enable it". The effect here is that such a server still terminates TLS even
        // though it contributes no certificate subject, which is what makes `tls_ports` below
        // include the HTTPS port for a catch-all server (DIV-0165).
        let only_on_https_port = !ports.is_empty() && ports.iter().all(|port| *port == https_port);
        let implicit_tls_policy = !policies_present && only_on_https_port;
        let non_http_ports: Vec<u16> = ports
            .iter()
            .copied()
            .filter(|port| *port != http_port)
            .collect();
        if !ports.is_empty() && ports.iter().all(|port| *port == http_port) && !policies_present {
            // Caddy warns and disables automatic HTTPS for a server listening only on the HTTP
            // port; there is no TLS to manage. Explicit TLS connection policies keep the
            // pre-default-on behaviour for tests/embedders that use an ephemeral HTTP port for
            // TLS (reported residual: Caddy excludes the HTTP port even with explicit policies).
            continue;
        }
        let routes = serde_json::to_value(&server.routes).map_err(|error| {
            Error::Issuer(format!(
                "cannot inspect routes for automatic HTTPS: {error}"
            ))
        })?;
        let mut hosts = Vec::new();
        let mut catch_all = false;
        if let Some(routes) = routes.as_array() {
            collect_route_hosts(routes, &mut hosts, &mut catch_all);
        }

        // Server-level `automatic_https` is authoritative before any inference: hosts listed in
        // `skip` are not certificate subjects, not redirect hosts, and do not demand TLS. The
        // Caddyfile adapter emits this for explicit `http://host:port` site addresses.
        let unskipped: Vec<String> = hosts
            .iter()
            .filter_map(|host| {
                let host = normalize_host(host);
                if host.is_empty() || auto.skip.iter().any(|pattern| host_matches(pattern, &host)) {
                    None
                } else {
                    Some(host)
                }
            })
            .collect();

        if unskipped.is_empty() {
            // Caddy still enables HTTP->HTTPS redirects for a TLS server with no host matchers
            // (for example a catch-all HTTPS server with explicit TLS policies). The listener
            // port recorded for the catch-all route is the one HTTP redirects target.
            // The listener still terminates TLS under an implicit policy even though it
            // contributes no subject (autohttps.go:142-146, DIV-0165). This is independent of
            // whether a redirect is planned: a catch-all server with no explicit policies gets
            // TLS derivation but no redirect, so it does not by itself make a plan exist.
            if implicit_tls_policy && !tls_ports.contains(&https_port) {
                tls_ports.push(https_port);
            }
            if policies_present {
                tls_ports.extend(non_http_ports.iter().copied());
                if !auto.disable_redirects {
                    redirect_all = true;
                    redirect_all_port = caddy_redirect_port(&ports, https_port);
                    for (key, _) in resolve_binds(server_name, &raw_binds, http_port != 0)? {
                        let entry = (key.listen_host(), redirect_all_port);
                        if !catch_all_bindings.contains(&entry) {
                            catch_all_bindings.push(entry);
                        }
                    }
                }
            }
            continue;
        }

        let uses_tls = policies_present || implicit_tls_policy || !non_http_ports.is_empty();
        if !uses_tls {
            continue;
        }
        let bind_addrs: Vec<BindAddr> = resolve_binds(
            server_name,
            &raw_binds,
            !auto.disable_redirects && http_port != 0,
        )?
        .into_iter()
        .map(|(key, port)| (key.listen_host(), port))
        .collect();

        // Explicit TLS policies keep the historical redirect target (`apps.http.https_port`).
        // Default-on servers record every listener port with Caddy's winner algorithm so mixed
        // HTTP/HTTPS listeners and multiple non-standard HTTPS ports derive deterministically.
        // (Caddy also uses listener ports with explicit policies; adopting that is a server/hook
        // follow-up because it changes observable Location values in existing tests.)
        // A server with an implicit TLS policy listens only on the HTTPS port, which
        // `non_http_ports` deliberately excludes; record it so its listeners terminate TLS
        // (autohttps.go:142-146, DIV-0165).
        if implicit_tls_policy && !tls_ports.contains(&https_port) {
            tls_ports.push(https_port);
        }
        let (redirects_for_server, redirect_ports_for_server) = if policies_present {
            tls_ports.extend(non_http_ports.iter().copied());
            // Explicit TLS policies still get Caddy's redirects. Use the declared listener ports
            // like Caddy; keep the historical `apps.http.https_port` fallback for the ephemeral
            // port-0 test harness (a real Caddy listener on port 0 is not a typical deployment).
            let listener_ports = if ports.iter().all(|port| *port == 0) {
                vec![https_port]
            } else {
                ports.clone()
            };
            (!auto.disable_redirects, listener_ports)
        } else {
            tls_ports.extend(non_http_ports.iter().copied());
            (!auto.disable_redirects, ports.clone())
        };

        let disable_certs = auto.disable_certs;
        for host in unskipped {
            let skip_certs = auto
                .skip_certs
                .iter()
                .any(|pattern| host_matches(pattern, &host));
            if !disable_certs && !skip_certs && subject_qualifies_for_cert(&host) {
                let already_planned = subjects.iter().any(|subject| subject == &host);
                let loaded = loaded_resolver
                    .as_ref()
                    .is_some_and(|resolver| resolver.covers(&host));
                if loaded && !auto.ignore_loaded_certs {
                    // A manually loaded certificate already covers this name; Caddy keeps it and
                    // only redirects. The name is not added to automatic management.
                } else if !already_planned {
                    subjects.push(host.clone());
                    if auto.ignore_loaded_certs {
                        force_reissue.push(host.clone());
                    }
                    if subject_uses_internal_issuer(&host, explicit_policies) {
                        internal_subjects.push(host.clone());
                    } else {
                        public_subjects.push(host.clone());
                    }
                }
            }
            let sites = site_bindings.entry(host.clone()).or_default();
            for (bind_host, _) in &bind_addrs {
                if !sites.contains(bind_host) {
                    sites.push(bind_host.clone());
                }
            }
            if redirects_for_server {
                for port in &redirect_ports_for_server {
                    record_redirect_port(&mut redirect_ports, &host, *port, https_port);
                }
                for addr in &bind_addrs {
                    record_redirect_addr(&mut redirect_addrs, &host, addr, https_port);
                }
                if !redirect_hosts.contains(&host) {
                    redirect_hosts.push(host.clone());
                }
            }
        }
        if catch_all && redirects_for_server {
            // Caddy appends a hostless catch-all redirect for unknown hosts targeting the
            // configured HTTPS port; known hosts use their listener-derived port above.
            redirect_all = true;
            redirect_all_port = https_port;
            for (bind_host, _) in &bind_addrs {
                let entry = (bind_host.clone(), https_port);
                if !catch_all_bindings.contains(&entry) {
                    catch_all_bindings.push(entry);
                }
            }
        }
    }

    // Explicitly automated subjects (`apps.tls.certificates.automate`) are managed even when no
    // host matcher covers them (Caddy uses this for hosts sharing a server block with a hostless
    // address).
    for subject in &explicit_automate {
        let subject = normalize_host(subject);
        if subject.is_empty()
            || explicit_skip_patterns
                .iter()
                .any(|pattern| host_matches(pattern, &subject))
        {
            continue;
        }
        if !subjects.contains(&subject) {
            subjects.push(subject.clone());
            if subject_uses_internal_issuer(&subject, explicit_policies) {
                internal_subjects.push(subject.clone());
            } else {
                public_subjects.push(subject.clone());
            }
        }
        if !redirect_hosts.contains(&subject) {
            redirect_hosts.push(subject.clone());
            unbound_hosts.push(subject.clone());
            redirect_ports.entry(subject).or_insert(https_port);
        }
    }

    subjects.sort();
    subjects.dedup();
    redirect_hosts.sort();
    redirect_hosts.dedup();
    tls_ports.sort_unstable();
    tls_ports.dedup();
    force_reissue.sort();
    force_reissue.dedup();

    // Derive implicit automation policies for managed subjects that no configured policy matches.
    let unmatched = |subjects: &[String]| -> Vec<String> {
        subjects
            .iter()
            .filter(|subject| {
                !policies
                    .iter()
                    .any(|policy| policy_matches(&policy.subjects, subject))
            })
            .cloned()
            .collect()
    };
    let unmatched_internal = unmatched(&internal_subjects);
    let unmatched_public = unmatched(&public_subjects);
    if !unmatched_internal.is_empty() {
        policies.push(AutomaticHttpsPolicy {
            subjects: unmatched_internal,
            issuer: AutomaticHttpsIssuer::Internal,
            on_demand: false,
            key_type: CertificateKeyType::P256,
            certificate_key: None,
            disable_ocsp_stapling: false,
            must_staple: false,
        });
    }
    let needs_default_acme = !policies.iter().any(|policy| policy.subjects.is_empty())
        && (!unmatched_public.is_empty() || explicit_policies || !explicit_automate.is_empty());
    if needs_default_acme {
        // Caddy's default automation policy: public names use the default ACME issuers.
        policies.push(AutomaticHttpsPolicy {
            subjects: Vec::new(),
            issuer: AutomaticHttpsIssuer::Acme(Box::default()),
            on_demand: false,
            key_type: CertificateKeyType::P256,
            certificate_key: None,
            disable_ocsp_stapling: false,
            must_staple: false,
        });
    }

    if enabled_servers == 0 {
        // Every server opted out with `automatic_https.disable` (for example Caddyfile
        // `auto_https off`): automatic HTTPS is inert.
        return Ok(None);
    }
    if subjects.is_empty()
        && redirect_hosts.is_empty()
        && !redirect_all
        && policies.is_empty()
        && explicit_automate.is_empty()
    {
        return Ok(None);
    }

    let redirects_enabled = !redirect_hosts.is_empty() || redirect_all;

    // Caddy only creates the derived HTTP listeners while redirects are enabled: its redirect
    // servers double as the HTTP-01 challenge servers, and `auto_https disable_redirects` skips
    // creating them entirely (`modules/caddyhttp/autohttps.go:236-241`). Binding one just because
    // subjects need certificates made caddy-rs grab :80 on a config that Caddy serves on the
    // configured ports only.
    let http_listeners = if redirects_enabled && http_port != https_port {
        let (configured, ephemeral_cleartext) = configured_http_listeners(http, http_port)?;
        if http_port == 0 {
            // `http_port` 0 is the ephemeral test-harness port, not a deployable value: a derived
            // `<host>:0` key would collide with the TLS listener's own `<host>:0` key, so the
            // harness keeps the single wildcard `:0` listener (none when a cleartext server
            // already listens on an ephemeral port).
            if ephemeral_cleartext {
                Vec::new()
            } else {
                vec![":0".to_string()]
            }
        } else {
            let bind_hosts: BTreeSet<String> = redirect_addrs
                .values()
                .flatten()
                .map(|(host, _)| host.clone())
                .chain(catch_all_bindings.iter().map(|(host, _)| host.clone()))
                .collect();
            // Hosts known only from `apps.tls.certificates.automate` have no bind address, so
            // they derive no listener and are answered nowhere (DIV-0172).
            derive_http_listeners(&bind_hosts, &configured, http_port)?
        }
    } else {
        Vec::new()
    };
    let needs_http_listener = !http_listeners.is_empty();

    let ocsp_interval = match tls {
        Some(tls) => ocsp_check_interval(tls)?,
        None => crate::ocsp::DEFAULT_OCSP_CHECK_INTERVAL,
    };
    Ok(Some(AutomaticHttpsPlan {
        http_port,
        https_port,
        subjects,
        redirect_hosts,
        redirect_all,
        redirects_enabled,
        needs_http_listener,
        http_listeners,
        redirect_bindings: redirect_addrs
            .iter()
            .map(|(domain, addrs)| {
                (
                    domain.clone(),
                    addrs.iter().map(|(host, _)| host.clone()).collect(),
                )
            })
            .collect(),
        site_bindings,
        catch_all_bindings,
        unbound_hosts,
        tls_ports,
        redirect_ports,
        redirect_all_port,
        force_reissue,
        policies,
        ocsp_check_interval: ocsp_interval,
        manual_disable_ocsp_stapling: tls.map(|tls| tls.disable_ocsp_stapling).unwrap_or(false),
    }))
}

/// Whether `subject` can be issued by a CA (certmagic's `SubjectQualifiesForCert`).
fn subject_qualifies_for_cert(subject: &str) -> bool {
    let subject = subject.trim();
    !subject.is_empty()
        && !subject.starts_with('.')
        && !subject.ends_with('.')
        && (!subject.contains('*') || subject.starts_with("*.") || subject == "*")
        && !subject.contains([
            '(', ')', '[', ']', '{', '}', '<', '>', ' ', '\t', '\n', '"', '\\', '!', '@', '#', '$',
            '%', '^', '&', '|', ';', '\'', '+', '=',
        ])
}

/// Whether `subject` is internal (certmagic's `SubjectIsInternal`): localhost-style names,
/// `.local`/`.internal`/`.home.arpa` and private/link-local/loopback IPs. These get an internal
/// CA certificate by default so local sites work without any public CA.
fn subject_is_internal(subject: &str) -> bool {
    let subject = normalize_host(subject);
    subject == "localhost"
        || subject.ends_with(".localhost")
        || subject.ends_with(".local")
        || subject.ends_with(".internal")
        || subject.ends_with(".home.arpa")
        || subject_is_internal_ip(&subject)
}

/// Caddy assigns self-signed/internal certificates to IP addresses when no explicit automation
/// policies exist (public CAs do not issue for IPs through the default issuers); with explicit
/// policies an IP would go to whatever the policy says, so it is treated as public here.
fn subject_uses_internal_issuer(subject: &str, explicit_policies: bool) -> bool {
    subject_is_internal(subject) || (subject_is_ip(subject) && !explicit_policies)
}

fn subject_is_ip(subject: &str) -> bool {
    normalize_host(subject).parse::<IpAddr>().is_ok()
}

fn subject_is_internal_ip(subject: &str) -> bool {
    let Ok(address) = subject.parse::<IpAddr>() else {
        return false;
    };
    match address {
        IpAddr::V4(address) => {
            address.is_loopback()
                || address.is_private()
                || address.is_link_local()
                || address.is_unspecified()
        }
        IpAddr::V6(address) => {
            let segments = address.segments();
            address.is_loopback()
                || address.is_unspecified()
                || (segments[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (segments[0] & 0xffc0) == 0xfe80 // link local fe80::/10
        }
    }
}

fn tls_automate(tls: &TlsApp) -> Option<&Vec<String>> {
    tls.certificates
        .as_ref()
        .and_then(|certificates| certificates.automate.as_ref())
}

fn parse_policies(tls: &TlsApp) -> Result<Vec<AutomaticHttpsPolicy>> {
    let check_interval = ocsp_check_interval(tls)?;
    let mut policies = Vec::new();
    for (index, policy) in tls.automation_policies().iter().enumerate() {
        policies.push(parse_policy(policy, index, check_interval)?);
    }
    Ok(policies)
}

/// Parse `apps.tls.automation.ocsp_interval` (Caddy `caddy.Duration`): integer nanoseconds or a
/// Go duration string; defaults to one hour and rejects invalid values loudly.
fn ocsp_check_interval(tls: &TlsApp) -> Result<Duration> {
    let Some(raw) = tls
        .automation
        .as_ref()
        .and_then(|automation| automation.ocsp_interval.as_ref())
    else {
        return Ok(crate::ocsp::DEFAULT_OCSP_CHECK_INTERVAL);
    };
    let duration = match raw {
        serde_json::Value::Number(number) => {
            number.as_u64().map(Duration::from_nanos).ok_or_else(|| {
                Error::Issuer("apps.tls.automation.ocsp_interval: invalid duration".to_string())
            })?
        }
        serde_json::Value::String(text) => caddy_rs_core::parse_caddy_duration(text)
            .map(|duration| duration.as_duration())
            .map_err(|error| {
                Error::Issuer(format!("apps.tls.automation.ocsp_interval: {error}"))
            })?,
        _ => return Err(Error::Issuer(
            "apps.tls.automation.ocsp_interval: expected integer nanoseconds or a duration string"
                .to_string(),
        )),
    };
    if duration.is_zero() {
        return Ok(crate::ocsp::DEFAULT_OCSP_CHECK_INTERVAL);
    }
    Ok(duration)
}

/// Parse `apps.tls.automation.policies[i].certificate_key` into a token key reference.
///
/// Only a token-held key can be named; a fresh process-held key is expressed by omitting the
/// field. Anything else is rejected with a located error naming the config path (T-TLS-101).
fn parse_certificate_key(
    value: Option<&Value>,
    path: &str,
) -> Result<Option<crate::certificate::TokenKeyRef>> {
    let path = format!("{path}.certificate_key");
    let Some(value) = value else {
        return Ok(None);
    };
    let object = value.as_object().ok_or_else(|| {
        Error::Issuer(format!(
            "{path}: expected an object naming the certificate key source, e.g. \
             {{\"token\": {{\"label\": \"softHSM\", \"key_id\": \"example.com\"}}}}"
        ))
    })?;
    if object.contains_key("token") {
        if let Some(unknown) = object.keys().find(|key| key.as_str() != "token") {
            return Err(Error::Issuer(format!(
                "{path}.{unknown}: unsupported certificate key source field; \
                 `certificate_key` accepts only a `token` object"
            )));
        }
        let token = object
            .get("token")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                Error::Issuer(format!(
                    "{path}.token: expected an object with `label` and `key_id`"
                ))
            })?;
        if let Some(unknown) = token
            .keys()
            .find(|key| !matches!(key.as_str(), "label" | "key_id"))
        {
            return Err(Error::Issuer(format!(
                "{path}.token.{unknown}: unsupported token certificate key field; \
                 expected `label` and `key_id`"
            )));
        }
        let label = token
            .get("label")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|label| !label.is_empty())
            .ok_or_else(|| {
                Error::Issuer(format!(
                    "{path}.token.label: expected a non-empty PKCS#11 token label"
                ))
            })?;
        let key_id = token
            .get("key_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|key_id| !key_id.is_empty())
            .ok_or_else(|| {
                Error::Issuer(format!(
                    "{path}.token.key_id: expected a non-empty PKCS#11 key id (`CKA_LABEL` or \
                     hex `CKA_ID`)"
                ))
            })?;
        return Ok(Some(crate::certificate::TokenKeyRef::new(label, key_id)));
    }
    let named: Vec<&str> = object.keys().map(String::as_str).collect();
    Err(Error::Issuer(format!(
        "{path}: unsupported certificate key source `{}`; supported: a `token` object \
         ({{\"token\": {{\"label\": \"softHSM\", \"key_id\": \"example.com\"}}}})",
        named.join(", ")
    )))
}

/// Fail closed when a policy names a token-held `certificate_key` but the issuer that would issue
/// the certificate has no token signer: generating a process-held key instead would silently
/// ignore the configured key and write key material to disk (T-TLS-101).
fn require_token_key_source(
    plan: &AutomaticHttpsPlan,
    subject: &str,
    issuer_token_key: Option<&crate::certificate::TokenKeyRef>,
) -> Result<()> {
    if issuer_token_key.is_some() {
        return Ok(());
    }
    let Some((index, policy)) = plan
        .policies
        .iter()
        .enumerate()
        .find(|(_, policy)| policy_matches(&policy.subjects, subject))
    else {
        return Ok(());
    };
    let Some(named) = &policy.certificate_key else {
        return Ok(());
    };
    Err(Error::Fatal(format!(
        "apps.tls.automation.policies[{index}].certificate_key: token-backed certificate key \
         '{}' has no token signer configured; refusing to fall back to a process-held key",
        named.key_id
    )))
}

fn parse_policy(
    policy: &AutomationPolicy,
    index: usize,
    check_interval: Duration,
) -> Result<AutomaticHttpsPolicy> {
    let path = format!("apps.tls.automation.policies[{index}]");
    // OCSP experimental knobs either map to explicit policy flags or fail loudly; responder URL
    // overrides are not implemented and must never be dropped silently (T-TLS-051).
    let ocsp_policy = crate::ocsp::OcspPolicy::for_managed(policy, check_interval).map_err(
        |error| match error {
            crate::ocsp::OcspError::Unsupported(_message) => Error::Unsupported {
                path: format!("{path}.ocsp_overrides"),
                feature: "OCSP responder URL overrides (`ocsp_overrides`)".to_string(),
                tracking_id: "T-TLS-051",
            },
            other => Error::Issuer(format!("{path}: {other}")),
        },
    )?;
    if policy.get_certificate.is_some() {
        return Err(Error::Issuer(format!(
            "{path}.get_certificate module certificates are not implemented (AUTO-HTTPS-GET-CERT)"
        )));
    }
    if policy.on_demand {
        return Err(Error::Issuer(format!(
            "{path}.on_demand: on-demand TLS is not implemented (T-TLS-028)"
        )));
    }
    // Only the first issuer of a policy is honoured: Caddy tries the configured issuers in
    // order as a fallback chain, while this build supports one per policy. Choosing the first
    // issuer keeps the common single-issuer configuration exact and never silently skips a
    // configured issuer.
    let mut issuer = None;
    if let Some((issuer_index, module)) = policy.issuers.iter().enumerate().next() {
        let issuer_path = format!("{path}.issuers[{issuer_index}]");
        match module.module.as_deref() {
            Some("acme") => {
                let value = serde_json::to_value(module).map_err(|error| {
                    Error::Issuer(format!("{issuer_path}: cannot read issuer config: {error}"))
                })?;
                let config = AcmeIssuerConfig::from_json(&value)?;
                issuer = Some(AutomaticHttpsIssuer::Acme(Box::new(config)));
            }
            Some("internal") => {
                if !module.extra.is_empty() {
                    return Err(Error::NotImplemented {
                        feature: "internal CA issuer options in automation policies (T-TLS-031)",
                        tracking_id: "T-TLS-031",
                    });
                }
                issuer = Some(AutomaticHttpsIssuer::Internal);
            }
            Some(other) => {
                return Err(Error::Issuer(format!(
                    "{issuer_path}: issuer module `{other}` is not implemented for automatic HTTPS"
                )))
            }
            None => {
                return Err(Error::Issuer(format!(
                    "{issuer_path}: issuer module is missing its `module` field"
                )))
            }
        }
    }
    if policy.storage.is_some() {
        return Err(Error::Unsupported {
            path: format!("{path}.storage"),
            feature: "per-automation-policy TLS storage backends".to_string(),
            tracking_id: "T-TLS-068",
        });
    }
    let issuer = issuer.unwrap_or_else(|| {
        // Caddy's default issuers are the ACME issuers; this build defaults to Let's Encrypt.
        AutomaticHttpsIssuer::Acme(Box::default())
    });
    let key_type = match policy.key_type.as_deref() {
        Some(value) => CertificateKeyType::parse(value)
            .map_err(|error| Error::Issuer(format!("{path}.key_type: {error}")))?,
        None => CertificateKeyType::P256,
    };
    let certificate_key = parse_certificate_key(policy.certificate_key.as_ref(), &path)?;
    Ok(AutomaticHttpsPolicy {
        subjects: policy.subjects.clone(),
        issuer,
        on_demand: policy.on_demand,
        key_type,
        certificate_key,
        disable_ocsp_stapling: !ocsp_policy.enabled,
        must_staple: ocsp_policy.must_staple,
    })
}

fn collect_route_hosts(routes: &[Value], hosts: &mut Vec<String>, catch_all: &mut bool) {
    for route in routes {
        let mut route_has_host = false;
        if let Some(matcher_sets) = route.get("match").and_then(Value::as_array) {
            for matcher_set in matcher_sets {
                if let Some(host_list) = matcher_set.get("host").and_then(Value::as_array) {
                    for host in host_list.iter().filter_map(Value::as_str) {
                        route_has_host = true;
                        hosts.push(host.to_string());
                    }
                }
            }
        }
        if let Some(handlers) = route.get("handle").and_then(Value::as_array) {
            for handler in handlers {
                if handler.get("handler").and_then(Value::as_str) == Some("subroute") {
                    if let Some(nested) = handler.get("routes").and_then(Value::as_array) {
                        collect_route_hosts(nested, hosts, catch_all);
                    }
                }
            }
        }
        if !route_has_host {
            *catch_all = true;
        }
    }
}

/// Canonical host for matching: no port, no IPv6 brackets, no trailing dot, lowercase.
///
/// A bracketed literal keeps only what is inside the brackets; an unbracketed value with exactly
/// one colon is `host:port`; an unbracketed value with several colons is a bare IPv6 literal and
/// is left whole (stripping "the last segment" would corrupt the address).
fn normalize_host(host: &str) -> String {
    let host = host.trim();
    let host = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if host.matches(':').count() == 1 {
        host.split_once(':').map(|(host, _)| host).unwrap_or(host)
    } else {
        host
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn host_matches(pattern: &str, host: &str) -> bool {
    let pattern = normalize_host(pattern);
    let host = normalize_host(host);
    if pattern == host {
        return true;
    }
    match pattern.strip_prefix("*.") {
        Some(suffix) => host
            .strip_suffix(&format!(".{suffix}"))
            .is_some_and(|prefix| !prefix.is_empty() && !prefix.contains('.')),
        None => false,
    }
}

fn policy_matches(patterns: &[String], subject: &str) -> bool {
    patterns.is_empty()
        || patterns
            .iter()
            .any(|pattern| host_matches(pattern, subject))
}

// ---- provisioning ----------------------------------------------------------------------------

/// A resolver plus the certificates obtained during this provisioning pass.
#[derive(Debug)]
pub struct ProvisionedCertificates {
    /// Certificate resolver to install into the rustls server configuration.
    pub resolver: Arc<CertificateResolver>,
    /// Certificates obtained through the issuer during this pass.
    pub issued: Vec<Certificate>,
    /// Generation-scoped renewal scheduler for the managed certificates.
    ///
    /// `None` when no managed certificates exist. The scheduler is started by default; dropping
    /// this value stops it, so the owning generation must keep it alive for renewals to run (see
    /// the server-wiring notes in the module docs).
    pub renewals: Option<AutomaticHttpsRenewals>,
}

/// A started (or startable) renewal scheduler plus the shared store it renews into.
///
/// The scheduler publishes renewed certificates through a [`CertificatePublisher`] attached to the
/// [`CertificateResolver`] returned by [`AutomaticHttpsProvisioner::provision`], so a renewal
/// hot-swaps the rustls configuration atomically: in-flight handshakes keep the `Arc` they already
/// resolved and new handshakes use the renewed certificate.
///
/// Lifecycle: [`AutomaticHttpsRenewals::stop`]/[`AutomaticHttpsRenewals::abort`] stop the
/// background task explicitly; dropping the value also aborts it, which prevents leaked scheduler
/// tasks when a generation is retired without an explicit stop.
pub struct AutomaticHttpsRenewals {
    scheduler: Arc<RenewalScheduler>,
    store: Arc<SharedCertificateStore>,
    handle: StdMutex<Option<RenewalSchedulerHandle>>,
}

impl std::fmt::Debug for AutomaticHttpsRenewals {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AutomaticHttpsRenewals")
            .field("running", &self.is_running())
            .field("certificates", &self.store.len())
            .finish()
    }
}

impl AutomaticHttpsRenewals {
    fn new(scheduler: Arc<RenewalScheduler>, store: Arc<SharedCertificateStore>) -> Self {
        Self {
            scheduler,
            store,
            handle: StdMutex::new(None),
        }
    }

    /// The underlying scheduler (also usable via [`Self::run_once`] for deterministic tests).
    pub fn scheduler(&self) -> &Arc<RenewalScheduler> {
        &self.scheduler
    }

    /// The shared certificate store updated after each renewal.
    pub fn store(&self) -> &Arc<SharedCertificateStore> {
        &self.store
    }

    /// Whether the background renewal task is currently running.
    pub fn is_running(&self) -> bool {
        self.handle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|handle| !handle.is_finished())
    }

    /// Whether the background renewal task has finished (never started or stopped/aborted).
    pub fn is_finished(&self) -> bool {
        self.handle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(|handle| handle.is_finished())
            .unwrap_or(true)
    }

    /// Start the background task if it is not already running.
    ///
    /// Returns whether the task was started by this call.
    pub fn start(&self) -> bool {
        let mut handle = self
            .handle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if handle.is_some() || self.scheduler.is_stopped() {
            return false;
        }
        *handle = Some(self.scheduler.start());
        true
    }

    /// Stop the background task and wait for it to finish (idempotent).
    pub async fn stop(&self) {
        let handle = self
            .handle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(handle) = handle {
            handle.stop().await;
        }
    }

    /// Ask the background task to stop without waiting (idempotent).
    pub fn abort(&self) {
        let handle = self
            .handle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(handle) = handle {
            handle.abort();
        }
    }

    /// Renew every certificate that is due at `now` (deterministic tests and embedders with their
    /// own timer loop).
    pub async fn run_once(&self, now: SystemTime) -> Vec<RenewalOutcome> {
        self.scheduler.run_once(now).await
    }

    /// Earliest time the scheduler has work, taking failed-renewal backoff into account.
    pub fn next_renewal(&self, now: SystemTime) -> Option<RenewalItem> {
        self.scheduler.next_renewal(now)
    }

    /// Recent renewal outcomes (most recent last).
    pub fn history(&self) -> Vec<RenewalOutcome> {
        self.scheduler.history()
    }

    /// Certificates currently tracked for renewal.
    pub fn managed_certificates(&self) -> Vec<Arc<Certificate>> {
        self.store.certificates()
    }
}

impl Drop for AutomaticHttpsRenewals {
    fn drop(&mut self) {
        // Generation-scoped lifecycle: a generation that goes away without an explicit stop must
        // not leave its renewal task running.
        self.abort();
    }
}

/// Obtains missing certificates through the ACME issuer and loads persisted ones from storage.
pub struct AutomaticHttpsProvisioner {
    transport: Arc<dyn AcmeTransport>,
    root: PathBuf,
    challenge_tokens: Arc<Http01TokenStore>,
    tls_alpn01_tokens: Arc<TlsAlpn01TokenStore>,
    clock: Arc<dyn AcmeClock>,
    poll_policy: PollPolicy,
    /// Optional injected CA blob storage; when absent the internal CA is rooted at `root`
    /// (`InternalIssuer::from_data_directory`).
    internal_ca_storage: Option<Arc<dyn CaStorage>>,
    /// CA identifier used by the internal issuer (`local`, matching Caddy's default).
    internal_ca_name: String,
    /// Whether this provisioner has provisioned subjects from the internal CA.
    internal_ca_used: AtomicBool,
    /// Lazily constructed internal CA issuer (CA material loaded once per provisioner); shared
    /// with the renewal issuers so CA state and clock stay consistent.
    internal_issuer: Arc<AsyncMutex<Option<Arc<InternalIssuer>>>>,
    /// Snapshots of local CA certificates for trust installation/diagnostics.
    ca_certificates: StdMutex<BTreeMap<String, CaCertificates>>,
    /// Clock used by the renewal scheduler (system clock in production, manual in tests).
    renewal_clock: Arc<dyn RenewalClock>,
    /// Renewal policy (window, jitter, backoff) used by generation schedulers.
    renewal_policy: RenewalPolicy,
    /// Whether provisioning starts the generation's renewal scheduler by default.
    renewal_scheduler_enabled: bool,
    /// Clock used for internal CA validity windows (tests share a manual clock with renewals).
    internal_ca_clock: Arc<dyn RenewalClock>,
    /// Optional in-memory certificate cache shared with previous generations. When set, cached
    /// certificates are inserted into the resolver before storage is consulted and the renewal
    /// scheduler reuses this store instead of allocating a new one, so a reload does not re-issue
    /// certificates that are still valid.
    shared_certificate_store: Option<Arc<SharedCertificateStore>>,
    /// Storage backend selected from the configuration (`storage` module) or defaulted to the
    /// Caddy data directory (T-TLS-068).
    storage: SelectedStorage,
}

impl std::fmt::Debug for AutomaticHttpsProvisioner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AutomaticHttpsProvisioner")
            .field("root", &self.root)
            .field("storage", &self.storage)
            .field("internal_ca_name", &self.internal_ca_name)
            .field("internal_ca_storage", &self.internal_ca_storage.is_some())
            .finish_non_exhaustive()
    }
}

impl AutomaticHttpsProvisioner {
    /// Create a provisioner.
    ///
    /// `root` is Caddy's data directory (certificate and account storage); `challenge_tokens` is
    /// shared with the HTTP server so HTTP-01 validations can be answered.
    pub fn new(
        transport: Arc<dyn AcmeTransport>,
        root: impl Into<PathBuf>,
        challenge_tokens: Arc<Http01TokenStore>,
    ) -> Self {
        let root: PathBuf = root.into();
        Self {
            transport,
            root: root.clone(),
            challenge_tokens,
            tls_alpn01_tokens: Arc::new(TlsAlpn01TokenStore::new()),
            clock: Arc::new(TokioClock),
            poll_policy: PollPolicy::default(),
            internal_ca_storage: None,
            internal_ca_name: DEFAULT_CA_ID.to_string(),
            internal_ca_used: AtomicBool::new(false),
            internal_issuer: Arc::new(AsyncMutex::new(None)),
            ca_certificates: StdMutex::new(BTreeMap::new()),
            renewal_clock: Arc::new(SystemClock),
            renewal_policy: RenewalPolicy::default(),
            renewal_scheduler_enabled: true,
            internal_ca_clock: Arc::new(SystemClock),
            shared_certificate_store: None,
            storage: SelectedStorage::FileSystem { root },
        }
    }

    /// Share an in-memory certificate store with a previous generation.
    ///
    /// The caller should pass the store returned by the previous generation's
    /// [`AutomaticHttpsRenewals::store`]; provisioning then reuses those certificates before
    /// consulting storage, avoiding duplicate issuance on a config reload while in-flight
    /// handshakes keep the previous resolver alive.
    pub fn with_certificate_store(mut self, store: Arc<SharedCertificateStore>) -> Self {
        self.shared_certificate_store = Some(store);
        self
    }

    /// Select the certificate/account storage backend (T-TLS-068).
    ///
    /// Build this with [`SelectedStorage::from_config`] using the same Caddy data directory the
    /// server passes to [`Self::new`]; the default is `file_system` at the data directory.
    pub fn with_storage(mut self, storage: SelectedStorage) -> Self {
        self.storage = storage;
        self
    }

    /// The selected certificate/account storage backend.
    pub fn storage(&self) -> &SelectedStorage {
        &self.storage
    }

    /// Inject the blob storage used for internal CA material.
    ///
    /// Without this, the internal CA persists under `<data-dir>/pki/authorities/<ca-id>/` via
    /// [`InternalIssuer::from_data_directory`]. Leaf certificates always use the provisioner's
    /// data directory (`CertificateStorage`), matching the ACME path.
    pub fn with_internal_ca_storage(mut self, storage: Arc<dyn CaStorage>) -> Self {
        self.internal_ca_storage = Some(storage);
        self
    }

    /// Set the internal CA identifier used in the Caddy storage layout (default `local`).
    pub fn with_internal_ca_name(mut self, name: impl Into<String>) -> Self {
        self.internal_ca_name = name.into();
        self
    }

    /// Override the clock used for certificate validity of internal-CA leaves.
    ///
    /// Tests share a [`ManualClock`](crate::renewal::ManualClock) between this and
    /// [`Self::with_renewal_clock`] so internal leaf renewal is deterministic.
    pub fn with_internal_ca_clock(mut self, clock: Arc<dyn RenewalClock>) -> Self {
        self.internal_ca_clock = clock;
        self
    }

    /// Override the renewal scheduler clock (production uses [`SystemClock`]; tests use
    /// [`ManualClock`](crate::renewal::ManualClock)).
    pub fn with_renewal_clock(mut self, clock: Arc<dyn RenewalClock>) -> Self {
        self.renewal_clock = clock;
        self
    }

    /// Override the renewal policy (renewal window, jitter, exponential backoff).
    pub fn with_renewal_policy(mut self, policy: RenewalPolicy) -> Self {
        self.renewal_policy = policy;
        self
    }

    /// Enable/disable automatically starting the renewal scheduler after provisioning.
    ///
    /// Disabling is intended for embedders that drive [`AutomaticHttpsRenewals::run_once`] with
    /// their own timer loop and for deterministic tests; a scheduler is still returned so those
    /// callers can start it later with [`AutomaticHttpsRenewals::start`].
    pub fn with_renewal_scheduler(mut self, enabled: bool) -> Self {
        self.renewal_scheduler_enabled = enabled;
        self
    }

    /// Local CA certificates recorded during this provisioner's lifetime.
    ///
    /// Empty until a generation with an internal-CA policy has been provisioned (or
    /// [`Self::ca_certificates`] was called after such a provision). The entries are root +
    /// intermediate chains suitable for trust installation by a server/CLI layer.
    pub fn recorded_ca_certificates(&self) -> Vec<CaCertificates> {
        self.ca_certificates
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .cloned()
            .collect()
    }

    /// Local CA certificates for trust installation, loading/recording them on first use.
    ///
    /// Returns an empty vector when no internal-CA policy has been provisioned. This is the
    /// accessor a server/CLI uses to install the local root (`root_pem`/`root_der`); trust
    /// installation and `/pki` endpoints are follow-up work.
    pub async fn ca_certificates(&self) -> Result<Vec<CaCertificates>> {
        if self.internal_ca_used.load(Ordering::Acquire)
            && self
                .ca_certificates
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_empty()
        {
            let issuer = self.internal_issuer().await?;
            self.record_ca_certificates(&issuer).await?;
        }
        Ok(self.recorded_ca_certificates())
    }

    async fn internal_issuer(&self) -> Result<Arc<InternalIssuer>> {
        cached_internal_issuer(
            &self.internal_issuer,
            &self.internal_ca_storage,
            self.storage.certificate_storage(),
            &self.root,
            &self.internal_ca_name,
            &self.internal_ca_clock,
        )
        .await
    }

    async fn record_ca_certificates(&self, issuer: &InternalIssuer) -> Result<()> {
        let certificates = issuer.ca_certificates().await.map_err(|error| {
            Error::Issuer(format!(
                "automatic HTTPS: cannot initialize the internal CA `{}`: {error}",
                issuer.name
            ))
        })?;
        self.ca_certificates
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(issuer.name.clone(), certificates);
        Ok(())
    }

    /// The TLS-ALPN-01 challenge-certificate store shared with every issuer this provisioner
    /// builds.
    ///
    /// The server's TLS listeners must use it (with [`crate::tls_alpn::AcmeTlsAlpnResolver`] and
    /// [`crate::tls_server::TlsServerOptions::with_acme_tls_alpn`]) so `acme-tls/1` handshakes are
    /// answered while an order is validated.
    pub fn tls_alpn01_token_store(&self) -> &Arc<TlsAlpn01TokenStore> {
        &self.tls_alpn01_tokens
    }

    /// Override the polling clock (tests use a no-sleep clock).
    pub fn with_clock(mut self, clock: Arc<dyn AcmeClock>) -> Self {
        self.clock = clock;
        self
    }

    /// Override the order/authorization polling policy.
    pub fn with_poll_policy(mut self, poll_policy: PollPolicy) -> Self {
        self.poll_policy = poll_policy;
        self
    }

    /// The data directory used for account and certificate storage.
    pub fn root(&self) -> &std::path::Path {
        &self.root
    }

    /// Load persisted, still-valid certificates and obtain every missing planned subject.
    ///
    /// After provisioning, a generation-scoped [`RenewalScheduler`] is started (unless disabled
    /// with [`Self::with_renewal_scheduler`]) for every managed certificate; it renews due
    /// certificates through the policy's ACME or internal issuer and hot-swaps them into the
    /// returned resolver. Drop/stop [`ProvisionedCertificates::renewals`] when the generation is
    /// retired.
    pub async fn provision(
        &self,
        plan: &AutomaticHttpsPlan,
        base_resolver: Option<CertificateResolver>,
    ) -> Result<ProvisionedCertificates> {
        let storage = self.storage.certificate_storage();
        let resolver = base_resolver.unwrap_or_default();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut managed: Vec<Certificate> = Vec::new();
        for key in storage.list("").await? {
            let Some(stored) = CertificateStorage::load(storage.as_ref(), &key).await? else {
                continue;
            };
            if stored.not_after_unix <= now {
                continue;
            }
            let issuer_label = key.split('/').next().unwrap_or("loaded").to_string();
            if let Ok(certificate) = stored_to_certificate(&stored, &issuer_label) {
                if plan.subjects.iter().any(|subject| {
                    certificate
                        .domains
                        .iter()
                        .any(|domain| host_matches(domain, subject))
                }) {
                    managed.push(certificate);
                }
            }
            let certificate = TlsCertificate::from_stored_with_source(
                &stored,
                Some(format!("storage key {key}")),
            )?;
            resolver.insert(certificate)?;
        }

        // Reuse the previous generation's in-memory certificates first. This is what keeps a
        // reload from re-issuing certificates when the data directory or transport is transiently
        // unavailable; storage is still consulted below for certificates absent from the cache.
        if let Some(shared_store) = &self.shared_certificate_store {
            for certificate in shared_store.certificates() {
                resolver.insert(TlsCertificate::from_cache_certificate_with_source(
                    &certificate,
                    Some(format!("certificate cache ({})", certificate.issuer)),
                )?)?;
                if plan.subjects.iter().any(|subject| {
                    certificate
                        .domains
                        .iter()
                        .any(|domain| host_matches(domain, subject))
                }) && !managed.iter().any(|existing| {
                    existing.domains == certificate.domains
                        && existing.not_after == certificate.not_after
                }) {
                    managed.push((*certificate).clone());
                }
            }
        }

        // Internal-CA policies load (or generate) the local CA before any subject is examined, so
        // a restart that reuses persisted leaves still exposes the CA certificates for trust
        // installation and CA errors surface before partial provisioning.
        if plan
            .policies
            .iter()
            .any(|policy| matches!(policy.issuer, AutomaticHttpsIssuer::Internal))
        {
            self.internal_ca_used.store(true, Ordering::Release);
            let issuer = self.internal_issuer().await?;
            self.record_ca_certificates(&issuer).await?;
        }

        let mut issued = Vec::new();
        for subject in &plan.subjects {
            if resolver.covers(subject)
                && !plan.force_reissue.iter().any(|forced| forced == subject)
            {
                continue;
            }
            let policy = match plan.policy_for(subject) {
                Some(policy) => policy,
                None => {
                    tracing::warn!(
                        %subject,
                        "automatic HTTPS: no automation policy matches subject; skipping"
                    );
                    continue;
                }
            };
            if policy.on_demand {
                tracing::warn!(
                    %subject,
                    "automatic HTTPS: on-demand TLS is not implemented (T-TLS-028); skipping"
                );
                continue;
            }
            match self.obtain_subject(plan, subject).await {
                Ok(certificate) => {
                    resolver.insert(TlsCertificate::from_cache_certificate_with_source(
                        &certificate,
                        Some(format!("issued for {subject}")),
                    )?)?;
                    managed.push(certificate.clone());
                    issued.push(certificate);
                }
                Err(Error::Fatal(error)) => {
                    // Hard provisioning error (token-signer missing, transport trust failure,
                    // missing trusted-root file, ...): fail the apply immediately, no placeholder.
                    return Err(Error::Fatal(error));
                }
                Err(error @ Error::Issuer(_)) => {
                    // Soft issuer rejection (rate limit, DNS not yet pointed, policy rejection,
                    // unreachable CA, ...). Do not fail the whole apply: serve a self-signed
                    // placeholder for it and let the generation-scoped [`RenewalScheduler`] retry
                    // issuance in the background with bounded backoff, hot-swapping the real
                    // certificate when it is obtained.
                    tracing::warn!(
                        %subject,
                        %error,
                        "automatic HTTPS: issuer rejected subject; serving placeholder and retrying in background"
                    );
                    if let Ok(placeholder) = self.placeholder_certificate(subject) {
                        if let Ok(()) =
                            resolver.insert(TlsCertificate::from_cache_certificate_with_source(
                                &placeholder,
                                Some(format!("placeholder for {subject}")),
                            )?)
                        {
                            managed.push(placeholder);
                        }
                    }
                }
                Err(Error::Acme(acme_error)) => {
                    if matches!(
                        acme_error.as_ref(),
                        crate::acme::AcmeError::Problem { .. }
                            | crate::acme::AcmeError::UnexpectedStatus { .. }
                    ) {
                        // Soft: the ACME server rejected this subject (problem document or
                        // non-problem error status). Serve a placeholder and let the
                        // RenewalScheduler retry in the background.
                        tracing::warn!(
                            %subject,
                            %acme_error,
                            "automatic HTTPS: ACME server rejected subject; serving placeholder and retrying in background"
                        );
                        if let Ok(placeholder) = self.placeholder_certificate(subject) {
                            if let Ok(()) =
                                resolver.insert(TlsCertificate::from_cache_certificate_with_source(
                                    &placeholder,
                                    Some(format!("placeholder for {subject}")),
                                )?)
                            {
                                managed.push(placeholder);
                            }
                        }
                    } else {
                        // Hard: ACME transport/decode/account failure — no amount of retrying
                        // will fix a broken transport or missing account key.
                        return Err(Error::Acme(acme_error));
                    }
                }
                Err(other) => {
                    // Any other hard error (storage, I/O, TLS config, certificate, ...): fail
                    // the apply immediately.
                    return Err(other);
                }
            }
        }

        let resolver = Arc::new(resolver);
        let renewals = self.start_renewals(plan, Arc::clone(&resolver), managed)?;
        Ok(ProvisionedCertificates {
            resolver,
            issued,
            renewals,
        })
    }

    async fn obtain_subject(
        &self,
        plan: &AutomaticHttpsPlan,
        subject: &str,
    ) -> Result<Certificate> {
        let policy = plan.policy_for(subject).ok_or_else(|| {
            Error::Issuer(format!(
                "automatic HTTPS: no automation policy matches subject `{subject}`"
            ))
        })?;
        match &policy.issuer {
            AutomaticHttpsIssuer::Internal => {
                let issuer = self.internal_issuer().await?;
                require_token_key_source(
                    plan,
                    subject,
                    issuer.certificate_key_source().token_ref(),
                )?;
                issuer
                    .obtain(&IssuanceRequest {
                        domains: vec![subject.to_string()],
                        internal: true,
                        key_type: policy.key_type,
                    })
                    .await
                    .map_err(|error| {
                        Error::Issuer(format!(
                            "automatic HTTPS: cannot obtain a local-CA certificate for \
                             `{subject}`: {error}"
                        ))
                    })
            }
            AutomaticHttpsIssuer::Acme(config) => {
                // The ACME issuer built for this path is process-held; a token-backed policy key
                // must fail closed instead of silently issuing with a generated key.
                require_token_key_source(plan, subject, None)?;
                obtain_acme_certificate(
                    config,
                    &[subject.to_string()],
                    policy.key_type,
                    &self.transport,
                    &self.storage,
                    &self.challenge_tokens,
                    &self.tls_alpn01_tokens,
                    &self.clock,
                    &self.poll_policy,
                )
                .await
            }
        }
    }

    /// Build a self-signed placeholder certificate for `subject` so the server keeps serving
    /// (listeners bound; cleartext and the ACME challenge endpoints available) while the
    /// generation-scoped [`RenewalScheduler`] retries real issuance in the background with bounded
    /// backoff. The placeholder chain is replaced on the first successful issuance, which the
    /// scheduler hot-swaps into the resolver through its [`CertificatePublisher`].
    ///
    /// `not_before == not_after == now` makes the placeholder due immediately, so
    /// `RenewalScheduler::run_once` retries issuance on its next tick instead of waiting for a
    /// renewal window.
    /// Build a placeholder certificate for `subject` so the server keeps serving (listeners bound;
    /// cleartext and the ACME challenge endpoints available) while the generation-scoped
    /// [`RenewalScheduler`] retries real issuance in the background with bounded backoff.
    ///
    /// The placeholder is an ephemeral, structurally valid cert+key pair (built from the crate's
    /// own test fixtures) so a TLS handshake can complete. It is replaced on the first successful
    /// issuance, which the scheduler hot-swaps into the resolver through its
    /// [`CertificatePublisher`]. `not_before == not_after == now` makes it due immediately so the
    /// scheduler retries real issuance on its next tick instead of waiting for a renewal window.
    fn placeholder_certificate(&self, subject: &str) -> Result<Certificate> {
        let now = SystemTime::now();
        let pem = include_str!("../testdata/https/example.com.pem");
        let chain = crate::tls_server::certificates_from_pem(pem).map_err(|error| {
            Error::Issuer(format!("placeholder chain for {subject} failed: {error}"))
        })?;
        let key_pem = include_str!("../testdata/https/example.com.key");
        let private_key_der = Self::private_key_der_from_pem(key_pem).map_err(|error| {
            Error::Issuer(format!("placeholder key for {subject} failed: {error}"))
        })?;
        Ok(Certificate {
            domains: vec![subject.to_string()],
            cert_chain_der: chain.iter().map(|der| der.as_ref().to_vec()).collect(),
            private_key_der,
            not_before: now,
            not_after: now,
            issuer: "placeholder".to_string(),
        })
    }

    /// Extract the PKCS#8/SEC1 private-key DER from a PEM block using `pem-rfc7468`, which is
    /// already a dependency of this crate.
    fn private_key_der_from_pem(pem: &str) -> Result<Vec<u8>> {
        let (label, der) = pem_rfc7468::decode_vec(pem.as_bytes())
            .map_err(|error| Error::Issuer(format!("cannot decode placeholder PEM: {error}")))?;
        if label == "PRIVATE KEY" || label == "EC PRIVATE KEY" || label == "RSA PRIVATE KEY" {
            Ok(der)
        } else {
            Err(Error::Issuer(format!(
                "unexpected PEM block label in placeholder key: {label}"
            )))
        }
    }

    fn start_renewals(
        &self,
        plan: &AutomaticHttpsPlan,
        resolver: Arc<CertificateResolver>,
        managed: Vec<Certificate>,
    ) -> Result<Option<AutomaticHttpsRenewals>> {
        if managed.is_empty() {
            return Ok(None);
        }
        let mut unique: Vec<Certificate> = Vec::new();
        for certificate in managed {
            if !unique.iter().any(|existing| {
                existing.domains == certificate.domains
                    && existing.not_before == certificate.not_before
                    && existing.not_after == certificate.not_after
            }) {
                unique.push(certificate);
            }
        }
        if unique.is_empty() {
            return Ok(None);
        }
        let publisher: Arc<dyn CertificatePublisher> = resolver;
        let store = match &self.shared_certificate_store {
            Some(store) => {
                store.set_publisher(Some(publisher));
                Arc::clone(store)
            }
            None => Arc::new(SharedCertificateStore::with_publisher(publisher)),
        };
        for certificate in &unique {
            store.insert(certificate.clone())?;
        }
        let issuer: Arc<dyn CertificateIssuer> = Arc::new(RenewalIssuer {
            plan: plan.clone(),
            transport: Arc::clone(&self.transport),
            root: self.root.clone(),
            storage: self.storage.clone(),
            challenge_tokens: Arc::clone(&self.challenge_tokens),
            tls_alpn01_tokens: Arc::clone(&self.tls_alpn01_tokens),
            acme_clock: Arc::clone(&self.clock),
            poll_policy: self.poll_policy.clone(),
            internal_ca_storage: self.internal_ca_storage.clone(),
            internal_ca_name: self.internal_ca_name.clone(),
            internal_ca_clock: Arc::clone(&self.internal_ca_clock),
            internal_issuer: Arc::clone(&self.internal_issuer),
        });
        let storage: Arc<dyn CertificateStorage> = self.storage.certificate_storage();
        let scheduler = Arc::new(
            RenewalScheduler::new(
                issuer,
                storage,
                Arc::clone(&store),
                Arc::clone(&self.renewal_clock),
            )
            .with_policy(renewal_policy_for(plan, self.renewal_policy.clone())),
        );
        let renewals = AutomaticHttpsRenewals::new(scheduler, store);
        if self.renewal_scheduler_enabled {
            renewals.start();
        }
        Ok(Some(renewals))
    }
}

/// Choose the renewal policy for a generation's scheduler.
///
/// An explicit ACME `renewal_window` (renew this long before `not_after`) overrides the default
/// one-third-of-lifetime rule. A window at least the certificate's remaining lifetime makes a
/// freshly issued certificate immediately due. When no ACME policy sets a window the provisioner
/// default is used unchanged.
fn renewal_policy_for(plan: &AutomaticHttpsPlan, default: RenewalPolicy) -> RenewalPolicy {
    let window = plan
        .policies
        .iter()
        .find_map(|policy| match &policy.issuer {
            AutomaticHttpsIssuer::Acme(config) => config.renewal_window,
            AutomaticHttpsIssuer::Internal => None,
        });
    match window {
        Some(window) => default.with_renewal_window(Some(window)),
        None => default,
    }
}

/// Adapts an `Arc<dyn CertificateStorage>` to the boxed storage expected by the internal issuer.
struct ArcCertificateStorage(Arc<dyn CertificateStorage>);

#[async_trait]
impl CertificateStorage for ArcCertificateStorage {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    async fn load(&self, key: &str) -> Result<Option<StoredCertificate>> {
        self.0.load(key).await
    }

    async fn store(&self, key: &str, certificate: &StoredCertificate) -> Result<()> {
        self.0.store(key, certificate).await
    }

    async fn delete(&self, key: &str) -> Result<()> {
        self.0.delete(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.0.list(prefix).await
    }
}

/// Construct (once) and cache the internal CA issuer shared by provisioning and renewal.
async fn cached_internal_issuer(
    cache: &Arc<AsyncMutex<Option<Arc<InternalIssuer>>>>,
    ca_storage: &Option<Arc<dyn CaStorage>>,
    certificate_storage: Arc<dyn CertificateStorage>,
    root: &std::path::Path,
    name: &str,
    clock: &Arc<dyn RenewalClock>,
) -> Result<Arc<InternalIssuer>> {
    let mut guard = cache.lock().await;
    if let Some(issuer) = guard.as_ref() {
        return Ok(Arc::clone(issuer));
    }
    let issuer = match ca_storage {
        Some(storage) => InternalIssuer::new(
            Arc::clone(storage),
            Box::new(ArcCertificateStorage(certificate_storage)),
        ),
        None => InternalIssuer::from_data_directory(root),
    }
    .with_name(name.to_string())
    .with_clock(Arc::clone(clock));
    let issuer = Arc::new(issuer);
    *guard = Some(Arc::clone(&issuer));
    Ok(issuer)
}

/// Build the transport for one ACME issuer configuration.
///
/// Caddy's `trusted_roots_pem_files` (emitted from `acme_ca_root`) replaces the platform trust
/// store for the ACME CA connection; the roots are read eagerly so a bad path fails the
/// generation instead of silently falling back to platform roots. Without explicit roots the
/// provisioner's transport is used unchanged (production: the platform bundle).
fn acme_transport_for_config(
    config: &AcmeIssuerConfig,
    transport: &Arc<dyn AcmeTransport>,
) -> Result<Arc<dyn AcmeTransport>> {
    let mut effective = if config.has_trusted_roots() {
        let roots = config.read_trusted_roots()?;
        transport.with_trusted_roots(roots).map_err(|error| {
            Error::Fatal(format!(
                "automatic HTTPS: cannot apply trusted roots for ACME CA `{}`: {error}",
                config.ca
            ))
        })?
    } else {
        Arc::clone(transport)
    };
    if let Some(timeout) = config.acme_timeout {
        effective = effective.with_request_timeout(timeout).map_err(|error| {
            Error::Fatal(format!(
                "automatic HTTPS: cannot apply `acme_timeout` for ACME CA `{}`: {error}",
                config.ca
            ))
        })?;
    }
    if let Some(proxy) = &config.network_proxy {
        effective = effective.with_network_proxy(proxy).map_err(|error| {
            Error::Fatal(format!(
                "automatic HTTPS: cannot apply `network_proxy` for ACME CA `{}`: {error}",
                config.ca
            ))
        })?;
    }
    Ok(effective)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn obtain_acme_certificate(
    config: &AcmeIssuerConfig,
    domains: &[String],
    key_type: CertificateKeyType,
    transport: &Arc<dyn AcmeTransport>,
    storage: &SelectedStorage,
    challenge_tokens: &Arc<Http01TokenStore>,
    tls_alpn01_tokens: &Arc<TlsAlpn01TokenStore>,
    clock: &Arc<dyn AcmeClock>,
    poll_policy: &PollPolicy,
) -> Result<Certificate> {
    let transport = acme_transport_for_config(config, transport)?;
    let account_storage: Arc<dyn AcmeStorage> = storage.account_storage();
    let issuer = AcmeIssuer::new(
        config.clone(),
        Arc::clone(&transport),
        account_storage,
        Box::new(ArcCertificateStorage(storage.certificate_storage())),
    )
    .with_solver(Arc::new(Http01Solver::new(Arc::clone(challenge_tokens))))
    .with_solver(Arc::new(TlsAlpn01Solver::new(Arc::clone(
        tls_alpn01_tokens,
    ))))
    // Configuration alone selects DNS-01 when `challenges.dns` names a provider.
    .with_configured_dns_solver(Arc::clone(&transport))?
    .with_clock(Arc::clone(clock))
    .with_poll_policy(poll_policy.clone());
    issuer
        .obtain(&IssuanceRequest {
            domains: domains.to_vec(),
            internal: false,
            key_type,
        })
        .await
}

/// Renewal issuer router: picks the ACME or internal issuer per certificate policy.
struct RenewalIssuer {
    plan: AutomaticHttpsPlan,
    transport: Arc<dyn AcmeTransport>,
    root: PathBuf,
    storage: SelectedStorage,
    challenge_tokens: Arc<Http01TokenStore>,
    tls_alpn01_tokens: Arc<TlsAlpn01TokenStore>,
    acme_clock: Arc<dyn AcmeClock>,
    poll_policy: PollPolicy,
    internal_ca_storage: Option<Arc<dyn CaStorage>>,
    internal_ca_name: String,
    internal_ca_clock: Arc<dyn RenewalClock>,
    internal_issuer: Arc<AsyncMutex<Option<Arc<InternalIssuer>>>>,
}

impl RenewalIssuer {
    async fn internal_issuer(&self) -> Result<Arc<InternalIssuer>> {
        cached_internal_issuer(
            &self.internal_issuer,
            &self.internal_ca_storage,
            self.storage.certificate_storage(),
            &self.root,
            &self.internal_ca_name,
            &self.internal_ca_clock,
        )
        .await
    }
}

#[async_trait]
impl CertificateIssuer for RenewalIssuer {
    fn name(&self) -> &'static str {
        "automatic_https"
    }

    async fn renewal_info(&self, certificate: &Certificate) -> Result<Option<RenewalInfo>> {
        let Some(subject) = certificate.domains.first() else {
            return Ok(None);
        };
        let Some(policy) = self.plan.policy_for(subject) else {
            return Ok(None);
        };
        match &policy.issuer {
            AutomaticHttpsIssuer::Internal => Ok(None),
            AutomaticHttpsIssuer::Acme(config) => {
                let Some(leaf) = certificate.cert_chain_der.first() else {
                    return Ok(None);
                };
                crate::acme::fetch_renewal_info(&self.transport, &config.ca, leaf).await
            }
        }
    }

    async fn obtain(&self, request: &IssuanceRequest) -> Result<Certificate> {
        let subject = request.domains.first().ok_or_else(|| {
            Error::Issuer("automatic HTTPS renewal request has no domains".to_string())
        })?;
        let policy = self.plan.policy_for(subject).ok_or_else(|| {
            Error::Issuer(format!(
                "automatic HTTPS: no automation policy matches subject `{subject}`"
            ))
        })?;
        if policy.on_demand {
            return Err(Error::Issuer(format!(
                "automatic HTTPS: on-demand TLS for `{subject}` is not implemented (T-TLS-028)"
            )));
        }
        match &policy.issuer {
            AutomaticHttpsIssuer::Internal => {
                let issuer = self.internal_issuer().await?;
                require_token_key_source(
                    &self.plan,
                    subject,
                    issuer.certificate_key_source().token_ref(),
                )?;
                issuer
                    .obtain(&IssuanceRequest {
                        domains: request.domains.clone(),
                        internal: true,
                        key_type: request.key_type,
                    })
                    .await
            }
            AutomaticHttpsIssuer::Acme(config) => {
                // The ACME issuer built for this path is process-held; a token-backed policy key
                // must fail closed instead of silently reissuing with a generated key.
                require_token_key_source(&self.plan, subject, None)?;
                obtain_acme_certificate(
                    config,
                    &request.domains,
                    request.key_type,
                    &self.transport,
                    &self.storage,
                    &self.challenge_tokens,
                    &self.tls_alpn01_tokens,
                    &self.acme_clock,
                    &self.poll_policy,
                )
                .await
            }
        }
    }
}

/// Convert a stored certificate into the in-memory model (used by callers that load storage
/// certificates directly).
pub fn stored_to_certificate(stored: &StoredCertificate, issuer: &str) -> Result<Certificate> {
    let (not_before, not_after) =
        crate::storage::certificate_validity_unix(&stored.certificate_pem[0])?;
    Ok(Certificate {
        domains: stored.domains.clone(),
        cert_chain_der: crate::storage::certificate_chain_der(&stored.certificate_pem)?,
        private_key_der: crate::storage::private_key_der(&stored.private_key_pem)?,
        not_before: SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(not_before),
        not_after: SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(not_after),
        issuer: issuer.to_string(),
    })
}

/// Subject → policy mapping helper used by diagnostics and tests.
pub fn subjects_by_policy(plan: &AutomaticHttpsPlan) -> BTreeMap<String, Option<String>> {
    plan.subjects
        .iter()
        .map(|subject| {
            (
                subject.clone(),
                plan.policy_for(subject).map(|policy| match &policy.issuer {
                    AutomaticHttpsIssuer::Acme(config) => config.ca.clone(),
                    AutomaticHttpsIssuer::Internal => "internal".to_string(),
                }),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acme::transport::parse_pem_certificates;
    use crate::acme::{
        AcmeTransport, HttpMethod, HttpRequest, HttpResponse, HyperTransport, MemoryAcmeStorage,
    };
    use crate::renewal::ManualClock;
    use crate::solver::Http01TokenStore;
    use crate::storage::FileStorage;
    use async_trait::async_trait;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::service::service_fn;
    use hyper::{Response as HyperResponse, StatusCode};
    use hyper_util::rt::TokioIo;
    use serde_json::json;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn plan_parses_key_type_and_rejects_unknown_values() {
        let value = json!({
            "apps": {
                "tls": {"automation": {"policies": [{
                    "subjects": ["example.com"],
                    "key_type": "p384",
                    "issuers": [{"module": "acme", "ca": "https://acme.test/directory"}]
                }]}},
                "http": {"servers": {"srv0": {
                    "listen": ["127.0.0.1:0"],
                    "tls_connection_policies": [{}],
                    "routes": [{"match": [{"host": ["example.com"]}],
                                "handle": [{"handler": "static_response", "body": "ok"}]}]
                }}}
            }
        });
        let parsed_plan = plan(&config(value.clone())).unwrap().unwrap();
        assert_eq!(
            parsed_plan.policy_for("example.com").unwrap().key_type,
            CertificateKeyType::P384
        );

        for key_type in ["rsa2048", "rsa4096", "p256"] {
            let mut value = value.clone();
            value["apps"]["tls"]["automation"]["policies"][0]["key_type"] = json!(key_type);
            let parsed_plan = plan(&config(value)).unwrap().unwrap();
            assert_eq!(
                parsed_plan.policy_for("example.com").unwrap().key_type,
                CertificateKeyType::parse(key_type).unwrap()
            );
        }

        let mut unknown = value.clone();
        unknown["apps"]["tls"]["automation"]["policies"][0]["key_type"] = json!("bogus");
        let error = plan(&config(unknown)).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("apps.tls.automation.policies[0].key_type"),
            "{error}"
        );
        assert!(
            error.to_string().contains("unknown certificate key type"),
            "{error}"
        );

        let mut ed25519 = value;
        ed25519["apps"]["tls"]["automation"]["policies"][0]["key_type"] = json!("ed25519");
        let error = plan(&config(ed25519)).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("apps.tls.automation.policies[0].key_type"),
            "{error}"
        );
        assert!(error.to_string().contains("ed25519"), "{error}");
    }

    #[test]
    fn renewal_policy_for_applies_acme_renewal_window() {
        let mut plan = AutomaticHttpsPlan::default();
        let mut acme = AcmeIssuerConfig::default();
        acme.renewal_window = Some(Duration::from_secs(3600));
        plan.policies.push(AutomaticHttpsPolicy {
            issuer: AutomaticHttpsIssuer::Acme(Box::new(acme)),
            ..Default::default()
        });
        let policy = renewal_policy_for(&plan, RenewalPolicy::default());
        assert_eq!(policy.renewal_window, Some(Duration::from_secs(3600)));
    }

    #[test]
    fn renewal_policy_for_keeps_default_without_key_window() {
        let plan = AutomaticHttpsPlan::default(); // no ACME window
        let policy = renewal_policy_for(&plan, RenewalPolicy::default());
        assert_eq!(policy.renewal_window, None);
    }

    fn config(value: Value) -> Config {
        Config::from_value(value).expect("config decodes")
    }

    fn https_config() -> Config {
        config(json!({
            "apps": {
                "tls": {"automation": {"policies": [
                    {"subjects": ["*.example.com"], "issuers": [
                        {"module": "acme", "ca": "https://acme.test/directory", "email": "ops@example.com"}
                    ]}
                ]}},
                "http": {
                    "servers": {
                        "srv0": {
                            "listen": ["127.0.0.1:0"],
                            "tls_connection_policies": [{}],
                            "routes": [{"match": [{"host": ["example.com", "www.example.com"]}],
                                        "handle": [{"handler": "static_response", "body": "ok"}]}]
                        }
                    }
                }
            }
        }))
    }

    fn internal_config() -> Config {
        config(json!({
            "apps": {
                "tls": {"automation": {"policies": [
                    {"subjects": ["*.internal.example"], "issuers": [{"module": "internal"}]}
                ]}},
                "http": {"servers": {"srv0": {
                    "listen": ["127.0.0.1:0"],
                    "tls_connection_policies": [{}],
                    "routes": [{"match": [{"host": ["app.internal.example"]}],
                                "handle": [{"handler": "static_response", "body": "ok"}]}]
                }}}
            }
        }))
    }

    fn acme_and_internal_config() -> Config {
        config(json!({
            "apps": {
                "tls": {"automation": {"policies": [
                    {"subjects": ["acme.example"], "issuers": [
                        {"module": "acme", "ca": "https://acme.test/directory"}
                    ]},
                    {"subjects": ["*.internal.example"], "issuers": [{"module": "internal"}]}
                ]}},
                "http": {"servers": {"srv0": {
                    "listen": ["127.0.0.1:0"],
                    "tls_connection_policies": [{}],
                    "routes": [{"match": [{"host": ["acme.example", "app.internal.example"]}],
                                "handle": [{"handler": "static_response", "body": "ok"}]}]
                }}}
            }
        }))
    }

    /// A transport that fails the test if the ACME path is used at all.
    #[derive(Clone, Default, Debug)]
    struct NoopTransport {
        calls: Arc<Mutex<usize>>,
    }

    #[async_trait]
    impl AcmeTransport for NoopTransport {
        async fn request(&self, _request: HttpRequest) -> Result<HttpResponse> {
            *self.calls.lock().unwrap() += 1;
            Err(Error::Issuer(
                "ACME transport must not be used for internal-CA policies".to_string(),
            ))
        }
    }

    /// CA storage that always fails, for loud-failure tests.
    struct FailingCaStorage;

    #[async_trait]
    impl CaStorage for FailingCaStorage {
        fn name(&self) -> &'static str {
            "failing"
        }

        async fn load(&self, _key: &str) -> Result<Option<Vec<u8>>> {
            Err(Error::Issuer("ca storage exploded".to_string()))
        }

        async fn store(&self, _key: &str, _value: &[u8]) -> Result<()> {
            Err(Error::Issuer("ca storage exploded".to_string()))
        }
    }

    /// Perform a real rustls handshake trusting only `root_der`, proving the leaf chains to the
    /// exposed local root (with the intermediate in the served chain).
    async fn assert_serves_verified_chain(
        resolver: Arc<CertificateResolver>,
        root_der: Vec<u8>,
        server_name: &str,
    ) {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let server_config = crate::tls_server::build_server_config(
            resolver,
            &crate::tls_server::TlsServerOptions::default(),
        )
        .expect("server config builds");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            if let Ok(mut stream) = acceptor.accept(stream).await {
                let _ = stream.write_all(b"ok").await;
                let _ = stream.shutdown().await;
            }
        });
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(root_der))
            .expect("exposed local root is a valid trust anchor");
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from(server_name.to_string()).unwrap();
        let stream = connector
            .connect(name, tcp)
            .await
            .expect("chain verifies against the exposed internal CA root");
        assert_eq!(
            stream.get_ref().1.peer_certificates().unwrap().len(),
            2,
            "served chain is leaf + intermediate"
        );
    }

    #[test]
    fn plan_derives_tls_for_a_catchall_server_on_the_https_port() {
        // Upstream autohttps.go:142-146 installs an implicit TLS policy for a server whose
        // listeners are all on the HTTPS port, so the listener terminates TLS even though the
        // server contributes no certificate subject (DIV-0165).
        let catchall = config(json!({
            "apps": {
                "http": {"servers": {"srv0": {
                    "listen": [":443"],
                    "routes": [{"handle": [{"handler": "static_response", "body": "x"}]}]
                }}},
                "tls": {"automation": {"policies": [{"subjects": ["rankmynuts.com"]}]}}
            }
        }));
        let plan = plan(&catchall).unwrap().expect("a plan exists");
        assert!(
            plan.tls_ports.contains(&443),
            "the HTTPS port must be derived as TLS for a catch-all server: {:?}",
            plan.tls_ports
        );
        assert!(
            plan.subjects.is_empty(),
            "the catch-all server contributes no certificate subject: {:?}",
            plan.subjects
        );
    }

    #[test]
    fn plan_requires_explicit_automation() {
        let plain = config(json!({
            "apps": {"http": {"servers": {"srv0": {"listen": [":443"], "routes": []}}}}
        }));
        assert!(plan(&plain).unwrap().is_none());
    }

    #[test]
    fn plan_derives_subjects_policies_and_http_listener() {
        let plan = plan(&https_config()).unwrap().expect("plan exists");
        assert_eq!(plan.http_port, 80);
        assert_eq!(plan.https_port, 443);
        assert_eq!(
            plan.subjects,
            vec!["example.com".to_string(), "www.example.com".to_string()]
        );
        assert_eq!(plan.redirect_hosts, plan.subjects);
        assert!(plan.redirects_enabled);
        assert!(plan.needs_http_listener, "no cleartext listener configured");
        assert_eq!(plan.http_listeners(), ["127.0.0.1:80".to_string()]);
        let policy = plan.policy_for("www.example.com").expect("policy");
        match &policy.issuer {
            AutomaticHttpsIssuer::Acme(config) => {
                assert_eq!(config.ca, "https://acme.test/directory");
                assert_eq!(config.email.as_deref(), Some("ops@example.com"));
            }
            other => panic!("unexpected issuer: {other:?}"),
        }
    }

    #[test]
    fn plan_retains_trusted_roots_for_acme_issuer() {
        let mut value = serde_json::to_value(https_config()).unwrap();
        value["apps"]["tls"]["automation"]["policies"][0]["issuers"][0]
            ["trusted_roots_pem_files"] = json!(["/etc/ssl/private/test-ca.pem"]);
        let plan = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        match &plan.policy_for("www.example.com").unwrap().issuer {
            AutomaticHttpsIssuer::Acme(config) => {
                assert!(config.has_trusted_roots());
                assert_eq!(
                    config.trusted_roots_pem_files,
                    vec![PathBuf::from("/etc/ssl/private/test-ca.pem")]
                );
            }
            other => panic!("unexpected issuer: {other:?}"),
        }
    }

    #[test]
    fn plan_respects_disable_redirects_and_skip() {
        let mut value = serde_json::to_value(https_config()).unwrap();
        value["apps"]["http"]["servers"]["srv0"]["automatic_https"] =
            json!({"disable_redirects": true, "skip": ["www.example.com"]});
        let plan = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert!(plan.subjects.contains(&"example.com".to_string()));
        assert!(!plan.subjects.contains(&"www.example.com".to_string()));
        assert!(!plan.redirects_enabled);
        assert!(
            !plan.needs_http_listener,
            "disable_redirects must not derive an HTTP listener"
        );
    }

    #[test]
    fn plan_respects_auto_https_disable() {
        let mut value = serde_json::to_value(https_config()).unwrap();
        value["apps"]["http"]["servers"]["srv0"]["automatic_https"] = json!({"disable": true});
        // `automatic_https.disable` (Caddyfile `auto_https off`) makes automatic HTTPS inert,
        // even when automation policies are present; manual TLS still uses configured certs.
        assert!(plan(&Config::from_value(value).unwrap()).unwrap().is_none());
    }

    #[test]
    fn plan_reads_explicit_automate_subjects() {
        let mut value = serde_json::to_value(https_config()).unwrap();
        value["apps"]["tls"]["certificates"] = json!({"automate": ["extra.example.com"]});
        let plan = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert!(plan.subjects.contains(&"extra.example.com".to_string()));
        assert!(plan
            .redirect_hosts
            .contains(&"extra.example.com".to_string()));
    }

    fn implicit_https_config(hosts: &[&str]) -> Config {
        config(json!({
            "apps": {"http": {"servers": {"srv0": {
                "listen": [":443"],
                "routes": [{"match": [{"host": hosts}],
                            "handle": [{"handler": "static_response", "body": "ok"}]}]
            }}}}
        }))
    }

    #[test]
    fn plan_defaults_on_for_implicit_https_hosts() {
        let plan = plan(&implicit_https_config(&["example.com"]))
            .unwrap()
            .expect("default-on plan");
        assert_eq!(plan.subjects, vec!["example.com".to_string()]);
        assert_eq!(plan.redirect_hosts, vec!["example.com".to_string()]);
        assert!(plan.redirects_enabled);
        assert!(plan.needs_http_listener);
        assert_eq!(plan.https_port, 443);
        match &plan.policy_for("example.com").unwrap().issuer {
            AutomaticHttpsIssuer::Acme(config) => {
                assert!(config.ca.contains("letsencrypt.org"), "{}", config.ca)
            }
            other => panic!("public host must use the default ACME policy: {other:?}"),
        }
    }

    #[test]
    fn plan_defaults_off_for_http_only_sites() {
        let plain = config(json!({
            "apps": {"http": {"servers": {"srv0": {
                "listen": [":80"],
                "routes": [{"match": [{"host": ["example.com"]}],
                            "handle": [{"handler": "static_response", "body": "ok"}]}]
            }}}}
        }));
        assert!(plan(&plain).unwrap().is_none());
    }

    #[test]
    fn plan_default_on_honours_disable_redirects() {
        let mut value = serde_json::to_value(implicit_https_config(&["example.com"])).unwrap();
        value["apps"]["http"]["servers"]["srv0"]["automatic_https"] =
            json!({"disable_redirects": true});
        let plan = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert_eq!(plan.subjects, vec!["example.com".to_string()]);
        assert!(!plan.redirects_enabled);
        // Caddy's redirect server doubles as the HTTP-01 challenge server and is skipped
        // entirely when redirects are disabled, so no derived HTTP listener is created.
        assert!(
            !plan.needs_http_listener,
            "disable_redirects must not derive an HTTP listener"
        );
    }

    #[test]
    fn plan_default_on_honours_disable_certs() {
        let mut value = serde_json::to_value(implicit_https_config(&["example.com"])).unwrap();
        // `disable_certs` is preserved in the untyped automatic_https object until the typed
        // model/adapter expose it.
        value["apps"]["http"]["servers"]["srv0"]["automatic_https"] =
            json!({"disable_certificates": true});
        let plan = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert!(
            plan.subjects.is_empty(),
            "certificate management is disabled"
        );
        assert_eq!(plan.redirect_hosts, vec!["example.com".to_string()]);
        assert!(plan.redirects_enabled);
    }

    #[test]
    fn plan_default_on_honours_skip_and_skip_certs() {
        let mut value = serde_json::to_value(implicit_https_config(&[
            "example.com",
            "skip.example.com",
            "certs.example.com",
        ]))
        .unwrap();
        value["apps"]["http"]["servers"]["srv0"]["automatic_https"] = json!({
            "skip": ["skip.example.com"],
            "skip_certificates": ["certs.example.com"]
        });
        let plan = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert!(plan.subjects.contains(&"example.com".to_string()));
        assert!(!plan.subjects.contains(&"skip.example.com".to_string()));
        assert!(!plan.subjects.contains(&"certs.example.com".to_string()));
        assert!(!plan
            .redirect_hosts
            .contains(&"skip.example.com".to_string()));
        assert!(
            plan.redirect_hosts
                .contains(&"certs.example.com".to_string()),
            "skip_certs only disables certificate management, not redirects"
        );
    }

    #[test]
    fn plan_default_on_routes_internal_names_to_the_internal_issuer() {
        let internal_plan = plan(&implicit_https_config(&["localhost", "app.internal"]))
            .unwrap()
            .expect("internal default-on plan");
        assert!(internal_plan.subjects.contains(&"localhost".to_string()));
        assert!(internal_plan.subjects.contains(&"app.internal".to_string()));
        assert!(matches!(
            internal_plan.policy_for("localhost").unwrap().issuer,
            AutomaticHttpsIssuer::Internal
        ));
        assert!(matches!(
            internal_plan.policy_for("app.internal").unwrap().issuer,
            AutomaticHttpsIssuer::Internal
        ));

        // With no explicit policies, IP addresses are self-signed by the internal CA as well.
        let plan = plan(&implicit_https_config(&["203.0.113.7"]))
            .unwrap()
            .expect("public IP default-on plan");
        assert!(matches!(
            plan.policy_for("203.0.113.7").unwrap().issuer,
            AutomaticHttpsIssuer::Internal
        ));
    }

    #[test]
    fn plan_ignores_loaded_manual_certificates_unless_forced() {
        let mut value = serde_json::to_value(implicit_https_config(&["example.com"])).unwrap();
        value["apps"]["tls"] = json!({"certificates": {"load_pem": [{
            "certificate": include_str!("../testdata/https/example.com.pem"),
            "key": include_str!("../testdata/https/example.com.key")
        }]}});
        let loaded_plan = plan(&Config::from_value(value.clone()).unwrap())
            .unwrap()
            .unwrap();
        assert!(
            loaded_plan.subjects.is_empty(),
            "a loaded certificate suppresses automatic management"
        );
        assert!(loaded_plan.redirects_enabled, "redirects still apply");

        value["apps"]["http"]["servers"]["srv0"]["automatic_https"] =
            json!({"ignore_loaded_certificates": true});
        let forced_plan = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert_eq!(forced_plan.subjects, vec!["example.com".to_string()]);
        assert_eq!(forced_plan.force_reissue, vec!["example.com".to_string()]);
    }

    #[test]
    fn plan_derives_implicit_https_on_non_standard_port() {
        // Caddy treats a host matcher on a non-HTTP listener port as implicit HTTPS on that port.
        let value = json!({
            "apps": {"http": {"servers": {"srv0": {
                "listen": [":8443"],
                "routes": [{"match": [{"host": ["example.com"]}],
                            "handle": [{"handler": "static_response", "body": "ok"}]}]
            }}}}
        });
        let plan = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert_eq!(plan.subjects, vec!["example.com".to_string()]);
        assert_eq!(plan.tls_ports, vec![8443]);
        assert_eq!(plan.redirect_ports.get("example.com"), Some(&8443));
        assert_eq!(plan.redirect_hosts, vec!["example.com".to_string()]);
        assert!(plan.redirects_enabled);
        assert!(
            plan.needs_http_listener,
            "redirects/challenges need a derived HTTP listener"
        );
    }

    #[test]
    fn plan_honours_server_level_skip_for_plain_http_site() {
        // Caddyfile `http://127.0.0.1:<port>` adapts to a host matcher plus
        // `automatic_https.skip`; the skipped host must not be managed or demand TLS.
        let value = json!({
            "apps": {"http": {"http_port": 80, "servers": {"srv0": {
                "listen": [":12345"],
                "automatic_https": {"skip": ["127.0.0.1"]},
                "routes": [{"match": [{"host": ["127.0.0.1"]}],
                            "handle": [{"handler": "static_response", "body": "ok"}]}]
            }}}}
        });
        assert!(plan(&Config::from_value(value).unwrap()).unwrap().is_none());
    }

    #[test]
    fn plan_derives_mixed_cleartext_and_tls_listeners() {
        // Caddy allows one server to listen on both the HTTP port and an HTTPS port: the HTTP
        // port stays cleartext (and serves redirects/challenges) while the other port terminates
        // TLS. Caddy's per-listener rule is `useTLS && port != http_port`.
        let value = json!({
            "apps": {"http": {"servers": {"srv0": {
                "listen": [":80", ":443"],
                "routes": [{"match": [{"host": ["example.com"]}],
                            "handle": [{"handler": "static_response", "body": "ok"}]}]
            }}}}
        });
        let plan = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert_eq!(plan.tls_ports, vec![443], "only the non-HTTP port is TLS");
        assert_eq!(plan.subjects, vec!["example.com".to_string()]);
        assert_eq!(plan.redirect_ports.get("example.com"), Some(&443));
        assert!(plan.redirects_enabled);
        assert!(
            !plan.needs_http_listener,
            "the server already provides a cleartext HTTP listener"
        );
        assert_eq!(
            plan.redirect_location("example.com", "/x?y=1"),
            "https://example.com/x?y=1"
        );
    }

    // ---- T-TLS-109: per-bind-address redirect/challenge listeners -------------------------

    fn srv(
        listen: serde_json::Value,
        host: Option<&str>,
        extra: serde_json::Value,
    ) -> serde_json::Value {
        let mut server = json!({"listen": listen, "routes": []});
        if let Some(host) = host {
            server["routes"] = json!([{"match": [{"host": [host]}],
                "handle": [{"handler": "static_response", "body": "ok"}]}]);
        }
        if let Some(extra) = extra.as_object() {
            for (key, value) in extra {
                server[key] = value.clone();
            }
        }
        server
    }

    fn try_plan(servers: serde_json::Value) -> Result<Option<AutomaticHttpsPlan>> {
        let value = json!({"apps": {"http": {"servers": servers}}});
        plan(&Config::from_value(value).unwrap())
    }

    fn plan_of(servers: serde_json::Value) -> AutomaticHttpsPlan {
        try_plan(servers).unwrap().expect("a plan exists")
    }

    fn one_site(listen: serde_json::Value) -> AutomaticHttpsPlan {
        plan_of(json!({"srv0": srv(listen, Some("example.com"), json!({}))}))
    }

    fn listeners(plan: &AutomaticHttpsPlan) -> Vec<&str> {
        plan.http_listeners().iter().map(String::as_str).collect()
    }

    fn plan_error(servers: serde_json::Value) -> (String, String) {
        match try_plan(servers) {
            Err(Error::TlsConfig { path, message }) => (path, message),
            other => panic!("expected a located TlsConfig error, got {other:?}"),
        }
    }

    #[test]
    fn plan_derives_one_redirect_listener_per_bind_address() {
        // (a) Caddy keeps the bind host of every listen address and swaps the port for http_port.
        let plan = one_site(json!(["10.0.0.5:443", "[::1]:443", "127.0.0.1:443"]));
        assert_eq!(
            listeners(&plan),
            ["10.0.0.5:80", "127.0.0.1:80", "[::1]:80"],
            "IPv6 brackets are preserved"
        );
        assert!(plan.needs_http_listener);
    }

    #[test]
    fn plan_specific_binds_never_open_a_wildcard_listener() {
        // (c) IPv4 and IPv6 literals, and hostnames, are lowercased and never widen to `:80`.
        for listen in ["10.0.0.5:443", "[2001:db8::5]:443", "Edge.Example.NET:443"] {
            let plan = one_site(json!([listen]));
            assert_eq!(plan.http_listeners().len(), 1, "{listen}");
            assert!(
                !plan.http_listeners().iter().any(|l| l.starts_with(':')),
                "{listen} must not derive a wildcard listener: {:?}",
                plan.http_listeners()
            );
        }
        assert_eq!(
            listeners(&one_site(json!(["Edge.Example.NET:443"]))),
            ["edge.example.net:80"]
        );
        assert_eq!(
            listeners(&one_site(json!(["[2001:DB8::5]:443"]))),
            ["[2001:db8::5]:80"]
        );
    }

    #[test]
    fn plan_every_wildcard_spelling_collapses_to_one_listener() {
        // (b)
        let plan = one_site(json!([
            ":443",
            "0.0.0.0:443",
            "[::]:443",
            "tcp/:443",
            "tcp/0.0.0.0:443"
        ]));
        assert_eq!(listeners(&plan), [":80"]);
        // Across servers too.
        let plan = plan_of(json!({
            "a": srv(json!([":443"]), Some("a.example"), json!({})),
            "b": srv(json!(["0.0.0.0:443"]), Some("b.example"), json!({})),
        }));
        assert_eq!(listeners(&plan), [":80"]);
    }

    #[test]
    fn plan_ipv4_mapped_ipv6_is_the_same_bind_as_ipv4() {
        // (h) `[::ffff:10.0.0.5]` and `10.0.0.5` are one address.
        let plan = one_site(json!(["[::ffff:10.0.0.5]:443", "10.0.0.5:443"]));
        assert_eq!(listeners(&plan), ["10.0.0.5:80"]);
    }

    #[test]
    fn plan_redirect_listeners_follow_the_winning_https_port_only() {
        // recordAutoHTTPSRedirectAddress: the canonical HTTPS port replaces an alternate port.
        let plan = one_site(json!(["10.0.0.5:8443", "10.0.0.6:443"]));
        assert_eq!(listeners(&plan), ["10.0.0.6:80"]);
        let plan = one_site(json!(["10.0.0.5:9443", "10.0.0.6:9443", "10.0.0.7:9444"]));
        assert_eq!(listeners(&plan), ["10.0.0.5:80", "10.0.0.6:80"]);
    }

    #[test]
    fn plan_redirect_listeners_honour_custom_http_port_and_dedupe() {
        let value = json!({"apps": {"http": {"http_port": 8080, "servers": {"srv0": srv(
            json!(["10.0.0.5:443", "tcp/10.0.0.5:443", "localhost:443"]), Some("example.com"), json!({}))}}}});
        // `localhost` and 10.0.0.5 do not overlap (10.0.0.5 is not loopback).
        let plan = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert_eq!(listeners(&plan), ["10.0.0.5:8080", "localhost:8080"]);
    }

    #[test]
    fn plan_overlapping_derived_binds_collapse_to_the_covering_listener() {
        // (h) A wildcard covers every IP literal and `localhost` covers its loopback pair: one
        // listener serves them, and the server scopes its answers per connection (local address)
        // so nothing leaks between the addresses it covers.
        for (a, b) in [
            (":443", "10.0.0.5:443"),
            ("0.0.0.0:443", "10.0.0.5:443"),
            ("[::]:443", "[2001:db8::5]:443"),
        ] {
            let plan = one_site(json!([a, b]));
            assert_eq!(listeners(&plan), [":80"], "{a} + {b}");
        }
        for (a, b) in [
            ("localhost:443", "127.0.0.1:443"),
            ("localhost:443", "[::1]:443"),
        ] {
            assert_eq!(
                listeners(&one_site(json!([a, b]))),
                ["localhost:80"],
                "{a} + {b}"
            );
        }
        // Names are never compared statically (they resolve at bind time, where a real collision
        // is a loud EADDRINUSE), so distinct names and name/address pairs are accepted.
        assert_eq!(
            listeners(&one_site(json!(["a.example:443", "b.example:443"]))),
            ["a.example:80", "b.example:80"]
        );
        assert_eq!(
            listeners(&one_site(json!(["a.example:443", "10.0.0.5:443"]))),
            ["10.0.0.5:80", "a.example:80"]
        );
        assert_eq!(
            listeners(&one_site(json!([":443", "a.example:443"]))),
            [":80", "a.example:80"]
        );
        // localhost next to a non-loopback address stays two listeners.
        assert_eq!(
            listeners(&one_site(json!(["localhost:443", "10.0.0.5:443"]))),
            ["10.0.0.5:80", "localhost:80"]
        );
    }

    #[test]
    fn plan_configured_cleartext_listener_suppresses_only_what_it_covers() {
        // Same address: suppressed.
        let plan = one_site(json!(["10.0.0.5:80", "10.0.0.5:443", "10.0.0.6:443"]));
        assert_eq!(listeners(&plan), ["10.0.0.6:80"]);
        // Configured wildcard (any spelling) covers every specific host.
        for wildcard in [":80", "0.0.0.0:80", "[::]:80"] {
            let plan = plan_of(json!({
                "tls": srv(json!(["10.0.0.5:443"]), Some("example.com"), json!({})),
                "plain": srv(json!([wildcard]), None, json!({})),
            }));
            assert!(plan.http_listeners().is_empty(), "{wildcard}");
            assert!(!plan.needs_http_listener);
        }
        // Configured `localhost` covers the loopback addresses it resolves to.
        let plan = plan_of(json!({
            "tls": srv(json!(["127.0.0.1:443", "[::1]:443"]), Some("example.com"), json!({})),
            "plain": srv(json!(["localhost:80"]), None, json!({})),
        }));
        assert!(plan.http_listeners().is_empty());
        // A configured udp or unix listener never suppresses a TCP redirect listener.
        let plan = plan_of(json!({
            "tls": srv(json!(["10.0.0.5:443"]), Some("example.com"), json!({})),
            "h3": srv(json!(["udp/10.0.0.5:80"]), None, json!({})),
        }));
        assert_eq!(listeners(&plan), ["10.0.0.5:80"]);
    }

    #[test]
    fn plan_configured_listener_with_tls_policies_on_http_port_still_runs_the_pre_router() {
        // (h) Caddy never terminates TLS on `http_port`, so the runtime serves such a listener in
        // cleartext with the automatic-HTTPS pre-router even when the server carries explicit
        // TLS policies; it therefore suppresses the derived listener for its address.
        let plan = plan_of(json!({
            "tls": srv(json!(["10.0.0.5:443"]), Some("example.com"), json!({})),
            "odd": srv(json!(["10.0.0.5:80"]), None, json!({"tls_connection_policies": [{}]})),
        }));
        assert!(plan.http_listeners().is_empty());
    }

    #[test]
    fn plan_partially_overlapping_configured_listener_fails_closed() {
        // A configured specific listener cannot stand in for a derived wildcard (other addresses
        // would silently lose their redirect/challenge service). This was silently accepted
        // before T-TLS-109.
        for configured in ["10.0.0.9:80", "127.0.0.1:80", "localhost:80"] {
            let (path, message) = plan_error(json!({
                "tls": srv(json!([":443"]), Some("example.com"), json!({})),
                "plain": srv(json!([configured]), None, json!({})),
            }));
            assert_eq!(path, "apps.http.http_port", "{configured}");
            assert!(
                message.contains("partially overlaps"),
                "{configured}: {message}"
            );
        }
        // A configured 127.0.0.1:80 cannot cover a derived `localhost` (it also needs ::1).
        let (_, message) = plan_error(json!({
            "tls": srv(json!(["localhost:443"]), Some("example.com"), json!({})),
            "plain": srv(json!(["127.0.0.1:80"]), None, json!({})),
        }));
        assert!(message.contains("partially overlaps"), "{message}");
        // Names are not compared statically: a configured name never suppresses and never fails.
        let plan = plan_of(json!({
            "tls": srv(json!(["10.0.0.5:443"]), Some("example.com"), json!({})),
            "plain": srv(json!(["intranet.example:80"]), None, json!({})),
        }));
        assert_eq!(listeners(&plan), ["10.0.0.5:80"]);
        // A configured wildcard cannot answer for a name-bound site and its own listener would
        // collide with it: a located plan-time error, not a bind-time EADDRINUSE.
        let (path, message) = plan_error(json!({
            "tls": srv(json!(["a.example:443"]), Some("example.com"), json!({})),
            "plain": srv(json!([":80"]), None, json!({})),
        }));
        assert_eq!(path, "apps.http.http_port");
        assert!(message.contains("name `a.example:80`"), "{message}");
    }

    #[test]
    fn plan_zone_scoped_ipv6_bind_is_a_located_error_only_where_listeners_are_derived() {
        // (i) A zone address cannot be matched or bound as an IP literal: refused with the
        // offending listen path where a redirect/challenge listener would be derived from it.
        let (path, message) = plan_error(json!({
            "srv0": srv(json!(["10.0.0.5:443", "[fe80::1%eth0]:443"]), Some("example.com"), json!({}))
        }));
        assert_eq!(path, "apps.http.servers.srv0.listen[1]");
        assert!(message.contains("zone-scoped"), "{message}");
        // Elsewhere it is only skipped (no scope, so it fails closed), never a plan error:
        // `disable_redirects`, `automatic_https.disable`, an ephemeral `http_port` 0, and a
        // configured cleartext listener on `http_port`.
        let plan = plan_of(json!({
            "z": srv(json!(["[fe80::1%eth0]:443"]), Some("z.example"),
                json!({"automatic_https": {"disable_redirects": true}})),
            "tls": srv(json!(["10.0.0.5:443"]), Some("other.example"), json!({})),
        }));
        assert_eq!(listeners(&plan), ["10.0.0.5:80"]);
        assert!(plan
            .site_bindings
            .get("z.example")
            .is_none_or(|binds| binds.is_empty()));
        let plan = try_plan(json!({
            "plain": srv(json!(["[fe80::1%eth0]:8080"]), Some("example.com"),
                json!({"automatic_https": {"disable": true}})),
            "tls": srv(json!(["10.0.0.5:443"]), Some("other.example"), json!({})),
        }))
        .unwrap()
        .unwrap();
        assert_eq!(listeners(&plan), ["10.0.0.5:80"]);
        let value = json!({"apps": {"http": {"http_port": 0, "servers": {
            "z": srv(json!(["[fe80::1%eth0]:8443"]), Some("example.com"), json!({}))}}}});
        let ephemeral = super::plan(&Config::from_value(value).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(listeners(&ephemeral), [":0"]);
        let plan = plan_of(json!({
            "tls": srv(json!(["10.0.0.5:443"]), Some("example.com"), json!({})),
            "plain": srv(json!(["[fe80::1%eth0]:80"]), None, json!({})),
        }));
        assert_eq!(listeners(&plan), ["10.0.0.5:80"]);
    }

    #[test]
    fn plan_unix_socket_listen_addresses_derive_no_redirect_listener() {
        // (j)
        let plan = one_site(json!(["unix//run/caddy.sock", "10.0.0.5:443"]));
        assert_eq!(listeners(&plan), ["10.0.0.5:80"]);
        let only_unix = try_plan(
            json!({"srv0": srv(json!(["unix//run/caddy.sock"]), Some("example.com"), json!({}))}),
        )
        .unwrap();
        assert!(only_unix.is_none_or(|plan| plan.http_listeners().is_empty()));
    }

    #[test]
    fn plan_disable_redirects_derives_no_redirect_listeners() {
        // (g) and the challenge scope on a configured listener still works.
        let servers = json!({
            "srv0": srv(json!(["10.0.0.5:443"]), Some("example.com"),
                json!({"automatic_https": {"disable_redirects": true}})),
            "plain": srv(json!(["10.0.0.5:80"]), None, json!({})),
        });
        let plan = plan_of(servers);
        assert!(plan.http_listeners().is_empty());
        assert!(!plan.redirects_enabled);
        let scope = plan.scope_for_listen("10.0.0.5:80");
        assert!(scope.redirect_hosts.is_empty() && !scope.catch_all);
        assert_eq!(scope.challenge_hosts, ["example.com"]);
    }

    #[test]
    fn plan_ephemeral_http_port_keeps_one_wildcard_listener() {
        // (k) `http_port` 0 is the test-harness port: one wildcard `:0` listener (a derived
        // `<host>:0` would collide with the TLS listener's own key). Its answers are still scoped
        // per connection by local address.
        let value = json!({"apps": {"http": {"http_port": 0, "servers": {
            "srv0": srv(json!(["127.0.0.1:8443"]), Some("example.com"), json!({}))}}}});
        let ephemeral = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert_eq!(listeners(&ephemeral), [":0"]);
        let here = ephemeral.scope_for_local_addr("127.0.0.1".parse().unwrap());
        assert_eq!(here.redirect_hosts, ["example.com"]);
        let elsewhere = ephemeral.scope_for_local_addr("10.0.0.9".parse().unwrap());
        assert!(elsewhere.redirect_hosts.is_empty() && elsewhere.challenge_hosts.is_empty());
    }

    #[test]
    fn scope_automate_only_hosts_are_answered_nowhere_without_a_catch_all() {
        // Hosts known only from `certificates.automate` have no bind address. They derive no
        // listener and are neither redirected nor challenged on any listener or local address
        // (no 404-vs-unknown-host difference can reveal them).
        let value = json!({"apps": {
            "tls": {"certificates": {"automate": ["only.example"]}},
            "http": {"servers": {"srv0": srv(json!([":443"]), None, json!({}))}}}});
        let automate = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert_eq!(automate.unbound_hosts, ["only.example"]);
        assert!(
            automate.http_listeners().is_empty(),
            "{:?}",
            automate.http_listeners()
        );
        for local in ["10.0.0.5", "127.0.0.1", "::1"] {
            let scope = automate.scope_for_local_addr(local.parse().unwrap());
            assert_eq!(scope, RedirectScope::default(), "{local}");
        }
        assert_eq!(
            automate.scope_for_listen("10.0.0.5:80"),
            RedirectScope::default()
        );
        // Only an explicitly configured catch-all answers for it (a hostless TLS site).
        let value = json!({"apps": {
            "tls": {"certificates": {"automate": ["only.example"]}},
            "http": {"servers": {"any": srv(json!(["10.0.0.7:443"]), None,
                json!({"tls_connection_policies": [{}]}))}}}});
        let with_catch_all = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        let scope = with_catch_all.scope_for_listen("10.0.0.7:80");
        assert!(scope.catch_all && scope.challenge_any);
        assert!(scope.redirect_hosts.is_empty());
        assert_eq!(
            with_catch_all.scope_for_listen("10.0.0.8:80"),
            RedirectScope::default()
        );
    }

    #[test]
    fn scope_only_covers_hosts_bound_to_the_listener_address() {
        // (d)(f)(l) at plan level: a listener never learns about a site bound elsewhere, and a
        // site on a non-standard HTTPS port keeps its port in its own listener's scope only.
        let plan = two_sites_plan();
        assert_eq!(listeners(&plan), ["10.0.0.5:80", "10.0.0.6:80"]);
        let a = plan.scope_for_listen("10.0.0.5:80");
        assert_eq!(a.redirect_hosts, ["a.example"]);
        assert_eq!(a.challenge_hosts, ["a.example"]);
        assert!(!a.host_ports.contains_key("b.example"));
        assert!(
            !a.host_ports.values().any(|port| *port == 9443),
            "no alternate HTTPS port of another site may be reachable here: {:?}",
            a.host_ports
        );
        assert!(!a.catch_all && !a.challenge_any);
        let b = plan.scope_for_listen("10.0.0.6:80");
        assert_eq!(b.redirect_hosts, ["b.example"]);
        assert_eq!(b.host_ports.get("b.example"), Some(&9443));
        assert_eq!(
            plan.redirect_location("b.example", "/x"),
            "https://b.example:9443/x"
        );
    }

    fn two_sites_plan() -> AutomaticHttpsPlan {
        plan_of(json!({
            "a": srv(json!(["10.0.0.5:443"]), Some("a.example"), json!({})),
            "b": srv(json!(["10.0.0.6:9443"]), Some("b.example"), json!({})),
        }))
    }

    #[test]
    fn scope_wildcard_listener_is_resolved_per_local_address() {
        // (d)(l) A wildcard listener is reachable through every local address, so it must never
        // answer for every bound site: the scope comes from the connection's local address.
        let plan = two_sites_plan();
        assert!(AutomaticHttpsPlan::listener_needs_local_addr(":80"));
        assert!(AutomaticHttpsPlan::listener_needs_local_addr("0.0.0.0:80"));
        assert!(AutomaticHttpsPlan::listener_needs_local_addr("[::]:80"));
        assert!(AutomaticHttpsPlan::listener_needs_local_addr(
            "localhost:80"
        ));
        assert!(!AutomaticHttpsPlan::listener_needs_local_addr(
            "10.0.0.5:80"
        ));
        assert_eq!(
            plan.scope_for_listen(":80"),
            RedirectScope::default(),
            "a per-listener scope must not exist for a multi-address listener"
        );
        let a = plan.scope_for_local_addr("10.0.0.5".parse().unwrap());
        assert_eq!(a.redirect_hosts, ["a.example"]);
        assert_eq!(a.challenge_hosts, ["a.example"]);
        assert!(!a.host_ports.values().any(|port| *port == 9443));
        let b = plan.scope_for_local_addr("10.0.0.6".parse().unwrap());
        assert_eq!(b.redirect_hosts, ["b.example"]);
        assert_eq!(b.host_ports.get("b.example"), Some(&9443));
        // An address no site is bound to, and an IPv6 address, see nothing.
        for other in ["192.168.1.1", "::1", "2001:db8::1"] {
            assert_eq!(
                plan.scope_for_local_addr(other.parse().unwrap()),
                RedirectScope::default(),
                "{other}"
            );
        }
        // An IPv4-mapped IPv6 local address is its IPv4 address (dual-stack wildcard sockets).
        let mapped = plan.scope_for_local_addr("::ffff:10.0.0.5".parse().unwrap());
        assert_eq!(mapped, a);
    }

    #[test]
    fn scope_wildcard_bound_site_answers_on_every_address_specific_site_only_on_its_own() {
        let plan = plan_of(json!({
            "w": srv(json!([":443"]), Some("w.example"), json!({})),
            "s": srv(json!(["10.0.0.5:8443"]), Some("s.example"), json!({})),
        }));
        assert_eq!(listeners(&plan), [":80"]);
        let own = plan.scope_for_local_addr("10.0.0.5".parse().unwrap());
        assert_eq!(own.redirect_hosts, ["s.example", "w.example"]);
        assert_eq!(own.host_ports.get("s.example"), Some(&8443));
        let other = plan.scope_for_local_addr("192.168.1.1".parse().unwrap());
        assert_eq!(other.redirect_hosts, ["w.example"]);
        assert!(!other.host_ports.contains_key("s.example"));
        assert_eq!(other.challenge_hosts, ["w.example"]);
    }

    #[test]
    fn scope_catch_all_only_where_the_config_asks_for_one() {
        // (e) A hostless TLS site (explicit policies) asks for a catch-all redirect on its own
        // address; neighbouring addresses do not get one.
        let plan = plan_of(json!({
            "a": srv(json!(["10.0.0.5:443"]), Some("a.example"), json!({})),
            "any": srv(json!(["10.0.0.7:443"]), None, json!({"tls_connection_policies": [{}]})),
        }));
        assert_eq!(listeners(&plan), ["10.0.0.5:80", "10.0.0.7:80"]);
        let any = plan.scope_for_listen("10.0.0.7:80");
        assert!(any.catch_all && any.challenge_any);
        assert_eq!(any.catch_all_port, 443);
        assert!(
            any.redirect_hosts.is_empty(),
            "no other site's name is listed here"
        );
        let a = plan.scope_for_listen("10.0.0.5:80");
        assert!(!a.catch_all && !a.challenge_any);
        assert_eq!(a.redirect_hosts, ["a.example"]);
    }

    #[test]
    fn scope_for_non_tcp_or_unparseable_listeners_is_empty() {
        let plan = two_sites_plan();
        for listen in [
            "udp/10.0.0.5:80",
            "unix//run/x.sock",
            "not a listen address",
            "[fe80::1%eth0]:80",
        ] {
            assert_eq!(
                plan.scope_for_listen(listen),
                RedirectScope::default(),
                "{listen}"
            );
        }
    }

    #[test]
    fn scope_localhost_listener_is_resolved_per_loopback_address() {
        let plan = plan_of(json!({
            "a": srv(json!(["localhost:443"]), Some("a.example"), json!({})),
            "c": srv(json!(["[::1]:9443"]), Some("c.example"), json!({})),
            "b": srv(json!(["10.0.0.6:443"]), Some("b.example"), json!({})),
        }));
        assert_eq!(listeners(&plan), ["10.0.0.6:80", "localhost:80"]);
        assert!(AutomaticHttpsPlan::listener_needs_local_addr(
            "localhost:80"
        ));
        assert_eq!(
            plan.scope_for_listen("localhost:80"),
            RedirectScope::default()
        );
        assert_eq!(
            plan.scope_for_local_addr("127.0.0.1".parse().unwrap())
                .redirect_hosts,
            ["a.example"],
            "the ::1-only site must be invisible on 127.0.0.1"
        );
        let v6 = plan.scope_for_local_addr("::1".parse().unwrap());
        assert_eq!(v6.redirect_hosts, ["a.example", "c.example"]);
        assert_eq!(v6.host_ports.get("c.example"), Some(&9443));
        // A listener on the specific address needs no local-address resolution.
        assert_eq!(
            plan.scope_for_listen("10.0.0.6:80").redirect_hosts,
            ["b.example"]
        );
    }

    #[test]
    fn normalize_host_handles_ports_brackets_trailing_dots_and_bare_ipv6() {
        for (input, expected) in [
            ("Example.COM.", "example.com"),
            ("example.com:8080", "example.com"),
            ("example.com.:80", "example.com"),
            ("[::1]:80", "::1"),
            ("[2001:DB8::1]", "2001:db8::1"),
            ("2001:db8::1", "2001:db8::1"),
            ("::1", "::1"),
            ("  a.b  ", "a.b"),
            ("10.0.0.5:443", "10.0.0.5"),
        ] {
            assert_eq!(normalize_host(input), expected, "{input}");
        }
    }

    #[test]
    fn plan_derives_multiple_non_standard_https_ports() {
        // Caddy records the first listener port for redirects and replaces it only when the
        // configured HTTPS port appears later (recordAutoHTTPSRedirectAddress).
        let value = json!({
            "apps": {"http": {"servers": {"srv0": {
                "listen": [":19443", ":18443"],
                "routes": [{"match": [{"host": ["example.com"]}],
                            "handle": [{"handler": "static_response", "body": "ok"}]}]
            }}}}
        });
        let parsed_plan = plan(&Config::from_value(value.clone()).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(parsed_plan.tls_ports, vec![18443, 19443]);
        assert_eq!(parsed_plan.redirect_ports.get("example.com"), Some(&19443));
        assert_eq!(
            parsed_plan.redirect_location("example.com", "/path"),
            "https://example.com:19443/path"
        );

        // When the configured HTTPS port is present in the listener set it wins the redirect,
        // and Caddy's makeRedirRoute suppresses the port because it equals the app HTTPS port.
        let mut value = value;
        value["apps"]["http"]["https_port"] = json!(18443);
        let parsed_plan = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert_eq!(parsed_plan.redirect_ports.get("example.com"), Some(&18443));
        assert_eq!(
            parsed_plan.redirect_location("example.com", "/path"),
            "https://example.com/path"
        );
    }

    #[test]
    fn plan_derives_mixed_custom_http_and_https_ports() {
        let value = json!({
            "apps": {"http": {
                "http_port": 18080,
                "https_port": 18443,
                "servers": {"srv0": {
                    "listen": [":18080", ":18443"],
                    "routes": [{"match": [{"host": ["example.com"]}],
                                "handle": [{"handler": "static_response", "body": "ok"}]}]
                }}
            }}
        });
        let plan = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert_eq!(plan.tls_ports, vec![18443]);
        assert_eq!(plan.redirect_ports.get("example.com"), Some(&18443));
        assert_eq!(
            plan.redirect_location("example.com", "/x"),
            "https://example.com/x",
            "Caddy suppresses the port when it equals the configured https_port"
        );
        assert!(!plan.needs_http_listener);
    }

    #[test]
    fn plan_keeps_explicit_http_hosts_cleartext_when_mixed_with_implicit_https() {
        // The adapter marks explicit `http://host:port` sites with automatic_https.skip and gives
        // them their own listener; the skipped host must stay cleartext even when another server
        // manages the same host over HTTPS.
        let value = json!({
            "apps": {"http": {
                "http_port": 18080,
                "https_port": 18443,
                "servers": {
                    "srv0": {
                        "listen": [":18081"],
                        "automatic_https": {"skip": ["localhost"]},
                        "routes": [{"match": [{"host": ["localhost"]}],
                                    "handle": [{"handler": "static_response", "body": "plain"}]}]
                    },
                    "srv1": {
                        "listen": [":18443"],
                        "routes": [{"match": [{"host": ["localhost"]}],
                                    "handle": [{"handler": "static_response", "body": "secure"}]}]
                    }
                }
            }}
        });
        let plan = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert_eq!(plan.tls_ports, vec![18443], "18081 stays cleartext");
        assert_eq!(plan.subjects, vec!["localhost".to_string()]);
        assert_eq!(plan.redirect_ports.get("localhost"), Some(&18443));
        assert!(plan.redirects_enabled);
    }

    #[test]
    fn plan_derives_catch_all_redirects_for_hostless_tls_servers() {
        // A catch-all HTTPS server with explicit TLS policies still gets HTTP->HTTPS redirects in
        // Caddy (there are no host matchers to add to the certificate set).
        let value = json!({
            "apps": {"http": {
                "http_port": 18080,
                "https_port": 18443,
                "servers": {"srv0": {
                    "listen": [":18443"],
                    "tls_connection_policies": [{}],
                    "routes": [{"handle": [{"handler": "static_response", "body": "catch all"}]}]
                }}
            }}
        });
        let plan = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert!(plan.subjects.is_empty(), "no hosts to manage");
        assert!(plan.redirect_all);
        assert!(plan.redirects_enabled);
        assert_eq!(plan.redirect_all_port, 18443);
        assert_eq!(
            plan.redirect_location("unknown.example", "/x"),
            "https://unknown.example/x"
        );
        assert!(plan.needs_http_listener);
    }

    #[test]
    fn plan_redirect_location_follows_caddy_make_redir_route() {
        let mut plan = AutomaticHttpsPlan {
            http_port: 80,
            https_port: 443,
            redirects_enabled: true,
            redirect_all: true,
            redirect_all_port: 8443,
            ..AutomaticHttpsPlan::default()
        };
        plan.redirect_ports.insert("example.com".to_string(), 8443);
        // Non-standard destination ports are appended.
        assert_eq!(
            plan.redirect_location("example.com", "/p?q=1"),
            "https://example.com:8443/p?q=1"
        );
        // The configured app HTTPS port, the HTTP port and 80/443 never get an explicit port.
        for suppressed in [80_u16, 443, 8443] {
            let mut plan = plan.clone();
            plan.https_port = 8443;
            plan.redirect_ports
                .insert("example.com".to_string(), suppressed);
            plan.redirect_all_port = suppressed;
            let location = plan.redirect_location("example.com", "/x");
            assert!(
                !location.contains(&format!(":{suppressed}")),
                "{suppressed}: {location}"
            );
            let unknown = plan.redirect_location("unknown.example", "/x");
            assert!(!unknown.contains(&format!(":{suppressed}")), "{unknown}");
        }
        // Hostless/catch-all destinations also follow the rule.
        let mut plan = AutomaticHttpsPlan {
            http_port: 80,
            https_port: 443,
            redirects_enabled: true,
            redirect_all: true,
            redirect_all_port: 9443,
            ..AutomaticHttpsPlan::default()
        };
        assert_eq!(
            plan.redirect_location("unknown.example", "/"),
            "https://unknown.example:9443/"
        );
        plan.redirect_all_port = 443;
        assert_eq!(
            plan.redirect_location("unknown.example", "/"),
            "https://unknown.example/"
        );
    }

    #[test]
    fn plan_derives_challenge_listener_when_http_port_differs() {
        // Caddy derives a redirect/challenge server on `http_port` when the TLS listeners are
        // elsewhere and no cleartext HTTP listener exists.
        let value = json!({
            "apps": {"http": {
                "http_port": 18080,
                "https_port": 18443,
                "servers": {"srv0": {
                    "listen": [":18443"],
                    "routes": [{"match": [{"host": ["example.com"]}],
                                "handle": [{"handler": "static_response", "body": "ok"}]}]
                }}
            }}
        });
        let parsed_plan = plan(&Config::from_value(value.clone()).unwrap())
            .unwrap()
            .unwrap();
        assert!(parsed_plan.needs_http_listener);
        assert_eq!(parsed_plan.http_listeners(), [":18080".to_string()]);

        // An existing cleartext listener on `http_port` is reused instead.
        let mut value = value;
        value["apps"]["http"]["servers"]["srv1"] = json!({
            "listen": [":18080"],
            "routes": [{"handle": [{"handler": "static_response", "body": "http"}]}]
        });
        let parsed_plan = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert!(!parsed_plan.needs_http_listener);
    }

    #[test]
    fn plan_ignores_disabled_servers_but_keeps_enabled_ones() {
        let value = json!({
            "apps": {"http": {
                "http_port": 18080,
                "https_port": 18443,
                "servers": {
                    "srv0": {
                        "listen": [":18443"],
                        "automatic_https": {"disable": true},
                        "routes": [{"match": [{"host": ["disabled.example"]}],
                                    "handle": [{"handler": "static_response", "body": "off"}]}]
                    },
                    "srv1": {
                        "listen": [":19443"],
                        "routes": [{"match": [{"host": ["enabled.example"]}],
                                    "handle": [{"handler": "static_response", "body": "on"}]}]
                    }
                }
            }}
        });
        let parsed_plan = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert_eq!(parsed_plan.subjects, vec!["enabled.example".to_string()]);
        assert_eq!(
            parsed_plan.redirect_hosts,
            vec!["enabled.example".to_string()]
        );
        assert!(!parsed_plan
            .redirect_hosts
            .contains(&"disabled.example".to_string()));
        assert_eq!(parsed_plan.tls_ports, vec![19443]);
        assert_eq!(
            parsed_plan.redirect_ports.get("enabled.example"),
            Some(&19443)
        );
    }

    #[test]
    fn plan_loaded_certificate_hosts_still_redirect_to_their_listener_port() {
        let mut value = json!({
            "apps": {
                "http": {
                    "http_port": 18080,
                    "https_port": 18443,
                    "servers": {"srv0": {
                        "listen": [":18443"],
                        "routes": [{"match": [{"host": ["example.com"]}],
                                    "handle": [{"handler": "static_response", "body": "ok"}]}]
                    }}
                },
                "tls": {"certificates": {"load_pem": [{
                    "certificate": include_str!("../testdata/https/example.com.pem"),
                    "key": include_str!("../testdata/https/example.com.key")
                }]}}
            }
        });
        let parsed_plan = plan(&Config::from_value(value.clone()).unwrap())
            .unwrap()
            .unwrap();
        assert!(
            parsed_plan.subjects.is_empty(),
            "managed certificate suppressed"
        );
        assert_eq!(parsed_plan.redirect_hosts, vec!["example.com".to_string()]);
        assert_eq!(parsed_plan.redirect_ports.get("example.com"), Some(&18443));
        assert_eq!(
            parsed_plan.redirect_location("example.com", "/path"),
            "https://example.com/path"
        );

        // `ignore_loaded_certificates` forces management but keeps the same redirect.
        value["apps"]["http"]["servers"]["srv0"]["automatic_https"] =
            json!({"ignore_loaded_certificates": true});
        let parsed_plan = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert_eq!(parsed_plan.subjects, vec!["example.com".to_string()]);
        assert_eq!(parsed_plan.force_reissue, vec!["example.com".to_string()]);
        assert_eq!(parsed_plan.redirect_ports.get("example.com"), Some(&18443));
    }

    #[test]
    fn plan_multiple_servers_for_same_host_use_caddy_winning_redirect_port() {
        let value = json!({
            "apps": {"http": {
                "http_port": 18080,
                "https_port": 18443,
                "servers": {
                    "srv0": {
                        "listen": [":18443"],
                        "routes": [{"match": [{"host": ["example.com"]}],
                                    "handle": [{"handler": "static_response", "body": "a"}]}]
                    },
                    "srv1": {
                        "listen": [":19443"],
                        "routes": [{"match": [{"host": ["example.com"]}],
                                    "handle": [{"handler": "static_response", "body": "b"}]}]
                    }
                }
            }}
        });
        let parsed_plan = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert_eq!(parsed_plan.tls_ports, vec![18443, 19443]);
        assert_eq!(parsed_plan.redirect_ports.get("example.com"), Some(&18443));
        assert_eq!(
            parsed_plan.redirect_location("example.com", "/"),
            "https://example.com/"
        );
    }

    #[test]
    fn plan_ip_and_empty_hosts_derive_internal_certificates_and_redirects() {
        // IP identifiers with default issuers use the internal CA and redirect to the listener
        // port like DNS names.
        let value = json!({
            "apps": {"http": {"servers": {"srv0": {
                "listen": [":8443"],
                "routes": [{"match": [{"host": ["203.0.113.7"]}],
                            "handle": [{"handler": "static_response", "body": "ip"}]}]
            }}}}
        });
        let parsed_plan = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert_eq!(parsed_plan.subjects, vec!["203.0.113.7".to_string()]);
        assert!(matches!(
            parsed_plan.policy_for("203.0.113.7").unwrap().issuer,
            AutomaticHttpsIssuer::Internal
        ));
        assert_eq!(
            parsed_plan.redirect_location("203.0.113.7", "/x"),
            "https://203.0.113.7:8443/x"
        );

        // A completely hostless server without TLS policies has no names to manage and no
        // implicit TLS to derive.
        let value = json!({
            "apps": {"http": {"servers": {"srv0": {
                "listen": [":8443"],
                "routes": [{"handle": [{"handler": "static_response", "body": "any"}]}]
            }}}}
        });
        assert!(plan(&Config::from_value(value).unwrap()).unwrap().is_none());
    }

    #[test]
    fn plan_manual_tls_server_still_gets_redirects() {
        // A server with explicit TLS policies and a manually loaded certificate does not manage
        // certificates, but Caddy still derives HTTP->HTTPS redirects for its hosts.
        let value = json!({
            "apps": {
                "http": {
                    "http_port": 18080,
                    "https_port": 18443,
                    "servers": {"srv0": {
                        "listen": [":18443"],
                        "tls_connection_policies": [{}],
                        "routes": [{"match": [{"host": ["example.com"]}],
                                    "handle": [{"handler": "static_response", "body": "manual"}]}]
                    }}
                },
                "tls": {"certificates": {"load_pem": [{
                    "certificate": include_str!("../testdata/https/example.com.pem"),
                    "key": include_str!("../testdata/https/example.com.key")
                }]}}
            }
        });
        let plan = plan(&Config::from_value(value).unwrap()).unwrap().unwrap();
        assert!(
            plan.subjects.is_empty(),
            "manual certificate, no automation"
        );
        assert_eq!(plan.redirect_hosts, vec!["example.com".to_string()]);
        assert!(plan.redirects_enabled);
        assert_eq!(plan.redirect_ports.get("example.com"), Some(&18443));
        assert_eq!(
            plan.redirect_location("example.com", "/x"),
            "https://example.com/x"
        );
    }

    #[test]
    fn plan_preserves_dns_challenge_configuration_for_the_issuer() {
        let mut value = serde_json::to_value(https_config()).unwrap();
        value["apps"]["tls"]["automation"]["policies"][0]["issuers"][0]["challenges"] = json!({"dns": {
            "provider": {"name": "cloudflare", "api_token": "config-token"},
            "propagation_timeout": 5_000_000_000_i64
        }});
        let plan = plan(&Config::from_value(value).unwrap())
            .unwrap()
            .expect("DNS challenge policy yields a plan");
        match &plan.policy_for("www.example.com").unwrap().issuer {
            AutomaticHttpsIssuer::Acme(config) => {
                assert_eq!(config.dns_provider.as_deref(), Some("cloudflare"));
                let challenge = config
                    .dns_challenge
                    .as_ref()
                    .expect("challenges.dns configuration retained in the plan");
                assert_eq!(challenge.provider, "cloudflare");
                assert_eq!(
                    challenge
                        .settings
                        .get("api_token")
                        .and_then(serde_json::Value::as_str),
                    Some("config-token")
                );
                assert_eq!(
                    challenge.propagation_timeout_duration(),
                    Some(std::time::Duration::from_secs(5))
                );
            }
            other => panic!("unexpected issuer: {other:?}"),
        }
    }

    #[test]
    fn plan_accepts_internal_issuers_and_rejects_unknown_or_on_demand() {
        let mut value = serde_json::to_value(https_config()).unwrap();
        value["apps"]["tls"]["automation"]["policies"][0]["issuers"] =
            json!([{"module": "internal"}]);
        let selected = plan(&Config::from_value(value.clone()).unwrap())
            .unwrap()
            .expect("internal policy yields a plan");
        assert!(matches!(
            selected.policy_for("www.example.com").unwrap().issuer,
            AutomaticHttpsIssuer::Internal
        ));

        value["apps"]["tls"]["automation"]["policies"][0]["issuers"] = json!([{"module": "bogus"}]);
        let error = plan(&Config::from_value(value.clone()).unwrap()).unwrap_err();
        assert!(error.to_string().contains("not implemented"), "{error}");

        value["apps"]["tls"]["automation"]["policies"][0]["issuers"] =
            json!([{"module": "internal", "name": "custom"}]);
        let error = plan(&Config::from_value(value.clone()).unwrap()).unwrap_err();
        assert!(
            error.to_string().contains("internal CA issuer options"),
            "{error}"
        );

        value["apps"]["tls"]["automation"]["policies"][0]["issuers"] = json!([]);
        value["apps"]["tls"]["automation"]["policies"][0]["on_demand"] = json!(true);
        let error = plan(&Config::from_value(value).unwrap()).unwrap_err();
        assert!(error.to_string().contains("on-demand"), "{error}");
    }

    #[test]
    fn host_matching_supports_wildcards() {
        assert!(host_matches("*.example.com", "api.example.com"));
        assert!(!host_matches("*.example.com", "a.b.example.com"));
        assert!(!host_matches("*.example.com", "example.com"));
        assert!(host_matches("example.com", "EXAMPLE.COM."));
    }

    // ---- provisioning with a fake ACME transport -----------------------------------------

    #[derive(Debug, Default)]
    struct FakeInner {
        requests: Mutex<Vec<HttpRequest>>,
        challenge_acked: Mutex<bool>,
        finalize_seen: Mutex<bool>,
        fail_new_order: Mutex<bool>,
        renewed_certificate: Mutex<bool>,
        base_url: Mutex<String>,
    }

    #[derive(Clone, Default, Debug)]
    struct FakeAcme {
        inner: Arc<FakeInner>,
    }

    const CERT_PEM: &str = include_str!("../testdata/https/example.com.pem");
    const CERT_KEY_PEM: &str = include_str!("../testdata/https/example.com.key");
    /// Later-validity certificate returned for renewals.
    const RENEWED_CERT_PEM: &str = include_str!("../testdata/renewal/renewed-example.com.pem");

    impl FakeAcme {
        fn set_fail_new_order(&self, fail: bool) {
            *self.inner.fail_new_order.lock().unwrap() = fail;
        }

        fn set_renewed_certificate(&self, renewed: bool) {
            *self.inner.renewed_certificate.lock().unwrap() = renewed;
        }

        /// Point the fake CA's advertised URLs at a local server (used by the real-TLS test).
        fn set_base_url(&self, base_url: impl Into<String>) {
            *self.inner.base_url.lock().unwrap() = base_url.into();
        }
    }

    fn response(status: u16, body: Value) -> HttpResponse {
        HttpResponse::with_json(status, &body)
            .unwrap()
            .with_header("Replay-Nonce", "nonce")
    }

    #[async_trait]
    impl AcmeTransport for FakeAcme {
        async fn request(&self, request: HttpRequest) -> Result<HttpResponse> {
            self.inner.requests.lock().unwrap().push(request.clone());
            let url = request.url.clone();
            let base = {
                let configured = self.inner.base_url.lock().unwrap().clone();
                if configured.is_empty() {
                    "https://acme.test".to_string()
                } else {
                    configured
                }
            };
            let body = if request.method == HttpMethod::Get && url.ends_with("/directory") {
                json!({
                    "newNonce": format!("{base}/new-nonce"),
                    "newAccount": format!("{base}/new-account"),
                    "newOrder": format!("{base}/new-order"),
                    "revokeCert": format!("{base}/revoke")
                })
            } else if url.ends_with("/new-account") {
                json!({"status": "valid", "contact": ["mailto:ops@example.com"]})
            } else if url.ends_with("/new-order") {
                if *self.inner.fail_new_order.lock().unwrap() {
                    return Ok(HttpResponse::with_problem(
                        400,
                        &json!({
                            "type": "urn:ietf:params:acme:error:serverInternal",
                            "detail": "fake CA is configured to fail newOrder",
                            "status": 400
                        }),
                    )
                    .unwrap()
                    .with_header("Replay-Nonce", "nonce"));
                }
                json!({"status": "pending",
                       "authorizations": [format!("{base}/authz/1")],
                       "finalize": format!("{base}/finalize/1")})
            } else if url.ends_with("/authz/1") {
                let acked = *self.inner.challenge_acked.lock().unwrap();
                if acked {
                    json!({"status": "valid", "identifier": {"type": "dns", "value": "example.com"}, "challenges": []})
                } else {
                    json!({"status": "pending", "identifier": {"type": "dns", "value": "example.com"},
                           "challenges": [{"type": "http-01", "url": format!("{base}/challenge/1"), "token": "tok", "status": "pending"}]})
                }
            } else if url.ends_with("/challenge/1") {
                *self.inner.challenge_acked.lock().unwrap() = true;
                json!({"type": "http-01", "url": format!("{base}/challenge/1"), "token": "tok", "status": "processing"})
            } else if url.ends_with("/finalize/1") {
                *self.inner.finalize_seen.lock().unwrap() = true;
                json!({"status": "processing"})
            } else if url.ends_with("/order/1") {
                if *self.inner.finalize_seen.lock().unwrap() {
                    json!({"status": "valid", "certificate": format!("{base}/cert/1"),
                           "authorizations": [format!("{base}/authz/1")],
                           "finalize": format!("{base}/finalize/1")})
                } else {
                    json!({"status": "ready",
                           "authorizations": [format!("{base}/authz/1")],
                           "finalize": format!("{base}/finalize/1")})
                }
            } else if url.ends_with("/cert/1") {
                let renewed = *self.inner.renewed_certificate.lock().unwrap();
                let pem = if renewed { RENEWED_CERT_PEM } else { CERT_PEM };
                return Ok(HttpResponse::new(200)
                    .with_header("Content-Type", "application/pem-certificate-chain")
                    .with_header("Replay-Nonce", "nonce")
                    .with_body(pem));
            } else {
                return Err(Error::Issuer(format!("unexpected fake ACME request {url}")));
            };
            let mut response = response(200, body);
            response.status = if url.ends_with("/new-account") || url.ends_with("/new-order") {
                201
            } else {
                200
            };
            if url.ends_with("/new-account") {
                response = response.with_header("Location", format!("{base}/account/1"));
            }
            if url.ends_with("/new-order") {
                response = response.with_header("Location", format!("{base}/order/1"));
            }
            Ok(response)
        }
    }

    fn fixture_cache_certificate(domain: &str) -> Certificate {
        let cert_pem = include_str!("../testdata/https/example.com.pem").to_string();
        let not_after_unix = crate::storage::certificate_validity_unix(&cert_pem)
            .expect("fixture validity")
            .1;
        let stored = StoredCertificate {
            certificate_pem: vec![cert_pem],
            private_key_pem: include_str!("../testdata/https/example.com.key").to_string(),
            token_key: None,
            domains: vec![domain.to_string()],
            not_after_unix,
            issuer_data: None,
            metadata_extra: std::collections::BTreeMap::new(),
        };
        stored_to_certificate(&stored, "acme.test-directory").expect("fixture certificate")
    }

    #[tokio::test]
    async fn shared_certificate_store_survives_generations_without_reissue() {
        let plan = plan(&implicit_https_config(&["example.com"]))
            .unwrap()
            .expect("default-on plan");
        let shared = Arc::new(SharedCertificateStore::new());
        shared
            .insert(fixture_cache_certificate("example.com"))
            .expect("fixture inserts");
        let directory = tempfile::tempdir().unwrap();
        // Empty data directory: the only source of the certificate is the shared in-memory cache,
        // so a re-issue would be observable as a transport request.
        let transport = Arc::new(NoopTransport::default());
        let provisioner = AutomaticHttpsProvisioner::new(
            transport.clone(),
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        )
        .with_certificate_store(Arc::clone(&shared))
        .with_renewal_scheduler(false);
        let provisioned = provisioner
            .provision(&plan, None)
            .await
            .expect("generation reuses shared cache");
        assert!(
            provisioned.issued.is_empty(),
            "valid cached certificate must not be re-issued on reload"
        );
        assert!(
            provisioned.resolver.covers("example.com"),
            "shared cache certificate is served by the new resolver"
        );
        assert_eq!(
            *transport
                .calls
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
            0,
            "no ACME request may be made when the shared cache covers the subject"
        );
        let renewals = provisioned.renewals.expect("shared store drives renewals");
        assert!(
            Arc::ptr_eq(renewals.store(), &shared),
            "the generation's renewal scheduler must reuse the shared store"
        );
    }

    #[tokio::test]
    async fn provisioner_obtains_missing_certificate_and_persists_it() {
        let directory = tempfile::tempdir().unwrap();
        let tokens = Arc::new(Http01TokenStore::new());
        let transport = Arc::new(FakeAcme::default());
        let provisioner =
            AutomaticHttpsProvisioner::new(transport.clone(), directory.path(), tokens.clone());
        let plan = plan(&https_config()).unwrap().unwrap();
        // Only manage example.com for this test (www.example.com would need a second
        // certificate; single-subject plans are what the driver issues).
        let mut plan = plan;
        plan.subjects = vec!["example.com".to_string()];
        let result = provisioner
            .provision(&plan, None)
            .await
            .expect("provisioning succeeds");
        assert_eq!(result.issued.len(), 1);
        assert_eq!(result.issued[0].domains, vec!["example.com".to_string()]);
        assert!(result.resolver.covers("example.com"));
        assert!(!transport.inner.requests.lock().unwrap().is_empty());
        // The certificate is persisted in the Caddy storage layout.
        let storage = FileStorage::new(directory.path());
        let keys = storage.list("").await.unwrap();
        assert_eq!(keys.len(), 1, "one stored certificate, got {keys:?}");

        // A second provisioner loads the persisted certificate without issuing again.
        let transport = Arc::new(FakeAcme::default());
        let second = AutomaticHttpsProvisioner::new(
            transport.clone(),
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        );
        let result = second.provision(&plan, None).await.unwrap();
        assert!(result.issued.is_empty());
        assert!(result.resolver.covers("example.com"));
        assert!(transport.inner.requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn internal_policy_provisions_local_leaf_and_exposes_trust_root() {
        let directory = tempfile::tempdir().unwrap();
        let plan = plan(&internal_config()).unwrap().unwrap();
        let transport = NoopTransport::default();
        let provisioner = AutomaticHttpsProvisioner::new(
            Arc::new(transport.clone()),
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        );
        let result = provisioner.provision(&plan, None).await.unwrap();

        assert_eq!(result.issued.len(), 1);
        assert_eq!(result.issued[0].issuer, "local");
        assert_eq!(
            result.issued[0].cert_chain_der.len(),
            2,
            "leaf plus intermediate"
        );
        assert!(result.resolver.covers("app.internal.example"));
        assert_eq!(
            *transport.calls.lock().unwrap(),
            0,
            "internal policies must not touch the ACME transport"
        );

        let ca = provisioner.ca_certificates().await.unwrap();
        assert_eq!(ca.len(), 1);
        assert!(!ca[0].root_der.is_empty());
        assert!(ca[0].root_pem.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(ca[0].chain_pem.contains("-----END CERTIFICATE-----"));
        assert_serves_verified_chain(
            Arc::clone(&result.resolver),
            ca[0].root_der.clone(),
            "app.internal.example",
        )
        .await;

        let keys = FileStorage::new(directory.path()).list("").await.unwrap();
        assert_eq!(keys.len(), 1, "one persisted internal leaf: {keys:?}");
        assert!(keys[0].starts_with("local/"), "{keys:?}");
    }

    #[tokio::test]
    async fn token_backed_policy_key_without_a_signer_fails_closed() {
        let directory = tempfile::tempdir().unwrap();
        let mut plan = plan(&internal_config()).unwrap().unwrap();
        plan.policies
            .first_mut()
            .expect("the internal policy")
            .certificate_key = Some(crate::certificate::TokenKeyRef::new(
            "softHSM",
            "example.com",
        ));
        let provisioner = AutomaticHttpsProvisioner::new(
            Arc::new(NoopTransport::default()),
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        );

        let error = provisioner
            .provision(&plan, None)
            .await
            .expect_err("a token-backed key must never fall back to a process-held key");
        let message = error.to_string();
        assert!(
            message.contains(
                "apps.tls.automation.policies[0].certificate_key: token-backed certificate key \
                 'example.com' has no token signer configured; refusing to fall back to a \
                 process-held key"
            ),
            "{message}"
        );
        assert!(
            FileStorage::new(directory.path())
                .list("")
                .await
                .unwrap()
                .is_empty(),
            "no certificate or key may be stored when the token signer is missing"
        );
    }

    #[tokio::test]
    async fn restart_reuses_the_internal_ca_and_persisted_leaf() {
        let directory = tempfile::tempdir().unwrap();
        let plan = plan(&internal_config()).unwrap().unwrap();
        let first = AutomaticHttpsProvisioner::new(
            Arc::new(NoopTransport::default()),
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        );
        let first_result = first.provision(&plan, None).await.unwrap();
        assert_eq!(first_result.issued.len(), 1);
        let first_ca = first.ca_certificates().await.unwrap();
        let first_keys = FileStorage::new(directory.path()).list("").await.unwrap();
        assert_eq!(first_ca.len(), 1);

        // A fresh provisioner over the same data directory behaves like a process restart.
        let second = AutomaticHttpsProvisioner::new(
            Arc::new(NoopTransport::default()),
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        );
        let second_result = second.provision(&plan, None).await.unwrap();
        assert!(
            second_result.issued.is_empty(),
            "persisted leaf must be reused instead of reissued"
        );
        assert!(second_result.resolver.covers("app.internal.example"));
        let second_ca = second.ca_certificates().await.unwrap();
        assert_eq!(second_ca.len(), 1);
        assert_eq!(
            second_ca[0].root_der, first_ca[0].root_der,
            "the persisted CA root must be reused"
        );
        assert_eq!(
            FileStorage::new(directory.path()).list("").await.unwrap(),
            first_keys,
            "no additional certificate files after restart"
        );
        assert_serves_verified_chain(
            Arc::clone(&second_result.resolver),
            second_ca[0].root_der.clone(),
            "app.internal.example",
        )
        .await;
    }

    #[tokio::test]
    async fn injectable_ca_storage_and_ca_name_are_used() {
        let directory = tempfile::tempdir().unwrap();
        let plan = plan(&internal_config()).unwrap().unwrap();
        let ca_storage = Arc::new(MemoryAcmeStorage::new());
        let provisioner = AutomaticHttpsProvisioner::new(
            Arc::new(NoopTransport::default()),
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        )
        .with_internal_ca_storage(ca_storage.clone())
        .with_internal_ca_name("custom");
        let result = provisioner.provision(&plan, None).await.unwrap();
        assert_eq!(result.issued.len(), 1);
        assert!(result.resolver.covers("app.internal.example"));

        let keys = FileStorage::new(directory.path()).list("").await.unwrap();
        assert!(
            keys.iter().any(|key| key.starts_with("custom/")),
            "leaves use the configured CA id: {keys:?}"
        );
        let root = CaStorage::load(ca_storage.as_ref(), "pki/authorities/custom/root.crt")
            .await
            .unwrap()
            .expect("root certificate persisted in the injected CA storage");
        assert!(String::from_utf8_lossy(&root).contains("BEGIN CERTIFICATE"));
        let ca = provisioner.ca_certificates().await.unwrap();
        assert_eq!(ca.len(), 1);
    }

    #[tokio::test]
    async fn internal_and_acme_policies_coexist() {
        let directory = tempfile::tempdir().unwrap();
        let plan = plan(&acme_and_internal_config()).unwrap().unwrap();
        let transport = Arc::new(FakeAcme::default());
        let provisioner = AutomaticHttpsProvisioner::new(
            transport.clone(),
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        );
        let result = provisioner.provision(&plan, None).await.unwrap();
        assert_eq!(result.issued.len(), 2, "one ACME and one internal leaf");
        assert!(result.resolver.covers("acme.example"));
        assert!(result.resolver.covers("app.internal.example"));
        assert!(
            !transport.inner.requests.lock().unwrap().is_empty(),
            "ACME policy uses the ACME transport"
        );
        let ca = provisioner.ca_certificates().await.unwrap();
        assert_eq!(
            ca.len(),
            1,
            "only the internal policy records CA certificates"
        );
        let keys = FileStorage::new(directory.path()).list("").await.unwrap();
        assert!(
            keys.iter().any(|key| key.starts_with("local/")),
            "internal leaf stored under the local CA id: {keys:?}"
        );
        assert!(
            keys.iter().any(|key| key.contains("acme.test")),
            "ACME leaf stored under the ACME issuer key: {keys:?}"
        );
    }

    #[tokio::test]
    async fn internal_ca_failures_are_loud() {
        let directory = tempfile::tempdir().unwrap();
        let plan = plan(&internal_config()).unwrap().unwrap();
        let provisioner = AutomaticHttpsProvisioner::new(
            Arc::new(NoopTransport::default()),
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        )
        .with_internal_ca_storage(Arc::new(FailingCaStorage));
        let error = provisioner.provision(&plan, None).await.unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("cannot initialize the internal CA"),
            "{message}"
        );
        assert!(message.contains("ca storage exploded"), "{message}");
        assert!(
            provisioner.ca_certificates().await.is_err()
                || provisioner.recorded_ca_certificates().is_empty()
        );
    }

    #[tokio::test]
    async fn provisioner_loads_persisted_certificates_into_resolver() {
        let directory = tempfile::tempdir().unwrap();
        let storage = FileStorage::new(directory.path());
        let stored = crate::storage::StoredCertificate {
            certificate_pem: vec![CERT_PEM.to_string()],
            private_key_pem: CERT_KEY_PEM.to_string(),
            token_key: None,
            domains: vec!["example.com".to_string()],
            not_after_unix: u64::MAX,
            issuer_data: None,
            metadata_extra: std::collections::BTreeMap::new(),
        };
        CertificateStorage::store(&storage, "local/example.com", &stored)
            .await
            .unwrap();
        let plan = AutomaticHttpsPlan {
            http_port: 80,
            https_port: 443,
            subjects: vec!["example.com".to_string()],
            redirect_hosts: vec!["example.com".to_string()],
            redirect_all: false,
            redirects_enabled: true,
            needs_http_listener: false,
            tls_ports: Vec::new(),
            redirect_ports: BTreeMap::new(),
            redirect_all_port: 443,
            force_reissue: Vec::new(),
            policies: Vec::new(),
            ..AutomaticHttpsPlan::default()
        };
        let provisioner = AutomaticHttpsProvisioner::new(
            Arc::new(FakeAcme::default()),
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        );
        let result = provisioner.provision(&plan, None).await.unwrap();
        assert!(result.issued.is_empty());
        assert!(result.resolver.covers("example.com"));
    }
    // ---- renewal wiring ------------------------------------------------------------------

    fn acme_renewal_config() -> Config {
        config(json!({
            "apps": {
                "tls": {"automation": {"policies": [
                    {"subjects": ["example.com"], "issuers": [
                        {"module": "acme", "ca": "https://acme.test/directory"}
                    ]}
                ]}},
                "http": {"servers": {"srv0": {
                    "listen": ["127.0.0.1:0"],
                    "tls_connection_policies": [{}],
                    "routes": [{"match": [{"host": ["example.com"]}],
                                "handle": [{"handler": "static_response", "body": "ok"}]}]
                }}}
            }
        }))
    }

    fn renewal_start() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    fn renewal_test_policy() -> RenewalPolicy {
        RenewalPolicy::new()
            .with_jitter(Duration::ZERO)
            .with_backoff(Duration::from_secs(10), Duration::from_secs(300))
    }

    /// The policy's default due time: two thirds through the certificate's lifetime.
    fn renewal_due(certificate: &Certificate) -> SystemTime {
        let lifetime = certificate
            .not_after
            .duration_since(certificate.not_before)
            .unwrap_or_default();
        certificate.not_before + lifetime.mul_f64(2.0 / 3.0)
    }

    fn leaf_der(pem: &str) -> Vec<u8> {
        crate::tls_server::certificates_from_pem(pem).expect("fixture PEM parses")[0]
            .as_ref()
            .to_vec()
    }

    #[tokio::test]
    async fn renewal_renews_due_acme_certificate_and_hot_swaps_resolver() {
        let directory = tempfile::tempdir().unwrap();
        let plan = plan(&acme_renewal_config()).unwrap().unwrap();
        let clock = Arc::new(ManualClock::new(renewal_start()));
        let fake = Arc::new(FakeAcme::default());
        let provisioner = AutomaticHttpsProvisioner::new(
            fake.clone(),
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        )
        .with_renewal_clock(clock.clone())
        .with_renewal_policy(renewal_test_policy())
        .with_renewal_scheduler(false);
        let result = provisioner.provision(&plan, None).await.unwrap();
        assert_eq!(result.issued.len(), 1);
        let renewals = result.renewals.expect("renewal scheduler returned");
        assert!(
            !renewals.is_running(),
            "background task is disabled for deterministic tests"
        );
        assert_eq!(renewals.managed_certificates().len(), 1);

        let old_certificate = result.issued[0].clone();
        let old_leaf = leaf_der(CERT_PEM);
        let new_leaf = leaf_der(RENEWED_CERT_PEM);
        let before = result
            .resolver
            .select(Some("example.com"))
            .expect("certificate resolved");
        assert_eq!(before.cert[0].as_ref(), old_leaf.as_slice());

        clock.set(renewal_due(&old_certificate) + Duration::from_secs(1));
        fake.set_renewed_certificate(true);
        let outcomes = renewals.run_once(clock.now()).await;
        assert_eq!(outcomes.len(), 1);
        assert!(
            outcomes[0].is_renewed(),
            "expected a successful renewal: {outcomes:?}"
        );

        let after = result
            .resolver
            .select(Some("example.com"))
            .expect("renewed certificate resolved");
        assert!(
            !Arc::ptr_eq(&before, &after),
            "resolver must hot-swap to a new CertifiedKey"
        );
        assert_eq!(
            before.cert[0].as_ref(),
            old_leaf.as_slice(),
            "an in-flight handshake keeps the certificate it resolved"
        );
        assert_eq!(
            after.cert[0].as_ref(),
            new_leaf.as_slice(),
            "new handshakes see the renewed certificate"
        );
        let managed = renewals.managed_certificates();
        assert_eq!(managed.len(), 1);
        assert!(managed[0].not_after > old_certificate.not_after);
        assert!(
            renewals.next_renewal(clock.now()).unwrap().due_at > clock.now(),
            "the renewed certificate is not due immediately"
        );
        assert!(renewals.history().iter().any(RenewalOutcome::is_renewed));
    }

    #[tokio::test]
    async fn failed_issuance_serves_placeholder_and_retries_in_background() {
        // A public-CA hostname whose issuance is rejected must not fail the whole apply: the
        // server serves a placeholder and the generation-scoped RenewalScheduler retries
        // issuance in the background with bounded backoff, hot-swapping the real cert when
        // it is obtained.
        let directory = tempfile::tempdir().unwrap();
        let plan = plan(&acme_renewal_config()).unwrap().unwrap();
        let clock = Arc::new(ManualClock::new(renewal_start()));
        let fake = Arc::new(FakeAcme::default());
        fake.set_fail_new_order(true);
        let provisioner = AutomaticHttpsProvisioner::new(
            fake.clone(),
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        )
        .with_renewal_clock(clock.clone())
        .with_renewal_policy(renewal_test_policy())
        .with_renewal_scheduler(false);

        // Phase 1: issuance is rejected; provision() must still succeed with a placeholder.
        let result = provisioner
            .provision(&plan, None)
            .await
            .expect("provision succeeds despite issuer rejection");
        assert!(
            result.issued.is_empty(),
            "no certificate is issued when the CA rejects"
        );
        assert!(
            result.resolver.covers("example.com"),
            "resolver covers the subject with a placeholder certificate"
        );
        let placeholder = result
            .resolver
            .select(Some("example.com"))
            .expect("placeholder resolved");
        let renewals = result.renewals.expect("renewal scheduler returned");
        assert_eq!(renewals.managed_certificates().len(), 1);

        // Phase 2: the CA starts succeeding; a background retry obtains the real cert.
        fake.set_fail_new_order(false);
        fake.set_renewed_certificate(true);
        clock.set(clock.now() + Duration::from_secs(1));
        let outcomes = renewals.run_once(clock.now()).await;
        assert_eq!(outcomes.len(), 1);
        assert!(
            outcomes[0].is_renewed(),
            "expected a successful background issuance: {outcomes:?}"
        );

        // Phase 3: the resolver hot-swaps to the real certificate.
        let after = result
            .resolver
            .select(Some("example.com"))
            .expect("real certificate resolved");
        assert!(
            !Arc::ptr_eq(&placeholder, &after),
            "resolver must hot-swap from placeholder to the real certificate"
        );
        assert!(renewals.history().iter().any(RenewalOutcome::is_renewed));
    }

    #[tokio::test]
    async fn failed_renewal_keeps_certificate_and_backs_off() {
        let directory = tempfile::tempdir().unwrap();
        let plan = plan(&acme_renewal_config()).unwrap().unwrap();
        let clock = Arc::new(ManualClock::new(renewal_start()));
        let fake = Arc::new(FakeAcme::default());
        let provisioner = AutomaticHttpsProvisioner::new(
            fake.clone(),
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        )
        .with_renewal_clock(clock.clone())
        .with_renewal_policy(renewal_test_policy())
        .with_renewal_scheduler(false);
        let result = provisioner.provision(&plan, None).await.unwrap();
        let renewals = result.renewals.expect("renewal scheduler");
        let old_certificate = result.issued[0].clone();
        let old_not_after = old_certificate.not_after;
        let before = result.resolver.select(Some("example.com")).unwrap();

        clock.set(renewal_due(&old_certificate) + Duration::from_secs(1));
        let now = clock.now();
        fake.set_fail_new_order(true);
        let outcomes = renewals.run_once(now).await;
        let RenewalOutcome::Failed { retry_at, .. } = &outcomes[0] else {
            panic!("expected a failed renewal: {outcomes:?}");
        };
        let retry_at = *retry_at;
        assert!(retry_at > now, "failure schedules a backoff retry");
        let after_failure = result.resolver.select(Some("example.com")).unwrap();
        assert!(
            Arc::ptr_eq(&before, &after_failure),
            "a failed renewal keeps the old certificate installed"
        );
        assert_eq!(renewals.managed_certificates()[0].not_after, old_not_after);

        // Before the retry time, the certificate is not due again.
        let outcomes = renewals.run_once(now + Duration::from_secs(1)).await;
        assert!(
            outcomes.is_empty(),
            "backoff suppresses retries until retry_at: {outcomes:?}"
        );
        assert_eq!(
            renewals
                .next_renewal(now + Duration::from_secs(1))
                .unwrap()
                .due_at,
            retry_at,
            "the scheduler reports the backoff retry time"
        );

        // The next attempt at the retry time fails again and backs off further.
        clock.set(retry_at);
        let outcomes = renewals.run_once(retry_at).await;
        let RenewalOutcome::Failed {
            retry_at: retry_again_at,
            ..
        } = &outcomes[0]
        else {
            panic!("expected a second failed renewal: {outcomes:?}");
        };
        let first_delay = retry_at.duration_since(now).unwrap();
        let second_delay = retry_again_at.duration_since(retry_at).unwrap();
        assert!(
            second_delay > first_delay,
            "exponential backoff: {first_delay:?} then {second_delay:?}"
        );
    }

    #[tokio::test]
    async fn scheduler_lifecycle_starts_stops_and_does_not_leak_across_generations() {
        let directory = tempfile::tempdir().unwrap();
        let plan = plan(&acme_renewal_config()).unwrap().unwrap();
        let fake = Arc::new(FakeAcme::default());
        let provisioner = AutomaticHttpsProvisioner::new(
            fake,
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        );
        let first = provisioner.provision(&plan, None).await.unwrap();
        let first_renewals = first.renewals.expect("first generation scheduler");
        assert!(first_renewals.is_running());
        assert_eq!(first_renewals.store().len(), 1);

        // A new generation over the same provisioner gets its own scheduler and reuses certs.
        let second = provisioner.provision(&plan, None).await.unwrap();
        assert!(second.issued.is_empty(), "certificate is reused");
        let second_renewals = second.renewals.expect("second generation scheduler");
        assert!(second_renewals.is_running());

        first_renewals.stop().await;
        assert!(!first_renewals.is_running());
        assert!(first_renewals.is_finished());
        assert!(first_renewals.scheduler().is_stopped());
        second_renewals.stop().await;
        assert!(!second_renewals.is_running());
        assert!(second_renewals.scheduler().is_stopped());

        // Dropping a generation without an explicit stop aborts its scheduler (no leak).
        let third = provisioner.provision(&plan, None).await.unwrap();
        let third_renewals = third.renewals.expect("third generation scheduler");
        assert!(third_renewals.is_running());
        let scheduler = Arc::clone(third_renewals.scheduler());
        drop(third_renewals);
        assert!(scheduler.is_stopped(), "drop aborts the scheduler task");
    }

    #[tokio::test]
    async fn scheduler_can_be_started_explicitly_when_disabled() {
        let directory = tempfile::tempdir().unwrap();
        let plan = plan(&acme_renewal_config()).unwrap().unwrap();
        let provisioner = AutomaticHttpsProvisioner::new(
            Arc::new(FakeAcme::default()),
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        )
        .with_renewal_scheduler(false);
        let result = provisioner.provision(&plan, None).await.unwrap();
        let renewals = result.renewals.expect("scheduler returned");
        assert!(!renewals.is_running());
        assert!(renewals.start());
        assert!(renewals.is_running());
        assert!(!renewals.start(), "starting twice is a no-op");
        renewals.stop().await;
        assert!(!renewals.is_running());
    }

    #[tokio::test]
    async fn internal_leaf_renews_with_manual_clock() {
        let directory = tempfile::tempdir().unwrap();
        let plan = plan(&internal_config()).unwrap().unwrap();
        let clock = Arc::new(ManualClock::new(renewal_start()));
        let provisioner = AutomaticHttpsProvisioner::new(
            Arc::new(NoopTransport::default()),
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        )
        .with_renewal_clock(clock.clone())
        .with_internal_ca_clock(clock.clone())
        .with_renewal_policy(renewal_test_policy())
        .with_renewal_scheduler(false);
        let result = provisioner.provision(&plan, None).await.unwrap();
        let old_certificate = result.issued[0].clone();
        assert_eq!(old_certificate.issuer, "local");
        let renewals = result.renewals.expect("renewal scheduler");
        let ca_before = provisioner.ca_certificates().await.unwrap();

        clock.set(renewal_due(&old_certificate) + Duration::from_secs(1));
        let before = result
            .resolver
            .select(Some("app.internal.example"))
            .expect("internal leaf resolves");
        let outcomes = renewals.run_once(clock.now()).await;
        assert!(
            outcomes[0].is_renewed(),
            "expected internal leaf renewal: {outcomes:?}"
        );
        let after = result
            .resolver
            .select(Some("app.internal.example"))
            .expect("renewed internal leaf resolves");
        assert!(!Arc::ptr_eq(&before, &after));
        let managed = renewals.managed_certificates();
        assert_eq!(managed.len(), 1);
        assert_eq!(managed[0].issuer, "local");
        assert!(
            managed[0].not_after > old_certificate.not_after,
            "renewed internal leaf has a later expiry"
        );
        let ca_after = provisioner.ca_certificates().await.unwrap();
        assert_eq!(
            ca_after[0].root_der, ca_before[0].root_der,
            "internal leaf renewal reuses the local CA"
        );
    }

    // ---- native trusted roots over real TLS ------------------------------------------------

    const ACME_TLS_CERT_PEM: &str = include_str!("../testdata/acme/localhost-cert.pem");
    const ACME_TLS_KEY_PEM: &str = include_str!("../testdata/acme/localhost-key.pem");
    const UNRELATED_ACME_ROOT_PEM: &str = include_str!("../testdata/acme/unrelated-cert.pem");

    fn pem_block_der(pem: &str, label: &str) -> Vec<u8> {
        let begin = format!("-----BEGIN {label}-----");
        let end = format!("-----END {label}-----");
        let mut inside = false;
        let mut base64 = String::new();
        for line in pem.lines() {
            let line = line.trim();
            if line == begin {
                inside = true;
            } else if line == end {
                inside = false;
            } else if inside {
                base64.push_str(line);
            }
        }
        STANDARD.decode(base64.as_bytes()).unwrap()
    }

    /// Serve the scripted fake ACME CA over real HTTPS on 127.0.0.1, with its advertised URLs
    /// pointing back at the local server. Returns the bound port.
    fn spawn_tls_acme_server(fake: FakeAcme) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        fake.set_base_url(format!("https://127.0.0.1:{port}"));
        let listener = TcpListener::from_std(listener).unwrap();
        let certificates = parse_pem_certificates(ACME_TLS_CERT_PEM.as_bytes()).unwrap();
        let key = pem_block_der(ACME_TLS_KEY_PEM, "PRIVATE KEY");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                certificates,
                rustls::pki_types::PrivatePkcs8KeyDer::from(key).into(),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let fake = fake.clone();
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let service =
                        service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                            let fake = fake.clone();
                            async move {
                                let (parts, body) = request.into_parts();
                                let body = body
                                    .collect()
                                    .await
                                    .map(|collected| collected.to_bytes().to_vec())
                                    .unwrap_or_default();
                                let path = parts
                                    .uri
                                    .path_and_query()
                                    .map(|path| path.as_str())
                                    .unwrap_or("/");
                                let url = format!("https://127.0.0.1:{port}{path}");
                                let method = match parts.method {
                                    hyper::Method::GET => HttpMethod::Get,
                                    hyper::Method::HEAD => HttpMethod::Head,
                                    hyper::Method::POST => HttpMethod::Post,
                                    hyper::Method::DELETE => HttpMethod::Delete,
                                    _ => HttpMethod::Post,
                                };
                                let headers = parts
                                    .headers
                                    .iter()
                                    .map(|(name, value)| {
                                        (
                                            name.to_string(),
                                            value.to_str().unwrap_or_default().to_string(),
                                        )
                                    })
                                    .collect();
                                let request = HttpRequest {
                                    method,
                                    url,
                                    headers,
                                    body,
                                };
                                let response = match fake.request(request).await {
                                    Ok(response) => response,
                                    Err(error) => {
                                        return Ok::<_, std::convert::Infallible>(
                                            HyperResponse::builder()
                                                .status(StatusCode::INTERNAL_SERVER_ERROR)
                                                .body(Full::new(Bytes::from(error.to_string())))
                                                .unwrap(),
                                        );
                                    }
                                };
                                let mut builder = HyperResponse::builder().status(
                                    StatusCode::from_u16(response.status)
                                        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                                );
                                for (name, value) in &response.headers {
                                    builder = builder.header(name.as_str(), value.as_str());
                                }
                                Ok::<_, std::convert::Infallible>(
                                    builder.body(Full::new(Bytes::from(response.body))).unwrap(),
                                )
                            }
                        });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        port
    }

    fn local_acme_config(port: u16, trusted_roots: Option<PathBuf>) -> Config {
        let mut value = serde_json::to_value(https_config()).unwrap();
        value["apps"]["tls"]["automation"]["policies"][0]["issuers"][0]["ca"] =
            json!(format!("https://127.0.0.1:{port}/directory"));
        if let Some(root) = trusted_roots {
            value["apps"]["tls"]["automation"]["policies"][0]["issuers"][0]
                ["trusted_roots_pem_files"] = json!([root]);
        }
        Config::from_value(value).unwrap()
    }

    #[tokio::test]
    async fn provisioner_honors_configured_trusted_roots_over_real_tls() {
        let fake = FakeAcme::default();
        let port = spawn_tls_acme_server(fake.clone());
        let directory = tempfile::tempdir().unwrap();
        let root_file = directory.path().join("acme-ca.pem");
        std::fs::write(&root_file, ACME_TLS_CERT_PEM).unwrap();
        let mut plan = plan(&local_acme_config(port, Some(root_file)))
            .unwrap()
            .expect("plan exists");
        plan.subjects = vec!["www.example.com".to_string()];
        // Start from a transport that trusts only an unrelated root: success is only possible if
        // the configured trusted_roots_pem_files replace that store.
        let base: Arc<dyn AcmeTransport> = Arc::new(
            HyperTransport::with_root_certificates(
                parse_pem_certificates(UNRELATED_ACME_ROOT_PEM.as_bytes()).unwrap(),
            )
            .unwrap(),
        );
        let provisioner = AutomaticHttpsProvisioner::new(
            base,
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        )
        .with_renewal_scheduler(false);
        let result = provisioner
            .provision(&plan, None)
            .await
            .expect("real-TLS ACME issuance with configured trusted roots");
        assert_eq!(result.issued.len(), 1);
        assert!(result.resolver.covers("www.example.com"));
        let requests = fake.inner.requests.lock().unwrap();
        assert!(
            requests
                .iter()
                .any(|request| request.url.ends_with("/directory")),
            "the ACME client must have fetched the directory over real TLS"
        );
        assert!(
            requests
                .iter()
                .any(|request| request.url.contains("/new-order")),
            "the ACME order flow must have run over real TLS"
        );
    }

    #[tokio::test]
    async fn renewal_uses_configured_trusted_roots_over_real_tls() {
        let fake = FakeAcme::default();
        let port = spawn_tls_acme_server(fake.clone());
        let directory = tempfile::tempdir().unwrap();
        let root_file = directory.path().join("acme-ca.pem");
        std::fs::write(&root_file, ACME_TLS_CERT_PEM).unwrap();
        let mut plan = plan(&local_acme_config(port, Some(root_file)))
            .unwrap()
            .expect("plan exists");
        plan.subjects = vec!["www.example.com".to_string()];
        let clock = Arc::new(ManualClock::new(renewal_start()));
        let base: Arc<dyn AcmeTransport> = Arc::new(
            HyperTransport::with_root_certificates(
                parse_pem_certificates(UNRELATED_ACME_ROOT_PEM.as_bytes()).unwrap(),
            )
            .unwrap(),
        );
        let provisioner = AutomaticHttpsProvisioner::new(
            base,
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        )
        .with_renewal_clock(clock.clone())
        .with_renewal_policy(renewal_test_policy())
        .with_renewal_scheduler(false);
        let result = provisioner
            .provision(&plan, None)
            .await
            .expect("initial issuance with configured trusted roots");
        let issued = result.issued[0].clone();
        let renewals = result.renewals.expect("renewal scheduler");
        fake.set_renewed_certificate(true);
        clock.set(renewal_due(&issued) + Duration::from_secs(1));
        let outcomes = renewals.run_once(clock.now()).await;
        assert!(
            outcomes[0].is_renewed(),
            "renewal must use the configured roots: {outcomes:?}"
        );
        let managed = renewals.managed_certificates();
        assert_eq!(managed.len(), 1);
        assert!(managed[0].not_after > issued.not_after);
    }

    #[tokio::test]
    async fn provisioner_rejects_acme_tls_without_configured_trusted_roots() {
        let fake = FakeAcme::default();
        let port = spawn_tls_acme_server(fake.clone());
        let directory = tempfile::tempdir().unwrap();
        let mut plan = plan(&local_acme_config(port, None)).unwrap().unwrap();
        plan.subjects = vec!["www.example.com".to_string()];
        let base: Arc<dyn AcmeTransport> = Arc::new(
            HyperTransport::with_root_certificates(
                parse_pem_certificates(UNRELATED_ACME_ROOT_PEM.as_bytes()).unwrap(),
            )
            .unwrap(),
        );
        let provisioner = AutomaticHttpsProvisioner::new(
            base,
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        )
        .with_renewal_scheduler(false);
        let error = provisioner.provision(&plan, None).await.unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("invalid peer certificate") || message.contains("UnknownIssuer"),
            "expected a TLS trust failure without configured roots, got: {message}"
        );
        assert!(
            fake.inner.requests.lock().unwrap().is_empty(),
            "no ACME request may reach an untrusted CA"
        );
    }

    #[tokio::test]
    async fn provisioner_fails_loudly_when_transport_cannot_reconfigure_trust() {
        let directory = tempfile::tempdir().unwrap();
        let root_file = directory.path().join("ca.pem");
        std::fs::write(&root_file, ACME_TLS_CERT_PEM).unwrap();
        let mut plan = plan(&local_acme_config(18443, Some(root_file)))
            .unwrap()
            .unwrap();
        plan.subjects = vec!["www.example.com".to_string()];
        // A scripted test transport has no TLS stack to reconfigure; it must error rather than
        // silently keep trusting the platform store.
        let fake = Arc::new(FakeAcme::default());
        let provisioner = AutomaticHttpsProvisioner::new(
            fake.clone(),
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        )
        .with_renewal_scheduler(false);
        let error = provisioner.provision(&plan, None).await.unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("does not support explicit trusted roots"),
            "expected a loud transport error, got: {message}"
        );
        assert!(fake.inner.requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn provisioner_fails_loudly_for_missing_trusted_root_file() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing-ca.pem");
        let mut plan = plan(&local_acme_config(18443, Some(missing.clone())))
            .unwrap()
            .unwrap();
        plan.subjects = vec!["www.example.com".to_string()];
        let fake = Arc::new(FakeAcme::default());
        let provisioner = AutomaticHttpsProvisioner::new(
            fake.clone(),
            directory.path(),
            Arc::new(Http01TokenStore::new()),
        )
        .with_renewal_scheduler(false);
        let error = provisioner.provision(&plan, None).await.unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains(missing.to_string_lossy().as_ref()),
            "error must name the bad trusted-roots path: {message}"
        );
        assert!(message.contains("cannot read"), "{message}");
        assert!(
            fake.inner.requests.lock().unwrap().is_empty(),
            "no ACME request may be attempted when explicit roots cannot be loaded"
        );
    }
    fn implicit_https_config_with_tls(tls: serde_json::Value) -> Config {
        Config::from_value(serde_json::json!({
            "apps": {
                "http": {"servers": {"srv0": {
                    "listen": [":443"],
                    "routes": [{
                        "match": [{"host": ["example.com"]}],
                        "handle": [{"handler": "static_response", "body": "ok"}]
                    }]
                }}},
                "tls": tls
            }
        }))
        .expect("test config decodes")
    }

    #[test]
    fn ocsp_policy_flags_and_interval_are_typed_into_the_plan() {
        let config = implicit_https_config_with_tls(serde_json::json!({
            "automation": {
                "ocsp_interval": 7_200_000_000_000_i64,
                "policies": [{
                    "subjects": ["example.com"],
                    "disable_ocsp_stapling": true,
                    "must_staple": true
                }]
            }
        }));
        let plan = plan(&config).unwrap().unwrap();
        assert_eq!(
            plan.ocsp_check_interval,
            std::time::Duration::from_secs(2 * 60 * 60)
        );
        let configured = plan
            .policies
            .iter()
            .find(|policy| {
                policy
                    .subjects
                    .iter()
                    .any(|subject| subject == "example.com")
            })
            .expect("configured policy is planned");
        assert!(configured.disable_ocsp_stapling);
        assert!(configured.must_staple);
        let policy = plan.ocsp_policy_for("example.com");
        assert!(!policy.enabled);
        assert!(policy.must_staple);
        assert_eq!(
            policy.check_interval,
            std::time::Duration::from_secs(2 * 60 * 60)
        );
        // Must-Staple + disabled stapling is a loud configuration state.
        assert!(matches!(
            policy.validate_requirements(),
            Err(crate::ocsp::OcspError::MustStapleDisabled)
        ));
    }

    #[test]
    fn manual_certificate_ocsp_toggle_is_typed() {
        let config = implicit_https_config_with_tls(serde_json::json!({
            "disable_ocsp_stapling": true
        }));
        let plan = plan(&config).unwrap().unwrap();
        assert!(plan.manual_disable_ocsp_stapling);
        let tls = config.tls().expect("tls app configured");
        let policy = crate::ocsp::OcspPolicy::for_manual(tls, plan.ocsp_check_interval);
        assert!(!policy.enabled);
        assert!(!policy.must_staple);
    }

    #[test]
    fn ocsp_responder_overrides_are_rejected_loudly() {
        let config = implicit_https_config_with_tls(serde_json::json!({
            "automation": {
                "policies": [{
                    "subjects": ["example.com"],
                    "ocsp_overrides": {
                        "http://ocsp.example.test": "http://ocsp2.example.test"
                    }
                }]
            }
        }));
        let error = plan(&config).expect_err("ocsp_overrides must be rejected");
        let message = error.to_string();
        assert!(
            message.contains("ocsp_overrides"),
            "error must name the unsupported field: {message}"
        );
        assert!(message.contains("T-TLS-051"), "{message}");
        assert!(matches!(error, Error::Unsupported { .. }), "{error:?}");
    }

    fn all_files_below(root: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut files = Vec::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(directory) = pending.pop() {
            let Ok(entries) = std::fs::read_dir(&directory) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    pending.push(path);
                } else {
                    files.push(path);
                }
            }
        }
        files
    }

    #[test]
    fn per_policy_storage_is_a_located_unsupported_error() {
        let mut value = serde_json::to_value(https_config()).unwrap();
        value["apps"]["tls"]["automation"]["policies"][0]["storage"] =
            serde_json::json!({"module": "file_system", "root": "/srv/policy-data"});
        let error = plan(&config(value)).expect_err("per-policy storage must be loud");
        let message = error.to_string();
        assert!(message.contains("policies[0].storage"), "{message}");
        assert!(message.contains("T-TLS-068"), "{message}");
    }

    #[tokio::test]
    async fn provisioner_uses_configured_global_storage_and_reloads_from_it() {
        let configured = tempfile::tempdir().unwrap();
        let default_data = tempfile::tempdir().unwrap();
        let mut value = serde_json::to_value(https_config()).unwrap();
        value["storage"] = serde_json::json!({
            "module": "file_system",
            "root": configured.path().to_string_lossy()
        });
        let config = config(value);
        let mut plan = plan(&config).unwrap().unwrap();
        plan.subjects = vec!["example.com".to_string()];

        // This is the server hook: select the backend from the configuration and hand it to the
        // provisioner instead of relying on the default data directory.
        let selected = SelectedStorage::from_config(&config, Some(default_data.path())).unwrap();
        assert_eq!(selected.root(), Some(configured.path()));

        let transport = Arc::new(FakeAcme::default());
        let provisioner = AutomaticHttpsProvisioner::new(
            transport.clone(),
            default_data.path(),
            Arc::new(Http01TokenStore::new()),
        )
        .with_storage(selected.clone());
        let result = provisioner.provision(&plan, None).await.unwrap();
        assert_eq!(result.issued.len(), 1);

        let stored = FileStorage::new(configured.path()).list("").await.unwrap();
        assert_eq!(stored.len(), 1, "one persisted certificate: {stored:?}");
        assert!(
            stored[0].ends_with("/example.com"),
            "certificate stored under the Caddy layout: {stored:?}"
        );
        let default_stored = FileStorage::new(default_data.path())
            .list("")
            .await
            .unwrap();
        assert!(
            default_stored.is_empty(),
            "the default data directory must not be written when another backend is selected: \
             {default_stored:?}"
        );
        // ACME account material is persisted through the selected backend too (CertMagic layout
        // `acme/<ca-dir>/users/<user>/account.{key,json}`).
        let account_files = all_files_below(configured.path());
        assert!(
            account_files
                .iter()
                .any(|path| path.file_name().is_some_and(|name| name == "account.json")),
            "account.json missing from configured storage: {account_files:?}"
        );
        assert!(
            account_files
                .iter()
                .any(|path| path.file_name().is_some_and(|name| name == "account.key")),
            "account.key missing from configured storage: {account_files:?}"
        );

        // Reload: a fresh provisioner with the same selected backend loads the persisted
        // certificate instead of re-issuing.
        let reload_transport = Arc::new(FakeAcme::default());
        let reloaded = AutomaticHttpsProvisioner::new(
            reload_transport.clone(),
            default_data.path(),
            Arc::new(Http01TokenStore::new()),
        )
        .with_storage(selected);
        let result = reloaded.provision(&plan, None).await.unwrap();
        assert!(result.issued.is_empty(), "reload must not re-issue");
        assert!(result.resolver.covers("example.com"));
        assert!(
            reload_transport.inner.requests.lock().unwrap().is_empty(),
            "reload must not touch the ACME transport"
        );
    }
    #[test]
    fn plan_parses_a_token_held_certificate_key() {
        let value = json!({
            "apps": {
                "tls": {"automation": {"policies": [{
                    "subjects": ["example.com"],
                    "certificate_key": {"token": {"label": "softHSM", "key_id": "example.com"}},
                    "issuers": [{"module": "acme", "ca": "https://acme.test/directory"}]
                }]}},
                "http": {"servers": {"srv0": {
                    "listen": ["127.0.0.1:0"],
                    "tls_connection_policies": [{}],
                    "routes": [{"match": [{"host": ["example.com"]}],
                                "handle": [{"handler": "static_response", "body": "ok"}]}]
                }}}
            }
        });
        let parsed_plan = plan(&config(value)).unwrap().unwrap();
        let policy = parsed_plan.policy_for("example.com").unwrap();
        let token = policy
            .certificate_key
            .as_ref()
            .expect("token-held certificate key");
        assert_eq!(token.label, "softHSM");
        assert_eq!(token.key_id, "example.com");
    }

    #[test]
    fn plan_rejects_unknown_certificate_key_references() {
        let plan_error = |certificate_key: serde_json::Value| {
            let value = json!({
                "apps": {
                    "tls": {"automation": {"policies": [{
                        "subjects": ["example.com"],
                        "certificate_key": certificate_key,
                        "issuers": [{"module": "acme", "ca": "https://acme.test/directory"}]
                    }]}},
                    "http": {"servers": {"srv0": {
                        "listen": ["127.0.0.1:0"],
                        "tls_connection_policies": [{}],
                        "routes": [{"match": [{"host": ["example.com"]}],
                                    "handle": [{"handler": "static_response", "body": "ok"}]}]
                    }}}
                }
            });
            plan(&config(value)).unwrap_err().to_string()
        };

        let error = plan_error(json!({"hsm": {"slot": 0}}));
        assert!(
            error.contains("apps.tls.automation.policies[0].certificate_key"),
            "{error}"
        );
        assert!(
            error.contains("unsupported certificate key source"),
            "{error}"
        );

        let error = plan_error(json!({"token": {"label": "softHSM"}}));
        assert!(
            error.contains("apps.tls.automation.policies[0].certificate_key.token.key_id"),
            "{error}"
        );

        let error = plan_error(json!({"token": {"label": "softHSM", "key_id": "k", "pin": "x"}}));
        assert!(
            error.contains("apps.tls.automation.policies[0].certificate_key.token.pin"),
            "{error}"
        );

        let error = plan_error(json!("softHSM"));
        assert!(
            error.contains("apps.tls.automation.policies[0].certificate_key"),
            "{error}"
        );
    }
}
