//! Upstream-fetch policy for federated (OIDC) sources.
//!
//! The federated client talks to an upstream identity provider over HTTP: OIDC
//! discovery, JWKS retrieval, and the token endpoint. Those responses are
//! attacker-influenced in the same way any redirect or DNS answer is, so every
//! upstream fetch passes through the policy gate defined here:
//!
//! * **No redirects.** The [`UpstreamHttp`] transport contract forbids following
//!   redirects; a 3xx response that reaches the policy layer is rejected with
//!   [`FetchError::Redirect`] instead of being silently followed (mix-up and
//!   SSRF-via-redirect defence).
//! * **Public/reserved IP gate.** Hosts are resolved through a [`HostResolver`]
//!   before the fetch; every resolved address must be globally routable, so
//!   loopback, RFC 1918, CGNAT, link-local, multicast, reserved, and
//!   documentation ranges are denied ([`is_public_ip`]).
//! * **Bounded TTL.** Cached upstream documents (discovery, JWKS) expire after
//!   at most [`FetchPolicy::max_ttl`], regardless of any freshness the server
//!   claims.
//! * **Refetch-on-kid-miss cap.** When signature verification misses on `kid`
//!   the caller may refetch the JWKS, but at most
//!   [`FetchPolicy::max_refetches_per_kid`] times per cache key, bounding a
//!   hostile or flapping upstream into a fetch storm.
//!
//! The transport, resolver, and clock are traits so an in-process fixture IdP
//! (see `tests/federated.rs`) can exercise every branch without a network.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use thiserror::Error;
use url::Url;

/// Errors from the fetch policy gate or the upstream transport.
#[derive(Debug, Error)]
pub enum FetchError {
    /// The URL is not an absolute http(s) URL.
    #[error("invalid upstream url: {0}")]
    InvalidUrl(String),
    /// The upstream answered with a redirect; the policy forbids following it.
    #[error("upstream redirect not followed (status {status}, location {location:?})")]
    Redirect { status: u16, location: String },
    /// A resolved upstream address is not globally routable.
    #[error("upstream host {host} resolved to non-public address {ip}")]
    NonPublicIp { host: String, ip: IpAddr },
    /// The host did not resolve.
    #[error("upstream host {host} did not resolve")]
    Unresolved { host: String },
    /// The cached document exceeded its bounded TTL.
    #[error("cached upstream document expired (age {age:?} > max {max:?})")]
    TtlExpired { age: Duration, max: Duration },
    /// A non-2xx response came back from the upstream.
    #[error("upstream fetch of {url} failed (status {status})")]
    HttpStatus { url: String, status: u16 },
    /// The refetch-on-kid-miss cap was reached.
    #[error("refetch cap reached for {key} (max {max})")]
    RefetchCap { key: String, max: usize },
    /// Transport-level failure (connect, IO, body read).
    #[error("upstream transport error: {0}")]
    Transport(String),
}

/// A response from the upstream transport.
#[derive(Debug, Clone)]
pub struct FetchResponse {
    /// HTTP status code.
    pub status: u16,
    /// `Location` header when the status is a redirect (informational; the
    /// policy rejects redirects rather than following them).
    pub location: Option<String>,
    /// Raw response body.
    pub body: Vec<u8>,
}

/// HTTP transport boundary for upstream fetches.
///
/// Implementations **must not follow redirects**: a 3xx response is returned to
/// the policy layer as-is so the no-redirect rule is enforced in one place.
/// Real implementations (e.g. reqwest with redirect policy disabled) satisfy
/// this; the fixture IdP in the test suite does trivially.
#[async_trait]
pub trait UpstreamHttp: Send + Sync {
    /// GET `url` without following redirects.
    async fn get(&self, url: &Url) -> Result<FetchResponse, FetchError>;

    /// POST `body` to `url` with the given content type, without following
    /// redirects. Used for the OIDC token endpoint.
    async fn post(
        &self,
        url: &Url,
        content_type: &str,
        body: &[u8],
    ) -> Result<FetchResponse, FetchError>;
}

/// Resolves upstream hostnames to addresses for the public-IP gate.
#[async_trait]
pub trait HostResolver: Send + Sync {
    /// Resolve `host` to its addresses. An empty list is an error
    /// ([`FetchError::Unresolved`]).
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, FetchError>;
}

/// System DNS resolver backed by `tokio::net::lookup_host`.
pub struct SystemResolver;

#[async_trait]
impl HostResolver for SystemResolver {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, FetchError> {
        let addrs: Vec<IpAddr> = tokio::net::lookup_host((host, 0u16))
            .await
            .map_err(|e| FetchError::Transport(format!("dns lookup for {host}: {e}")))?
            .map(|sa| sa.ip())
            .collect();
        if addrs.is_empty() {
            return Err(FetchError::Unresolved {
                host: host.to_string(),
            });
        }
        Ok(addrs)
    }
}

/// Monotonic-ish clock source for TTL accounting, injectable for tests.
pub trait TimeSource: Send + Sync {
    /// Current time as a duration since an arbitrary epoch.
    fn now(&self) -> Duration;
}

/// Wall-clock time source (seconds since the unix epoch).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemTimeSource;

impl TimeSource for SystemTimeSource {
    fn now(&self) -> Duration {
        Duration::from_secs_f64(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or_default(),
        )
    }
}

/// Manually driven clock for tests. `Clone` shares the same clock so a test
/// can keep a handle after boxing one into a `PolicyFetch`.
#[derive(Debug, Default, Clone)]
pub struct ManualClock {
    now: Arc<Mutex<Duration>>,
}

impl ManualClock {
    /// Create a clock starting at `start`.
    pub fn new(start: Duration) -> Self {
        Self {
            now: Arc::new(Mutex::new(start)),
        }
    }

    /// Advance the clock by `delta`.
    pub fn advance(&self, delta: Duration) {
        let mut now = self.now.lock().expect("clock lock");
        *now += delta;
    }
}

impl TimeSource for ManualClock {
    fn now(&self) -> Duration {
        *self.now.lock().expect("clock lock")
    }
}

/// The upstream-fetch policy: bounded TTL and refetch-on-kid-miss cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchPolicy {
    /// Maximum age of a cached upstream document before it is refetched.
    /// Values above [`FetchPolicy::MAX_TTL`] are clamped at construction.
    pub max_ttl: Duration,
    /// Maximum number of refetches (e.g. JWKS on kid miss) per cache key.
    pub max_refetches_per_key: usize,
}

impl FetchPolicy {
    /// Hard upper bound on `max_ttl` (1 hour): a stale-by-configuration cache
    /// is as dangerous as a stale-by-server cache.
    pub const MAX_TTL: Duration = Duration::from_secs(3600);

    /// New policy; `max_ttl` is clamped to [`Self::MAX_TTL`].
    pub fn new(max_ttl: Duration, max_refetches_per_key: usize) -> Self {
        Self {
            max_ttl: max_ttl.min(Self::MAX_TTL),
            max_refetches_per_key,
        }
    }
}

impl Default for FetchPolicy {
    fn default() -> Self {
        Self {
            max_ttl: Duration::from_secs(600),
            max_refetches_per_key: 3,
        }
    }
}

/// A cached upstream document with its insertion time.
#[derive(Debug, Clone)]
struct CacheEntry {
    body: Vec<u8>,
    inserted_at: Duration,
}

/// TTL-bounded, refetch-capped cache of upstream documents.
#[derive(Debug, Default)]
pub struct FetchCache {
    entries: Mutex<HashMap<String, CacheEntry>>,
    refetches: Mutex<HashMap<String, usize>>,
}

impl FetchCache {
    /// Create an empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Look up `key`. Returns `None` when absent or when the entry is older
    /// than `max_ttl` at time `now` (expired entries are dropped).
    pub fn get(&self, key: &str, now: Duration, max_ttl: Duration) -> Option<Vec<u8>> {
        let mut entries = self.entries.lock().expect("cache lock");
        match entries.get(key) {
            Some(entry) if now.saturating_sub(entry.inserted_at) <= max_ttl => {
                Some(entry.body.clone())
            }
            Some(_) => {
                entries.remove(key);
                None
            }
            None => None,
        }
    }

    /// Insert (or replace) `key` with `body` stamped at `now`.
    pub fn put(&self, key: &str, body: Vec<u8>, now: Duration) {
        self.entries.lock().expect("cache lock").insert(
            key.to_string(),
            CacheEntry {
                body,
                inserted_at: now,
            },
        );
    }

    /// Record one refetch against `key` and report whether the cap allows it.
    /// Returns `false` once `key` has been refetched `max` times.
    pub fn note_refetch(&self, key: &str, max: usize) -> bool {
        let mut refetches = self.refetches.lock().expect("refetch lock");
        let count = refetches.get(key).copied().unwrap_or(0);
        if count >= max {
            return false;
        }
        refetches.insert(key.to_string(), count + 1);
        true
    }

    /// Reset the refetch budget for `key` (e.g. after a successful refetch
    /// that returned a fresh document).
    pub fn reset_refetches(&self, key: &str) {
        self.refetches.lock().expect("refetch lock").remove(key);
    }
}

/// The fetch-policy gate: resolves hosts, enforces the public-IP rule,
/// rejects redirects, and caches documents under a bounded TTL with a
/// refetch-on-kid-miss cap.
pub struct PolicyFetch<B: UpstreamHttp> {
    policy: FetchPolicy,
    backend: B,
    resolver: Box<dyn HostResolver>,
    cache: FetchCache,
    clock: Box<dyn TimeSource>,
}

impl<B: UpstreamHttp> PolicyFetch<B> {
    /// Wrap `backend` with `policy`, `resolver`, and `clock`.
    pub fn new(
        policy: FetchPolicy,
        backend: B,
        resolver: Box<dyn HostResolver>,
        clock: Box<dyn TimeSource>,
    ) -> Self {
        Self {
            policy,
            backend,
            resolver,
            cache: FetchCache::new(),
            clock,
        }
    }

    /// The policy in effect.
    pub fn policy(&self) -> &FetchPolicy {
        &self.policy
    }

    /// The underlying cache (for tests and introspection).
    pub fn cache(&self) -> &FetchCache {
        &self.cache
    }

    /// Validate a URL: absolute, http/https, non-empty host.
    fn validate_url(url: &Url) -> Result<(), FetchError> {
        match url.scheme() {
            "http" | "https" => {}
            other => {
                return Err(FetchError::InvalidUrl(format!(
                    "scheme {other:?} not allowed"
                )))
            }
        }
        if url.host_str().unwrap_or("").is_empty() {
            return Err(FetchError::InvalidUrl("missing host".into()));
        }
        Ok(())
    }

    /// Public-IP gate for one URL. Literal IPs are checked directly; hostnames
    /// go through the resolver and every resolved address must be public
    /// (fail-closed on a mixed answer).
    async fn gate_url(&self, url: &Url) -> Result<(), FetchError> {
        Self::validate_url(url)?;
        let host = url.host_str().expect("validated above");
        if let Ok(literal) = host.parse::<IpAddr>() {
            if !is_public_ip(literal) {
                return Err(FetchError::NonPublicIp {
                    host: host.to_string(),
                    ip: literal,
                });
            }
            return Ok(());
        }
        let addrs = self.resolver.resolve(host).await?;
        if addrs.is_empty() {
            return Err(FetchError::Unresolved {
                host: host.to_string(),
            });
        }
        for ip in addrs {
            if !is_public_ip(ip) {
                return Err(FetchError::NonPublicIp {
                    host: host.to_string(),
                    ip,
                });
            }
        }
        Ok(())
    }

    /// Fetch `url` through the gate, honouring the cache. `key` names the
    /// cached document (typically the JWKS or discovery URL); a fresh cache
    /// hit is returned without touching the transport.
    pub async fn fetch(&self, key: &str, url: &Url) -> Result<Vec<u8>, FetchError> {
        let now = self.clock.now();
        if let Some(body) = self.cache.get(key, now, self.policy.max_ttl) {
            return Ok(body);
        }
        self.fetch_uncached(key, url).await
    }

    /// Force a refetch of `url` under `key`, subject to the refetch cap.
    /// Used on JWKS kid miss.
    pub async fn refetch(&self, key: &str, url: &Url) -> Result<Vec<u8>, FetchError> {
        if !self
            .cache
            .note_refetch(key, self.policy.max_refetches_per_key)
        {
            return Err(FetchError::RefetchCap {
                key: key.to_string(),
                max: self.policy.max_refetches_per_key,
            });
        }
        // The refetch budget is deliberately NOT reset on success: the cap
        // bounds total refetches per key (e.g. JWKS on kid miss), not
        // consecutive failures. A successful refetch refreshes the cached
        // document, so a kid that misses again would otherwise loop forever.
        let body = self.fetch_uncached(key, url).await?;
        Ok(body)
    }

    async fn fetch_uncached(&self, key: &str, url: &Url) -> Result<Vec<u8>, FetchError> {
        self.gate_url(url).await?;
        let resp = self.backend.get(url).await?;
        if (300..400).contains(&resp.status) {
            return Err(FetchError::Redirect {
                status: resp.status,
                location: resp.location.unwrap_or_default(),
            });
        }
        if !(200..300).contains(&resp.status) {
            return Err(FetchError::HttpStatus {
                url: url.to_string(),
                status: resp.status,
            });
        }
        self.cache.put(key, resp.body.clone(), self.clock.now());
        Ok(resp.body)
    }

    /// POST `body` to `url` (token endpoint) through the gate. POSTs are not
    /// cached; redirects are still rejected.
    pub async fn post(
        &self,
        url: &Url,
        content_type: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, FetchError> {
        self.gate_url(url).await?;
        let resp = self.backend.post(url, content_type, body).await?;
        if (300..400).contains(&resp.status) {
            return Err(FetchError::Redirect {
                status: resp.status,
                location: resp.location.unwrap_or_default(),
            });
        }
        if !(200..300).contains(&resp.status) {
            return Err(FetchError::HttpStatus {
                url: url.to_string(),
                status: resp.status,
            });
        }
        Ok(resp.body)
    }
}

/// Whether `ip` is a globally routable (public) address.
///
/// Denies unspecified, loopback, link-local (incl. 169.254 metadata), private
/// (RFC 1918 / ULA fc00::/7), CGNAT 100.64/10, documentation (192.0.2/24,
/// 198.51.100/24, 203.0.113/24, 2001:db8::/32), benchmarking, multicast,
/// reserved, broadcast, and IPv4-mapped/embedded private forms.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                // 100.64/10 CGNAT (second octet 64..=127)
                && !(o[0] == 100 && (64..=127).contains(&o[1]))
                // 192.0.0.0/24 IETF protocol assignments + 192.0.2/24 TEST-NET-1
                && !(o[0] == 192 && o[1] == 0 && o[2] == 0)
                && !(o[0] == 192 && o[1] == 0 && o[2] == 2)
                // 198.18/15 benchmarking + 198.51.100/24 TEST-NET-2
                && !(o[0] == 198 && (o[1] == 18 || o[1] == 19))
                && !(o[0] == 198 && o[1] == 51 && o[2] == 100)
                // 203.0.113/24 TEST-NET-3
                && !(o[0] == 203 && o[1] == 0 && o[2] == 113)
                // 240.0.0.0/4 reserved (covers broadcast already, kept explicit)
                && o[0] < 240
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            // :: (unspecified) and ::1 (loopback) are judged before the
            // embedded-v4 branch below: ::1 would otherwise recurse as
            // 0.0.0.1, which is neither loopback nor private in IPv4 terms.
            if v6.is_unspecified() || v6.is_loopback() {
                return false;
            }
            // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d):
            // judge the embedded v4 address.
            let embedded_v4 = o[..10].iter().all(|b| *b == 0)
                && ((o[10] == 0xff && o[11] == 0xff) || o[..12].iter().all(|b| *b == 0));
            if embedded_v4 {
                return is_public_ip(IpAddr::V4(std::net::Ipv4Addr::new(
                    o[12], o[13], o[14], o[15],
                )));
            }
            // fc00::/7 unique-local
            (o[0] & 0xfe) != 0xfc
                // fe80::/10 link-local
                && !(o[0] == 0xfe && (o[1] & 0xc0) == 0x80)
                // 2001:db8::/32 documentation
                && !(o[0] == 0x20 && o[1] == 0x01 && o[2] == 0x0d && o[3] == 0xb8)
                // ff00::/8 multicast
                && o[0] != 0xff
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip literal")
    }

    #[test]
    fn public_ips_allowed() {
        for s in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "2606:2800:220:1:248:1893:25c8:1946",
        ] {
            assert!(is_public_ip(ip(s)), "{s} should be public");
        }
    }

    #[test]
    fn reserved_and_private_ips_denied() {
        for s in [
            "0.0.0.0",
            "10.0.0.1",
            "10.255.255.255",
            "127.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "2001:db8::1",
            "ff02::1",
            // IPv4-mapped private forms
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            assert!(!is_public_ip(ip(s)), "{s} should be denied");
        }
        // 172.32.x is NOT private (boundary of RFC 1918)
        assert!(is_public_ip(ip("172.32.0.1")));
        assert!(is_public_ip(ip("100.128.0.1")));
    }

    /// Backend that returns canned responses keyed by URL string.
    struct CannedBackend {
        responses: Mutex<HashMap<String, FetchResponse>>,
    }

    #[async_trait]
    impl UpstreamHttp for CannedBackend {
        async fn get(&self, url: &Url) -> Result<FetchResponse, FetchError> {
            self.responses
                .lock()
                .expect("backend")
                .get(url.as_str())
                .cloned()
                .ok_or_else(|| FetchError::Transport("no canned response".into()))
        }
        async fn post(
            &self,
            _url: &Url,
            _ct: &str,
            _body: &[u8],
        ) -> Result<FetchResponse, FetchError> {
            Err(FetchError::Transport("post unused".into()))
        }
    }

    impl CannedBackend {
        fn with(url: &str, resp: FetchResponse) -> Self {
            let mut m = HashMap::new();
            m.insert(url.to_string(), resp);
            Self {
                responses: Mutex::new(m),
            }
        }
    }

    /// Resolver mapping every host to a fixed address list.
    struct FixedResolver(Vec<IpAddr>);

    #[async_trait]
    impl HostResolver for FixedResolver {
        async fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, FetchError> {
            Ok(self.0.clone())
        }
    }

    fn gate_with(
        resolver_addrs: Vec<IpAddr>,
        backend: CannedBackend,
    ) -> PolicyFetch<CannedBackend> {
        PolicyFetch::new(
            FetchPolicy::default(),
            backend,
            Box::new(FixedResolver(resolver_addrs)),
            Box::new(SystemTimeSource),
        )
    }

    #[tokio::test]
    async fn private_ip_fetch_blocked() {
        let gate = gate_with(
            vec![ip("127.0.0.1")],
            CannedBackend::with(
                "https://idp.example.com/jwks",
                FetchResponse {
                    status: 200,
                    location: None,
                    body: b"{}".to_vec(),
                },
            ),
        );
        let url = Url::parse("https://idp.example.com/jwks").unwrap();
        let err = gate.fetch("jwks", &url).await.unwrap_err();
        assert!(matches!(err, FetchError::NonPublicIp { ip: addr, .. } if addr == ip("127.0.0.1")));
    }

    #[tokio::test]
    async fn literal_private_ip_in_url_blocked() {
        let gate = gate_with(
            vec![ip("8.8.8.8")],
            CannedBackend::with(
                "https://192.168.4.7/jwks",
                FetchResponse {
                    status: 200,
                    location: None,
                    body: b"{}".to_vec(),
                },
            ),
        );
        let url = Url::parse("https://192.168.4.7/jwks").unwrap();
        let err = gate.fetch("jwks", &url).await.unwrap_err();
        assert!(matches!(err, FetchError::NonPublicIp { .. }));
    }

    #[tokio::test]
    async fn redirect_response_blocked() {
        let gate = gate_with(
            vec![ip("93.184.216.34")],
            CannedBackend::with(
                "https://idp.example.com/jwks",
                FetchResponse {
                    status: 302,
                    location: Some("http://169.254.169.254/latest/meta-data".into()),
                    body: vec![],
                },
            ),
        );
        let url = Url::parse("https://idp.example.com/jwks").unwrap();
        let err = gate.fetch("jwks", &url).await.unwrap_err();
        assert!(matches!(err, FetchError::Redirect { status: 302, .. }));
    }

    #[tokio::test]
    async fn cache_hit_avoids_transport_and_ttl_bounds() {
        let clock = ManualClock::new(Duration::from_secs(100));
        let policy = FetchPolicy::new(Duration::from_secs(50), 2);
        let gate = PolicyFetch::new(
            policy,
            CannedBackend::with(
                "https://idp.example.com/.well-known/openid-configuration",
                FetchResponse {
                    status: 200,
                    location: None,
                    body: b"{\"issuer\":\"x\"}".to_vec(),
                },
            ),
            Box::new(FixedResolver(vec![ip("8.8.8.8")])),
            Box::new(clock.clone()),
        );
        let url = Url::parse("https://idp.example.com/.well-known/openid-configuration").unwrap();
        let first = gate.fetch("discovery", &url).await.expect("first fetch");
        assert_eq!(first, b"{\"issuer\":\"x\"}");
        // Within TTL: served from cache even though the backend would still answer.
        let second = gate.fetch("discovery", &url).await.expect("cache hit");
        assert_eq!(second, first);
        // Beyond TTL: entry expires; backend still has the canned answer, so a
        // refetch succeeds and re-stamps the entry.
        clock.advance(Duration::from_secs(51));
        let third = gate
            .fetch("discovery", &url)
            .await
            .expect("refetch after ttl");
        assert_eq!(third, first);
    }

    #[tokio::test]
    async fn ttl_cap_clamped_and_refetch_cap_enforced() {
        let policy = FetchPolicy::new(Duration::from_secs(99_999), 2);
        assert_eq!(policy.max_ttl, FetchPolicy::MAX_TTL);

        let clock = ManualClock::new(Duration::from_secs(0));
        let gate = PolicyFetch::new(
            policy,
            CannedBackend::with(
                "https://idp.example.com/jwks",
                FetchResponse {
                    status: 200,
                    location: None,
                    body: b"{}".to_vec(),
                },
            ),
            Box::new(FixedResolver(vec![ip("8.8.8.8")])),
            Box::new(clock),
        );
        let url = Url::parse("https://idp.example.com/jwks").unwrap();
        gate.fetch("jwks", &url).await.expect("initial");
        // Two refetches allowed by the cap...
        gate.refetch("jwks", &url).await.expect("refetch 1");
        gate.refetch("jwks", &url).await.expect("refetch 2");
        // ...the third trips the cap.
        let err = gate.refetch("jwks", &url).await.unwrap_err();
        assert!(matches!(err, FetchError::RefetchCap { max: 2, .. }));
    }
}
