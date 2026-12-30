//! The runtime supervisor.
//!
//! The supervisor watches the [`GenerationStore`]. When a new generation becomes active it builds
//! routers, updates the listener map, adds/removes listeners as addresses change, and rebinds the
//! admin API if its address changed. Listeners are never torn down for an unchanged address, so a
//! reload does not create a listening gap.
//!
//! When started by systemd with `LISTEN_FDS` (`LISTEN_PID` matching this process), inherited
//! listening sockets are adopted instead of bound; see [`crate::activation`] for the mapping and
//! mismatch policy. A reload never re-adopts descriptors: sockets are adopted on the first apply,
//! and listeners added later bind normally.

use std::collections::BTreeMap;
#[cfg(feature = "http3")]
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use caddy_rs_admin::inventory::{RuntimeIntrospectionSource, RuntimeInventorySnapshot};
use caddy_rs_admin::{
    AdminApi, CertificateMetrics, LoggingConfig, MetricsRegistry, SharedRequestRecorder,
    UpstreamStatusSource,
};
use caddy_rs_core::{Generation, GenerationStore, HttpServer, ListenAddr, Network};
use caddy_rs_http::RouterBuilder;
use caddy_rs_proxy::{
    handler_factory_with_status_sink_and_server_software, HealthCheckScheduler, UpstreamStatusSink,
};
use caddy_rs_tls::{
    build_server_config, build_server_config_with_cert_resolver, listener_uses_tls,
    plan_automatic_https, resolver_from_config, staple_for_certificate, AcmeTlsAlpnResolver,
    AcmeTransport, AutomaticHttpsIssuer, AutomaticHttpsPlan, AutomaticHttpsProvisioner,
    AutomaticHttpsRenewals, CertificateResolver, HyperOcspTransport, HyperTransport,
    NoAcmeTransport, OcspError, OcspPolicy, OcspStapler, SharedOcspStapler, TlsAlpn01TokenStore,
    TlsResolver, TlsServerOptions, DEFAULT_HTTPS_PORT,
};
use tokio::sync::watch;

use crate::activation::{plan_activation, ActivationError, ActivationPlan, SocketActivation};
use crate::auto_https::PreparedAutomaticHttps;
use crate::error::{Error, Result};
use crate::limits::ServerLimits;
use crate::listeners::{
    bind, bind_admin, bind_admin_remote, remote_admin_tls_config, ListenerHandle, ListenerState,
    SharedListeners,
};
use crate::observability::{record_certificate_metrics, AccessLogRuntime, ServerAccessLogPolicy};
use crate::proxy_protocol::ListenerWrappers;
use crate::upstream_status::ProxyUpstreamStatusSource;

/// Observable runtime state after an apply.
#[derive(Debug, Clone, Default)]
pub struct RuntimeStatus {
    /// Active configuration generation id.
    pub generation_id: Option<u64>,
    /// Configured listen address to actual bound address (`:0` resolves here).
    pub listeners: BTreeMap<String, String>,
    /// Admin API bound address, if enabled.
    pub admin: Option<String>,
}

impl RuntimeStatus {
    /// Find the actual bound address for a configured listen string.
    pub fn listener_address(&self, configured: &str) -> Option<&str> {
        self.listeners.get(configured).map(String::as_str)
    }

    /// Every bound listener, keyed by its configured address (`127.0.0.1:8080`,
    /// `udp/127.0.0.1:8443`, ...). A test that re-picks ports after an `AddrInUse` retry reads the
    /// addresses actually bound instead of the ones it asked for.
    pub fn listener_addresses(&self) -> impl Iterator<Item = (&str, &str)> {
        self.listeners
            .iter()
            .map(|(configured, bound)| (configured.as_str(), bound.as_str()))
    }
}

/// Caddy's shutdown timing configuration (`apps.http.grace_period` / `shutdown_delay`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ShutdownTiming {
    /// Time to keep serving after a shutdown is requested, before initiating the grace period.
    shutdown_delay: Option<Duration>,
    /// Maximum time to wait for active ordinary connections after shutdown is initiated.
    ///
    /// `None` (absent or zero in the configuration) is Caddy's **eternal grace period**: the
    /// server waits indefinitely for in-flight requests and idle connection shutdowns. Hijacked
    /// connections (WebSockets/extended CONNECT) are excluded, matching Go's
    /// `http.Server.Shutdown`, which neither closes nor waits for them.
    grace_period: Option<Duration>,
}

impl ShutdownTiming {
    fn from_config(config: &caddy_rs_core::Config) -> Self {
        let http = config.http();
        Self {
            // Caddy tests these with `> 0`, so zero and negative values mean "no limit": an
            // eternal grace period and no shutdown delay (`modules/caddyhttp/app.go` 731, 757).
            shutdown_delay: http
                .and_then(|http| http.shutdown_delay)
                .filter(|duration| duration.is_positive())
                .map(|duration| std::time::Duration::from_nanos(duration.as_nanos() as u64)),
            grace_period: http
                .and_then(|http| http.grace_period)
                .filter(|duration| duration.is_positive())
                .map(|duration| std::time::Duration::from_nanos(duration.as_nanos() as u64)),
        }
    }
}

/// A TLS listener without any certificate fails the apply rather than serve cleartext or complete
/// no handshakes — except in `stock_compat`, where upstream's behaviour is matched instead.
///
/// The mode is passed in rather than inferred here: `T-TLS-105` requires the caller to thread
/// `stock_compat` to the guard, so that every fail-closed guard is visibly conditioned on the mode
/// at its call site instead of each one rediscovering it (and one of them forgetting).
///
/// The *cause* is passed in as well (`T-TLS-104`): the two call sites know different things — the
/// manual arm knows only that nothing was loaded, the automatic arm also knows the plan's subjects
/// and the server's listeners — so each arm's advice differs by cause instead of one fixed string
/// that is wrong at one of them.
enum CertificatesGap<'a> {
    /// No automation plan: the operator must supply the certificates themselves.
    Manual,
    /// An automation plan exists, but provisioning resolved no certificate for this listener.
    Automatic {
        /// Every listener of the server; the message names them all.
        listeners: &'a [String],
        /// Host matchers the server's routes declare that the plan's subjects do not cover.
        unmanaged_hosts: &'a [String],
        /// Subjects the plan did manage.
        subjects: &'a [String],
    },
}

/// The located error for a TLS listener that resolved no certificate, with the cause-specific
/// advice of [`CertificatesGap`].
fn missing_certificates_error(
    listen: &str,
    server_name: &str,
    https_port: u16,
    stock_compat: bool,
    gap: &CertificatesGap<'_>,
) -> Option<Error> {
    if stock_compat {
        // Upstream accepts this configuration, and it is *not* because `autohttps.go:185` simply
        // continues. `:142-146` runs first and installs an implicit TLS connection policy for a
        // server whose listeners are all on the HTTPS port, so that server's `TLSConnPolicies` is
        // no longer empty and the `continue` at `:185` does not fire. `app.go:568` then computes
        // `useTLS := len(srv.TLSConnPolicies) > 0 && ...`, which is true, so the listener
        // terminates TLS with no certificate selected for that server. The server contributes no
        // subject to `uniqueDomainsForCerts`; the empty `serverDomainSet` only skips HTTP->HTTPS
        // redirect registration. Caddy emits no error and no warning (DIV-0165).
        return None;
    }
    let cause = match gap {
        CertificatesGap::Manual => {
            "no certificates are configured and no automatic-HTTPS plan covers this listener; set \
             `apps.tls.certificates.load_pem`/`load_files` to supply one"
                .to_string()
        }
        CertificatesGap::Automatic {
            listeners,
            unmanaged_hosts,
            subjects,
        } => {
            let hosts = if unmanaged_hosts.is_empty() {
                "the server's routes declare no host matcher (catch-all)".to_string()
            } else {
                let entries: Vec<String> = unmanaged_hosts
                    .iter()
                    .map(|host| format!("`{host}`"))
                    .collect();
                format!(
                    "host matcher {} is not covered by the plan",
                    entries.join(", ")
                )
            };
            // The plan does not track per-subject listener addresses, so the managed subjects are
            // annotated with this server's listeners.
            let listeners = listeners
                .iter()
                .map(|listen| format!("`{listen}`"))
                .collect::<Vec<_>>()
                .join(", ");
            let managed = if subjects.is_empty() {
                format!("the plan manages no subjects for listeners {listeners}")
            } else {
                let entries: Vec<String> = subjects
                    .iter()
                    .map(|subject| format!("`{subject}`"))
                    .collect();
                format!(
                    "the plan manages subjects {} on listeners {listeners}",
                    entries.join(", ")
                )
            };
            format!(
                "automatic HTTPS resolved no certificate for it: {hosts}, and {managed}; add \
                 the host to a policy's `subjects` under `apps.tls.automation.policies`"
            )
        }
    };
    Some(Error::Config(caddy_rs_core::Error::invalid(
        "apps.tls.certificates",
        format!(
            "listener `{listen}` for server `{server_name}` terminates TLS (HTTPS port \
             {https_port} or `tls_connection_policies`) but {cause}"
        ),
    )))
}

/// The host matchers a server's routes declare, for the certificates-gap error message
/// (`T-TLS-104`). Collected structurally rather than through the tls crate's private
/// `collect_route_hosts`: every `match[i].host[j]` string of every route, deduplicated.
fn server_route_hosts(server: &HttpServer) -> Vec<String> {
    let mut hosts = Vec::new();
    let Ok(routes) = serde_json::to_value(&server.routes) else {
        return hosts;
    };
    let Some(routes) = routes.as_array() else {
        return hosts;
    };
    for route in routes {
        let Some(matchers) = route.get("match").and_then(|value| value.as_array()) else {
            continue;
        };
        for matcher in matchers {
            let Some(hosts_value) = matcher.get("host").and_then(|value| value.as_array()) else {
                continue;
            };
            for host in hosts_value.iter().filter_map(|host| host.as_str()) {
                if !hosts.iter().any(|existing: &String| existing == host) {
                    hosts.push(host.to_string());
                }
            }
        }
    }
    hosts
}

/// Whether a server's `strict_sni_host` setting asks for strict SNI enforcement.
///
/// Caddy accepts either a boolean or an object with `enabled`; both spellings are recognised so a
/// configuration that depends on strict SNI fails loudly instead of being served with the default
/// certificate.
fn strict_sni_host_enabled(value: Option<&serde_json::Value>) -> bool {
    match value {
        None => false,
        Some(serde_json::Value::Bool(enabled)) => *enabled,
        Some(serde_json::Value::Object(object)) => object
            .get("enabled")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true),
        Some(_) => true,
    }
}

/// Automatic-HTTPS work split across two apply phases.
///
/// Listeners must already be accepting connections before the ACME CA can validate an HTTP-01 or
/// TLS-ALPN-01 challenge, but the final TLS configuration needs the certificate that provisioning
/// obtains. The runtime therefore creates the issuer (and captures its TLS-ALPN token store) first,
/// binds challenge-capable listeners, provisions, and only then installs the final resolver.
struct PendingAutomaticHttps {
    plan: AutomaticHttpsPlan,
    provisioner: AutomaticHttpsProvisioner,
    base_resolver: Option<CertificateResolver>,
    serving: Arc<crate::auto_https::AutomaticHttpsServing>,
    /// Shared challenge-certificate store handed to the TLS listeners in both phases.
    tls_alpn01_tokens: Arc<TlsAlpn01TokenStore>,
    /// Shared OCSP stapler (cache survives generations; see T-TLS-081).
    ocsp_stapler: Option<SharedOcspStapler>,
}

impl PendingAutomaticHttps {
    /// Run certificate acquisition. The CA connects back to the listeners bound in the bootstrap
    /// phase, so this must only be called after they are accepting connections.
    async fn provision(self) -> Result<PreparedAutomaticHttps> {
        let tokens = Arc::clone(&self.tls_alpn01_tokens);
        let plan = self.plan;
        let provisioned = self
            .provisioner
            .provision(&plan, self.base_resolver)
            .await?;
        let resolver = provisioned.resolver;
        let mut ocsp_refresh = None;
        if let Some(stapler) = &self.ocsp_stapler {
            apply_ocsp_staples(&resolver, &plan, stapler).await;
            let task = spawn_ocsp_refresh(Arc::clone(&resolver), plan.clone(), Arc::clone(stapler));
            ocsp_refresh = Some(task);
        }
        Ok(PreparedAutomaticHttps {
            resolver,
            plan,
            serving: self.serving,
            tls_alpn01_tokens: tokens,
            renewals: provisioned.renewals,
            ocsp_refresh,
        })
    }
}

/// TLS material for one listener-state build.
struct AutomaticHttpsContext<'a> {
    /// Resolver for normal SNI. During the bootstrap phase this is the manual (configured)
    /// resolver or an empty resolver; in the final phase it is the provisioned resolver.
    resolver: Option<Arc<CertificateResolver>>,
    /// TLS-ALPN-01 challenge certificates to overlay on `acme-tls/1` handshakes.
    tokens: &'a Arc<TlsAlpn01TokenStore>,
    /// Pre-routing state for cleartext listeners (HTTP-01, redirects).
    serving: &'a Arc<crate::auto_https::AutomaticHttpsServing>,
    /// Listener ports the plan terminates TLS on (includes implicitly-HTTPS non-standard ports).
    tls_ports: &'a [u16],
    /// Configured HTTP port. Caddy never terminates TLS on it, even when the server carries
    /// explicit TLS connection policies (`modules/caddyhttp/app.go`:
    /// `useTLS := len(TLSConnPolicies) > 0 && port != http_port`).
    http_port: u16,
    /// Derived per-bind-address HTTP redirect/challenge listeners from the plan (T-TLS-109).
    http_listeners: &'a [String],
    /// The generation's plan, used to scope redirects/challenges to each listener's address.
    plan: &'a caddy_rs_tls::AutomaticHttpsPlan,
    /// Whether this is the pre-provisioning build (allows a missing certificate resolver so the
    /// listener can start and answer acme-tls/1 challenges).
    bootstrap: bool,
    /// Subjects the plan manages. Threaded for the certificates-gap error message (`T-TLS-104`):
    /// the automatic arm names them (and the hosts they do not cover) when provisioning resolved
    /// no certificate for a listener.
    subjects: &'a [String],
}

/// Owns listeners and drives configuration generations.
pub struct ServerRuntime {
    store: Arc<GenerationStore>,
    reload: Arc<tokio::sync::Notify>,
    /// Reports shutdown completion to the admin API, whose `/stop` exit path waits for it.
    shutdown_latch: Arc<caddy_rs_admin::ShutdownLatch>,
    /// Whether the shutdown latch was already released (release is idempotent).
    shutdown_released: std::sync::atomic::AtomicBool,
    /// Injected ACME transport for automatic HTTPS (tests and embedders); production builds a
    /// [`HyperTransport`] when certificates must be obtained.
    acme_transport: Option<Arc<dyn AcmeTransport>>,
    /// Handler modules contributed by the embedding binary on top of the proxy crate's factory.
    ///
    /// Used by `caddy-rs setup` for its process-local activation handler (T-SETUP-002), whose
    /// token store cannot live in a normal `caddy-rs run` generation. `None` is the production
    /// behaviour: the router consults only the built-in handlers and `reverse_proxy`.
    extension_handler_factory: Option<caddy_rs_http::CustomHandlerFactory>,
    /// Caddy data directory override for account/certificate storage (defaults to the configured
    /// `storage` root, then `.caddy-rs`).
    data_root: Option<std::path::PathBuf>,
    /// HTTP-01 tokens shared between the ACME issuer and the HTTP listeners.
    challenge_tokens: Arc<caddy_rs_tls::Http01TokenStore>,
    /// Per-listen-address serving state (router + limits), shared with accept loops.
    states: SharedListeners,
    listeners: BTreeMap<String, ListenerHandle>,
    admin: Option<ListenerHandle>,
    /// The mutual-TLS remote admin listener (`admin.remote`), independent of the plaintext one.
    admin_remote: Option<ListenerHandle>,
    /// The `admin.identity`/`admin.remote` pair the running remote listener was built from, so a
    /// reload only rebinds when the secure endpoint's configuration actually changed.
    admin_remote_config: Option<(caddy_rs_core::AdminIdentity, caddy_rs_core::AdminRemote)>,
    admin_api: AdminApi,
    status: RuntimeStatus,
    /// Socket-activation resolution state; resolved once on the first apply.
    activation: ActivationState,
    /// The ecdysis listener registry, when the `graceful-restart` feature is enabled.
    ///
    /// Present for the life of the runtime, so every generation binds through the same registry and
    /// the sockets survive `exec`. `None` when the feature is off, and the bind path is then exactly
    /// what it was before this field existed.
    #[cfg(feature = "graceful-restart")]
    binder: Option<std::sync::Arc<crate::graceful_restart::ListenerBinder>>,
    /// Generation-scoped active health-check schedulers, one vector per generation that
    /// configured `reverse_proxy.health_checks.active`. Health checks start only after the
    /// generation is serving and are stopped when the generation is replaced or the runtime stops,
    /// so no checker task can leak across reloads.
    health_schedulers: BTreeMap<u64, Vec<HealthCheckScheduler>>,
    /// Generation-scoped certificate renewal schedulers.
    ///
    /// Each successfully applied generation that manages certificates owns one scheduler, keyed by
    /// generation id. Keeping the value alive keeps renewals running; the runtime stops and drops
    /// the previous generation's scheduler after a successful reload and stops every scheduler on
    /// shutdown (`/stop`, no active generation, or process shutdown).
    renewals: BTreeMap<u64, AutomaticHttpsRenewals>,
    /// Shared OCSP stapler across generations (cache/retry state survives reloads).
    ocsp_stapler: Option<SharedOcspStapler>,
    /// Generation-scoped OCSP refresh schedulers; aborting the task stops the scan.
    ocsp_refreshes: BTreeMap<u64, OcspRefresh>,
    /// In-memory certificate store of the active generation.
    ///
    /// Handed to the next generation's provisioner so a reload can seed its resolver from the
    /// still-running certificates instead of re-issuing them (`T-TLS-065`, DIV-0064). Kept separate
    /// from `renewals` because the store must outlive a failed apply: a failed generation must not
    /// clear it.
    certificate_store: Option<Arc<caddy_rs_tls::SharedCertificateStore>>,
    /// Shared metrics recorder handed to every listener; renders through the admin `/metrics`
    /// endpoint because it shares the admin API's registry.
    recorder: SharedRequestRecorder,
    /// Certificate expiry/renewal metrics handle (same registry).
    certificate_metrics: CertificateMetrics,
    /// Access-log sinks for the active generation (`None` when access logging is not configured).
    access_log: Option<Arc<AccessLogRuntime>>,
    /// Generation id the current access-log sinks were built for.
    access_log_generation: Option<u64>,
    /// Number of renewal-scheduler history entries already exported as metrics, per generation.
    renewal_metrics_seen: BTreeMap<u64, usize>,
    /// Shutdown timing of the last active generation (`apps.http.grace_period`/`shutdown_delay`).
    shutdown_timing: ShutdownTiming,
    /// Live reverse-proxy upstream counters for `GET /reverse_proxy/upstreams`; the active
    /// generation's sink is swapped only after a successful apply.
    upstream_status: Arc<ProxyUpstreamStatusSource>,
    /// Last completed runtime-inventory snapshot for the `GET /runtime/inventory` extension
    /// (T-ADMIN-023). Refreshed after a successful apply and cleared on shutdown; the admin API
    /// copies it and marks a mismatch with the active generation as stale.
    inventory: Arc<crate::inventory::RuntimeInventorySource>,
}

/// How inherited systemd sockets are discovered for this runtime.
enum ActivationState {
    /// Read `LISTEN_PID`/`LISTEN_FDS`/`LISTEN_FDNAMES` on the first apply (the default).
    Environment,
    /// Descriptors injected by an embedder or test; consumed on the first apply.
    Injected(Option<SocketActivation>),
    /// Resolved mapping; entries are consumed as listeners adopt them.
    Planned(ActivationPlan),
    /// No socket activation for this runtime.
    Inactive,
    /// Resolution failed; every apply repeats the same located error.
    Failed { path: String, message: String },
}

/// Build the CA-pool loading context for client authentication.
///
/// `apps.pki.certificate_authorities` ids map to `<data-dir>/pki/authorities/<id>` (the layout the
/// runtime provisions), and `storage` pool sources read from the configured file-system root.
///
/// Caddy's PKI app always provides the default `local` authority: `Provision` creates it when no
/// CA is configured and `GetCA` provisions it on demand otherwise. When the configuration does not
/// declare a `local` authority, the context's `implicit_authority_root` carries the data root so
/// the loader can provision and reuse `<root>/pki/authorities/local` exactly like Caddy.
fn client_auth_ca_pool_context(
    config: &caddy_rs_core::Config,
    data_root: Option<&std::path::Path>,
) -> caddy_rs_tls::client_auth::CaPoolContext {
    let mut context = caddy_rs_tls::client_auth::CaPoolContext::new();
    let default_root = data_root.map(std::path::Path::to_path_buf);
    if let Some(root) = config
        .storage()
        .and_then(|storage| storage.root())
        .map(std::path::PathBuf::from)
        .or_else(|| default_root.clone())
    {
        context.storage_root = Some(root.clone());
        let mut declares_local = false;
        if let Some(pki) = config.apps.as_ref().and_then(|apps| apps.pki.as_ref()) {
            if let Some(authorities) = pki.certificate_authorities.as_ref() {
                declares_local = authorities.contains_key(caddy_rs_tls::internal_ca::DEFAULT_CA_ID);
                for id in authorities.keys() {
                    context
                        .pki_authorities
                        .insert(id.clone(), root.join("pki").join("authorities").join(id));
                }
            }
        }
        // Caddy provisions the default `local` authority on demand (`GetCA`) whenever the
        // configuration does not declare it, so a client-auth pool may reference `local` without
        // declaring `apps.pki` at all. The loader provisions the material at this root on first
        // use and reuses it afterwards; an explicitly declared `local` keeps its configured
        // location and is never regenerated here.
        if !declares_local {
            context.implicit_authority_root = Some(root);
        }
    }
    context
}

/// The router's custom-handler factory: the embedder's contributed modules first, then the proxy
/// crate's `reverse_proxy` factory.
///
/// The contributed factory is consulted first but falls through on `Ok(None)`, so it can only add
/// handler names; every built-in handler and `reverse_proxy` keep their existing behaviour.
fn extension_handler_factory(
    extension: Option<&caddy_rs_http::CustomHandlerFactory>,
    status_sink: Arc<UpstreamStatusSink>,
    server_software: Option<String>,
) -> caddy_rs_http::CustomHandlerFactory {
    let proxy = handler_factory_with_status_sink_and_server_software(status_sink, server_software);
    let Some(extension) = extension.cloned() else {
        return proxy;
    };
    Arc::new(
        move |value: &serde_json::Value,
              path: &str,
              context: &caddy_rs_http::HandlerBuildContext| {
            if let Some(handler) = extension(value, path, context)? {
                return Ok(Some(handler));
            }
            proxy(value, path, context)
        },
    )
}

/// Runtime handles `build_router` needs beyond the configuration document.
///
/// Grouped into a struct rather than passed positionally: `build_router` already sat at the
/// `clippy::too_many_arguments` threshold before the `radar` wiring, and adding a ninth positional
/// argument would have raised the lint count for a reason unrelated to this change.
struct ExtensionHandles<'a> {
    /// ACME `local` authorities from the PKI app, keyed by name.
    acme_server_authorities:
        &'a std::collections::BTreeMap<String, caddy_rs_http::router::AcmeServerAuthority>,
    /// Handles the `radar` matcher evaluates through (DIV-0149).
    matcher_deps: caddy_rs_http::matchers::MatcherDeps,
}

impl ServerRuntime {
    /// Release a [`caddy_rs_admin::ShutdownLatch`] exactly once, from whichever path ends this
    /// runtime's loop. `POST /stop` exits the process as soon as it is released, so every path that
    /// tears the listeners down must release it: `run_loop`'s own exit and an `apply` that observes
    /// the stop (an empty generation stops the admin listener via `stop_all`).
    fn release_shutdown_latch(&self) {
        if !self
            .shutdown_released
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            caddy_rs_admin::ShutdownLatchHandle::new(Arc::clone(&self.shutdown_latch))
                .mark_finished();
        }
    }

    /// Create a runtime for a generation store.
    pub fn new(store: Arc<GenerationStore>) -> Self {
        let reload = Arc::new(tokio::sync::Notify::new());
        // `/stop` exits the process without running destructors, so it must not do so before this
        // loop has finished its shutdown (which is what unlinks the admin Unix socket).
        let shutdown_latch = Arc::new(caddy_rs_admin::ShutdownLatch::new());
        let upstream_status = ProxyUpstreamStatusSource::new();
        let inventory = crate::inventory::RuntimeInventorySource::new();
        let admin_api = AdminApi::new(Arc::clone(&store))
            .with_reload_notify(Arc::clone(&reload))
            .with_shutdown_latch(Arc::clone(&shutdown_latch))
            .with_upstream_status_source(
                Arc::clone(&upstream_status) as Arc<dyn UpstreamStatusSource>
            )
            .with_runtime_introspection_source(
                Arc::clone(&inventory) as Arc<dyn RuntimeIntrospectionSource>
            );
        let recorder = admin_api.request_recorder();
        let certificate_metrics = admin_api.certificate_metrics();
        Self {
            store,
            reload,
            shutdown_latch,
            shutdown_released: std::sync::atomic::AtomicBool::new(false),
            acme_transport: None,
            extension_handler_factory: None,
            data_root: None,
            challenge_tokens: Arc::new(caddy_rs_tls::Http01TokenStore::new()),
            states: SharedListeners::new(RwLock::new(std::collections::HashMap::new())),
            listeners: BTreeMap::new(),
            admin: None,
            admin_remote: None,
            admin_remote_config: None,
            admin_api,
            status: RuntimeStatus::default(),
            activation: ActivationState::Environment,
            #[cfg(feature = "graceful-restart")]
            binder: Some(std::sync::Arc::new(
                crate::graceful_restart::ListenerBinder::new(),
            )),
            health_schedulers: BTreeMap::new(),
            renewals: BTreeMap::new(),
            ocsp_stapler: None,
            ocsp_refreshes: BTreeMap::new(),
            certificate_store: None,
            recorder,
            certificate_metrics,
            access_log: None,
            access_log_generation: None,
            renewal_metrics_seen: BTreeMap::new(),
            shutdown_timing: ShutdownTiming::default(),
            upstream_status,
            inventory,
        }
    }

    /// The ecdysis registry for this runtime, or `None` when the feature is off.
    ///
    /// Returning `Option` in both builds keeps every bind signature identical, so the feature split
    /// lives in [`crate::listeners::bind_tcp_ip`] rather than in three call sites.
    #[cfg(feature = "graceful-restart")]
    fn binder_ref(&self) -> Option<&crate::graceful_restart::ListenerBinder> {
        self.binder.as_deref()
    }

    /// See the `graceful-restart` variant: with the feature off there is no registry.
    #[cfg(not(feature = "graceful-restart"))]
    fn binder_ref(&self) -> Option<&std::convert::Infallible> {
        None
    }

    /// Promote the UDP socket generations registered during `apply` (ADR-0045 §2).
    ///
    /// This is the UDP half of the readiness contract: sockets join their new generation when they
    /// are bound, but new flows keep reaching the previous generation until this runs. It must
    /// therefore happen only once the instance is fully initialised, at the same point the TCP path
    /// signals `ready()`.
    #[cfg(feature = "udpgrm")]
    fn promote_udp_generations(&self) {
        let promoted = crate::udpgrm::promote_deferred();
        if promoted > 0 {
            tracing::info!(
                generations = promoted,
                "udpgrm: promoted the new UDP socket generation(s); new flows dispatch to them"
            );
        }
    }

    /// Declare this instance ready for UDP traffic by promoting its socket generations.
    ///
    /// The `udpgrm` feature is independent of `graceful-restart`, so this is a separate entry point
    /// for builds that enable UDP graceful restart without process restart: call it once
    /// `apply` has bound every listener and the admin endpoint is active. With `graceful-restart`
    /// also enabled, [`ServerRuntime::mark_ready`] calls the same promotion, so a caller that uses
    /// `mark_ready` does not need this as well.
    #[cfg(all(feature = "udpgrm", not(feature = "graceful-restart")))]
    pub fn mark_ready(&mut self) -> Result<()> {
        self.promote_udp_generations();
        Ok(())
    }

    /// Declare this generation ready to take over from its parent (ADR-0044 §2.3).
    ///
    /// Call this only once the runtime has fully initialised — after the first successful
    /// [`ServerRuntime::apply`] has bound every listener and the admin endpoint is active. The
    /// parent is blocked waiting for exactly this signal, and exits only when it arrives.
    ///
    /// A first generation has no parent; the call is then a no-op rather than an error, so startup
    /// does not have to branch on whether it is an upgrade child.
    #[cfg(feature = "graceful-restart")]
    pub fn mark_ready(&mut self) -> Result<()> {
        // `ready()` needs `&mut`, and the binder is shared with the restart task, so take the
        // unique reference explicitly. This is called during startup before the restart task can
        // be running, so the reference is always unique here; if it were not, the safe thing is to
        // report it rather than silently skip the handover the parent is waiting for.
        //
        // Scoped so the mutable borrow of `self.binder` ends before the UDP promotion below, which
        // needs `&self`.
        if let Some(binder) = self.binder.as_mut() {
            let binder = std::sync::Arc::get_mut(binder).ok_or_else(|| {
                crate::error::Error::from(
                    crate::graceful_restart::GracefulRestartError::ChildNotReady {
                        cause: concat!(
                            "the listener registry is shared with a running restart task, ",
                            "so readiness cannot be signalled"
                        )
                        .to_string(),
                    },
                )
            })?;
            binder.ready()?;
            if binder.is_child() {
                tracing::info!(
                    listeners = binder.inherited_listeners().len(),
                    "graceful restart: declared ready to the parent process"
                );
            } else {
                tracing::info!(
                    listeners = binder.inherited_listeners().len(),
                    "graceful restart: first generation, no parent to notify"
                );
            }
        }
        // UDP promotion is part of readiness whether or not there is a binder: `udpgrm` is
        // independent of `graceful-restart`, so a build with UDP restart but no process restart
        // still has generations to promote. A missing binder is not a reason to skip it.
        #[cfg(feature = "udpgrm")]
        self.promote_udp_generations();
        Ok(())
    }

    /// Ask the parent to start a new generation and wait for it to take over (ADR-0044 §2).
    ///
    /// Returns only once the child has declared ready or has failed; on failure the current
    /// generation keeps serving. Blocking, so call it from a blocking context.
    #[cfg(feature = "graceful-restart")]
    pub fn restart(&self) -> Result<()> {
        match self.binder.as_ref() {
            Some(binder) => Ok(binder.upgrade()?),
            None => Ok(()),
        }
    }

    /// A shared handle the serve loop uses to trigger a restart from a blocking thread.
    ///
    /// `None` when the feature is off, so the caller cannot mistake an unbuildable restart for an
    /// available one.
    #[cfg(feature = "graceful-restart")]
    pub fn restart_handle(
        &self,
    ) -> Option<std::sync::Arc<crate::graceful_restart::ListenerBinder>> {
        self.binder.as_ref().map(std::sync::Arc::clone)
    }

    /// Whether this process is an upgrade child (its listeners were inherited, not bound).
    #[cfg(feature = "graceful-restart")]
    pub fn is_upgrade_child(&self) -> bool {
        self.binder.as_ref().is_some_and(|binder| binder.is_child())
    }

    /// Adopt the given inherited listening sockets instead of reading the process environment.
    ///
    /// Takes ownership of the descriptors (closing any that remain unclaimed when the runtime is
    /// dropped) and must be called before the first [`ServerRuntime::apply`]; intended for
    /// embedders and tests that need to inject systemd-style activation. If any inherited socket is
    /// not claimed by a configured listener the first apply fails with a located error.
    pub fn with_socket_activation(mut self, activation: SocketActivation) -> Self {
        self.activation = ActivationState::Injected(Some(activation));
        self
    }

    /// Ignore `LISTEN_PID`/`LISTEN_FDS`/`LISTEN_FDNAMES` for this runtime.
    ///
    /// Commands that build their own listeners (for example `caddy-rs respond`) must not adopt
    /// inherited systemd sockets: the environment belongs to the process, not to the command, and
    /// an unrelated inherited descriptor would otherwise fail the apply. `caddy-rs run` keeps the
    /// default [`ActivationState::Environment`] behaviour.
    pub fn without_socket_activation(mut self) -> Self {
        self.activation = ActivationState::Injected(None);
        self
    }

    /// Inject the ACME HTTP transport used for automatic-HTTPS certificate acquisition.
    ///
    /// Tests inject a fake local CA; production leaves this unset so a [`HyperTransport`] (platform
    /// trust store) is created only when certificates actually need to be obtained.
    /// Register handler modules contributed by the embedding binary.
    ///
    /// The factory is consulted *before* the proxy crate's factory, so a contributed module name
    /// wins over a built-in one only if it claims it explicitly (returning `Ok(None)` falls through
    /// to the normal handlers). Contributed handlers are not registered in the module registry by
    /// this call; the embedder registers the module itself, so a configuration that names a
    /// contributed handler is still rejected by a generation that did not register it.
    pub fn with_extension_handler_factory(
        mut self,
        factory: caddy_rs_http::CustomHandlerFactory,
    ) -> Self {
        self.extension_handler_factory = Some(factory);
        self
    }

    pub fn with_acme_transport(mut self, transport: Arc<dyn AcmeTransport>) -> Self {
        self.acme_transport = Some(transport);
        self
    }

    /// Override the Caddy data directory used for account and certificate storage.
    pub fn with_data_root(mut self, root: impl Into<std::path::PathBuf>) -> Self {
        self.data_root = Some(root.into());
        self
    }

    /// Data-directory root used while validating the active generation.
    ///
    /// Caddy's `validate` provisions the apps, so the PKI app creates the implicit `local` CA in
    /// the default storage root even when the configuration declares no CA. `caddy-rs validate`
    /// does not pass `--data-dir`, so when neither [`Self::with_data_root`] nor the configuration's
    /// `storage.root` supplies a root, resolve the same drop-in Caddy data path `run` would use
    /// (`CADDY_RS_DATA_DIR`, XDG/HOME, legacy detection). The CA-pool context still gives
    /// `storage.root` precedence, so this fallback is only consulted for the implicit authority.
    fn validation_data_root(&self) -> Option<std::path::PathBuf> {
        if self.data_root.is_some() {
            return self.data_root.clone();
        }
        let storage_root = self.store.current().and_then(|generation| {
            generation
                .config()
                .storage()
                .and_then(|storage| storage.root())
                .map(std::path::PathBuf::from)
        });
        if storage_root.is_some() {
            return None;
        }
        Some(caddy_rs_core::data_dir::resolve_server_data_dir(None, None).path)
    }

    /// The HTTP-01 token store shared with the ACME issuer (tests seed tokens directly).
    pub fn challenge_tokens(&self) -> Arc<caddy_rs_tls::Http01TokenStore> {
        Arc::clone(&self.challenge_tokens)
    }

    /// The generation store driving this runtime.
    pub fn store(&self) -> &Arc<GenerationStore> {
        &self.store
    }

    /// Current status.
    pub fn status(&self) -> &RuntimeStatus {
        &self.status
    }

    /// A handle to the metrics registry rendered by the admin `/metrics` endpoint.
    pub fn metrics(&self) -> MetricsRegistry {
        self.admin_api.metrics()
    }

    /// Publish the udpgrm flow counters into the registry `/metrics` renders.
    ///
    /// The counters live in udpgrm's eBPF state map, which caddy-rs cannot read (see
    /// [`crate::udpgrm_dissector::FlowMetrics`]), so no correct value exists to publish. Reading
    /// the map is refused deliberately: ADR-0045 §5 forbids the server gaining `CAP_BPF` or any
    /// eBPF control plane, and the ADR's answer to the open question about map occupancy states
    /// that route "is not available at any effort level" (the same section notes that no
    /// `setsockopt` optname returns the maps to a socket peer, so there is no client-API path
    /// either).
    ///
    /// **This function has no production caller and the series are therefore absent from
    /// `GET /metrics` in every build.** `MetricsRegistry::render` iterates only the families that
    /// were registered and does not zero-fill, so the counters are missing from the endpoint rather
    /// than present at zero — an operator who expects them must not build an alert on them.
    ///
    /// It is kept, and not deleted, because the plumbing is the piece that would be needed if a
    /// measurement source ever appears: an upstream optname exposing the daemon's `metrics_map`
    /// occupancy would make a real value available without the server gaining an eBPF control
    /// plane. If that happens, wire it at the SERVING PATH, not from [`Self::metrics`]: this
    /// function calls `self.metrics()` to obtain the registry, so wiring it into that accessor is
    /// mutual recursion and aborts the process with a stack overflow (reproduced) rather than
    /// failing an assertion. Add a test that reaches it through the serving path too. Until then
    /// the honest position is that the counters are a *defined set*
    /// for a future exporter, which is what the module header of [`crate::udpgrm_dissector`] says.
    ///
    /// Do not call this with `FlowMetrics::default()` to make the series appear at zero. Publishing
    /// a zero that is not a measurement is the silent-falsehood class the ADR's standing rule for
    /// implementers rules out: an operator who sees `0` reads it as "no conflicts", not as "not
    /// measured".
    ///
    /// Returns the number of series published.
    #[cfg(feature = "udpgrm")]
    pub fn publish_udpgrm_flow_metrics(
        &self,
        metrics: crate::udpgrm_dissector::FlowMetrics,
    ) -> std::result::Result<usize, caddy_rs_admin::MetricsError> {
        metrics.register(&self.metrics())
    }

    /// A clone of the shared request recorder used by every listener.
    pub fn request_recorder(&self) -> SharedRequestRecorder {
        Arc::clone(&self.recorder)
    }

    /// Number of access-log sinks built for the active generation (0 when access logging is off).
    pub fn access_log_sink_count(&self) -> usize {
        self.access_log
            .as_ref()
            .map_or(0, |access| access.sink_count())
    }

    /// Provision-equivalent validation of the active generation, without binding listeners.
    ///
    /// Caddy's `caddy validate` *provisions* the apps, so handler/matcher modules, listener
    /// wrappers, server limits and routers are constructed before it reports success. caddy-rs
    /// used to validate only the typed configuration model, so a configuration whose modules
    /// cannot be built (for example an unsupported `expression` matcher subset or a
    /// `proxy_protocol` allow-list entry that is not a CIDR) incorrectly validated and failed
    /// only at `run`. This walks every HTTP server and builds the same router, limits,
    /// listener-wrapper plan and TLS policy as [`Self::apply`] without resolving certificates or
    /// binding sockets, so a configuration that terminates TLS without certificates still
    /// validates (Caddy obtains certificates at start, not at provision time).
    pub fn validate_provisioning(&self) -> Result<()> {
        let Some(generation) = self.store.current() else {
            return Ok(());
        };
        // Access-log sinks are provisioned by Caddy too: an unsupported writer/encoder must fail
        // validation, not the first request.
        let _access_log = self.access_log_for(&generation)?;
        let Some(http) = generation.config().http() else {
            return Ok(());
        };
        // Mirror `apply`'s load-time trust-anchor warnings so `caddy validate` reports them too.
        for warning in forwarded_trust_warnings(generation.config())? {
            eprintln!("{warning}");
        }
        // `security_headers` is a caddy-rs extension: compatible-mode acceptance decisions are
        // reported here so `caddy validate` and `run` surface them exactly once (T-HTTP-153).
        for warning in security_headers_warnings(generation.config()) {
            eprintln!("{warning}");
        }
        let https_port = http.https_port.unwrap_or(DEFAULT_HTTPS_PORT);
        let status_sink = UpstreamStatusSink::new();
        // ADR-0010 §3 identity matrix input: config-wide `reverse_proxy` detection.
        let has_reverse_proxy = generation.config().contains_reverse_proxy_handler();
        let acme_server_data_root = self.acme_server_data_root(generation.config())?;
        let ca_pool_context = client_auth_ca_pool_context(
            generation.config(),
            self.validation_data_root().as_deref(),
        );
        // Caddy resolves `acme_server.ca` through the PKI app: `local` is provisioned on demand,
        // every other id has to be declared in `apps.pki.certificate_authorities`. The ACME
        // server's provision rules also need each authority's intermediate lifetime and whether
        // the operator supplied that intermediate.
        let acme_server_authorities: std::collections::BTreeMap<
            String,
            caddy_rs_http::router::AcmeServerAuthority,
        > = generation
            .config()
            .pki()
            .and_then(|pki| pki.certificate_authorities.as_ref())
            .map(|authorities| {
                authorities
                    .iter()
                    .map(|(id, ca)| {
                        let intermediate_lifetime = ca
                            .intermediate_lifetime
                            .and_then(|nanos| u64::try_from(nanos).ok())
                            .map(std::time::Duration::from_nanos)
                            .unwrap_or(caddy_rs_tls::DEFAULT_INTERMEDIATE_LIFETIME);
                        (
                            id.clone(),
                            caddy_rs_http::router::AcmeServerAuthority {
                                intermediate_lifetime,
                                operator_intermediate: ca.intermediate.is_some(),
                            },
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        for (server_name, server) in &http.servers {
            let _limits = ServerLimits::from_http_server(
                server_name,
                server,
                generation.config().stock_compat(),
                has_reverse_proxy,
            )?;
            let _trusted_proxies = parse_server_trusted_proxies(server, server_name)?;
            let matcher_deps = Self::matcher_deps(generation.config())?;
            let policies = server.tls_connection_policies.as_deref();
            let has_connection_policies = policies.is_some_and(|policies| !policies.is_empty());
            if strict_sni_host_enabled(server.strict_sni_host.as_ref()) {
                return Err(Error::NotImplemented {
                    feature: "`strict_sni_host` TLS handshake rejection",
                    tracking_id: "TLS-STRICT-SNI",
                });
            }
            let _tls_options = TlsServerOptions::from_connection_policies_with_stock_compat(
                policies,
                &ca_pool_context,
                generation.config().stock_compat(),
            )?;
            let _router = Self::build_router(
                server_name,
                server,
                &status_sink,
                self.extension_handler_factory.as_ref(),
                generation.config().stock_compat(),
                has_reverse_proxy,
                acme_server_data_root.as_deref(),
                &ExtensionHandles {
                    acme_server_authorities: &acme_server_authorities,
                    matcher_deps: matcher_deps.clone(),
                },
            )?;
            for listen in &server.listen {
                let parsed = match caddy_rs_core::ListenAddr::parse(listen) {
                    Ok(parsed) => parsed,
                    Err(reason) => {
                        return Err(Error::Config(caddy_rs_core::Error::invalid(
                            format!("apps.http.servers.{server_name}.listen"),
                            format!("invalid listen address `{listen}`: {reason}"),
                        )))
                    }
                };
                validate_udp_listener(
                    listen,
                    server_name,
                    server,
                    https_port,
                    has_connection_policies,
                )?;
                // Validate the listener's implied TLS policy without requiring certificates.
                #[cfg(feature = "http3")]
                let _terminates_tls = if parsed.network == Network::Udp {
                    udp_listener_terminates_tls(listen, https_port, has_connection_policies)
                } else {
                    listener_uses_tls(listen, https_port, has_connection_policies)?
                };
                // UDP listeners were rejected above: a build without HTTP/3 validates the
                // TCP/Unix listeners only.
                #[cfg(not(feature = "http3"))]
                let _terminates_tls = {
                    // The parse above already rejected a malformed address; UDP is rejected by
                    // `validate_udp_listener`, so only TCP/Unix semantics remain here.
                    let _ = parsed.network;
                    listener_uses_tls(listen, https_port, has_connection_policies)?
                };
            }
            let _wrappers = ListenerWrappers::from_server(server)?;
        }
        Ok(())
    }

    /// Build and install the access-log sinks for one generation (flushing the old ones).
    fn access_log_for(&self, generation: &Generation) -> Result<Option<Arc<AccessLogRuntime>>> {
        if self.access_log_generation == Some(generation.id()) {
            return Ok(self.access_log.clone());
        }
        let config = generation.config();
        if config.logging.is_none() {
            // Access logging is opt-in: the implicit Caddy default sink is not opened for a
            // configuration that does not mention logging at all.
            return Ok(None);
        }
        let logging = LoggingConfig::from_config(config)?;
        Ok(AccessLogRuntime::build(Some(&logging))?)
    }

    /// Swap in the generation's access-log sinks, flushing (and logically closing) the old ones.
    ///
    /// The old sinks are closed when their last `Arc` drops; listener states hold references, so an
    /// in-flight request that started under the old generation still emits its entry, then closes.
    fn install_access_log(&mut self, generation_id: u64, access: Option<Arc<AccessLogRuntime>>) {
        if self.access_log_generation == Some(generation_id) {
            return;
        }
        if let Some(old) = self.access_log.take() {
            old.flush();
            drop(old);
        }
        self.access_log = access;
        self.access_log_generation = Some(generation_id);
    }

    /// Export certificate expiry gauges and new renewal outcomes for the active generation.
    fn record_certificate_metrics(&mut self, generation: &Generation) {
        let Some(renewals) = self.renewals.get(&generation.id()) else {
            return;
        };
        let mut seen = self
            .renewal_metrics_seen
            .get(&generation.id())
            .copied()
            .unwrap_or(0);
        record_certificate_metrics(
            &self.certificate_metrics,
            renewals,
            std::time::SystemTime::now(),
            &mut seen,
        );
        self.renewal_metrics_seen.insert(generation.id(), seen);
    }

    /// Reconcile listeners and routers with the active generation.
    ///
    /// When automatic HTTPS is active the apply is two-phase because ACME challenges require live
    /// listeners:
    ///
    /// 1. derive the automation plan and create the issuer/provisioner (no network);
    /// 2. build and publish "bootstrap" listener states whose TLS listeners advertise `acme-tls/1`
    ///    with the challenge-certificate resolver overlay, and whose cleartext listeners answer
    ///    HTTP-01 and redirects;
    /// 3. bind/start every configured listener;
    /// 4. provision certificates (the CA connects back to the now-running listeners);
    /// 5. rebuild the states with the provisioned resolver and publish them.
    ///
    /// A failure after step 2 restores the previous generation's states and stops newly bound
    /// listeners, so a failed issuance keeps the old generation serving.
    pub async fn apply(&mut self) -> Result<RuntimeStatus> {
        // Stock Caddy notifies the service manager around every Load (initial start and reload).
        // Notifications are best-effort; a missing/broken NOTIFY_SOCKET must never fail the apply.
        notify_warn(caddy_rs_core::notify::reloading(), "reloading");
        let result = self.apply_inner().await;
        match &result {
            Ok(_) => notify_warn(caddy_rs_core::notify::ready(), "ready"),
            Err(_) => notify_warn(
                caddy_rs_core::notify::status("configuration apply failed"),
                "apply-failed",
            ),
        }
        result
    }

    async fn apply_inner(&mut self) -> Result<RuntimeStatus> {
        // rustls must have exactly one process default provider (aws-lc-rs, which implements the
        // P-521 signature scheme Caddy accepts). Configs built by this runtime pass the provider
        // explicitly; installing it also covers dependencies that ask rustls for the default.
        caddy_rs_tls::install_default_crypto_provider();
        let Some(generation) = self.store.current() else {
            self.stop_all().await;
            self.status = RuntimeStatus::default();
            // The admin listener (and the Unix socket it unlinks) is gone: a pending `/stop` exit
            // may proceed now.
            self.release_shutdown_latch();
            return Ok(self.status.clone());
        };
        // ADR-0010 section 5: exactly one INFO event per apply names the effective
        // stock-compatibility mode before any listener starts, so a running instance's security
        // posture is visible at startup and after every reload (DIV-0130).
        let stock_compat = generation.config().stock_compat();
        tracing::info!(
            stock_compat,
            "stock compatibility mode: {}",
            if stock_compat {
                "stock Caddy v2.11.9 behaviour requested"
            } else {
                "caddy-rs secure defaults active"
            }
        );
        // Load-time diagnostics for the forwarded-header trust anchor (T-TLS-087). Emit before
        // anything fallible so a permissive range/wrapper is reported even if this apply fails.
        for warning in forwarded_trust_warnings(generation.config())? {
            eprintln!("{warning}");
        }
        // Same for the `security_headers` extension's compatible-mode warnings (T-HTTP-153).
        for warning in security_headers_warnings(generation.config()) {
            eprintln!("{warning}");
        }
        // Access-log sinks belong to the active generation: build them before touching listeners
        // so an invalid logging configuration fails the apply loudly and leaves the previous
        // generation serving.
        let access_log = self.access_log_for(&generation)?;
        let access = match &access_log {
            Some(access) => Arc::clone(access),
            None => AccessLogRuntime::disabled(),
        };
        let pending = self.prepare_automatic_https(&generation)?;
        // A fresh sink per generation: handlers built by the router factories register here, and
        // it becomes the admin source only after the generation is serving.
        let status_sink = UpstreamStatusSink::new();
        let mut newly_bound: Vec<String> = Vec::new();

        // Without automatic HTTPS there is nothing to provision: the original single-phase path.
        let Some(pending) = pending else {
            let states = self.build_listener_states(&generation, None, &access, &status_sink)?;
            self.resolve_activation(&states)?;
            self.publish_states(&states);
            if let Err(error) = self.start_new_listeners(&states, &mut newly_bound).await {
                self.stop_listener_keys(&newly_bound).await;
                return Err(error);
            }
            self.remove_unconfigured_listeners(&states).await;
            self.reconcile_admin(&generation).await?;
            // A generation without automatic HTTPS has no renewal schedulers; retire any left by
            // an earlier automatic-HTTPS generation before publishing the new status.
            self.retire_stale_ocsp_refreshes(generation.id());
            self.retire_stale_renewals(generation.id()).await;
            self.install_access_log(generation.id(), access_log);
            self.record_certificate_metrics(&generation);
            self.upstream_status.install(Arc::clone(&status_sink));
            let health_schedulers = status_sink.spawn_health_checks();
            self.install_health_schedulers(generation.id(), health_schedulers)
                .await;
            let status = self.finish_apply(&generation);
            self.refresh_inventory();
            return Ok(status);
        };
        // Snapshot for rollback: a failed provisioning pass must leave the previous generation's
        // listener states untouched.
        let previous_states = self
            .states
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();

        // Phase 1: challenge-capable states, then start the listeners before provisioning.
        let bootstrap =
            self.build_bootstrap_states(&generation, &pending, &access, &status_sink)?;
        self.resolve_activation(&bootstrap)?;
        self.publish_states(&bootstrap);
        if let Err(error) = self.start_new_listeners(&bootstrap, &mut newly_bound).await {
            self.rollback_states(&previous_states, &newly_bound).await;
            return Err(error);
        }

        // Phase 2: provision certificates; the CA can now reach the listeners for HTTP-01 /
        // TLS-ALPN-01 validation. An issuer rejection for a subject does not fail the whole apply:
        // `provision` serves a self-signed placeholder for each rejected subject and lets the
        // generation-scoped [`RenewalScheduler`](crate::tls::RenewalScheduler) retry issuance in the
        // background with bounded backoff, hot-swapping the real certificate when it is obtained.
        // Only hard provisioning errors (storage, transport) still fail the apply.
        let prepared = match pending.provision().await {
            Ok(prepared) => prepared,
            Err(error) => {
                self.rollback_states(&previous_states, &newly_bound).await;
                return Err(error);
            }
        };

        // Phase 3: install the final states (provisioned resolver, `acme-tls/1` retained so
        // renewals can answer challenges on the same listeners).
        let PreparedAutomaticHttps {
            resolver,
            plan,
            serving,
            tls_alpn01_tokens,
            renewals,
            ocsp_refresh,
        } = prepared;
        let context = AutomaticHttpsContext {
            resolver: Some(Arc::clone(&resolver)),
            tokens: &tls_alpn01_tokens,
            serving: &serving,
            tls_ports: &plan.tls_ports,
            http_port: plan.http_port,
            http_listeners: plan.http_listeners(),
            plan: &plan,
            bootstrap: false,
            subjects: &plan.subjects,
        };
        let states =
            match self.build_listener_states(&generation, Some(&context), &access, &status_sink) {
                Ok(states) => states,
                Err(error) => {
                    self.rollback_states(&previous_states, &newly_bound).await;
                    return Err(error);
                }
            };
        self.publish_states(&states);
        if let Err(error) = self.start_new_listeners(&states, &mut newly_bound).await {
            self.rollback_states(&previous_states, &newly_bound).await;
            return Err(error);
        }
        self.remove_unconfigured_listeners(&states).await;
        self.reconcile_admin(&generation).await?;

        // Adopt the new generation's renewal scheduler only after every fallible step succeeded: a
        // failure above drops `renewals`, which aborts the just-started scheduler and leaves the
        // previous generation's scheduler untouched.
        if let Some(renewals) = renewals {
            // Retain the generation's certificate store so the next generation can seed its
            // resolver from it (DIV-0064); the scheduler keeps owning the same Arc.
            self.certificate_store = Some(Arc::clone(renewals.store()));
            self.renewals.insert(generation.id(), renewals);
        }
        if let Some(refresh) = ocsp_refresh {
            self.ocsp_refreshes.insert(generation.id(), refresh);
        }
        self.retire_stale_ocsp_refreshes(generation.id());
        self.retire_stale_renewals(generation.id()).await;
        self.install_access_log(generation.id(), access_log);
        self.record_certificate_metrics(&generation);
        self.upstream_status.install(Arc::clone(&status_sink));
        let health_schedulers = status_sink.spawn_health_checks();
        self.install_health_schedulers(generation.id(), health_schedulers)
            .await;
        let status = self.finish_apply(&generation);
        self.refresh_inventory();
        Ok(status)
    }

    /// Adopt the active health-check schedulers of a successfully applied generation and stop the
    /// previous generation's checkers.
    async fn install_health_schedulers(
        &mut self,
        generation_id: u64,
        schedulers: Vec<HealthCheckScheduler>,
    ) {
        if !schedulers.is_empty() {
            self.health_schedulers.insert(generation_id, schedulers);
        }
        self.retire_stale_health_schedulers(generation_id).await;
    }

    /// Stop and drop health-check schedulers owned by generations other than
    /// `active_generation`.
    ///
    /// Called only after a successful apply, so a failed reload keeps the previous generation's
    /// checkers running (the previous upstreams are still the ones serving traffic).
    async fn retire_stale_health_schedulers(&mut self, active_generation: u64) {
        let stale: Vec<u64> = self
            .health_schedulers
            .keys()
            .copied()
            .filter(|generation| *generation != active_generation)
            .collect();
        for generation in stale {
            if let Some(schedulers) = self.health_schedulers.remove(&generation) {
                if !schedulers.is_empty() {
                    tracing::info!(
                        generation,
                        checkers = schedulers.len(),
                        "stopping active health-check schedulers for retired generation"
                    );
                }
                for scheduler in schedulers {
                    scheduler.shutdown().await;
                }
            }
        }
    }

    /// Number of live generation-scoped active health-check schedulers.
    ///
    /// Exposed for runtime tests (the Caddy admin endpoint does not expose health state; see
    /// DIV-0026).
    pub fn health_scheduler_count(&self) -> usize {
        self.health_schedulers.values().map(Vec::len).sum()
    }

    /// Generations that own at least one active health-check scheduler (for runtime tests).
    pub fn health_scheduler_generations(&self) -> Vec<u64> {
        self.health_schedulers.keys().copied().collect()
    }

    /// Stop and drop the renewal schedulers owned by generations other than `active_generation`.
    ///
    /// Called after a successful atomic swap and when a configuration without automatic HTTPS
    /// replaces one that had it, so a retired generation never keeps a renewal task alive.
    async fn retire_stale_renewals(&mut self, active_generation: u64) {
        let stale: Vec<u64> = self
            .renewals
            .keys()
            .copied()
            .filter(|generation| *generation != active_generation)
            .collect();
        for generation in stale {
            if let Some(renewals) = self.renewals.remove(&generation) {
                self.renewal_metrics_seen.remove(&generation);
                tracing::info!(
                    generation,
                    "stopping certificate renewal scheduler for retired generation"
                );
                renewals.stop().await;
            }
        }
    }

    /// Abort refresh tasks owned by generations other than `active_generation`.
    fn retire_stale_ocsp_refreshes(&mut self, active_generation: u64) {
        let stale: Vec<u64> = self
            .ocsp_refreshes
            .keys()
            .copied()
            .filter(|generation| *generation != active_generation)
            .collect();
        for generation in stale {
            if self.ocsp_refreshes.remove(&generation).is_some() {
                tracing::info!(
                    generation,
                    "stopping OCSP refresh scheduler for retired generation"
                );
            }
        }
    }

    /// Generation ids that currently own a renewal scheduler.
    pub fn renewal_scheduler_generations(&self) -> Vec<u64> {
        self.renewals.keys().copied().collect()
    }

    /// Number of generation-scoped certificate renewal schedulers owned by the runtime.
    pub fn renewal_scheduler_count(&self) -> usize {
        self.renewals.len()
    }

    /// The renewal scheduler owned by one generation, when it manages certificates.
    ///
    /// This is the handle the generation keeps alive; it is returned for diagnostics and tests.
    pub fn renewal_scheduler(&self, generation_id: u64) -> Option<&AutomaticHttpsRenewals> {
        self.renewals.get(&generation_id)
    }

    /// Whether any owned renewal scheduler's background task is currently running.
    pub fn has_running_renewal_schedulers(&self) -> bool {
        self.renewals
            .values()
            .any(caddy_rs_tls::AutomaticHttpsRenewals::is_running)
    }

    /// Replace the shared listener-state map.
    fn publish_states(&self, states: &std::collections::HashMap<String, Arc<ListenerState>>) {
        let mut shared = self
            .states
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *shared = states.clone();
    }

    /// Bind and start every configured listener that is not running yet.
    ///
    /// Listen addresses are processed in sorted order so socket-activation claims are deterministic.
    async fn start_new_listeners(
        &mut self,
        states: &std::collections::HashMap<String, Arc<ListenerState>>,
        newly_bound: &mut Vec<String>,
    ) -> Result<()> {
        let mut listens: Vec<&String> = states.keys().collect();
        listens.sort();
        for listen in listens {
            if self.listeners.contains_key(listen) {
                continue;
            }
            let inherited = match &mut self.activation {
                ActivationState::Planned(plan) => plan.claim(listen),
                _ => None,
            };
            if inherited.is_none() {
                if let ActivationState::Planned(plan) = &self.activation {
                    if plan.inherited() > 0 {
                        tracing::info!(
                            listen,
                            "no inherited socket matched this listener; binding normally"
                        );
                    }
                }
            }
            let handle = bind(
                listen,
                Arc::clone(&self.states),
                Arc::clone(&self.store),
                inherited,
                self.binder_ref(),
            )
            .await?;
            tracing::info!(listen, bound = %handle.bound, "listening");
            self.listeners.insert(listen.clone(), handle);
            newly_bound.push(listen.clone());
        }
        // ADR-0044 section 1 requires the inherited fd set to be enumerable. Log it once the whole
        // generation has bound, so an operator can see which listeners will be adopted rather than
        // rebound on the next upgrade - the ones missing from this list are the ones that would
        // have a refused-connection window, which is the per-listener failure this task guards
        // against.
        #[cfg(feature = "graceful-restart")]
        if let Some(binder) = self.binder.as_ref() {
            let inherited = binder.inherited_listeners();
            tracing::debug!(
                is_child_of_upgrade = binder.is_child(),
                listeners = inherited.len(),
                addresses = ?inherited,
                "graceful restart: these listeners will be inherited across exec rather than rebound"
            );
        }
        // Once every inherited socket has been adopted the remaining applies bind normally.
        if let ActivationState::Planned(plan) = &self.activation {
            if !plan.has_claims() {
                self.activation = ActivationState::Inactive;
            }
        }
        Ok(())
    }

    /// Stop listeners whose address is no longer configured.
    ///
    /// Caddy's `App.stop` treats listeners that are closing during a reload like a shutdown: it
    /// honors `shutdown_delay` (sleeping while the old listener keeps accepting, so a load
    /// balancer can drain it) and enforces the grace period with a timeout context
    /// (`modules/caddyhttp/app.go` "listener closing and shutdown delay is configured" and the
    /// grace-period context). A reload does not block on the grace period, but the closing
    /// listener's connections must still be force-closed when it expires.
    async fn remove_unconfigured_listeners(
        &mut self,
        states: &std::collections::HashMap<String, Arc<ListenerState>>,
    ) {
        let removed: Vec<String> = self
            .listeners
            .keys()
            .filter(|listen| !states.contains_key(*listen))
            .cloned()
            .collect();
        if removed.is_empty() {
            return;
        }
        let timing = self.shutdown_timing;
        if let Some(delay) = timing.shutdown_delay {
            tracing::info!(
                delay_ms = delay.as_millis() as u64,
                listeners = removed.len(),
                "listeners are closing and shutdown_delay is configured; keeping them open"
            );
            tokio::time::sleep(delay).await;
        }
        for listen in removed {
            if let Some(handle) = self.listeners.remove(&listen) {
                tracing::info!(%listen, "closing listener");
                // Drop it from the inheritance set: this listener is gone, so the next generation
                // must not adopt it. (The kernel port stays bound until the process exits because
                // ecdysis holds a CLOEXEC dup it cannot release one socket from - see the note in
                // `ListenerBinder::forget`.)
                #[cfg(feature = "graceful-restart")]
                if let Some(binder) = self.binder.as_ref() {
                    if let Some(addr) = handle.socket_addr {
                        binder.forget(addr);
                    }
                    for addr in &handle.secondary_addrs {
                        binder.forget(*addr);
                    }
                }
                handle.begin_graceful();
                if let Some(grace) = timing.grace_period {
                    // Bound the drain like Caddy's grace-period context: force-close the closing
                    // listener's connections when the grace period expires. The reload itself does
                    // not wait for them (Caddy only waits when the process is exiting).
                    let force = handle.force.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(grace).await;
                        let _ = force.send(true);
                    });
                }
                handle.stop().await;
            }
        }
    }

    /// Stop the listeners bound during the current (failed) apply.
    async fn stop_listener_keys(&mut self, keys: &[String]) {
        for key in keys {
            if let Some(handle) = self.listeners.remove(key) {
                handle.stop().await;
            }
        }
    }

    /// Restore the previous generation's listener states and stop listeners added by this apply.
    async fn rollback_states(
        &mut self,
        previous: &std::collections::HashMap<String, Arc<ListenerState>>,
        newly_bound: &[String],
    ) {
        self.publish_states(previous);
        self.stop_listener_keys(newly_bound).await;
    }

    /// Reconcile the admin listener with the active generation.
    async fn reconcile_admin(&mut self, generation: &Generation) -> Result<()> {
        let admin_config = generation.config().admin.clone().unwrap_or_default();
        let desired_admin = if admin_config.disabled {
            None
        } else {
            Some(admin_config.listen_addr().to_string())
        };
        let current_admin = self.admin.as_ref().map(|handle| handle.bound.clone());
        if desired_admin != current_admin {
            if let Some(handle) = self.admin.take() {
                handle.stop().await;
            }
            if let Some(listen) = &desired_admin {
                let handle = bind_admin(listen, self.admin_api.clone(), self.binder_ref()).await?;
                tracing::info!(listen, bound = %handle.bound, "admin API listening");
                // The `/stop` exit path removes this file itself if the runtime has not finished
                // shutting down within its budget: `process::exit` skips the listener task's
                // `Drop` guard, and a stale socket would survive the process. The latch removes a
                // registered path only while it still holds the socket this process created, so
                // the registration carries the bound socket's real device/inode; an identity
                // that can never match would leave the socket behind on that path.
                #[cfg(unix)]
                if let Ok(address) = caddy_rs_core::ListenAddr::parse(listen) {
                    if address.network == caddy_rs_core::Network::Unix {
                        use std::os::unix::fs::{FileTypeExt, MetadataExt};
                        let path = std::path::PathBuf::from(&address.address);
                        match std::fs::symlink_metadata(&path) {
                            Ok(metadata) if metadata.file_type().is_socket() => {
                                self.shutdown_latch.own_socket_path(
                                    path,
                                    metadata.dev(),
                                    metadata.ino(),
                                );
                            }
                            Ok(_) => tracing::warn!(
                                path = %path.display(),
                                "the admin Unix socket path is not a socket; the /stop exit \
                                 path will not remove it"
                            ),
                            Err(error) => tracing::warn!(
                                path = %path.display(), %error,
                                "cannot stat the admin Unix socket for the /stop exit path; \
                                 it may survive the exit budget"
                            ),
                        }
                    }
                }
                self.admin = Some(handle);
            }
        }
        if let Some(handle) = &self.admin {
            let mut policy = caddy_rs_admin::OriginPolicy::from_admin(Some(&admin_config));
            if let Some(socket_addr) = handle.socket_addr {
                policy = policy.with_resolved_listener(socket_addr);
            }
            self.admin_api.refresh_origin_policy(policy);
        }

        // Caddy starts the secure endpoint from `admin.remote` alone (`caddy.go:605`), even when
        // the plaintext endpoint is disabled (`replaceRemoteAdminServer` only checks
        // `cfg.Admin.Remote`). It always runs beside the local endpoint, never instead of it.
        let desired_remote = admin_config
            .remote
            .clone()
            .map(|remote| (admin_config.identity.clone().unwrap_or_default(), remote));
        if desired_remote != self.admin_remote_config {
            if let Some(handle) = self.admin_remote.take() {
                handle.stop().await;
            }
            self.admin_remote_config = None;
            if let Some((identity, remote)) = desired_remote {
                let listen = remote.listen_addr().to_string();
                let tls_config = remote_admin_tls_config(&identity, &remote)?;
                let handle = bind_admin_remote(
                    &listen,
                    self.admin_api.clone(),
                    tls_config,
                    self.binder_ref(),
                )
                .await?;
                tracing::info!(
                    listen,
                    bound = %handle.bound,
                    "secure admin remote endpoint listening"
                );
                self.admin_remote = Some(handle);
                self.admin_remote_config = Some((identity, remote));
            }
        }
        Ok(())
    }

    /// Every running admin listener (plaintext first, then the mutual-TLS one).
    fn admin_handles(&self) -> impl Iterator<Item = &ListenerHandle> {
        self.admin.iter().chain(self.admin_remote.iter())
    }

    /// Record the applied generation in the observable status.
    /// Rebuild and install the runtime-inventory snapshot after a successful apply.
    ///
    /// The snapshot is copied from runtime state into the shared source; the admin endpoint only
    /// reads that copy, so a later reload cannot race the JSON rendering.
    fn refresh_inventory(&mut self) {
        let (configured_admin, listeners, certificates) = match self.store.current() {
            Some(generation) => {
                let config = generation.config();
                let configured_admin = config
                    .admin
                    .as_ref()
                    .map(|admin| admin.listen_addr().to_string());
                let listeners =
                    crate::inventory::listener_inventory(config, &self.status.listeners);
                let managed: Vec<Arc<caddy_rs_tls::Certificate>> = self
                    .renewals
                    .values()
                    .flat_map(|renewals| renewals.managed_certificates())
                    .collect();
                let certificates = crate::inventory::certificate_inventory(config, &managed);
                (configured_admin, listeners, certificates)
            }
            None => (None, Vec::new(), Vec::new()),
        };
        let admin = crate::inventory::admin_inventory(
            configured_admin,
            self.admin.as_ref().map(|handle| handle.bound.clone()),
        );
        let health_checks = crate::inventory::health_check_inventory(self.health_schedulers.iter());
        self.inventory.install(RuntimeInventorySnapshot {
            generation_id: self.status.generation_id,
            admin,
            listeners,
            certificates,
            health_checks,
        });
    }

    fn finish_apply(&mut self, generation: &Generation) -> RuntimeStatus {
        self.status = RuntimeStatus {
            generation_id: Some(generation.id()),
            listeners: self
                .listeners
                .iter()
                .map(|(configured, handle)| (configured.clone(), handle.bound.clone()))
                .collect(),
            admin: self.admin.as_ref().map(|handle| handle.bound.clone()),
        };
        self.status.clone()
    }

    /// The actual bound address for a configured listen string.
    pub fn listener_address(&self, configured: &str) -> Option<SocketAddr> {
        self.listeners
            .get(configured)
            .and_then(|handle| handle.socket_addr)
    }

    /// The admin API's actual bound address.
    pub fn admin_address(&self) -> Option<SocketAddr> {
        self.admin.as_ref().and_then(|handle| handle.socket_addr)
    }

    /// The mutual-TLS remote admin listener's actual bound address (`admin.remote`).
    pub fn remote_admin_address(&self) -> Option<SocketAddr> {
        self.admin_remote
            .as_ref()
            .and_then(|handle| handle.socket_addr)
    }

    /// Serve until `shutdown` becomes true or the configuration is stopped, reconciling
    /// configuration as it changes.
    ///
    /// Caddy's `POST /stop` unloads the configuration *and exits the process*; the same is true
    /// for any external [`GenerationStore::stop`] call. The supervisor therefore ends its loop
    /// once a configuration that was active has been removed from the store (after stopping the
    /// listeners and the admin endpoint), for every adapter and for automatic-HTTPS generations.
    /// Without this, `run` would idle forever with no listeners and the CLI process would never
    /// exit, which was the real-Caddy-oracle `admin-stop#stop` finding.
    pub async fn run(self, shutdown: watch::Receiver<bool>) -> Result<()> {
        self.run_loop(shutdown, None).await
    }

    /// Serve until `shutdown` becomes true, with a second [`force`](Self::run_with_force) signal
    /// that skips the configured grace period and closes connections immediately.
    pub async fn run_with_force(
        self,
        shutdown: watch::Receiver<bool>,
        force: watch::Receiver<bool>,
    ) -> Result<()> {
        self.run_loop(shutdown, Some(force)).await
    }

    /// Shared runtime loop: reconcile configuration until a shutdown signal or a stopped
    /// configuration, then apply the shutdown delay/grace period.
    async fn run_loop(
        mut self,
        mut shutdown: watch::Receiver<bool>,
        force: Option<watch::Receiver<bool>>,
    ) -> Result<()> {
        // Seeded from the store's lifetime counter, not from `current()`: a `/stop` can empty the
        // store before this loop's first pass observes a generation, and the empty store then looks
        // identical to a store that never had one. `loaded_count()` cannot be raced that way, so a
        // `/stop` during startup still ends the loop instead of spinning until the exit latch times
        // out (which skipped the whole graceful shutdown).
        let mut seen_active_generation = self.store.loaded_count() > 0;
        let mut store_stopped = false;
        // Track the generation that has already been applied. Re-applying an unchanged generation
        // every heartbeat would tear down and restart its renewal schedulers, cancelling any
        // in-flight ACME renewal; apply only when the active generation actually changes (or a
        // prior apply failed, leaving no recorded id).
        let mut applied_generation: Option<u64> = None;
        loop {
            // The store is the source of truth for "the server was told to stop". Detect a stop
            // *before* applying so the listeners stay up for the grace-period drain instead of
            // being torn down by the empty-generation apply.
            if seen_active_generation && self.store.current().is_none() {
                tracing::info!(
                    "configuration stopped; ending the server runtime loop (Caddy /stop semantics)"
                );
                // The binary has no tracing subscriber, so this branch's outcome is invisible to
                // `crates/cli/tests/cli.rs`: report the stop reached with the listeners still up,
                // which is what `stop_orders_the_process_exit_after_the_shutdown` relies on.
                eprintln!(
                    "caddy-rs: configuration stopped; ending the server runtime loop (Caddy /stop \
                     semantics)"
                );
                store_stopped = true;
                break;
            }
            seen_active_generation |= self.store.current().is_some();
            // Hold the generation this iteration works with (`apply` builds from it), so a `/stop`
            // that lands after the apply and before the wait below is still seen by the next
            // iteration instead of leaving the store empty while the loop sleeps on a local.
            let observed = self.store.current();
            let current_id = observed.as_deref().map(Generation::id);
            if current_id != applied_generation {
                if let Err(error) = self.apply().await {
                    eprintln!("caddy-rs: cannot apply configuration: {error}");
                }
                // The stop may have landed while `apply` was running: an empty generation makes
                // `apply` tear every listener down (including the admin endpoint and its Unix
                // socket), and re-applying would leave the loop idling on a stopped store. Exit
                // now instead, so `graceful_stop` and the `/stop` latch see a finished shutdown
                // instead of an empty-generation apply racing them.
                if seen_active_generation && self.store.current().is_none() {
                    tracing::info!(
                        "configuration stopped while applying; ending the server runtime loop"
                    );
                    store_stopped = true;
                    break;
                }
            }
            applied_generation = current_id;
            if let Some(generation) = observed {
                self.shutdown_timing = ShutdownTiming::from_config(generation.config());
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = self.reload.notified() => {}
                _ = tokio::time::sleep(Duration::from_millis(200)) => {}
            }
        }
        let reason = if store_stopped {
            "configuration stopped"
        } else {
            "shutdown signal"
        };
        tracing::info!(
            reason,
            shutdown_delay_ms = self
                .shutdown_timing
                .shutdown_delay
                .map(|d| d.as_millis() as u64),
            grace_period_ms = self
                .shutdown_timing
                .grace_period
                .map(|d| d.as_millis() as u64),
            "initiating shutdown"
        );
        notify_warn(caddy_rs_core::notify::stopping(), "stopping");
        self.graceful_stop(force).await;
        // Every listener task has ended by now, so the admin Unix socket is unlinked; release the
        // `/stop` exit path only after that, because `process::exit` skips destructors.
        self.release_shutdown_latch();
        Ok(())
    }

    /// Apply the configured shutdown delay/grace period, then stop every listener.
    ///
    /// * `shutdown_delay`: keep accepting and serving requests for this long after the shutdown
    ///   request (matching Caddy, which schedules shutdown instead of dropping traffic instantly).
    /// * `grace_period`: after listeners stop accepting, wait up to this long for active
    ///   connections (including streamed responses and upgraded tunnels) to finish.
    /// * a second signal / `force` channel skips both waits and force-closes connections.
    async fn graceful_stop(&mut self, mut force: Option<watch::Receiver<bool>>) {
        let timing = self.shutdown_timing;
        let mut forced = false;

        if let Some(delay) = timing.shutdown_delay {
            tracing::info!(
                delay_ms = delay.as_millis() as u64,
                "shutdown delay configured; keeping listeners open"
            );
            tokio::select! {
                _ = tokio::time::sleep(delay) => {}
                _ = force_requested(&mut force) => forced = true,
            }
        }
        if forced {
            tracing::info!("forced shutdown requested; closing connections immediately");
            self.force_all();
            self.stop_all().await;
            return;
        }

        // Stop accepting new connections before draining in-flight work.
        for admin in self.admin_handles() {
            admin.begin_graceful();
        }
        for handle in self.listeners.values() {
            handle.begin_graceful();
        }

        let trackers = self.trackers();

        if let Some(grace) = timing.grace_period {
            tracing::info!(
                grace_ms = grace.as_millis() as u64,
                "servers shutting down; grace period initiated"
            );
            let deadline = Instant::now() + grace;
            let drained = wait_for_trackers(&trackers, deadline, &mut force).await;
            if !drained {
                tracing::warn!(
                    grace_ms = grace.as_millis() as u64,
                    "grace period expired; force-closing remaining connections"
                );
                self.force_all();
            }
        } else {
            // Caddy without a configured grace period uses an eternal grace period
            // (modules/caddyhttp/app.go: `case app.GracePeriod > 0 ... else "servers shutting down
            // with eternal grace period"`, then `server.server.Shutdown(context.Background())`).
            // Go's Shutdown waits for active requests/idle connections but ignores hijacked
            // connections, so ordinary connections drain here while upgraded tunnels are ended by
            // the forced close as shutdown finishes (in Caddy they die with the process).
            tracing::info!("servers shutting down with eternal grace period");
            let drained = wait_for_ordinary_trackers(&trackers, &mut force).await;
            if !drained {
                tracing::info!("forced shutdown requested; closing connections immediately");
                self.force_all();
            } else if trackers.iter().any(|tracker| tracker.active_upgraded() > 0) {
                tracing::info!(
                    "ordinary connections drained; closing hijacked/upgraded connections \
                     (Go's http.Server.Shutdown does not wait for them)"
                );
                self.force_all();
            }
        }

        self.stop_all().await;
    }

    /// Trackers for every current listener and the admin endpoint.
    fn trackers(&self) -> Vec<Arc<crate::listeners::ConnectionTracker>> {
        self.admin_handles()
            .map(crate::listeners::ListenerHandle::tracker)
            .chain(
                self.listeners
                    .values()
                    .map(crate::listeners::ListenerHandle::tracker),
            )
            .collect()
    }

    /// Force-close connections on every listener and the admin endpoint.
    fn force_all(&self) {
        for admin in self.admin_handles() {
            admin.begin_force();
        }
        for handle in self.listeners.values() {
            handle.begin_force();
        }
    }

    /// Number of currently active connections across all listeners (including the admin endpoint).
    pub fn active_connections(&self) -> usize {
        self.admin_handles()
            .map(crate::listeners::ListenerHandle::active_connections)
            .chain(
                self.listeners
                    .values()
                    .map(crate::listeners::ListenerHandle::active_connections),
            )
            .sum()
    }

    /// Stop every listener and consume the runtime, force-closing active connections.
    pub async fn shutdown(mut self) {
        self.force_all();
        self.stop_all().await;
    }

    async fn stop_all(&mut self) {
        // Force-close connections on the HTTP listeners so idle keep-alive connections don't
        // delay shutdown. The admin endpoint is deliberately NOT force-closed here: an in-flight
        // `POST /stop` response (200 OK) must be written to the client before the process exits,
        // and `std::process::exit` skips async-I/O flushing, so aborting the admin connection
        // would drop the reply and make a client observe no response. `wait_for_trackers_closed`
        // below waits for admin connections to drain their responses first (bounded by the
        // timeout), so the `/stop` reply is delivered before `release_shutdown_latch` and the
        // subsequent `process::exit`.
        let trackers = self.trackers();
        for handle in self.listeners.values() {
            handle.begin_force();
        }
        let remaining = wait_for_trackers_closed(&trackers, Duration::from_secs(2)).await;
        if remaining > 0 {
            tracing::warn!(
                remaining,
                "connections still active after forced shutdown; listener tasks are detached"
            );
        }
        // Stop ACCEPTING on the admin endpoint without forcing its connections. `stop_forcibly`
        // would call `begin_force`, which drops an admin connection without waiting for in-flight
        // work -- and the in-flight work here is the `POST /stop` reply this teardown exists to let
        // through. The drain above already waited (bounded) for those responses to be written, so a
        // graceful stop is enough; anything still open past the bound is left to the process exit,
        // exactly as before.
        if let Some(admin) = self.admin.take() {
            admin.stop().await;
        }
        if let Some(admin_remote) = self.admin_remote.take() {
            admin_remote.stop().await;
        }
        let listeners = std::mem::take(&mut self.listeners);
        for (_, handle) in listeners {
            handle.stop_forcibly().await;
        }
        let health_schedulers = std::mem::take(&mut self.health_schedulers);
        for (generation, schedulers) in health_schedulers {
            if !schedulers.is_empty() {
                tracing::info!(
                    generation,
                    checkers = schedulers.len(),
                    "stopping active health-check schedulers"
                );
            }
            for scheduler in schedulers {
                scheduler.shutdown().await;
            }
        }
        let renewals = std::mem::take(&mut self.renewals);
        for (generation, renewals) in renewals {
            tracing::info!(generation, "stopping certificate renewal scheduler");
            renewals.stop().await;
        }
        self.renewal_metrics_seen.clear();
        if let Some(access) = self.access_log.take() {
            access.flush();
            access.close();
        }
        self.access_log_generation = None;
        self.inventory.clear();
    }

    /// Resolve the socket-activation state for the configured listeners, once.
    fn resolve_activation(
        &mut self,
        states: &std::collections::HashMap<String, Arc<ListenerState>>,
    ) -> Result<()> {
        let state = std::mem::replace(&mut self.activation, ActivationState::Inactive);
        match state {
            ActivationState::Environment => match SocketActivation::from_env() {
                Ok(Some(activation)) => self.plan_inherited_sockets(activation, states),
                Ok(None) => Ok(()),
                Err(error) => self.fail_activation(error),
            },
            ActivationState::Injected(Some(activation)) => {
                self.plan_inherited_sockets(activation, states)
            }
            ActivationState::Injected(None) => Ok(()),
            ActivationState::Planned(plan) => {
                self.activation = ActivationState::Planned(plan);
                Ok(())
            }
            ActivationState::Inactive => Ok(()),
            ActivationState::Failed { path, message } => {
                let error = Error::SocketActivation {
                    path: path.clone(),
                    message: message.clone(),
                };
                self.activation = ActivationState::Failed { path, message };
                Err(error)
            }
        }
    }

    fn plan_inherited_sockets(
        &mut self,
        activation: SocketActivation,
        states: &std::collections::HashMap<String, Arc<ListenerState>>,
    ) -> Result<()> {
        let listen_keys: Vec<String> = states.keys().cloned().collect();
        match plan_activation(&listen_keys, activation) {
            Ok(plan) => {
                if plan.inherited() > 0 {
                    tracing::info!(
                        inherited = plan.inherited(),
                        claimed = plan.claimed_listeners().count(),
                        "resolved systemd socket activation"
                    );
                }
                self.activation = ActivationState::Planned(plan);
                Ok(())
            }
            Err(error) => self.fail_activation(error),
        }
    }

    fn fail_activation(&mut self, error: ActivationError) -> Result<()> {
        let located = Error::SocketActivation {
            path: error.path().to_string(),
            message: error.message().to_string(),
        };
        self.activation = ActivationState::Failed {
            path: error.path().to_string(),
            message: error.message().to_string(),
        };
        Err(located)
    }

    /// Build the per-listen-address serving state for a generation.
    ///
    /// The same server object can own several listen addresses; each gets the same router and the
    /// parsed [`ServerLimits`]. A malformed timeout or limit field fails the apply with the
    /// offending JSON path, so an invalid server configuration is never served.
    /// Provision automatic-HTTPS certificates for `generation` (if automation is configured).
    /// Derive the automatic-HTTPS plan and build the provisioner without doing any network work.
    ///
    /// The returned issuer's TLS-ALPN-01 token store is captured here: the bootstrap listener
    /// states must already share it before provisioning runs, otherwise `acme-tls/1` handshakes
    /// cannot be answered while the CA validates the order.

    fn prepare_automatic_https(
        &mut self,
        generation: &Generation,
    ) -> Result<Option<PendingAutomaticHttps>> {
        let config = generation.config();
        let Some(plan) = plan_automatic_https(config)? else {
            return Ok(None);
        };
        // The CLI resolves Caddy's drop-in data path (with legacy detection) and passes it through
        // `with_data_root`. Library embedders and tests that do not set one keep the historical
        // `.caddy-rs` working-directory default.
        let default_root = self
            .data_root
            .clone()
            .or_else(|| {
                config
                    .storage()
                    .and_then(|storage| storage.root())
                    .map(std::path::PathBuf::from)
            })
            .unwrap_or_else(|| std::path::PathBuf::from(".caddy-rs"));
        // Select the Caddy storage module now (T-TLS-068): unknown modules and malformed roots
        // fail the apply loudly instead of silently falling back to the data directory, and the
        // provisioner persists certificates, ACME accounts and internal-CA leaves through it.
        let selected_storage =
            caddy_rs_tls::SelectedStorage::from_config(config, Some(&default_root))?;
        // Check/create the filesystem root before any listener or ACME order. A non-filesystem
        // storage module has no root to probe.
        if let Some(storage_root) = selected_storage.root() {
            let report = caddy_rs_core::data_dir::preflight(storage_root)?;
            for warning in &report.warnings {
                tracing::warn!("{warning}");
                eprintln!("caddy-rs: warning: {warning}");
            }
            if report.created {
                tracing::info!(root = %report.root.display(), "created data directory");
            }
        }
        let root = selected_storage
            .root()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_else(|| default_root.clone());
        // Construct the ACME transport lazily: a default-on plan whose issuers are all internal
        // (for example `localhost` sites) must not require a platform CA bundle, and an injected
        // test transport is never bypassed. Public-name plans construct the production transport
        // here and fail loudly if no CA bundle is available; issuance failures roll the apply back.
        let needs_acme = plan
            .policies
            .iter()
            .any(|policy| matches!(policy.issuer, AutomaticHttpsIssuer::Acme(_)));
        let transport: Arc<dyn AcmeTransport> = match &self.acme_transport {
            Some(transport) => Arc::clone(transport),
            None if needs_acme => Arc::new(HyperTransport::new()?),
            None => Arc::new(NoAcmeTransport),
        };
        let base_resolver = resolver_from_config(config)?;
        let provisioner =
            AutomaticHttpsProvisioner::new(transport, root, Arc::clone(&self.challenge_tokens))
                .with_storage(selected_storage);
        // Seed the new generation from the still-active certificates: a reload must not re-issue
        // what the previous generation already holds in memory (storage may be empty, transient or
        // pending a write). Resolver hot-swap keeps in-flight handshakes on the old Arc.
        let provisioner = match &self.certificate_store {
            Some(store) => provisioner.with_certificate_store(Arc::clone(store)),
            None => provisioner,
        };
        let tls_alpn01_tokens = Arc::clone(provisioner.tls_alpn01_token_store());
        let ocsp_stapler = match &self.ocsp_stapler {
            Some(stapler) => Some(Arc::clone(stapler)),
            None if plan.ocsp_check_interval > std::time::Duration::ZERO => {
                match HyperOcspTransport::new() {
                    Ok(transport) => {
                        let stapler = Arc::new(OcspStapler::new(
                            Arc::new(transport),
                            OcspPolicy {
                                enabled: true,
                                must_staple: false,
                                check_interval: plan.ocsp_check_interval,
                            },
                        ));
                        self.ocsp_stapler = Some(Arc::clone(&stapler));
                        Some(stapler)
                    }
                    Err(error) => {
                        tracing::warn!(%error, "OCSP stapling disabled: no usable HTTP transport");
                        None
                    }
                }
            }
            None => None,
        };
        Ok(Some(PendingAutomaticHttps {
            ocsp_stapler,
            plan,
            provisioner,
            base_resolver,
            serving: Arc::new(crate::auto_https::AutomaticHttpsServing {
                tokens: Arc::clone(&self.challenge_tokens),
                // Template only: every listener takes a per-address scoped copy
                // (`AutomaticHttpsServing::scoped`), so an unscoped state answers nothing.
                redirect: None,
                challenge_hosts: Vec::new(),
                challenge_any: false,
                per_connection: None,
            }),
            tls_alpn01_tokens,
        }))
    }

    /// Build the pre-provisioning listener states.
    ///
    /// TLS listeners use the manual (configured) certificates as their normal fallback and the
    /// issuer's TLS-ALPN token store as the `acme-tls/1` overlay, so they can answer challenge
    /// handshakes even though no certificate has been obtained yet. Cleartext listeners get the
    /// HTTP-01/redirect pre-routing from the plan.
    fn build_bootstrap_states(
        &self,
        generation: &Generation,
        pending: &PendingAutomaticHttps,
        access_log: &Arc<AccessLogRuntime>,
        status_sink: &Arc<UpstreamStatusSink>,
    ) -> Result<std::collections::HashMap<String, Arc<ListenerState>>> {
        let context = AutomaticHttpsContext {
            resolver: resolver_from_config(generation.config())?.map(Arc::new),
            tokens: &pending.tls_alpn01_tokens,
            serving: &pending.serving,
            tls_ports: &pending.plan.tls_ports,
            http_port: pending.plan.http_port,
            http_listeners: pending.plan.http_listeners(),
            plan: &pending.plan,
            bootstrap: true,
            subjects: &pending.plan.subjects,
        };
        self.build_listener_states(generation, Some(&context), access_log, status_sink)
    }

    /// Effective Caddy data directory for handlers that persist material (the ACME server's
    /// internal CA), or `None` when the selected storage backend has no filesystem path.
    ///
    /// Mirrors the automatic-HTTPS storage selection: `--data` root, then the configured
    /// `storage` root, then caddy-rs's `.caddy-rs` default. A `memory`/`s3` storage backend has no
    /// path and does not implement the internal CA's `CaStorage`, so the ACME server fails closed
    /// (a located error at router build) instead of silently writing CA material to a relative
    /// working-directory path.
    fn acme_server_data_root(
        &self,
        config: &caddy_rs_core::Config,
    ) -> Result<Option<std::path::PathBuf>> {
        let default_root = self
            .data_root
            .clone()
            .or_else(|| {
                config
                    .storage()
                    .and_then(|storage| storage.root())
                    .map(std::path::PathBuf::from)
            })
            .unwrap_or_else(|| std::path::PathBuf::from(".caddy-rs"));
        let selected = caddy_rs_tls::SelectedStorage::from_config(config, Some(&default_root))?;
        Ok(selected.root().map(std::path::Path::to_path_buf))
    }

    /// Build one HTTP server's router (error routes + normal routes).
    ///
    /// The router builder consumes the raw Caddy JSON route shape. The typed config model preserves
    /// the handler/matcher objects verbatim, so re-serializing is lossless. Used by both
    /// [`Self::build_listener_states`] and [`Self::validate_provisioning`] so `validate` and `run`
    /// construct exactly the same router.
    /// Build the runtime handles the `radar` matcher needs from the configuration root.
    ///
    /// The `radar`, `trust_cdn` and `geoip` global options are caddy-rs extensions
    /// (ADR-0020/DIV-0149, DIV-0161) that the adapter emits at the top level. They are not part of
    /// the typed core model, so they arrive in `Config::extra`; nothing else in the runtime reads
    /// them, which is precisely why `@radar` could never match before T-ROUTE-065.
    ///
    /// A `radar` matcher is only constructible when a `radar` option is configured. Without one
    /// the matcher is rejected by name at router build time rather than installed dead: a matcher
    /// that can never match is worse than a configuration error, because it looks like it works.
    fn matcher_deps(
        config: &caddy_rs_core::Config,
    ) -> Result<caddy_rs_http::matchers::MatcherDeps> {
        if config.radar.is_none() {
            return Ok(caddy_rs_http::matchers::MatcherDeps::default());
        }
        let state = std::sync::Arc::new(caddy_rs_http::radar_matcher::RadarState::new());
        let geoip = Self::geoip_provider(config)?;
        let trust_cdn: std::sync::Arc<dyn caddy_rs_http::radar_matcher::TrustCdnResolver> =
            std::sync::Arc::new(caddy_rs_http::radar_matcher::NoopTrustCdn);
        Ok(caddy_rs_http::matchers::MatcherDeps::radar(
            state, geoip, trust_cdn,
        ))
    }

    /// Resolve the configured `geoip` global option into a provider.
    ///
    /// `select_provider` (T-ROUTE-062) does the work and reports warnings for entries it had to
    /// skip; they are printed here because a silently ignored GeoIP path would make every
    /// ASN/country predicate quietly match nothing. Absent configuration yields `NoopGeoIp`,
    /// which is the documented behaviour: nothing configured means nothing matches.
    fn geoip_provider(
        config: &caddy_rs_core::Config,
    ) -> Result<std::sync::Arc<dyn caddy_rs_http::radar_matcher::GeoIpProvider>> {
        use caddy_rs_http::geoip::{select_provider, GeoIpConfigEntry, GeoIpProduct};
        let Some(entries) = config.geoip.as_ref() else {
            return Ok(std::sync::Arc::new(caddy_rs_http::radar_matcher::NoopGeoIp));
        };
        let array = entries.as_array().ok_or_else(|| {
            Error::Config(caddy_rs_core::Error::invalid(
                "geoip".to_string(),
                "`geoip` must be an array of {provider, path} objects".to_string(),
            ))
        })?;
        let mut parsed = Vec::with_capacity(array.len());
        for (index, entry) in array.iter().enumerate() {
            let object = entry.as_object().ok_or_else(|| {
                Error::Config(caddy_rs_core::Error::invalid(
                    format!("geoip[{index}]"),
                    "each `geoip` entry must be an object with `provider` and `path`".to_string(),
                ))
            })?;
            let provider = object
                .get("provider")
                .and_then(|value| value.as_str())
                .and_then(GeoIpProduct::parse)
                .ok_or_else(|| {
                    Error::Config(caddy_rs_core::Error::invalid(
                        format!("geoip[{index}].provider"),
                        "expected `dbip` or `maxmind`".to_string(),
                    ))
                })?;
            let path = object
                .get("path")
                .and_then(|value| value.as_str())
                .ok_or_else(|| {
                    Error::Config(caddy_rs_core::Error::invalid(
                        format!("geoip[{index}].path"),
                        "expected a database path".to_string(),
                    ))
                })?;
            parsed.push(GeoIpConfigEntry { provider, path });
        }
        let selected = select_provider(&parsed);
        for warning in &selected.warnings {
            eprintln!("caddy-rs: {warning}");
        }
        Ok(selected.provider)
    }

    fn build_router(
        server_name: &str,
        server: &caddy_rs_core::HttpServer,
        status_sink: &Arc<UpstreamStatusSink>,
        extension_factory: Option<&caddy_rs_http::CustomHandlerFactory>,
        stock_compat: bool,
        has_reverse_proxy: bool,
        acme_server_data_root: Option<&std::path::Path>,
        extension_handles: &ExtensionHandles<'_>,
    ) -> Result<Arc<caddy_rs_http::Router>> {
        // Server identity (caddy-rs extension, T-CONF-060; ADR-0010 §3): malformed values are
        // located errors, and the FastCGI `SERVER_SOFTWARE` parameter follows the resolved matrix
        // (it stays `caddy-rs/<version>` even when the HTTP `Server` header is suppressed).
        let configured =
            caddy_rs_core::ServerIdentity::from_server_extra_opt(server_name, &server.extra)
                .map_err(Error::Config)?;
        let server_software =
            caddy_rs_core::ResolvedIdentity::resolve(configured, stock_compat, has_reverse_proxy)
                .fastcgi_server_software;
        let routes_value = serde_json::to_value(&server.routes).map_err(|error| {
            Error::Config(caddy_rs_core::Error::invalid(
                format!("apps.http.servers.{server_name}.routes"),
                format!("cannot serialize routes for the HTTP engine: {error}"),
            ))
        })?;
        let routes = routes_value.as_array().cloned().unwrap_or_default();
        // Error routes (`handle_errors`) are server-level: serializing the typed model is
        // lossless because unknown fields are preserved.
        let errors_value = server
            .errors
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|error| {
                Error::Config(caddy_rs_core::Error::invalid(
                    format!("apps.http.servers.{server_name}.errors"),
                    format!("cannot serialize error routes for the HTTP engine: {error}"),
                ))
            })?;
        let router_builder = RouterBuilder::new()
            .with_custom_handler(extension_handler_factory(
                extension_factory,
                Arc::clone(status_sink),
                server_software,
            ))
            // Secure-by-default response hardening (ADR-0010, EP-PROXY-05): the switch reaches the
            // `reverse_proxy` handler through `HandlerBuildContext`.
            .with_stock_compat(stock_compat)
            .with_optional_acme_server_data_root(
                acme_server_data_root.map(std::path::Path::to_path_buf),
            )
            .with_acme_server_authorities(extension_handles.acme_server_authorities.clone())
            .with_matcher_deps(extension_handles.matcher_deps.clone());
        let router_builder = router_builder
            .with_error_routes(
                errors_value.as_ref(),
                &format!("apps.http.servers.{server_name}.errors"),
            )
            .map_err(|error| {
                eprintln!("caddy-rs: server `{server_name}`: {error}");
                Error::Http(error)
            })?;
        let router = router_builder.build(&routes).map_err(|error| {
            eprintln!("caddy-rs: server `{server_name}`: {error}");
            Error::Http(error)
        })?;
        Ok(Arc::new(router))
    }

    /// Build the per-listen-address serving state for a generation.
    ///
    /// The same server object can own several listen addresses; each gets the same router and the
    /// parsed [`ServerLimits`]. A malformed timeout or limit field fails the apply with the
    /// offending JSON path, so an invalid server configuration is never served.
    ///
    /// When `automatic` is present, TLS listeners additionally advertise `acme-tls/1` and wrap
    /// their resolver with [`AcmeTlsAlpnResolver`]; challenge certificates are only selected for
    /// handshakes that offer that ALPN, and every other handshake uses the normal resolver (and
    /// therefore normal SNI behaviour).
    fn build_listener_states(
        &self,
        generation: &Generation,
        automatic: Option<&AutomaticHttpsContext<'_>>,
        access_log: &Arc<AccessLogRuntime>,
        status_sink: &Arc<UpstreamStatusSink>,
    ) -> Result<std::collections::HashMap<String, Arc<ListenerState>>> {
        let mut states = std::collections::HashMap::new();
        // Threaded to every fail-closed guard in this function (T-TLS-105): read once, here, so a
        // guard can never disagree with the mode the rest of the apply used.
        let stock_compat = generation.config().stock_compat();
        let Some(http) = generation.config().http() else {
            return Ok(states);
        };
        // TLS listener policy: a listener terminates TLS when its HTTP server declares connection
        // policies or when its port is the effective HTTPS port. Certificates come from
        // `apps.tls.certificates` (manual) or automatic HTTPS; a TLS listener without certificates
        // fails this apply loudly once provisioning has had its chance.
        let https_port = http.https_port.unwrap_or(DEFAULT_HTTPS_PORT);
        let manual_resolver: Option<Arc<CertificateResolver>> = if automatic.is_none() {
            resolver_from_config(generation.config())?.map(Arc::new)
        } else {
            None
        };
        let http_port = http.http_port.unwrap_or(caddy_rs_tls::DEFAULT_HTTP_PORT);
        // ADR-0010 §3 identity matrix input: config-wide `reverse_proxy` detection.
        let has_reverse_proxy = generation.config().contains_reverse_proxy_handler();
        let acme_server_data_root = self.acme_server_data_root(generation.config())?;
        // Caddy resolves `acme_server.ca` through the PKI app: `local` is provisioned on demand,
        // every other id has to be declared in `apps.pki.certificate_authorities`. The ACME
        // server's provision rules also need each authority's intermediate lifetime and whether
        // the operator supplied that intermediate.
        let acme_server_authorities: std::collections::BTreeMap<
            String,
            caddy_rs_http::router::AcmeServerAuthority,
        > = generation
            .config()
            .pki()
            .and_then(|pki| pki.certificate_authorities.as_ref())
            .map(|authorities| {
                authorities
                    .iter()
                    .map(|(id, ca)| {
                        let intermediate_lifetime = ca
                            .intermediate_lifetime
                            .and_then(|nanos| u64::try_from(nanos).ok())
                            .map(std::time::Duration::from_nanos)
                            .unwrap_or(caddy_rs_tls::DEFAULT_INTERMEDIATE_LIFETIME);
                        (
                            id.clone(),
                            caddy_rs_http::router::AcmeServerAuthority {
                                intermediate_lifetime,
                                operator_intermediate: ca.intermediate.is_some(),
                            },
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        // The derived challenge/redirect listener has no server config of its own and can carry
        // only one identity (DIV-0126), mirroring Caddy's single derived redirect server. The first
        // TLS-terminating automatic-HTTPS server in `apps.http.servers` order wins; when another
        // such server resolves to a different identity the final (non-bootstrap) apply logs a
        // warning, because that site's HTTP-01 challenge and redirect responses still carry the
        // selected identity rather than its own.
        let mut automatic_identity: Option<caddy_rs_core::ResolvedIdentity> = None;
        let mut automatic_identities: Vec<(String, caddy_rs_core::ResolvedIdentity)> = Vec::new();
        // Read once from the same accessor the rest of this function uses (DIV-0130), so the
        // certificates guard sees exactly the mode the rest of the apply sees.
        let stock_compat = generation.config().stock_compat();
        for (server_name, server) in &http.servers {
            let limits = Arc::new(ServerLimits::from_http_server(
                server_name,
                server,
                generation.config().stock_compat(),
                has_reverse_proxy,
            )?);
            let trusted_proxies = parse_server_trusted_proxies(server, server_name)?;
            let allow_0rtt = allow_0rtt_enabled(server, server_name)?;
            let matcher_deps = Self::matcher_deps(generation.config())?;
            let policies = server.tls_connection_policies.as_deref();
            let has_connection_policies = policies.is_some_and(|policies| !policies.is_empty());
            if strict_sni_host_enabled(server.strict_sni_host.as_ref()) {
                return Err(Error::NotImplemented {
                    feature: "`strict_sni_host` TLS handshake rejection",
                    tracking_id: "TLS-STRICT-SNI",
                });
            }
            let tls_options = TlsServerOptions::from_connection_policies_with_stock_compat(
                policies,
                &client_auth_ca_pool_context(generation.config(), self.data_root.as_deref()),
                generation.config().stock_compat(),
            )?;
            let router = Self::build_router(
                server_name,
                server,
                status_sink,
                self.extension_handler_factory.as_ref(),
                generation.config().stock_compat(),
                has_reverse_proxy,
                acme_server_data_root.as_deref(),
                &ExtensionHandles {
                    acme_server_authorities: &acme_server_authorities,
                    matcher_deps: matcher_deps.clone(),
                },
            )?;
            // HTTP/3 Alt-Svc advertisement (h1/h2 responses only), when this server offers h3 on a
            // concrete UDP port. During the automatic-HTTPS bootstrap phase there is no final
            // resolver yet, so h3 is neither bound nor advertised until phase 2.
            let bootstrap_phase = automatic.is_some_and(|context| context.bootstrap);
            let listens = effective_listens(server, https_port, has_connection_policies);
            let alt_svc = if bootstrap_phase {
                None
            } else {
                alt_svc_for_listens(server, &listens)
            };
            for listen in &listens {
                let parsed_listen = caddy_rs_core::ListenAddr::parse(listen).map_err(|reason| {
                    Error::Config(caddy_rs_core::Error::invalid(
                        format!("apps.http.servers.{server_name}.listen"),
                        format!("invalid listen address `{listen}`: {reason}"),
                    ))
                })?;
                let is_udp = parsed_listen.network == Network::Udp;
                validate_udp_listener(
                    listen,
                    server_name,
                    server,
                    https_port,
                    has_connection_policies,
                )?;
                if is_udp && bootstrap_phase {
                    // Bind HTTP/3 only after certificates are provisioned: a QUIC endpoint's TLS
                    // configuration is fixed at bind time, so a bootstrap endpoint could keep an
                    // empty challenge resolver after issuance completes.
                    continue;
                }
                let listen_port = parsed_listen.port();
                // Under an automatic-HTTPS plan, a listener is TLS when it has explicit policies
                // or when the plan derived TLS for its port (implicit HTTPS on a non-standard
                // port). Without a plan the historical rule applies.
                #[cfg(feature = "http3")]
                let terminates_tls = if is_udp {
                    // HTTP/3 requires TLS; `validate_udp_listener` already rejected cleartext UDP
                    // listeners loudly.
                    udp_listener_terminates_tls(listen, https_port, has_connection_policies)
                } else {
                    tcp_listener_terminates_tls(
                        listen,
                        listen_port,
                        https_port,
                        has_connection_policies,
                        automatic,
                    )?
                };
                #[cfg(not(feature = "http3"))]
                let terminates_tls = {
                    // Explicit `udp/...` listeners were rejected by `validate_udp_listener`.
                    debug_assert!(!is_udp);
                    tcp_listener_terminates_tls(
                        listen,
                        listen_port,
                        https_port,
                        has_connection_policies,
                        automatic,
                    )?
                };
                let (tls, external_key) = if terminates_tls {
                    match automatic {
                        Some(context) => {
                            // TLS-ALPN-01 overlay: advertise `acme-tls/1` and resolve challenge
                            // certificates only for that ALPN. During the bootstrap phase an empty
                            // fallback resolver is allowed (normal handshakes fail until the
                            // certificate exists, exactly like Caddy while issuance is in flight).
                            let fallback: Arc<CertificateResolver> = match &context.resolver {
                                Some(resolver) if !resolver.is_empty() => Arc::clone(resolver),
                                _ if context.bootstrap => Arc::new(CertificateResolver::default()),
                                _ => {
                                    // The plan exists but resolved no certificate for this
                                    // listener: name the listeners, the host matchers the plan
                                    // does not cover, and the subjects it did manage (`T-TLS-104`).
                                    let unmanaged_hosts: Vec<String> = server_route_hosts(server)
                                        .into_iter()
                                        .filter(|host| !context.subjects.contains(host))
                                        .collect();
                                    match missing_certificates_error(
                                        listen,
                                        server_name,
                                        https_port,
                                        stock_compat,
                                        &CertificatesGap::Automatic {
                                            listeners: &listens,
                                            unmanaged_hosts: &unmanaged_hosts,
                                            subjects: context.subjects,
                                        },
                                    ) {
                                        Some(error) => return Err(error),
                                        // `stock_compat`: no subjects were derived and nothing is
                                        // loaded, so this listener carries an empty resolver, exactly
                                        // as upstream leaves it. Handshakes fail; the apply does not.
                                        None => Arc::new(CertificateResolver::default()),
                                    }
                                }
                            };
                            // Token-held key pools travel with the resolver so the listener can
                            // bound handshakes with the PKCS#11 budget (T-TLS-097).
                            let external_key = TlsResolver::external_key_pool(&*fallback);
                            if is_udp {
                                // QUIC's TLS config is derived from this one by overriding the
                                // ALPN to `h3`; the ACME TLS-ALPN-01 overlay is TCP-only.
                                (
                                    Some(build_server_config_with_cert_resolver(
                                        fallback,
                                        &tls_options,
                                    )?),
                                    external_key,
                                )
                            } else {
                                let overlay = Arc::new(AcmeTlsAlpnResolver::new(
                                    fallback,
                                    Arc::clone(context.tokens),
                                ));
                                let options = tls_options.clone().with_acme_tls_alpn();
                                (
                                    Some(build_server_config_with_cert_resolver(
                                        overlay, &options,
                                    )?),
                                    external_key,
                                )
                            }
                        }
                        None => {
                            // Owned so the `stock_compat` fallback has somewhere to live.
                            let stock_compat_resolver;
                            let resolver = match manual_resolver
                                .as_ref()
                                .filter(|resolver| !resolver.is_empty())
                            {
                                Some(resolver) => resolver,
                                None => match missing_certificates_error(
                                    listen,
                                    server_name,
                                    https_port,
                                    stock_compat,
                                    &CertificatesGap::Manual,
                                ) {
                                    Some(error) => return Err(error),
                                    // `stock_compat`: upstream accepts this configuration. Its
                                    // listener terminates TLS with no certificate selected for the
                                    // server (`autohttps.go:142-146` installs the implicit policy, so
                                    // `:185` does not fire), so handshakes fail but the process
                                    // starts (DIV-0165).
                                    None => {
                                        stock_compat_resolver =
                                            Arc::new(CertificateResolver::default());
                                        &stock_compat_resolver
                                    }
                                },
                            };
                            (
                                Some(build_server_config(Arc::clone(resolver), &tls_options)?),
                                TlsResolver::external_key_pool(&**resolver),
                            )
                        }
                    }
                } else {
                    (None, None)
                };
                if terminates_tls && automatic.is_some() {
                    if automatic_identity.is_none() {
                        automatic_identity = Some(limits.server_identity.clone());
                    }
                    if !automatic_identities
                        .iter()
                        .any(|(name, _)| name == server_name)
                    {
                        automatic_identities
                            .push((server_name.clone(), limits.server_identity.clone()));
                    }
                }
                let automatic_serving = if !terminates_tls {
                    let listener_port = caddy_rs_core::ListenAddr::parse(listen)
                        .ok()
                        .and_then(|address| address.port());
                    match automatic {
                        Some(context) if listener_port == Some(http_port) => {
                            Some(context.serving.scoped(context.plan, listen))
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                states.insert(
                    listen.clone(),
                    Arc::new(ListenerState {
                        router: Arc::clone(&router),
                        limits: Arc::clone(&limits),
                        trusted_proxies: Arc::clone(&trusted_proxies),
                        tls,
                        external_key,
                        client_auth_verified: tls_options.client_auth.verifies(),
                        allow_0rtt,
                        automatic: automatic_serving,
                        server_name: server_name.clone(),
                        recorder: Arc::clone(&self.recorder),
                        access_log: Arc::clone(access_log),
                        access_log_policy: Arc::new(ServerAccessLogPolicy::from_config(
                            server.logs.as_ref(),
                        )),
                        wrappers: Arc::new(ListenerWrappers::from_server(server)?),
                        h2c_upgrade: h2c_upgrade_enabled(server),
                        alt_svc: alt_svc.clone(),
                    }),
                );
            }
        }
        if let Some(context) = automatic {
            // Identity warning is emitted once per apply, not once per derived listener.
            let mut identity_warned = false;
            for listen in context.http_listeners {
                if states.contains_key(listen) {
                    continue;
                }
                // Challenge/redirect-only HTTP listener derived from the HTTPS site's bind
                // address: no configured routes; the automatic pre-routing answers before the
                // router.
                let router = Arc::new(
                    RouterBuilder::new()
                        .with_custom_handler(caddy_rs_proxy::handler_factory())
                        .build(&[])
                        .map_err(Error::Http)?,
                );
                // One identity for all derived listeners: the first TLS-terminating
                // automatic-HTTPS server's (DIV-0126). Conflicting servers are warned about
                // once per apply, in the final phase only so bootstrap does not duplicate it.
                let selected_identity = automatic_identity.clone().unwrap_or_default();
                if !context.bootstrap && !identity_warned {
                    identity_warned = true;
                    if let Some(warning) = automatic_identity_conflict_warning(
                        &automatic_identities,
                        &selected_identity,
                    ) {
                        tracing::warn!("{warning}");
                        eprintln!("caddy-rs: warning: {warning}");
                    }
                }
                states.insert(
                    listen.clone(),
                    Arc::new(ListenerState {
                        router,
                        limits: Arc::new(ServerLimits {
                            server_identity: selected_identity,
                            ..ServerLimits::default()
                        }),
                        trusted_proxies: Arc::new(
                            caddy_rs_proxy::trusted_proxies::ServerTrustedProxies::default(),
                        ),
                        tls: None,
                        external_key: None,
                        client_auth_verified: false,
                        allow_0rtt: true,
                        automatic: Some(context.serving.scoped(context.plan, listen)),
                        server_name: String::new(),
                        recorder: Arc::clone(&self.recorder),
                        access_log: Arc::clone(access_log),
                        access_log_policy: Arc::new(ServerAccessLogPolicy::default()),
                        wrappers: Arc::new(ListenerWrappers::default()),
                        h2c_upgrade: false,
                        alt_svc: None,
                    }),
                );
            }
        }
        Ok(states)
    }
}

/// Human-readable form of one identity surface for the conflict warning: the HTTP `Server`
/// value, or the fact that the header is suppressed.
fn describe_server_identity(identity: &caddy_rs_core::ResolvedIdentity) -> String {
    match &identity.http_server_header {
        Some(value) => format!("Server: {value}"),
        None => "no Server header".to_string(),
    }
}

/// Load-time warning for automatic-HTTPS servers whose resolved `server_identity` values
/// differ while sharing the single derived cleartext listener (DIV-0126).
///
/// The listener has no server config of its own and can carry only one identity, so the
/// selected (first) server's identity is stamped on every HTTP-01 challenge and HTTP→HTTPS
/// redirect response. `servers` is collected in `apps.http.servers` order (a `BTreeMap`), so
/// the message is deterministic. Returns `None` when every automatic-HTTPS server resolves to
/// the selected identity, which is the common case because the default identity is uniform.
fn automatic_identity_conflict_warning(
    servers: &[(String, caddy_rs_core::ResolvedIdentity)],
    selected: &caddy_rs_core::ResolvedIdentity,
) -> Option<String> {
    let selected_name = servers
        .iter()
        .find(|(_, identity)| identity == selected)
        .map(|(name, _)| name.as_str())?;
    let conflicting: Vec<String> = servers
        .iter()
        .filter(|(_, identity)| identity != selected)
        .map(|(name, identity)| format!("`{name}` ({})", describe_server_identity(identity)))
        .collect();
    if conflicting.is_empty() {
        return None;
    }
    Some(format!(
        "the derived cleartext automatic-HTTPS listener can carry only one \
         `server_identity` (DIV-0126): `{selected_name}` ({}) wins and every HTTP-01 \
         challenge and HTTP→HTTPS redirect response on that listener uses its identity, while \
         the following servers are configured with a different identity: {}; those servers keep \
         their own identity only on their HTTPS listeners. Give every automatic-HTTPS server the same \
         `server_identity`, or configure the HTTP port explicitly, to silence this warning",
        describe_server_identity(selected),
        conflicting.join(", ")
    ))
}

/// Parse Caddy's `apps.http.servers.<name>.allow_0rtt` QUIC early-data switch.
///
/// Caddy declares the field as `Allow0RTT *bool` (`modules/caddyhttp/server.go`), so an absent
/// field means "use the default" and the default is **allowed** (`listeners.go`:
/// `allow0rtt := true; if allow0rttconf != nil { allow0rtt = *allow0rttconf }`). A non-boolean
/// value is rejected with the same located path idiom as the other preserved server settings.
fn allow_0rtt_enabled(
    server: &caddy_rs_core::config::HttpServer,
    server_name: &str,
) -> Result<bool> {
    match server.extra.get("allow_0rtt") {
        None => Ok(true),
        Some(serde_json::Value::Bool(allowed)) => Ok(*allowed),
        Some(value) => Err(Error::Config(caddy_rs_core::Error::invalid(
            format!("apps.http.servers.{server_name}.allow_0rtt"),
            format!("`allow_0rtt` must be a boolean, got {value}"),
        ))),
    }
}

/// Parse one server's trusted-proxy policy (`trusted_proxies`, `trusted_proxies_strict`,
/// `trusted_proxies_unix`, `client_ip_headers`) from the preserved server JSON fields.
///
/// The parser lives in `caddy-rs-proxy` because reverse_proxy/forward_auth consume the derived
/// `trusted_proxy`/`client_ip` request variables; this keeps the server's validation and the
/// handlers' interpretation of Caddy's module shapes in one place. Unknown IP-range `source`
/// modules and malformed ranges/headers fail loudly with the located path.
fn parse_server_trusted_proxies(
    server: &caddy_rs_core::config::HttpServer,
    server_name: &str,
) -> Result<Arc<caddy_rs_proxy::trusted_proxies::ServerTrustedProxies>> {
    let mut object = serde_json::Map::new();
    for field in [
        "trusted_proxies",
        "trusted_proxies_strict",
        "trusted_proxies_unix",
        "client_ip_headers",
    ] {
        if let Some(value) = server.extra.get(field) {
            object.insert(field.to_string(), value.clone());
        }
    }
    let path = format!("apps.http.servers.{server_name}");
    caddy_rs_proxy::trusted_proxies::ServerTrustedProxies::from_server_json(
        &serde_json::Value::Object(object),
        &path,
    )
    .map(Arc::new)
    .map_err(Error::Http)
}

/// Load-time security warnings for the forwarded-header trust anchor (T-TLS-087).
///
/// Caddy accepts these configurations silently; caddy-rs warns because both make the
/// `trusted_proxy` request variable depend on a network peer's claim rather than on a real
/// forwarding proxy:
///
/// * a `trusted_proxies` range that trusts every address (`all`, `0.0.0.0/0`, `::/0`). Any peer
///   is then a trusted proxy, so valid forwarded headers (including the `acme_server` external
///   origin) are honoured from any client.
/// * a `proxy_protocol` listener wrapper on an exposed (non-loopback) address. An accepted
///   PROXY-protocol header replaces the transport peer used by the trusted-proxy decision, so a
///   network peer can claim a source address that the configured ranges trust.
///
/// These are warnings rather than located errors: the configuration explicitly names the trust,
/// Caddy accepts it, and there is no unsafe-by-default case (with no `trusted_proxies` and no
/// wrapper the variable is `false`, so forwarded headers are ignored). The messages name the
/// server, the configured range or listen address, and the tracking id.
/// Load-time warnings for the `security_headers` extension (T-HTTP-153).
///
/// Walks the serialized configuration with the compatible acceptance mode and returns
/// `caddy-rs: warning: ...` lines for unknown options, a short HSTS `max_age` and the HSTS preload
/// requirements. This is the single printing sink for `validate`, `run` and admin loads (the CLI
/// uses the same walker only to enforce `--adapt-mode strict`), so a warning is never duplicated.
/// A malformed value is not swallowed here: the router build reports it with its own located error.
fn security_headers_warnings(config: &caddy_rs_core::Config) -> Vec<String> {
    let Ok(document) = serde_json::to_value(config) else {
        return Vec::new();
    };
    match caddy_rs_http::security_headers::validate_security_headers_config(
        &document,
        caddy_rs_http::security_headers::SecurityHeadersMode::Compatible,
    ) {
        Ok(warnings) => warnings
            .into_iter()
            .map(|warning| format!("caddy-rs: warning: {warning}"))
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn forwarded_trust_warnings(config: &caddy_rs_core::Config) -> Result<Vec<String>> {
    let Some(http) = config.http() else {
        return Ok(Vec::new());
    };
    let mut warnings = Vec::new();
    for (server_name, server) in &http.servers {
        let trusted_proxies = parse_server_trusted_proxies(server, server_name)?;
        for range in trusted_proxies.permissive_ranges() {
            warnings.push(format!(
                "caddy-rs: warning: server `{server_name}`: `trusted_proxies` range `{range}` \
                 trusts every peer; valid forwarded headers (including the acme_server external \
                 origin) are honoured from any client. Restrict the range to the real proxies \
                 (T-TLS-087)"
            ));
        }
        let proxy_protocol = server
            .listener_wrappers
            .iter()
            .any(|wrapper| wrapper.wrapper.as_deref() == Some("proxy_protocol"));
        if !proxy_protocol {
            continue;
        }
        for listen in &server.listen {
            if listen_address_is_exposed(listen) {
                warnings.push(format!(
                    "caddy-rs: warning: server `{server_name}`: listener `{listen}` uses the \
                     `proxy_protocol` listener wrapper on an exposed address; an accepted header \
                     can replace the peer address used by the trusted-proxy decision. Restrict \
                     `allow`/`fallback_policy` or run the wrapper on a private listener \
                     (T-TLS-087)"
                ));
            }
        }
    }
    Ok(warnings)
}

/// Whether a listen address can receive connections from outside the local host.
///
/// Wildcard binds and non-loopback addresses are exposed; loopback literals, `localhost` and
/// Unix sockets are not. A hostname other than `localhost` is treated as exposed because its
/// resolved address is not known here (Caddy binds what the OS resolves).
fn listen_address_is_exposed(listen: &str) -> bool {
    let Ok(address) = ListenAddr::parse(listen) else {
        // A malformed listen address is a located error later; it cannot be known to be safe, so
        // do not claim it is exposed or private here.
        return false;
    };
    if address.network == Network::Unix {
        return false;
    }
    let host = address.host();
    if host.is_empty() {
        return true;
    }
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.eq_ignore_ascii_case("localhost") {
        return false;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => !ip.is_loopback(),
        Err(_) => true,
    }
}

/// Whether a server explicitly offers cleartext h2c Upgrade (Caddy `protocols` includes `h2c`).
///
/// Caddy's defaults are HTTP/1.1 plus HTTP/2 over TLS and do **not** include h2c, so an
/// `Upgrade: h2c` offer on a default cleartext listener is served as HTTP/1.1.
fn h2c_upgrade_enabled(server: &caddy_rs_core::config::HttpServer) -> bool {
    server
        .protocols
        .as_ref()
        .is_some_and(|protocols| protocols.iter().any(|protocol| protocol == "h2c"))
}

/// Wait until the force channel fires (or forever when no force channel was provided).
async fn force_requested(force: &mut Option<watch::Receiver<bool>>) -> bool {
    match force {
        None => std::future::pending::<()>().await,
        Some(receiver) => {
            if *receiver.borrow() {
                return true;
            }
            let _ = receiver.changed().await;
        }
    }
    true
}

/// Wait for every connection tracker to drain before `deadline`; returns `false` when the grace
/// period expired or a forced shutdown was requested.
async fn wait_for_trackers(
    trackers: &[Arc<crate::listeners::ConnectionTracker>],
    deadline: Instant,
    force: &mut Option<watch::Receiver<bool>>,
) -> bool {
    if trackers.iter().all(|tracker| tracker.active() == 0) {
        return true;
    }
    let now = Instant::now();
    if now >= deadline {
        return false;
    }
    let remaining = deadline - now;
    let drained = async {
        for tracker in trackers {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            if !tracker.wait_drained(Some(deadline - now)).await {
                return false;
            }
        }
        true
    };
    tokio::select! {
        drained = drained => drained,
        _ = force_requested(force) => false,
        _ = tokio::time::sleep(remaining) => false,
    }
}

/// Wait indefinitely for every ordinary connection to finish, as Caddy's eternal grace period
/// does; hijacked/upgraded tunnels are excluded (Go's `http.Server.Shutdown` ignores them).
///
/// Returns `false` when a forced shutdown was requested while waiting.
async fn wait_for_ordinary_trackers(
    trackers: &[Arc<crate::listeners::ConnectionTracker>],
    force: &mut Option<watch::Receiver<bool>>,
) -> bool {
    if trackers
        .iter()
        .all(|tracker| tracker.active_ordinary() == 0)
    {
        return true;
    }
    let drained = async {
        for tracker in trackers {
            tracker.wait_ordinary_drained().await;
        }
        true
    };
    tokio::select! {
        drained = drained => drained,
        _ = force_requested(force) => false,
    }
}

/// Wait until every tracker reports no active connections, or `timeout` expires; returns the number
/// of connections still active. Used after a forced close so connection tasks do not outlive the
/// runtime.
async fn wait_for_trackers_closed(
    trackers: &[Arc<crate::listeners::ConnectionTracker>],
    timeout: Duration,
) -> usize {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining: usize = trackers.iter().map(|tracker| tracker.active()).sum();
        if remaining == 0 || Instant::now() >= deadline {
            return remaining;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Whether one configured listen address uses the UDP network (`udp/...`).
fn is_udp_listen(listen: &str) -> bool {
    ListenAddr::parse(listen)
        .map(|address| address.network == Network::Udp)
        .unwrap_or(false)
}

/// Whether this server offers HTTP/3: Caddy's default `protocols` are `[h1, h2, h3]`, so an
/// omitted field enables h3; an explicit list must contain `h3`.
#[cfg(feature = "http3")]
fn server_offers_h3(server: &HttpServer) -> bool {
    match server.protocols.as_ref() {
        None => true,
        Some(protocols) => protocols.iter().any(|protocol| protocol == "h3"),
    }
}

/// Effective listen addresses for a server, including the UDP (QUIC) listeners Caddy derives
/// automatically.
///
/// Caddy binds a UDP socket for every TLS TCP `listen` address when the server offers HTTP/3
/// (`modules/caddyhttp/app.go`, `makeHTTP3Server`); operators do not spell `udp/...` out.
/// caddy-rs used to require the explicit form, which meant a Caddyfile that works on Caddy served
/// no HTTP/3 here. This returns the configured addresses plus one `udp/<addr>` per TLS TCP address,
/// skipping any address an explicit `udp/...` already covers so nothing is bound twice.
#[cfg(feature = "http3")]
fn effective_listens(
    server: &HttpServer,
    https_port: u16,
    has_connection_policies: bool,
) -> Vec<String> {
    let mut listens = server.listen.clone();
    if !server_offers_h3(server) {
        return listens;
    }
    let explicit: BTreeSet<String> = listens
        .iter()
        .filter_map(|listen| ListenAddr::parse(listen).ok())
        .filter(|address| address.network == Network::Udp)
        .map(|address| address.address)
        .collect();
    let derived: Vec<String> = listens
        .iter()
        .filter_map(|listen| ListenAddr::parse(listen).ok())
        .filter(|address| address.network == Network::Tcp)
        .filter(|address| address.port() == Some(https_port) || has_connection_policies)
        .filter(|address| !explicit.contains(&address.address))
        .map(|address| format!("udp/{}", address.address))
        .collect();
    listens.extend(derived);
    listens
}

/// A build without HTTP/3 never derives a UDP listener from a TLS TCP one. Explicit `udp/...`
/// entries stay in the list and are rejected by [`validate_udp_listener`] with a located error.
#[cfg(not(feature = "http3"))]
fn effective_listens(
    server: &HttpServer,
    _https_port: u16,
    _has_connection_policies: bool,
) -> Vec<String> {
    server.listen.clone()
}

/// Caddy's `http3.Server.SetQUICHeaders` value for the first concrete UDP listener port of this
/// server, when the server offers HTTP/3. Ephemeral (`:0`) UDP ports have no known value at plan
/// time and are advertised as no Alt-Svc (Caddy reports `ErrNoAltSvcPort` in that case). Used with
/// [`effective_listens`] so automatically derived UDP listeners are advertised exactly like
/// configured ones.
#[cfg(feature = "http3")]
fn alt_svc_for_listens(server: &HttpServer, listens: &[String]) -> Option<String> {
    if !server_offers_h3(server) {
        return None;
    }
    for listen in listens {
        let Ok(address) = ListenAddr::parse(listen) else {
            continue;
        };
        if address.network != Network::Udp {
            continue;
        }
        match address.port() {
            Some(port) if port != 0 => return Some(format!("h3=\":{port}\"; ma=2592000")),
            _ => return None,
        }
    }
    None
}

/// Without HTTP/3 there is nothing to advertise, so no `Alt-Svc` header is ever emitted.
#[cfg(not(feature = "http3"))]
fn alt_svc_for_listens(_server: &HttpServer, _listens: &[String]) -> Option<String> {
    None
}

/// Whether a UDP (QUIC) listener terminates TLS: port 443 (or the configured HTTPS port) or
/// explicit `tls_connection_policies`, matching the TCP rule. HTTP/3 requires TLS, so a UDP
/// listener that does not terminate TLS is a configuration error, never a silent UDP sink.
#[cfg(feature = "http3")]
fn udp_listener_terminates_tls(
    listen: &str,
    https_port: u16,
    has_connection_policies: bool,
) -> bool {
    let Ok(address) = ListenAddr::parse(listen) else {
        return false;
    };
    address.network == Network::Udp
        && (has_connection_policies || address.port() == Some(https_port))
}

/// TCP/Unix listener TLS decision shared by both feature profiles.
fn tcp_listener_terminates_tls(
    listen: &str,
    listen_port: Option<u16>,
    https_port: u16,
    has_connection_policies: bool,
    automatic: Option<&AutomaticHttpsContext<'_>>,
) -> Result<bool> {
    match automatic {
        Some(context) => {
            let wants_tls = has_connection_policies
                || listen_port.is_some_and(|port| context.tls_ports.contains(&port));
            // Caddy excludes the configured HTTP port from TLS even when the server carries
            // explicit TLS connection policies (`app.go`: `useTLS := len(TLSConnPolicies) > 0 &&
            // port != http_port`). `:0` is an ephemeral listener, not the configured HTTP port:
            // only a concrete, configured HTTP port excludes TLS.
            let on_http_port = context.http_port != 0 && listen_port == Some(context.http_port);
            Ok(wants_tls && !on_http_port)
        }
        None => Ok(listener_uses_tls(
            listen,
            https_port,
            has_connection_policies,
        )?),
    }
}

/// Locate a UDP listener that cannot serve HTTP/3 (missing TLS, missing `protocols: ["h3"]`, or a
/// build without HTTP/3), returning a located error so the configuration fails at
/// validate/apply instead of binding a socket that silently drops QUIC traffic.
#[cfg(feature = "http3")]
fn validate_udp_listener(
    listen: &str,
    server_name: &str,
    server: &HttpServer,
    https_port: u16,
    has_connection_policies: bool,
) -> Result<()> {
    if !is_udp_listen(listen) {
        return Ok(());
    }
    if !server_offers_h3(server) {
        return Err(Error::Config(caddy_rs_core::Error::invalid(
            format!("apps.http.servers.{server_name}.listen"),
            format!(
                "UDP listener `{listen}` requires the server's `protocols` to include `h3`; \
                 otherwise the socket would silently drop QUIC traffic"
            ),
        )));
    }
    if !udp_listener_terminates_tls(listen, https_port, has_connection_policies) {
        return Err(Error::Config(caddy_rs_core::Error::invalid(
            format!("apps.http.servers.{server_name}.listen"),
            format!(
                "UDP listener `{listen}` requires TLS (HTTPS port {https_port} or \
                 `tls_connection_policies`); HTTP/3 is never served cleartext"
            ),
        )));
    }
    Ok(())
}

/// A build without the `http3` feature rejects every explicit `udp/...` listen address with a
/// located error instead of binding a socket that can never serve a request.
#[cfg(not(feature = "http3"))]
fn validate_udp_listener(
    listen: &str,
    server_name: &str,
    _server: &HttpServer,
    _https_port: u16,
    _has_connection_policies: bool,
) -> Result<()> {
    if !is_udp_listen(listen) {
        return Ok(());
    }
    Err(Error::Config(caddy_rs_core::Error::invalid(
        format!("apps.http.servers.{server_name}.listen"),
        format!(
            "UDP listener `{listen}` cannot be served: HTTP/3 support is not compiled in \
             (rebuild with the `http3` feature or remove the `udp/...` listener)"
        ),
    )))
}

/// Generation-scoped OCSP refresh task. Dropping this value aborts the task.
pub(crate) struct OcspRefresh {
    handle: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for OcspRefresh {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OcspRefresh")
            .field("finished", &self.handle.is_finished())
            .finish()
    }
}

impl Drop for OcspRefresh {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Ensure/refresh staples for every certificate currently in `resolver` and hot-swap entries.
///
/// A failed refresh logs and leaves the previously inserted staple in place (the resolver entry is
/// only replaced after a successful fetch/cached response).
async fn apply_ocsp_staples(
    resolver: &CertificateResolver,
    plan: &AutomaticHttpsPlan,
    stapler: &OcspStapler,
) {
    for certificate in resolver.certificates() {
        let Some(leaf) = certificate.chain().first() else {
            continue;
        };
        let Some(issuer) = certificate.chain().get(1) else {
            continue;
        };
        let subject = certificate
            .names()
            .first()
            .map(String::as_str)
            .unwrap_or("");
        if !plan.ocsp_policy_for(subject).enabled {
            continue;
        }
        match stapler.ensure_staple(leaf.as_ref(), issuer.as_ref()).await {
            Ok(outcome) if outcome.has_staple() => {
                match resolver
                    .replace_if_current(staple_for_certificate(stapler, certificate.clone()))
                {
                    Ok(true) => {}
                    Ok(false) => tracing::debug!(
                        subject,
                        "certificate was replaced while its OCSP staple was being fetched; \
                         keeping the new certificate"
                    ),
                    Err(error) => tracing::warn!(
                        subject,
                        %error,
                        "cannot install stapled certificate into the resolver"
                    ),
                }
            }
            Ok(_) => {}
            Err(error) => {
                // The stapler withdraws a staple on a verified revocation and never serves one
                // past its `nextUpdate`; mirror that into the resolver so the handshake stops
                // stapling the old response (a still-fresh previous staple is kept).
                let refreshed = staple_for_certificate(stapler, certificate.clone());
                if certificate.ocsp_staple() != refreshed.ocsp_staple() {
                    if let Err(insert_error) = resolver.replace_if_current(refreshed) {
                        tracing::warn!(
                            subject,
                            %insert_error,
                            "cannot withdraw the stale OCSP staple from the resolver"
                        );
                    }
                }
                if matches!(error, OcspError::Revoked) {
                    tracing::error!(
                        subject,
                        "OCSP responder reports this certificate as REVOKED; the staple was \
                         withdrawn. Automatic re-issuance of revoked certificates is not \
                         implemented: replace the certificate"
                    );
                } else {
                    tracing::warn!(
                        subject,
                        %error,
                        "OCSP staple refresh failed; keeping a still-fresh previous staple, if any"
                    );
                }
            }
        }
    }
}

/// Upper bound for the OCSP scan tick (see [`spawn_ocsp_refresh`]).
const OCSP_SCAN_TICK: std::time::Duration = std::time::Duration::from_secs(60);

/// Spawn the periodic OCSP freshness scan for one generation.
fn spawn_ocsp_refresh(
    resolver: Arc<CertificateResolver>,
    plan: AutomaticHttpsPlan,
    stapler: SharedOcspStapler,
) -> OcspRefresh {
    // Staples are refreshed at half of their validity and a failed refresh is retried with the
    // stapler's own backoff (30 s doubling), so the scan must tick well inside one hour: with an
    // hourly tick a single responder blip would let a staple expire. A tick with nothing due
    // costs no network request.
    let period = plan
        .ocsp_check_interval
        .min(OCSP_SCAN_TICK)
        .max(std::time::Duration::from_secs(1));
    let handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick fires immediately; initial provisioning already stapled, but a scan here
        // keeps failures recoverable after the backoff window.
        loop {
            interval.tick().await;
            apply_ocsp_staples(&resolver, &plan, &stapler).await;
        }
    });
    OcspRefresh { handle }
}

fn notify_warn(result: std::io::Result<()>, event: &str) {
    if let Err(error) = result {
        tracing::warn!(event, %error, "sd_notify failed");
        eprintln!("caddy-rs: warning: sd_notify {event} failed: {error}");
    }
}

#[cfg(test)]
mod shutdown_timing_tests {
    use super::ShutdownTiming;
    use caddy_rs_core::Config;

    #[test]
    fn negative_grace_period_and_shutdown_delay_mean_no_limit() {
        // Caddy's runtime tests both with `> 0` (`modules/caddyhttp/app.go` 731, 757), so a
        // negative value behaves like zero: eternal grace period, no shutdown delay.
        let config = Config::from_value(serde_json::json!({
            "apps": {"http": {"grace_period": -1, "shutdown_delay": -1, "servers": {}}}
        }))
        .expect("negative durations decode");
        let timing = ShutdownTiming::from_config(&config);
        assert!(
            timing.grace_period.is_none(),
            "negative grace period is eternal"
        );
        assert!(
            timing.shutdown_delay.is_none(),
            "negative delay means no delay"
        );

        let config = Config::from_value(serde_json::json!({
            "apps": {"http": {"grace_period": 1_000_000_000_i64,
                              "shutdown_delay": 2_000_000_000_i64, "servers": {}}}
        }))
        .expect("positive durations decode");
        let timing = ShutdownTiming::from_config(&config);
        assert_eq!(timing.grace_period, Some(std::time::Duration::from_secs(1)));
        assert_eq!(
            timing.shutdown_delay,
            Some(std::time::Duration::from_secs(2))
        );
    }
}

/// Proves that readiness is the point at which the deferred UDP socket generations are promoted.
///
/// The CLI calls `mark_ready` once the listeners and admin endpoint are active. In a build with
/// `udpgrm` but without `graceful-restart` this is the *only* path that promotes, and it was
/// previously gated on `graceful-restart` alone at the call site, so a udpgrm-only build registered
/// sockets and never promoted them. Compiling is not calling: this asserts the promotion is
/// actually attempted when readiness is declared.
#[cfg(all(test, feature = "udpgrm"))]
mod udpgrm_readiness_tests {
    use std::sync::Arc;

    use caddy_rs_core::{Config, GenerationStore};

    use super::ServerRuntime;

    #[tokio::test]
    async fn mark_ready_promotes_the_deferred_udp_generations() {
        let store = Arc::new(GenerationStore::with_builtin_registry());
        let mut runtime = ServerRuntime::new(Arc::clone(&store));
        store
            .load(
                Config::from_value(serde_json::json!({
                    "admin": {"listen": "127.0.0.1:0"},
                    "apps": {"http": {"servers": {"srv0": {"listen": ["127.0.0.1:0"]}}}}
                }))
                .expect("configuration decodes"),
            )
            .expect("configuration loads");
        runtime.apply().await.expect("initial apply");

        // Stage one deferred generation by hand: no udpgrm daemon is available here, so the real
        // bind path cannot register one. The registry is process-wide, so count the delta.
        let before = crate::udpgrm::registry().attempts();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind a probe socket");
        let owned = crate::udpgrm::duplicate_for_promotion(&socket).expect("duplicate");
        crate::udpgrm::defer_promotion(
            "udp/127.0.0.1:0",
            owned,
            crate::udpgrm::PendingGeneration {
                generation: 1,
                confirmed: crate::udpgrm::SocketGeneration {
                    socket_gen: 1,
                    socket_idx: 0,
                },
            },
        );

        runtime.mark_ready().expect("readiness is declared");

        assert!(
            crate::udpgrm::registry().attempts() > before,
            "declaring readiness must promote the deferred UDP socket generations - this is the \
             only promotion point, so a build that reaches here without promoting never advances \
             the working generation at all"
        );
    }
}

#[cfg(test)]
mod shutdown_latch_tests {
    use std::sync::Arc;

    use caddy_rs_core::{Config, GenerationStore};

    use super::ServerRuntime;

    /// The `/stop` latch must be released by the `apply` that observes the stop, not only by
    /// `run_loop`'s own exit: `apply` tears the admin listener down (and with it the Unix socket),
    /// so `POST /stop` may exit as soon as it reports completion.
    #[tokio::test]
    async fn stopping_the_store_releases_the_shutdown_latch() {
        let store = Arc::new(GenerationStore::with_builtin_registry());
        let mut runtime = ServerRuntime::new(Arc::clone(&store));
        store
            .load(
                Config::from_value(serde_json::json!({
                    "admin": {"listen": "127.0.0.1:0"},
                    "apps": {"http": {"servers": {"srv0": {"listen": ["127.0.0.1:0"]}}}}
                }))
                .expect("configuration decodes"),
            )
            .expect("configuration loads");
        runtime.apply().await.expect("initial apply");
        assert!(
            runtime.admin.is_some(),
            "the admin listener is up before the stop"
        );
        assert!(
            !runtime.listeners.is_empty(),
            "the HTTP listener is up before the stop"
        );
        assert!(
            !runtime.shutdown_latch.is_finished(),
            "an apply of a live generation must not release the /stop latch"
        );

        store.stop().expect("stopped generation");
        runtime.apply().await.expect("empty-generation apply");
        assert!(
            runtime.admin.is_none() && runtime.listeners.is_empty(),
            "the empty-generation apply tears every listener down"
        );
        assert!(
            runtime.shutdown_latch.is_finished(),
            "the apply that tears the admin listener down releases the /stop latch"
        );
        // Release is idempotent, because `run_loop`'s exit path may reach it too.
        runtime.release_shutdown_latch();
    }

    /// A `/stop` that empties the store before the run loop's first pass must still end the loop.
    ///
    /// This is the regression test for a lost-wakeup race: `seen_active_generation` used to be
    /// seeded from `store.current()`, so a stop landing between construction and the loop's first
    /// iteration left the flag `false` forever. The loop then never reached `graceful_stop` and only
    /// died when the `/stop` exit latch timed out, which skipped the shutdown delay, the grace
    /// period and the listener/socket teardown. Seeding from the store's monotonic `loaded_count()`
    /// is what makes the emptied store distinguishable from a store that never had a generation.
    ///
    /// The store here has a generation loaded and then stopped *before* `run` is called, so the race
    /// window is hit every time rather than occasionally.
    #[tokio::test]
    async fn a_stop_before_the_first_loop_pass_still_ends_the_run_loop() {
        let store = Arc::new(GenerationStore::with_builtin_registry());
        store
            .load(
                Config::from_value(serde_json::json!({
                    "admin": {"listen": "127.0.0.1:0"},
                    "apps": {"http": {"servers": {"srv0": {"listen": ["127.0.0.1:0"]}}}}
                }))
                .expect("configuration decodes"),
            )
            .expect("configuration loads");
        // The `/stop` lands before `run` gets a chance to observe the generation.
        store.stop().expect("stopped generation");
        assert!(
            store.current().is_none(),
            "the store is empty when the loop starts"
        );
        assert_eq!(
            store.loaded_count(),
            1,
            "the store has a generation in its history, which is what the loop must notice"
        );

        let runtime = ServerRuntime::new(Arc::clone(&store));
        let (_shutdown_tx, shutdown) = tokio::sync::watch::channel(false);
        let finished =
            tokio::time::timeout(std::time::Duration::from_secs(5), runtime.run(shutdown))
                .await
                .expect("the run loop must end, not wait for a generation that will never come");
        finished.expect("the run loop reports a clean stop");
    }

    /// A Unix admin socket must be registered on the latch, so the `/stop` exit path can remove
    /// it when the exit budget expires before the listener task's `Drop` guard runs
    /// (`std::process::exit` skips destructors).
    #[cfg(unix)]
    #[tokio::test]
    async fn a_unix_admin_socket_is_registered_for_the_exit_path() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let socket = directory.path().join("admin.sock");
        let store = Arc::new(GenerationStore::with_builtin_registry());
        let mut runtime = ServerRuntime::new(Arc::clone(&store));
        store
            .load(
                Config::from_value(serde_json::json!({
                    "admin": {"listen": format!("unix/{}", socket.display())},
                    "apps": {"http": {"servers": {"srv0": {"listen": ["127.0.0.1:0"]}}}}
                }))
                .expect("configuration decodes"),
            )
            .expect("configuration loads");
        runtime.apply().await.expect("initial apply");
        assert!(socket.exists(), "the admin Unix socket was bound");

        // The timeout branch's cleanup must remove the bound socket.
        runtime.shutdown_latch.remove_owned_socket_paths();
        assert!(
            !socket.exists(),
            "the /stop exit path removes the admin socket the process owns"
        );
    }

    // Unix-domain admin sockets are not supported on Windows (the listener refuses them), so the
    // exit path has no socket file to remove there.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_suffixed_unix_admin_socket_is_removed_by_the_exit_path() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let socket = directory.path().join("admin-suffixed.sock");
        let store = Arc::new(GenerationStore::with_builtin_registry());
        let mut runtime = ServerRuntime::new(Arc::clone(&store));
        store
            .load(
                Config::from_value(serde_json::json!({
                    "admin": {"listen": format!("unix/{}|0600", socket.display())},
                    "apps": {"http": {"servers": {"srv0": {"listen": ["127.0.0.1:0"]}}}}
                }))
                .expect("configuration decodes"),
            )
            .expect("configuration loads");
        runtime.apply().await.expect("initial apply");
        assert!(socket.exists(), "the suffixed admin Unix socket was bound");

        runtime.shutdown_latch.remove_owned_socket_paths();
        assert!(
            !socket.exists(),
            "the /stop exit path removes the actual suffixed admin socket path"
        );
        runtime.stop_all().await;
    }

    /// `stop_all` must NOT force-close the admin endpoint, and MUST force the HTTP listeners
    /// BEFORE it waits for them.
    ///
    /// `POST /stop` is served *on* the admin connection, and its 200 OK is written after the handler
    /// returns. A forced connection is dropped without waiting for in-flight work
    /// (`crates/server/src/listeners.rs`, the `force.changed()` arm drops it outright), so
    /// force-closing admin from `stop_all` races the reply: the client that asked to stop can observe
    /// no response, and the `process::exit` that follows skips async-I/O flushing so it can never be
    /// retried. The HTTP listeners are the opposite case and must still be forced, or idle keep-alive
    /// connections there delay shutdown.
    ///
    /// TWO ASSERTIONS, because the obvious one is not enough. "HTTP is forced when `stop_all`
    /// returns" cannot distinguish the designs: the teardown further down calls `stop_forcibly()` on
    /// every HTTP handle, which forces them too, so both a correct `stop_all` and one that never
    /// forces HTTP early reach that post-condition. Measured: deleting the early force loop left the
    /// post-condition assertion passing. What the early loop actually buys is ORDER -- HTTP is forced
    /// before the bounded drain, not after -- so that is what is asserted here, by holding a
    /// connection open on the HTTP tracker and timing how long `stop_all` takes: forced before the
    /// wait, it returns immediately; forced after, it must wait out the whole bound.
    ///
    /// Both `force` and the tracker are `watch`/`Arc` state on the runtime itself, so this holds for
    /// either transport and does not depend on a stderr notice.
    #[tokio::test]
    async fn stop_all_force_closes_http_listeners_before_draining_but_never_forces_admin() {
        let store = Arc::new(GenerationStore::with_builtin_registry());
        let mut runtime = ServerRuntime::new(Arc::clone(&store));
        store
            .load(
                Config::from_value(serde_json::json!({
                    "admin": {"listen": "127.0.0.1:0"},
                    "apps": {"http": {"servers": {"srv0": {"listen": ["127.0.0.1:0"]}}}}
                }))
                .expect("configuration decodes"),
            )
            .expect("configuration loads");
        runtime.apply().await.expect("initial apply");
        assert!(
            runtime.admin.is_some(),
            "the admin endpoint is running, so stop_all has something to leave un-forced"
        );

        // Observe the senders, and hold one HTTP connection open, before stop_all takes the handles
        // apart. The held guard keeps the drain from completing until the force lands.
        let admin_forces: Vec<_> = runtime
            .admin_handles()
            .map(|handle| handle.force.subscribe())
            .collect();
        let http_forces: Vec<_> = runtime
            .listeners
            .values()
            .map(|handle| handle.force.subscribe())
            .collect();
        assert!(
            !admin_forces.is_empty(),
            "there is an admin listener to check"
        );
        assert!(
            !http_forces.is_empty(),
            "there is an HTTP listener to check"
        );
        // A REAL connection to a bound HTTP listener. A synthetic tracker guard would not do: the
        // force only sends on the listener's watch channel, and it is the connection TASK that drops
        // its guard on seeing it, so a synthetic guard outlives the force and makes the timing
        // assertion below measure nothing but the bound itself.
        let address = runtime
            .listeners
            .values()
            .find_map(|handle| handle.socket_addr)
            .expect("an HTTP listener with a bound TCP address");
        let held =
            std::net::TcpStream::connect(address).expect("open a connection to the listener");
        let http_tracker = runtime
            .listeners
            .values()
            .next()
            .expect("an HTTP listener")
            .tracker();
        // Wait for the listener task to admit the connection before stopping.
        let waited = std::time::Instant::now();
        while http_tracker.active() == 0 && waited.elapsed() < std::time::Duration::from_secs(5) {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            http_tracker.active() > 0,
            "the test needs an admitted HTTP connection for the timing assertion to mean anything"
        );

        let started = std::time::Instant::now();
        runtime.stop_all().await;
        let elapsed = started.elapsed();
        drop(held);

        // ORDER: the drain is bounded at 2s. Force-before-wait returns immediately because the forced
        // connection stops being counted; force-after-wait cannot, because nothing has dropped the
        // held connection yet, so it must sit out the bound.
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "stop_all took {elapsed:?}: the HTTP listeners were forced only after the drain, so an \
             idle keep-alive connection held the shutdown for the whole bound -- the cost the early \
             force exists to prevent"
        );
        for (index, force) in http_forces.iter().enumerate() {
            assert!(
                *force.borrow(),
                "stop_all {index} left an HTTP listener un-forced, so idle keep-alive connections \
                 can delay shutdown"
            );
        }
        for (index, force) in admin_forces.iter().enumerate() {
            assert!(
                !*force.borrow(),
                "stop_all {index} force-closed the admin endpoint, which races the in-flight \
                 POST /stop reply it is itself serving"
            );
        }
    }
}

#[cfg(test)]
mod security_headers_warning_tests {
    use super::security_headers_warnings;
    use caddy_rs_core::Config;

    fn config(handler: serde_json::Value) -> Config {
        Config::from_value(serde_json::json!({
            "admin": {"disabled": true},
            "apps": {"http": {"servers": {"srv0": {
                "listen": ["127.0.0.1:0"],
                "routes": [{"handle": [handler]}]
            }}}}
        }))
        .expect("test config decodes")
    }

    #[test]
    fn compatible_acceptance_decisions_are_reported_with_prefix_and_path() {
        // Acceptance (2), (5): the load path prints the compatible-mode warning for a short HSTS
        // max-age and for an unknown field, located at the JSON path of the handler.
        let config = config(serde_json::json!({
            "handler": "security_headers",
            "frame_options_typo": "DENY",
            "strict_transport_security": {"max_age": 86_400, "include_subdomains": true}
        }));
        let warnings = security_headers_warnings(&config);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings
                .iter()
                .all(|warning| warning.starts_with("caddy-rs: warning: ")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|warning| warning
                .contains("apps.http.servers.srv0.routes[0].handle[0]")
                && warning.contains("`max_age` 86400")
                && warning.contains("below the browser-enforced minimum")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|warning| warning
                .contains("apps.http.servers.srv0.routes[0].handle[0]")
                && warning.contains("frame_options_typo")),
            "{warnings:?}"
        );
    }

    #[test]
    fn valid_security_headers_configuration_has_no_warnings() {
        let config = config(serde_json::json!({
            "handler": "security_headers",
            "strict_transport_security": {"max_age": 31_536_000, "include_subdomains": true}
        }));
        assert_eq!(security_headers_warnings(&config), Vec::<String>::new());
    }
}

#[cfg(test)]
mod forwarded_trust_warning_tests {
    use super::{forwarded_trust_warnings, listen_address_is_exposed};
    use caddy_rs_core::Config;

    fn test_config(server: serde_json::Value) -> Config {
        Config::from_value(serde_json::json!({
            "admin": {"disabled": true},
            "apps": {"http": {"servers": {"srv0": server}}}
        }))
        .expect("test config decodes")
    }

    fn warning_messages(config: &Config) -> Vec<String> {
        forwarded_trust_warnings(config).expect("trusted proxies parse")
    }

    #[test]
    fn permissive_range_warns_with_server_and_configured_spelling() {
        let config = test_config(serde_json::json!({
            "listen": ["127.0.0.1:0"],
            "trusted_proxies": {"source": "static", "ranges": ["10.0.0.0/8", "all"]}
        }));
        let warnings = warning_messages(&config);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("server `srv0`"),
            "warning must name the server: {}",
            warnings[0]
        );
        assert!(
            warnings[0].contains("range `all`"),
            "warning must name the configured range: {}",
            warnings[0]
        );
        assert!(
            warnings[0].contains("T-TLS-087"),
            "warning must carry the tracking id: {}",
            warnings[0]
        );
        assert!(
            warnings[0].contains("acme_server"),
            "warning must say what the trust affects: {}",
            warnings[0]
        );
    }

    #[test]
    fn every_permissive_spelling_warns_and_specific_ranges_do_not() {
        let config = test_config(serde_json::json!({
            "listen": ["127.0.0.1:0"],
            "trusted_proxies": {
                "source": "static",
                "ranges": ["203.0.113.0/24", "0.0.0.0/0", "::/0"]
            }
        }));
        let warnings = warning_messages(&config);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("`0.0.0.0/0`"), "{}", warnings[0]);
        assert!(warnings[1].contains("`::/0`"), "{}", warnings[1]);

        let specific = test_config(serde_json::json!({
            "listen": ["127.0.0.1:0"],
            "trusted_proxies": {"source": "static", "ranges": ["10.0.0.0/8", "private_ranges"]}
        }));
        assert_eq!(
            warning_messages(&specific),
            Vec::<String>::new(),
            "specific and private ranges must not warn"
        );
    }

    #[test]
    fn proxy_protocol_warns_only_on_exposed_listeners() {
        let config = test_config(serde_json::json!({
            "listen": [":443", "127.0.0.1:8443", "localhost:8444", "unix//run/caddy.sock"],
            "listener_wrappers": [{"wrapper": "proxy_protocol"}]
        }));
        let warnings = warning_messages(&config);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("server `srv0`") && warnings[0].contains("`:443`"),
            "warning must name the server and the exposed listener: {}",
            warnings[0]
        );
        assert!(
            warnings[0].contains("proxy_protocol") && warnings[0].contains("T-TLS-087"),
            "warning must name the wrapper and the tracking id: {}",
            warnings[0]
        );

        // A hostname that is not `localhost` may resolve to a public address and is exposed.
        let named = test_config(serde_json::json!({
            "listen": ["acme.example:443"],
            "listener_wrappers": [{"wrapper": "proxy_protocol"}]
        }));
        assert_eq!(
            warning_messages(&named).len(),
            1,
            "{:?}",
            warning_messages(&named)
        );

        // Without the wrapper there is nothing to warn about, even on an exposed listener.
        let no_wrapper = test_config(serde_json::json!({"listen": [":443"]}));
        assert!(warning_messages(&no_wrapper).is_empty());
    }

    #[test]
    fn exposed_listener_classification_is_conservative() {
        assert!(listen_address_is_exposed(":443"));
        assert!(listen_address_is_exposed("0.0.0.0:443"));
        assert!(listen_address_is_exposed("[::]:443"));
        assert!(listen_address_is_exposed("203.0.113.7:443"));
        assert!(listen_address_is_exposed("acme.example:443"));
        assert!(!listen_address_is_exposed("127.0.0.1:443"));
        assert!(!listen_address_is_exposed("[::1]:443"));
        assert!(!listen_address_is_exposed("localhost:443"));
        assert!(!listen_address_is_exposed("unix//run/caddy.sock"));
        assert!(
            !listen_address_is_exposed("not-a-listen-address"),
            "a malformed address must not produce a bogus warning"
        );
    }
}

#[cfg(test)]
mod automatic_identity_warning_tests {
    use caddy_rs_core::{ResolvedIdentity, ServerIdentity};

    use super::automatic_identity_conflict_warning;

    fn custom(value: &str) -> ResolvedIdentity {
        ResolvedIdentity::resolve(
            Some(ServerIdentity::Custom(value.to_string())),
            false,
            false,
        )
    }

    fn servers(pairs: &[(&str, ResolvedIdentity)]) -> Vec<(String, ResolvedIdentity)> {
        pairs
            .iter()
            .map(|(name, identity)| ((*name).to_string(), identity.clone()))
            .collect()
    }

    #[test]
    fn uniform_identities_do_not_warn() {
        let identity = custom("Alpha Server/1");
        let entries = servers(&[("srv0", identity.clone()), ("srv1", identity.clone())]);
        assert_eq!(
            automatic_identity_conflict_warning(&entries, &identity),
            None,
            "identical identities must stay silent"
        );
    }

    #[test]
    fn conflicting_custom_identities_name_the_selected_and_the_other_server() {
        let alpha = custom("Alpha Server/1");
        let beta = custom("Beta Server/2");
        let entries = servers(&[("srv0", alpha.clone()), ("srv1", beta)]);
        let warning = automatic_identity_conflict_warning(&entries, &alpha)
            .expect("conflicting identities must warn");
        // The first server in `apps.http.servers` order wins, and the message names both sides
        // deterministically so the operator can tell which site is affected.
        for expected in ["srv0", "Alpha Server/1", "srv1", "Beta Server/2"] {
            assert!(
                warning.contains(expected),
                "warning must mention {expected:?}: {warning}"
            );
        }
    }

    #[test]
    fn suppressed_header_is_described_explicitly() {
        let suppressed = ResolvedIdentity::resolve(Some(ServerIdentity::None), false, false);
        let beta = custom("Beta Server/2");
        let entries = servers(&[("srv0", suppressed.clone()), ("srv1", beta)]);
        let warning = automatic_identity_conflict_warning(&entries, &suppressed)
            .expect("a suppressed header is a distinct identity");
        assert!(
            warning.contains("no Server header"),
            "warning must spell out the suppressed header: {warning}"
        );
    }

    #[test]
    fn no_automatic_servers_do_not_warn() {
        let entries: Vec<(String, ResolvedIdentity)> = Vec::new();
        assert_eq!(
            automatic_identity_conflict_warning(&entries, &ResolvedIdentity::default()),
            None
        );
    }
}

#[cfg(test)]
mod matcher_deps_tests {
    //! The `radar`/`geoip` global options reach the matcher's runtime handles (DIV-0149,
    //! DIV-0161, T-ROUTE-065). These call the private helpers directly because the selected
    //! provider is not otherwise observable from outside the runtime: the matcher publishes no
    //! client-ASN variable, so an integration test cannot tell a real provider from `NoopGeoIp`
    //! by looking at a response.
    use super::ServerRuntime;
    use caddy_rs_core::Config;
    use caddy_rs_http::GeoIpProvider;

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("http")
            .join("tests")
            .join("fixtures")
            .join(name)
    }

    #[test]
    fn a_configured_geoip_database_becomes_the_provider_radar_resolves_through() {
        let config = Config::from_value(serde_json::json!({
            "geoip": [
                {"provider": "maxmind", "path": fixture("GeoIP2-ISP-Test.mmdb")},
                {"provider": "maxmind", "path": fixture("GeoIP2-Country-Test.mmdb")}
            ],
            "apps": {"http": {"servers": {}}}
        }))
        .expect("configuration decodes");
        let provider = ServerRuntime::geoip_provider(&config).expect("provider selection succeeds");
        // If the option were ignored this would be NoopGeoIp and both would be None.
        let location = provider
            .lookup("89.160.20.112".parse().expect("address"))
            .expect("the configured fixture database resolves this address");
        assert_eq!(location.asn, Some(29518), "ASN from the ISP fixture");
        assert_eq!(
            location.country.as_deref(),
            Some("SE"),
            "country from the country fixture"
        );
    }

    #[test]
    fn the_provider_matcher_deps_hands_on_is_the_one_selected_from_the_option() {
        // Identity, not existence. `deps.geoip.is_some()` is satisfied by `NoopGeoIp` too, so a
        // `matcher_deps` that selected the configured provider and then dropped it on the way to
        // `MatcherDeps::radar` would pass an existence check while making every ASN/country
        // predicate silently false in production — `RadarMatcher` evaluates through
        // `self.geoip.lookup(ip)`, so the provider must survive that seam. This resolves the
        // address through `deps.geoip`, the value the router actually receives.
        let config = Config::from_value(serde_json::json!({
            "radar": {"mode": "on"},
            "geoip": [
                {"provider": "maxmind", "path": fixture("GeoIP2-ISP-Test.mmdb")},
                {"provider": "maxmind", "path": fixture("GeoIP2-Country-Test.mmdb")}
            ],
            "apps": {"http": {"servers": {}}}
        }))
        .expect("configuration decodes");
        let deps = ServerRuntime::matcher_deps(&config).expect("radar deps build");
        let provider = deps.geoip.expect("the radar option supplies a provider");
        let location = provider
            .lookup("89.160.20.112".parse().expect("address"))
            .expect(
                "the provider handed to the matcher must resolve through the configured database",
            );
        assert_eq!(location.asn, Some(29518), "ASN from the ISP fixture");
        assert_eq!(
            location.country.as_deref(),
            Some("SE"),
            "country from the country fixture"
        );
    }

    #[test]
    fn no_geoip_option_means_no_provider_and_no_radar_state() {
        // Nothing configured is the documented default, not a mistake: no radar state, so a
        // `radar` matcher is refused at router build time rather than installed dead.
        let config = Config::from_value(serde_json::json!({
            "apps": {"http": {"servers": {}}}
        }))
        .expect("configuration decodes");
        let deps = ServerRuntime::matcher_deps(&config).expect("no deps is not an error");
        assert!(
            deps.radar.is_none(),
            "no `radar` option means no radar state"
        );
        assert!(deps.geoip.is_none(), "no `geoip` option means no provider");
    }

    #[test]
    fn the_radar_option_is_what_makes_a_radar_matcher_constructible() {
        let config = Config::from_value(serde_json::json!({
            "radar": {"mode": "on"},
            "apps": {"http": {"servers": {}}}
        }))
        .expect("configuration decodes");
        let deps = ServerRuntime::matcher_deps(&config).expect("radar deps build");
        assert!(
            deps.radar.is_some(),
            "the `radar` option supplies the state"
        );
        assert!(
            deps.geoip.is_some(),
            "the radar option also supplies a provider (NoopGeoIp when no database is configured)"
        );
        assert!(
            deps.trust_cdn.is_some(),
            "the trusted-CDN resolver is always supplied"
        );
    }

    #[test]
    fn a_malformed_geoip_entry_is_a_located_error() {
        let config = Config::from_value(serde_json::json!({
            "geoip": [{"provider": "not-a-provider", "path": "/x.mmdb"}],
            "apps": {"http": {"servers": {}}}
        }))
        .expect("configuration decodes");
        let error = ServerRuntime::geoip_provider(&config)
            .err()
            .expect("an unknown provider word is an error");
        let message = format!("{error}");
        assert!(
            message.contains("geoip[0].provider"),
            "the error must name the offending entry: {message}"
        );
    }
}
