//! Unknown-module diagnostics: "did you mean" suggestions and stable error codes (T-CORE-004).
//!
//! Every unknown-module rejection goes through [`caddy_rs_core::ModuleRegistry::unknown_module`], so
//! the suggestion always comes from the registry actually in use (including custom overlays) and
//! can never contradict it. The message keeps Caddy's own shape (`unknown <kind> module \`name\``)
//! and gains a parenthetical hint; the machine-readable code (`module.unknown`) is stable so scripts
//! and editors can match on it instead of on wording.

use serde_json::json;

use caddy_rs_core::{Config, Error, ModuleKind, ModuleRegistry};

fn server_config(handler: &str) -> Config {
    Config::from_value(json!({
        "admin": {"disabled": true},
        "apps": {"http": {"servers": {"srv0": {
            "listen": ["127.0.0.1:0"],
            "routes": [{"handle": [{"handler": handler}]}]
        }}}}
    }))
    .expect("config decodes")
}

fn validate(config: &Config) -> Error {
    caddy_rs_core::validate_config(config, &ModuleRegistry::builtin())
        .expect_err("configuration must be rejected")
}

#[test]
fn close_handler_name_suggests_the_registered_key() {
    let error = validate(&server_config("revers_proxy"));
    let message = error.to_string();
    assert!(
        message.contains("unknown HTTP handler module `revers_proxy`"),
        "message keeps the located unknown-module form: {message}"
    );
    assert!(
        message.contains("(did you mean `reverse_proxy`?)"),
        "a close name must suggest the registered key: {message}"
    );
    assert_eq!(error.code(), "module.unknown");
}

#[test]
fn unrelated_handler_name_has_no_suggestion() {
    let error = validate(&server_config("qqqqqqqqqqqqqqqq"));
    let message = error.to_string();
    assert!(
        !message.contains("did you mean"),
        "an unrelated name must not invent a suggestion: {message}"
    );
    assert_eq!(error.code(), "module.unknown");
}

#[test]
fn qualified_module_id_suggests_the_json_key() {
    // Caddy JSON uses short keys; a fully qualified id is unknown but its last segment is the key.
    let error = validate(&server_config("http.handlers.reverse_proxy"));
    let message = error.to_string();
    assert!(
        message.contains("(did you mean `reverse_proxy`?)"),
        "a qualified id must suggest the short JSON key: {message}"
    );
}

#[test]
fn matcher_key_typo_suggests_the_registered_matcher() {
    let config = Config::from_value(json!({
        "admin": {"disabled": true},
        "apps": {"http": {"servers": {"srv0": {
            "listen": ["127.0.0.1:0"],
            "routes": [{
                "match": [{"path_regepx": [".*"]}],
                "handle": [{"handler": "static_response", "body": "ok"}]
            }]
        }}}}
    }))
    .expect("config decodes");
    let error = validate(&config);
    let message = error.to_string();
    assert!(
        message.contains("unknown HTTP matcher module `path_regepx`"),
        "matcher errors keep their located form: {message}"
    );
    assert!(
        message.contains("(did you mean `path_regexp`?)"),
        "matcher typos must suggest the registered matcher: {message}"
    );
}

#[test]
fn suggestions_come_from_the_registry_in_use() {
    // A custom registry must only suggest names it actually knows: the suggestion algorithm takes
    // its candidates from the registry, not from a built-in table.
    let registry = ModuleRegistry::builtin()
        .overlay([caddy_rs_core::Module::owned(
            "http.handlers.magic_proxy",
            "magic_proxy",
            ModuleKind::HttpHandler,
            "test-only handler",
        )])
        .expect("overlay registers");
    let config = server_config("magic_proxi");
    let error = caddy_rs_core::validate_config(&config, &registry).expect_err("unknown handler");
    let message = error.to_string();
    assert!(
        message.contains("(did you mean `magic_proxy`?)"),
        "the overlay's own module must be suggested: {message}"
    );
}

#[test]
fn machine_readable_codes_are_stable_and_distinct() {
    // The codes are part of the diagnostics contract: tooling matches on them, so they must not
    // drift with message wording. One representative per variant, plus a uniqueness check.
    let invalid = Error::invalid("apps.http", "bad");
    let unknown = ModuleRegistry::builtin().unknown_module(ModuleKind::HttpHandler, "nope", "path");
    let unsupported = Error::unsupported("apps.http.x", "feature", "T-X");
    let not_implemented = Error::NotImplemented {
        feature: "feature",
        tracking_id: "T-X",
    };
    let listen = Error::InvalidListen {
        value: ":bad".into(),
        path: "apps.http.servers.srv0.listen[0]".into(),
        reason: "test".into(),
    };
    let cancelled = Error::LifecycleCancelled {
        generation: 1,
        phase: "cleanup",
    };

    assert_eq!(invalid.code(), "config.invalid");
    assert_eq!(unknown.code(), "module.unknown");
    assert_eq!(unsupported.code(), "config.unsupported");
    assert_eq!(not_implemented.code(), "not_implemented");
    assert_eq!(listen.code(), "listen.invalid");
    assert_eq!(cancelled.code(), "lifecycle.cancelled");

    let codes = [
        invalid.code(),
        unknown.code(),
        unsupported.code(),
        not_implemented.code(),
        listen.code(),
        cancelled.code(),
    ];
    let unique: std::collections::BTreeSet<&str> = codes.into_iter().collect();
    assert_eq!(
        unique.len(),
        codes.len(),
        "codes must be distinct: {codes:?}"
    );
    for code in codes {
        assert!(
            !code.is_empty()
                && code
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '.' || c == '_'),
            "code `{code}` must be a stable lowercase identifier"
        );
    }
}

#[test]
fn experimental_metrics_config_is_accepted_and_unsupported_options_are_loud() {
    // `apps.http.metrics` is Caddy's experimental opt-in for the `caddy_http_*` families. caddy-rs
    // records those metrics unconditionally, so the plain object is representable and must not be
    // rejected as an unknown HTTP-app field (the Caddyfile adapter emits it verbatim).
    fn validate_app(
        app: serde_json::Value,
    ) -> caddy_rs_core::Result<caddy_rs_core::ValidationReport> {
        let config =
            Config::from_value(json!({"admin": {"disabled": true}, "apps": {"http": app}}))
                .expect("config decodes");
        caddy_rs_core::validate_config(&config, &ModuleRegistry::builtin())
    }

    validate_app(json!({"metrics": {}, "servers": {}})).expect("empty metrics object validates");
    validate_app(json!({"metrics": {"observe_catchall_hosts": true}, "servers": {}}))
        .expect("observe_catchall_hosts without per_host is Caddy's no-op");

    // `per_host` and `otlp` need host labelling / OTLP export that caddy-rs does not have: loud,
    // named, tracked instead of silently ignored.
    for field in ["per_host", "otlp"] {
        let error = validate_app(json!({"metrics": {field: true}, "servers": {}}))
            .expect_err("unsupported metrics option must be rejected");
        let message = error.to_string();
        assert!(
            message.contains(field),
            "error must name `{field}`: {message}"
        );
        assert!(
            message.contains("T-ADMIN-031"),
            "error must name the tracking task: {message}"
        );
        assert_eq!(error.code(), "config.unsupported");
    }

    let error = validate_app(json!({"metrics": {"per_hosts": true}, "servers": {}}))
        .expect_err("unknown metrics field must be rejected");
    assert!(
        error
            .to_string()
            .contains("unknown experimental metrics field(s): per_hosts"),
        "{error}"
    );
}

/// Loud rejection for the nine module-parity log encoder filters T-OPS-037 inventoried as
/// genuine gaps (`caddy.logging.encoders.filter.{cookie,delete,hash,ip_mask,multi_regexp,regexp,
/// rename,replace,set_cookie}`). They produce a located `Error::Unsupported` naming the module
/// and the tracking task instead of a generic unknown-module error or a silent approximation.
/// `query` is excluded: the admin access-log mapping has a native equivalent.
#[test]
fn rejects_loud_log_encoder_filters() {
    let unsupported: &[&str] = &[
        "cookie",
        "delete",
        "hash",
        "ip_mask",
        "multi_regexp",
        "regexp",
        "rename",
        "replace",
        "set_cookie",
    ];

    for filter in unsupported {
        let config = Config::from_value(json!({
            "admin": {"disabled": true},
            "logging": {"logs": {"default": {
                "writer": {"output": "stderr"},
                "encoder": {
                    "format": "filter",
                    "wrap": {"format": "json"},
                    "fields": {"request>uri": {"filter": filter}}
                }
            }}}
        }))
        .expect("config decodes");
        let error = validate(&config);
        let message = error.to_string();
        assert!(
            message.contains(filter),
            "error must name filter module `{filter}`: {message}"
        );
        assert!(
            message.contains("T-OPS-037"),
            "error must name the tracking task for filter `{filter}`: {message}"
        );
        assert_eq!(
            error.code(),
            "config.unsupported",
            "code must be config.unsupported for filter `{filter}`"
        );
        assert!(
            message.contains("logging.logs.default.encoder.fields.request>uri.filter"),
            "error must carry the located field path for filter `{filter}`: {message}"
        );
    }
}

/// Loud rejection for `caddy.logging.writers.panic_test`: registered upstream (caddytest
/// integration) but not a caddy-rs module, so config load rejects it by name with a located
/// error instead of a generic unknown-writer error (T-OPS-037).
#[test]
fn rejects_loud_log_writer_panic_test() {
    let config = Config::from_value(json!({
        "admin": {"disabled": true},
        "logging": {"logs": {"default": {
            "writer": {"output": "panic_test"},
            "encoder": {"format": "json"}
        }}}
    }))
    .expect("config decodes");
    let error = validate(&config);
    let message = error.to_string();
    assert!(
        message.contains("panic_test"),
        "error must name the writer module: {message}"
    );
    assert!(
        message.contains("T-OPS-037"),
        "error must name the tracking task: {message}"
    );
    assert_eq!(error.code(), "config.unsupported");
    assert!(
        message.contains("logging.logs.default.writer.output"),
        "error must carry the located writer path: {message}"
    );
}

/// Positive control: a natively-mapped filter (`query`), a non-gap filter name and a registered
/// writer still validate, so the rejection is specific to the nine gap filters and `panic_test`
/// rather than a blanket rejection of the logging section.
#[test]
fn registered_log_writers_and_non_gap_filters_still_validate() {
    let config = Config::from_value(json!({
        "admin": {"disabled": true},
        "logging": {"logs": {"default": {
            "writer": {"output": "stderr"},
            "encoder": {
                "format": "filter",
                "wrap": {"format": "json"},
                "fields": {
                    "request>uri": {"filter": "query", "actions": [{"type": "redact"}]},
                    "request>headers>X-Debug": {"filter": "not-a-filter"}
                }
            }
        }}}
    }))
    .expect("config decodes");
    caddy_rs_core::validate_config(&config, &ModuleRegistry::builtin())
        .expect("query and non-gap filter names must still validate");
}

/// Shared assertion for the admin API loud rejection: a handler key naming an `admin.api.*`
/// module id produces a located `Error::Unsupported` naming the module, carrying the located
/// handler path and the T-OPS-037 inventory task (T-REJECT-ADMIN-API).
fn assert_admin_api_module_rejected(module: &str) {
    let error = validate(&server_config(module));
    let message = error.to_string();
    assert!(
        message.contains(module),
        "error must name the admin API module `{module}`: {message}"
    );
    assert!(
        message.contains("routes[0].handle[0].handler"),
        "error must carry the located handler path for `{module}`: {message}"
    );
    assert!(
        message.contains("T-OPS-037"),
        "error must name the tracking task for `{module}`: {message}"
    );
    assert_eq!(
        error.code(),
        "config.unsupported",
        "code must be config.unsupported for `{module}`"
    );
}

/// The six admin API route modules Caddy discovers via `GetModules("admin.api")` and mounts
/// unconditionally (external/caddy/admin.go). No JSON config ever names them; a handler key
/// carrying one is rejected loudly with the located error and tracking task instead of a generic
/// unknown-module error (T-OPS-037, T-REJECT-ADMIN-API). One test per module.
#[test]
fn rejects_loud_admin_api_load() {
    assert_admin_api_module_rejected("admin.api.load");
}

#[test]
fn rejects_loud_admin_api_metrics() {
    assert_admin_api_module_rejected("admin.api.metrics");
}

#[test]
fn rejects_loud_admin_api_mock() {
    assert_admin_api_module_rejected("admin.api.mock");
}

#[test]
fn rejects_loud_admin_api_mock_provision() {
    assert_admin_api_module_rejected("admin.api.mock_provision");
}

#[test]
fn rejects_loud_admin_api_pki() {
    assert_admin_api_module_rejected("admin.api.pki");
}

#[test]
fn rejects_loud_admin_api_reverse_proxy() {
    assert_admin_api_module_rejected("admin.api.reverse_proxy");
}

/// Positive control: the rejection is specific to the six full `admin.api.*` ids. Implemented
/// handlers (`file_server`, `reverse_proxy`) still validate, and a short key that only collides
/// with an admin API module's name (`metrics`) is still an ordinary unknown-module error rather
/// than an unsupported one.
#[test]
fn implemented_handlers_still_validate_and_short_keys_are_not_over_rejected() {
    let config = Config::from_value(json!({
        "admin": {"disabled": true},
        "apps": {"http": {"servers": {"srv0": {
            "listen": ["127.0.0.1:0"],
            "routes": [
                {"handle": [{"handler": "file_server"}]},
                {"handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": "127.0.0.1:8080"}]}]}
            ]
        }}}}
    }))
    .expect("config decodes");
    caddy_rs_core::validate_config(&config, &ModuleRegistry::builtin())
        .expect("file_server and reverse_proxy must still validate");

    let error = validate(&server_config("metrics"));
    assert_eq!(
        error.code(),
        "module.unknown",
        "the short key `metrics` must stay an unknown-module error: {error}"
    );
    assert!(
        !error.to_string().contains("admin API module"),
        "short key must not trip the admin API rejection: {error}"
    );
}

/// Shared assertion for the ten TLS module loud rejections: a module-name position carrying one
/// of the unimplemented `tls.*` module ids produces a located `Error::Unsupported` naming the
/// canonical module id, carrying the located path and the T-TLS-102 tracking task
/// (T-REJECT-TLS-MODULES).
fn assert_tls_module_rejected(error: Error, path: &str, module: &str) {
    let message = error.to_string();
    assert!(
        message.contains(module),
        "error must name the TLS module `{module}`: {message}"
    );
    assert!(
        message.contains(path),
        "error must carry the located path `{path}` for `{module}`: {message}"
    );
    assert!(
        message.contains("T-TLS-102"),
        "error must name the tracking task for `{module}`: {message}"
    );
    assert_eq!(
        error.code(),
        "config.unsupported",
        "code must be config.unsupported for `{module}`"
    );
}

/// A server whose single connection policy names one handshake matcher, so the matcher key lands
/// in `apps.http.servers.srv0.tls_connection_policies[0].match.<name>`. The matcher value is
/// opaque to the rejection: Caddy decodes it, this build only rejects the key.
fn connection_policy_server_config(matcher: &str) -> Config {
    Config::from_value(json!({
        "admin": {"disabled": true},
        "apps": {"http": {"servers": {"srv0": {
            "listen": ["127.0.0.1:0"],
            "tls_connection_policies": [{"match": {matcher: ["example.com"]}}],
            "routes": [{"handle": [{"handler": "file_server"}]}]
        }}}}
    }))
    .expect("config decodes")
}

/// A TLS automation policy with one issuer module, so the module lands in
/// `apps.tls.automation.policies[0].issuers[0].module`.
fn issuer_policy_config(issuer: &str) -> Config {
    Config::from_value(json!({
        "admin": {"disabled": true},
        "apps": {"tls": {"automation": {"policies": [{
            "subjects": ["example.com"],
            "issuers": [{"module": issuer}]
        }]}}}
    }))
    .expect("config decodes")
}

/// A TLS automation policy with one get-certificate manager, so the manager lands in
/// `apps.tls.automation.policies[0].get_certificate[0].via`.
fn manager_policy_config(via: &str) -> Config {
    Config::from_value(json!({
        "admin": {"disabled": true},
        "apps": {"tls": {"automation": {"policies": [{
            "subjects": ["example.com"],
            "get_certificate": [{"via": via}]
        }]}}}
    }))
    .expect("config decodes")
}

/// A TLS app with one session ticket key source, so the provider lands in
/// `apps.tls.session_tickets.key_source.provider`.
fn session_ticket_config(provider: &str) -> Config {
    Config::from_value(json!({
        "admin": {"disabled": true},
        "apps": {"tls": {"session_tickets": {"key_source": {"provider": provider}}}}
    }))
    .expect("config decodes")
}

/// A TLS app with ECH publishers, so the publisher lands in
/// `apps.tls.encrypted_client_hello.publishers.<name>`.
fn ech_config(publisher: &str) -> Config {
    Config::from_value(json!({
        "admin": {"disabled": true},
        "apps": {"tls": {"encrypted_client_hello": {"publishers": {publisher: {}}}}}
    }))
    .expect("config decodes")
}

/// The five handshake matchers Caddy registers in the `tls.handshake_match` namespace
/// (external/caddy/modules/caddytls/matchers.go). Four are gap modules and a connection policy
/// naming one is rejected loudly with the located policy path and tracking task instead of being
/// accepted silently by the opaque policy model (T-TLS-102, T-REJECT-TLS-MODULES); one test per
/// module. The fifth, `sni`, is implemented as a builtin by the TLS runtime's connection-policy
/// parser, so it is tolerated at this position instead (its own test below).
#[test]
fn rejects_loud_handshake_match_local_ip() {
    let error = validate(&connection_policy_server_config("local_ip"));
    assert_tls_module_rejected(
        error,
        "tls_connection_policies[0].match.local_ip",
        "tls.handshake_match.local_ip",
    );
}

#[test]
fn rejects_loud_handshake_match_not() {
    // `not` nests further matcher sets, but it is itself a gap module and Caddy's loader fails
    // at the `not` key before reading the nested sets, so the key-level rejection subsumes it.
    let error = validate(&connection_policy_server_config("not"));
    assert_tls_module_rejected(
        error,
        "tls_connection_policies[0].match.not",
        "tls.handshake_match.not",
    );
}

#[test]
fn rejects_loud_handshake_match_remote_ip() {
    let error = validate(&connection_policy_server_config("remote_ip"));
    assert_tls_module_rejected(
        error,
        "tls_connection_policies[0].match.remote_ip",
        "tls.handshake_match.remote_ip",
    );
}

#[test]
fn rejects_loud_handshake_match_sni_regexp() {
    let error = validate(&connection_policy_server_config("sni_regexp"));
    assert_tls_module_rejected(
        error,
        "tls_connection_policies[0].match.sni_regexp",
        "tls.handshake_match.sni_regexp",
    );
}

/// The fifth handshake matcher, `sni`, is the exception to the rejection: the TLS runtime parses
/// `match.sni` as a builtin for per-connection certificate selection
/// (`crates/tls/src/tls_server.rs`, `parse_connection_policy`, which accepts only `match.sni` and
/// rejects every other key), and the Caddyfile adapter emits it for every hostname site, so a
/// connection policy naming the short `sni` key must still validate rather than be rejected as a
/// gap module. The fully qualified id is a different story — the runtime only ever accepts the
/// short form — and is asserted rejected in `rejects_loud_fully_qualified_module_ids_too`.
#[test]
fn tolerates_builtin_sni_matcher() {
    let config = connection_policy_server_config("sni");
    caddy_rs_core::validate_config(&config, &ModuleRegistry::builtin())
        .expect("the builtin `match.sni` field must still validate");
}

/// The two get-certificate managers Caddy registers in the `tls.get_certificate` namespace
/// (external/caddy/modules/caddytls/automation.go). A policy naming one is rejected loudly with
/// the located manager path and tracking task (T-TLS-102, T-REJECT-TLS-MODULES).
#[test]
fn rejects_loud_get_certificate_http() {
    let error = validate(&manager_policy_config("http"));
    assert_tls_module_rejected(error, "get_certificate[0].via", "tls.get_certificate.http");
}

#[test]
fn rejects_loud_get_certificate_tailscale() {
    let error = validate(&manager_policy_config("tailscale"));
    assert_tls_module_rejected(
        error,
        "get_certificate[0].via",
        "tls.get_certificate.tailscale",
    );
}

/// The ZeroSH issuer Caddy registers in the `tls.issuance` namespace. A policy naming it is
/// rejected loudly instead of demoting to a generic unknown-module error at the registry lookup
/// (T-TLS-102, T-REJECT-TLS-MODULES).
#[test]
fn rejects_loud_issuance_zerossl() {
    let error = validate(&issuer_policy_config("zerossl"));
    assert_tls_module_rejected(error, "issuers[0].module", "tls.issuance.zerossl");
}

/// The distributed STEK provider Caddy registers in the `tls.stek` namespace. A session ticket
/// configuration naming it is rejected loudly instead of demoting to a generic unknown-module
/// error at the registry lookup (T-TLS-102, T-REJECT-TLS-MODULES).
#[test]
fn rejects_loud_stek_distributed() {
    let error = validate(&session_ticket_config("distributed"));
    assert_tls_module_rejected(
        error,
        "session_tickets.key_source.provider",
        "tls.stek.distributed",
    );
}

/// The ECH DNS publisher Caddy registers in the `tls.ech.publishers` namespace
/// (external/caddy/modules/caddytls/ech.go). It is the only upstream module in that namespace,
/// so a publisher key is rejected loudly (T-TLS-102, T-REJECT-TLS-MODULES).
#[test]
fn rejects_loud_ech_publisher_dns() {
    let error = validate(&ech_config("dns"));
    assert_tls_module_rejected(
        error,
        "encrypted_client_hello.publishers.dns",
        "tls.ech.publishers.dns",
    );
}

/// Caddy's JSON names these modules by short keys only (its loaders namespace every position at
/// decode time), but a config copied from the module inventory can carry the fully qualified id.
/// Both forms must fire loudly, in every namespace — one assertion per namespace.
#[test]
fn rejects_loud_fully_qualified_module_ids_too() {
    assert_tls_module_rejected(
        validate(&connection_policy_server_config("tls.handshake_match.sni")),
        "tls_connection_policies[0].match.tls.handshake_match.sni",
        "tls.handshake_match.sni",
    );
    assert_tls_module_rejected(
        validate(&manager_policy_config("tls.get_certificate.http")),
        "get_certificate[0].via",
        "tls.get_certificate.http",
    );
    assert_tls_module_rejected(
        validate(&issuer_policy_config("tls.issuance.zerossl")),
        "issuers[0].module",
        "tls.issuance.zerossl",
    );
    assert_tls_module_rejected(
        validate(&session_ticket_config("tls.stek.distributed")),
        "session_tickets.key_source.provider",
        "tls.stek.distributed",
    );
    assert_tls_module_rejected(
        validate(&ech_config("tls.ech.publishers.dns")),
        "encrypted_client_hello.publishers.tls.ech.publishers.dns",
        "tls.ech.publishers.dns",
    );
}

/// Positive control: the rejections are namespace-scoped and specific to the ten gap modules.
/// Implemented positions still validate — `standard` as STEK provider, `acme` as issuer, a
/// non-gap `via` manager, ECH without a `publishers` key, and connection policies whose `match`
/// names no gap module — and a short key that only collides with a gap module's name in another
/// namespace is not over-rejected.
#[test]
fn implemented_tls_positions_still_validate_and_namespaces_do_not_leak() {
    let config = Config::from_value(json!({
        "admin": {"disabled": true},
        "apps": {
            "http": {"servers": {"srv0": {
                "listen": ["127.0.0.1:0"],
                "tls_connection_policies": [{
                    "match": {"not_a_gap_matcher": ["example.com"]}
                }],
                "routes": [{"handle": [{"handler": "file_server"}]}]
            }}},
            "tls": {
                "session_tickets": {"key_source": {"provider": "standard"}},
                "encrypted_client_hello": {"config": "opaque"},
                "automation": {"policies": [{
                    "subjects": ["example.com"],
                    "issuers": [{"module": "acme"}],
                    "get_certificate": [{"via": "custom"}]
                }]}
            }
        }
    }))
    .expect("config decodes");
    caddy_rs_core::validate_config(&config, &ModuleRegistry::builtin())
        .expect("implemented TLS positions must still validate");

    // `dns` is only an ECH publisher key: as a session ticket provider it stays an ordinary
    // unknown-module error rather than tripping the ECH publisher rejection.
    let error = validate(&session_ticket_config("dns"));
    assert_eq!(
        error.code(),
        "module.unknown",
        "the short key `dns` must stay an unknown-module error outside its namespace: {error}"
    );
    assert!(
        !error.to_string().contains("ECH publisher module"),
        "ECH publisher rejection must not leak into the STEK position: {error}"
    );
}

/// Shared assertion for the three auth module loud rejections: a module-name position carrying one
/// of the unimplemented `http.authentication.*` module ids produces a located
/// `Error::Unsupported` naming the canonical module id, carrying the located path and the
/// T-HTTP-167 tracking task (T-REJECT-AUTH-MODULES).
fn assert_auth_module_rejected(error: Error, path: &str, module: &str) {
    let message = error.to_string();
    assert!(
        message.contains(module),
        "error must name the auth module `{module}`: {message}"
    );
    assert!(
        message.contains(path),
        "error must carry the located path `{path}` for `{module}`: {message}"
    );
    assert!(
        message.contains("T-HTTP-167"),
        "error must name the tracking task for `{module}`: {message}"
    );
    assert_eq!(
        error.code(),
        "config.unsupported",
        "code must be config.unsupported for `{module}`"
    );
}

/// An `authentication` handler whose single provider is keyed by `provider`, so the key lands in
/// `apps.http.servers.srv0.routes[0].handle[0].providers.<provider>`. The provider value is
/// opaque to the rejection: Caddy decodes it, this build only rejects the key.
fn auth_provider_server_config(provider: &str) -> Config {
    Config::from_value(json!({
        "admin": {"disabled": true},
        "apps": {"http": {"servers": {"srv0": {
            "listen": ["127.0.0.1:0"],
            "routes": [{"handle": [{
                "handler": "authentication",
                "providers": {provider: {"realm": "restricted"}}
            }]}]
        }}}}
    }))
    .expect("config decodes")
}

/// An `authentication` handler whose `http_basic` provider names `algorithm` as its hash module,
/// so the name lands in `apps.http.servers.srv0.routes[0].handle[0].providers.http_basic.hash.algorithm`.
fn auth_hash_server_config(algorithm: &str) -> Config {
    Config::from_value(json!({
        "admin": {"disabled": true},
        "apps": {"http": {"servers": {"srv0": {
            "listen": ["127.0.0.1:0"],
            "routes": [{"handle": [{
                "handler": "authentication",
                "providers": {"http_basic": {"hash": {"algorithm": algorithm}}}
            }]}]
        }}}}
    }))
    .expect("config decodes")
}

/// The HTTP Basic provider Caddy registers in the `http.authentication.providers` namespace
/// (external/caddy/modules/caddyhttp/caddyauth/basicauth.go). The runtime handler implements the
/// short `http_basic` key natively (`crates/http/src/auth.rs`, `BasicAuthHandler::from_json`),
/// so the short key is a tolerated position (the `sni` judgement call); the fully qualified id
/// fails Caddy's own decode (`loadModuleMap` namespaces the key) and must be rejected loudly
/// instead (T-HTTP-167, T-REJECT-AUTH-MODULES).
#[test]
fn rejects_loud_provider_http_basic() {
    let error = validate(&auth_provider_server_config(
        "http.authentication.providers.http_basic",
    ));
    assert_auth_module_rejected(
        error,
        "routes[0].handle[0].providers.http.authentication.providers.http_basic",
        "http.authentication.providers.http_basic",
    );
}

/// The bcrypt password hash Caddy registers in the `http.authentication.hashes` namespace
/// (external/caddy/modules/caddyhttp/caddyauth/bcrypt.go). As with the provider, the runtime
/// implements the short `bcrypt` algorithm natively, so the fully qualified id — which fails
/// Caddy's own decode (`loadModuleInline` namespaces the `inline_key` value) — must be rejected
/// loudly (T-HTTP-167, T-REJECT-AUTH-MODULES).
#[test]
fn rejects_loud_hash_bcrypt() {
    let error = validate(&auth_hash_server_config(
        "http.authentication.hashes.bcrypt",
    ));
    assert_auth_module_rejected(
        error,
        "routes[0].handle[0].providers.http_basic.hash.algorithm",
        "http.authentication.hashes.bcrypt",
    );
}

/// The argon2id password hash Caddy registers in the `http.authentication.hashes` namespace
/// (external/caddy/modules/caddyhttp/caddyauth/argon2id.go), rejected like `bcrypt` above
/// (T-HTTP-167, T-REJECT-AUTH-MODULES).
#[test]
fn rejects_loud_hash_argon2id() {
    let error = validate(&auth_hash_server_config(
        "http.authentication.hashes.argon2id",
    ));
    assert_auth_module_rejected(
        error,
        "routes[0].handle[0].providers.http_basic.hash.algorithm",
        "http.authentication.hashes.argon2id",
    );
}

/// The three short keys are the exception to the rejection: the runtime handler implements all
/// three as natives — `providers.http_basic` is the provider key `BasicAuthHandler::from_json`
/// accepts, and `hash.algorithm` `bcrypt`/`argon2id` are the algorithms `parse_algorithm`
/// verifies natively with the `bcrypt`/`argon2` crates — so an `authentication` handler naming
/// them must still validate rather than be rejected as a gap module, matching how the runtime
/// only ever accepts the short form.
#[test]
fn tolerates_implemented_auth_positions() {
    for config in [
        // Provider key with no `hash`: Caddy's default algorithm is bcrypt.
        auth_provider_server_config("http_basic"),
        auth_hash_server_config("bcrypt"),
        auth_hash_server_config("argon2id"),
    ] {
        caddy_rs_core::validate_config(&config, &ModuleRegistry::builtin())
            .expect("the implemented auth positions must still validate");
    }
}

/// Positive control: the rejections are namespace-scoped and specific to the fully qualified
/// ids. The canonical adapter/fixture shape (`crates/config/tests/fixtures/local/basic_auth.json`
/// — the `authentication` handler with `providers.http_basic`, accounts, `hash_cache` and a
/// realm) still validates with both implemented hash algorithms, and the module names do not
/// leak across namespaces or positions: the fully qualified provider id as a handler name stays
/// an unknown-module error rather than tripping the provider rejection, and the short hash key
/// `bcrypt` as a provider key is not over-rejected (only the fully qualified id names a gap).
#[test]
fn implemented_auth_positions_still_validate_and_namespaces_do_not_leak() {
    for algorithm in ["bcrypt", "argon2id"] {
        let config = Config::from_value(json!({
            "admin": {"disabled": true},
            "apps": {"http": {"servers": {"srv0": {
                "listen": ["127.0.0.1:0"],
                "routes": [{"handle": [{
                    "handler": "authentication",
                    "providers": {"http_basic": {
                        "accounts": [{"username": "alice", "password": "hash"}],
                        "hash": {"algorithm": algorithm},
                        "hash_cache": {},
                        "realm": "restricted"
                    }}
                }]}]
            }}}}
        }))
        .expect("config decodes");
        caddy_rs_core::validate_config(&config, &ModuleRegistry::builtin())
            .expect("the canonical auth handler shape must still validate");
    }

    // The fully qualified provider id as a handler name is an unknown handler module, not an
    // auth provider reference: it stays a `module.unknown` error.
    let error = validate(&server_config("http.authentication.providers.http_basic"));
    assert_eq!(
        error.code(),
        "module.unknown",
        "the fully qualified provider id as a handler name must stay an unknown-module error: {error}"
    );
    assert!(
        !error.to_string().contains("authentication provider module"),
        "provider rejection must not leak into the handler-name position: {error}"
    );

    // `bcrypt` is only a hash module short key: as a provider key it is an ordinary provider
    // key this build's validation leaves to the runtime, not an over-rejection.
    caddy_rs_core::validate_config(
        &auth_provider_server_config("bcrypt"),
        &ModuleRegistry::builtin(),
    )
    .expect("the short hash key as a provider key must not trip the provider rejection");
}

// ---- T-REJECT-REMAINING-MODULES: the remaining gap modules ----

/// Shared assertion for the remaining-module loud rejections (T-REJECT-REMAINING-MODULES): a
/// module-name position carrying one of the unimplemented module ids produces a located
/// `Error::Unsupported` naming the canonical module id, carrying the located path, the tracking
/// task, and the `config.unsupported` code.
fn assert_remaining_module_rejected(error: Error, path: &str, module: &str, task: &str) {
    let message = error.to_string();
    assert!(
        message.contains(module),
        "error must name the module `{module}`: {message}"
    );
    assert!(
        message.contains(path),
        "error must carry the located path `{path}` for `{module}`: {message}"
    );
    assert!(
        message.contains(task),
        "error must name the tracking task `{task}` for `{module}`: {message}"
    );
    assert_eq!(
        error.code(),
        "config.unsupported",
        "code must be config.unsupported for `{module}`"
    );
}

/// A server with one trusted_proxies value, so the ip source lands in
/// `apps.http.servers.srv0.trusted_proxies`. `source` is inserted verbatim (string or object) so
/// both the adapter shape and the upstream inline-module shape can be exercised.
fn trusted_proxies_server_config(source: serde_json::Value) -> Config {
    Config::from_value(json!({
        "admin": {"disabled": true},
        "apps": {"http": {"servers": {"srv0": {
            "listen": ["127.0.0.1:0"],
            "trusted_proxies": {"source": source},
            "routes": [{"handle": [{"handler": "file_server"}]}]
        }}}}
    }))
    .expect("config decodes")
}

/// A file_server handler with one precompressed module-map key, so the precompressed module lands
/// in `apps.http.servers.srv0.routes[0].handle[0].precompressed.<name>`.
fn file_server_precompressed_config(name: &str) -> Config {
    Config::from_value(json!({
        "admin": {"disabled": true},
        "apps": {"http": {"servers": {"srv0": {
            "listen": ["127.0.0.1:0"],
            "routes": [{"handle": [{"handler": "file_server", "precompressed": {name: {}}}]}]
        }}}}
    }))
    .expect("config decodes")
}

/// A TLS app with a default DNS provider, so the provider lands in `apps.tls.dns.name`.
fn tls_dns_config(provider: &str) -> Config {
    Config::from_value(json!({
        "admin": {"disabled": true},
        "apps": {
            "http": {"servers": {"srv0": {
                "listen": ["127.0.0.1:0"],
                "routes": [{"handle": [{"handler": "file_server"}]}]
            }}},
            "tls": {"dns": {"name": provider}}
        }
    }))
    .expect("config decodes")
}

/// A TLS app whose automation policy issuer names a DNS challenge provider, so the provider lands
/// in `apps.tls.automation.policies[0].issuers[0].challenges.dns.provider` (the
/// `validate_dns_provider` position; shape mirrors the `rejects_unknown_dns_provider_in_issuer_
/// challenges` unit test in validate.rs).
fn issuer_dns_provider_config(provider: &str) -> Config {
    Config::from_value(json!({
        "admin": {"disabled": true},
        "apps": {
            "http": {"servers": {"srv0": {
                "listen": ["127.0.0.1:0"],
                "routes": [{"handle": [{"handler": "file_server"}]}]
            }}},
            "tls": {"automation": {"policies": [{
                "issuers": [{"module": "acme", "challenges": {"dns": {"provider": provider}}}]
            }]}}
        }
    }))
    .expect("config decodes")
}

/// A config with an admin config-loader `load` value, so the loader lands in `admin.load`.
fn admin_load_config(loader: serde_json::Value) -> Config {
    Config::from_value(json!({
        "admin": {"disabled": true, "load": loader},
        "apps": {"http": {"servers": {"srv0": {
            "listen": ["127.0.0.1:0"],
            "routes": [{"handle": [{"handler": "file_server"}]}]
        }}}}
    }))
    .expect("config decodes")
}

/// A config with top-level storage naming one module, so the storage module lands in
/// `storage.module`.
fn storage_config(module: &str) -> Config {
    Config::from_value(json!({
        "admin": {"disabled": true},
        "storage": {"module": module},
        "apps": {"http": {"servers": {"srv0": {
            "listen": ["127.0.0.1:0"],
            "routes": [{"handle": [{"handler": "file_server"}]}]
        }}}}
    }))
    .expect("config decodes")
}

/// A config with an extra apps key naming one app module, so the app lands in `apps.<name>`.
fn apps_extra_config(app: &str) -> Config {
    Config::from_value(json!({
        "admin": {"disabled": true},
        "apps": {
            app: {"filesystems": []},
            "http": {"servers": {"srv0": {
                "listen": ["127.0.0.1:0"],
                "routes": [{"handle": [{"handler": "file_server"}]}]
            }}}
        }
    }))
    .expect("config decodes")
}

#[test]
fn rejects_loud_ip_source_static() {
    // Fully qualified string form: the short key `static` is an implemented runtime position
    // (`crates/proxy/src/trusted_proxies.rs` consumes it natively), so only the fq id rejects.
    let error = validate(&trusted_proxies_server_config(json!(
        "http.ip_sources.static"
    )));
    assert_remaining_module_rejected(
        error,
        "trusted_proxies.source",
        "http.ip_sources.static",
        "T-HTTP-167",
    );
    // Upstream inline-module object shape with a fully qualified module id.
    let error = validate(&trusted_proxies_server_config(
        json!({"module": "http.ip_sources.static"}),
    ));
    assert_remaining_module_rejected(
        error,
        "trusted_proxies.source",
        "http.ip_sources.static",
        "T-HTTP-167",
    );
}

#[test]
fn rejects_loud_precompressed_modules() {
    for name in [
        "http.precompressed.br",
        "http.precompressed.gzip",
        "http.precompressed.zstd",
    ] {
        let error = validate(&file_server_precompressed_config(name));
        assert_remaining_module_rejected(
            error,
            &format!("precompressed.{name}"),
            name,
            "T-HTTP-167",
        );
    }
}

#[test]
fn rejects_loud_dns_provider_mock() {
    // TLS app default position.
    for name in ["mock", "dns.providers.mock"] {
        let error = validate(&tls_dns_config(name));
        assert_remaining_module_rejected(
            error,
            "apps.tls.dns.name",
            "dns.providers.mock",
            "T-TLS-102",
        );
    }
    // Issuer-challenge position (validate_dns_provider).
    for name in ["mock", "dns.providers.mock"] {
        let error = validate(&issuer_dns_provider_config(name));
        assert_remaining_module_rejected(
            error,
            "policies[0].issuers[0].challenges.dns.provider",
            "dns.providers.mock",
            "T-TLS-102",
        );
    }
}

#[test]
fn rejects_loud_storage_test_blocking() {
    for name in ["test_blocking", "caddy.storage.test_blocking"] {
        let error = validate(&storage_config(name));
        assert_remaining_module_rejected(
            error,
            "storage.module",
            "caddy.storage.test_blocking",
            "T-CORE-034",
        );
    }
}

#[test]
fn rejects_loud_config_loader_http() {
    // String module field.
    let error = validate(&admin_load_config(json!({"module": "http"})));
    assert_remaining_module_rejected(
        error,
        "admin.load.module",
        "caddy.config_loaders.http",
        "T-CORE-034",
    );
    // Fully qualified form.
    let error = validate(&admin_load_config(
        json!({"module": "caddy.config_loaders.http"}),
    ));
    assert_remaining_module_rejected(
        error,
        "admin.load.module",
        "caddy.config_loaders.http",
        "T-CORE-034",
    );
}

#[test]
fn rejects_loud_filesystems_app() {
    let error = validate(&apps_extra_config("caddy.filesystems"));
    assert_remaining_module_rejected(
        error,
        "apps.caddy.filesystems",
        "caddy.filesystems",
        "T-CORE-034",
    );
}

/// Positive control: the new rejections are specific. Implemented positions still validate —
/// the three short precompressed keys (runtime natives), `cloudflare` as DNS provider,
/// `file_system` as storage module, trusted_proxies sources naming no gap module (including the
/// runtime-consumed short `static` in both shapes), and an unknown apps key that is not
/// `caddy.filesystems` (generic error, not config.unsupported).
#[test]
fn implemented_remaining_positions_still_validate_and_namespaces_do_not_leak() {
    // Short precompressed keys are natives.
    let config = Config::from_value(json!({
        "admin": {"disabled": true},
        "apps": {"http": {"servers": {"srv0": {
            "listen": ["127.0.0.1:0"],
            "routes": [{"handle": [{"handler": "file_server",
                "precompressed": {"gzip": {}, "br": {}, "zstd": {}}}]}]
        }}}}
    }))
    .expect("config decodes");
    caddy_rs_core::validate_config(&config, &ModuleRegistry::builtin())
        .expect("short precompressed keys must still validate");

    // Cloudflare DNS provider is the registry native.
    let config = Config::from_value(json!({
        "admin": {"disabled": true},
        "apps": {
            "http": {"servers": {"srv0": {
                "listen": ["127.0.0.1:0"],
                "routes": [{"handle": [{"handler": "file_server"}]}]
            }}},
            "tls": {"dns": {"name": "cloudflare"}}
        }
    }))
    .expect("config decodes");
    caddy_rs_core::validate_config(&config, &ModuleRegistry::builtin())
        .expect("cloudflare DNS provider must still validate");

    // file_system storage is the registry native.
    let config = Config::from_value(json!({
        "admin": {"disabled": true},
        "storage": {"module": "file_system"},
        "apps": {"http": {"servers": {"srv0": {
            "listen": ["127.0.0.1:0"],
            "routes": [{"handle": [{"handler": "file_server"}]}]
        }}}}
    }))
    .expect("config decodes");
    caddy_rs_core::validate_config(&config, &ModuleRegistry::builtin())
        .expect("file_system storage must still validate");

    // A trusted_proxies source naming no gap module stays silent (no registry kind to reject
    // it), including the runtime-consumed short `static` in both the adapter string shape and
    // the upstream inline-module object shape.
    for source in [
        json!("not_a_gap_source"),
        json!("static"),
        json!({"module": "static"}),
    ] {
        let config = trusted_proxies_server_config(source);
        caddy_rs_core::validate_config(&config, &ModuleRegistry::builtin())
            .expect("non-gap trusted_proxies source must still validate");
    }

    // An unknown apps key that is not caddy.filesystems keeps the generic error.
    let error = validate(&apps_extra_config("some.other.app"));
    assert_eq!(
        error.code(),
        "config.invalid",
        "a non-filesystems unknown app must stay a generic error: {error}"
    );
    assert!(
        !error.to_string().contains("filesystems app module"),
        "filesystems rejection must not leak into other app keys: {error}"
    );
}
