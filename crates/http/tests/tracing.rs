//! T-COMPAT-080 — tracing/OTel parity for the `http.handlers.tracing` module.
//!
//! Oracle: Caddy v2.11.9 `modules/caddyhttp/tracing`:
//!   * `module_test.go`          — Caddyfile unmarshal, ServeHTTP propagation, JSON config,
//!                                 OTel span attributes with placeholder expansion
//!   * `tracer_test.go`          — `newOpenTelemetryWrapper` (propagators)
//!   * `tracerprovider_test.go`  — `tracerProvider` lifecycle (counter, cleanup, buildOpts
//!                                 only-on-create, buildOpts error propagation)
//!
//! Impl surface today (grep of `crates/http/src` finds no tracing module; the surface lives in
//! sibling crates):
//!   * `caddy_rs_admin::tracing_config` (T-ADMIN-022) — `TracingConfig::from_json` parses and
//!     locates-errors the `http.handlers.tracing` JSON object (`handler`, `span`,
//!     `span_attributes`), defaulting an empty span to Caddy's `defaultSpanName` = `"handler"`.
//!   * `caddy_rs_config::adapter` — the Caddyfile `tracing` directive is classified in
//!     `RECOGNISED_UNIMPLEMENTED_DIRECTIVES`, so a site block using it is `config.unsupported`
//!     (recognised construct) while a name unknown to Caddy too is `config.invalid`
//!     (`unrecognized directive: <name>`).
//!
//! `crates/http` has no tracing handler module, no OpenTelemetry tracer provider, no W3C
//! `traceparent`/`tracestate` injection, and no request-time span-attribute placeholder
//! expansion. Runnable tests below assert what the impl supports; each upstream test fn whose
//! surface is missing is mirrored by an `#[ignore]`-marked port that records the oracle's
//! expected values and the gap, rather than inventing impl.
//!
//! Upstream fn -> Rust test mapping:
//!   * TestTracing_JSON_Configuration                        -> tracing_json_configuration
//!   * TestTracing_UnmarshalCaddyfile                         -> #[ignore] (+ directive-class test)
//!   * TestTracing_UnmarshalCaddyfile_Error                   -> #[ignore]
//!   * TestTracing_ServeHTTP_Propagation_Without_Initial_Headers -> #[ignore]
//!   * TestTracing_ServeHTTP_Propagation_With_Initial_Headers    -> #[ignore]
//!   * TestTracing_ServeHTTP_Next_Error                       -> #[ignore]
//!   * TestTracing_OpenTelemetry_Span_Attributes              -> #[ignore] (+ config-layer test)
//!   * TestOpenTelemetryWrapper_newOpenTelemetryWrapper       -> #[ignore]
//!   * Test_tracersProvider_getTracerProvider                 -> #[ignore]
//!   * Test_tracersProvider_cleanupTracerProvider             -> #[ignore]
//!   * Test_tracersProvider_buildOptsOnlyOnCreate             -> #[ignore]
//!   * Test_tracersProvider_buildOptsError                    -> #[ignore]

use caddy_rs_admin::{TracingConfig, DEFAULT_TRACING_SPAN_NAME, TRACING_HANDLER_CONFIG_PATH};
use caddy_rs_config::adapt;
use serde_json::json;

// ---------------------------------------------------------------------------
// Runnable: TestTracing_JSON_Configuration (module_test.go:246)
// ---------------------------------------------------------------------------

/// Upstream marshals a `Tracing{SpanName, SpanAttributes}` to JSON and unmarshals it back,
/// asserting the round trip preserves `span` and every attribute. caddy-rs has no serde
/// `Serialize` on `TracingConfig` (divergence: the config layer is parse-only, the JSON shape is
/// produced by the Caddyfile adapter / admin API), so the port asserts the parse half: the JSON
/// shape Caddy writes for the same module decodes to the same `TracingConfig`.
#[test]
fn tracing_json_configuration() {
    let config = TracingConfig::from_json(&json!({
        "handler": "tracing",
        "span": "test-span",
        "span_attributes": {
            "service.name": "test-service",
            "service.version": "1.0.0",
            "env": "test",
        },
    }))
    .expect("the JSON shape TestTracing_JSON_Configuration round-trips must parse");

    assert_eq!(config.span, "test-span");
    assert_eq!(config.span_attributes.len(), 3);
    assert_eq!(
        config
            .span_attributes
            .get("service.name")
            .map(String::as_str),
        Some("test-service")
    );
    assert_eq!(
        config
            .span_attributes
            .get("service.version")
            .map(String::as_str),
        Some("1.0.0")
    );
    assert_eq!(
        config.span_attributes.get("env").map(String::as_str),
        Some("test")
    );
}

// ---------------------------------------------------------------------------
// Runnable: defaultSpanName + handler discriminator (module.go Provision / tracer.go)
// ---------------------------------------------------------------------------

/// Caddy defaults an empty/absent `span` to `"handler"` (`defaultSpanName` in `tracing/tracer.go`);
/// the handler discriminator must be the string `tracing`. Mirrors the "Empty config" and
/// "Only span name in the config" unmarshal cases at the JSON layer.
#[test]
fn tracing_json_defaults_and_handler_discriminator() {
    assert_eq!(DEFAULT_TRACING_SPAN_NAME, "handler");
    assert_eq!(TRACING_HANDLER_CONFIG_PATH, "http.handlers.tracing");

    // Absent span -> default.
    let config = TracingConfig::from_json(&json!({"handler": "tracing"})).unwrap();
    assert_eq!(config.span, "handler");
    assert!(config.span_attributes.is_empty());

    // Empty span -> default.
    let config = TracingConfig::from_json(&json!({"handler": "tracing", "span": ""})).unwrap();
    assert_eq!(config.span, DEFAULT_TRACING_SPAN_NAME);

    // JSON null decodes into the zero-value string without error (Go semantics).
    let config = TracingConfig::from_json(&json!({"handler": "tracing", "span": null})).unwrap();
    assert_eq!(config.span, DEFAULT_TRACING_SPAN_NAME);

    // Default() matches the all-defaults JSON form.
    assert_eq!(TracingConfig::default(), config);

    // Explicit span wins.
    let config =
        TracingConfig::from_json(&json!({"handler": "tracing", "span": "my-span"})).unwrap();
    assert_eq!(config.span, "my-span");
}

// ---------------------------------------------------------------------------
// Runnable: strict decoding, JSON-layer analogue of TestTracing_UnmarshalCaddyfile_Error
// ---------------------------------------------------------------------------

/// Caddy's module decoder is strict about unknown fields; caddy-rs mirrors that with located
/// errors. Upstream's "Unknown parameter" (`foo bar` in the Caddyfile) is the JSON-layer
/// `sample_rate` case here.
#[test]
fn tracing_json_strict_unknown_field_and_type_errors() {
    // Unknown field.
    let error = TracingConfig::from_json(&json!({"handler": "tracing", "sample_rate": 0.5}))
        .expect_err("unknown field must fail");
    assert_eq!(error.path(), "http.handlers.tracing.sample_rate");
    assert!(
        error
            .message()
            .contains("unknown tracing field `sample_rate`"),
        "{error}"
    );

    // Wrong handler discriminator.
    let error = TracingConfig::from_json(&json!({"handler": "metrics"}))
        .expect_err("wrong handler name must fail");
    assert_eq!(error.path(), "http.handlers.tracing.handler");
    assert!(
        error
            .message()
            .contains("expected the string `tracing`, got `metrics`"),
        "{error}"
    );

    // Non-string span.
    let error = TracingConfig::from_json(&json!({"handler": "tracing", "span": 42}))
        .expect_err("non-string span must fail");
    assert_eq!(error.path(), "http.handlers.tracing.span");
    assert!(error.message().contains("expected a string"), "{error}");

    // span_attributes not an object.
    let error = TracingConfig::from_json(&json!({"handler": "tracing", "span_attributes": "x"}))
        .expect_err("non-object span_attributes must fail");
    assert_eq!(error.path(), "http.handlers.tracing.span_attributes");

    // Non-string attribute value (upstream: "Span attributes missing value" / "too many
    // arguments" are the Caddyfile spellings of this strictness).
    let error = TracingConfig::from_json(&json!({
        "handler": "tracing",
        "span_attributes": {"key": 1},
    }))
    .expect_err("non-string attribute value must fail");
    assert_eq!(error.path(), "http.handlers.tracing.span_attributes.key");

    // Non-object root.
    let error = TracingConfig::from_json(&json!("tracing")).expect_err("non-object root must fail");
    assert!(
        error.message().contains("expected a JSON object"),
        "{error}"
    );

    // Explicit base path is honoured (from_json_at).
    let error = TracingConfig::from_json_at(&json!({"handler": "tracing", "span": 1}), "a.b")
        .expect_err("must fail at the explicit path");
    assert_eq!(error.path(), "a.b.span");
}

// ---------------------------------------------------------------------------
// Runnable: Caddyfile `tracing` directive classification (adapter)
// ---------------------------------------------------------------------------

/// The Caddyfile half of `TestTracing_UnmarshalCaddyfile` that exists today: the `tracing`
/// directive is a recognised Caddy construct that this build does not implement, so every
/// spelling of the block (full config, span only, empty, attributes only) fails loudly as
/// `config.unsupported` naming `tracing` — while a name unknown to Caddy too must be
/// `config.invalid` with Caddy's `unrecognized directive: <name>` wording.
#[test]
fn caddyfile_tracing_directive_is_recognised_but_unsupported() {
    let full = ":8080 {\n\ttracing {\n\t\tspan my-span\n\t\tspan_attributes {\n\t\t\tattr1 value1\n\t\t\tattr2 value2\n\t\t}\n\t}\n\trespond / ok\n}\n";
    let error = adapt(full).expect_err("tracing block must fail loudly");
    let message = error.to_string();
    assert_eq!(error.code(), "config.unsupported", "{message}");
    assert!(message.contains("tracing"), "{message}");

    let span_only = ":8080 {\n\ttracing {\n\t\tspan my-span\n\t}\n\trespond / ok\n}\n";
    let error = adapt(span_only).expect_err("span-only tracing block must fail loudly");
    assert_eq!(error.code(), "config.unsupported", "{error}");

    let empty = ":8080 {\n\ttracing {\n\t}\n\trespond / ok\n}\n";
    let error = adapt(empty).expect_err("empty tracing block must fail loudly");
    assert_eq!(error.code(), "config.unsupported", "{error}");

    // Contrast: not in Caddy's directive registry either -> config.invalid.
    let unknown = ":8080 {\n\ttracings {\n\t}\n\trespond / ok\n}\n";
    let error = adapt(unknown).expect_err("unknown directive must fail");
    let message = error.to_string();
    assert_eq!(error.code(), "config.invalid", "{message}");
    assert!(
        message.contains("unrecognized directive: tracings"),
        "{message}"
    );
}

// ---------------------------------------------------------------------------
// Runnable: span-attribute placeholder values at the config layer
// ---------------------------------------------------------------------------

/// `TestTracing_OpenTelemetry_Span_Attributes` (module_test.go:286) sets placeholder-bearing
/// attribute values and expects the request-time replacer to expand them into the recorded span.
/// caddy-rs has no request-time expansion yet, but the config layer must preserve the raw
/// placeholder text verbatim (it is what the future handler expands).
#[test]
fn tracing_span_attributes_placeholders_preserved_verbatim() {
    let config = TracingConfig::from_json(&json!({
        "handler": "tracing",
        "span": "test-span",
        "span_attributes": {
            "static": "test-service",
            "request-placeholder": "{http.request.method}",
            "response-placeholder": "{http.response.header.X-Some-Header}",
            "mixed": "prefix-{http.request.method}-{http.response.header.X-Some-Header}",
        },
    }))
    .unwrap();

    assert_eq!(
        config.span_attributes.get("static").map(String::as_str),
        Some("test-service")
    );
    assert_eq!(
        config
            .span_attributes
            .get("request-placeholder")
            .map(String::as_str),
        Some("{http.request.method}")
    );
    assert_eq!(
        config
            .span_attributes
            .get("response-placeholder")
            .map(String::as_str),
        Some("{http.response.header.X-Some-Header}")
    );
    assert_eq!(
        config.span_attributes.get("mixed").map(String::as_str),
        Some("prefix-{http.request.method}-{http.response.header.X-Some-Header}")
    );
}

// ---------------------------------------------------------------------------
// Ignored ports: upstream behaviours whose impl surface does not exist yet
// ---------------------------------------------------------------------------

/// Oracle `TestTracing_UnmarshalCaddyfile` (module_test.go:20). Four cases, all wantErr=false:
///   * "Full config":            `tracing { span my-span; span_attributes { attr1 value1; attr2 value2 } }`
///                               -> SpanName "my-span", SpanAttributes {attr1: value1, attr2: value2}
///   * "Only span name":         SpanName "my-span", no attributes
///   * "Empty config":           zero-value Tracing
///   * "Only span attributes":   SpanAttributes {service.name: my-service, service.version: 1.0.0}
/// Gap: `crates/http` has no tracing handler module with `UnmarshalCaddyfile`/Caddyfile dispenser
/// support; the directive is classified `config.unsupported` by the adapter (asserted in
/// `caddyfile_tracing_directive_is_recognised_but_unsupported` above) and the JSON half is
/// asserted by the runnable tests above.
#[test]
#[ignore = "gap: no Caddyfile `tracing` directive implementation in crates/http (T-ADMIN-022 hook)"]
fn tracing_unmarshal_caddyfile() {
    todo!("port TestTracing_UnmarshalCaddyfile: needs a tracing handler module with UnmarshalCaddyfile");
}

/// Oracle `TestTracing_UnmarshalCaddyfile_Error` (module_test.go:105). Four cases, all wantErr=true:
///   * "Unknown parameter":              `tracing { foo bar }`
///   * "Missed argument":                `tracing { span }` (span with no value)
///   * "Span attributes missing value":  `tracing { span_attributes { key } }`
///   * "Span attributes too many arguments": `tracing { span_attributes { key value extra } }`
/// Gap: same as `tracing_unmarshal_caddyfile`; the JSON-layer strictness analogue is asserted by
/// `tracing_json_strict_unknown_field_and_type_errors` above.
#[test]
#[ignore = "gap: no Caddyfile `tracing` directive implementation in crates/http (T-ADMIN-022 hook)"]
fn tracing_unmarshal_caddyfile_error() {
    todo!("port TestTracing_UnmarshalCaddyfile_Error: needs a tracing handler module with UnmarshalCaddyfile");
}

/// Oracle `TestTracing_ServeHTTP_Propagation_Without_Initial_Headers` (module_test.go:158).
/// Tracing{SpanName: "mySpan"}, provisioned; a GET with no incoming `traceparent` header; the
/// next handler must observe a `Traceparent` request header that is non-empty and NOT the all-
/// zero W3C form `00-00000000000000000000000000000000-0000000000000000...` (a fresh trace is
/// started and propagated downstream). ServeHTTP must return no error.
/// Gap: no tracing handler module / no W3C traceparent injection into the request path.
#[test]
#[ignore = "gap: no tracing handler module; no traceparent propagation in crates/http"]
fn tracing_servehttp_propagation_without_initial_headers() {
    todo!("port TestTracing_ServeHTTP_Propagation_Without_Initial_Headers");
}

/// Oracle `TestTracing_ServeHTTP_Propagation_With_Initial_Headers` (module_test.go:188).
/// Incoming request carries `traceparent: 00-11111111111111111111111111111111-1111111111111111-01`;
/// the next handler must observe a `Traceparent` header preserving the incoming trace-id prefix
/// `00-11111111111111111111111111111111` (remote context is extracted, not replaced).
/// Gap: same as above.
#[test]
#[ignore = "gap: no tracing handler module; no traceparent propagation in crates/http"]
fn tracing_servehttp_propagation_with_initial_headers() {
    todo!("port TestTracing_ServeHTTP_Propagation_With_Initial_Headers");
}

/// Oracle `TestTracing_ServeHTTP_Next_Error` (module_test.go:219). The next handler returns
/// `errors.New("test error")`; ServeHTTP must return that same error (`errors.Is`).
/// Gap: no tracing handler module to wrap the next handler.
#[test]
#[ignore = "gap: no tracing handler module in crates/http"]
fn tracing_servehttp_next_error() {
    todo!("port TestTracing_ServeHTTP_Next_Error");
}

/// Oracle `TestTracing_OpenTelemetry_Span_Attributes` (module_test.go:286). With an in-memory
/// `tracetest.SpanRecorder` provider installed as the global tracer provider, a request through
/// the tracing handler must record a span named `test-span` whose attributes are the configured
/// values AFTER placeholder expansion:
///   static: test-service, request-placeholder: POST,
///   response-placeholder: some-value, mixed: prefix-POST-some-value.
/// Gap: no OTel tracer provider and no request-time replacer expansion of span attributes.
/// The config layer preserving the raw placeholders is asserted by
/// `tracing_span_attributes_placeholders_preserved_verbatim` above.
#[test]
#[ignore = "gap: no OpenTelemetry tracer provider / span recorder; no attribute placeholder expansion"]
fn tracing_otel_span_attributes() {
    todo!("port TestTracing_OpenTelemetry_Span_Attributes");
}

/// Oracle `TestOpenTelemetryWrapper_newOpenTelemetryWrapper` (tracer_test.go:10).
/// `newOpenTelemetryWrapper(ctx, "", nil)` must succeed and produce a non-nil `propagators`
/// (the composite textmap propagator, e.g. tracecontext+baggage).
/// Gap: no `openTelemetryWrapper` type in caddy-rs.
#[test]
#[ignore = "gap: no openTelemetryWrapper (propagator construction) in caddy-rs"]
fn otel_wrapper_new_propagators() {
    todo!("port TestOpenTelemetryWrapper_newOpenTelemetryWrapper");
}

/// Oracle `Test_tracersProvider_getTracerProvider` (tracerprovider_test.go:15). Two calls to
/// `getTracerProvider(noOpts)` on a zero `tracerProvider{}` must leave a non-nil provider and
/// `tracerProvidersCounter == 2` (counter increments per call; provider is created once).
/// Gap: no `tracerProvider` refcounted lifecycle type in caddy-rs.
#[test]
#[ignore = "gap: no tracerProvider lifecycle type in caddy-rs"]
fn tracer_provider_get_tracer_provider() {
    todo!("port Test_tracersProvider_getTracerProvider");
}

/// Oracle `Test_tracersProvider_cleanupTracerProvider` (tracerprovider_test.go:30). After two
/// `getTracerProvider` calls, `cleanupTracerProvider(zap.NewNop())` must return no error, keep
/// the provider non-nil, and decrement the counter to 1.
/// Gap: same as above.
#[test]
#[ignore = "gap: no tracerProvider lifecycle type in caddy-rs"]
fn tracer_provider_cleanup_tracer_provider() {
    todo!("port Test_tracersProvider_cleanupTracerProvider");
}

/// Oracle `Test_tracersProvider_buildOptsOnlyOnCreate` (tracerprovider_test.go:55). The `build`
/// closure must be invoked exactly once across six `getTracerProvider` calls (options are built
/// only when the provider is actually created — guards against a BatchSpanProcessor goroutine
/// leak per config reload), with the counter reaching 6.
/// Gap: same as above.
#[test]
#[ignore = "gap: no tracerProvider lifecycle type in caddy-rs"]
fn tracer_provider_build_opts_only_on_create() {
    todo!("port Test_tracersProvider_buildOptsOnlyOnCreate");
}

/// Oracle `Test_tracersProvider_buildOptsError` (tracerprovider_test.go:82). A `build` closure
/// returning an error must propagate it (`errors.Is`), leaving `tracerProvider` nil and the
/// counter at 0 (a failed build does not create a provider nor bump the counter).
/// Gap: same as above.
#[test]
#[ignore = "gap: no tracerProvider lifecycle type in caddy-rs"]
fn tracer_provider_build_opts_error() {
    todo!("port Test_tracersProvider_buildOptsError");
}
