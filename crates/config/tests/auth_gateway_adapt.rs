//! Caddyfile `auth_gateway` directive adaptation (T-AUTHGW-013).
//!
//! `auth_gateway { ... }` is a caddy-rs extension directive (no stock Caddyfile counterpart) that
//! adapts to the flat `http.handlers.auth_gateway` handler JSON consumed by
//! `AuthGatewayHandler::from_json_with_stock_compat`: every option is a subdirective of the block
//! and maps 1:1 onto a handler key. Unset options are omitted and the handler applies its
//! defaults.

use caddy_rs_config::adapt;
use serde_json::{json, Value};

/// Collect every handler object with `"handler": "auth_gateway"` in document order.
fn collect_handlers(value: &Value, handlers: &mut Vec<Value>) {
    match value {
        Value::Object(object) => {
            if object.get("handler").and_then(Value::as_str) == Some("auth_gateway") {
                handlers.push(Value::Object(object.clone()));
            }
            for child in object.values() {
                collect_handlers(child, handlers);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_handlers(item, handlers);
            }
        }
        _ => {}
    }
}

/// The single `auth_gateway` handler emitted for `caddyfile`.
fn adapted_handler(caddyfile: &str) -> Value {
    let adapted = adapt(caddyfile).unwrap_or_else(|error| panic!("{caddyfile}\n{error}"));
    let mut handlers = Vec::new();
    collect_handlers(&adapted.config, &mut handlers);
    assert_eq!(
        handlers.len(),
        1,
        "expected exactly one auth_gateway handler in {}",
        adapted.config
    );
    handlers.pop().expect("one handler")
}

/// Adapt a site block containing exactly one `auth_gateway` directive.
fn adapt_directive(directive: &str) -> Value {
    adapted_handler(&format!("example.com {{\n\t{directive}\n}}\n"))
}

/// Adapt a site block and return the raw adaptation error message.
fn adapt_error(directive: &str) -> String {
    let error = adapt(&format!("example.com {{\n\t{directive}\n}}\n"))
        .err()
        .unwrap_or_else(|| panic!("expected an error for:\n{directive}"));
    error.to_string()
}

#[test]
fn every_option_adapts_to_the_flat_handler_json() {
    let handler = adapt_directive(
        "auth_gateway {\n\
         \t\tauthorize_uri /gw/login\n\
         \t\top_prefix /.gw/\n\
         \t\tinject_jwt\n\
         \t\trequire_group staff admin\n\
         \t\trequire_acr 2\n\
         \t\trequire_amr passkey totp\n\
         \t\tmax_age 15m\n\
         \t\tallow_break_glass\n\
         \t}",
    );
    assert_eq!(
        handler,
        json!({
            "handler": "auth_gateway",
            "authorize_uri": "/gw/login",
            "op_prefix": "/.gw/",
            "inject_jwt": true,
            "require_group": ["staff", "admin"],
            "require_acr": 2,
            "require_amr": ["passkey", "totp"],
            "max_age": "15m",
            "allow_break_glass": true,
        }),
        "every option must adapt to the documented flat JSON, not an approximation"
    );
}

#[test]
fn empty_block_emits_only_the_handler_key() {
    // Unset options are omitted; `from_json_with_stock_compat` applies the defaults.
    let handler = adapt_directive("auth_gateway {}");
    assert_eq!(handler, json!({"handler": "auth_gateway"}));
}

#[test]
fn repeatable_options_accumulate_across_subdirectives() {
    let handler = adapt_directive(
        "auth_gateway {\n\
         \t\trequire_group staff\n\
         \t\trequire_group admin ops\n\
         \t\trequire_amr passkey\n\
         \t\trequire_amr totp\n\
         \t}",
    );
    assert_eq!(
        handler,
        json!({
            "handler": "auth_gateway",
            "require_group": ["staff", "admin", "ops"],
            "require_amr": ["passkey", "totp"],
        })
    );
}

#[test]
fn directive_takes_no_arguments() {
    // A bare (non-matcher-shaped) argument reaches the handler, which rejects it. A `/path`-shaped
    // argument is consumed by the adapter's generic matcher extraction before `build_handlers`,
    // scoping the gate like every other directive's leading matcher.
    let message = adapt_error("auth_gateway somewhere");
    assert!(
        message.contains("`auth_gateway` takes no arguments"),
        "{message}"
    );
    assert!(message.contains("Caddyfile line "), "{message}");
}

#[test]
fn unknown_option_is_a_located_error() {
    let message = adapt_error("auth_gateway {\n\t\tnope true\n\t}");
    assert!(
        message.contains("unknown `auth_gateway` option `nope`"),
        "{message}"
    );
    assert!(message.contains("Caddyfile line "), "{message}");
}

#[test]
fn flag_options_take_no_arguments() {
    let message = adapt_error("auth_gateway {\n\t\tinject_jwt yes\n\t}");
    assert!(
        message.contains("`auth_gateway` option `inject_jwt` is a flag and takes no arguments"),
        "{message}"
    );
    assert!(message.contains("Caddyfile line "), "{message}");
}

#[test]
fn require_acr_must_be_a_non_negative_integer() {
    let message = adapt_error("auth_gateway {\n\t\trequire_acr two\n\t}");
    assert!(message.contains("`require_acr`"), "{message}");
    assert!(message.contains("`two`"), "{message}");
    assert!(message.contains("Caddyfile line "), "{message}");
}

#[test]
fn scalar_options_require_exactly_one_argument() {
    let message = adapt_error("auth_gateway {\n\t\tmax_age 5m 10m\n\t}");
    assert!(
        message.contains("`auth_gateway` option `max_age` requires exactly one argument"),
        "{message}"
    );
}

#[test]
fn re_declared_scalar_option_is_rejected() {
    let message = adapt_error("auth_gateway {\n\t\top_prefix /a/\n\t\top_prefix /b/\n\t}");
    assert!(message.contains("cannot re-declare op_prefix"), "{message}");
}

#[test]
fn empty_op_prefix_is_a_located_error() {
    // T-AUTHGW-OPPREFIX-VALIDATE: the empty-prefix case was end-to-end reachable through the
    // Caddyfile adapter — `op_prefix ""` adapted cleanly and the http-side `starts_with`
    // reserved every path, silently disabling enforcement.
    let message = adapt_error("auth_gateway {\n\t\top_prefix \"\"\n\t}");
    assert!(
        message.contains("auth_gateway option `op_prefix` must not be empty"),
        "{message}"
    );
    assert!(message.contains("Caddyfile line "), "{message}");
}

#[test]
fn non_boundary_op_prefix_is_a_located_error() {
    // `/gw` without a trailing slash would also reserve the colliding site path `/gwoffice`.
    let message = adapt_error("auth_gateway {\n\t\top_prefix /gw\n\t}");
    assert!(
        message.contains("auth_gateway option `op_prefix` must end with `/`"),
        "{message}"
    );
    assert!(message.contains("/gwoffice"), "{message}");
    assert!(message.contains("Caddyfile line "), "{message}");
}

#[test]
fn relative_op_prefix_is_a_located_error() {
    let message = adapt_error("auth_gateway {\n\t\top_prefix gw\n\t}");
    assert!(
        message.contains("auth_gateway option `op_prefix` must start with `/`"),
        "{message}"
    );
    assert!(message.contains("Caddyfile line "), "{message}");
}

#[test]
fn repeated_option_requires_at_least_one_argument() {
    let message = adapt_error("auth_gateway {\n\t\trequire_group\n\t}");
    assert!(
        message.contains("`auth_gateway` option `require_group` requires at least one argument"),
        "{message}"
    );
}
