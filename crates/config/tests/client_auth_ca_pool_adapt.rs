//! Adapter tests for the `tls { client_auth { ... } }` Caddyfile options added by
//! T-IMPL-TLS-CA-POOLS C4: all eight `trust_pool` providers, the nested `combined` sources,
//! the `http` provider's `tls` block, and the `verifier leaf`/`verifier dummy` subdirectives.
//!
//! Style mirrors `upstream_adapt.rs`: adapt a Caddyfile, compare the emitted JSON exactly, and
//! pin every loud error path with a located-error substring.

use caddy_rs_config::adapt;
use serde_json::{json, Value};

/// Adapt `localhost { tls { client_auth { <options> } } }` and return the `client_authentication`
/// object the connection policy carries.
fn client_auth(options: &str) -> Value {
    let caddyfile =
        format!("localhost {{\n\ttls {{\n\t\tclient_auth {{\n\t\t\t{options}\n\t\t}}\n\t}}\n}}\n");
    let adapted = adapt(&caddyfile).unwrap_or_else(|error| panic!("adapt: {error}"));
    let policy = &adapted.config["apps"]["http"]["servers"]["srv0"]["tls_connection_policies"][0];
    policy
        .get("client_authentication")
        .cloned()
        .unwrap_or_else(|| panic!("no client_authentication in {}", adapted.config))
}

/// Adapt and expect failure; return the error string for substring assertions.
fn client_auth_error(options: &str) -> String {
    let caddyfile =
        format!("localhost {{\n\ttls {{\n\t\tclient_auth {{\n\t\t\t{options}\n\t\t}}\n\t}}\n}}\n");
    adapt(&caddyfile).expect_err("must fail loudly").to_string()
}

// ---- the eight trust_pool providers ---------------------------------------------------------

#[test]
fn trust_pool_inline_emits_trust_der_array() {
    let ca = client_auth("trust_pool inline {\n\t\t\ttrust_der AAAA\n\t\t\ttrust_der BBBB\n\t\t}")
        .get("ca")
        .cloned()
        .expect("ca pool");
    assert_eq!(
        ca,
        json!({"provider": "inline", "trusted_ca_certs": ["AAAA", "BBBB"]})
    );
}

#[test]
fn trust_pool_file_merges_line_args_and_pem_file_entries() {
    let ca = client_auth("trust_pool file a.pem {\n\t\t\tpem_file b.pem c.pem\n\t\t}")
        .get("ca")
        .cloned()
        .expect("ca pool");
    assert_eq!(
        ca,
        json!({"provider": "file", "pem_files": ["a.pem", "b.pem", "c.pem"]})
    );
}

#[test]
fn trust_pool_pki_root_and_intermediate_collect_authorities() {
    for (provider, _) in [("pki_root", ()), ("pki_intermediate", ())] {
        let ca = client_auth(&format!(
            "trust_pool {provider} auth1 {{\n\t\t\tauthority auth2\n\t\t}}"
        ))
        .get("ca")
        .cloned()
        .expect("ca pool");
        assert_eq!(
            ca,
            json!({"provider": provider, "authority": ["auth1", "auth2"]}),
            "{provider} provider JSON"
        );
    }
}

#[test]
fn trust_pool_storage_emits_module_object_and_keys() {
    let ca = client_auth(
        "trust_pool storage {\n\t\t\tstorage file_system {\n\t\t\t\troot /data/caddy\n\t\t\t}\n\t\t\tkeys ca1.pem\n\t\t\tkeys ca2.pem\n\t\t}",
    )
    .get("ca")
    .cloned()
    .expect("ca pool");
    assert_eq!(
        ca,
        json!({
            "provider": "storage",
            "storage": {"module": "file_system", "root": "/data/caddy"},
            "pem_keys": ["ca1.pem", "ca2.pem"],
        })
    );
}

#[test]
fn trust_pool_http_emits_endpoints_and_tls_block() {
    // `endpoints` accepts line arguments and block entries; the `tls` block mirrors the oracle
    // HTTPCertPool TLSConfig (ca recurses into the provider table, durations marshal as ns).
    let ca = client_auth(
        "trust_pool http url1 {\n\t\t\tendpoints url2\n\t\t\ttls {\n\t\t\t\tserver_name ca.example\n\t\t\t\tinsecure_skip_verify\n\t\t\t\thandshake_timeout 5s\n\t\t\t\trenegotiation once\n\t\t\t\tca inline {\n\t\t\t\t\ttrust_der AAAA\n\t\t\t\t}\n\t\t\t}\n\t\t}",
    )
    .get("ca")
    .cloned()
    .expect("ca pool");
    assert_eq!(
        ca,
        json!({
            "provider": "http",
            "endpoints": ["url1", "url2"],
            "tls": {
                "server_name": "ca.example",
                "insecure_skip_verify": true,
                "handshake_timeout": 5_000_000_000i64,
                "renegotiation": "once",
                "ca": {"provider": "inline", "trusted_ca_certs": ["AAAA"]},
            },
        })
    );
}

#[test]
fn trust_pool_system_takes_no_configuration() {
    let ca = client_auth("trust_pool system")
        .get("ca")
        .cloned()
        .expect("ca pool");
    assert_eq!(ca, json!({"provider": "system"}));
}

#[test]
fn trust_pool_combined_recurses_into_sources() {
    let ca = client_auth(
        "trust_pool combined {\n\t\t\tsource inline {\n\t\t\t\ttrust_der AAAA\n\t\t\t}\n\t\t\tsource system\n\t\t\tsource file b.pem\n\t\t}",
    )
    .get("ca")
    .cloned()
    .expect("ca pool");
    assert_eq!(
        ca,
        json!({
            "provider": "combined",
            "sources": [
                {"provider": "inline", "trusted_ca_certs": ["AAAA"]},
                {"provider": "system"},
                {"provider": "file", "pem_files": ["b.pem"]},
            ],
        })
    );
}

#[test]
fn trust_pool_nested_combined_source_recurses_loudly() {
    // A bad option inside a nested `source` names the nested provider, not the outer one.
    let error = client_auth_error(
        "trust_pool combined {\n\t\t\tsource file a.pem {\n\t\t\t\ttrust_der AAAA\n\t\t\t}\n\t\t}",
    );
    assert!(
        error.contains("unknown option `trust_der` for `trust_pool file`"),
        "{error}"
    );
}

// ---- verifier subdirectives ------------------------------------------------------------------

#[test]
fn verifier_leaf_block_form_emits_all_four_loaders() {
    let verifiers = client_auth(
        "verifier leaf {\n\t\t\tpem CERT1 CERT2\n\t\t\tfile a.pem\n\t\t\tfolder /certs\n\t\t\tstorage certs/leaf.pem\n\t\t}",
    )
    .get("verifiers")
    .cloned()
    .expect("verifiers");
    assert_eq!(
        verifiers,
        json!([{
            "verifier": "leaf",
            "leaf_certs_loaders": [
                {"loader": "pem", "certificates": ["CERT1", "CERT2"]},
                {"loader": "file", "files": ["a.pem"]},
                {"loader": "folder", "folders": ["/certs"]},
                {"loader": "storage", "certificates": ["certs/leaf.pem"]},
            ],
        }])
    );
}

#[test]
fn verifier_leaf_one_liner_form_emits_a_single_loader() {
    let verifiers = client_auth("verifier leaf pem CERT1 CERT2")
        .get("verifiers")
        .cloned()
        .expect("verifiers");
    assert_eq!(
        verifiers,
        json!([{
            "verifier": "leaf",
            "leaf_certs_loaders": [{"loader": "pem", "certificates": ["CERT1", "CERT2"]}],
        }])
    );
}

#[test]
fn verifier_dummy_emits_without_configuration_and_accumulates() {
    let verifiers = client_auth("verifier dummy\n\t\t\tverifier leaf folder /certs")
        .get("verifiers")
        .cloned()
        .expect("verifiers");
    assert_eq!(
        verifiers,
        json!([
            {"verifier": "dummy"},
            {"verifier": "leaf", "leaf_certs_loaders": [{"loader": "folder", "folders": ["/certs"]}]},
        ])
    );
}

// ---- mutual exclusion and duplicates ----------------------------------------------------------

#[test]
fn trust_pool_and_deprecated_ca_fields_are_exclusive() {
    // trust_pool first, then the deprecated field.
    let error = client_auth_error("trust_pool system\n\t\t\ttrusted_ca_cert AAAA");
    assert!(
        error.contains("cannot specify both 'trust_pool' and 'trusted_ca_cert'"),
        "{error}"
    );
    // Deprecated field first, then trust_pool.
    let error = client_auth_error("trusted_ca_cert AAAA\n\t\t\ttrust_pool system");
    assert!(
        error.contains("cannot specify both 'trust_pool' and 'trusted_ca_cert'"),
        "{error}"
    );
    let error = client_auth_error("trust_pool system\n\t\t\ttrusted_ca_cert_file ca.pem");
    assert!(
        error.contains("cannot specify both 'trust_pool' and 'trusted_ca_cert'"),
        "{error}"
    );
}

#[test]
fn duplicate_trust_pool_is_located() {
    let error = client_auth_error("trust_pool system\n\t\t\ttrust_pool system");
    assert!(error.contains("duplicate `trust_pool`"), "{error}");
}

#[test]
fn legacy_ca_fields_still_adapt_without_a_trust_pool() {
    let object = client_auth("trusted_ca_cert AAAA\n\t\t\ttrusted_leaf_cert CCCC");
    assert_eq!(
        object.get("ca"),
        Some(&json!({"provider": "inline", "trusted_ca_certs": ["AAAA"]}))
    );
    assert_eq!(object.get("trusted_leaf_certs"), Some(&json!(["CCCC"])));
    assert!(object.get("verifiers").is_none());
}

// ---- loud error paths -------------------------------------------------------------------------

#[test]
fn trust_pool_provider_option_errors_are_located() {
    for (options, expected) in [
        (
            "trust_pool bogus",
            "unknown client-auth trust pool provider `bogus`",
        ),
        (
            "trust_pool inline AAAA { }",
            "`trust_pool inline` does not accept arguments after the provider name",
        ),
        (
            "trust_pool inline {\n\t\t\t}",
            "`trust_pool inline` requires at least one `trust_der`",
        ),
        (
            "trust_pool inline {\n\t\t\tpem_file a.pem\n\t\t}",
            "unknown option `pem_file` for `trust_pool inline`",
        ),
        (
            "trust_pool inline {\n\t\t\ttrust_der AAAA BBBB\n\t\t}",
            "`trust_der` requires exactly one base64 DER value",
        ),
        (
            "trust_pool file",
            "`trust_pool file` requires at least one `pem_file`",
        ),
        (
            "trust_pool file {\n\t\t\tpem_file\n\t\t}",
            "`pem_file` requires at least one path",
        ),
        (
            "trust_pool pki_root",
            "`trust_pool pki_root` requires at least one `authority`",
        ),
        (
            "trust_pool pki_intermediate {\n\t\t\tauthority\n\t\t}",
            "`authority` requires at least one authority id",
        ),
        (
            "trust_pool storage {\n\t\t\tstorage a file_system {\n\t\t\t\troot /x\n\t\t\t}\n\t\t}",
            "`storage` requires exactly one storage module name",
        ),
        (
            "trust_pool storage {\n\t\t\tstorage a {\n\t\t\t\troot /x\n\t\t\t}\n\t\t\tstorage b {\n\t\t\t\troot /y\n\t\t\t}\n\t\t}",
            "storage module already set",
        ),
        (
            "trust_pool storage {\n\t\t\tkeys\n\t\t}",
            "`keys` requires at least one storage key path",
        ),
        (
            "trust_pool storage {\n\t\t\tbogus x\n\t\t}",
            "unknown option `bogus` for `trust_pool storage`",
        ),
        (
            "trust_pool http {\n\t\t\tendpoints\n\t\t}",
            "`endpoints` requires at least one URL",
        ),
        (
            "trust_pool http {\n\t\t\ttls {\n\t\t\t\tserver_name a\n\t\t\t}\n\t\t\ttls {\n\t\t\t}\n\t\t}",
            "tls block already defined",
        ),
        (
            "trust_pool http {\n\t\t\ttls x {\n\t\t\t}\n\t\t}",
            "`tls` does not accept arguments after the directive name",
        ),
        (
            "trust_pool http {\n\t\t\ttls {\n\t\t\t\tbogus x\n\t\t\t}\n\t\t}",
            "unknown option `bogus` for the `http` trust pool `tls` block",
        ),
        (
            "trust_pool http {\n\t\t\ttls {\n\t\t\t\trenegotiation bogus\n\t\t\t}\n\t\t}",
            "unrecognized renegotiation level: bogus",
        ),
        (
            "trust_pool http {\n\t\t\ttls {\n\t\t\t\thandshake_timeout bogus\n\t\t\t}\n\t\t}",
            "bad timeout value 'bogus'",
        ),
        (
            "trust_pool http {\n\t\t\ttls {\n\t\t\t\tca\n\t\t\t}\n\t\t}",
            "`ca` requires a provider module",
        ),
        (
            "trust_pool system {\n\t\t\tbogus x\n\t\t}",
            "system trust pool does not support any configuration",
        ),
        (
            "trust_pool system extra",
            "`trust_pool system` does not support any configuration",
        ),
        (
            "trust_pool combined extra { }",
            "`trust_pool combined` does not accept arguments after the provider name",
        ),
        (
            "trust_pool combined {\n\t\t\t}",
            "`trust_pool combined` requires at least one `source`",
        ),
        (
            "trust_pool combined {\n\t\t\tbogus x\n\t\t}",
            "unknown option `bogus` for `trust_pool combined`",
        ),
        (
            "trust_pool combined {\n\t\t\tsource\n\t\t}",
            "`source` requires a provider module",
        ),
        (
            "trust_pool combined {\n\t\t\tsource bogus\n\t\t}",
            "unknown client-auth trust pool provider `bogus`",
        ),
    ] {
        let error = client_auth_error(options);
        assert!(
            error.contains(expected),
            "expected {expected:?} in {error}\n(options: {options})"
        );
    }
}

#[test]
fn verifier_option_errors_are_located() {
    for (options, expected) in [
        ("verifier", "`verifier` requires a verifier module"),
        (
            "verifier bogus",
            "unknown client-auth verifier `bogus`; expected `leaf` or `dummy`",
        ),
        (
            "verifier dummy extra",
            "`verifier dummy` does not accept any configuration",
        ),
        (
            "verifier dummy {\n\t\t\tpem X\n\t\t}",
            "`verifier dummy` does not accept any configuration",
        ),
        (
            "verifier leaf pem X {\n\t\t\tpem Y\n\t\t}",
            "`verifier leaf` does not accept both inline loader arguments and a block",
        ),
        (
            "verifier leaf bogus x",
            "unknown leaf certificate loader `bogus` inside `verifier leaf`",
        ),
        (
            "verifier leaf {\n\t\t\tbogus x\n\t\t}",
            "unknown leaf certificate loader `bogus` inside `verifier leaf`",
        ),
        (
            "verifier leaf {\n\t\t\tpem\n\t\t}",
            "`verifier leaf` `pem` loader requires at least one value",
        ),
        (
            "verifier leaf {\n\t\t\tfile a.pem {\n\t\t\t\tx\n\t\t\t}\n\t\t}",
            "`verifier leaf` `file` loader does not take a block",
        ),
    ] {
        let error = client_auth_error(options);
        assert!(
            error.contains(expected),
            "expected {expected:?} in {error}\n(options: {options})"
        );
    }
}
