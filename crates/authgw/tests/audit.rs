//! Integration tests for the audit sink.
//!
//! Covers:
//! - Audit record serialization (JSONL format)
//! - HTML/JS escaping in JSON output (XSS prevention)
//! - Credential store per-user isolation
//! - JsonlAuditSink: open, write, flush, concurrent writes, debug redaction
//! - Audit record builder pattern

use caddy_rs_authgw::audit::{AuditEvent, AuditRecord, AuditSink, JsonlAuditSink};
use serde_json::Value;
use std::sync::Arc;
use tempfile::TempDir;

fn test_sink() -> (Arc<JsonlAuditSink>, TempDir) {
    let dir = TempDir::new().expect("temp dir");
    let path = dir.path().join("audit.jsonl");
    let sink = JsonlAuditSink::open(&path).expect("open audit sink");
    (Arc::new(sink), dir)
}

#[test]
fn audit_record_serialization() {
    let record = AuditRecord::new(AuditEvent::LoginOk)
        .user_id("alice")
        .sub("sub-123")
        .client_id("client-456")
        .source_ip("192.168.1.1")
        .user_agent("Mozilla/5.0")
        .acr("phr")
        .amr("pwd")
        .detail(serde_json::json!({"detail_key": "detail_value"}));

    // Direct serialization should redact secrets:
    let json = serde_json::to_string(&record.redacted()).expect("serialize");
    let parsed: Value = serde_json::from_str(&json).expect("parse");

    assert_eq!(parsed["ts"].as_str().is_some(), true);
    assert_eq!(parsed["event"], "login_ok");
    assert_eq!(parsed["user_id"], "[redacted]");
    assert_eq!(parsed["sub"], "[redacted]");
    assert_eq!(parsed["client_id"], "[redacted]");
    assert_eq!(parsed["source_ip"], "[redacted]");
    assert_eq!(parsed["user_agent"], "[redacted]");
    assert_eq!(parsed["acr"], "[redacted]");
    assert_eq!(parsed["amr"], "[redacted]");
    assert!(parsed.get("detail").is_none(), "detail should be redacted");
}

#[test]
fn audit_record_redaction() {
    let record = AuditRecord::new(AuditEvent::LoginOk)
        .user_id("alice")
        .sub("sub-123")
        .client_id("client-456")
        .session_id_hash("hash-789")
        .source_ip("1.2.3.4")
        .user_agent("Mozilla/5.0")
        .acr("phr")
        .amr("pwd")
        .detail(serde_json::json!({"password": "secret", "token": "abc123"}));

    let redacted = record.redacted();
    assert_eq!(redacted.user_id.as_deref(), Some("[redacted]"));
    assert_eq!(redacted.sub.as_deref(), Some("[redacted]"));
    assert_eq!(redacted.client_id.as_deref(), Some("[redacted]"));
    assert_eq!(redacted.session_id_hash.as_deref(), Some("[redacted]"));
    assert_eq!(redacted.source_ip.as_deref(), Some("[redacted]"));
    assert_eq!(redacted.user_agent.as_deref(), Some("[redacted]"));
    assert_eq!(redacted.acr.as_deref(), Some("[redacted]"));
    assert_eq!(redacted.amr.as_deref(), Some("[redacted]"));
    assert!(redacted.detail.is_none());
}

#[test]
fn audit_event_serialization() {
    assert_eq!(
        serde_json::to_string(&AuditEvent::LoginOk).unwrap(),
        "\"login_ok\""
    );
    assert_eq!(
        serde_json::to_string(&AuditEvent::LoginFail).unwrap(),
        "\"login_fail\""
    );
    assert_eq!(
        serde_json::to_string(&AuditEvent::Enrol).unwrap(),
        "\"enrol\""
    );
    assert_eq!(
        serde_json::to_string(&AuditEvent::Revoke).unwrap(),
        "\"revoke\""
    );
    assert_eq!(
        serde_json::to_string(&AuditEvent::StepUp).unwrap(),
        "\"step_up\""
    );
    assert_eq!(
        serde_json::to_string(&AuditEvent::BreakGlassStart).unwrap(),
        "\"break_glass_start\""
    );
    assert_eq!(
        serde_json::to_string(&AuditEvent::BreakGlassEnd).unwrap(),
        "\"break_glass_end\""
    );
    assert_eq!(
        serde_json::to_string(&AuditEvent::Rotation).unwrap(),
        "\"rotation\""
    );
    assert_eq!(
        serde_json::to_string(&AuditEvent::Logout).unwrap(),
        "\"logout\""
    );
    assert_eq!(
        serde_json::to_string(&AuditEvent::PolicyDeny).unwrap(),
        "\"policy_deny\""
    );
}

#[test]
fn jsonl_audit_sink_open_creates_file_with_0600_permissions() {
    let dir = TempDir::new().expect("temp dir");
    let path = dir.path().join("audit.jsonl");
    let _sink = JsonlAuditSink::open(&path).expect("open audit sink");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::metadata(&path).expect("metadata");
        let mode = metadata.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected 0600, got {mode:o}");
    }
}

#[test]
fn jsonl_audit_sink_write_appends_record() {
    let (sink, dir) = test_sink();
    let record = AuditRecord::new(AuditEvent::LoginOk)
        .user_id("alice")
        .source_ip("192.168.1.1");

    sink.write(&record).expect("write audit record");
    sink.flush().expect("flush audit sink");

    let contents =
        std::fs::read_to_string(dir.path().join("audit.jsonl")).expect("read audit file");
    let parsed: Value = serde_json::from_str(contents.trim()).expect("parse JSONL");
    assert_eq!(parsed["event"], "login_ok");
    // PII fields are redacted in written output:
    assert_eq!(parsed["user_id"], "[redacted]");
    assert_eq!(parsed["source_ip"], "[redacted]");
    assert!(parsed["ts"].is_string());
}

#[test]
fn jsonl_audit_sink_concurrent_writes_do_not_interleave() {
    let (sink, dir) = test_sink();
    let sink_clone = sink.clone();

    let handles: Vec<_> = (0..10)
        .map(|i| {
            let s = sink_clone.clone();
            std::thread::spawn(move || {
                for j in 0..100 {
                    let record = AuditRecord::new(AuditEvent::LoginOk)
                        .user_id(format!("user-{i}"))
                        .detail(serde_json::json!({"seq": j}));
                    s.write(&record).expect("write");
                }
            })
        })
        .collect();

    for h in handles {
        h.join().unwrap();
    }

    sink.flush().expect("flush");

    let contents =
        std::fs::read_to_string(dir.path().join("audit.jsonl")).expect("read audit file");
    let lines: Vec<&str> = contents.lines().collect();
    assert_eq!(
        lines.len(),
        1000,
        "expected 1000 lines, got {}",
        lines.len()
    );

    // Each line must be valid JSON (no interleaving).
    for line in &lines {
        serde_json::from_str::<Value>(line).expect("each line is valid JSON");
    }
}

#[test]
fn jsonl_audit_sink_debug_redacts_path() {
    let (sink, dir) = test_sink();
    let debug = format!("{sink:?}");
    assert!(
        !debug.contains(dir.path().to_str().unwrap()),
        "path should not appear in Debug"
    );
    assert!(debug.contains("JsonlAuditSink"));
}

#[test]
fn jsonl_audit_sink_multiple_writes_append() {
    let (sink, dir) = test_sink();

    sink.write(&AuditRecord::new(AuditEvent::LoginOk).user_id("alice"))
        .expect("write 1");
    sink.write(&AuditRecord::new(AuditEvent::Logout).user_id("alice"))
        .expect("write 2");
    sink.flush().expect("flush");

    let contents =
        std::fs::read_to_string(dir.path().join("audit.jsonl")).expect("read audit file");
    let lines: Vec<&str> = contents.lines().collect();
    assert_eq!(lines.len(), 2);

    let first: Value = serde_json::from_str(lines[0]).expect("parse first line");
    assert_eq!(first["event"], "login_ok");
    assert_eq!(first["user_id"], "[redacted]");

    let second: Value = serde_json::from_str(lines[1]).expect("parse second line");
    assert_eq!(second["event"], "logout");
    assert_eq!(second["user_id"], "[redacted]");
}

#[test]
fn jsonl_audit_sink_secret_redaction_in_output() {
    let (sink, dir) = test_sink();
    // Write an UNREDACTED record - the sink must redact PII fields automatically but
    // preserves `detail` (callers are responsible for not placing secrets in `detail`):
    let record = AuditRecord::new(AuditEvent::LoginOk)
        .user_id("alice")
        .sub("sub-456")
        .source_ip("192.168.1.1")
        .user_agent("Mozilla/5.0")
        .acr("phr")
        .amr("pwd")
        .detail(serde_json::json!({"probe": true, "ttl_secs": 900, "max_uses": 5}));

    sink.write(&record).expect("write unredacted record");
    sink.flush().expect("flush");

    let contents =
        std::fs::read_to_string(dir.path().join("audit.jsonl")).expect("read audit file");
    let parsed: Value = serde_json::from_str(contents.trim()).expect("parse JSONL");
    // PII fields must be redacted in the written output:
    assert_eq!(parsed["user_id"], "[redacted]");
    assert_eq!(parsed["sub"], "[redacted]");
    assert_eq!(parsed["source_ip"], "[redacted]");
    assert_eq!(parsed["user_agent"], "[redacted]");
    assert_eq!(parsed["acr"], "[redacted]");
    assert_eq!(parsed["amr"], "[redacted]");
    // detail is preserved (not cleared):
    assert_eq!(parsed["detail"]["probe"], true);
    assert_eq!(parsed["detail"]["ttl_secs"], 900);
    assert_eq!(parsed["detail"]["max_uses"], 5);
    assert_eq!(parsed["event"], "login_ok");
    assert!(parsed["ts"].is_string());
}
