//! Integration tests for synchronizer-token CSRF protection (T-AUTHGW-011).
//!
//! Covers the acceptance criteria at the crate boundary:
//! * valid token accepted,
//! * missing token rejected (403 + audit),
//! * mismatched/stale token rejected (cross-site POST with another session's token,
//!   and a token whose session rotated),
//! * token bound to the session (rotate rebinds, invalidate drops),
//! * audit records carry the located reason and request path.

use std::sync::Mutex;
use std::time::Duration;

use caddy_rs_authgw::audit::{AuditRecord, AuditSink, AuditSinkError};
use caddy_rs_authgw::csrf::{
    requires_csrf, session_cookie_header, CsrfEnforcementError, CsrfEnforcer, CsrfError,
    CsrfRejectReason, SynchronizerTokens, SESSION_COOKIE_NAME,
};

/// Records every audit record for assertions.
struct RecordingSink {
    records: Mutex<Vec<AuditRecord>>,
}

impl RecordingSink {
    fn new() -> Self {
        Self {
            records: Mutex::new(Vec::new()),
        }
    }

    fn count(&self) -> usize {
        self.records.lock().unwrap().len()
    }

    fn last_detail_str(&self, field: &str) -> String {
        let records = self.records.lock().unwrap();
        let last = records.last().expect("at least one record");
        last.detail
            .as_ref()
            .and_then(|d| d.get(field))
            .and_then(|v| v.as_str())
            .expect("detail field present")
            .to_string()
    }

    fn last_event_name(&self) -> String {
        let records = self.records.lock().unwrap();
        serde_json::to_value(records.last().expect("at least one record").event)
            .unwrap()
            .as_str()
            .expect("event name")
            .to_string()
    }
}

impl AuditSink for RecordingSink {
    fn write(&self, record: &AuditRecord) -> Result<(), AuditSinkError> {
        self.records.lock().unwrap().push(record.clone());
        Ok(())
    }
}

/// A sink that always fails, to prove fail-closed audit propagation.
struct FailingSink;

impl AuditSink for FailingSink {
    fn write(&self, _record: &AuditRecord) -> Result<(), AuditSinkError> {
        Err(AuditSinkError::Write("disk full".into()))
    }
}

fn enforcer_with_audit() -> (CsrfEnforcer, std::sync::Arc<RecordingSink>) {
    let sink = std::sync::Arc::new(RecordingSink::new());
    let enforcer = CsrfEnforcer::new(
        SynchronizerTokens::default(),
        Some(sink.clone() as std::sync::Arc<dyn AuditSink>),
    );
    (enforcer, sink)
}

// ---------------------------------------------------------------------------
// Store-level behaviour
// ---------------------------------------------------------------------------

#[test]
fn issue_then_verify_accepts_valid_token() {
    let tokens = SynchronizerTokens::default();
    let issued = tokens.issue("session-alpha");
    assert_eq!(issued.value.len(), 64);

    let verified = tokens.verify("session-alpha", Some(&issued.value)).unwrap();
    assert_eq!(verified.value, issued.value);
}

#[test]
fn verify_missing_token_rejected() {
    let tokens = SynchronizerTokens::default();
    tokens.issue("session-alpha");

    let err = tokens.verify("session-alpha", None).unwrap_err();
    assert!(matches!(err, CsrfError::Missing));
    assert_eq!(err.status_code(), 403);
    assert_eq!(err.reason(), CsrfRejectReason::Missing);
}

#[test]
fn verify_mismatched_token_rejected() {
    let tokens = SynchronizerTokens::default();
    tokens.issue("session-alpha");

    let err = tokens
        .verify("session-alpha", Some(&"f".repeat(64)))
        .unwrap_err();
    assert!(matches!(err, CsrfError::Mismatch));
    assert_eq!(err.reason(), CsrfRejectReason::Mismatch);
}

#[test]
fn token_bound_to_session_cross_session_rejected() {
    // Attacker has their own session (cookies ride along on the victim's form POST,
    // but the attacker cannot read the victim's token). Presenting the attacker's
    // own session's token on the victim's session must be rejected.
    let tokens = SynchronizerTokens::default();
    let attacker_token = tokens.issue("session-attacker");
    tokens.issue("session-victim");

    let err = tokens
        .verify("session-victim", Some(&attacker_token.value))
        .unwrap_err();
    assert!(matches!(err, CsrfError::Mismatch));

    // The victim's own token still works for the victim.
    // (Re-verify attacker token on attacker session to prove no cross-binding.)
    let ok = tokens
        .verify("session-attacker", Some(&attacker_token.value))
        .unwrap();
    assert_eq!(ok.value, attacker_token.value);
}

#[test]
fn unknown_session_rejected() {
    let tokens = SynchronizerTokens::default();
    tokens.issue("session-alpha");

    let err = tokens
        .verify("session-never-issued", Some(&"0".repeat(64)))
        .unwrap_err();
    assert!(matches!(err, CsrfError::UnknownSession(_)));
    assert_eq!(err.reason(), CsrfRejectReason::UnknownSession);
}

#[test]
fn rotate_rebinds_token_to_new_session_id() {
    let tokens = SynchronizerTokens::default();
    let old_token = tokens.issue("session-old");

    let new_token = tokens.rotate("session-old", "session-new").unwrap();
    assert_ne!(new_token.value, old_token.value);

    // New token works on the new session ID.
    tokens
        .verify("session-new", Some(&new_token.value))
        .expect("new token on new session");

    // Old binding is gone: the old session ID has no token, and the old token
    // presented on the new session is stale.
    let err = tokens
        .verify("session-old", Some(&old_token.value))
        .unwrap_err();
    assert!(matches!(err, CsrfError::UnknownSession(_)));
    let err = tokens
        .verify("session-new", Some(&old_token.value))
        .unwrap_err();
    assert!(matches!(err, CsrfError::Mismatch));
}

#[test]
fn rotate_without_old_binding_errors() {
    let tokens = SynchronizerTokens::default();
    let err = tokens.rotate("session-unknown", "session-new").unwrap_err();
    assert!(matches!(err, CsrfError::UnknownSession(_)));
    assert!(tokens.is_empty());
}

#[test]
fn invalidate_drops_binding_on_logout() {
    let tokens = SynchronizerTokens::default();
    let token = tokens.issue("session-alpha");
    tokens.invalidate("session-alpha");

    let err = tokens
        .verify("session-alpha", Some(&token.value))
        .unwrap_err();
    assert!(matches!(err, CsrfError::UnknownSession(_)));
    // Idempotent.
    tokens.invalidate("session-alpha");
}

#[test]
fn expired_token_is_stale_and_rejected() {
    let tokens = SynchronizerTokens::new(Duration::from_secs(1));
    let token = tokens.issue("session-alpha");
    std::thread::sleep(Duration::from_secs(2));

    let err = tokens
        .verify("session-alpha", Some(&token.value))
        .unwrap_err();
    assert!(matches!(err, CsrfError::Mismatch));

    // Re-issue after expiry works.
    let fresh = tokens.issue("session-alpha");
    tokens
        .verify("session-alpha", Some(&fresh.value))
        .expect("fresh token after re-issue");
}

#[test]
fn sweep_expired_removes_old_entries() {
    let tokens = SynchronizerTokens::new(Duration::from_secs(1));
    tokens.issue("session-a");
    tokens.issue("session-b");
    assert_eq!(tokens.len(), 2);
    std::thread::sleep(Duration::from_secs(2));
    tokens.sweep_expired();
    assert_eq!(tokens.len(), 0);
}

// ---------------------------------------------------------------------------
// Enforcement + audit behaviour (acceptance criteria)
// ---------------------------------------------------------------------------

#[test]
fn enforce_accepts_valid_token() {
    let (enforcer, sink) = enforcer_with_audit();
    let token = enforcer.tokens().issue("session-alpha");

    let ok = enforcer
        .enforce("session-alpha", "/admin/authgw/enrol", Some(&token.value))
        .expect("valid token accepted");
    assert_eq!(ok.value, token.value);
    assert_eq!(sink.count(), 0); // success is not audited
}

#[test]
fn enforce_missing_token_rejected_403_and_audited() {
    // Acceptance: form POST without CSRF token -> 403 + audit.
    let (enforcer, sink) = enforcer_with_audit();
    enforcer.tokens().issue("session-alpha");

    let err = enforcer
        .enforce("session-alpha", "/admin/authgw/enrol", None)
        .unwrap_err();
    assert_eq!(err.status_code(), 403);
    assert!(matches!(
        err,
        CsrfEnforcementError::Rejected(CsrfError::Missing)
    ));

    assert_eq!(sink.count(), 1);
    assert_eq!(sink.last_event_name(), "csrf_reject");
    assert_eq!(sink.last_detail_str("reason"), "missing");
    assert_eq!(sink.last_detail_str("path"), "/admin/authgw/enrol");
}

#[test]
fn enforce_cross_site_post_rejected_and_audited() {
    // Acceptance: cross-site POST rejected. Attacker forges a form POST that rides
    // the victim's session cookie but carries an attacker-chosen token.
    let (enforcer, sink) = enforcer_with_audit();
    let victim_token = enforcer.tokens().issue("session-victim");

    let err = enforcer
        .enforce(
            "session-victim",
            "/admin/authgw/signin",
            Some(&"ab".repeat(32)),
        )
        .unwrap_err();
    assert_eq!(err.status_code(), 403);
    assert_eq!(err.reason(), CsrfRejectReason::Mismatch);
    assert_eq!(sink.last_detail_str("reason"), "mismatch");
    assert_eq!(sink.last_detail_str("path"), "/admin/authgw/signin");

    // The victim's genuine token is unaffected by the rejection.
    enforcer
        .enforce(
            "session-victim",
            "/admin/authgw/signin",
            Some(&victim_token.value),
        )
        .expect("genuine token still accepted");
}

#[test]
fn enforce_stale_token_after_session_rotation_rejected() {
    // Session rotates (fixation defence): the old token is stale on the new session.
    let (enforcer, sink) = enforcer_with_audit();
    let old_token = enforcer.tokens().issue("session-old");
    let new_token = enforcer
        .tokens()
        .rotate("session-old", "session-new")
        .unwrap();

    let err = enforcer
        .enforce(
            "session-new",
            "/admin/authgw/breakglass",
            Some(&old_token.value),
        )
        .unwrap_err();
    assert_eq!(err.status_code(), 403);
    assert_eq!(err.reason(), CsrfRejectReason::Mismatch);
    assert_eq!(sink.last_detail_str("reason"), "mismatch");
    assert_eq!(sink.last_detail_str("path"), "/admin/authgw/breakglass");

    enforcer
        .enforce(
            "session-new",
            "/admin/authgw/breakglass",
            Some(&new_token.value),
        )
        .expect("rotated token accepted");
}

#[test]
fn enforce_unknown_session_audited() {
    let (enforcer, sink) = enforcer_with_audit();
    let err = enforcer
        .enforce(
            "session-ghost",
            "/admin/authgw/enrol",
            Some(&"cd".repeat(32)),
        )
        .unwrap_err();
    assert_eq!(err.reason(), CsrfRejectReason::UnknownSession);
    assert_eq!(sink.last_detail_str("reason"), "unknown_session");
}

#[test]
fn enforce_audit_failure_is_fail_closed() {
    let enforcer = CsrfEnforcer::new(
        SynchronizerTokens::default(),
        Some(std::sync::Arc::new(FailingSink) as std::sync::Arc<dyn AuditSink>),
    );
    enforcer.tokens().issue("session-alpha");

    let err = enforcer
        .enforce("session-alpha", "/admin/authgw/enrol", None)
        .unwrap_err();
    assert!(matches!(err, CsrfEnforcementError::Audit(_)));
    assert_eq!(err.status_code(), 403);
}

#[test]
fn enforce_without_audit_sink_still_rejects() {
    let enforcer = CsrfEnforcer::new(SynchronizerTokens::default(), None);
    enforcer.tokens().issue("session-alpha");

    let err = enforcer
        .enforce("session-alpha", "/admin/authgw/enrol", None)
        .unwrap_err();
    assert!(matches!(
        err,
        CsrfEnforcementError::Rejected(CsrfError::Missing)
    ));
    assert_eq!(err.status_code(), 403);
}

#[test]
fn session_cookie_header_uses_host_prefix_and_lax() {
    // Defence in depth: the session cookie emitted for form endpoints carries
    // SameSite=Lax alongside the hardened __Host- attributes.
    let header = session_cookie_header("sid");
    assert!(header.starts_with(&format!("{SESSION_COOKIE_NAME}=sid; ")));
    assert!(header.contains("SameSite=Lax"));
    assert!(header.contains("Path=/"));
    assert!(header.contains("Secure"));
    assert!(header.contains("HttpOnly"));
    assert!(requires_csrf("POST"));
    assert!(!requires_csrf("GET"));
}
