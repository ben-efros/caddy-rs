//! Integration tests for the break-glass store (T-AUTHGW-023).
//!
//! Everything here goes through the public crate API (`caddy_rs_authgw::BreakGlassStore` and
//! friends) rather than the private module internals, so the tests double as an API-surface
//! check: if the store stops compiling from outside the crate, these fail. The inline unit
//! tests in `src/breakglass_store.rs` cover the private helpers (Crockford encoder, file
//! permission bits); these cover the observable behaviour an operator or the gateway would
//! see: arm/disarm round-trips, TTL expiry, use exhaustion, credential verification,
//! redaction in `Debug` output, the fail-closed audit probe, and cross-thread serialisation
//! of concurrent consumes through independent handles.

use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use caddy_rs_authgw::audit::{AuditRecord, AuditSink, AuditSinkError};
use caddy_rs_authgw::{BreakGlassError, BreakGlassState, BreakGlassStore};

/// One temp directory per test, with the store path inside it.
fn test_store(tag: &str) -> (BreakGlassStore, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join(format!("breakglass-{tag}.json"));
    let store = BreakGlassStore::open(&path).expect("open store");
    (store, dir)
}

#[cfg(unix)]
fn mode_of(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .unwrap_or_else(|e| panic!("metadata for {}: {e}", path.display()))
        .permissions()
        .mode()
        & 0o777
}

#[test]
#[cfg(unix)]
fn open_creates_file_with_0600_permissions() {
    let (store, _dir) = test_store("perms");
    // open() creates the state file, sets it 0600, and pre-creates the lock sidecar 0600.
    assert_eq!(mode_of(store.path()), 0o600);
    // Sidecar is `<state path>.lock` appended to the whole filename (not a replaced
    // extension), matching lock_path_for() in the store.
    let mut lock_os = store.path().as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_path = std::path::PathBuf::from(lock_os);
    assert!(
        lock_path.exists(),
        "lock sidecar missing at {}",
        lock_path.display()
    );
    assert_eq!(mode_of(&lock_path), 0o600);
    // A fresh store is disarmed and its state file parses.
    let state = store.state().expect("state of fresh store");
    assert!(!state.armed);
    assert_eq!(state.uses_remaining, 0);
}

#[test]
fn arm_and_disarm() {
    let (store, _dir) = test_store("arm");
    let code = store.arm(Duration::from_secs(300), 3).expect("arm");
    // 15 random bytes -> 24 Crockford chars in 6 groups of 4, joined by '-'.
    assert_eq!(code.len(), 29, "credential length: {code}");
    assert_eq!(code.matches('-').count(), 5, "credential groups: {code}");
    assert!(
        code.chars()
            .filter(|c| *c != '-')
            .all(|c| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&(c as u8))),
        "non-Crockford char in {code}"
    );

    let state = store.state().expect("state after arm");
    assert!(state.armed);
    assert_eq!(state.credential.as_deref(), Some(code.as_str()));
    assert_eq!(state.max_uses, 3);
    assert_eq!(state.uses_remaining, 3);
    assert!(state.armed_at > 0);
    assert!(state.expires_at >= state.armed_at + 300);
    assert!(store.is_armed().expect("is_armed"));

    store.disarm().expect("disarm");
    let state = store.state().expect("state after disarm");
    assert!(!state.armed);
    assert_eq!(state.credential, None);
    assert_eq!(state.expires_at, 0);
    assert_eq!(state.armed_at, 0);
    assert!(!store.is_armed().expect("is_armed after disarm"));
    // disarm is idempotent.
    store.disarm().expect("disarm twice");
    assert!(!store.is_armed().expect("is_armed after second disarm"));
}

#[test]
fn consume_decrements_uses() {
    let (store, _dir) = test_store("consume");
    store.arm(Duration::from_secs(300), 3).expect("arm");

    // consume() returns the state AFTER the decrement.
    for expected in (0..3).rev() {
        let state = store.consume().expect("consume");
        assert_eq!(state.uses_remaining, expected);
    }
    assert!(matches!(store.consume(), Err(BreakGlassError::Exhausted)));
    // Exhaustion does not auto-disarm; the store still reads as armed until it expires
    // or an operator disarms (T-AUTHGW-024 decides that policy).
    assert!(store.is_armed().expect("is_armed while exhausted"));
}

#[test]
fn expired_store_rejects_consume() {
    let (store, _dir) = test_store("expired");
    store.arm(Duration::ZERO, 5).expect("arm with zero ttl");
    // now >= expires_at holds immediately, even within the same second.
    let state = store.state().expect("state");
    assert!(!store.is_armed().expect("is_armed with zero ttl"));
    match store.consume() {
        Err(BreakGlassError::Expired(at)) => assert_eq!(at, state.expires_at),
        other => panic!("expected Expired, got {other:?}"),
    }
}

#[test]
fn not_armed_rejects_consume() {
    let (store, _dir) = test_store("not-armed");
    // Fresh store: never armed.
    assert!(matches!(store.consume(), Err(BreakGlassError::NotArmed)));
    // And after an explicit disarm.
    store.arm(Duration::from_secs(60), 1).expect("arm");
    store.disarm().expect("disarm");
    assert!(matches!(store.consume(), Err(BreakGlassError::NotArmed)));
}

#[test]
fn verify_credential_roundtrip() {
    let (store, _dir) = test_store("verify");
    let code = store.arm(Duration::from_secs(300), 5).expect("arm");

    assert!(store.verify_credential(&code).expect("verify correct"));
    // Same length, one char changed in the first group.
    let first = if code.starts_with('0') { '1' } else { '0' };
    let wrong = format!("{first}{}", &code[1..]);
    assert!(!store.verify_credential(&wrong).expect("verify wrong"));
    // Correct prefix, truncated to 28 chars (drops the final group).
    assert!(!store
        .verify_credential(&code[..28])
        .expect("verify truncated"));
    // A fixed credential arms the same way.
    store.disarm().expect("disarm");
    store
        .arm_with_credential("SEKR-ET-RE-D-ED", Duration::from_secs(300), 2)
        .expect("arm with credential");
    assert!(store
        .verify_credential("SEKR-ET-RE-D-ED")
        .expect("verify fixed"));
    assert!(!store
        .verify_credential("SEKR-ET-RE-D-EF")
        .expect("verify fixed wrong"));
    // Disarmed: no credential on record, so nothing verifies.
    store.disarm().expect("disarm");
    assert!(!store
        .verify_credential("SEKR-ET-RE-D-ED")
        .expect("verify disarmed"));
}

#[test]
fn debug_redacts_state() {
    let (store, _dir) = test_store("redact");
    store
        .arm_with_credential("SEKR-ET-RE-D-ED", Duration::from_secs(300), 3)
        .expect("arm with credential");
    let state = store.state().expect("state");

    let store_dbg = format!("{store:?}");
    let state_dbg = format!("{state:?}");
    for dbg in [&store_dbg, &state_dbg] {
        assert!(dbg.contains("<redacted>"), "no redaction marker in {dbg}");
        assert!(!dbg.contains("SEKR"), "credential leaked in {dbg}");
    }
}

/// Audit sink whose `write` always fails.
struct FailingSink;

impl AuditSink for FailingSink {
    fn write(&self, _record: &AuditRecord) -> Result<(), AuditSinkError> {
        Err(AuditSinkError::Write("probe sink always fails".to_string()))
    }
}

/// Audit sink that records serialised records in memory.
#[derive(Default)]
struct RecordingSink {
    records: Mutex<Vec<String>>,
}

impl AuditSink for RecordingSink {
    fn write(&self, record: &AuditRecord) -> Result<(), AuditSinkError> {
        let json =
            serde_json::to_string(record).map_err(|e| AuditSinkError::Serialize(e.to_string()))?;
        self.records.lock().expect("record lock").push(json);
        Ok(())
    }
}

#[test]
fn arm_with_audit_probe() {
    // Happy path: the probe record is written before the store is armed, and arming
    // succeeds on top of it.
    let sink = RecordingSink::default();
    let (store, _dir) = test_store("audit-probe");
    let code = store
        .arm_with_audit(&sink, Duration::from_secs(300), 3)
        .expect("arm with audit");
    assert_eq!(code.len(), 29);
    assert!(store.is_armed().expect("is_armed after audited arm"));
    let records = sink.records.lock().expect("records");
    assert_eq!(records.len(), 1, "expected exactly one probe record");
    assert!(records[0].contains("break_glass_start"), "{}", records[0]);
    assert!(records[0].contains("\"probe\":true"), "{}", records[0]);
    assert!(records[0].contains("\"ttl_secs\":300"), "{}", records[0]);
    assert!(records[0].contains("\"max_uses\":3"), "{}", records[0]);
}

#[test]
fn arm_with_audit_probe_fail_closed() {
    // A failing sink means the probe never reached the audit log, so the arm must not
    // happen either: fail closed.
    let (store, _dir) = test_store("audit-fail");
    match store.arm_with_audit(&FailingSink, Duration::from_secs(300), 3) {
        Err(BreakGlassError::Audit(msg)) => {
            assert!(msg.contains("audit write failed"), "{msg}");
        }
        other => panic!("expected Audit error, got {other:?}"),
    }
    // The store stayed disarmed: no partial write.
    let state: BreakGlassState = store.state().expect("state after failed probe");
    assert!(!state.armed);
    assert!(matches!(store.consume(), Err(BreakGlassError::NotArmed)));
}

#[test]
fn concurrent_consumes_do_not_lose_updates() {
    // Ten threads, each with its own handle to the same path, each attempting ten
    // consumes against a store armed for exactly 50 uses. The exclusive sidecar lock
    // must serialise the read-modify-write cycles: exactly 50 successes, none lost.
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("breakglass-concurrent.json");
    BreakGlassStore::open(&path)
        .expect("open")
        .arm(Duration::from_secs(300), 50)
        .expect("arm");

    let total: usize = thread::scope(|scope| {
        let handles: Vec<_> = (0..10)
            .map(|_| {
                scope.spawn(|| {
                    // Independent handle per thread: no shared Rust state, only the file.
                    let store = BreakGlassStore::open(&path).expect("open per-thread store");
                    (0..10).filter(|_| store.consume().is_ok()).count()
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().expect("thread")).sum()
    });

    assert_eq!(total, 50, "successful consumes");
    let state = BreakGlassStore::open(&path)
        .expect("reopen")
        .state()
        .expect("final state");
    assert_eq!(state.uses_remaining, 0);
}

#[test]
fn independent_handles_share_no_cache() {
    // The store holds no in-memory cache: writes through one handle must be visible
    // through another handle opened before the write (cross-process CLI -> gateway case).
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("breakglass-two-handles.json");
    let a = BreakGlassStore::open(&path).expect("open a");
    let b = BreakGlassStore::open(&path).expect("open b");

    assert!(b.state().expect("b state").credential.is_none());
    let code = a.arm(Duration::from_secs(300), 2).expect("arm via a");
    assert_eq!(
        b.state().expect("b state").credential.as_deref(),
        Some(code.as_str())
    );

    a.consume().expect("consume via a");
    assert_eq!(b.consume().expect("consume via b").uses_remaining, 0);
    assert!(b.is_armed().expect("b armed"));

    b.disarm().expect("disarm via b");
    assert!(!a.is_armed().expect("a sees disarm"));
    assert!(matches!(a.consume(), Err(BreakGlassError::NotArmed)));
}
