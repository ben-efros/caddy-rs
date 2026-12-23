//! Integration tests for pluggable storage trait boundaries:
//! CredentialStore, SessionStore, GroupProvider, AlertSink with File and Memory
//! reference implementations.
//! Covers basic CRUD, atomic counter touch semantics (modify_user-style), concurrency,
//! clone detection depending on monotonic counters, and trait-object usability by handlers.

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::thread;

use caddy_rs_authgw::store::{
    AlertSink, CredentialStore, FileAlertSink, FileCredentialStore, FileGroupProvider,
    FileSessionStore, GroupProvider, MemoryAlertSink, MemoryCredentialStore, MemoryGroupProvider,
    MemorySessionStore, SessionStore,
};
use tempfile::TempDir;

// ---------------------------------------------------------------------------
// Basic CRUD
// ---------------------------------------------------------------------------

#[test]
fn memory_credential_store_crud() {
    let store = MemoryCredentialStore::default();
    let kid = "kid1";
    let value = serde_json::json!({"type": "passkey", "id": "abc123"});
    assert!(store.put(kid.to_string(), value.clone()).is_ok());
    let got = store.get(kid).expect("got credential");
    assert_eq!(&*got, &value);
    let kids = store.list_kids().expect("list kids");
    assert!(kids.contains(&kid.to_string()));
    assert!(store.remove(kid).is_ok());
    assert!(store.get(kid).is_err());
    let kids = store.list_kids().expect("list kids");
    assert!(kids.is_empty());
}

#[test]
fn memory_session_store_crud() {
    let store = MemorySessionStore::default();
    let kid = "kid1";
    let value = serde_json::json!({"session_token": "xyz"});
    assert!(store.put(kid.to_string(), value.clone()).is_ok());
    let got = store.get(kid).expect("got session");
    assert_eq!(&*got, &value);
    assert!(store.remove(kid).is_ok());
    assert!(store.get(kid).is_err());
    let kids = store.list_kids().expect("list kids");
    assert!(kids.is_empty());
}

#[test]
fn file_credential_store_crud() {
    let dir = TempDir::new().expect("tempdir");
    let store = FileCredentialStore::open(dir.path()).expect("open store");
    let kid = "kid1";
    let value = serde_json::json!({"type": "passkey"});
    assert!(store.put(kid.to_string(), value.clone()).is_ok());
    let got = store.get(kid).expect("got credential");
    assert_eq!(&*got, &value);
    // File permissions are 0600 on Unix.
    #[cfg(unix)]
    {
        let path = dir.path().join(format!("{kid}.json"));
        let meta = std::fs::symlink_metadata(&path).expect("metadata");
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "key file mode is 0600, got 0o{mode:03o}");
    }
    assert!(store.remove(kid).is_ok());
    assert!(store.get(kid).is_err());
    let kids = store.list_kids().expect("list kids");
    assert!(kids.is_empty());
}

#[test]
fn file_session_store_crud() {
    let dir = TempDir::new().expect("tempdir");
    let store = FileSessionStore::open(dir.path()).expect("open store");
    let kid = "kid1";
    let value = serde_json::json!({"session_token": "xyz"});
    assert!(store.put(kid.to_string(), value.clone()).is_ok());
    let got = store.get(kid).expect("got session");
    assert_eq!(&*got, &value);
    assert!(store.remove(kid).is_ok());
    assert!(store.get(kid).is_err());
    let kids = store.list_kids().expect("list kids");
    assert!(kids.is_empty());
}

#[test]
fn not_found_is_distinct_error() {
    let store = MemoryCredentialStore::default();
    let err = store.get("nonexistent").expect_err("not found");
    assert!(matches!(
        err,
        caddy_rs_authgw::store::CredentialStoreError::NotFound(_)
    ));
}

// ---------------------------------------------------------------------------
// GroupProvider CRUD
// ---------------------------------------------------------------------------

#[test]
fn memory_group_provider_crud() {
    let store = MemoryGroupProvider::default();
    let user = "alice";
    // Not found initially.
    let err = store.get_groups(user).expect_err("user not yet registered");
    assert!(matches!(
        err,
        caddy_rs_authgw::store::GroupProviderError::NotFound(_)
    ));
    // list_users returns empty initially.
    let users = store.list_users().expect("list users");
    assert!(users.is_empty());
}

#[test]
fn file_group_provider_crud() {
    let dir = TempDir::new().expect("tempdir");
    let store = FileGroupProvider::open(dir.path()).expect("open store");
    let user = "alice";

    // Not found initially.
    let err = store.get_groups(user).expect_err("user not yet registered");
    assert!(matches!(
        err,
        caddy_rs_authgw::store::GroupProviderError::NotFound(_)
    ));

    // Plant a group file directly (simulating an external writer).
    let path = dir.path().join(format!("{user}.json"));
    std::fs::write(
        &path,
        serde_json::to_string(&serde_json::json!({"groups": ["admin", "ops"]})).expect("serialize"),
    )
    .expect("write group file");
    #[cfg(unix)]
    {
        // Set 0600 mode on the planted file to match our hardened pattern.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");
        let meta = std::fs::symlink_metadata(&path).expect("metadata");
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "group file mode is 0600, got 0o{mode:03o}");
    }

    let groups = store.get_groups(user).expect("got groups");
    assert_eq!(groups, vec!["admin".to_string(), "ops".to_string()]);

    let users = store.list_users().expect("list users");
    assert!(users.contains(&user.to_string()));
}

#[test]
fn memory_group_provider_basic() {
    let store = MemoryGroupProvider::default();
    let err = store.get_groups("bob").expect_err("user not registered");
    assert!(matches!(
        err,
        caddy_rs_authgw::store::GroupProviderError::NotFound(_)
    ));
    let users = store.list_users().expect("list users");
    assert!(users.is_empty());
}

// ---------------------------------------------------------------------------
// AlertSink emit
// ---------------------------------------------------------------------------

#[test]
fn memory_alert_sink_emit() {
    let sink = MemoryAlertSink::default();
    assert!(sink.emit("security", "replay detected").is_ok());
    assert!(sink.emit("warning", "rate limit approaching").is_ok());

    let alerts = sink.alerts();
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[0].0, "security");
    assert_eq!(alerts[0].1, "replay detected");
    assert_eq!(alerts[1].0, "warning");
    assert_eq!(alerts[1].1, "rate limit approaching");
}

#[test]
fn file_alert_sink_emit() {
    let dir = TempDir::new().expect("tempdir");
    let sink = FileAlertSink::open(dir.path()).expect("open sink");
    assert!(sink.emit("error", "keyring rotation failed").is_ok());
    assert!(sink.emit("info", "user logged in").is_ok());

    // Verify the log file exists and contains both lines.
    let log_path = dir.path().join("alerts.log");
    assert!(log_path.is_file());
    let contents = std::fs::read_to_string(&log_path).expect("read alert log");
    let lines: Vec<&str> = contents.lines().collect();
    assert_eq!(lines.len(), 2);
    let entry1: serde_json::Value = serde_json::from_str(lines[0]).expect("parse alert 1");
    assert_eq!(entry1["severity"].as_str(), Some("error"));
    assert_eq!(entry1["message"].as_str(), Some("keyring rotation failed"));
    let entry2: serde_json::Value = serde_json::from_str(lines[1]).expect("parse alert 2");
    assert_eq!(entry2["severity"].as_str(), Some("info"));
    assert_eq!(entry2["message"].as_str(), Some("user logged in"));
}

// ---------------------------------------------------------------------------
// Atomic counter touch semantics (passkey sign counter monotonicity)
// ---------------------------------------------------------------------------
//
// A passkey sign counter is stored as a credential value like {"counter": N}.
// Atomic touch means: read-modify-write must be indivisible so concurrent
// touches never produce a lost update. The CredentialStore::touch_counter method
// performs the entire read-modify-write under a single lock (memory) or atomic
// file install (file), following modify_user-style atomicity rules.

#[test]
fn counter_touch_is_atomic_single_threaded() {
    let store = MemoryCredentialStore::default();
    let kid = "counter-kid";
    // First touch starts at 1 (empty → 0 + 1).
    assert_eq!(store.touch_counter(kid).expect("touch"), 1);
    assert_eq!(store.touch_counter(kid).expect("touch"), 2);
    assert_eq!(store.touch_counter(kid).expect("touch"), 3);
}

#[test]
fn counter_touch_is_atomic_concurrent() {
    let store = Arc::new(MemoryCredentialStore::default());
    let kid = "counter-kid";
    let n_threads = 8;
    let touches_per_thread = 50;
    let total_expected = n_threads * touches_per_thread;

    let handles: Vec<_> = (0..n_threads)
        .map(|_| {
            let s = Arc::clone(&store);
            let k = kid.to_string();
            thread::spawn(move || {
                for _ in 0..touches_per_thread {
                    s.touch_counter(&k).expect("touch counter");
                }
            })
        })
        .collect();

    for h in handles {
        h.join().expect("thread join");
    }

    let got = store.get(kid).expect("got final counter");
    let final_count = got["counter"].as_u64().expect("counter is u64");
    assert_eq!(
        final_count, total_expected as u64,
        "counter should reach exactly {total_expected} after {n_threads} threads x {touches_per_thread} atomic touches, got {final_count}"
    );
}

#[test]
fn counter_touch_is_atomic_file_store() {
    let dir = TempDir::new().expect("tempdir");
    let store = FileCredentialStore::open(dir.path()).expect("open store");
    let kid = "counter-kid";
    // touch_counter works on the file store too.
    assert_eq!(store.touch_counter(kid).expect("touch"), 1);
    assert_eq!(store.touch_counter(kid).expect("touch"), 2);
    // Verify the counter persisted to disk.
    let got = store.get(kid).expect("got credential");
    assert_eq!(got["counter"].as_u64(), Some(2));
}

// ---------------------------------------------------------------------------
// Clone detection depending on monotonic counters
// ---------------------------------------------------------------------------
//
// Two threads both observe counter=5 and attempt to touch. With atomic touch_counter,
// only one will increment from 5→6; the other will increment from 6→7. The final
// counter must be exactly 7, not 6 (which would indicate a lost update / clone
// acceptance).
#[test]
fn clone_detection_depends_on_monotonic_counter() {
    let store = Arc::new(MemoryCredentialStore::default());
    let kid = "clone-kid";

    // Seed the counter at 5.
    store
        .put(kid.to_string(), serde_json::json!({"counter": 5}))
        .expect("seed counter");

    let handles: Vec<_> = (0..2)
        .map(|_| {
            let s = Arc::clone(&store);
            let k = kid.to_string();
            thread::spawn(move || s.touch_counter(&k).expect("touch counter"))
        })
        .collect();

    let results: Vec<u64> = handles
        .into_iter()
        .map(|h| h.join().expect("thread join"))
        .collect();

    // With monotonic counters, one thread gets 6 and the other gets 7.
    // Without atomicity, both would read 5 and both return 6 (clone accepted).
    let mut sorted = results.clone();
    sorted.sort();
    assert_eq!(
        sorted,
        vec![6, 7],
        "clone detection: both touches must observe distinct counter values, got {results:?}"
    );

    let final_count = store.get(kid).expect("got final")["counter"]
        .as_u64()
        .expect("counter is u64");
    assert_eq!(
        final_count, 7,
        "final counter must be 7 after two atomic touches from 5"
    );
}

// ---------------------------------------------------------------------------
// Trait objects usable by handlers
// ---------------------------------------------------------------------------

fn handler_uses_store(store: &dyn CredentialStore, kid: &str) -> bool {
    store.get(kid).is_ok()
}

fn handler_uses_session_store(store: &dyn SessionStore, kid: &str) -> bool {
    store.get(kid).is_ok()
}

fn handler_uses_group_provider_err(store: &dyn GroupProvider, user: &str) -> bool {
    store.get_groups(user).is_err()
}

fn handler_uses_alert_sink(sink: &dyn AlertSink, severity: &str, message: &str) -> bool {
    sink.emit(severity, message).is_ok()
}

#[test]
fn trait_object_is_send_sync_and_usable_by_handler() {
    let store: Arc<dyn CredentialStore> = Arc::new(MemoryCredentialStore::default());
    let kid = "handler-kid";
    store
        .put(kid.to_string(), serde_json::json!({"type": "passkey"}))
        .expect("put");
    assert!(handler_uses_store(&*store, kid));

    let store_session: Arc<dyn SessionStore> = Arc::new(MemorySessionStore::default());
    let skid = "session-kid";
    store_session
        .put(skid.to_string(), serde_json::json!({"token": "abc"}))
        .expect("put session");
    assert!(handler_uses_session_store(&*store_session, skid));

    let groups: Arc<dyn GroupProvider> = Arc::new(MemoryGroupProvider::default());
    // An unregistered user returns Err(NotFound), which is correct behavior.
    assert!(handler_uses_group_provider_err(&*groups, "nobody"));

    let sink: Arc<dyn AlertSink> = Arc::new(MemoryAlertSink::default());
    assert!(handler_uses_alert_sink(&*sink, "info", "handler ready"));
}

// ---------------------------------------------------------------------------
// Concurrent clone detection (two threads writing same kid)
// ---------------------------------------------------------------------------

#[test]
fn concurrent_writes_same_kid_do_not_corrupt() {
    let store = Arc::new(MemoryCredentialStore::default());
    let kid = "shared-kid";
    let n_threads = 4;
    let writes_per_thread = 100;

    let handles: Vec<_> = (0..n_threads)
        .map(|i| {
            let s = Arc::clone(&store);
            let k = kid.to_string();
            thread::spawn(move || {
                for j in 0..writes_per_thread {
                    let value = serde_json::json!({
                        "writer": i,
                        "seq": j,
                    });
                    s.put(k.clone(), value).expect("put");
                }
            })
        })
        .collect();

    for h in handles {
        h.join().expect("thread join");
    }

    // After all writes, the final value must be one of the written values
    // (not corrupted JSON, not missing keys).
    let got = store.get(kid).expect("got shared kid");
    assert!(got["writer"].is_u64());
    assert!(got["seq"].is_u64());
}

// ---------------------------------------------------------------------------
// File store isolation (empty leftover files ignored like keyring precedent)
// ---------------------------------------------------------------------------

#[test]
fn empty_file_is_ignored_like_leftover() {
    let dir = TempDir::new().expect("tempdir");
    let store = FileCredentialStore::open(dir.path()).expect("open store");
    let kid = "real-kid";
    let value = serde_json::json!({"type": "passkey"});
    assert!(store.put(kid.to_string(), value.clone()).is_ok());

    // Plant an empty leftover file (simulating a crashed write).
    let stray = dir.path().join("stray.json");
    std::fs::write(&stray, b"").expect("write stray");

    // The stray empty file should not appear as a valid kid.
    let kids = store.list_kids().expect("list kids");
    assert!(!kids.contains(&"stray".to_string()));
    assert!(kids.contains(&kid.to_string()));
}
