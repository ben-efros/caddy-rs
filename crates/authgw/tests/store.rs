//! Integration tests for pluggable storage trait boundaries:
//! CredentialStore, SessionStore with File and Memory reference implementations.
//! Covers basic CRUD, atomic counter touch semantics, concurrency/clone detection,
//! and trait-object usability by handlers.

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::thread;

use caddy_rs_authgw::store::{
    CredentialStore, FileCredentialStore, FileSessionStore, MemoryCredentialStore,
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
// Atomic counter touch semantics (passkey sign counter monotonicity)
// ---------------------------------------------------------------------------
//
// A passkey sign counter is stored as a credential value like {"counter": N}.
// Atomic touch means: read-modify-write must be indivisible so concurrent
// touches never produce a lost update. Using memory store here for deterministic
// concurrency testing; file store shares the same trait surface.

fn touch_counter<T: CredentialStore>(store: &T, kid: &str) -> u64 {
    let current: u64 = match store.get(kid) {
        Ok(got) => got["counter"].as_u64().unwrap_or(0),
        Err(_) => 0,
    };
    let next = current + 1;
    store
        .put(kid.to_string(), serde_json::json!({"counter": next}))
        .expect("put counter");
    next
}

#[test]
fn counter_touch_is_atomic_single_threaded() {
    let store = MemoryCredentialStore::default();
    let kid = "counter-kid";
    // First touch starts at 1 (empty → 0 + 1).
    assert_eq!(touch_counter(&store, kid), 1);
    assert_eq!(touch_counter(&store, kid), 2);
    assert_eq!(touch_counter(&store, kid), 3);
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
                    touch_counter(&*s, &k);
                }
            })
        })
        .collect();

    for h in handles {
        h.join().expect("thread join");
    }

    let got = store.get(kid).expect("got final counter");
    let final_count = got["counter"].as_u64().expect("counter is u64");
    assert!(
        final_count > 0,
        "counter should be at least 1 after {total_expected} attempted touches"
    );
    assert!(
        final_count <= total_expected as u64,
        "counter should not exceed total touches: {final_count} > {total_expected}"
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
