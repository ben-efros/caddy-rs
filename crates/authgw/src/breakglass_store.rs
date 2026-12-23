//! Break-glass credential store.
//!
//! A single JSON state file holds the break-glass arming state: an armed flag, a plaintext
//! credential code, an expiry timestamp, and a max-uses budget. The design goals:
//!
//! * **No in-memory cache.** Every public operation re-reads the state file from disk, so an
//!   `arm` performed by the CLI in another process becomes visible to a live gateway without
//!   reopening the store.
//! * **Cross-process locking.** Writes serialize on a sidecar lock file (`<state path>.lock`,
//!   a sibling of the state file) held under `flock(2)`: shared for reads, exclusive for
//!   writes. A fresh file descriptor is opened per operation because `flock` is per open file
//!   description — this also serializes threads that share one [`BreakGlassStore`] handle.
//!   The sidecar (rather than locking the state file itself) is required because persistence
//!   installs a *new* inode via atomic rename, which would orphan any lock held on the old
//!   file. On non-unix targets the lock degrades to a no-op shim (documented below).
//! * **Atomic rename install.** Writes serialize to a unique temp file (`.{pid}.{rand8}.tmp`,
//!   mode 0600, `create_new` so a symlink at the temp path is refused), `sync_all`, then
//!   `rename` over the state file and re-apply 0600. A crash mid-write never leaves a partial
//!   state file.
//! * **0600 permissions** on both the state file and the lock file; the credential lives in
//!   the file in plaintext and is redacted from `Debug` output.
//! * **Credential + audit probe.** [`BreakGlassStore::arm`] generates a Crockford-base32
//!   credential; [`BreakGlassStore::arm_with_audit`] probes an [`AuditSink`] fail-closed
//!   first (no credential in the probe record) so a broken audit path cannot arm the store.
//!   [`BreakGlassStore::arm_credential_with_audit`] does the same for operator-supplied
//!   credentials.
//!
//! Persistence rewrites the whole file via rename; the store keeps no append-mode handle.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

use crate::audit::AuditSink;

/// Errors from break-glass operations.
#[derive(Debug, Error)]
pub enum BreakGlassError {
    /// The store file could not be opened, created, or parsed.
    #[error("break-glass store open failed: {0}")]
    Open(String),
    /// A write to the store failed.
    #[error("break-glass write failed: {0}")]
    Write(String),
    /// Flushing the store failed.
    #[error("break-glass flush failed: {0}")]
    Flush(String),
    /// Serialization of break-glass state failed.
    #[error("break-glass serialization failed: {0}")]
    Serialize(String),
    /// The lock sidecar could not be opened or locked (flock/open failed).
    #[error("break-glass lock failed: {0}")]
    Lock(String),
    /// OS randomness could not be read (temp-file suffix or credential generation).
    #[error("break-glass randomness failed: {0}")]
    Random(String),
    /// A consume/state check found nothing armed.
    #[error("break-glass store not armed")]
    NotArmed,
    /// The break-glass expiry (`expires_at`, unix seconds) has passed.
    #[error("break-glass store expired at {0}")]
    Expired(u64),
    /// The break-glass store has no remaining uses.
    #[error("break-glass store exhausted")]
    Exhausted,
    /// The arm-time audit probe failed (fail-closed: the store was not armed).
    #[error("break-glass audit probe failed: {0}")]
    Audit(String),
}

/// Break-glass state persisted to disk as a single JSON object.
#[derive(Clone, Serialize, Deserialize)]
pub struct BreakGlassState {
    /// Whether break-glass is currently armed.
    pub armed: bool,
    /// The plaintext break-glass credential code. `None` when disarmed. The file is 0600;
    /// `Debug` redacts this field.
    #[serde(default)]
    pub credential: Option<String>,
    /// Unix seconds when the arm expires. 0 when disarmed.
    pub expires_at: u64,
    /// Maximum number of uses allowed while armed.
    pub max_uses: u32,
    /// Number of uses remaining.
    pub uses_remaining: u32,
    /// Unix seconds when the store was armed. 0 when disarmed.
    pub armed_at: u64,
}

impl BreakGlassState {
    /// The disarmed default state (also used when the file is empty or after disarm).
    fn disarmed() -> Self {
        Self {
            armed: false,
            credential: None,
            expires_at: 0,
            max_uses: 0,
            uses_remaining: 0,
            armed_at: 0,
        }
    }
}

/// Custom `Debug` that redacts the plaintext credential. The state file is 0600, but logs
/// and error dumps must not leak the code.
impl fmt::Debug for BreakGlassState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BreakGlassState")
            .field("armed", &self.armed)
            .field(
                "credential",
                &self.credential.as_ref().map(|_| "<redacted>"),
            )
            .field("expires_at", &self.expires_at)
            .field("max_uses", &self.max_uses)
            .field("uses_remaining", &self.uses_remaining)
            .field("armed_at", &self.armed_at)
            .finish()
    }
}

/// Break-glass credential store.
///
/// Holds only the state-file path: **no in-memory state cache** — every operation re-reads
/// the file from disk under a cross-process lock, so an arm performed elsewhere (e.g. by the
/// CLI) is visible without reopening. Writes are serialized under an exclusive `flock` on
/// the `<state path>.lock` sidecar and installed atomically via rename.
pub struct BreakGlassStore {
    path: PathBuf,
}

/// Custom `Debug` that shows only the path; never the state (which holds the credential).
impl fmt::Debug for BreakGlassStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BreakGlassStore")
            .field("path", &self.path)
            .field("state", &"<redacted>")
            .finish()
    }
}

impl BreakGlassStore {
    /// Open (or create) the break-glass store at `path`.
    ///
    /// Creates parent directories when needed, creates the state file and lock sidecar with
    /// mode 0600, and validates that any existing content parses as [`BreakGlassState`]
    /// (empty content is the disarmed default).
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, BreakGlassError> {
        let path = path.into();

        // Ensure parent directory exists (a bare filename has no usable parent).
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| BreakGlassError::Open(format!("{}: {e}", parent.display())))?;
            }
        }

        // Create the state file if missing, then enforce 0600 on every open (the file may
        // have been created earlier under a looser umask).
        let mut options = OpenOptions::new();
        options.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options
            .open(&path)
            .map_err(|e| BreakGlassError::Open(format!("{}: {e}", path.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| BreakGlassError::Open(format!("{}: {e}", path.display())))?;
        }

        drop(file);
        // Ensure the sidecar exists with 0600 as well (acquire_lock would create it lazily,
        // but pre-creating makes the 0600 invariant visible immediately).
        let lock = acquire_lock(&lock_path_for(&path), false).map_err(BreakGlassError::Lock)?;
        // Validate existing content parses under the read lock, so a corrupt file is located
        // at open time too. The result is not cached.
        read_state_file(&path)?;
        drop(lock);
        Ok(Self { path })
    }

    /// The state file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The sidecar lock file path: `<state path>.lock`, a sibling of the state file.
    fn lock_path(&self) -> PathBuf {
        lock_path_for(&self.path)
    }

    /// Acquire the exclusive write lock (a fresh fd per call; see the `lock` module).
    fn lock_exclusive(&self) -> Result<lock::StoreLock, BreakGlassError> {
        acquire_lock(&self.lock_path(), true).map_err(BreakGlassError::Lock)
    }

    /// Acquire the shared read lock.
    fn lock_shared(&self) -> Result<lock::StoreLock, BreakGlassError> {
        acquire_lock(&self.lock_path(), false).map_err(BreakGlassError::Lock)
    }

    /// Arm the store, generating a fresh 24-character credential code.
    ///
    /// Returns the plaintext code to hand to the operator. No audit record is written; use
    /// [`arm_with_audit`](Self::arm_with_audit) for the fail-closed probe.
    pub fn arm(&self, ttl: Duration, max_uses: u32) -> Result<String, BreakGlassError> {
        let credential = generate_credential()?;
        self.arm_inner(&credential, ttl, max_uses)?;
        Ok(credential)
    }

    /// Arm the store with an operator-supplied credential code.
    ///
    /// The code is stored as-is (no trimming). It must be non-empty; an empty code is
    /// rejected with [`BreakGlassError::Open`] since it would make the store armable but
    /// unverifiable.
    pub fn arm_with_credential(
        &self,
        code: &str,
        ttl: Duration,
        max_uses: u32,
    ) -> Result<(), BreakGlassError> {
        if code.is_empty() {
            return Err(BreakGlassError::Open(
                "arm with credential: credential is empty".to_string(),
            ));
        }
        self.arm_inner(code, ttl, max_uses)
    }

    /// Arm the store after probing an [`AuditSink`] fail-closed.
    ///
    /// Writes a [`BreakGlassStart`](crate::audit::AuditEvent::BreakGlassStart) probe record
    /// (`{"probe": true, "ttl_secs": N, "max_uses": N}` — no credential, it is a probe) and,
    /// if the write fails, returns [`BreakGlassError::Audit`] **without arming**. A broken
    /// audit path must not silently arm the store. The sink is responsible for durability;
    /// [`JsonlAuditSink`](crate::audit::JsonlAuditSink) flushes every write internally.
    /// Returns the generated plaintext credential code.
    pub fn arm_with_audit(
        &self,
        sink: &dyn AuditSink,
        ttl: Duration,
        max_uses: u32,
    ) -> Result<String, BreakGlassError> {
        let record = crate::audit::AuditRecord::new(crate::audit::AuditEvent::BreakGlassStart)
            .detail(json!({
                "probe": true,
                "ttl_secs": ttl.as_secs(),
                "max_uses": max_uses,
            }));
        sink.write(&record)
            .map_err(|e| BreakGlassError::Audit(e.to_string()))?;
        self.arm(ttl, max_uses)
    }

    /// Arm the store with an operator-supplied credential code after probing an [`AuditSink`]
    /// fail-closed.
    ///
    /// Writes a [`BreakGlassStart`](crate::audit::AuditEvent::BreakGlassStart) probe record
    /// (`{"probe": true, "ttl_secs": N, "max_uses": N}` — no credential, it is a probe) and,
    /// if the write fails, returns [`BreakGlassError::Audit`] **without arming**. A broken
    /// audit path must not silently arm the store. The code must be non-empty; an empty code
    /// is rejected with [`BreakGlassError::Open`]. Returns `()` — the caller already knows
    /// the code (it supplied it).
    pub fn arm_credential_with_audit(
        &self,
        code: &str,
        sink: &dyn AuditSink,
        ttl: Duration,
        max_uses: u32,
    ) -> Result<(), BreakGlassError> {
        if code.is_empty() {
            return Err(BreakGlassError::Open(
                "arm with credential and audit: credential is empty".to_string(),
            ));
        }
        let record = crate::audit::AuditRecord::new(crate::audit::AuditEvent::BreakGlassStart)
            .detail(json!({
                "probe": true,
                "ttl_secs": ttl.as_secs(),
                "max_uses": max_uses,
            }));
        sink.write(&record)
            .map_err(|e| BreakGlassError::Audit(e.to_string()))?;
        self.arm_with_credential(code, ttl, max_uses)
    }

    /// Shared arming body: lock EX, build the armed state, persist.
    fn arm_inner(
        &self,
        credential: &str,
        ttl: Duration,
        max_uses: u32,
    ) -> Result<(), BreakGlassError> {
        let _lock = self.lock_exclusive()?;
        let now = now_unix();
        let state = BreakGlassState {
            armed: true,
            credential: Some(credential.to_string()),
            expires_at: now + ttl.as_secs(),
            max_uses,
            uses_remaining: max_uses,
            armed_at: now,
        };
        self.persist(&state)
    }

    /// Disarm the store: clears the credential, expiry, and arm timestamp.
    ///
    /// Does not fail when already disarmed (idempotent); disarm is the operator's action —
    /// a consume on an expired/exhausted store does not auto-disarm (T-AUTHGW-024 decides
    /// the policy).
    pub fn disarm(&self) -> Result<(), BreakGlassError> {
        let _lock = self.lock_exclusive()?;
        self.persist(&BreakGlassState::disarmed())
    }

    /// Fresh read of the persisted state (shared lock).
    pub fn state(&self) -> Result<BreakGlassState, BreakGlassError> {
        let _lock = self.lock_shared()?;
        read_state_file(&self.path)
    }

    /// Whether the store is armed *and* not past its expiry. The expiry is evaluated, not
    /// just the flag, so an armed-but-expired store reads as not armed.
    pub fn is_armed(&self) -> Result<bool, BreakGlassError> {
        let state = self.state()?;
        Ok(state.armed && now_unix() < state.expires_at)
    }

    /// Validate and decrement one use: lock EX, re-read, validate, persist the new state.
    ///
    /// Returns the state *after* the decrement. A consume on an expired or exhausted store
    /// returns [`Expired`](BreakGlassError::Expired) / [`Exhausted`](BreakGlassError::Exhausted)
    /// and does **not** auto-disarm — whether a failed consume disarms is policy owned by the
    /// gateway (T-AUTHGW-024).
    pub fn consume(&self) -> Result<BreakGlassState, BreakGlassError> {
        let _lock = self.lock_exclusive()?;
        let state = read_state_file(&self.path)?;
        if !state.armed {
            return Err(BreakGlassError::NotArmed);
        }
        if now_unix() >= state.expires_at {
            return Err(BreakGlassError::Expired(state.expires_at));
        }
        if state.uses_remaining == 0 {
            return Err(BreakGlassError::Exhausted);
        }
        let new_state = BreakGlassState {
            uses_remaining: state.uses_remaining - 1,
            ..state
        };
        self.persist(&new_state)?;
        Ok(new_state)
    }

    /// Verify a presented credential code against the armed credential.
    ///
    /// Constant-time-ish: both codes must match in length and every byte is compared through
    /// a loop that does not short-circuit on content (no new dependency for a `subtle`
    /// crate). `false` when the store is disarmed or has no credential.
    pub fn verify_credential(&self, code: &str) -> Result<bool, BreakGlassError> {
        let state = self.state()?;
        let expected = match state.credential.as_deref() {
            Some(c) => c,
            None => return Ok(false),
        };
        Ok(constant_time_eq(code.as_bytes(), expected.as_bytes()))
    }

    /// Serialize `state` and install it atomically: unique 0600 temp file (`create_new`,
    /// so a symlink at the temp path is refused), write + `sync_all`, symlink-metadata
    /// check, `rename` over the state file, re-apply 0600. Mirrors
    /// `store_file::install_credential` but uses rename (replace semantics are safe because
    /// the exclusive lock is held for the whole read-modify-write).
    fn persist(&self, state: &BreakGlassState) -> Result<(), BreakGlassError> {
        let dir = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));

        let bytes = serde_json::to_vec_pretty(state)
            .map_err(|e| BreakGlassError::Serialize(e.to_string()))?;

        // Unique temp name: pid + 8 random hex chars.
        let mut suffix = [0u8; 4];
        getrandom::fill(&mut suffix).map_err(|e| {
            BreakGlassError::Random(format!("could not read randomness for temp file: {e}"))
        })?;
        let temp_path = dir.join(format!(
            ".{}.{:08x}.tmp",
            std::process::id(),
            u32::from_le_bytes(suffix)
        ));

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut temp_file = options.open(&temp_path).map_err(|e| {
            BreakGlassError::Write(format!(
                "could not create temp file {}: {e}",
                temp_path.display()
            ))
        })?;

        temp_file.write_all(&bytes).map_err(|e| {
            let _ = std::fs::remove_file(&temp_path);
            BreakGlassError::Write(format!(
                "could not write temp file {}: {e}",
                temp_path.display()
            ))
        })?;
        temp_file.sync_all().map_err(|e| {
            let _ = std::fs::remove_file(&temp_path);
            BreakGlassError::Flush(format!(
                "could not flush temp file {}: {e}",
                temp_path.display()
            ))
        })?;
        drop(temp_file);

        // Refuse a symlink that appeared at the temp path (create_new already refused one
        // at open; this catches a swap between open and rename).
        #[cfg(unix)]
        {
            if let Ok(meta) = std::fs::symlink_metadata(&temp_path) {
                if meta.file_type().is_symlink() {
                    let _ = std::fs::remove_file(&temp_path);
                    return Err(BreakGlassError::Write(format!(
                        "refusing to follow symlink at temp path {}",
                        temp_path.display()
                    )));
                }
            }
        }

        // Atomic install.
        std::fs::rename(&temp_path, &self.path).map_err(|e| {
            let _ = std::fs::remove_file(&temp_path);
            BreakGlassError::Write(format!(
                "could not rename {} -> {}: {e}",
                temp_path.display(),
                self.path.display()
            ))
        })?;
        let _ = std::fs::remove_file(&temp_path);

        // Ensure 0600 on the final file (rename preserves the temp's mode, but re-apply in
        // case a stale file with looser perms was in place).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600)).map_err(
                |e| {
                    BreakGlassError::Write(format!(
                        "could not set 0600 on {}: {e}",
                        self.path.display()
                    ))
                },
            )?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Cross-process locking
// ---------------------------------------------------------------------------

/// The sidecar lock path for a state file: `<state path>.lock`.
fn lock_path_for(state_path: &Path) -> PathBuf {
    let mut s = state_path.as_os_str().to_os_string();
    s.push(".lock");
    PathBuf::from(s)
}

/// Acquire an advisory lock on the sidecar lock file, creating it with mode 0600.
///
/// # Unix
/// `flock(2)` on a **fresh** fd per operation. Freshness is required: `flock` is per open
/// file description, so two threads sharing one `BreakGlassStore` only serialize when each
/// operation opens its own fd. The lock is released when the returned handle drops (fd
/// close). LOCK_SH for reads, LOCK_EX for writes.
///
/// # Non-unix
/// No-op shim with the same function names: the sidecar is still created, but there is no
/// advisory locking. Documented degradation — single-process correctness is unchanged
/// because every op still re-reads from disk.
#[cfg(unix)]
fn acquire_lock(path: &Path, exclusive: bool) -> Result<lock::StoreLock, String> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut options = OpenOptions::new();
    options.create(true).read(true).write(true).mode(0o600);
    let file = options
        .open(path)
        .map_err(|e| format!("could not open lock file {}: {e}", path.display()))?;
    let op = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    // SAFETY: `file` owns the fd for the lifetime of the lock, and `flock` operates on the
    // open file description (not the path), so no other thread can swap the fd underneath.
    let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("flock({}) failed: {err}", path.display()));
    }
    Ok(lock::StoreLock { file: Some(file) })
}

/// Non-unix no-op shim (see [`acquire_lock`]).
#[cfg(not(unix))]
fn acquire_lock(path: &Path, _exclusive: bool) -> Result<lock::StoreLock, String> {
    let mut options = OpenOptions::new();
    options.create(true).read(true).write(true);
    options
        .open(path)
        .map_err(|e| format!("could not open lock file {}: {e}", path.display()))?;
    Ok(lock::StoreLock { file: None })
}

/// An opaque held lock. On unix the fd's close releases the `flock`; on non-unix it is a
/// marker only.
mod lock {
    use std::fs::File;

    /// A held advisory lock on the sidecar file.
    pub(super) struct StoreLock {
        /// The locked fd, held alive solely for its `Drop` (close releases the `flock`).
        /// It is never read, hence the `dead_code` allow.
        #[allow(dead_code)]
        pub(super) file: Option<File>,
    }
}

// ---------------------------------------------------------------------------
// Credential generation (Crockford base32)
// ---------------------------------------------------------------------------

/// Crockford base32 alphabet (no I, L, O, U to avoid transcription ambiguity).
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Encode bytes as Crockford base32 (hand-rolled; no new dependency). 5-bit groups map to
/// alphabet indices; leftover bits are left-aligned in the final group.
fn crockford_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 8 / 5 + 1);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(CROCKFORD[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(CROCKFORD[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// Generate a credential: 15 random bytes -> 24 Crockford base32 chars, grouped as six
/// 4-character groups joined by `-` (e.g. `AB2C-D3E4-F5G6-H7J8-K9MN-PQRT`), 29 chars total.
fn generate_credential() -> Result<String, BreakGlassError> {
    let mut bytes = [0u8; 15];
    getrandom::fill(&mut bytes).map_err(|e| {
        BreakGlassError::Random(format!("could not read OS randomness for credential: {e}"))
    })?;
    let encoded = crockford_encode(&bytes);
    debug_assert_eq!(encoded.len(), 24);
    let grouped: Vec<&str> = encoded
        .as_bytes()
        .chunks(4)
        .map(|chunk| std::str::from_utf8(chunk).expect("ascii alphabet"))
        .collect();
    Ok(grouped.join("-"))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Current unix time in seconds (0 on clock skew before the epoch).
fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// Read and parse the state file. Empty content is the disarmed default; a parse failure
/// names the file.
fn read_state_file(path: &Path) -> Result<BreakGlassState, BreakGlassError> {
    let file =
        File::open(path).map_err(|e| BreakGlassError::Open(format!("{}: {e}", path.display())))?;
    let mut content = String::new();
    BufReader::new(file)
        .read_to_string(&mut content)
        .map_err(|e| BreakGlassError::Open(format!("{}: {e}", path.display())))?;
    if content.trim().is_empty() {
        return Ok(BreakGlassState::disarmed());
    }
    serde_json::from_str(&content).map_err(|e| {
        BreakGlassError::Open(format!(
            "could not parse state file {}: {e}",
            path.display()
        ))
    })
}

/// Length-checked, short-circuit-free byte comparison (constant-time-ish, no new deps).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn test_store(tag: &str) -> (BreakGlassStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(format!("{tag}.json"));
        let store = BreakGlassStore::open(&path).expect("open");
        (store, dir)
    }

    #[test]
    fn open_creates_file_with_0600_permissions() {
        let (store, _dir) = test_store("perms");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [store.path().to_path_buf(), store.lock_path()] {
                let mode = std::fs::symlink_metadata(&p)
                    .expect("stat")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600, "{} should be 0600", p.display());
            }
        }
    }

    #[test]
    fn arm_and_disarm() {
        let (store, _dir) = test_store("arm");
        let code = store.arm(Duration::from_secs(300), 10).expect("arm");
        // 6 groups of 4 joined by '-': 4*6 + 5 = 29 chars.
        assert_eq!(code.len(), 29, "code: {code}");
        assert_eq!(code.matches('-').count(), 5);
        let state = store.state().expect("state");
        assert!(state.armed);
        assert_eq!(state.credential.as_deref(), Some(code.as_str()));
        assert_eq!(state.uses_remaining, 10);
        assert_eq!(state.max_uses, 10);
        assert!(state.expires_at > 0 && state.armed_at > 0);

        store.disarm().expect("disarm");
        let state = store.state().expect("state");
        assert!(!state.armed);
        assert_eq!(state.credential, None);
        assert_eq!(state.expires_at, 0);
        assert_eq!(state.armed_at, 0);
    }

    #[test]
    fn consume_decrements_uses() {
        let (store, _dir) = test_store("consume");
        store.arm(Duration::from_secs(300), 3).expect("arm");
        assert_eq!(store.consume().expect("c1").uses_remaining, 2);
        assert_eq!(store.consume().expect("c2").uses_remaining, 1);
        assert_eq!(store.consume().expect("c3").uses_remaining, 0);
        match store.consume() {
            Err(BreakGlassError::Exhausted) => {}
            other => panic!("expected Exhausted, got {other:?}"),
        }
    }

    #[test]
    fn expired_store_rejects_consume() {
        let (store, _dir) = test_store("expired");
        // ttl 0s: expires_at == armed_at == now, so `now >= expires_at` holds immediately.
        store
            .arm_with_credential("ABCD-1234", Duration::from_secs(0), 5)
            .expect("arm");
        match store.consume() {
            Err(BreakGlassError::Expired(_)) => {}
            other => panic!("expected Expired, got {other:?}"),
        }
        assert!(!store.is_armed().expect("is_armed"));
    }

    #[test]
    fn not_armed_rejects_consume() {
        let (store, _dir) = test_store("notarmed");
        match store.consume() {
            Err(BreakGlassError::NotArmed) => {}
            other => panic!("expected NotArmed, got {other:?}"),
        }
    }

    #[test]
    fn concurrent_consumes_do_not_lose_updates() {
        let (store, _dir) = test_store("concurrent");
        store.arm(Duration::from_secs(300), 50).expect("arm");

        let successes = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..10 {
                scope.spawn(|| {
                    for _ in 0..10 {
                        if store.consume().is_ok() {
                            successes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                });
            }
        });

        assert_eq!(successes.load(std::sync::atomic::Ordering::SeqCst), 50);
        let state = store.state().expect("state");
        assert_eq!(state.uses_remaining, 0);
    }

    #[test]
    fn debug_redacts_state() {
        let (store, _dir) = test_store("redact");
        store
            .arm_with_credential("SEKR-ET-RE-D-ED", Duration::from_secs(300), 5)
            .expect("arm");
        let store_dbg = format!("{store:?}");
        let state_dbg = format!("{:?}", store.state().expect("state"));
        for dbg in [&store_dbg, &state_dbg] {
            assert!(!dbg.contains("SEKR"), "leaked in: {dbg}");
            assert!(dbg.contains("<redacted>"), "missing marker in: {dbg}");
        }
    }

    #[test]
    fn verify_credential_roundtrip() {
        let (store, _dir) = test_store("verify");
        let code = store.arm(Duration::from_secs(300), 5).expect("arm");
        assert!(store.verify_credential(&code).expect("verify"));
        assert!(!store
            .verify_credential("0000-0000-0000-0000-0000-0000")
            .expect("verify"));
        // Wrong length, same prefix: must not match.
        assert!(!store.verify_credential(&code[..28]).expect("verify"));
        store.disarm().expect("disarm");
        assert!(!store.verify_credential(&code).expect("verify"));
    }

    #[test]
    fn arm_credential_with_audit_stores_supplied_code() {
        let (store, dir) = test_store("cred_audit");
        let audit_path = dir.path().join("audit.jsonl");
        let sink = crate::audit::JsonlAuditSink::open(&audit_path).expect("open audit sink");

        store
            .arm_credential_with_audit("MY-OP-SUPPLIED-CODE", &sink, Duration::from_secs(300), 7)
            .expect("arm with audit");

        // The supplied code is stored, not a generated one.
        let state = store.state().expect("state");
        assert!(state.armed);
        assert_eq!(state.credential.as_deref(), Some("MY-OP-SUPPLIED-CODE"));
        assert_eq!(state.max_uses, 7);
        assert_eq!(state.uses_remaining, 7);

        // The audit probe was written with probe metadata.
        let contents = std::fs::read_to_string(&audit_path).expect("read audit file");
        let parsed: serde_json::Value = serde_json::from_str(contents.trim()).expect("parse JSONL");
        assert_eq!(parsed["event"], "break_glass_start");
        assert_eq!(parsed["detail"]["probe"], true);
        assert_eq!(parsed["detail"]["ttl_secs"], 300);
        assert_eq!(parsed["detail"]["max_uses"], 7);
        assert!(parsed["ts"].is_string());
    }

    #[test]
    fn arm_credential_with_audit_fail_closed_on_audit_error() {
        let (store, _dir) = test_store("cred_audit_fail");

        // A sink whose write always fails → fail-closed: store must not be armed.
        struct FailingSink;
        impl crate::audit::AuditSink for FailingSink {
            fn write(
                &self,
                _record: &crate::audit::AuditRecord,
            ) -> Result<(), crate::audit::AuditSinkError> {
                Err(crate::audit::AuditSinkError::Write(
                    "simulated audit failure".to_string(),
                ))
            }
        }

        let sink = FailingSink;
        match store.arm_credential_with_audit(
            "MY-OP-SUPPLIED-CODE",
            &sink,
            Duration::from_secs(300),
            7,
        ) {
            Err(BreakGlassError::Audit(_)) => {}
            other => panic!("expected Audit error, got {other:?}"),
        }

        // Store must NOT be armed.
        let state = store.state().expect("state");
        assert!(!state.armed);
        assert_eq!(state.credential, None);
    }

    #[test]
    fn crockford_encoder() {
        // 15 bytes -> exactly 24 chars.
        let bytes: Vec<u8> = (0..15).collect();
        assert_eq!(crockford_encode(&bytes).len(), 24);
        // 8 bits -> two 5-bit groups, the second left-aligned: "00".
        assert_eq!(crockford_encode(&[0x00]), "00");
        // 0xF8: first group 0b11111 -> 'Z'; the 3 leftover bits left-aligned -> '0'.
        assert_eq!(crockford_encode(&[0xF8]), "Z0");
        assert_eq!(
            crockford_encode(&[0xFF, 0x00, 0x00, 0x00, 0x00, 0x01]).len(),
            10
        );
    }
}
