//! Synchronizer-token CSRF protection for cookie-authenticated form endpoints (T-AUTHGW-011).
//!
//! The auth gateway's enrolment, sign-in POST, and break-glass form endpoints authenticate
//! via the `__Host-` session cookie (T-AUTHGW-010, [`SessionManager`](crate::session::SessionManager)).
//! Cookies ride along on cross-site requests automatically, so a state-changing form POST
//! must carry a second credential the attacker cannot read: a **synchronizer token** bound
//! to the session.
//!
//! # Design
//!
//! * **Token source** — [`SynchronizerTokens::issue`] mints a fresh 256-bit random token
//!   (hex-encoded) per session, from `getrandom`, exactly like [`SessionManager`](crate::session::SessionManager)
//!   mints session IDs.
//! * **Binding** — tokens are stored server-side keyed by the SHA-256 hash of the raw
//!   session ID (the same at-rest convention as the session manager). Verification looks
//!   the session up first, so a token is only ever meaningful *for its own session*:
//!   a token stolen from another session (or from a previous session after a
//!   [`rotate`](SynchronizerTokens::rotate) fixation-defence rotation) is rejected.
//! * **Comparison** — presented tokens are compared against the stored token in
//!   constant time (SHA-256 of both values, then a data-independent byte-wise
//!   comparison), so a mismatch leaks nothing through timing.
//! * **Enforcement** — [`CsrfEnforcer::enforce`] is the single entry point the form
//!   endpoints (enrolment POST, sign-in POST, break-glass form) call with the session
//!   ID from the cookie and the token from the form field. Rejection always maps to
//!   **HTTP 403** and is audited as [`AuditEvent::CsrfReject`](crate::audit::AuditEvent::CsrfReject)
//!   with a located reason (`missing`, `mismatch`, or `unknown_session`) and the request
//!   path; audit write failures propagate fail-closed, per the audit contract.
//! * **Defence in depth** — [`session_cookie_header`] emits the session cookie with
//!   `SameSite=Lax` (plus `Secure`, `HttpOnly`, `Path=/`), which stops the majority of
//!   cross-site POSTs at the browser; the synchronizer token remains the primary control.
//!
//! Tokens expire after a TTL (default 2 h); an expired or never-issued token is a stale
//! token and is rejected. [`SynchronizerTokens::rotate`] rebinds the token to the new
//! session ID after a session rotation; [`SynchronizerTokens::invalidate`] drops the
//! binding on logout.
//!
//! OAuth `state` + PKCE for the code flow is the federated lane's concern (T-AUTHGW-020);
//! this module covers the cookie-authenticated form endpoints only.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use getrandom::fill;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::audit::{AuditEvent, AuditRecord, AuditSink, AuditSinkError};

/// Name of the session cookie the gateway sets for cookie-authenticated form endpoints.
///
/// The `__Host-` prefix additionally requires `Secure`, `Path=/`, and no `Domain`
/// attribute — see [`session_cookie_header`].
pub const SESSION_COOKIE_NAME: &str = "__Host-authgw_session";

/// Whether a request method is state-changing and therefore requires a CSRF token.
///
/// Safe methods (`GET`, `HEAD`, `OPTIONS`) are exempt; everything else the gateway's
/// form endpoints use (`POST`, `PUT`, `PATCH`, `DELETE`) must present a token.
pub fn requires_csrf(method: &str) -> bool {
    !matches!(
        method.to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS"
    )
}

/// Build the `Set-Cookie` value for the gateway session cookie.
///
/// Emits `__Host-authgw_session=<id>; Path=/; Secure; HttpOnly; SameSite=Lax`.
/// `SameSite=Lax` is defence in depth against cross-site POSTs; the synchronizer
/// token is the primary control. Cookie issuance from `Set-Cookie` responses is the
/// HTTP layer's responsibility (same boundary as
/// [`SessionManager::create`](crate::session::SessionManager::create)); this helper
/// fixes the attribute set so every endpoint emits the same hardened cookie.
pub fn session_cookie_header(session_id: &str) -> String {
    format!("{SESSION_COOKIE_NAME}={session_id}; Path=/; Secure; HttpOnly; SameSite=Lax")
}

/// A synchronizer CSRF token value (256 bits, hex-encoded).
///
/// Manual `Debug` redacts the value: tokens are secrets and must never reach logs.
#[derive(Clone, PartialEq, Eq)]
pub struct CsrfTokenValue {
    /// Token value (hex, 256 bits / 64 chars).
    pub value: String,
}

impl std::fmt::Debug for CsrfTokenValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CsrfTokenValue")
            .field("value", &"<redacted>")
            .finish()
    }
}

impl CsrfTokenValue {
    /// Mint a fresh 256-bit random token from the OS.
    fn mint() -> Self {
        let mut bytes = [0u8; 32];
        fill(&mut bytes).expect("getrandom failure");
        let value: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        Self { value }
    }
}

/// Why a CSRF check failed.
///
/// The variant maps to a located audit reason string; the HTTP status is always 403.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsrfRejectReason {
    /// No token was presented on the request at all.
    Missing,
    /// A token was presented but does not match the token issued for this session
    /// (stale — from a rotated/expired session — or forged/cross-site).
    Mismatch,
    /// No token has ever been issued for this session ID (unknown or long-gone session).
    UnknownSession,
}

impl CsrfRejectReason {
    /// The located reason string written into the audit `detail`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Mismatch => "mismatch",
            Self::UnknownSession => "unknown_session",
        }
    }
}

/// Errors from synchronizer-token verification.
#[derive(Debug, thiserror::Error)]
pub enum CsrfError {
    /// No CSRF token was presented on the request.
    #[error("CSRF token missing from request")]
    Missing,
    /// A token was presented but does not match the token issued for this session
    /// (stale or forged).
    #[error("CSRF token does not match the token issued for this session (stale or forged)")]
    Mismatch,
    /// No token has been issued for this session ID.
    #[error("no CSRF token issued for session: {0}")]
    UnknownSession(String),
    /// The token store lock was poisoned.
    #[error("CSRF token store error: {0}")]
    Store(String),
}

impl CsrfError {
    /// The reason code audited for this rejection.
    pub fn reason(&self) -> CsrfRejectReason {
        match self {
            Self::Missing => CsrfRejectReason::Missing,
            Self::Mismatch => CsrfRejectReason::Mismatch,
            Self::UnknownSession(_) => CsrfRejectReason::UnknownSession,
            Self::Store(_) => CsrfRejectReason::UnknownSession,
        }
    }

    /// The HTTP status a form endpoint returns on this rejection: always 403.
    pub fn status_code(&self) -> u16 {
        403
    }
}

/// One stored synchronizer token entry.
#[derive(Clone)]
struct Entry {
    /// Hex-encoded token value.
    token: String,
    /// Issued-at time (Unix seconds); entries older than the TTL are stale.
    issued_at: u64,
}

/// Server-side synchronizer-token store: one token per session, bound by session-ID hash.
///
/// In-memory like [`SessionManager`](crate::session::SessionManager); a restart forces
/// re-issuance (the form page that issued the token is stale, and the next `issue`
/// rebinds). Keyed by SHA-256 of the raw session ID, so raw IDs are never held at rest.
pub struct SynchronizerTokens {
    /// Tokens keyed by SHA-256 of the raw session ID.
    entries: RwLock<HashMap<[u8; 32], Entry>>,
    /// Token TTL: tokens older than this are stale and rejected.
    ttl: Duration,
}

impl SynchronizerTokens {
    /// Create a store with the given token TTL.
    pub fn new(ttl: Duration) -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            ttl,
        }
    }

    /// Issue (or reissue) the synchronizer token for a session, binding it to the
    /// session-ID hash. The HTTP layer embeds the returned value in the form page.
    pub fn issue(&self, session_id: &str) -> CsrfTokenValue {
        let token = CsrfTokenValue::mint();
        let entry = Entry {
            token: token.value.clone(),
            issued_at: now_secs(),
        };
        self.entries
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(session_hash(session_id), entry);
        token
    }

    /// Verify a presented token against the token issued for `session_id`.
    ///
    /// * [`CsrfError::UnknownSession`] — no token was ever issued for this session ID.
    /// * [`CsrfError::Missing`] — `presented` is `None` (no form field/header).
    /// * [`CsrfError::Mismatch`] — the presented token differs from the issued one,
    ///   or the issued token has outlived the TTL (stale); stale entries are dropped.
    ///
    /// Comparison is constant time (see [`constant_time_eq_str`]).
    pub fn verify(
        &self,
        session_id: &str,
        presented: Option<&str>,
    ) -> Result<CsrfTokenValue, CsrfError> {
        let hash = session_hash(session_id);
        let mut entries = self
            .entries
            .write()
            .map_err(|e| CsrfError::Store(e.to_string()))?;

        let entry = entries
            .get_mut(&hash)
            .ok_or_else(|| CsrfError::UnknownSession(session_id.to_string()))?;

        // Stale TTL check: drop the entry and report a stale token.
        if now_secs().saturating_sub(entry.issued_at) > self.ttl.as_secs() {
            entries.remove(&hash);
            return Err(CsrfError::Mismatch);
        }

        let presented = presented.ok_or(CsrfError::Missing)?;
        if constant_time_eq_str(&entry.token, presented) {
            Ok(CsrfTokenValue {
                value: entry.token.clone(),
            })
        } else {
            Err(CsrfError::Mismatch)
        }
    }

    /// Rebind the token after a session rotation (fixation defence): issue a fresh
    /// token under the new session ID and drop the old binding.
    ///
    /// Returns the new token, or [`CsrfError::UnknownSession`] if the old session had
    /// no token bound (nothing to rotate).
    pub fn rotate(
        &self,
        old_session_id: &str,
        new_session_id: &str,
    ) -> Result<CsrfTokenValue, CsrfError> {
        let mut entries = self
            .entries
            .write()
            .map_err(|e| CsrfError::Store(e.to_string()))?;
        let old_hash = session_hash(old_session_id);
        if !entries.contains_key(&old_hash) {
            return Err(CsrfError::UnknownSession(old_session_id.to_string()));
        }
        entries.remove(&old_hash);
        drop(entries);
        Ok(self.issue(new_session_id))
    }

    /// Drop the token binding for a session (logout). Idempotent.
    pub fn invalidate(&self, session_id: &str) {
        let _ = self.entries.write().map(|mut e| {
            e.remove(&session_hash(session_id));
        });
    }

    /// Remove entries older than the TTL. Call periodically from a background task.
    pub fn sweep_expired(&self) {
        let now = now_secs();
        let ttl = self.ttl.as_secs();
        if let Ok(mut entries) = self.entries.write() {
            entries.retain(|_, entry| now.saturating_sub(entry.issued_at) <= ttl);
        }
    }

    /// Number of live token entries (for metrics/debugging).
    pub fn len(&self) -> usize {
        self.entries.read().map(|e| e.len()).unwrap_or(0)
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for SynchronizerTokens {
    fn default() -> Self {
        Self::new(Duration::from_secs(2 * 60 * 60)) // 2 h token TTL
    }
}

/// Errors from [`CsrfEnforcer::enforce`].
#[derive(Debug, thiserror::Error)]
pub enum CsrfEnforcementError {
    /// The synchronizer check rejected the request.
    #[error(transparent)]
    Rejected(#[from] CsrfError),
    /// The request was rejected and the audit write failed (fail-closed per the
    /// audit contract: a rejection that cannot be audited is an error, not a pass).
    #[error("audit write failed on CSRF rejection: {0}")]
    Audit(#[from] AuditSinkError),
}

impl CsrfEnforcementError {
    /// The located audit reason for the rejection.
    pub fn reason(&self) -> CsrfRejectReason {
        match self {
            Self::Rejected(e) => e.reason(),
            Self::Audit(_) => CsrfRejectReason::Missing,
        }
    }

    /// The HTTP status the form endpoint returns: always 403.
    pub fn status_code(&self) -> u16 {
        403
    }
}

/// Enforcement entry point for cookie-authenticated form endpoints.
///
/// Holds the token store and an optional audit sink. [`enforce`](Self::enforce) is
/// what the enrolment POST, sign-in POST, and break-glass form handlers call: on
/// success it returns the matched token; on rejection it audits a
/// [`AuditEvent::CsrfReject`](crate::audit::AuditEvent::CsrfReject) record (hashed
/// session ID, request path, located reason) and returns a
/// [`CsrfEnforcementError`] whose [`status_code`](CsrfEnforcementError::status_code)
/// is 403.
pub struct CsrfEnforcer {
    tokens: SynchronizerTokens,
    audit: Option<Arc<dyn AuditSink>>,
}

impl CsrfEnforcer {
    /// Build an enforcer over a token store with an optional audit sink.
    pub fn new(tokens: SynchronizerTokens, audit: Option<Arc<dyn AuditSink>>) -> Self {
        Self { tokens, audit }
    }

    /// The underlying token store (for `issue`/`rotate`/`invalidate` from form GETs).
    pub fn tokens(&self) -> &SynchronizerTokens {
        &self.tokens
    }

    /// Enforce the synchronizer token on a state-changing form POST.
    ///
    /// * `session_id` — the raw session ID from the `__Host-` session cookie.
    /// * `path` — the request path, recorded in the audit `detail` so a rejection is
    ///   located to the endpoint that rejected it.
    /// * `presented` — the token from the form field (e.g. `csrf_token`), `None` if absent.
    ///
    /// Returns the matched token on success. On rejection: audits the reason and path
    /// and returns [`CsrfEnforcementError::Rejected`] (403); if the audit write itself
    /// fails, returns [`CsrfEnforcementError::Audit`] (fail-closed).
    pub fn enforce(
        &self,
        session_id: &str,
        path: &str,
        presented: Option<&str>,
    ) -> Result<CsrfTokenValue, CsrfEnforcementError> {
        match self.tokens.verify(session_id, presented) {
            Ok(token) => Ok(token),
            Err(err) => {
                if let Some(sink) = &self.audit {
                    let record = AuditRecord::new(AuditEvent::CsrfReject)
                        .session_id_hash(hex(&session_hash(session_id)))
                        .detail(json!({
                            "path": path,
                            "method": "POST",
                            "reason": err.reason().as_str(),
                        }));
                    sink.write(&record).map_err(CsrfEnforcementError::Audit)?;
                }
                Err(CsrfEnforcementError::Rejected(err))
            }
        }
    }
}

/// SHA-256 of a raw session ID — the at-rest key convention shared with
/// [`SessionManager`](crate::session::SessionManager).
fn session_hash(session_id: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(session_id.as_bytes());
    hasher.finalize().into()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Constant-time equality of two hex token strings.
///
/// Both values are hashed with SHA-256 first so the comparison is over two fixed-size
/// 32-byte digests: neither the token content nor its length influences the number of
/// compared bytes or early exits.
fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let da = Sha256::digest(a.as_bytes());
    let db = Sha256::digest(b.as_bytes());
    constant_time_eq(da.as_slice(), db.as_slice())
}

/// Data-independent byte-wise equality (no early exit on first difference).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    acc == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_basics() {
        assert!(constant_time_eq_str("abc", "abc"));
        assert!(!constant_time_eq_str("abc", "abd"));
        assert!(!constant_time_eq_str("abc", "abcd"));
        assert!(!constant_time_eq_str("", "a"));
        assert!(constant_time_eq_str("", ""));
    }

    #[test]
    fn requires_csrf_methods() {
        assert!(requires_csrf("POST"));
        assert!(requires_csrf("put"));
        assert!(requires_csrf("PATCH"));
        assert!(requires_csrf("DELETE"));
        assert!(!requires_csrf("GET"));
        assert!(!requires_csrf("head"));
        assert!(!requires_csrf("OPTIONS"));
    }

    #[test]
    fn cookie_header_has_hardened_attributes() {
        let h = session_cookie_header("sid123");
        assert!(h.starts_with("__Host-authgw_session=sid123; "));
        assert!(h.contains("Path=/"));
        assert!(h.contains("Secure"));
        assert!(h.contains("HttpOnly"));
        assert!(h.contains("SameSite=Lax"));
    }

    #[test]
    fn token_is_256_bit_hex() {
        let t = CsrfTokenValue::mint();
        assert_eq!(t.value.len(), 64);
        assert!(t.value.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(t.value, CsrfTokenValue::mint().value);
    }

    #[test]
    fn token_debug_is_redacted() {
        let t = CsrfTokenValue::mint();
        let dbg = format!("{t:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains(&t.value));
    }
}
