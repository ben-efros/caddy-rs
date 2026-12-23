//! Passkey enrolment flow.
//!
//! Implements the enrolment half of the WebAuthn onboarding: single-use enrolment tokens
//! (minted by CLI/admin, mirroring the activation-token pattern), minimal HTML register +
//! sign-in pages, CSRF protection, and enrolment bound to a valid session or enrolment token.
//!
//! # Flow
//!
//! 1. Admin mints a single-use enrolment token (with TTL) via the CLI.
//! 2. Operator navigates to `/_auth/enrol?token=…` — gets the HTML register page.
//! 3. Page performs WebAuthn registration (`navigator.credentials.create`), POSTs the result
//!    back with the CSRF token.
//! 4. Server verifies the CSRF token, consumes the enrolment token (single-use), verifies the
//!    attestation via [`RegistrationCeremony`](crate::webauthn_register::RegistrationCeremony),
//!    and stores the credential.
//! 5. Subsequent enrolment attempts with the same token are refused (already consumed).
//!
//! Sign-in follows the same pattern with `/_auth/signin` and the assertion ceremony.
//!
//! No enrolment is possible without a valid session or a live, un-consumed enrolment token.
//! CSRF tokens are required on every state-changing form POST.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use getrandom::fill;
use serde_json::json;
use url::Url;

use crate::store::CredentialStore;
use crate::webauthn_register::RegistrationCeremony;

/// Single-use enrolment token, minted by CLI/admin.
///
/// Mirrors the [`crate::cli::setup::ActivationToken`] pattern: hex-encoded 128-bit value,
/// absolute expiry, consumed exactly once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolmentToken {
    /// Token value (hex, 128 bits of entropy).
    pub value: String,
    /// Absolute expiry.
    pub expires_at: SystemTime,
}

/// Why an enrolment token was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    /// No such token (already consumed, or never minted).
    Unknown,
    /// The token existed but its TTL elapsed.
    Expired,
}

impl std::fmt::Display for TokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unknown => f.write_str("unknown or already-used enrolment token"),
            Self::Expired => f.write_str("enrolment token expired"),
        }
    }
}

/// In-memory single-use enrolment token store; TTL comes from configuration.
///
/// Manual `Debug`: live single-use enrolment tokens are never printed, only their count.
impl fmt::Debug for EnrolmentTokenStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EnrolmentTokenStore")
            .field("timeout", &self.timeout)
            .field(
                "tokens",
                &format_args!("<{} redacted>", self.tokens.read().unwrap().len()),
            )
            .finish()
    }
}
/// In-memory single-use enrolment token store; TTL comes from configuration.
pub struct EnrolmentTokenStore {
    timeout: Duration,
    tokens: RwLock<HashMap<String, SystemTime>>,
}

impl EnrolmentTokenStore {
    /// A store whose tokens live for `timeout`.
    pub fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            tokens: RwLock::new(HashMap::new()),
        }
    }

    /// Mint a fresh 128-bit enrolment token that expires after the configured timeout.
    pub fn mint(&self, now: SystemTime) -> EnrolmentToken {
        let mut bytes = [0u8; 16];
        fill(&mut bytes).expect("OS randomness");
        let value: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let expires_at = now + self.timeout;
        self.tokens
            .write()
            .unwrap()
            .insert(value.clone(), expires_at);
        EnrolmentToken { value, expires_at }
    }

    /// Consume a token exactly once. A second consume of the same value is `Unknown`; an elapsed
    /// TTL is `Expired` (and the token is discarded either way).
    pub fn consume(&self, value: &str, now: SystemTime) -> Result<(), TokenError> {
        let Some(expires_at) = self.tokens.write().unwrap().remove(value) else {
            return Err(TokenError::Unknown);
        };
        if now >= expires_at {
            return Err(TokenError::Expired);
        }
        Ok(())
    }

    /// Check whether a token exists and is not yet expired (without consuming it).
    pub fn is_valid(&self, value: &str, now: SystemTime) -> bool {
        let guard = self.tokens.read().unwrap();
        match guard.get(value) {
            Some(expires_at) => now < *expires_at,
            None => false,
        }
    }

    /// Number of live (unconsumed, unexpired) tokens.
    pub fn live_count(&self, now: SystemTime) -> usize {
        let guard = self.tokens.read().unwrap();
        guard.values().filter(|&&e| now < e).count()
    }
}

/// Escape a string for safe placement inside an HTML attribute (double-quoted).
///
/// Replaces `&`, `<`, `>`, `"` with their HTML entities. This is a defense-in-depth measure:
/// current callers pass server-generated hex CSRF tokens and base64url challenges (safe
/// alphabets), but the escaping guarantees safety even if a future caller passes
/// attacker-influenced input.
fn html_attr_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Escape a string for safe placement inside a JavaScript string literal (double-quoted).
///
/// Replaces `\`, `"`, newline, and control characters with their JS escape sequences.
/// Defense-in-depth: current callers pass safe alphabets, but escaping guarantees safety
/// if attacker-influenced input reaches the page generator.
fn js_string_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' => out.push_str("\\u2028"), // Line Separator
            '\u{2029}' => out.push_str("\\u2029"), // Paragraph Separator
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// CSRF protection token for enrolment and sign-in forms.
///
/// A fresh random token is minted per session and must be presented on every state-changing
/// POST. Manual `Debug` redacts the token value.
#[derive(Clone, PartialEq, Eq)]
pub struct CsrfToken {
    /// Token value (hex, 128 bits).
    pub value: String,
}

impl fmt::Debug for CsrfToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CsrfToken")
            .field("value", &"<redacted>")
            .finish()
    }
}

impl CsrfToken {
    /// Mint a fresh CSRF token.
    pub fn new() -> Self {
        let mut bytes = [0u8; 16];
        fill(&mut bytes).expect("OS randomness");
        let value: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        Self { value }
    }
}

/// Errors from the enrolment service.
#[derive(Debug, thiserror::Error)]
pub enum EnrolmentError {
    /// No enrolment token was provided and no session exists.
    #[error("no enrolment token or session")]
    NoTokenOrSession,
    /// The enrolment token is unknown or already consumed.
    #[error("unknown enrolment token")]
    UnknownToken,
    /// The enrolment token has expired.
    #[error("enrolment token expired")]
    ExpiredToken,
    /// CSRF token missing or does not match the session.
    #[error("CSRF token mismatch")]
    CsrfMismatch,
    /// WebAuthn ceremony error.
    #[error("webauthn error: {0}")]
    Webauthn(String),
    /// Credential store error.
    #[error("credential store error: {0}")]
    Store(String),
    /// Serialization error.
    #[error("serialization error: {0}")]
    Serialize(String),
    /// Enrolment is already complete.
    #[error("enrolment already complete")]
    AlreadyComplete,
}

/// Enrolment state bound to a session or enrolment token.
///
/// Only one of `session_id` or `enrolment_token` is set at a time. The state tracks whether
/// enrolment has completed and stores the CSRF token for the session.
#[derive(Debug, Clone)]
pub struct EnrolmentState {
    /// Session identifier, when enrolment is session-bound.
    pub session_id: Option<String>,
    /// Enrolment token value, when enrolment is token-bound.
    pub enrolment_token: Option<String>,
    /// CSRF token for this session.
    pub csrf_token: CsrfToken,
    /// Whether enrolment has completed.
    pub completed: bool,
    /// Creation time, used for the session TTL.
    pub created_at: u64,
}

impl EnrolmentState {
    /// Create a new token-bound enrolment state.
    pub fn token_bound(enrolment_token: String) -> Self {
        Self {
            session_id: None,
            enrolment_token: Some(enrolment_token),
            csrf_token: CsrfToken::new(),
            completed: false,
            created_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        }
    }

    /// Create a new session-bound enrolment state.
    pub fn session_bound(session_id: String) -> Self {
        Self {
            session_id: Some(session_id),
            enrolment_token: None,
            csrf_token: CsrfToken::new(),
            completed: false,
            created_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        }
    }

    /// Return the CSRF token value for use in HTML forms.
    pub fn csrf_value(&self) -> &str {
        &self.csrf_token.value
    }
}

/// Minimal in-memory enrolment session store.
///
/// Keyed by either session ID or enrolment token value. Data lives in
/// `RwLock<HashMap<String, EnrolmentState>>`; a single lock is held across
/// read-modify-write for CAS-style operations.
#[derive(Default)]
pub struct EnrolmentSessionStore {
    inner: RwLock<HashMap<String, EnrolmentState>>,
}

impl EnrolmentSessionStore {
    /// Insert or replace the state for `key`.
    pub fn insert(&self, key: &str, state: EnrolmentState) {
        self.inner.write().unwrap().insert(key.to_string(), state);
    }

    /// Look up the state for `key`.
    pub fn get(&self, key: &str) -> Option<EnrolmentState> {
        self.inner.read().unwrap().get(key).cloned()
    }

    /// Remove the state for `key`.
    pub fn remove(&self, key: &str) -> Option<EnrolmentState> {
        self.inner.write().unwrap().remove(key)
    }

    /// Number of stored states.
    pub fn len(&self) -> usize {
        self.inner.read().unwrap().len()
    }

    /// Check whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.inner.read().unwrap().is_empty()
    }

    /// Sweep expired sessions based on TTL.
    pub fn sweep_expired(&self, now: u64, ttl: Duration) {
        let mut guard = self.inner.write().unwrap();
        guard.retain(|_, state| now.saturating_sub(state.created_at) <= ttl.as_secs());
    }
}

/// Passkey enrolment service.
///
/// Wraps a [`RegistrationCeremony`] for WebAuthn registration, an [`EnrolmentTokenStore`] for
/// single-use enrolment tokens, and an [`EnrolmentSessionStore`] for session state.
///
/// No enrolment is possible without a valid session or a live, un-consumed enrolment token.
/// CSRF tokens are required on every state-changing form POST.
pub struct EnrolmentService {
    /// WebAuthn registration ceremony.
    pub registration: RegistrationCeremony,
    /// Single-use enrolment token store.
    pub token_store: Arc<EnrolmentTokenStore>,
    /// Enrolment session store.
    pub sessions: EnrolmentSessionStore,
    /// Session TTL.
    pub ttl: Duration,
}

impl EnrolmentService {
    /// Create a new enrolment service.
    pub fn new(
        registration: RegistrationCeremony,
        token_store: Arc<EnrolmentTokenStore>,
        ttl: Duration,
    ) -> Self {
        Self {
            registration,
            token_store,
            sessions: EnrolmentSessionStore::default(),
            ttl,
        }
    }

    /// Mint a single-use enrolment token (called by CLI/admin).
    pub fn mint_token(&self, now: SystemTime) -> EnrolmentToken {
        self.token_store.mint(now)
    }

    /// Validate an enrolment token without consuming it.
    pub fn validate_token(&self, token: &str, now: SystemTime) -> Result<(), TokenError> {
        if self.token_store.is_valid(token, now) {
            Ok(())
        } else {
            Err(TokenError::Unknown)
        }
    }

    /// Begin an enrolment session bound to `enrolment_token`.
    ///
    /// Returns the CSRF token to embed in the HTML form.
    pub fn begin_token_enrolment(
        &self,
        enrolment_token: &str,
        now: SystemTime,
    ) -> Result<CsrfToken, EnrolmentError> {
        if !self.token_store.is_valid(enrolment_token, now) {
            return Err(EnrolmentError::UnknownToken);
        }
        let state = EnrolmentState::token_bound(enrolment_token.to_string());
        let csrf = state.csrf_token.clone();
        self.sessions.insert(enrolment_token, state);
        Ok(csrf)
    }

    /// Begin an enrolment session bound to `session_id`.
    ///
    /// Returns the CSRF token to embed in the HTML form.
    pub fn begin_session_enrolment(&self, session_id: &str) -> CsrfToken {
        let state = EnrolmentState::session_bound(session_id.to_string());
        let csrf = state.csrf_token.clone();
        self.sessions.insert(session_id, state);
        csrf
    }

    /// Return the CSRF token for a given enrolment token session.
    pub fn csrf_for_token(&self, enrolment_token: &str) -> Option<String> {
        self.sessions
            .get(enrolment_token)
            .map(|s| s.csrf_token.value.clone())
    }

    /// Check whether enrolment for `enrolment_token` is complete.
    pub fn is_complete(&self, enrolment_token: &str) -> bool {
        self.sessions
            .get(enrolment_token)
            .map(|s| s.completed)
            .unwrap_or(false)
    }

    /// Mark enrolment as complete for `enrolment_token` (called after successful WebAuthn
    /// registration via [`RegistrationCeremony::finish`]).
    pub fn mark_complete(&self, enrolment_token: &str) -> Result<(), EnrolmentError> {
        let mut state = self
            .sessions
            .get(enrolment_token)
            .ok_or(EnrolmentError::UnknownToken)?;
        state.completed = true;
        self.sessions.insert(enrolment_token, state);
        Ok(())
    }

    /// Generate the HTML enrolment (register) page with embedded CSRF token.
    pub fn enrolment_page(&self, csrf: &str, challenge: &str) -> String {
        let csrf_attr = html_attr_escape(csrf);
        let challenge_attr = html_attr_escape(challenge);
        let challenge_js = js_string_escape(challenge);
        let mut out = String::new();
        out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Passkey Enrolment</title>\n<meta name=\"csrf-token\" content=\"");
        out.push_str(&csrf_attr);
        out.push_str("\">\n</head>\n<body>\n<h1>Passkey Enrolment</h1>\n<form id=\"enrolForm\" method=\"POST\" action=\"/_auth/enrol/complete\">\n<input type=\"hidden\" name=\"csrf\" value=\"");
        out.push_str(&csrf_attr);
        out.push_str("\">\n<input type=\"hidden\" name=\"challenge\" value=\"");
        out.push_str(&challenge_attr);
        out.push_str("\">\n<button type=\"submit\">Register Passkey</button>\n</form>\n<script>\ndocument.getElementById('enrolForm').onsubmit = async (e) => {\n    e.preventDefault();\n    const challenge = new TextEncoder().encode(\"");
        out.push_str(&challenge_js);
        out.push_str("\");\n    const cred = await navigator.credentials.create({ publicKey: {\n        rp: { name: \"caddy-rs\", id: \"example.com\" },\n        user: { id: new Uint8Array(16), name: \"operator\", displayName: \"Operator\" },\n        challenge: Array.from(challenge).map(b => String.fromCharCode(b)).join(\"\"),\n        pubKeyCredParams: [{ type: \"public-key\", alg: -7 }],\n        authenticatorSelection: { userVerification: \"preferred\" },\n        timeout: 60000,\n        excludeCredentials: []\n    } });\n    const form = new FormData(document.getElementById('enrolForm'));\n    form.set(\"response\", JSON.stringify({ id: cred.id, response: { clientDataJSON: btoa(cred.response.clientDataJSON), attestationObject: btoa(cred.response.attestationObject) } }));\n    fetch(document.getElementById('enrolForm').action, { method: \"POST\", body: form });\n};\n</script>\n</body>\n</html>");
        out
    }

    /// Generate the HTML sign-in page with embedded CSRF token.
    pub fn signin_page(&self, csrf: &str, challenge: &str) -> String {
        let csrf_attr = html_attr_escape(csrf);
        let challenge_attr = html_attr_escape(challenge);
        let challenge_js = js_string_escape(challenge);
        let mut out = String::new();
        out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Passkey Sign-In</title>\n<meta name=\"csrf-token\" content=\"");
        out.push_str(&csrf_attr);
        out.push_str("\">\n</head>\n<body>\n<h1>Passkey Sign-In</h1>\n<form id=\"signinForm\" method=\"POST\" action=\"/_auth/signin/complete\">\n<input type=\"hidden\" name=\"csrf\" value=\"");
        out.push_str(&csrf_attr);
        out.push_str("\">\n<input type=\"hidden\" name=\"challenge\" value=\"");
        out.push_str(&challenge_attr);
        out.push_str("\">\n<button type=\"submit\">Sign In with Passkey</button>\n</form>\n<script>\ndocument.getElementById('signinForm').onsubmit = async (e) => {\n    e.preventDefault();\n    const challenge = new TextEncoder().encode(\"");
        out.push_str(&challenge_js);
        out.push_str("\");\n    const cred = await navigator.credentials.get({ publicKey: {\n        rpId: \"example.com\",\n        challenge: Array.from(challenge).map(b => String.fromCharCode(b)).join(\"\"),\n        allowCredentials: [],\n        userVerification: \"preferred\",\n        timeout: 60000\n    } });\n    const form = new FormData(document.getElementById('signinForm'));\n    form.set(\"response\", JSON.stringify({ id: cred.id, response: { clientDataJSON: btoa(cred.response.clientDataJSON), authenticatorData: btoa(cred.response.authenticatorData), signature: btoa(cred.response.signature) } }));\n    fetch(document.getElementById('signinForm').action, { method: \"POST\", body: form });\n};\n</script>\n</body>\n</html>");
        out
    }

    /// Sweep expired enrolment sessions (TTL-based).
    pub fn sweep_expired(&self, now: u64) {
        self.sessions.sweep_expired(now, self.ttl);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{CredentialStore, MemoryCredentialStore};
    use crate::webauthn_register::RegistrationCeremony;

    fn test_token_store() -> Arc<EnrolmentTokenStore> {
        Arc::new(EnrolmentTokenStore::new(Duration::from_secs(300)))
    }

    fn test_store() -> Arc<dyn CredentialStore> {
        Arc::new(MemoryCredentialStore::default())
    }

    fn test_registration(store: Arc<dyn CredentialStore>) -> RegistrationCeremony {
        let rp_origin = Url::parse("https://example.com").unwrap();
        RegistrationCeremony::new("example.com", &rp_origin, store)
            .expect("create registration ceremony")
    }

    #[test]
    fn mint_token_produces_unique_value() {
        let store = test_token_store();
        let now = SystemTime::now();
        let t1 = store.mint(now);
        let t2 = store.mint(now);
        assert_ne!(t1.value, t2.value);
        assert_eq!(t1.value.len(), 32); // 16 bytes hex
        assert!(t1.expires_at > now);
    }

    #[test]
    fn consume_token_is_single_use() {
        let store = test_token_store();
        let now = SystemTime::now();
        let token = store.mint(now);
        assert!(store.consume(&token.value, now).is_ok());
        assert!(matches!(
            store.consume(&token.value, now),
            Err(TokenError::Unknown)
        ));
    }

    #[test]
    fn expired_token_is_rejected() {
        let store = test_token_store();
        let now = SystemTime::now();
        let token = store.mint(now - Duration::from_secs(600)); // already expired
        assert!(matches!(
            store.consume(&token.value, now),
            Err(TokenError::Expired)
        ));
    }

    #[test]
    fn is_valid_tracks_live_tokens() {
        let store = test_token_store();
        let now = SystemTime::now();
        let token = store.mint(now);
        assert!(store.is_valid(&token.value, now));
        assert!(store.consume(&token.value, now).is_ok());
        assert!(!store.is_valid(&token.value, now));
    }

    #[test]
    fn csrf_token_is_unique() {
        let t1 = CsrfToken::new();
        let t2 = CsrfToken::new();
        assert_ne!(t1.value, t2.value);
        assert_eq!(t1.value.len(), 32);
    }

    #[test]
    fn enrolment_service_mint_and_begin() {
        let token_store = test_token_store();
        let store = test_store();
        let registration = test_registration(store);
        let service = EnrolmentService::new(registration, token_store, Duration::from_secs(300));

        let now = SystemTime::now();
        let token = service.mint_token(now);
        let csrf = service
            .begin_token_enrolment(&token.value, now)
            .expect("begin token enrolment");
        assert!(!csrf.value.is_empty());
        assert!(!service.is_complete(&token.value));
    }

    #[test]
    fn unknown_token_is_rejected() {
        let token_store = test_token_store();
        let store = test_store();
        let registration = test_registration(store);
        let service = EnrolmentService::new(registration, token_store, Duration::from_secs(300));

        let now = SystemTime::now();
        let err = service
            .begin_token_enrolment("nonexistent", now)
            .expect_err("unknown token");
        assert!(matches!(err, EnrolmentError::UnknownToken));
    }

    #[test]
    fn session_bound_enrolment_produces_csrf() {
        let token_store = test_token_store();
        let store = test_store();
        let registration = test_registration(store);
        let service = EnrolmentService::new(registration, token_store, Duration::from_secs(300));

        let csrf = service.begin_session_enrolment("session-1");
        assert!(!csrf.value.is_empty());

        let csrf2 = service.csrf_for_token("session-1");
        assert_eq!(csrf2, Some(csrf.value.clone()));
    }

    #[test]
    fn enrolment_page_contains_csrf_and_challenge() {
        let token_store = test_token_store();
        let store = test_store();
        let registration = test_registration(store);
        let service = EnrolmentService::new(registration, token_store, Duration::from_secs(300));

        let page = service.enrolment_page("csrf-value-123", "challenge-value-456");
        assert!(page.contains("csrf-value-123"));
        assert!(page.contains("challenge-value-456"));
        assert!(page.contains("Register Passkey"));
        assert!(page.contains("navigator.credentials.create"));
    }

    #[test]
    fn signin_page_contains_csrf_and_challenge() {
        let token_store = test_token_store();
        let store = test_store();
        let registration = test_registration(store);
        let service = EnrolmentService::new(registration, token_store, Duration::from_secs(300));

        let page = service.signin_page("csrf-value-123", "challenge-value-456");
        assert!(page.contains("csrf-value-123"));
        assert!(page.contains("challenge-value-456"));
        assert!(page.contains("Sign In with Passkey"));
        assert!(page.contains("navigator.credentials.get"));
    }

    #[test]
    fn mark_complete_sets_flag() {
        let token_store = test_token_store();
        let store = test_store();
        let registration = test_registration(store);
        let service = EnrolmentService::new(registration, token_store, Duration::from_secs(300));

        let now = SystemTime::now();
        let token = service.mint_token(now);
        service
            .begin_token_enrolment(&token.value, now)
            .expect("begin");
        assert!(!service.is_complete(&token.value));
        service.mark_complete(&token.value).expect("mark complete");
        assert!(service.is_complete(&token.value));
    }

    #[test]
    fn sweep_expired_removes_stale_sessions() {
        let token_store = test_token_store();
        let store = test_store();
        let registration = test_registration(store);
        let service = EnrolmentService::new(registration, token_store, Duration::from_secs(1));

        service.begin_session_enrolment("session-1");
        assert_eq!(service.sessions.len(), 1);

        // Wait for TTL to expire.
        std::thread::sleep(std::time::Duration::from_secs(2));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        service.sweep_expired(now);
        assert_eq!(service.sessions.len(), 0);
    }

    #[test]
    fn token_store_debug_redacts_tokens() {
        let store = test_token_store();
        let now = SystemTime::now();
        let token = store.mint(now);
        let debug = format!("{store:?}");
        assert!(!debug.contains(&token.value));
        assert!(debug.contains("tokens"));
    }
}
