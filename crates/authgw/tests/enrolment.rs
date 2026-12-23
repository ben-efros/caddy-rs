//! Integration tests for the passkey enrolment flow (T-AUTHGW-008).
//!
//! Covers:
//! - Enrolment token minting, single-use consumption, TTL expiry
//! - CSRF token generation and validation
//! - HTML page generation (register + sign-in)
//! - Session-bound and token-bound enrolment
//! - Mark complete and sweep expired
//! - No enrolment without valid token or session
//! - XSS escaping in page generation

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use caddy_rs_authgw::enrolment::{
    CsrfToken, EnrolmentError, EnrolmentService, EnrolmentTokenStore, TokenError,
};
use caddy_rs_authgw::store::{CredentialStore, MemoryCredentialStore};
use caddy_rs_authgw::webauthn_register::RegistrationCeremony;
use url::Url;

fn test_token_store() -> std::sync::Arc<EnrolmentTokenStore> {
    std::sync::Arc::new(EnrolmentTokenStore::new(Duration::from_secs(300)))
}

fn test_store() -> std::sync::Arc<dyn CredentialStore> {
    std::sync::Arc::new(MemoryCredentialStore::default())
}

fn test_registration(store: std::sync::Arc<dyn CredentialStore>) -> RegistrationCeremony {
    let rp_origin = Url::parse("https://example.com").unwrap();
    RegistrationCeremony::new("example.com", &rp_origin, store).expect("create ceremony")
}

fn now() -> SystemTime {
    SystemTime::now()
}

#[test]
fn mint_token_produces_unique_value() {
    let store = test_token_store();
    let now = now();
    let t1 = store.mint(now);
    let t2 = store.mint(now);
    assert_ne!(t1.value, t2.value);
    assert_eq!(t1.value.len(), 32);
    assert!(t1.expires_at > now);
}

#[test]
fn consume_token_is_single_use() {
    let store = test_token_store();
    let now = now();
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
    let now = now();
    let token = store.mint(now - Duration::from_secs(600));
    assert!(matches!(
        store.consume(&token.value, now),
        Err(TokenError::Expired)
    ));
}

#[test]
fn is_valid_tracks_live_tokens() {
    let store = test_token_store();
    let now = now();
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
fn service_mint_and_begin_token_enrolment() {
    let token_store = test_token_store();
    let store = test_store();
    let registration = test_registration(store);
    let service = EnrolmentService::new(registration, token_store, Duration::from_secs(300));

    let now = now();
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

    let now = now();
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
    assert!(page.contains("<!DOCTYPE html>"));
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

    let now = now();
    let token = service.mint_token(now);
    service
        .begin_token_enrolment(&token.value, now)
        .expect("begin");
    assert!(!service.is_complete(&token.value));
    service.mark_complete(&token.value).expect("mark complete");
    assert!(service.is_complete(&token.value));
}

#[test]
fn mark_complete_unknown_token_fails() {
    let token_store = test_token_store();
    let store = test_store();
    let registration = test_registration(store);
    let service = EnrolmentService::new(registration, token_store, Duration::from_secs(300));

    let err = service
        .mark_complete("nonexistent")
        .expect_err("unknown token");
    assert!(matches!(err, EnrolmentError::UnknownToken));
}

#[test]
fn sweep_expired_removes_stale_sessions() {
    let token_store = test_token_store();
    let store = test_store();
    let registration = test_registration(store);
    let service = EnrolmentService::new(registration, token_store, Duration::from_secs(1));

    service.begin_session_enrolment("session-1");
    assert_eq!(service.sessions.len(), 1);

    std::thread::sleep(std::time::Duration::from_secs(2));
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    service.sweep_expired(now_secs);
    assert_eq!(service.sessions.len(), 0);
}

#[test]
fn validate_token_without_consume() {
    let token_store = test_token_store();
    let store = test_store();
    let registration = test_registration(store);
    let service = EnrolmentService::new(registration, token_store, Duration::from_secs(300));

    let now = now();
    let token = service.mint_token(now);
    assert!(service.validate_token(&token.value, now).is_ok());
    assert!(service.token_store.consume(&token.value, now).is_ok());
    assert!(!service.token_store.is_valid(&token.value, now));
}

#[test]
fn token_store_live_count() {
    let store = test_token_store();
    let now = now();
    store.mint(now);
    store.mint(now);
    store.mint(now);
    assert_eq!(store.live_count(now), 3);
}

#[test]
fn no_enrolment_without_token_or_session() {
    let token_store = test_token_store();
    let store = test_store();
    let registration = test_registration(store);
    let service = EnrolmentService::new(registration, token_store, Duration::from_secs(300));

    let now = now();
    let err = service
        .begin_token_enrolment("invalid-token", now)
        .expect_err("invalid token");
    assert!(matches!(err, EnrolmentError::UnknownToken));
}

// --- XSS defense tests ---

#[test]
fn enrolment_page_escapes_html_in_csrf_and_challenge() {
    let token_store = test_token_store();
    let store = test_store();
    let registration = test_registration(store);
    let service = EnrolmentService::new(registration, token_store, Duration::from_secs(300));

    let csrf_payload = "\"onmouseover=\"alert(1)";
    let challenge_payload = "\"><script>alert(1)</script>";
    let page = service.enrolment_page(csrf_payload, challenge_payload);

    assert!(page.contains("&quot;onmouseover=&quot;alert(1)"));
    assert!(page.contains("&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"));
}

#[test]
fn signin_page_escapes_html_in_csrf_and_challenge() {
    let token_store = test_token_store();
    let store = test_store();
    let registration = test_registration(store);
    let service = EnrolmentService::new(registration, token_store, Duration::from_secs(300));

    let csrf_payload = "\"><img src=x onerror=alert(1)>";
    let challenge_payload = "\";alert(1);//";
    let page = service.signin_page(csrf_payload, challenge_payload);

    // HTML-escaped entities must be present in HTML attributes.
    assert!(page.contains("&quot;&gt;&lt;img"));
    assert!(page.contains("&quot;;alert(1)"));

    // In the JS string literal context, `"` is escaped to `\"`.
    assert!(page.contains("\\\";alert(1);//"));
}

#[test]
fn enrolment_page_js_escapes_double_quote() {
    let token_store = test_token_store();
    let store = test_store();
    let registration = test_registration(store);
    let service = EnrolmentService::new(registration, token_store, Duration::from_secs(300));

    let challenge_payload = "\";alert(1);//";
    let page = service.enrolment_page("safe-csrf", challenge_payload);

    // After JS escaping, `"` becomes `\"`. Verify the backslash appears.
    assert!(page.contains("\\"));
}

#[test]
fn csrf_token_debug_redacts_value() {
    let token = CsrfToken {
        value: "secret-token-value-12345".to_string(),
    };
    let debug = format!("{token:?}");
    assert!(!debug.contains("secret-token-value-12345"));
    assert!(debug.contains("<redacted>"));
}

#[test]
fn token_not_consumed_until_registration_complete() {
    let token_store = test_token_store();
    let store = test_store();
    let registration = test_registration(store);
    let service =
        EnrolmentService::new(registration, token_store.clone(), Duration::from_secs(300));

    let now = now();
    let token = service.mint_token(now);
    service
        .begin_token_enrolment(&token.value, now)
        .expect("begin");
    assert!(token_store.is_valid(&token.value, now));
}
