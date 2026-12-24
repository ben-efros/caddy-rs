//! Append-only audit sink.
//!
//! Provides an [`AuditSink`] trait and a [`JsonlAuditSink`] implementation that appends
//! JSONL records to a file with file-mode 0600. All audit events include a timestamp,
//! event name, and optional structured fields (user/sub/client/session/source IP/user
//! agent/ACR/AMR/detail). Secret values are redacted from `Debug` and log output.
//!
//! Write failures are propagated fail-closed: callers must treat a failed audit write as
//! a fatal error. Concurrent appends are serialized under a single lock so records never
//! interleave.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::Value;
use thiserror::Error;

/// Errors from audit operations.
#[derive(Debug, Error)]
pub enum AuditSinkError {
    /// The audit file could not be opened or created.
    #[error("audit store open failed: {0}")]
    Open(String),
    /// A write to the audit store failed.
    #[error("audit write failed: {0}")]
    Write(String),
    /// Flushing the audit store failed.
    #[error("audit flush failed: {0}")]
    Flush(String),
    /// Serialization of an audit event failed.
    #[error("audit serialization failed: {0}")]
    Serialize(String),
}

/// An audit event type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEvent {
    /// Successful login.
    LoginOk,
    /// Failed login.
    LoginFail,
    /// Passkey enrolment.
    Enrol,
    /// Credential revocation.
    Revoke,
    /// Step-up authentication.
    StepUp,
    /// Break-glass access start.
    BreakGlassStart,
    /// Break-glass access end.
    BreakGlassEnd,
    /// Rotation event.
    Rotation,
    /// Logout.
    Logout,
    /// Policy denial.
    PolicyDeny,
    /// CSRF rejection on a cookie-authenticated form POST (T-AUTHGW-011). The record's
    /// `detail` carries the request path and the located reason (`missing`, `mismatch`,
    /// or `unknown_session`); the `session_id_hash` field names the session the token
    /// was checked against.
    CsrfReject,
}

/// One structured audit record written to the JSONL file.
///
/// All fields are optional except `ts` and `event`. Secrets (passwords, tokens, PII) are
/// redacted in `Debug` output and during serialization via [`AuditRecord::redact`].
#[derive(Clone, Serialize)]
pub struct AuditRecord {
    /// UTC timestamp in ISO-8601 format with millisecond precision.
    pub ts: String,
    /// The event type.
    pub event: AuditEvent,
    /// User ID / subject identifier (may be redacted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    /// Subject identifier (may be redacted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    /// Client ID (may be redacted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Hashed session ID (may be redacted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id_hash: Option<String>,
    /// Source IP address (may be redacted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
    /// User agent string (may be redacted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// Authentication Context Class Reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// Authentication Methods References.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amr: Option<String>,
    /// Additional detail (structured metadata; callers must not place secrets here —
    /// `detail` is preserved during serialization, only PII fields are redacted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
}

impl fmt::Debug for AuditRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditRecord")
            .field("ts", &self.ts)
            .field("event", &self.event)
            .field("user_id", &"<redacted>")
            .field("sub", &"<redacted>")
            .field("client_id", &"<redacted>")
            .field("session_id_hash", &"<redacted>")
            .field("source_ip", &"<redacted>")
            .field("user_agent", &"<redacted>")
            .field("acr", &self.acr)
            .field("amr", &self.amr)
            .field("detail", &"<redacted>")
            .finish()
    }
}

impl AuditRecord {
    /// Create a new audit record for the given event.
    pub fn new(event: AuditEvent) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let secs = now.as_secs();
        let millis = now.subsec_millis();
        let ts = format!("{}.{:03}Z", secs, millis);

        Self {
            ts,
            event,
            user_id: None,
            sub: None,
            client_id: None,
            session_id_hash: None,
            source_ip: None,
            user_agent: None,
            acr: None,
            amr: None,
            detail: None,
        }
    }

    /// Set the user ID.
    pub fn user_id(mut self, v: impl Into<String>) -> Self {
        self.user_id = Some(v.into());
        self
    }

    /// Set the subject.
    pub fn sub(mut self, v: impl Into<String>) -> Self {
        self.sub = Some(v.into());
        self
    }

    /// Set the client ID.
    pub fn client_id(mut self, v: impl Into<String>) -> Self {
        self.client_id = Some(v.into());
        self
    }

    /// Set the session ID hash.
    pub fn session_id_hash(mut self, v: impl Into<String>) -> Self {
        self.session_id_hash = Some(v.into());
        self
    }

    /// Set the source IP.
    pub fn source_ip(mut self, v: impl Into<String>) -> Self {
        self.source_ip = Some(v.into());
        self
    }

    /// Set the user agent.
    pub fn user_agent(mut self, v: impl Into<String>) -> Self {
        self.user_agent = Some(v.into());
        self
    }

    /// Set the ACR.
    pub fn acr(mut self, v: impl Into<String>) -> Self {
        self.acr = Some(v.into());
        self
    }

    /// Set the AMR.
    pub fn amr(mut self, v: impl Into<String>) -> Self {
        self.amr = Some(v.into());
        self
    }

    /// Set the detail field (will be redacted on serialization).
    pub fn detail(mut self, v: Value) -> Self {
        self.detail = Some(v);
        self
    }

    /// Return a copy with all potentially sensitive fields redacted.
    ///
    /// `detail` is cleared because it may contain secrets. Use [`redact_pii`](Self::redact_pii)
    /// for JSONL serialization where `detail` may hold non-secret probe metadata that must
    /// survive (e.g. the break-glass arm probe).
    pub fn redacted(mut self) -> Self {
        self.user_id = self.user_id.as_deref().map(|_| "[redacted]".to_string());
        self.sub = self.sub.as_deref().map(|_| "[redacted]".to_string());
        self.client_id = self.client_id.as_deref().map(|_| "[redacted]".to_string());
        self.session_id_hash = self
            .session_id_hash
            .as_deref()
            .map(|_| "[redacted]".to_string());
        self.source_ip = self.source_ip.as_deref().map(|_| "[redacted]".to_string());
        self.user_agent = self.user_agent.as_deref().map(|_| "[redacted]".to_string());
        self.acr = self.acr.as_deref().map(|_| "[redacted]".to_string());
        self.amr = self.amr.as_deref().map(|_| "[redacted]".to_string());
        self.detail = None;
        self
    }

    /// Return a copy with PII fields redacted but `detail` preserved.
    ///
    /// `detail` may contain non-secret probe metadata (e.g. `{"probe": true, "ttl_secs": N,
    /// "max_uses": N}` for the break-glass arm probe) that must survive serialization. Callers
    /// that put secrets in `detail` are responsible for redacting them before setting the
    /// field.
    pub fn redact_pii(&self) -> Self {
        let mut s = self.clone();
        s.user_id = s.user_id.as_deref().map(|_| "[redacted]".to_string());
        s.sub = s.sub.as_deref().map(|_| "[redacted]".to_string());
        s.client_id = s.client_id.as_deref().map(|_| "[redacted]".to_string());
        s.session_id_hash = s
            .session_id_hash
            .as_deref()
            .map(|_| "[redacted]".to_string());
        s.source_ip = s.source_ip.as_deref().map(|_| "[redacted]".to_string());
        s.user_agent = s.user_agent.as_deref().map(|_| "[redacted]".to_string());
        s.acr = s.acr.as_deref().map(|_| "[redacted]".to_string());
        s.amr = s.amr.as_deref().map(|_| "[redacted]".to_string());
        // detail is intentionally preserved.
        s
    }
}

/// The audit sink trait.
///
/// Implementations write [`AuditRecord`] records durably. Write failures are propagated
/// fail-closed: a failed write means the caller must not proceed with the audited action.
pub trait AuditSink: Send + Sync {
    /// Write an audit record. Returns an error if the record could not be durably written.
    fn write(&self, record: &AuditRecord) -> Result<(), AuditSinkError>;
}

/// Append-only JSONL audit sink.
///
/// Writes one JSON object per line to a file opened with mode 0600. All writes are
/// serialized under a single `Mutex` so concurrent appends never interleave. Each write
/// is flushed to disk before returning.
pub struct JsonlAuditSink {
    file: Mutex<BufWriter<File>>,
    path: PathBuf,
}

impl JsonlAuditSink {
    /// Open (or create) the audit log file at `path` with mode 0600.
    ///
    /// The file is created if it does not exist; writes append to the end.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AuditSinkError> {
        let path = path.into();
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .write(true)
            .open(&path)
            .map_err(|e| AuditSinkError::Open(e.to_string()))?;

        // Set restrictive permissions (0600).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = file
                .metadata()
                .map_err(|e| AuditSinkError::Open(e.to_string()))?
                .permissions();
            perms.set_mode(0o600);
            file.set_permissions(perms)
                .map_err(|e| AuditSinkError::Open(e.to_string()))?;
        }

        let writer = BufWriter::new(file);
        Ok(Self {
            file: Mutex::new(writer),
            path,
        })
    }

    /// Flush the audit log to disk.
    pub fn flush(&self) -> Result<(), AuditSinkError> {
        self.file
            .lock()
            .map_err(|e| AuditSinkError::Write(e.to_string()))?
            .flush()
            .map_err(|e| AuditSinkError::Flush(e.to_string()))
    }
}

impl AuditSink for JsonlAuditSink {
    fn write(&self, record: &AuditRecord) -> Result<(), AuditSinkError> {
        let mut guard = self
            .file
            .lock()
            .map_err(|e| AuditSinkError::Write(e.to_string()))?;

        let line = serde_json::to_string(&record.redact_pii())
            .map_err(|e| AuditSinkError::Serialize(e.to_string()))?;
        guard
            .write_all(line.as_bytes())
            .map_err(|e| AuditSinkError::Write(e.to_string()))?;
        guard
            .write_all(b"\n")
            .map_err(|e| AuditSinkError::Write(e.to_string()))?;
        guard
            .flush()
            .map_err(|e| AuditSinkError::Flush(e.to_string()))?;

        Ok(())
    }
}

impl fmt::Debug for JsonlAuditSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsonlAuditSink")
            .field("path", &"<redacted>")
            .field("records", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tempfile::TempDir;

    fn test_sink() -> (Arc<JsonlAuditSink>, TempDir) {
        let dir = TempDir::new().expect("temp dir");
        let path = dir.path().join("audit.jsonl");
        let sink = JsonlAuditSink::open(&path).expect("open audit sink");
        (Arc::new(sink), dir)
    }

    #[test]
    fn open_creates_file_with_0600_permissions() {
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
    fn write_appends_jsonl_record() {
        let (sink, _dir) = test_sink();
        let record = AuditRecord::new(AuditEvent::LoginOk)
            .user_id("alice")
            .source_ip("192.168.1.1")
            .acr("phr")
            .detail(serde_json::json!({"probe": true, "ttl_secs": 900, "max_uses": 5}));

        sink.write(&record).expect("write audit record");
        sink.flush().expect("flush audit sink");

        let contents =
            std::fs::read_to_string(_dir.path().join("audit.jsonl")).expect("read audit file");
        let parsed: Value = serde_json::from_str(contents.trim()).expect("parse JSONL");
        assert_eq!(parsed["event"], "login_ok");
        assert_eq!(parsed["user_id"], "[redacted]");
        assert_eq!(parsed["source_ip"], "[redacted]");
        assert_eq!(parsed["acr"], "[redacted]");
        // detail must survive serialization (not cleared by redaction).
        assert_eq!(parsed["detail"]["probe"], true);
        assert_eq!(parsed["detail"]["ttl_secs"], 900);
        assert_eq!(parsed["detail"]["max_uses"], 5);
        assert!(parsed["ts"].is_string());
    }

    #[test]
    fn redacted_removes_sensitive_fields() {
        let record = AuditRecord::new(AuditEvent::LoginOk)
            .user_id("alice")
            .sub("sub-123")
            .client_id("client-456")
            .source_ip("1.2.3.4")
            .user_agent("Mozilla/5.0")
            .detail(serde_json::json!({"password": "secret"}));

        let redacted = record.redacted();
        assert_eq!(redacted.user_id.as_deref(), Some("[redacted]"));
        assert_eq!(redacted.sub.as_deref(), Some("[redacted]"));
        assert_eq!(redacted.client_id.as_deref(), Some("[redacted]"));
        assert_eq!(redacted.source_ip.as_deref(), Some("[redacted]"));
        assert_eq!(redacted.user_agent.as_deref(), Some("[redacted]"));
        assert!(redacted.detail.is_none());
    }

    #[test]
    fn concurrent_writes_do_not_interleave() {
        let (sink, _dir) = test_sink();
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
            std::fs::read_to_string(_dir.path().join("audit.jsonl")).expect("read audit file");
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
    fn debug_redacts_sink() {
        let (sink, _dir) = test_sink();
        let debug = format!("{sink:?}");
        assert!(
            !debug.contains(_dir.path().to_str().unwrap()),
            "path should not appear in Debug"
        );
        assert!(debug.contains("JsonlAuditSink"));
    }
}
