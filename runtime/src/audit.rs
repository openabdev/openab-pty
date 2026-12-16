//! Structured, secret-safe audit events for Phase 1.
//!
//! Events carry stable fingerprints of verifier/token hashes where correlation is
//! needed. They never carry bearer plaintext or an admin credential.

use crate::{Generation, SessionName};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fmt;
use std::sync::Arc;

/// The actor that ended a session. This is deliberately explicit: lifecycle
/// recovery must distinguish an operator kill from child self-exit, from TTL
/// expiry, and from shutdown.
///
/// `AdminKill` and `TtlExpired` used to be one `UserKill` variant, which made an
/// operator kill and an expiry indistinguishable in the audit trail — and, paired
/// with the shared close code, made a client report "session expired" for a kill
/// the operator had just issued.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TerminationClass {
    /// Remote-admin `kill`, or the teardown half of an admin `restart`.
    AdminKill,
    /// The absolute or detached-idle TTL elapsed.
    TtlExpired,
    SelfExit,
    RuntimeShutdown,
}

/// Phase-1 audit vocabulary. A Tier-1 survivor is an anomaly, not a successful
/// teardown; recording it is what makes best-effort containment observable.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    Attach,
    Detach,
    SessionCreate,
    SessionKill,
    SessionRenew,
    SessionRestart,
    AttachAuthFailure,
    AdminAuthFailure,
    AdminSessionMinted,
    AdminSessionRevoked,
    TakeoverAnomaly,
    Tier1SurvivorDetected,
    TokenRevoked,
    ToolsGrantMinted,
    ToolsGrantRevoked,
    ToolsAuthFailure,
    ToolsAttach,
    ToolsDetach,
    ToolsCall,
    AcpPeerRejected,
    AcpPreambleRejected,
    AcpAgentStart,
    AcpAgentExit,
    FloorRequested,
    FloorGranted,
    FloorRefused,
    AutomationTokenMinted,
    AutomationTokenRevoked,
    AutomationAuthFailure,
}

/// One redacted audit record. `credential_fingerprint` is derived only from a
/// verifier/token hash; callers must never put raw plaintext in `detail`.
#[derive(Clone, Debug, Serialize)]
pub struct AuditEvent {
    pub at: DateTime<Utc>,
    pub kind: AuditKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub termination: Option<TerminationClass>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_len: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasons: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dry_run: Option<bool>,
}

impl AuditEvent {
    pub fn new(kind: AuditKind) -> Self {
        Self {
            at: Utc::now(),
            kind,
            session: None,
            generation: None,
            credential_fingerprint: None,
            source: None,
            termination: None,
            detail: None,
            request_id: None,
            text_sha256: None,
            text_len: None,
            decision: None,
            reasons: None,
            dry_run: None,
        }
    }

    pub fn session(mut self, session: &SessionName, generation: Generation) -> Self {
        self.session = Some(session.as_str().to_owned());
        self.generation = Some(generation.0);
        self
    }

    /// Session without a generation: the tools plane is keyed by name only, a
    /// grant outliving a restart-in-place on purpose.
    pub fn session_name(mut self, session: &SessionName) -> Self {
        self.session = Some(session.as_str().to_owned());
        self
    }

    pub fn fingerprint(mut self, fingerprint: impl Into<String>) -> Self {
        self.credential_fingerprint = Some(fingerprint.into());
        self
    }

    pub fn source(mut self, source: impl Into<String>) -> Self {
        self.source = Some(source.into());
        self
    }

    pub fn termination(mut self, termination: TerminationClass) -> Self {
        self.termination = Some(termination);
        self
    }

    /// Detail is intentionally for fixed diagnostic labels only, never request
    /// bodies, PTY bytes, credentials, or tokens.
    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn request_id(mut self, request_id: impl Into<String>) -> Self {
        self.request_id = Some(request_id.into());
        self
    }

    pub fn text_digest(mut self, sha256: impl Into<String>, len: u64) -> Self {
        self.text_sha256 = Some(sha256.into());
        self.text_len = Some(len);
        self
    }

    pub fn decision(mut self, decision: impl Into<String>) -> Self {
        self.decision = Some(decision.into());
        self
    }

    pub fn reasons(mut self, reasons: Vec<String>) -> Self {
        self.reasons = Some(reasons);
        self
    }

    pub fn dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = Some(dry_run);
        self
    }
}

/// A deliberately short stable identifier for a non-reversible stored hash.
pub fn hash_fingerprint(hash: &[u8]) -> String {
    let digest = Sha256::digest(hash);
    format!("h:{}", hex::encode(&digest[..8]))
}

/// Error returned when an audit sink refuses or fails to accept a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditError(pub String);

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "audit write failed: {}", self.0)
    }
}

impl std::error::Error for AuditError {}

/// Sink seam for write-ahead audit.
///
/// The default logger writes structured events via `tracing`; tests and
/// stricter sinks can plug in a custom [`AuditSink`] to observe write order
/// or inject failures.
pub trait AuditSink: Send + Sync + fmt::Debug {
    fn write(&self, event: &AuditEvent) -> Result<(), AuditError>;
}

/// Fallible audit sink that writes one JSON line per [`AuditEvent`] directly
/// to a [`std::io::Write`] target (in production, `stderr`), independent of
/// `RUST_LOG` filtering. Any write or flush error returns [`AuditError`] so
/// write-ahead callers fail closed.
pub struct WriterAuditSink<W: std::io::Write + Send> {
    writer: parking_lot::Mutex<W>,
}

impl<W: std::io::Write + Send> fmt::Debug for WriterAuditSink<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriterAuditSink").finish_non_exhaustive()
    }
}

impl<W: std::io::Write + Send> WriterAuditSink<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer: parking_lot::Mutex::new(writer),
        }
    }
}

impl<W: std::io::Write + Send> AuditSink for WriterAuditSink<W> {
    fn write(&self, event: &AuditEvent) -> Result<(), AuditError> {
        let mut line = serde_json::to_vec(event)
            .map_err(|e| AuditError(format!("serialize audit event: {e}")))?;
        line.push(b'\n');
        let mut guard = self.writer.lock();
        guard
            .write_all(&line)
            .map_err(|e| AuditError(format!("write audit event: {e}")))?;
        guard
            .flush()
            .map_err(|e| AuditError(format!("flush audit event: {e}")))?;
        Ok(())
    }
}

/// Structured audit logger.
///
/// Production uses [`AuditLogger::production_stderr`] so every audit record is
/// written and flushed as JSONL to `stderr` regardless of `RUST_LOG` level, and
/// write/flush failures propagate to write-ahead callers.
#[derive(Clone, Debug, Default)]
pub struct AuditLogger {
    sink: Option<Arc<dyn AuditSink>>,
}

impl AuditLogger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_sink(sink: Arc<dyn AuditSink>) -> Self {
        Self { sink: Some(sink) }
    }

    /// Production audit logger backed by a fallible `stderr` JSON-lines sink.
    pub fn production_stderr() -> Self {
        Self::with_sink(Arc::new(WriterAuditSink::new(std::io::stderr())))
    }

    /// Record an audit event, returning whether the sink accepted it.
    ///
    /// Write-ahead callers (floor requests, credential mint/revoke) MUST check
    /// this result and refuse the action if it fails. Existing lifecycle callers
    /// should use [`Self::record_best_effort`] so an audit failure never blocks
    /// or delays operator attach or keystrokes.
    #[must_use = "floor audit must check result; lifecycle events should use record_best_effort"]
    pub fn record(&self, event: AuditEvent) -> Result<(), AuditError> {
        if let Some(sink) = &self.sink {
            sink.write(&event)?;
        }
        tracing::info!(
            audit_kind = ?event.kind,
            session = event.session.as_deref(),
            generation = event.generation,
            credential_fingerprint = event.credential_fingerprint.as_deref(),
            source = event.source.as_deref(),
            termination = ?event.termination,
            detail = event.detail.as_deref(),
            request_id = event.request_id.as_deref(),
            text_sha256 = event.text_sha256.as_deref(),
            text_len = event.text_len,
            decision = event.decision.as_deref(),
            reasons = ?event.reasons,
            dry_run = event.dry_run,
            "openab-pty audit"
        );
        Ok(())
    }

    /// Best-effort audit recording for lifecycle events (attach, detach,
    /// session create/kill, keystroke-path failures). Never propagates an error
    /// and never delays the operator.
    pub fn record_best_effort(&self, event: AuditEvent) {
        if let Err(err) = self.record(event) {
            tracing::warn!(error = %err, "best-effort audit write failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_serialization_contains_only_a_hash_fingerprint() {
        let event = AuditEvent::new(AuditKind::AdminAuthFailure)
            .fingerprint(hash_fingerprint(&[7; 32]))
            .detail("invalid_credential");
        let rendered = serde_json::to_string(&event).unwrap();
        assert!(rendered.contains("credential_fingerprint"));
        assert!(!rendered.contains("synthetic-admin-credential"));
    }

    #[test]
    fn termination_classes_are_distinct() {
        assert_ne!(TerminationClass::AdminKill, TerminationClass::SelfExit);
        assert_ne!(
            TerminationClass::SelfExit,
            TerminationClass::RuntimeShutdown
        );
        // An operator kill and a TTL expiry must be separable in the audit trail:
        // one is somebody's decision, the other is the clock.
        assert_ne!(TerminationClass::AdminKill, TerminationClass::TtlExpired);
    }

    #[derive(Debug)]
    struct FailingSink;

    impl AuditSink for FailingSink {
        fn write(&self, _event: &AuditEvent) -> Result<(), AuditError> {
            Err(AuditError("disk full".into()))
        }
    }

    #[test]
    fn failing_sink_returns_error_from_record_and_best_effort_does_not_panic() {
        let logger = AuditLogger::with_sink(Arc::new(FailingSink));
        let err = logger
            .record(AuditEvent::new(AuditKind::FloorRequested))
            .unwrap_err();
        assert!(err.to_string().contains("disk full"));
        logger.record_best_effort(AuditEvent::new(AuditKind::Attach));
    }
}
