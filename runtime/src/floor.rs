//! Dry-run floor arbitration, OSC 7501 state sensing, draft tracking, and
//! per-session automation credentials.
//!
//! Structural dry-run guarantee: [`evaluate_floor`] takes a read-only
//! [`FloorSessionView`] and an [`AuditLogger`]. It has no handle to the PTY
//! writer or input queue, so it cannot write a byte to the PTY under any
//! circumstance.

use crate::audit::{hash_fingerprint, AuditEvent, AuditKind, AuditLogger};
use crate::containment::SecretBytes;
use crate::{Error, Generation, SessionName};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

/// Default human-presence window (5 minutes). Configurable via `[pty].human_presence_window`.
pub const DEFAULT_HUMAN_PRESENCE_WINDOW: Duration = Duration::from_secs(300);

/// Default dry-run grant expiry. Configurable via `[pty].floor_grant_ttl`.
pub const DEFAULT_FLOOR_GRANT_TTL: Duration = Duration::from_secs(30);

/// Maximum number of `request_id` decisions retained in memory for idempotency.
/// Oldest entries are evicted FIFO once this bound is reached.
pub const MAX_FLOOR_IDEMPOTENCY_ENTRIES: usize = 256;

/// Prefix distinguishing an automation credential from admin and attach tokens.
pub const AUTOMATION_TOKEN_PREFIX: &str = "oab_aut_";

/// Maximum OSC 7501 body length in bytes (excluding `ESC ] 7501 ;` and terminator).
pub const MAX_OSC7501_BODY_BYTES: usize = 1024;

/// Maximum length of a `request_id`.
pub const MAX_REQUEST_ID_BYTES: usize = 128;

// ---------------------------------------------------------------------------
// OSC 7501 agent state sensing
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BlockedKind {
    Permission,
    Question,
    Auth,
    Other,
}

impl BlockedKind {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "permission" => Some(Self::Permission),
            "question" => Some(Self::Question),
            "auth" => Some(Self::Auth),
            "other" => Some(Self::Other),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AgentState {
    #[default]
    Unknown,
    Idle,
    Working,
    Done,
    Blocked {
        #[serde(skip_serializing_if = "Option::is_none")]
        kind: Option<BlockedKind>,
    },
    Error,
    Other {
        word: String,
    },
}

impl AgentState {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Unknown => "unknown",
            Self::Idle => "idle",
            Self::Working => "working",
            Self::Done => "done",
            Self::Blocked { .. } => "blocked",
            Self::Error => "error",
            Self::Other { word } => word.as_str(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum OscParseMode {
    Ground,
    Esc,
    OscPrefix(Vec<u8>),
    OscBody(Vec<u8>),
    OscEsc(Vec<u8>),
}

/// Streaming OSC 7501 parser for live PTY output.
///
/// Grammar: `ESC ] 7501 ; <body> (BEL | ST)` where `<body>` is at most
/// [`MAX_OSC7501_BODY_BYTES`] bytes of `:`-separated `key=value` pairs.
#[derive(Clone, Debug)]
pub struct Osc7501Parser {
    mode: OscParseMode,
}

impl Default for Osc7501Parser {
    fn default() -> Self {
        Self::new()
    }
}

impl Osc7501Parser {
    pub fn new() -> Self {
        Self {
            mode: OscParseMode::Ground,
        }
    }

    pub fn reset(&mut self) {
        self.mode = OscParseMode::Ground;
    }

    /// Feed a chunk of live PTY output and return any valid state updates
    /// parsed from complete OSC 7501 sequences in order.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<AgentState> {
        let mut updates = Vec::new();
        for &b in bytes {
            self.step(b, &mut updates);
        }
        updates
    }

    fn step(&mut self, b: u8, updates: &mut Vec<AgentState>) {
        loop {
            match std::mem::replace(&mut self.mode, OscParseMode::Ground) {
                OscParseMode::Ground => {
                    if b == 0x1b {
                        self.mode = OscParseMode::Esc;
                    }
                    return;
                }
                OscParseMode::Esc => {
                    if b == b']' {
                        self.mode = OscParseMode::OscPrefix(Vec::with_capacity(8));
                    } else if b == 0x1b {
                        self.mode = OscParseMode::Esc;
                    }
                    return;
                }
                OscParseMode::OscPrefix(mut prefix) => {
                    if b == 0x07 {
                        return;
                    }
                    if b == 0x1b {
                        self.mode = OscParseMode::Esc;
                        return;
                    }
                    prefix.push(b);
                    const TARGET: &[u8] = b"7501;";
                    if TARGET.starts_with(&prefix) {
                        if prefix.len() == TARGET.len() {
                            self.mode = OscParseMode::OscBody(Vec::with_capacity(64));
                        } else {
                            self.mode = OscParseMode::OscPrefix(prefix);
                        }
                    }
                    return;
                }
                OscParseMode::OscBody(mut body) => {
                    if b == 0x07 {
                        if let Some(state) = parse_osc7501_body(&body) {
                            updates.push(state);
                        }
                        return;
                    }
                    if b == 0x1b {
                        self.mode = OscParseMode::OscEsc(body);
                        return;
                    }
                    if body.len() >= MAX_OSC7501_BODY_BYTES {
                        // Oversized body: discard as a whole.
                        return;
                    }
                    body.push(b);
                    self.mode = OscParseMode::OscBody(body);
                    return;
                }
                OscParseMode::OscEsc(body) => {
                    if b == b'\\' {
                        if let Some(state) = parse_osc7501_body(&body) {
                            updates.push(state);
                        }
                        return;
                    }
                    // Truncated sequence interrupted by another ESC: drop body
                    // and re-evaluate `b` from Esc.
                    self.mode = OscParseMode::Esc;
                }
            }
        }
    }
}

fn is_valid_word(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn parse_osc7501_body(body: &[u8]) -> Option<AgentState> {
    let text = std::str::from_utf8(body).ok()?;
    if text.is_empty() || text == "?" {
        return None;
    }
    let mut state_word: Option<&str> = None;
    let mut kind_word: Option<&str> = None;

    for field in text.split(':') {
        let (key, val) = field.split_once('=')?;
        if !is_valid_word(key) || !is_valid_word(val) {
            return None;
        }
        // First occurrence of a key wins.
        match key {
            "state" if state_word.is_none() => state_word = Some(val),
            "kind" if kind_word.is_none() => kind_word = Some(val),
            _ => {}
        }
    }

    let state = state_word?;
    Some(match state {
        "idle" => AgentState::Idle,
        "working" => AgentState::Working,
        "done" => AgentState::Done,
        "blocked" => AgentState::Blocked {
            kind: kind_word.and_then(BlockedKind::parse),
        },
        "error" => AgentState::Error,
        other => AgentState::Other {
            word: other.to_owned(),
        },
    })
}

// ---------------------------------------------------------------------------
// Draft rule on human input bytes
// ---------------------------------------------------------------------------

/// Structural draft tracker on the human's own input bytes.
///
/// - Any human byte sets `draft_pending`.
/// - An unmodified CR (`\r`) or unmodified `CSI 13 u` (`\x1b[13u`) outside a
///   bracketed paste clears `draft_pending`, unless bytes follow it.
/// - LF (`\n`), modified Enter (e.g. `\x1b[13;2u`), cursor keys, timers, and
///   turn advances never clear `draft_pending`.
#[derive(Clone, Debug, Default)]
pub struct DraftTracker {
    draft_pending: bool,
    in_bracketed_paste: bool,
    esc_buf: Vec<u8>,
}

impl DraftTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_draft_pending(&self) -> bool {
        self.draft_pending
    }

    pub fn clear(&mut self) {
        self.draft_pending = false;
        self.in_bracketed_paste = false;
        self.esc_buf.clear();
    }

    pub fn on_human_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.step(b);
        }
    }

    fn step(&mut self, b: u8) {
        if self.esc_buf.is_empty() {
            if b == 0x1b {
                self.esc_buf.push(0x1b);
                self.draft_pending = true;
            } else {
                self.draft_pending = !(b == b'\r' && !self.in_bracketed_paste);
            }
            return;
        }

        if self.esc_buf.len() == 1 {
            if b == b'[' {
                self.esc_buf.push(b'[');
                self.draft_pending = true;
            } else if b == 0x1b {
                // Stay in Esc start.
                self.draft_pending = true;
            } else {
                self.esc_buf.clear();
                self.draft_pending = true;
            }
            return;
        }

        self.esc_buf.push(b);
        if (0x40..=0x7e).contains(&b) {
            if self.esc_buf == b"\x1b[200~" {
                self.in_bracketed_paste = true;
            } else if self.esc_buf == b"\x1b[201~" {
                self.in_bracketed_paste = false;
            } else {
                self.draft_pending = !(self.esc_buf == b"\x1b[13u" && !self.in_bracketed_paste);
            }
            self.esc_buf.clear();
        } else if self.esc_buf.len() >= 16 {
            self.esc_buf.clear();
            self.draft_pending = true;
        } else {
            self.draft_pending = true;
        }
    }
}

// ---------------------------------------------------------------------------
// Floor request, decision, reason codes, and idempotency
// ---------------------------------------------------------------------------

/// Closed set of floor refusal reason codes.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FloorRefusalReason {
    AuditUnavailable,
    UnknownState,
    Blocked,
    NotIdle,
    HumanPresent,
    DraftPending,
    ForegroundNotAgent,
    /// Reserved for live injection; never produced in dry-run mode.
    ApprovalRequired,
    /// Reserved for live injection; never produced in dry-run mode.
    FloorBusy,
}

impl FloorRefusalReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuditUnavailable => "audit_unavailable",
            Self::UnknownState => "unknown_state",
            Self::Blocked => "blocked",
            Self::NotIdle => "not_idle",
            Self::HumanPresent => "human_present",
            Self::DraftPending => "draft_pending",
            Self::ForegroundNotAgent => "foreground_not_agent",
            Self::ApprovalRequired => "approval_required",
            Self::FloorBusy => "floor_busy",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FloorRequest {
    pub request_id: String,
    pub text_sha256: String,
    pub text_len: u64,
}

impl FloorRequest {
    pub fn validate(&self) -> Result<(), String> {
        if self.request_id.is_empty()
            || self.request_id.len() > MAX_REQUEST_ID_BYTES
            || !self
                .request_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return Err("invalid request_id".into());
        }
        if self.text_sha256.len() != 64
            || !self
                .text_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("text_sha256 must be 64 lowercase hex characters".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum FloorDecision {
    Granted {
        dry_run: bool,
        request_id: String,
        session: String,
        generation: u64,
        expires_in_secs: u64,
    },
    Refused {
        dry_run: bool,
        request_id: String,
        session: String,
        generation: u64,
        reason: FloorRefusalReason,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct IdempotencyKey {
    session: SessionName,
    generation: Generation,
    credential_fingerprint: String,
    request_id: String,
}

/// Bounded FIFO cache for `request_id` idempotency.
#[derive(Debug)]
pub struct FloorIdempotencyCache {
    capacity: usize,
    order: VecDeque<IdempotencyKey>,
    entries: HashMap<IdempotencyKey, FloorDecision>,
}

impl Default for FloorIdempotencyCache {
    fn default() -> Self {
        Self::new(MAX_FLOOR_IDEMPOTENCY_ENTRIES)
    }
}

impl FloorIdempotencyCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            order: VecDeque::with_capacity(capacity.min(MAX_FLOOR_IDEMPOTENCY_ENTRIES)),
            entries: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(
        &self,
        session: &SessionName,
        generation: Generation,
        credential_fingerprint: &str,
        request_id: &str,
    ) -> Option<FloorDecision> {
        let key = IdempotencyKey {
            session: session.clone(),
            generation,
            credential_fingerprint: credential_fingerprint.to_owned(),
            request_id: request_id.to_owned(),
        };
        self.entries.get(&key).cloned()
    }

    pub fn insert(
        &mut self,
        session: SessionName,
        generation: Generation,
        credential_fingerprint: String,
        request_id: String,
        decision: FloorDecision,
    ) {
        let key = IdempotencyKey {
            session,
            generation,
            credential_fingerprint,
            request_id,
        };
        if self.entries.contains_key(&key) {
            return;
        }
        while self.order.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, decision);
    }
}

/// Read-only snapshot of a session used by [`evaluate_floor`].
///
/// By construction this type holds no PTY writer and no input queue.
#[derive(Clone, Debug)]
pub struct FloorSessionView {
    pub session: SessionName,
    pub generation: Generation,
    pub alive: bool,
    pub agent_state: AgentState,
    pub agent_state_age_secs: Option<u64>,
    pub last_human_input: Option<Instant>,
    pub draft_pending: bool,
    pub foreground_is_agent: bool,
}

/// Evaluate a dry-run floor request with write-ahead audit.
///
/// 1. Check idempotency cache; if hit, return cached decision without
///    re-evaluating or writing audit records.
/// 2. Write `floor_requested` audit record. If it fails, return
///    `audit_unavailable` without evaluating any other check.
/// 3. Evaluate all checks in precedence order, collecting all failing checks.
/// 4. Write `floor_granted` or `floor_refused` audit record. If it fails,
///    return `audit_unavailable` instead of the decision.
/// 5. Cache and return the decision.
#[derive(Clone, Copy, Debug)]
pub struct FloorEvalTiming {
    pub human_presence_window: Duration,
    pub grant_ttl: Duration,
    pub now: Instant,
}

pub fn evaluate_floor(
    view: &FloorSessionView,
    req: &FloorRequest,
    credential_fingerprint: &str,
    timing: FloorEvalTiming,
    audit: &AuditLogger,
    cache: &parking_lot::Mutex<FloorIdempotencyCache>,
) -> FloorDecision {
    if let Some(cached) = cache.lock().get(
        &view.session,
        view.generation,
        credential_fingerprint,
        &req.request_id,
    ) {
        return cached;
    }

    let requested_event = AuditEvent::new(AuditKind::FloorRequested)
        .session(&view.session, view.generation)
        .fingerprint(credential_fingerprint)
        .request_id(&req.request_id)
        .text_digest(&req.text_sha256, req.text_len)
        .dry_run(true);

    if audit.record(requested_event).is_err() {
        return FloorDecision::Refused {
            dry_run: true,
            request_id: req.request_id.clone(),
            session: view.session.as_str().to_owned(),
            generation: view.generation.0,
            reason: FloorRefusalReason::AuditUnavailable,
        };
    }

    let failing = collect_failing_checks(view, timing.human_presence_window, timing.now);

    let (decision, decision_event) = if failing.is_empty() {
        let decision = FloorDecision::Granted {
            dry_run: true,
            request_id: req.request_id.clone(),
            session: view.session.as_str().to_owned(),
            generation: view.generation.0,
            expires_in_secs: timing.grant_ttl.as_secs().max(1),
        };
        let event = AuditEvent::new(AuditKind::FloorGranted)
            .session(&view.session, view.generation)
            .fingerprint(credential_fingerprint)
            .request_id(&req.request_id)
            .text_digest(&req.text_sha256, req.text_len)
            .decision("granted")
            .dry_run(true);
        (decision, event)
    } else {
        let primary = failing[0];
        let reason_strings: Vec<String> = failing.iter().map(|r| r.as_str().to_owned()).collect();
        let decision = FloorDecision::Refused {
            dry_run: true,
            request_id: req.request_id.clone(),
            session: view.session.as_str().to_owned(),
            generation: view.generation.0,
            reason: primary,
        };
        let event = AuditEvent::new(AuditKind::FloorRefused)
            .session(&view.session, view.generation)
            .fingerprint(credential_fingerprint)
            .request_id(&req.request_id)
            .text_digest(&req.text_sha256, req.text_len)
            .decision("refused")
            .reasons(reason_strings)
            .dry_run(true);
        (decision, event)
    };

    if audit.record(decision_event).is_err() {
        return FloorDecision::Refused {
            dry_run: true,
            request_id: req.request_id.clone(),
            session: view.session.as_str().to_owned(),
            generation: view.generation.0,
            reason: FloorRefusalReason::AuditUnavailable,
        };
    }

    cache.lock().insert(
        view.session.clone(),
        view.generation,
        credential_fingerprint.to_owned(),
        req.request_id.clone(),
        decision.clone(),
    );

    decision
}

fn collect_failing_checks(
    view: &FloorSessionView,
    human_presence_window: Duration,
    now: Instant,
) -> Vec<FloorRefusalReason> {
    let mut failing = Vec::new();

    // Precedence: unknown_state, blocked, not_idle, human_present, draft_pending, foreground_not_agent.
    match &view.agent_state {
        AgentState::Unknown => failing.push(FloorRefusalReason::UnknownState),
        AgentState::Blocked { .. } => failing.push(FloorRefusalReason::Blocked),
        AgentState::Idle => {}
        AgentState::Working | AgentState::Done | AgentState::Error | AgentState::Other { .. } => {
            failing.push(FloorRefusalReason::NotIdle);
        }
    }

    let human_present = view
        .last_human_input
        .map(|ts| now.saturating_duration_since(ts) < human_presence_window)
        .unwrap_or(false);
    if human_present {
        failing.push(FloorRefusalReason::HumanPresent);
    }

    if view.draft_pending {
        failing.push(FloorRefusalReason::DraftPending);
    }

    if !view.foreground_is_agent {
        failing.push(FloorRefusalReason::ForegroundNotAgent);
    }

    failing
}

// ---------------------------------------------------------------------------
// Per-session automation credential
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutomationGrant {
    pub session: SessionName,
    pub generation: Generation,
    pub fingerprint: String,
    pub expires_at: Instant,
}

#[derive(Clone)]
struct StoredAutomationToken {
    hash: [u8; 32],
    generation: Generation,
    fingerprint: String,
    expires_at: Instant,
}

pub struct MintedAutomationToken {
    pub plaintext: SecretBytes,
    pub grant: AutomationGrant,
}

/// Admin-side store for per-session automation credentials.
///
/// Bound to one session and its generation. Cannot be used to attach as a
/// human or call admin endpoints.
#[derive(Clone)]
pub struct AutomationTokenStore {
    entries: Arc<parking_lot::Mutex<HashMap<SessionName, StoredAutomationToken>>>,
    ttl: Duration,
    audit: AuditLogger,
}

/// Read/floor-side verifier. Has no minting or revocation API.
#[derive(Clone)]
pub struct AutomationVerifier {
    entries: Arc<parking_lot::Mutex<HashMap<SessionName, StoredAutomationToken>>>,
    audit: AuditLogger,
}

impl AutomationTokenStore {
    pub fn new(ttl: Duration, audit: AuditLogger) -> Self {
        Self {
            entries: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            ttl,
            audit,
        }
    }

    pub fn verifier(&self) -> AutomationVerifier {
        AutomationVerifier {
            entries: Arc::clone(&self.entries),
            audit: self.audit.clone(),
        }
    }

    pub fn mint_for_session(
        &self,
        session: SessionName,
        generation: Generation,
    ) -> Result<MintedAutomationToken, Error> {
        if self.ttl.is_zero() {
            return Err(Error::Other("automation token TTL must be non-zero".into()));
        }
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|e| {
            Error::Other(format!("OS RNG failed while minting automation token: {e}"))
        })?;

        let mut encoded = Vec::with_capacity(AUTOMATION_TOKEN_PREFIX.len() + 64);
        encoded.extend_from_slice(AUTOMATION_TOKEN_PREFIX.as_bytes());
        for byte in raw {
            encoded.extend_from_slice(format!("{byte:02x}").as_bytes());
        }
        raw.fill(0);
        compiler_fence(Ordering::SeqCst);

        let hash: [u8; 32] = Sha256::digest(&encoded).into();
        let fingerprint = hash_fingerprint(&hash);
        let expires_at = Instant::now() + self.ttl;

        self.entries.lock().insert(
            session.clone(),
            StoredAutomationToken {
                hash,
                generation,
                fingerprint: fingerprint.clone(),
                expires_at,
            },
        );

        self.audit.record_best_effort(
            AuditEvent::new(AuditKind::AutomationTokenMinted)
                .session(&session, generation)
                .fingerprint(fingerprint.clone()),
        );

        Ok(MintedAutomationToken {
            plaintext: SecretBytes::new(encoded),
            grant: AutomationGrant {
                session,
                generation,
                fingerprint,
                expires_at,
            },
        })
    }

    pub fn revoke(&self, session: &SessionName) {
        if let Some(removed) = self.entries.lock().remove(session) {
            self.audit.record_best_effort(
                AuditEvent::new(AuditKind::AutomationTokenRevoked)
                    .session(session, removed.generation)
                    .fingerprint(removed.fingerprint),
            );
        }
    }
}

impl AutomationVerifier {
    pub fn verify(
        &self,
        session: &SessionName,
        current_generation: Generation,
        presented: &[u8],
        source: Option<&str>,
    ) -> Result<AutomationGrant, Error> {
        if presented.is_empty() || presented.len() > 512 {
            self.record_failure(session, current_generation, source, "invalid_length");
            return Err(Error::Unauthorized);
        }
        let presented_hash: [u8; 32] = Sha256::digest(presented).into();
        let now = Instant::now();

        let guard = self.entries.lock();
        let Some(stored) = guard.get(session) else {
            self.record_failure(session, current_generation, source, "no_token");
            return Err(Error::Unauthorized);
        };
        let hash_ok = bool::from(stored.hash.ct_eq(&presented_hash));
        let gen_ok = stored.generation == current_generation;
        let ttl_ok = now < stored.expires_at;

        if hash_ok && gen_ok && ttl_ok {
            Ok(AutomationGrant {
                session: session.clone(),
                generation: stored.generation,
                fingerprint: stored.fingerprint.clone(),
                expires_at: stored.expires_at,
            })
        } else {
            let reason = if !hash_ok {
                "hash_mismatch"
            } else if !gen_ok {
                "generation_mismatch"
            } else {
                "expired"
            };
            drop(guard);
            self.record_failure(session, current_generation, source, reason);
            Err(Error::Unauthorized)
        }
    }

    fn record_failure(
        &self,
        session: &SessionName,
        generation: Generation,
        source: Option<&str>,
        detail: &'static str,
    ) {
        let mut event = AuditEvent::new(AuditKind::AutomationAuthFailure)
            .session(session, generation)
            .detail(detail);
        if let Some(src) = source {
            event = event.source(src);
        }
        self.audit.record_best_effort(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AuditError, AuditSink};
    use parking_lot::Mutex;

    #[test]
    fn osc7501_parses_bel_and_st_and_ignores_malformed_and_oversized() {
        let mut parser = Osc7501Parser::new();
        assert_eq!(
            parser.feed(b"\x1b]7501;state=idle:app=kiro\x07"),
            vec![AgentState::Idle]
        );
        assert_eq!(
            parser.feed(b"\x1b]7501;state=working\x1b\\"),
            vec![AgentState::Working]
        );
        assert_eq!(
            parser.feed(b"\x1b]7501;state=blocked:kind=permission\x07"),
            vec![AgentState::Blocked {
                kind: Some(BlockedKind::Permission)
            }]
        );
        // First occurrence wins, non-blocked drops kind.
        assert_eq!(
            parser.feed(b"\x1b]7501;state=idle:state=working:kind=permission\x07"),
            vec![AgentState::Idle]
        );
        // Capability query ignored.
        assert!(parser.feed(b"\x1b]7501;?\x07").is_empty());
        // Missing state ignored.
        assert!(parser.feed(b"\x1b]7501;app=kiro\x07").is_empty());
        // Oversized body (>1024 bytes) ignored, subsequent sequence still parses.
        let mut oversized = Vec::from(&b"\x1b]7501;state=idle:"[..]);
        oversized.extend(std::iter::repeat_n(b'a', 1025));
        oversized.extend_from_slice(b"\x07\x1b]7501;state=done\x07");
        assert_eq!(parser.feed(&oversized), vec![AgentState::Done]);
    }

    #[test]
    fn osc7501_byte_boundary_splitting_matches_whole_stream() {
        let stream =
            b"prefix\x1b]7501;state=working\x07mid\x1b]7501;state=blocked:kind=auth\x1b\\end";
        let expected = Osc7501Parser::new().feed(stream);
        for split in 0..stream.len() {
            let mut p = Osc7501Parser::new();
            let mut got = p.feed(&stream[..split]);
            got.extend(p.feed(&stream[split..]));
            assert_eq!(got, expected, "split at {split}");
        }
        // Byte-by-byte
        let mut p = Osc7501Parser::new();
        let mut got = Vec::new();
        for chunk in stream.chunks(1) {
            got.extend(p.feed(chunk));
        }
        assert_eq!(got, expected);
    }

    #[test]
    fn draft_rule_matches_shepherd_spec() {
        let mut draft = DraftTracker::new();
        assert!(!draft.is_draft_pending());

        // Type without Enter -> draft pending
        draft.on_human_bytes(b"hello");
        assert!(draft.is_draft_pending());

        // LF does not clear
        draft.on_human_bytes(b"\n");
        assert!(draft.is_draft_pending());

        // Shift+Enter (CSI 13;2 u) does not clear
        draft.on_human_bytes(b"\x1b[13;2u");
        assert!(draft.is_draft_pending());

        // Cursor key keeps draft set
        draft.on_human_bytes(b"\x1b[D");
        assert!(draft.is_draft_pending());

        // Unmodified CR clears
        draft.on_human_bytes(b"\r");
        assert!(!draft.is_draft_pending());

        // Text after last Enter in same chunk keeps it set
        draft.on_human_bytes(b"foo\rbar");
        assert!(draft.is_draft_pending());

        // Unmodified CSI 13 u (even split across chunks) clears
        draft.on_human_bytes(b"\x1b[13");
        assert!(draft.is_draft_pending());
        draft.on_human_bytes(b"u");
        assert!(!draft.is_draft_pending());

        // CR inside bracketed paste does NOT clear
        draft.on_human_bytes(b"\x1b[200~line1\rline2\x1b[201~");
        assert!(draft.is_draft_pending());
    }

    #[derive(Debug, Default)]
    struct RecordingSink {
        events: Mutex<Vec<AuditEvent>>,
        fail: std::sync::atomic::AtomicBool,
    }

    impl AuditSink for RecordingSink {
        fn write(&self, event: &AuditEvent) -> Result<(), AuditError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(AuditError("forced failure".into()));
            }
            self.events.lock().push(event.clone());
            Ok(())
        }
    }

    fn sample_req(id: &str) -> FloorRequest {
        FloorRequest {
            request_id: id.to_owned(),
            text_sha256: "a".repeat(64),
            text_len: 5,
        }
    }

    fn base_view() -> FloorSessionView {
        FloorSessionView {
            session: SessionName::parse("s1").unwrap(),
            generation: Generation(1),
            alive: true,
            agent_state: AgentState::Idle,
            agent_state_age_secs: Some(1),
            last_human_input: None,
            draft_pending: false,
            foreground_is_agent: true,
        }
    }

    #[test]
    fn precedence_and_all_failing_checks_in_audit() {
        let sink = Arc::new(RecordingSink::default());
        let audit = AuditLogger::with_sink(sink.clone());
        let cache = Mutex::new(FloorIdempotencyCache::default());
        let now = Instant::now();

        let mut view = base_view();
        view.agent_state = AgentState::Done;
        view.last_human_input = Some(now - Duration::from_secs(10));
        view.draft_pending = true;
        view.foreground_is_agent = false;

        let decision = evaluate_floor(
            &view,
            &sample_req("req-1"),
            "h:0123456789abcdef",
            FloorEvalTiming {
                human_presence_window: DEFAULT_HUMAN_PRESENCE_WINDOW,
                grant_ttl: DEFAULT_FLOOR_GRANT_TTL,
                now,
            },
            &audit,
            &cache,
        );
        assert!(matches!(
            decision,
            FloorDecision::Refused {
                reason: FloorRefusalReason::NotIdle,
                ..
            }
        ));

        let events = sink.events.lock();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].kind, AuditKind::FloorRequested);
        assert_eq!(events[1].kind, AuditKind::FloorRefused);
        assert_eq!(
            events[1].reasons.as_ref().unwrap(),
            &vec![
                "not_idle".to_string(),
                "human_present".to_string(),
                "draft_pending".to_string(),
                "foreground_not_agent".to_string()
            ]
        );
    }

    #[test]
    fn idempotency_cache_is_bounded_and_does_not_write_audit_twice() {
        let sink = Arc::new(RecordingSink::default());
        let audit = AuditLogger::with_sink(sink.clone());
        let cache = Mutex::new(FloorIdempotencyCache::new(3));
        let now = Instant::now();
        let view = base_view();

        let d1 = evaluate_floor(
            &view,
            &sample_req("r1"),
            "h:1",
            FloorEvalTiming {
                human_presence_window: DEFAULT_HUMAN_PRESENCE_WINDOW,
                grant_ttl: DEFAULT_FLOOR_GRANT_TTL,
                now,
            },
            &audit,
            &cache,
        );
        let d2 = evaluate_floor(
            &view,
            &sample_req("r1"),
            "h:1",
            FloorEvalTiming {
                human_presence_window: DEFAULT_HUMAN_PRESENCE_WINDOW,
                grant_ttl: DEFAULT_FLOOR_GRANT_TTL,
                now,
            },
            &audit,
            &cache,
        );
        assert_eq!(d1, d2);
        assert_eq!(sink.events.lock().len(), 2);

        for id in ["r2", "r3", "r4"] {
            evaluate_floor(
                &view,
                &sample_req(id),
                "h:1",
                FloorEvalTiming {
                    human_presence_window: DEFAULT_HUMAN_PRESENCE_WINDOW,
                    grant_ttl: DEFAULT_FLOOR_GRANT_TTL,
                    now,
                },
                &audit,
                &cache,
            );
        }
        assert_eq!(cache.lock().len(), 3);
        // r1 was evicted
        assert!(cache
            .lock()
            .get(&view.session, view.generation, "h:1", "r1")
            .is_none());
    }
}
