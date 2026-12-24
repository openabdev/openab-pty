//! Reverse-attached tools: a Mac lends its `oab-instance-mcp` tools to one PTY
//! session by **dialling in**, and the coding CLI inside that session reaches
//! them over a plain loopback MCP endpoint.
//!
//! Design of record: `docs/adr/reverse-attach.md` in `openabdev/openab-computer`;
//! runtime issue openabdev/openab-pty#37. The shape, and why each half is where
//! it is:
//!
//! ```text
//!   CLI in session S                 this runtime                         Mac
//!   POST 127.0.0.1:<tools>/mcp/S/<k> ──► ToolsHub ──── WS /tools/attach/S ◄── dials in,
//!   no token · no TLS · no proxy         mux by id     sha256 verifier only    holds the secret
//! ```
//!
//! Three properties are enforced here by type and by check, not by convention:
//!
//! 1. **The pod never holds a usable secret.** The admin plane mints an attach
//!    secret, returns it once, and the hub keeps only its SHA-256. A same-UID
//!    shell that reads this process's memory learns a verifier, which connects
//!    to nothing. Same model as [`crate::token`].
//! 2. **The loopback listener is loopback.** [`crate::config`] refuses a
//!    non-loopback `tools_listen`, and the bind path checks the *bound* address
//!    again, so a misconfiguration cannot turn the unauthenticated MCP surface
//!    into a network service.
//! 3. **Exactly one Mac per session, and the runtime decides.** A second attach
//!    for the same session replaces the first with [`close_code::TAKEOVER`]; a
//!    dialer that keeps redialling therefore converges instead of fighting the
//!    incumbent for a port. The 4a spike measured the alternative: 418 failed
//!    attaches and a `TIME_WAIT` storm in a few minutes.
//!
//! The loopback surface carries no credential beyond a **per-session key** that
//! lives only in that session's child environment (`OPENAB_TOOLS_MCP_URL`). Two
//! facts decide how much that key has to do:
//!
//! - "Loopback" is not "unreachable". The userspace tailscale sidecar forwards
//!   inbound tailnet TCP to *every* loopback port of the pod (measured in the 4a
//!   spike), so this listener is reachable by any tailnet peer, exactly like the
//!   admin listener. The key is therefore the whole boundary against a tailnet
//!   peer, and a wrong or missing key is an indistinguishable `404`.
//! - As everywhere in this runtime, two sessions run as one UID. A shell in A
//!   that reads B's `/proc/<pid>/environ` has already crossed a line this runtime
//!   does not claim to hold. The key stops guessing and stops neighbours on the
//!   tailnet; it does not stop a same-UID neighbour in the pod.
//!
//! The runtime is the MCP *client* to the Mac (it sends `initialize` on attach)
//! and the MCP *server* to the CLI (it answers the CLI's `initialize` itself).
//! Everything else is forwarded with the JSON-RPC `id` rewritten, so several
//! loopback callers can share one socket without colliding.

use crate::audit::{hash_fingerprint, AuditEvent, AuditKind, AuditLogger};
use crate::close_code;
use crate::containment::SecretBytes;
use crate::{ComputerId, Error, SessionName};
use axum::extract::ws::{CloseFrame, Message, WebSocket};
use futures_util::{future::join_all, SinkExt, StreamExt};
use parking_lot::Mutex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::sync::{broadcast, mpsc, oneshot, watch};

/// Default lifetime when the mint request omits `ttl_secs`.
pub const DEFAULT_TOOLS_ATTACH_TTL: Duration = Duration::from_secs(60 * 60);
/// Default configured upper bound. Connect/Remote offer up to 24 hours; the
/// operator can lower this with `[pty].tools_attach_ttl` / `PTY_TOOLS_ATTACH_TTL`.
pub const DEFAULT_TOOLS_ATTACH_MAX_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Largest value `[pty].tools_attach_ttl_ceiling` may take (365 days).
pub const MAX_TOOLS_ATTACH_CEILING: Duration = Duration::from_secs(365 * 24 * 60 * 60);
/// Bound on requests a session may have in flight toward its Mac. Past it the
/// loopback caller gets a JSON-RPC error immediately rather than queueing.
pub const MAX_INFLIGHT_PER_SESSION: usize = 64;
/// How long a forwarded request may wait for the Mac before the loopback caller
/// is told so. Screenshots and AppleScript can be slow; a hung Mac must not be
/// a hung CLI.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// Per-computer timeout when aggregating `tools/list` across attached Macs, so
/// one hung Mac does not stall discovery of other attached computers.
pub const TOOLS_LIST_TIMEOUT: Duration = Duration::from_secs(5);
/// Per-slot attach burst limit to prevent rapid duplicate-`computer_id`
/// takeover storms and `TIME_WAIT` accumulation.
const ATTACH_RATE_LIMIT: u32 = 5;
const ATTACH_RATE_WINDOW: Duration = Duration::from_secs(5);
const ATTACH_RATE_COOLDOWN: Duration = Duration::from_secs(5);
/// Largest JSON-RPC body accepted from the loopback side.
pub const MAX_LOOPBACK_BODY_BYTES: usize = 1024 * 1024;
/// Largest WS message accepted from the Mac. Screenshot results are base64 PNGs
/// of a whole display, so this is deliberately generous.
pub const MAX_MAC_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Liveness: the runtime pings the Mac at this interval and closes with
/// [`close_code::LIVENESS_TIMEOUT`] after [`MAX_MISSED_PINGS`] intervals with no
/// inbound frame of any kind.
///
/// Missed pings are counted even while a request is in flight. A ping is the
/// only signal that tells a busy Mac from a half-open TCP path, and suspending
/// it for a call would only stretch a dead socket's lifetime by up to
/// [`REQUEST_TIMEOUT`], after which the caller gets `-32003` anyway. A client
/// that keeps a receive outstanding answers pings during any call (the WS layer
/// does it), so the budget costs a correct client nothing.
pub const PING_INTERVAL: Duration = Duration::from_secs(20);
pub const MAX_MISSED_PINGS: u32 = 3;
/// The MCP protocol revision this runtime speaks to both sides.
pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";
/// Name of the tool the runtime answers itself, attached or not.
pub const STATUS_TOOL: &str = "instance_status";
/// Name of the discovery tool listing granted/attached computers in the session.
pub const LIST_COMPUTERS_TOOL: &str = "list_computers";
/// Name of the selection tool choosing which computer handles bare-name calls.
pub const USE_COMPUTER_TOOL: &str = "use_computer";
/// Outbound-frame queue toward the Mac.
const TO_MAC_QUEUE: usize = 64;

/// Controls how `tools/list` exposes attached computers' tools.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ToolsListMode {
    /// Weakened Q3 fallback: `tools/list` always lists `instance_status`,
    /// `list_computers`, `use_computer`, and all `<computer>__<tool>` prefixed
    /// tools (plus bare names for the legacy `default` slot). `use_computer`
    /// sets the bare-name routing target.
    #[default]
    AlwaysPrefixed,
    /// Q3 hybrid: `tools/list` always lists `instance_status`, `list_computers`,
    /// and `use_computer`; once `use_computer` selects a computer, its tools
    /// are exposed as bare names and `notifications/tools/list_changed` is
    /// emitted. `<computer>__<tool>` remains callable as a stateless direct
    /// channel.
    DynamicListChanged,
}

impl ToolsListMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AlwaysPrefixed => "always_prefixed",
            Self::DynamicListChanged => "dynamic_list_changed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ComputerSelection {
    computer: ComputerId,
    grant_epoch: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SelectionState {
    Selected(ComputerSelection),
    /// A prior `use_computer` selection was invalidated (revoked, expired, or
    /// epoch-rotated). Kept distinct from "never selected" so bare-name calls
    /// fail closed instead of silently falling back to `default`.
    Invalidated,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SelectionResolution {
    None,
    Selected(ComputerId),
    Invalidated,
}

// ---------------------------------------------------------------------------
// Grants
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Grant {
    hash: [u8; 32],
    expires_at: Instant,
    epoch: u64,
}

/// Why a session's Mac last went away, kept so `instance_status` can tell an
/// agent "the socket dropped, the Mac will redial" from "the lease is gone".
#[derive(Clone, Copy)]
struct Detach {
    code: u16,
    at: Instant,
}

/// One-time result of minting. The plaintext is returned to the admin caller and
/// is not retained.
pub struct MintedToolsAttach {
    pub plaintext: SecretBytes,
    pub verifier: String,
    pub expires_at: Instant,
}

// ---------------------------------------------------------------------------
// Attached socket
// ---------------------------------------------------------------------------

/// Composite key for per-(session, computer) slots in `ToolsHub`.
pub type SlotKey = (SessionName, ComputerId);

#[derive(Clone, Default)]
struct AttachRateState {
    timestamps: VecDeque<Instant>,
    cooldown_until: Option<Instant>,
}

/// One reverse-attached Mac. Dropped from the hub when its socket closes.
pub struct Attached {
    session: SessionName,
    computer: ComputerId,
    peer: String,
    since: Instant,
    to_mac: mpsc::Sender<Message>,
    pending: Mutex<HashMap<u64, oneshot::Sender<Value>>>,
    next_id: AtomicU64,
    closed: AtomicBool,
    close_code: AtomicU64,
    close_tx: watch::Sender<bool>,
    server_info: Mutex<Option<Value>>,
    sys_info: Mutex<Option<Value>>,
}

impl Attached {
    /// Ask the socket to close with `code`. Idempotent: the first code wins, so a
    /// lifecycle reason chosen by the hub (revoke, takeover, TTL) is never
    /// overwritten by the generic fallback the socket task applies on exit.
    fn close(&self, code: u16) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.close_code.store(u64::from(code), Ordering::Release);
        let _ = self.to_mac.try_send(Message::Close(Some(CloseFrame {
            code,
            reason: close_reason(code).into(),
        })));
        let _ = self.close_tx.send(true);
        self.fail_pending();
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn fail_pending(&self) {
        let drained: Vec<_> = self.pending.lock().drain().collect();
        for (_, waiter) in drained {
            // A dropped sender is how the awaiting caller learns the socket is
            // gone; it maps that to a JSON-RPC error itself.
            drop(waiter);
        }
    }

    /// Forward one request to the Mac and wait for its response, with the id
    /// rewritten so concurrent loopback callers cannot collide.
    async fn call(&self, request: Value) -> Result<Value, CallError> {
        self.call_with_timeout(request, REQUEST_TIMEOUT).await
    }

    /// Forward one request to the Mac with an explicit timeout.
    async fn call_with_timeout(
        &self,
        mut request: Value,
        timeout: Duration,
    ) -> Result<Value, CallError> {
        if self.is_closed() {
            return Err(CallError::NotAttached);
        }
        let (tx, rx) = oneshot::channel();
        let id = {
            let mut pending = self.pending.lock();
            if pending.len() >= MAX_INFLIGHT_PER_SESSION {
                return Err(CallError::TooManyInFlight);
            }
            let id = self.next_id.fetch_add(1, Ordering::AcqRel);
            pending.insert(id, tx);
            id
        };
        if let Some(object) = request.as_object_mut() {
            object.insert("id".into(), json!(id));
        }
        let deadline = tokio::time::Instant::now() + timeout;
        match tokio::time::timeout_at(
            deadline,
            self.to_mac.send(Message::Text(request.to_string().into())),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                self.pending.lock().remove(&id);
                return Err(CallError::NotAttached);
            }
            Err(_) => {
                self.pending.lock().remove(&id);
                return Err(CallError::Timeout);
            }
        }
        match tokio::time::timeout_at(deadline, rx).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(_)) => Err(CallError::NotAttached),
            Err(_) => {
                self.pending.lock().remove(&id);
                Err(CallError::Timeout)
            }
        }
    }

    /// Route a frame from the Mac: a response completes a pending call; a
    /// request from the Mac is answered minimally; notifications are dropped
    /// (there is no push channel toward the CLI).
    fn on_mac_frame(&self, frame: Value) {
        let is_response = frame.get("result").is_some() || frame.get("error").is_some();
        if is_response {
            let Some(id) = frame.get("id").and_then(Value::as_u64) else {
                return;
            };
            if let Some(waiter) = self.pending.lock().remove(&id) {
                let _ = waiter.send(frame);
            }
            return;
        }
        let Some(method) = frame.get("method").and_then(Value::as_str) else {
            return;
        };
        let Some(id) = frame.get("id").cloned() else {
            // Notification from the Mac (e.g. tools/list_changed). Nothing to
            // deliver it to.
            return;
        };
        let reply = match method {
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            _ => rpc_error(id, -32601, "method not supported by the openab-pty mux"),
        };
        let _ = self
            .to_mac
            .try_send(Message::Text(reply.to_string().into()));
    }

    fn status(&self, grant_expires_at: Option<Instant>) -> Value {
        json!({
            "attached": true,
            "session": self.session.as_str(),
            "computer_id": self.computer.as_str(),
            "peer": self.peer,
            "attached_for_secs": self.since.elapsed().as_secs(),
            "in_flight": self.pending.lock().len(),
            "server": self.server_info.lock().clone(),
            "grant_expires_in_secs": grant_expires_at
                .map(|at| at.saturating_duration_since(Instant::now()).as_secs()),
        })
    }
}

/// Why a forwarded call did not produce a response from the Mac.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallError {
    NotAttached,
    TooManyInFlight,
    Timeout,
}

impl CallError {
    fn rpc_code(self) -> i64 {
        match self {
            // Implementation-defined server errors, in the JSON-RPC reserved range.
            Self::NotAttached => -32001,
            Self::TooManyInFlight => -32002,
            Self::Timeout => -32003,
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::NotAttached => {
                "no Mac is attached to this session (ask the human to lend one from OpenAB Connect / Remote)"
            }
            Self::TooManyInFlight => "too many requests in flight toward the attached Mac",
            Self::Timeout => "the attached Mac did not answer in time",
        }
    }
}

// ---------------------------------------------------------------------------
// Hub
// ---------------------------------------------------------------------------

/// Per-session grants, loopback keys and live attaches.
///
/// Held by the server state. The admin routes mint and revoke; the attach route
/// verifies and installs sockets; the loopback route calls; the ticker sweeps.
///
/// Lock order when multiple maps are held together: `grants` -> `attached` -> `selections`.
pub struct ToolsHub {
    grants: Mutex<HashMap<SlotKey, Grant>>,
    /// Random per-session path component for the loopback endpoint. Created
    /// when a session's child is spawned, so it exists before the CLI can ask.
    loopback_keys: Mutex<HashMap<SessionName, [u8; 32]>>,
    attached: Mutex<HashMap<SlotKey, Arc<Attached>>>,
    /// Per-session selected computer state for bare-name tool routing.
    selections: Mutex<HashMap<SessionName, SelectionState>>,
    /// Per-session broadcast channel for MCP server-to-client notifications
    /// (such as `notifications/tools/list_changed`).
    notifications: Mutex<HashMap<SessionName, broadcast::Sender<Value>>>,
    /// Last detach per (session, computer). Recorded when the current socket
    /// goes away or a grant is revoked; forgotten with the session.
    last_detach: Mutex<HashMap<SlotKey, Detach>>,
    /// Per-slot attach rate state to throttle duplicate `computer_id` takeover
    /// storms and prevent `TIME_WAIT` accumulation.
    attach_rate: Mutex<HashMap<SlotKey, AttachRateState>>,
    next_epoch: AtomicU64,
    has_post_verify_gate: AtomicBool,
    post_verify_gate: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
    max_ttl: Duration,
    ping_interval: Duration,
    request_timeout: Duration,
    list_timeout: Duration,
    list_mode: Mutex<ToolsListMode>,
    audit: AuditLogger,
}

impl ToolsHub {
    /// `max_ttl` is an operator ceiling, not the default lease. Requests that
    /// omit `ttl_secs` remain one hour for backwards compatibility.
    pub fn new(max_ttl: Duration, audit: AuditLogger) -> Self {
        Self {
            grants: Mutex::new(HashMap::new()),
            loopback_keys: Mutex::new(HashMap::new()),
            attached: Mutex::new(HashMap::new()),
            selections: Mutex::new(HashMap::new()),
            notifications: Mutex::new(HashMap::new()),
            last_detach: Mutex::new(HashMap::new()),
            attach_rate: Mutex::new(HashMap::new()),
            next_epoch: AtomicU64::new(1),
            has_post_verify_gate: AtomicBool::new(false),
            post_verify_gate: Mutex::new(None),
            max_ttl,
            ping_interval: PING_INTERVAL,
            request_timeout: REQUEST_TIMEOUT,
            list_timeout: TOOLS_LIST_TIMEOUT,
            list_mode: Mutex::new(ToolsListMode::default()),
            audit,
        }
    }

    /// Override the `tools/list` discovery mode ([`ToolsListMode::AlwaysPrefixed`] by default).
    pub fn with_list_mode(self, mode: ToolsListMode) -> Self {
        *self.list_mode.lock() = mode;
        self
    }

    /// Switch the `tools/list` discovery mode. Intended for startup or test
    /// configuration before serving; emits `notifications/tools/list_changed`
    /// to any active subscribers if switched to `DynamicListChanged`.
    pub fn set_list_mode(&self, mode: ToolsListMode) {
        *self.list_mode.lock() = mode;
        if mode == ToolsListMode::DynamicListChanged {
            let sessions: Vec<SessionName> = self.notifications.lock().keys().cloned().collect();
            for session in sessions {
                self.notify_tools_list_changed(&session);
            }
        }
    }

    /// Current `tools/list` discovery mode.
    pub fn list_mode(&self) -> ToolsListMode {
        *self.list_mode.lock()
    }

    /// Subscribe to server-to-client MCP notifications (e.g.
    /// `notifications/tools/list_changed`) for `session`.
    pub fn subscribe_notifications(&self, session: &SessionName) -> broadcast::Receiver<Value> {
        let mut map = self.notifications.lock();
        map.entry(session.clone())
            .or_insert_with(|| broadcast::channel(32).0)
            .subscribe()
    }

    fn notify_tools_list_changed(&self, session: &SessionName) {
        if self.list_mode() != ToolsListMode::DynamicListChanged {
            return;
        }
        if let Some(tx) = self.notifications.lock().get(session) {
            let _ = tx.send(json!({
                "jsonrpc": "2.0",
                "method": "notifications/tools/list_changed"
            }));
        }
    }

    /// Override the liveness ping interval ([`PING_INTERVAL`] by default). Tests
    /// use it to observe a liveness close without waiting over a minute.
    pub fn with_ping_interval(mut self, interval: Duration) -> Self {
        self.ping_interval = interval.max(Duration::from_millis(1));
        self
    }

    /// Override the forwarded `tools/call` timeout ([`REQUEST_TIMEOUT`] by default).
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Override the per-computer `tools/list` aggregation timeout ([`TOOLS_LIST_TIMEOUT`] by default).
    pub fn with_list_timeout(mut self, timeout: Duration) -> Self {
        self.list_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    pub fn max_ttl(&self) -> Duration {
        self.max_ttl
    }

    // -- grants -------------------------------------------------------------

    /// Mint (or rotate) the attach secret for a `(session, computer)` slot. A
    /// live attach, if any, keeps its socket: renewal is "new secret, same
    /// connection", so a Mac that redials after the old secret expires is not
    /// evicted mid-grant.
    pub fn mint(
        &self,
        session: &SessionName,
        computer: &ComputerId,
    ) -> Result<MintedToolsAttach, Error> {
        self.mint_with_ttl(
            session,
            computer,
            DEFAULT_TOOLS_ATTACH_TTL.min(self.max_ttl),
        )
    }

    /// Mint with the admin caller's requested lifetime. Refuse rather than cap:
    /// a silent cap is exactly how a 12-hour Connect lease used to become one
    /// hour while every layer reported success.
    pub fn mint_with_ttl(
        &self,
        session: &SessionName,
        computer: &ComputerId,
        ttl: Duration,
    ) -> Result<MintedToolsAttach, Error> {
        self.mint_with_ttl_at(session, computer, ttl, Instant::now(), None)
    }

    /// [`Self::mint_with_ttl`] with a caller-supplied `now` and an optional
    /// hard `cap` on the expiry (the session's absolute deadline). The expiry is
    /// `min(now + ttl, cap)`, so a second-boundary race can never put a grant
    /// past the session it belongs to.
    pub fn mint_with_ttl_at(
        &self,
        session: &SessionName,
        computer: &ComputerId,
        ttl: Duration,
        now: Instant,
        cap: Option<Instant>,
    ) -> Result<MintedToolsAttach, Error> {
        if ttl.is_zero() {
            return Err(Error::Other("tools attach TTL must be non-zero".into()));
        }
        if ttl > self.max_ttl {
            return Err(Error::Other(format!(
                "tools attach TTL exceeds configured maximum of {} seconds",
                self.max_ttl.as_secs()
            )));
        }
        let encoded = random_hex()?;
        let hash = sha256(&encoded);
        let expires_at = cap.map_or(now + ttl, |cap| (now + ttl).min(cap));
        let key = (session.clone(), computer.clone());
        let epoch = self.next_epoch.fetch_add(1, Ordering::Relaxed);
        let selection_cleared = {
            let mut grants = self.grants.lock();
            let mut selections = self.selections.lock();
            grants.insert(
                key,
                Grant {
                    hash,
                    expires_at,
                    epoch,
                },
            );
            if matches!(
                selections.get(session),
                Some(SelectionState::Selected(sel))
                    if sel.computer == *computer && sel.grant_epoch != epoch
            ) {
                selections.insert(session.clone(), SelectionState::Invalidated);
                true
            } else {
                false
            }
        };
        if selection_cleared {
            self.notify_tools_list_changed(session);
        }
        self.audit.record_best_effort(
            AuditEvent::new(AuditKind::ToolsGrantMinted)
                .session_name(session)
                .fingerprint(hash_fingerprint(&hash))
                .detail(format!("computer={computer} ttl_secs={}", ttl.as_secs())),
        );
        Ok(MintedToolsAttach {
            plaintext: SecretBytes::new(encoded),
            verifier: format!("sha256:{}", hex::encode(hash)),
            expires_at,
        })
    }

    /// Drop the grant and close any live attach for `(session, computer)` with
    /// `code`. Returns whether there was anything to revoke.
    pub fn revoke(&self, session: &SessionName, computer: &ComputerId, code: u16) -> bool {
        let key = (session.clone(), computer.clone());
        let (grant, attached, selection_cleared) = {
            let mut grants = self.grants.lock();
            let mut attached_map = self.attached.lock();
            let mut selections = self.selections.lock();
            let cleared = if matches!(
                selections.get(session),
                Some(SelectionState::Selected(sel)) if sel.computer == *computer
            ) {
                selections.insert(session.clone(), SelectionState::Invalidated);
                true
            } else {
                false
            };
            (grants.remove(&key), attached_map.remove(&key), cleared)
        };
        if let Some(grant) = &grant {
            self.audit.record_best_effort(
                AuditEvent::new(AuditKind::ToolsGrantRevoked)
                    .session_name(session)
                    .fingerprint(hash_fingerprint(&grant.hash))
                    .detail(format!("computer={computer} {}", close_reason(code))),
            );
        }
        if let Some(attached) = &attached {
            attached.close(code);
        }
        let revoked = grant.is_some() || attached.is_some();
        if revoked {
            self.record_detach(session, computer, code);
        }
        if selection_cleared {
            self.notify_tools_list_changed(session);
        }
        revoked
    }

    /// Drop all grants and close all live attaches for `session` with `code`.
    /// Returns whether anything was revoked.
    pub fn revoke_session(&self, session: &SessionName, code: u16) -> bool {
        let mut computers: Vec<ComputerId> = self
            .grants
            .lock()
            .keys()
            .filter(|(s, _)| s == session)
            .map(|(_, c)| c.clone())
            .collect();
        computers.extend(
            self.attached
                .lock()
                .keys()
                .filter(|(s, _)| s == session)
                .map(|(_, c)| c.clone()),
        );
        computers.sort();
        computers.dedup();
        let mut any = false;
        for computer in computers {
            if self.revoke(session, &computer, code) {
                any = true;
            }
        }
        any
    }

    fn record_detach(&self, session: &SessionName, computer: &ComputerId, code: u16) {
        self.last_detach.lock().insert(
            (session.clone(), computer.clone()),
            Detach {
                code,
                at: Instant::now(),
            },
        );
    }

    /// Constant-time verification of a presented attach secret for
    /// `(session, computer)`. Erases the presented bytes before returning, as
    /// [`crate::token`] does. Returns the active grant's epoch so
    /// [`Self::serve_attached`] can detect a concurrent revoke before install.
    pub fn verify(
        &self,
        session: &SessionName,
        computer: &ComputerId,
        presented: &mut SecretBytes,
        source: &str,
    ) -> Result<u64, Error> {
        let presented_hash = sha256(presented.as_bytes());
        presented.zeroize();
        let now = Instant::now();
        let key = (session.clone(), computer.clone());
        let mut grants = self.grants.lock();
        let epoch = grants.get(&key).and_then(|grant| {
            (grant.expires_at > now && bool::from(presented_hash.ct_eq(&grant.hash)))
                .then_some(grant.epoch)
        });
        if let Some(epoch) = epoch {
            return Ok(epoch);
        }
        if grants
            .get(&key)
            .is_some_and(|grant| grant.expires_at <= now)
        {
            grants.remove(&key);
        }
        drop(grants);
        self.audit.record_best_effort(
            AuditEvent::new(AuditKind::ToolsAuthFailure)
                .session_name(session)
                .source(source)
                .detail(format!(
                    "computer={computer} invalid_or_expired_tools_attach_secret"
                )),
        );
        Err(Error::Unauthorized)
    }

    /// Per-`(session, computer)` attach rate limiter. Prevents rapid duplicate
    /// `computer_id` contention from looping through `TAKEOVER` and building up
    /// a `TIME_WAIT` storm.
    pub fn check_attach_rate(
        &self,
        session: &SessionName,
        computer: &ComputerId,
    ) -> Result<(), Duration> {
        let now = Instant::now();
        let key = (session.clone(), computer.clone());
        let mut map = self.attach_rate.lock();
        let state = map.entry(key).or_default();
        if let Some(until) = state.cooldown_until {
            if until > now {
                return Err(until.duration_since(now));
            }
            state.cooldown_until = None;
            state.timestamps.clear();
        }
        while state
            .timestamps
            .front()
            .is_some_and(|t| now.duration_since(*t) > ATTACH_RATE_WINDOW)
        {
            state.timestamps.pop_front();
        }
        if state.timestamps.len() >= ATTACH_RATE_LIMIT as usize {
            let until = now + ATTACH_RATE_COOLDOWN;
            state.cooldown_until = Some(until);
            return Err(ATTACH_RATE_COOLDOWN);
        }
        state.timestamps.push_back(now);
        Ok(())
    }

    fn has_active_grant(&self, session: &SessionName, computer: &ComputerId) -> bool {
        let now = Instant::now();
        self.grants
            .lock()
            .get(&(session.clone(), computer.clone()))
            .is_some_and(|grant| grant.expires_at > now)
    }

    fn grant_expiry(&self, session: &SessionName, computer: &ComputerId) -> Option<Instant> {
        let now = Instant::now();
        self.grants
            .lock()
            .get(&(session.clone(), computer.clone()))
            .filter(|grant| grant.expires_at > now)
            .map(|grant| grant.expires_at)
    }

    fn any_grant_expiry(&self, session: &SessionName) -> Option<Instant> {
        let now = Instant::now();
        self.grants
            .lock()
            .iter()
            .filter(|((s, _), g)| s == session && g.expires_at > now)
            .map(|(_, g)| g.expires_at)
            .max()
    }

    // -- loopback keys --------------------------------------------------------

    /// Fresh random key for a session's loopback URL. Called by the session
    /// manager at spawn; the previous key (if any) stops working, which is right:
    /// the old shell is gone.
    pub fn issue_loopback_key(&self, session: &SessionName) -> String {
        let mut raw = [0u8; 32];
        // A failure here is not worth refusing the spawn over; a zero key simply
        // never matches, so the session has no tools until a restart.
        if getrandom::fill(&mut raw).is_err() {
            tracing::warn!(%session, "OS RNG failed while issuing a tools loopback key");
            self.loopback_keys.lock().remove(session);
            return String::new();
        }
        self.loopback_keys.lock().insert(session.clone(), raw);
        hex::encode(raw)
    }

    /// Whether `presented` is the current loopback key for `session`.
    pub fn check_loopback_key(&self, session: &SessionName, presented: &str) -> bool {
        let Ok(bytes) = hex::decode(presented) else {
            return false;
        };
        let Some(expected) = self.loopback_keys.lock().get(session).copied() else {
            return false;
        };
        bytes.len() == expected.len() && bool::from(bytes.as_slice().ct_eq(&expected))
    }

    /// The session whose current loopback key is `presented`, for the
    /// session-independent `POST /mcp` + `Authorization: Bearer` route. Every
    /// key is compared in constant time and the scan never exits early, so the
    /// answer's timing does not depend on which session (if any) matched.
    pub fn session_for_loopback_key(&self, presented: &str) -> Option<SessionName> {
        let bytes = hex::decode(presented).ok()?;
        if bytes.len() != 32 {
            return None;
        }
        let keys = self.loopback_keys.lock();
        let mut found: Option<SessionName> = None;
        for (session, expected) in keys.iter() {
            if bool::from(bytes.as_slice().ct_eq(expected)) {
                found = Some(session.clone());
            }
        }
        found
    }

    pub fn forget_session(&self, session: &SessionName) {
        self.loopback_keys.lock().remove(session);
        self.revoke_session(session, close_code::SESSION_ENDED);
        self.selections.lock().remove(session);
        self.notifications.lock().remove(session);
        self.last_detach.lock().retain(|(s, _), _| s != session);
        self.attach_rate.lock().retain(|(s, _), _| s != session);
    }

    #[doc(hidden)]
    pub fn arm_post_verify_gate(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        *self.post_verify_gate.lock() = Some((entered_tx, release_rx));
        self.has_post_verify_gate.store(true, Ordering::Release);
        (entered_rx, release_tx)
    }

    #[doc(hidden)]
    pub async fn wait_post_verify_gate(&self) {
        if !self.has_post_verify_gate.load(Ordering::Acquire) {
            return;
        }
        let gate = self.post_verify_gate.lock().take();
        self.has_post_verify_gate.store(false, Ordering::Release);
        if let Some((entered_tx, release_rx)) = gate {
            let _ = entered_tx.send(());
            let _ = release_rx.await;
        }
    }

    // -- attach ----------------------------------------------------------------

    /// Install a verified socket as `(session, computer)` if its grant epoch
    /// is still active and unrevoked. Any incumbent for the SAME
    /// `(session, computer)` is evicted with `TAKEOVER`; different
    /// `computer_id`s on the same session do not evict each other. Runs until
    /// the socket closes.
    fn attach_reject_reason(
        grant: Option<&Grant>,
        grant_epoch: u64,
        now: Instant,
    ) -> Option<&'static str> {
        match grant {
            Some(g) if g.expires_at > now && g.epoch == grant_epoch => None,
            Some(g) if g.expires_at > now => {
                Some("tools grant rotated before attach (epoch mismatch)")
            }
            _ => Some(close_reason(close_code::TOOLS_REVOKED)),
        }
    }

    pub async fn serve_attached(
        self: &Arc<Self>,
        session: SessionName,
        computer: ComputerId,
        grant_epoch: u64,
        socket: WebSocket,
        peer: String,
    ) {
        let (to_mac, mut from_hub) = mpsc::channel::<Message>(TO_MAC_QUEUE);
        let (close_tx, mut close_rx) = watch::channel(false);
        let attached = Arc::new(Attached {
            session: session.clone(),
            computer: computer.clone(),
            peer: peer.clone(),
            since: Instant::now(),
            to_mac,
            pending: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            closed: AtomicBool::new(false),
            close_code: AtomicU64::new(0),
            close_tx,
            server_info: Mutex::new(None),
            sys_info: Mutex::new(None),
        });
        let key = (session.clone(), computer.clone());
        let (reject_reason, evicted) = {
            let now = Instant::now();
            let grants = self.grants.lock();
            match Self::attach_reject_reason(grants.get(&key), grant_epoch, now) {
                None => {
                    let evicted = self.attached.lock().insert(key.clone(), attached.clone());
                    (None, evicted)
                }
                Some(reason) => (Some(reason), None),
            }
        };
        if let Some(reason) = reject_reason {
            tracing::info!(
                %session,
                %computer,
                reason,
                "tools attach lost race against grant revoke, expiry, or rotation before install"
            );
            let (mut sink, _) = socket.split();
            let _ = tokio::time::timeout(
                Duration::from_secs(1),
                sink.send(Message::Close(Some(CloseFrame {
                    code: close_code::TOOLS_REVOKED,
                    reason: reason.into(),
                }))),
            )
            .await;
            let _ = tokio::time::timeout(Duration::from_secs(1), sink.close()).await;
            return;
        }
        if let Some(incumbent) = evicted {
            tracing::info!(%session, %computer, "tools attach replaced an incumbent Mac");
            incumbent.close(close_code::TAKEOVER);
        }
        self.audit.record_best_effort(
            AuditEvent::new(AuditKind::ToolsAttach)
                .session_name(&session)
                .source(&peer)
                .detail(format!("computer={computer}")),
        );
        if matches!(
            self.selections.lock().get(&session),
            Some(SelectionState::Selected(sel)) if sel.computer == computer
        ) {
            self.notify_tools_list_changed(&session);
        }

        let (mut sink, mut stream) = socket.split();
        let mut writer_close_rx = attached.close_tx.subscribe();
        let writer_attached = attached.clone();
        let mut writer = tokio::spawn(async move {
            let mut sent_close = false;
            loop {
                if *writer_close_rx.borrow() {
                    break;
                }
                let next_msg = tokio::select! {
                    biased;
                    _ = writer_close_rx.changed() => {
                        if *writer_close_rx.borrow() {
                            None
                        } else {
                            continue;
                        }
                    }
                    msg = from_hub.recv() => msg,
                };
                let Some(message) = next_msg else {
                    break;
                };
                let closing = matches!(message, Message::Close(_));
                if tokio::time::timeout(Duration::from_secs(2), sink.send(message))
                    .await
                    .map_or(true, |r| r.is_err())
                {
                    sent_close = true;
                    break;
                }
                if closing {
                    sent_close = true;
                    break;
                }
            }
            if !sent_close && writer_attached.is_closed() {
                let code = writer_attached.close_code.load(Ordering::Acquire) as u16;
                if code != 0 {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(500),
                        sink.send(Message::Close(Some(CloseFrame {
                            code,
                            reason: close_reason(code).into(),
                        }))),
                    )
                    .await;
                }
            }
            let _ = tokio::time::timeout(Duration::from_millis(500), sink.close()).await;
        });

        // The runtime is the MCP client on this socket: handshake with the Mac so
        // its server info is known before the first CLI call arrives.
        let handshake = attached.clone();
        tokio::spawn(async move {
            let init = json!({
                "jsonrpc": "2.0",
                "method": "initialize",
                "params": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": { "name": "openab-pty", "version": env!("CARGO_PKG_VERSION") }
                }
            });
            match handshake.call(init).await {
                Ok(response) => {
                    *handshake.server_info.lock() = response
                        .get("result")
                        .and_then(|r| r.get("serverInfo"))
                        .cloned();
                    let initialized =
                        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
                    let _ = handshake
                        .to_mac
                        .send(Message::Text(initialized.to_string().into()))
                        .await;
                }
                Err(error) => {
                    tracing::warn!(session = %handshake.session, ?error, "MCP initialize toward the Mac failed");
                }
            }
        });

        let mut ping = tokio::time::interval(self.ping_interval);
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ping.tick().await;
        let mut missed: u32 = 0;
        loop {
            if *close_rx.borrow() {
                break;
            }
            tokio::select! {
                frame = stream.next() => {
                    let Some(Ok(frame)) = frame else { break };
                    missed = 0;
                    match frame {
                        Message::Text(text) => match serde_json::from_str::<Value>(&text) {
                            Ok(value) => attached.on_mac_frame(value),
                            Err(error) => tracing::debug!(%session, %error, "non-JSON text frame from the Mac"),
                        },
                        Message::Binary(bytes) => match serde_json::from_slice::<Value>(&bytes) {
                            Ok(value) => attached.on_mac_frame(value),
                            Err(error) => tracing::debug!(%session, %error, "non-JSON binary frame from the Mac"),
                        },
                        Message::Ping(payload) => {
                            let _ = attached.to_mac.try_send(Message::Pong(payload));
                        }
                        Message::Pong(_) => {}
                        Message::Close(_) => break,
                    }
                }
                _ = close_rx.changed() => {
                    if *close_rx.borrow() {
                        break;
                    }
                }
                _ = ping.tick() => {
                    if attached.is_closed() { break; }
                    missed += 1;
                    if missed > MAX_MISSED_PINGS {
                        tracing::info!(
                            %session,
                            code = close_code::LIVENESS_TIMEOUT,
                            "tools attach: Mac silent past the ping budget"
                        );
                        attached.close(close_code::LIVENESS_TIMEOUT);
                        break;
                    }
                    let _ = attached.to_mac.try_send(Message::Ping(Vec::new().into()));
                }
            }
            if attached.is_closed() {
                break;
            }
        }

        // Socket gone (or we decided it is). Normal closure unless a lifecycle
        // code was already chosen; then detach from the hub if still current.
        // Only the current socket records a detach: a revoke records its own
        // code, and a socket that lost a takeover leaves a newer one attached.
        attached.close(1000);
        let code = attached.close_code.load(Ordering::Acquire) as u16;
        {
            let mut map = self.attached.lock();
            if map
                .get(&key)
                .is_some_and(|current| Arc::ptr_eq(current, &attached))
            {
                map.remove(&key);
                drop(map);
                self.record_detach(&session, &computer, code);
                if matches!(
                    self.selections.lock().get(&session),
                    Some(SelectionState::Selected(sel)) if sel.computer == computer
                ) {
                    self.notify_tools_list_changed(&session);
                }
            }
        }
        if tokio::time::timeout(Duration::from_secs(2), &mut writer)
            .await
            .is_err()
        {
            writer.abort();
        }
        self.audit.record_best_effort(
            AuditEvent::new(AuditKind::ToolsDetach)
                .session_name(&session)
                .source(&peer)
                .detail(format!("computer={computer} {}", close_reason(code))),
        );
    }

    fn attached_for(&self, session: &SessionName, computer: &ComputerId) -> Option<Arc<Attached>> {
        self.attached
            .lock()
            .get(&(session.clone(), computer.clone()))
            .filter(|attached| !attached.is_closed())
            .cloned()
    }

    fn attached_for_session(&self, session: &SessionName) -> Vec<(ComputerId, Arc<Attached>)> {
        let mut slots: Vec<(ComputerId, Arc<Attached>)> = self
            .attached
            .lock()
            .iter()
            .filter(|((s, _), a)| s == session && !a.is_closed())
            .map(|((_, c), a)| (c.clone(), a.clone()))
            .collect();
        slots.sort_by(|(a, _), (b, _)| a.cmp(b));
        slots
    }

    /// Resolve the active `use_computer` selection for `session`, transitioning
    /// it to `SelectionState::Invalidated` if the grant expired, was revoked,
    /// or rotated epoch.
    fn resolve_selection_state(&self, session: &SessionName) -> SelectionResolution {
        let now = Instant::now();
        let (resolution, invalidated_now) = {
            let grants = self.grants.lock();
            let mut selections = self.selections.lock();
            match selections.get(session) {
                None => (SelectionResolution::None, false),
                Some(SelectionState::Invalidated) => (SelectionResolution::Invalidated, false),
                Some(SelectionState::Selected(sel)) => {
                    let valid = grants
                        .get(&(session.clone(), sel.computer.clone()))
                        .is_some_and(|g| g.expires_at > now && g.epoch == sel.grant_epoch);
                    if valid {
                        (SelectionResolution::Selected(sel.computer.clone()), false)
                    } else {
                        selections.insert(session.clone(), SelectionState::Invalidated);
                        (SelectionResolution::Invalidated, true)
                    }
                }
            }
        };
        if invalidated_now {
            self.notify_tools_list_changed(session);
        }
        resolution
    }

    fn resolve_selection(&self, session: &SessionName) -> Option<ComputerId> {
        match self.resolve_selection_state(session) {
            SelectionResolution::Selected(comp) => Some(comp),
            SelectionResolution::None | SelectionResolution::Invalidated => None,
        }
    }

    /// Currently selected computer for `session` if its grant and epoch are
    /// still valid.
    pub fn selected_computer(&self, session: &SessionName) -> Option<ComputerId> {
        self.resolve_selection(session)
    }

    // -- loopback surface -------------------------------------------------------

    /// Answer one JSON-RPC message from the CLI. `None` means "notification,
    /// nothing to return".
    pub async fn handle_loopback(&self, session: &SessionName, request: Value) -> Option<Value> {
        let id = request.get("id").cloned();
        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let Some(id) = id else {
            // Notification. `notifications/initialized` and friends are between
            // the CLI and us; the Mac has already been initialised by the hub.
            return None;
        };
        match method.as_str() {
            "initialize" => Some(self.local_initialize(session, id, &request)),
            "ping" => Some(json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
            "tools/list" => Some(self.tools_list(session, id, request).await),
            "tools/call" => Some(self.tools_call(session, id, request).await),
            _ => {
                let target = match self.resolve_selection_state(session) {
                    SelectionResolution::Selected(comp) => Some(comp),
                    SelectionResolution::Invalidated => None,
                    SelectionResolution::None => (self.list_mode()
                        == ToolsListMode::AlwaysPrefixed)
                        .then(ComputerId::default_slot),
                };
                match target
                    .filter(|comp| self.has_active_grant(session, comp))
                    .and_then(|comp| self.attached_for(session, &comp))
                {
                    Some(attached) => Some(
                        forward_with_timeout(&attached, id, request, self.request_timeout).await,
                    ),
                    None => Some(rpc_error(
                        id,
                        -32601,
                        "method not available: no computer is selected or attached to this session",
                    )),
                }
            }
        }
    }

    fn local_initialize(&self, session: &SessionName, id: Value, request: &Value) -> Value {
        // Echo a version the client offered when it is one we know; otherwise
        // state ours and let the client decide.
        let offered = request
            .get("params")
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str)
            .unwrap_or(MCP_PROTOCOL_VERSION);
        let version = if offered == MCP_PROTOCOL_VERSION || offered == "2025-03-26" {
            offered
        } else {
            MCP_PROTOCOL_VERSION
        };
        let attached = !self.attached_for_session(session).is_empty();
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": version,
                "capabilities": { "tools": { "listChanged": true } },
                "serverInfo": { "name": "openab-pty-tools", "version": env!("CARGO_PKG_VERSION") },
                "instructions": if attached {
                    "A Mac is currently lent to this session. Its tools are listed under tools/list alongside instance_status. The grant is time-bounded; call instance_status if a tool starts failing."
                } else {
                    "No Mac is attached to this session right now. Only instance_status is available; ask the human to lend a Mac from OpenAB Connect or Remote, then call tools/list again."
                }
            }
        })
    }

    async fn tools_list(&self, session: &SessionName, id: Value, request: Value) -> Value {
        let mut local_tools = local_discovery_tools();
        match self.list_mode() {
            ToolsListMode::DynamicListChanged => {
                let mut tools = Vec::new();
                if let Some(selected) = self.resolve_selection(session) {
                    if let Some(attached) = self.attached_for(session, &selected) {
                        if let Ok(mut response) =
                            attached.call_with_timeout(request, self.list_timeout).await
                        {
                            if let Some(remote_tools) = response
                                .get_mut("result")
                                .and_then(|r| r.get_mut("tools"))
                                .and_then(Value::as_array_mut)
                            {
                                for tool in remote_tools.drain(..) {
                                    let Some(tool_name) = tool.get("name").and_then(Value::as_str)
                                    else {
                                        continue;
                                    };
                                    if is_local_tool_name(tool_name) || tool_name.contains("__") {
                                        continue;
                                    }
                                    tools.push(tool);
                                }
                            }
                        }
                    }
                }
                tools.append(&mut local_tools);
                json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": tools } })
            }
            ToolsListMode::AlwaysPrefixed => {
                let slots = self.attached_for_session(session);
                if slots.is_empty() {
                    return json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": local_tools } });
                }
                let list_timeout = self.list_timeout;
                let futures = slots.into_iter().map(|(computer, attached)| {
                    let req = request.clone();
                    async move {
                        let res = attached.call_with_timeout(req, list_timeout).await;
                        (computer, res)
                    }
                });
                let results = join_all(futures).await;
                let mut merged_tools: Vec<Value> = Vec::new();
                for (computer, res) in results {
                    let Ok(mut response) = res else {
                        // Single-computer timeout or error is isolated: skip this slot
                        // without failing or blocking the remaining attached computers.
                        continue;
                    };
                    let Some(tools) = response
                        .get_mut("result")
                        .and_then(|r| r.get_mut("tools"))
                        .and_then(Value::as_array_mut)
                    else {
                        continue;
                    };
                    for mut tool in tools.drain(..) {
                        let Some(tool_name) = tool.get("name").and_then(Value::as_str) else {
                            continue;
                        };
                        if is_local_tool_name(tool_name) {
                            continue;
                        }
                        if !computer.is_default() || tool_name.contains("__") {
                            let prefixed = format!("{}__{}", computer.as_str(), tool_name);
                            if let Some(obj) = tool.as_object_mut() {
                                obj.insert("name".into(), Value::String(prefixed));
                            }
                        }
                        merged_tools.push(tool);
                    }
                }
                merged_tools.append(&mut local_tools);
                json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": merged_tools } })
            }
        }
    }

    async fn tools_call(&self, session: &SessionName, id: Value, mut request: Value) -> Value {
        let name = request
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if name == STATUS_TOOL {
            self.audit_tools_call(session, "local", "local", "local_status");
            let slots = self.attached_for_session(session);
            let status = if slots.is_empty() {
                self.detached_status(session)
            } else if slots.len() == 1 && slots[0].0.is_default() {
                let (comp, attached) = &slots[0];
                attached.status(self.grant_expiry(session, comp))
            } else {
                let computers: Vec<Value> = slots
                    .iter()
                    .map(|(comp, attached)| attached.status(self.grant_expiry(session, comp)))
                    .collect();
                let first = &computers[0];
                json!({
                    "attached": true,
                    "session": session.as_str(),
                    "computers": computers,
                    "peer": first["peer"],
                    "server": first["server"],
                    "in_flight": first["in_flight"],
                })
            };
            return tool_ok_result(id, status);
        }
        if name == LIST_COMPUTERS_TOOL {
            self.audit_tools_call(session, "local", "local", "local_list_computers");
            return self.list_computers_call(session, id);
        }
        if name == USE_COMPUTER_TOOL {
            return self.use_computer_call(session, id, &request);
        }
        if let Some((comp_str, tool_name)) = name.split_once("__") {
            let Ok(computer) = ComputerId::parse(comp_str) else {
                self.audit_tools_call(session, "invalid", "prefixed", "invalid_computer_id");
                return tool_error_result(id, CallError::NotAttached.message());
            };
            if !self.has_active_grant(session, &computer) {
                self.audit_tools_call(session, computer.as_str(), "prefixed", "grant_expired");
                return tool_error_result(id, CallError::NotAttached.message());
            }
            if let Some(params) = request.get_mut("params").and_then(Value::as_object_mut) {
                params.insert("name".into(), Value::String(tool_name.to_owned()));
            }
            return match self.attached_for(session, &computer) {
                Some(attached) => {
                    self.audit_tools_call(session, computer.as_str(), "prefixed", "forwarded");
                    let resp =
                        forward_with_timeout(&attached, id, request, self.request_timeout).await;
                    cache_sys_info_if_applicable(&attached, tool_name, &resp);
                    resp
                }
                None if self.grant_expiry(session, &computer).is_some() => {
                    self.audit_tools_call(
                        session,
                        computer.as_str(),
                        "prefixed",
                        "detached_grant_pending",
                    );
                    tool_error_result(id, REDIAL_HINT)
                }
                None => {
                    self.audit_tools_call(session, computer.as_str(), "prefixed", "not_attached");
                    tool_error_result(id, CallError::NotAttached.message())
                }
            };
        }

        // Bare-name tool call: route to the selected computer (bound to
        // `(session, grant_epoch)`). If a prior selection was invalidated,
        // fail closed and never fall back to `default`.
        match self.resolve_selection_state(session) {
            SelectionResolution::Selected(selected) => {
                if !self.has_active_grant(session, &selected) {
                    self.audit_tools_call(session, selected.as_str(), "selected", "grant_expired");
                    return tool_error_result(id, NO_COMPUTER_SELECTED_HINT);
                }
                return match self.attached_for(session, &selected) {
                    Some(attached) => {
                        self.audit_tools_call(session, selected.as_str(), "selected", "forwarded");
                        let resp =
                            forward_with_timeout(&attached, id, request, self.request_timeout)
                                .await;
                        cache_sys_info_if_applicable(&attached, &name, &resp);
                        resp
                    }
                    None if self.grant_expiry(session, &selected).is_some() => {
                        self.audit_tools_call(
                            session,
                            selected.as_str(),
                            "selected",
                            "detached_grant_pending",
                        );
                        tool_error_result(id, REDIAL_HINT)
                    }
                    None => {
                        self.audit_tools_call(
                            session,
                            selected.as_str(),
                            "selected",
                            "not_attached",
                        );
                        tool_error_result(id, NO_COMPUTER_SELECTED_HINT)
                    }
                };
            }
            SelectionResolution::Invalidated => {
                self.audit_tools_call(session, "none", "bare", "selection_invalidated");
                return tool_error_result(id, NO_COMPUTER_SELECTED_HINT);
            }
            SelectionResolution::None => {}
        }

        if self.list_mode() == ToolsListMode::AlwaysPrefixed {
            let default_comp = ComputerId::default_slot();
            if self.has_active_grant(session, &default_comp) {
                if let Some(attached) = self.attached_for(session, &default_comp) {
                    self.audit_tools_call(session, default_comp.as_str(), "default", "forwarded");
                    let resp =
                        forward_with_timeout(&attached, id, request, self.request_timeout).await;
                    cache_sys_info_if_applicable(&attached, &name, &resp);
                    return resp;
                }
            }
            if !self.attached_for_session(session).is_empty() {
                self.audit_tools_call(session, "none", "bare", "no_computer_selected");
                return tool_error_result(id, NO_COMPUTER_SELECTED_HINT);
            }
            if self.any_grant_expiry(session).is_some() {
                self.audit_tools_call(session, "none", "bare", "detached_grant_pending");
                return tool_error_result(id, REDIAL_HINT);
            }
        }

        self.audit_tools_call(session, "none", "bare", "no_computer_selected");
        tool_error_result(id, NO_COMPUTER_SELECTED_HINT)
    }

    fn list_computers_call(&self, session: &SessionName, id: Value) -> Value {
        let selected = self.resolve_selection(session);
        let now = Instant::now();
        let grants = self.grants.lock();
        let attached = self.attached.lock();
        let mut comp_names: Vec<ComputerId> = grants
            .iter()
            .filter(|((s, _), g)| s == session && g.expires_at > now)
            .map(|((_, c), _)| c.clone())
            .chain(
                attached
                    .iter()
                    .filter(|((s, _), a)| s == session && !a.is_closed())
                    .map(|((_, c), _)| c.clone()),
            )
            .collect();
        comp_names.sort();
        comp_names.dedup();

        let computers: Vec<Value> = comp_names
            .into_iter()
            .map(|comp| {
                let key = (session.clone(), comp.clone());
                let grant = grants.get(&key).filter(|g| g.expires_at > now);
                let live = attached.get(&key).filter(|a| !a.is_closed());
                let is_selected = selected.as_ref() == Some(&comp);
                json!({
                    "computer_id": comp.as_str(),
                    "attached": live.is_some(),
                    "granted": grant.is_some(),
                    "grant_expires_in_secs": grant.map(|g| g.expires_at.saturating_duration_since(now).as_secs()),
                    "selected": is_selected,
                    "peer": live.map(|a| a.peer.clone()),
                    "attached_for_secs": live.map(|a| a.since.elapsed().as_secs()),
                    "server_info": live.and_then(|a| a.server_info.lock().clone()),
                    "sys_info": live.and_then(|a| a.sys_info.lock().clone()),
                })
            })
            .collect();
        drop(attached);
        drop(grants);

        let payload = json!({
            "session": session.as_str(),
            "selected_computer": selected.as_ref().map(ComputerId::as_str),
            "tools_list_mode": self.list_mode().as_str(),
            "computers": computers,
        });
        tool_ok_result(id, payload)
    }

    fn use_computer_call(&self, session: &SessionName, id: Value, request: &Value) -> Value {
        let raw_comp = request
            .get("params")
            .and_then(|p| p.get("arguments"))
            .and_then(|a| a.get("computer_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(raw_comp) = raw_comp else {
            self.audit_tools_call(session, "invalid", "local", "missing_computer_id");
            return tool_error_result(id, "use_computer requires a non-empty string 'computer_id'");
        };
        let Ok(computer) = ComputerId::parse(raw_comp) else {
            self.audit_tools_call(session, "invalid", "local", "invalid_computer_id");
            return tool_error_result(
                id,
                &format!("invalid computer_id {raw_comp:?}; call list_computers to see available computers"),
            );
        };

        let now = Instant::now();
        let key = (session.clone(), computer.clone());
        let grant_epoch = {
            let grants = self.grants.lock();
            let attached = self.attached.lock();
            let Some(grant) = grants.get(&key).filter(|g| g.expires_at > now) else {
                self.audit_tools_call(session, computer.as_str(), "local", "not_granted");
                return tool_error_result(
                    id,
                    &format!(
                        "computer {computer} has no active grant in this session; call list_computers to see available computers"
                    ),
                );
            };
            let Some(live) = attached.get(&key).filter(|a| !a.is_closed()) else {
                self.audit_tools_call(session, computer.as_str(), "local", "not_attached");
                return tool_error_result(
                    id,
                    &format!(
                        "computer {computer} is granted but not currently attached; wait for it to redial or call list_computers"
                    ),
                );
            };
            let _ = live;
            let mut selections = self.selections.lock();
            selections.insert(
                session.clone(),
                SelectionState::Selected(ComputerSelection {
                    computer: computer.clone(),
                    grant_epoch: grant.epoch,
                }),
            );
            grant.epoch
        };

        self.audit_tools_call(session, computer.as_str(), "local", "local_use_computer");
        let list_changed_notified = self.list_mode() == ToolsListMode::DynamicListChanged;
        if list_changed_notified {
            self.notify_tools_list_changed(session);
        }

        let payload = json!({
            "selected": true,
            "session": session.as_str(),
            "computer_id": computer.as_str(),
            "grant_epoch": grant_epoch,
            "tools_list_mode": self.list_mode().as_str(),
            "list_changed_notified": list_changed_notified,
        });
        tool_ok_result(id, payload)
    }

    fn audit_tools_call(
        &self,
        session: &SessionName,
        computer: &str,
        route: &'static str,
        outcome: &'static str,
    ) {
        self.audit.record_best_effort(
            AuditEvent::new(AuditKind::ToolsCall)
                .session_name(session)
                .detail(format!(
                    "computer={computer} route={route} outcome={outcome}"
                )),
        );
    }

    /// `instance_status` while nothing is attached. `grant_pending` alone reads
    /// like a lost lease; the last detach reason and a hint say whether to wait
    /// for the Mac's redial or to ask the human.
    fn detached_status(&self, session: &SessionName) -> Value {
        let grant_pending = self.any_grant_expiry(session).is_some();
        let last = self
            .last_detach
            .lock()
            .iter()
            .filter(|((s, _), _)| s == session)
            .map(|(_, d)| *d)
            .max_by_key(|d| d.at);
        let hint = match (grant_pending, last.map(|d| d.code)) {
            (true, Some(close_code::LIVENESS_TIMEOUT)) => LIVENESS_HINT,
            (true, _) => REDIAL_HINT,
            (false, _) => CallError::NotAttached.message(),
        };
        json!({
            "attached": false,
            "session": session.as_str(),
            "grant_pending": grant_pending,
            "last_detach_reason": last.map(|d| detach_reason(d.code)),
            "last_detach_close_code": last.map(|d| d.code),
            "last_detach_secs_ago": last.map(|d| d.at.elapsed().as_secs()),
            "hint": hint,
        })
    }

    // -- maintenance ---------------------------------------------------------

    /// Expire grants and close orphaned attaches. `session_exists` is asked
    /// about every session with tools state; a `false` answer closes with
    /// `SESSION_ENDED` and forgets everything about it.
    pub fn sweep(&self, session_exists: impl Fn(&SessionName) -> bool) {
        let now = Instant::now();
        let expired: Vec<SlotKey> = self
            .grants
            .lock()
            .iter()
            .filter(|(_, grant)| grant.expires_at <= now)
            .map(|(key, _)| key.clone())
            .collect();
        for (name, computer) in expired {
            tracing::info!(session = %name, %computer, "tools attach grant expired");
            self.revoke(&name, &computer, close_code::TTL_EXPIRED);
        }
        let mut known: Vec<SessionName> =
            self.grants.lock().keys().map(|(s, _)| s.clone()).collect();
        known.extend(self.attached.lock().keys().map(|(s, _)| s.clone()));
        known.extend(self.loopback_keys.lock().keys().cloned());
        known.extend(self.selections.lock().keys().cloned());
        known.extend(self.last_detach.lock().keys().map(|(s, _)| s.clone()));
        known.extend(self.attach_rate.lock().keys().map(|(s, _)| s.clone()));
        known.sort();
        known.dedup();
        for name in known {
            if !session_exists(&name) {
                self.forget_session(&name);
            }
        }
        // Attaches whose socket task has already finished but which, for any
        // reason, are still mapped.
        let stale: Vec<SlotKey> = self
            .attached
            .lock()
            .iter()
            .filter(|(_, attached)| attached.is_closed())
            .map(|(key, _)| key.clone())
            .collect();
        for key in stale {
            self.attached.lock().remove(&key);
        }
    }

    /// Close every attach for shutdown.
    pub fn close_all(&self, code: u16) {
        let all: Vec<Arc<Attached>> = self.attached.lock().drain().map(|(_, a)| a).collect();
        for attached in all {
            attached.close(code);
        }
    }

    /// Admin-visible summary, keyed by session.
    pub fn summary(&self) -> Value {
        let mut out = serde_json::Map::new();
        let grants = self.grants.lock();
        let attached = self.attached.lock();
        let selections = self.selections.lock();
        let list_mode = self.list_mode().as_str();
        let mut names: Vec<SessionName> = grants
            .keys()
            .chain(attached.keys())
            .map(|(s, _)| s.clone())
            .collect();
        names.sort();
        names.dedup();
        let now = Instant::now();
        for name in names {
            let mut comp_names: Vec<ComputerId> = grants
                .keys()
                .chain(attached.keys())
                .filter(|(s, _)| s == &name)
                .map(|(_, c)| c.clone())
                .collect();
            comp_names.sort();
            comp_names.dedup();

            let mut computers = serde_json::Map::new();
            let mut any_granted = false;
            let mut max_expires: Option<u64> = None;
            let mut any_attached = false;
            let mut first_peer: Option<String> = None;

            for comp in comp_names {
                let key = (name.clone(), comp.clone());
                let grant = grants.get(&key);
                let live = attached.get(&key).filter(|a| !a.is_closed());
                let expires_in =
                    grant.map(|g| g.expires_at.saturating_duration_since(now).as_secs());
                if grant.is_some() {
                    any_granted = true;
                }
                if let Some(secs) = expires_in {
                    max_expires = Some(max_expires.map_or(secs, |m| m.max(secs)));
                }
                if let Some(a) = live {
                    any_attached = true;
                    if first_peer.is_none() {
                        first_peer = Some(a.peer.clone());
                    }
                }
                computers.insert(
                    comp.as_str().to_owned(),
                    json!({
                        "granted": grant.is_some(),
                        "grant_expires_in_secs": expires_in,
                        "attached": live.is_some(),
                        "peer": live.map(|a| a.peer.clone()),
                    }),
                );
            }

            let selected_computer = selections.get(&name).and_then(|state| match state {
                SelectionState::Selected(sel) => grants
                    .get(&(name.clone(), sel.computer.clone()))
                    .is_some_and(|g| g.expires_at > now && g.epoch == sel.grant_epoch)
                    .then_some(sel.computer.as_str()),
                SelectionState::Invalidated => None,
            });

            out.insert(
                name.as_str().to_owned(),
                json!({
                    "granted": any_granted,
                    "grant_expires_in_secs": max_expires,
                    "attached": any_attached,
                    "peer": first_peer,
                    "selected_computer": selected_computer,
                    "tools_list_mode": list_mode,
                    "computers": computers,
                }),
            );
        }
        Value::Object(out)
    }

    pub fn is_attached(&self, session: &SessionName) -> bool {
        !self.attached_for_session(session).is_empty()
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn forward_with_timeout(
    attached: &Attached,
    id: Value,
    request: Value,
    timeout: Duration,
) -> Value {
    match attached.call_with_timeout(request, timeout).await {
        Ok(mut response) => {
            if let Some(object) = response.as_object_mut() {
                object.insert("id".into(), id);
            }
            response
        }
        Err(error) => rpc_error(id, error.rpc_code(), error.message()),
    }
}

pub fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn tool_ok_result(id: Value, payload: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": payload.to_string() }],
            "structuredContent": payload,
            "isError": false
        }
    })
}

fn tool_error_result(id: Value, text: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": { "content": [{ "type": "text", "text": text }], "isError": true }
    })
}

fn is_local_tool_name(name: &str) -> bool {
    matches!(name, STATUS_TOOL | LIST_COMPUTERS_TOOL | USE_COMPUTER_TOOL)
}

fn local_discovery_tools() -> Vec<Value> {
    vec![
        json!({
            "name": STATUS_TOOL,
            "description": "Whether a Mac is attached to this PTY session through openab-pty, and for how long the grant lasts. Answered by the runtime itself; works even when nothing is attached.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": LIST_COMPUTERS_TOOL,
            "description": "List all computers granted or attached to this PTY session, with attested attachment status, grant expiry, whether each is selected for bare-name tool calls, and server/sys_info summary.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": USE_COMPUTER_TOOL,
            "description": "Select which attached computer handles bare-name tool calls in this session. Prefixed <computer>__<tool> calls remain available as a stateless direct channel.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "computer_id": {
                        "type": "string",
                        "description": "The computer_id to select (as returned by list_computers)."
                    }
                },
                "required": ["computer_id"],
                "additionalProperties": false
            }
        }),
    ]
}

fn cache_sys_info_if_applicable(attached: &Attached, tool_name: &str, response: &Value) {
    if tool_name != "sys_info" {
        return;
    }
    let Some(result) = response.get("result") else {
        return;
    };
    if result.get("isError").and_then(Value::as_bool) == Some(true) {
        return;
    }
    let summary = result.get("structuredContent").cloned().or_else(|| {
        result
            .get("content")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|item| item.get("text"))
            .cloned()
    });
    if let Some(summary) = summary {
        *attached.sys_info.lock() = Some(summary);
    }
}

/// What an agent is told when a bare-name `tools/call` has no valid selection.
pub const NO_COMPUTER_SELECTED_HINT: &str = "No computer is selected for bare-name tool calls (or the selected computer's grant expired or was revoked). Call list_computers to inspect available computers and use_computer to select one, or call <computer>__<tool> directly.";

/// Close reason text for the tools socket, covering the codes it can carry.
pub fn close_reason(code: u16) -> &'static str {
    match code {
        close_code::TTL_EXPIRED => "tools grant expired",
        close_code::TAKEOVER => "replaced by a newer attach for this session",
        close_code::SESSION_ENDED => "session ended",
        close_code::RUNTIME_REPLACED => "runtime replaced",
        close_code::TOOLS_REVOKED => "tools grant revoked by the admin plane",
        close_code::LIVENESS_TIMEOUT => "liveness timeout: no frame within the ping budget; redial",
        1000 => "normal closure",
        _ => "closed",
    }
}

/// Stable token for `instance_status.last_detach_reason`.
pub fn detach_reason(code: u16) -> &'static str {
    match code {
        close_code::LIVENESS_TIMEOUT => "liveness_timeout",
        close_code::TOOLS_REVOKED => "revoked",
        close_code::TTL_EXPIRED => "ttl_expired",
        close_code::TAKEOVER => "takeover",
        close_code::SESSION_ENDED => "session_ended",
        close_code::RUNTIME_REPLACED => "runtime_replaced",
        _ => "closed",
    }
}

/// What an agent is told while a grant is valid but no socket is attached.
pub const REDIAL_HINT: &str = "No Mac is attached right now, but its grant is still valid: the Mac redials on its own, normally within 30 s. Wait, call instance_status again, then retry; ask the human to lend it again only if it stays detached for several minutes.";
/// Same, after the runtime closed a Mac that stopped answering pings.
const LIVENESS_HINT: &str = "Liveness timeout: the Mac stopped answering pings (usually because one tool call blocked it for over a minute) and the runtime closed the socket. The grant is still valid and the Mac redials on its own, normally within 30 s. Wait, call instance_status again, then retry; keep each call short and start long work as a background job (e.g. exec_start) instead of blocking in one call.";

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// 256 random bits as 64 lowercase hex bytes — header-safe, as attach tokens are.
fn random_hex() -> Result<Vec<u8>, Error> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| {
        Error::Other(format!(
            "OS RNG failed while minting a tools attach secret: {e}"
        ))
    })?;
    let encoded = hex::encode(raw).into_bytes();
    for byte in &mut raw {
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
    Ok(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(name: &str) -> SessionName {
        SessionName::parse(name).unwrap()
    }

    fn comp(name: &str) -> ComputerId {
        ComputerId::parse(name).unwrap()
    }

    #[test]
    fn a_minted_secret_verifies_once_per_presentation_and_is_erased() {
        let hub = ToolsHub::new(Duration::from_secs(60), AuditLogger::default());
        let s = session("a");
        let c = comp("default");
        let minted = hub.mint(&s, &c).unwrap();
        assert_eq!(minted.plaintext.len(), 64);
        let plain = minted.plaintext.as_bytes().to_vec();
        let mut presented = SecretBytes::new(plain.clone());
        hub.verify(&s, &c, &mut presented, "test").unwrap();
        assert!(presented.as_bytes().iter().all(|b| *b == 0));
        // Reusable within the grant (the dialer redials on drop).
        let mut again = SecretBytes::new(plain);
        hub.verify(&s, &c, &mut again, "test").unwrap();
    }

    #[test]
    fn mint_uses_one_hour_by_default_and_honors_a_requested_ttl() {
        let hub = ToolsHub::new(DEFAULT_TOOLS_ATTACH_MAX_TTL, AuditLogger::default());
        let c = comp("default");
        let before = Instant::now();
        let defaulted = hub.mint(&session("defaulted"), &c).unwrap();
        let default_lifetime = defaulted.expires_at.duration_since(before);
        assert!(default_lifetime >= Duration::from_secs(3599));
        assert!(default_lifetime <= Duration::from_secs(3601));

        let before = Instant::now();
        let requested = hub
            .mint_with_ttl(&session("requested"), &c, Duration::from_secs(2 * 60 * 60))
            .unwrap();
        let requested_lifetime = requested.expires_at.duration_since(before);
        assert!(requested_lifetime >= Duration::from_secs(7199));
        assert!(requested_lifetime <= Duration::from_secs(7201));
    }

    #[test]
    fn mint_refuses_zero_and_over_the_operator_maximum_instead_of_capping() {
        let hub = ToolsHub::new(Duration::from_secs(24 * 60 * 60), AuditLogger::default());
        let c = comp("default");
        assert!(hub
            .mint_with_ttl(&session("zero"), &c, Duration::ZERO)
            .is_err());
        assert!(hub
            .mint_with_ttl(&session("over"), &c, Duration::from_secs(24 * 60 * 60 + 1))
            .is_err());
    }

    #[test]
    fn mint_at_expires_at_now_plus_ttl_but_never_past_the_cap() {
        let hub = ToolsHub::new(Duration::from_secs(7 * 86400), AuditLogger::default());
        let c = comp("default");
        let now = Instant::now();
        let ttl = Duration::from_secs(7 * 86400);
        let free = hub
            .mint_with_ttl_at(&session("free"), &c, ttl, now, None)
            .unwrap();
        assert_eq!(free.expires_at, now + ttl);
        let capped = hub
            .mint_with_ttl_at(
                &session("cap"),
                &c,
                ttl,
                now,
                Some(now + Duration::from_secs(5)),
            )
            .unwrap();
        assert_eq!(capped.expires_at, now + Duration::from_secs(5));
        let roomy = hub
            .mint_with_ttl_at(&session("roomy"), &c, ttl, now, Some(now + ttl))
            .unwrap();
        assert_eq!(roomy.expires_at, now + ttl);
        assert!(hub
            .mint_with_ttl_at(
                &session("over"),
                &c,
                ttl + Duration::from_secs(1),
                now,
                None
            )
            .is_err());
    }

    fn verify_grant_at(
        hub: &ToolsHub,
        session: &SessionName,
        computer: &ComputerId,
        presented: &[u8],
        at: Instant,
    ) -> bool {
        let presented_hash = sha256(presented);
        hub.grants
            .lock()
            .get(&(session.clone(), computer.clone()))
            .is_some_and(|grant| {
                grant.expires_at > at && bool::from(presented_hash.ct_eq(&grant.hash))
            })
    }

    #[test]
    fn multi_day_grants_remain_valid_past_24h_until_full_term() {
        let max = Duration::from_secs(365 * 86400);
        let hub = ToolsHub::new(max, AuditLogger::default());
        let c = comp("default");
        let now = Instant::now();
        let past_24h = now + Duration::from_secs(86400 + 1);

        for (name, ttl) in [
            ("seven-day", Duration::from_secs(7 * 86400)),
            ("full-year", max),
        ] {
            let s = session(name);
            let minted = hub.mint_with_ttl_at(&s, &c, ttl, now, None).unwrap();
            let secret = minted.plaintext.as_bytes();

            assert!(
                verify_grant_at(&hub, &s, &c, secret, past_24h),
                "{name} grant must survive past the old 24h cap"
            );
            assert!(verify_grant_at(
                &hub,
                &s,
                &c,
                secret,
                now + ttl - Duration::from_secs(1)
            ));
            assert!(!verify_grant_at(&hub, &s, &c, secret, now + ttl));
        }
    }

    #[test]
    fn a_secret_for_session_a_does_not_open_session_b() {
        let hub = ToolsHub::new(Duration::from_secs(60), AuditLogger::default());
        let a = session("a");
        let b = session("b");
        let c = comp("default");
        let minted = hub.mint(&a, &c).unwrap();

        hub.mint(&b, &c).unwrap();
        let mut presented = SecretBytes::new(minted.plaintext.as_bytes().to_vec());
        assert!(hub.verify(&b, &c, &mut presented, "test").is_err());
    }

    #[test]
    fn revoke_and_expiry_drop_the_grant() {
        let hub = ToolsHub::new(Duration::from_millis(1), AuditLogger::default());
        let s = session("a");
        let c = comp("default");
        let minted = hub.mint(&s, &c).unwrap();
        std::thread::sleep(Duration::from_millis(5));
        let mut presented = SecretBytes::new(minted.plaintext.as_bytes().to_vec());
        assert!(hub.verify(&s, &c, &mut presented, "test").is_err());

        let hub = ToolsHub::new(Duration::from_secs(60), AuditLogger::default());
        let minted = hub.mint(&s, &c).unwrap();
        assert!(hub.revoke(&s, &c, close_code::TOOLS_REVOKED));
        assert!(!hub.revoke(&s, &c, close_code::TOOLS_REVOKED));
        let mut presented = SecretBytes::new(minted.plaintext.as_bytes().to_vec());
        assert!(hub.verify(&s, &c, &mut presented, "test").is_err());
    }

    #[test]
    fn loopback_keys_are_per_session_and_rotate() {
        let hub = ToolsHub::new(Duration::from_secs(60), AuditLogger::default());
        let a = session("a");
        let b = session("b");
        let ka = hub.issue_loopback_key(&a);
        let kb = hub.issue_loopback_key(&b);
        assert_eq!(ka.len(), 64);
        assert!(hub.check_loopback_key(&a, &ka));
        assert!(!hub.check_loopback_key(&b, &ka));
        assert!(!hub.check_loopback_key(&a, &kb));
        assert!(!hub.check_loopback_key(&a, "zz"));
        let ka2 = hub.issue_loopback_key(&a);
        assert!(!hub.check_loopback_key(&a, &ka));
        assert!(hub.check_loopback_key(&a, &ka2));
    }

    #[tokio::test]
    async fn not_attached_shape_is_status_tool_only_and_tool_errors() {
        let hub = ToolsHub::new(Duration::from_secs(60), AuditLogger::default());
        let s = session("a");
        let list = hub
            .handle_loopback(&s, json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
            .await
            .unwrap();
        let names: Vec<&str> = list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            vec![STATUS_TOOL, LIST_COMPUTERS_TOOL, USE_COMPUTER_TOOL]
        );

        let status = hub
            .handle_loopback(
                &s,
                json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":STATUS_TOOL,"arguments":{}}}),
            )
            .await
            .unwrap();
        assert_eq!(
            status["result"]["structuredContent"]["attached"],
            json!(false)
        );

        let call = hub
            .handle_loopback(
                &s,
                json!({"jsonrpc":"2.0","id":"x","method":"tools/call","params":{"name":"screenshot","arguments":{}}}),
            )
            .await
            .unwrap();
        assert_eq!(call["id"], json!("x"));
        assert_eq!(call["result"]["isError"], json!(true));

        let init = hub
            .handle_loopback(
                &s,
                json!({"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}),
            )
            .await
            .unwrap();
        assert_eq!(init["result"]["protocolVersion"], json!("2025-03-26"));

        assert!(hub
            .handle_loopback(
                &s,
                json!({"jsonrpc":"2.0","method":"notifications/initialized"})
            )
            .await
            .is_none());

        let other = hub
            .handle_loopback(
                &s,
                json!({"jsonrpc":"2.0","id":4,"method":"resources/list"}),
            )
            .await
            .unwrap();
        assert_eq!(other["error"]["code"], json!(-32601));
    }

    #[test]
    fn sweep_forgets_sessions_that_no_longer_exist() {
        let hub = ToolsHub::new(Duration::from_secs(60), AuditLogger::default());
        let a = session("a");
        let b = session("b");
        let c = comp("default");
        hub.mint(&a, &c).unwrap();
        hub.mint(&b, &c).unwrap();
        hub.issue_loopback_key(&a);
        hub.sweep(|name| name == &a);
        assert!(hub.summary().get("a").is_some());
        assert!(hub.summary().get("b").is_none());
        assert!(hub.check_loopback_key(&a, &hub.issue_loopback_key(&a)));
    }

    #[test]
    fn detached_status_names_the_last_detach_and_whether_to_wait() {
        let hub = ToolsHub::new(Duration::from_secs(60), AuditLogger::default());
        let s = session("a");
        let c = comp("default");
        let fresh = hub.detached_status(&s);
        assert_eq!(fresh["grant_pending"], json!(false));
        assert_eq!(fresh["last_detach_reason"], Value::Null);

        hub.mint(&s, &c).unwrap();
        hub.record_detach(&s, &c, close_code::LIVENESS_TIMEOUT);
        let liveness = hub.detached_status(&s);
        assert_eq!(liveness["grant_pending"], json!(true));
        assert_eq!(liveness["last_detach_reason"], json!("liveness_timeout"));
        assert_eq!(liveness["last_detach_close_code"], json!(4011));
        assert_eq!(liveness["hint"], json!(LIVENESS_HINT));

        hub.record_detach(&s, &c, 1000);
        assert_eq!(hub.detached_status(&s)["hint"], json!(REDIAL_HINT));

        hub.revoke(&s, &c, close_code::TOOLS_REVOKED);
        let revoked = hub.detached_status(&s);
        assert_eq!(revoked["grant_pending"], json!(false));
        assert_eq!(revoked["last_detach_reason"], json!("revoked"));

        hub.sweep(|_| false);
        assert_eq!(hub.detached_status(&s)["last_detach_reason"], Value::Null);
    }

    #[test]
    fn liveness_has_its_own_close_code_and_reason() {
        assert_eq!(close_code::LIVENESS_TIMEOUT, 4011);
        assert_ne!(
            close_reason(close_code::LIVENESS_TIMEOUT),
            close_reason(1000)
        );
        assert!(close_reason(close_code::LIVENESS_TIMEOUT).len() <= 123);
        assert_eq!(
            detach_reason(close_code::LIVENESS_TIMEOUT),
            "liveness_timeout"
        );
        assert_eq!(detach_reason(1000), "closed");
    }

    #[test]
    fn grant_store_holds_only_sha256_verifier_and_rejects_replayed_verifier() {
        let hub = ToolsHub::new(Duration::from_secs(60), AuditLogger::default());
        let s = session("verifier-only");
        let c = comp("default");
        let minted = hub.mint(&s, &c).unwrap();
        let secret = String::from_utf8(minted.plaintext.as_bytes().to_vec()).unwrap();
        assert_eq!(secret.len(), 64);
        assert!(minted.verifier.starts_with("sha256:"));

        let expected_hash = sha256(secret.as_bytes());
        assert_eq!(
            minted.verifier,
            format!("sha256:{}", hex::encode(expected_hash))
        );

        // Inspect the stored grant record directly: it contains only the SHA-256
        // digest, never the plaintext secret (or its raw hex-decoded bytes).
        let stored_hash = hub.grants.lock().get(&(s.clone(), c.clone())).unwrap().hash;
        assert_eq!(stored_hash, expected_hash);
        assert_ne!(stored_hash.as_slice(), secret.as_bytes());
        assert_ne!(hex::encode(stored_hash), secret);
        assert_ne!(
            stored_hash.as_slice(),
            hex::decode(&secret).unwrap().as_slice()
        );

        // Admin-visible GET summary exposes neither the secret nor the verifier.
        let summary = hub.summary().to_string();
        assert!(!summary.contains(&secret));
        assert!(!summary.contains(&minted.verifier));
        assert!(!summary.contains(&hex::encode(stored_hash)));

        // Wrong secret of the exact same length (64 hex chars) is rejected.
        let mut wrong_same_len = secret.as_bytes().to_vec();
        wrong_same_len[0] = if wrong_same_len[0] == b'0' {
            b'1'
        } else {
            b'0'
        };
        assert_eq!(wrong_same_len.len(), secret.len());
        let mut presented = SecretBytes::new(wrong_same_len);
        assert!(matches!(
            hub.verify(&s, &c, &mut presented, "test"),
            Err(Error::Unauthorized)
        ));

        // Negative replay tests: attempting to replay any form of the stored
        // verifier record as a bearer secret must fail.
        let mut replay_prefixed = SecretBytes::new(minted.verifier.as_bytes().to_vec());
        assert!(matches!(
            hub.verify(&s, &c, &mut replay_prefixed, "test"),
            Err(Error::Unauthorized)
        ));

        let stored_hex = hex::encode(stored_hash);
        assert_eq!(stored_hex.len(), secret.len());
        let mut replay_hex = SecretBytes::new(stored_hex.into_bytes());
        assert!(matches!(
            hub.verify(&s, &c, &mut replay_hex, "test"),
            Err(Error::Unauthorized)
        ));

        let mut replay_raw = SecretBytes::new(stored_hash.to_vec());
        assert!(matches!(
            hub.verify(&s, &c, &mut replay_raw, "test"),
            Err(Error::Unauthorized)
        ));

        // Positive control: the minted plaintext secret verifies.
        let mut valid = SecretBytes::new(secret.into_bytes());
        hub.verify(&s, &c, &mut valid, "test").unwrap();
    }

    #[test]
    fn tools_attach_logs_emit_fingerprint_only_never_plaintext_or_verifier_hex() {
        #[derive(Clone, Debug)]
        struct CaptureSink(Arc<Mutex<Vec<u8>>>);

        impl crate::audit::AuditSink for CaptureSink {
            fn write(
                &self,
                event: &crate::audit::AuditEvent,
            ) -> Result<(), crate::audit::AuditError> {
                use std::io::Write;
                let mut guard = self.0.lock();
                let _ = writeln!(guard, "{event:?}");
                Ok(())
            }
        }

        #[derive(Clone)]
        struct TracingBufWriter(Arc<Mutex<Vec<u8>>>);

        impl std::io::Write for TracingBufWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let audit_buf = Arc::new(Mutex::new(Vec::new()));
        let tracing_buf = Arc::new(Mutex::new(Vec::new()));
        let tracing_writer = TracingBufWriter(tracing_buf.clone());
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || tracing_writer.clone())
            .finish();

        let (secret, verifier_hex) = tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            let hub = ToolsHub::new(
                Duration::from_secs(60),
                AuditLogger::with_sink(Arc::new(CaptureSink(audit_buf.clone()))),
            );
            let s = session("log-check");
            let c = comp("default");
            let minted = hub.mint(&s, &c).unwrap();
            let secret = String::from_utf8(minted.plaintext.as_bytes().to_vec()).unwrap();
            let verifier_hex = minted
                .verifier
                .strip_prefix("sha256:")
                .expect("sha256 prefix")
                .to_owned();

            let mut wrong = secret.as_bytes().to_vec();
            wrong[0] = if wrong[0] == b'0' { b'1' } else { b'0' };
            let mut presented_wrong = SecretBytes::new(wrong);
            assert!(hub
                .verify(&s, &c, &mut presented_wrong, "127.0.0.1")
                .is_err());

            let mut presented_ok = SecretBytes::new(secret.as_bytes().to_vec());
            hub.verify(&s, &c, &mut presented_ok, "127.0.0.1").unwrap();
            assert!(hub.revoke(&s, &c, close_code::TOOLS_REVOKED));
            (secret, verifier_hex)
        });

        let audit_logs = String::from_utf8(audit_buf.lock().clone()).unwrap();
        let tracing_logs = String::from_utf8(tracing_buf.lock().clone()).unwrap();
        for (sink_name, logs) in [("audit", &audit_logs), ("tracing", &tracing_logs)] {
            assert!(
                logs.contains("ToolsGrantMinted"),
                "missing mint event in {sink_name} logs: {logs}"
            );
            assert!(
                logs.contains("ToolsAuthFailure"),
                "missing auth failure event in {sink_name} logs: {logs}"
            );
            assert!(
                logs.contains("ToolsGrantRevoked"),
                "missing revoke event in {sink_name} logs: {logs}"
            );
            assert!(
                logs.contains("credential_fingerprint"),
                "missing fingerprint in {sink_name} logs: {logs}"
            );
            assert!(
                !logs.contains(&secret),
                "plaintext secret leaked into {sink_name} logs: {logs}"
            );
            assert!(
                !logs.contains(&verifier_hex),
                "raw verifier digest leaked into {sink_name} logs: {logs}"
            );
        }
    }

    #[test]
    fn computer_id_validation_and_multi_slot_grant_isolation() {
        assert!(ComputerId::parse("mac-1").is_ok());
        assert!(ComputerId::parse("MacBook_Pro-01").is_ok());
        assert!(ComputerId::parse("").is_err());
        assert!(ComputerId::parse("a__b").is_err());
        assert!(ComputerId::parse("bad/path").is_err());
        assert!(ComputerId::parse(&"x".repeat(65)).is_err());

        let hub = ToolsHub::new(Duration::from_secs(60), AuditLogger::default());
        let s = session("multi");
        let c1 = comp("mac-1");
        let c2 = comp("mac-2");

        let m1 = hub.mint(&s, &c1).unwrap();
        let m2 = hub.mint(&s, &c2).unwrap();

        // Cross-computer secret verification fails.
        let mut p1 = SecretBytes::new(m1.plaintext.as_bytes().to_vec());
        assert!(hub.verify(&s, &c2, &mut p1, "test").is_err());

        // Revoking c1 leaves c2 intact.
        assert!(hub.revoke(&s, &c1, close_code::TOOLS_REVOKED));
        let mut p1_after = SecretBytes::new(m1.plaintext.as_bytes().to_vec());
        assert!(hub.verify(&s, &c1, &mut p1_after, "test").is_err());
        let mut p2 = SecretBytes::new(m2.plaintext.as_bytes().to_vec());
        hub.verify(&s, &c2, &mut p2, "test").unwrap();

        // Rate limiter throttles rapid same-slot attaches without affecting c2.
        for _ in 0..ATTACH_RATE_LIMIT {
            assert!(hub.check_attach_rate(&s, &c1).is_ok());
        }
        assert!(hub.check_attach_rate(&s, &c1).is_err());
        assert!(hub.check_attach_rate(&s, &c2).is_ok());
    }

    #[tokio::test]
    async fn call_with_timeout_bounds_full_undrained_queue() {
        let (to_mac, _from_hub_undrained) = mpsc::channel::<Message>(TO_MAC_QUEUE);
        for i in 0..TO_MAC_QUEUE {
            to_mac
                .try_send(Message::Text(format!("fill-{i}").into()))
                .expect("queue has capacity");
        }
        let (close_tx, _close_rx) = watch::channel(false);
        let attached = Attached {
            session: session("full-q"),
            computer: comp("mac-slow"),
            peer: "127.0.0.1:0".into(),
            since: Instant::now(),
            to_mac,
            pending: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            closed: AtomicBool::new(false),
            close_code: AtomicU64::new(0),
            close_tx,
            server_info: Mutex::new(None),
            sys_info: Mutex::new(None),
        };
        let start = Instant::now();
        let res = attached
            .call_with_timeout(
                json!({"jsonrpc":"2.0","method":"tools/list"}),
                Duration::from_millis(50),
            )
            .await;
        assert_eq!(res, Err(CallError::Timeout));
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "call_with_timeout blocked past timeout on full queue: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn epoch_race_distinguishes_rotation_from_revoke_close_reason() {
        let hub = ToolsHub::new(Duration::from_secs(60), AuditLogger::default());
        let s = session("epoch-race");
        let c = comp("mac-a");
        let key = (s.clone(), c.clone());

        let _ = hub.mint(&s, &c);
        let epoch_v1 = hub.grants.lock().get(&key).unwrap().epoch;
        assert_eq!(
            ToolsHub::attach_reject_reason(hub.grants.lock().get(&key), epoch_v1, Instant::now()),
            None
        );

        // Expired grant with matching epoch: dialer gets standard TOOLS_REVOKED close reason.
        let expired_now = Instant::now() + Duration::from_secs(120);
        assert_eq!(
            ToolsHub::attach_reject_reason(hub.grants.lock().get(&key), epoch_v1, expired_now),
            Some(close_reason(close_code::TOOLS_REVOKED))
        );

        // Rotation bumps epoch: stale v1 dialer gets rotation-specific close reason.
        let _ = hub.mint(&s, &c);
        assert_eq!(
            ToolsHub::attach_reject_reason(hub.grants.lock().get(&key), epoch_v1, Instant::now()),
            Some("tools grant rotated before attach (epoch mismatch)")
        );

        // Revoke removes grant: dialer gets standard TOOLS_REVOKED close reason.
        assert!(hub.revoke(&s, &c, close_code::TOOLS_REVOKED));
        assert_eq!(
            ToolsHub::attach_reject_reason(hub.grants.lock().get(&key), epoch_v1, Instant::now()),
            Some(close_reason(close_code::TOOLS_REVOKED))
        );
    }

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn next_range(&mut self, n: usize) -> usize {
            (self.next_u64() as usize) % n
        }
    }

    #[test]
    fn property_toolshub_grant_lifecycle_state_machine() {
        let sessions = [session("a"), session("b"), session("c")];
        let computers = [comp("default"), comp("mac-2")];

        for seed in 1u64..=32 {
            let mut rng = SplitMix64(seed);
            let hub = ToolsHub::new(Duration::from_secs(300), AuditLogger::default());
            let mut live_sessions = [true, true, true];
            let mut active: HashMap<(SessionName, ComputerId), (String, u64, Instant)> =
                HashMap::new();
            let mut last_epoch: HashMap<(SessionName, ComputerId), u64> = HashMap::new();
            let mut retired: Vec<(SessionName, ComputerId, String, u64)> = Vec::new();
            let mut trace: Vec<String> = Vec::new();

            for step in 0..80 {
                let s_idx = rng.next_range(sessions.len());
                let c_idx = rng.next_range(computers.len());
                let s = sessions[s_idx].clone();
                let c = computers[c_idx].clone();
                let key = (s.clone(), c.clone());

                match rng.next_range(5) {
                    0 => {
                        // mint (rotates any existing grant for (s, c))
                        live_sessions[s_idx] = true;
                        let minted = hub
                            .mint_with_ttl(&s, &c, Duration::from_secs(120))
                            .expect("mint within max_ttl");
                        let secret = String::from_utf8(minted.plaintext.as_bytes().to_vec())
                            .expect("hex secret");
                        let (epoch, expires_at) = {
                            let grants = hub.grants.lock();
                            let g = grants.get(&key).expect("grant stored");
                            (g.epoch, g.expires_at)
                        };
                        if let Some(&prev_epoch) = last_epoch.get(&key) {
                            assert!(
                                epoch > prev_epoch,
                                "seed={seed} step={step}: epoch did not advance for ({s}, {c}): prev={prev_epoch} new={epoch}\ntrace:\n{}",
                                trace.join("\n")
                            );
                        }
                        last_epoch.insert(key.clone(), epoch);
                        if let Some((old_secret, old_epoch, _)) =
                            active.insert(key.clone(), (secret, epoch, expires_at))
                        {
                            retired.push((s.clone(), c.clone(), old_secret, old_epoch));
                        }
                        trace.push(format!("step {step}: mint({s}, {c}) -> epoch={epoch}"));
                    }
                    1 => {
                        // revoke single (session, computer)
                        hub.revoke(&s, &c, close_code::TOOLS_REVOKED);
                        if let Some((old_secret, old_epoch, _)) = active.remove(&key) {
                            retired.push((s.clone(), c.clone(), old_secret, old_epoch));
                        }
                        trace.push(format!("step {step}: revoke({s}, {c})"));
                    }
                    2 => {
                        // revoke entire session
                        hub.revoke_session(&s, close_code::TOOLS_REVOKED);
                        for comp_ref in &computers {
                            let k = (s.clone(), comp_ref.clone());
                            if let Some((old_secret, old_epoch, _)) = active.remove(&k) {
                                retired.push((s.clone(), comp_ref.clone(), old_secret, old_epoch));
                            }
                        }
                        trace.push(format!("step {step}: revoke_session({s})"));
                    }
                    3 => {
                        // sweep a randomly dropped session
                        live_sessions[s_idx] = false;
                        hub.sweep(|name| {
                            sessions
                                .iter()
                                .position(|cand| cand == name)
                                .is_some_and(|i| live_sessions[i])
                        });
                        for comp_ref in &computers {
                            let k = (s.clone(), comp_ref.clone());
                            if let Some((old_secret, old_epoch, _)) = active.remove(&k) {
                                retired.push((s.clone(), comp_ref.clone(), old_secret, old_epoch));
                            }
                        }
                        trace.push(format!("step {step}: sweep(drop={s})"));
                    }
                    _ => {
                        // verify active credential works & check virtual-clock expiry boundary
                        if let Some((secret, epoch, expires_at)) = active.get(&key) {
                            let mut presented = SecretBytes::new(secret.as_bytes().to_vec());
                            let got = hub.verify(&s, &c, &mut presented, "prop-test");
                            assert_eq!(
                                got.ok(),
                                Some(*epoch),
                                "seed={seed} step={step}: active credential rejected for ({s}, {c})\ntrace:\n{}",
                                trace.join("\n")
                            );
                            let grants = hub.grants.lock();
                            let g = grants.get(&key);
                            assert_eq!(
                                ToolsHub::attach_reject_reason(
                                    g,
                                    *epoch,
                                    *expires_at - Duration::from_millis(1),
                                ),
                                None,
                                "seed={seed} step={step}: active epoch rejected before expiry for ({s}, {c})\ntrace:\n{}",
                                trace.join("\n")
                            );
                            assert!(
                                ToolsHub::attach_reject_reason(g, *epoch, *expires_at).is_some(),
                                "seed={seed} step={step}: expired epoch accepted at expires_at for ({s}, {c})\ntrace:\n{}",
                                trace.join("\n")
                            );
                            assert!(
                                ToolsHub::attach_reject_reason(
                                    g,
                                    *epoch,
                                    *expires_at + Duration::from_secs(1),
                                )
                                .is_some(),
                                "seed={seed} step={step}: expired epoch accepted past expires_at for ({s}, {c})\ntrace:\n{}",
                                trace.join("\n")
                            );
                            drop(grants);

                            // Wrong-secret presentation must always be rejected.
                            let mut wrong = secret.as_bytes().to_vec();
                            wrong[0] = if wrong[0] == b'0' { b'1' } else { b'0' };
                            let mut presented_wrong = SecretBytes::new(wrong);
                            assert!(
                                hub.verify(&s, &c, &mut presented_wrong, "prop-wrong-secret")
                                    .is_err(),
                                "seed={seed} step={step}: wrong secret ACCEPTED for ({s}, {c})\ntrace:\n{}",
                                trace.join("\n")
                            );
                        }
                        trace.push(format!("step {step}: verify_active({s}, {c})"));
                    }
                }

                // Invariant: every active grant for unrelated sessions remains intact,
                // and cross-session / cross-computer presentation is rejected.
                let active_snapshot: Vec<_> = active
                    .iter()
                    .map(|((asess, acomp), (asecret, aepoch, _))| {
                        (asess.clone(), acomp.clone(), asecret.clone(), *aepoch)
                    })
                    .collect();
                for (asess, acomp, asecret, aepoch) in &active_snapshot {
                    let mut presented = SecretBytes::new(asecret.as_bytes().to_vec());
                    assert_eq!(
                        hub.verify(asess, acomp, &mut presented, "prop-invariant").ok(),
                        Some(*aepoch),
                        "seed={seed} step={step}: unrelated active credential lost for ({asess}, {acomp})\ntrace:\n{}",
                        trace.join("\n")
                    );
                    for (osess, ocomp, osecret, _) in &active_snapshot {
                        if osess != asess || ocomp != acomp {
                            let mut cross = SecretBytes::new(osecret.as_bytes().to_vec());
                            assert!(
                                hub.verify(asess, acomp, &mut cross, "prop-cross").is_err(),
                                "seed={seed} step={step}: cross-key secret from ({osess}, {ocomp}) ACCEPTED for ({asess}, {acomp})\ntrace:\n{}",
                                trace.join("\n")
                            );
                        }
                    }
                }

                // Invariant: no retired (revoked/swept/rotated) credential is ever accepted.
                for (rs, rc, rsecret, repoch) in &retired {
                    let mut presented = SecretBytes::new(rsecret.as_bytes().to_vec());
                    assert!(
                        hub.verify(rs, rc, &mut presented, "prop-retired").is_err(),
                        "seed={seed} step={step}: retired credential ACCEPTED by verify for ({rs}, {rc})\ntrace:\n{}",
                        trace.join("\n")
                    );
                    let grants = hub.grants.lock();
                    assert!(
                        ToolsHub::attach_reject_reason(grants.get(&(rs.clone(), rc.clone())), *repoch, Instant::now()).is_some(),
                        "seed={seed} step={step}: retired epoch ACCEPTED by attach_reject_reason for ({rs}, {rc})\ntrace:\n{}",
                        trace.join("\n")
                    );
                }
            }
        }
    }

    #[test]
    fn toolshub_verify_and_attach_reject_wall_clock_expiry() {
        let hub = ToolsHub::new(Duration::from_secs(60), AuditLogger::default());
        let s = session("expiry-check");
        let c = comp("default");
        let minted = hub
            .mint_with_ttl(&s, &c, Duration::from_millis(20))
            .expect("mint short ttl");
        let secret = String::from_utf8(minted.plaintext.as_bytes().to_vec()).unwrap();
        let epoch = hub
            .grants
            .lock()
            .get(&(s.clone(), c.clone()))
            .unwrap()
            .epoch;

        std::thread::sleep(Duration::from_millis(35));

        let mut presented = SecretBytes::new(secret.into_bytes());
        assert!(
            hub.verify(&s, &c, &mut presented, "expiry-test").is_err(),
            "verify must reject expired grant"
        );
        let grants = hub.grants.lock();
        assert!(
            ToolsHub::attach_reject_reason(grants.get(&(s, c)), epoch, Instant::now()).is_some(),
            "attach_reject_reason must reject expired grant"
        );
    }
}
