//! Deterministic state-enumeration model and real-code trace replay for
//! `openab-pty` attach-token and `ToolsHub` lease lifecycles (issue #129).
//!
//! Covers two bounded state-machine models extracted from:
//! - `runtime/src/token.rs` + `runtime/src/session.rs` (`TokenStore` / `AttachVerifier` / `Generation` / `attach_with_replay_tail`)
//! - `runtime/src/tools.rs` + `runtime/src/server.rs` (`ToolsHub` multi-slot `(SessionName, ComputerId)` grants,
//!   epochs, in-flight dials, `1h` default / `24h` cap, `sweep`, `revoke`, `revoke_session`, and `#127` rotation-vs-revoke)
//!
//! Plus direct trace replay against the real `TokenStore` and `ToolsHub` types on `main`.

use openab_pty::audit::AuditLogger;
use openab_pty::containment::SecretBytes;
use openab_pty::floor::AutomationTokenStore;
use openab_pty::token::TokenStore;
use openab_pty::tools::ToolsHub;
use openab_pty::{close_code, ComputerId, Error, Generation, SessionName};

use axum::extract::{Path, State, WebSocketUpgrade};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use futures_util::StreamExt;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::Message as ClientMsg;

// ============================================================================
// Part 1: Model A — Session Attach-Token & Generation Lifecycle
// ============================================================================

mod session_token_model {
    use super::*;

    const MAX_TIME: u8 = 4;
    const TOKEN_TTL: u8 = 2; // Represents 15-minute attach-token TTL.
    const MAX_GEN: u8 = 3;
    const MAX_TOKEN_ID: u8 = 4;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    struct StoredToken {
        id: u8,
        gen: u8,
        expires_at: u8,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    enum InFlightPhase {
        /// Passed `AttachVerifier::verify` (`server.rs`), before `SessionManager::attach_with_replay_tail`.
        Verified,
        /// Passed pre-lock atomic `session.is_alive()` (`session.rs:1502`), before `session.state.lock()`.
        PassedAliveCheck,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    struct InFlightAttach {
        token_id: u8,
        gen: u8,
        phase: InFlightPhase,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct State {
        now: u8,
        session_alive: bool,
        session_gen: u8,
        stored: Option<StoredToken>,
        in_flight: Option<InFlightAttach>,
        attached_gen: Option<u8>,
        next_token_id: u8,
        /// Bitmask of `token_id`s whose generation was bumped by `renew`.
        bumped_gen_tokens: u16,
        /// Bitmask of `token_id`s that have ever been observed expired (`expires_at <= now`).
        expired_tokens: u16,
    }

    #[derive(Default, Debug)]
    pub struct Report {
        pub states_explored: usize,
        pub pre_dedup_transitions: usize,
        pub toctou_gen_refusals: usize,
        pub alive_check_refusals: usize,
        pub expiry_removals: usize,
        /// Counterexample for issue #132: `kill`/`teardown` ran between `session.is_alive()`
        /// (`session.rs:1502`) and `session.state.lock()` (`session.rs:1513-1516`), which checks
        /// only `state.generation` while `teardown` (`session.rs:1761-1777`) leaves `generation` unbumped.
        pub post_mortem_installs: usize,
        pub minimal_post_mortem_trace: Option<Vec<&'static str>>,
    }

    impl State {
        fn initial() -> Self {
            Self {
                now: 0,
                session_alive: false,
                session_gen: 0,
                stored: None,
                in_flight: None,
                attached_gen: None,
                next_token_id: 0,
                bumped_gen_tokens: 0,
                expired_tokens: 0,
            }
        }

        fn mark_expired_if_due(&mut self) {
            if let Some(s) = self.stored {
                if s.expires_at <= self.now {
                    self.expired_tokens |= 1 << s.id;
                }
            }
        }

        fn check_state_invariants(&self) {
            if let Some(att_gen) = self.attached_gen {
                // Generation fence must always match even if `session_alive` was lost in the #132 race.
                assert_eq!(
                    att_gen, self.session_gen,
                    "invariant 1 violated: attached socket has stale generation {att_gen} != {}",
                    self.session_gen
                );
            }
            if let Some(s) = self.stored {
                assert_eq!(
                    s.gen, self.session_gen,
                    "invariant 1 violated: stored token gen {} != session gen {}",
                    s.gen, self.session_gen
                );
            }
        }
    }

    pub fn explore() -> Report {
        let mut visited: HashSet<State> = HashSet::new();
        let mut queue: VecDeque<State> = VecDeque::new();
        let mut parent: HashMap<State, (State, &'static str)> = HashMap::new();
        let mut post_mortem_source: Option<State> = None;
        let mut report = Report::default();

        let init = State::initial();
        visited.insert(init);
        queue.push_back(init);

        while let Some(state) = queue.pop_front() {
            report.states_explored += 1;
            state.check_state_invariants();

            let mut push = |mut next: State, label: &'static str| {
                report.pre_dedup_transitions += 1;
                next.mark_expired_if_due();
                next.check_state_invariants();
                if visited.insert(next) {
                    parent.insert(next, (state, label));
                    queue.push_back(next);
                }
            };

            // 1. Owner creates session (gen 1, mints token 1).
            if !state.session_alive && state.session_gen == 0 && state.next_token_id < MAX_TOKEN_ID
            {
                let mut next = state;
                next.session_alive = true;
                next.session_gen = 1;
                next.next_token_id += 1;
                next.stored = Some(StoredToken {
                    id: next.next_token_id,
                    gen: 1,
                    expires_at: next.now + TOKEN_TTL,
                });
                push(next, "Create(gen=1)");
            }

            // 2. Admin renews session: bumps generation, revokes old token, evicts attached, mints new.
            if state.session_alive
                && state.session_gen < MAX_GEN
                && state.next_token_id < MAX_TOKEN_ID
            {
                let mut next = state;
                if let Some(old) = next.stored.take() {
                    next.bumped_gen_tokens |= 1 << old.id;
                }
                next.session_gen += 1;
                next.attached_gen = None;
                next.next_token_id += 1;
                next.stored = Some(StoredToken {
                    id: next.next_token_id,
                    gen: next.session_gen,
                    expires_at: next.now + TOKEN_TTL,
                });
                push(next, "Renew(bump_gen)");
            }

            // 3. Admin kills session (`teardown` at `session.rs:1761-1777`):
            //    sets `alive = false`, clears `attached_gen`, revokes token,
            //    and leaves `session_gen` UNBUMPED.
            if state.session_alive {
                let mut next = state;
                next.stored = None;
                next.session_alive = false;
                next.attached_gen = None;
                push(next, "Kill/Teardown(alive=false, gen_unbumped)");
            }

            // 4. Client calls `AttachVerifier::verify(token_id, presented_gen)`.
            if state.in_flight.is_none() {
                for token_id in 1..=state.next_token_id {
                    for presented_gen in 1..=state.session_gen {
                        let mut next = state;
                        let valid = next.session_alive
                            && next.stored.is_some_and(|s| {
                                s.expires_at > next.now
                                    && s.gen == presented_gen
                                    && s.id == token_id
                            });
                        if valid {
                            // Invariant 1 (verify-time): No token validates after generation bump.
                            assert_eq!(
                                next.bumped_gen_tokens & (1 << token_id),
                                0,
                                "invariant 1 violated: bumped-gen token {token_id} validated"
                            );
                            // Invariant 4 (verify-time): An expired token never validates at verify().
                            assert_eq!(
                                next.expired_tokens & (1 << token_id),
                                0,
                                "invariant 4 violated: expired token {token_id} validated at verify()"
                            );
                            next.in_flight = Some(InFlightAttach {
                                token_id,
                                gen: presented_gen,
                                phase: InFlightPhase::Verified,
                            });
                        } else if next.stored.is_some_and(|s| s.expires_at <= next.now) {
                            let expired = next.stored.take().unwrap();
                            next.expired_tokens |= 1 << expired.id;
                            report.expiry_removals += 1;
                        }
                        push(next, "Verify");
                    }
                }
            }

            // 5a. Pre-lock atomic `session.is_alive()` check (`session.rs:1502`).
            if let Some(dial) = state.in_flight {
                if dial.phase == InFlightPhase::Verified {
                    let mut next = state;
                    if next.session_alive {
                        next.in_flight = Some(InFlightAttach {
                            phase: InFlightPhase::PassedAliveCheck,
                            ..dial
                        });
                        push(next, "PreLockAliveCheck(alive=true)");
                    } else {
                        next.in_flight = None;
                        report.alive_check_refusals += 1;
                        push(next, "PreLockAliveCheck(refused:SessionDead)");
                    }
                }
            }

            // 5b. Under `session.state.lock()` (`session.rs:1513-1516`):
            //     checks ONLY `state.generation == dial.gen`, NOT `state.alive`.
            if let Some(dial) = state.in_flight {
                if dial.phase == InFlightPhase::PassedAliveCheck {
                    let mut next = state;
                    next.in_flight = None;
                    if next.session_gen == dial.gen {
                        assert_eq!(
                            next.bumped_gen_tokens & (1 << dial.token_id),
                            0,
                            "invariant 1 violated: bumped-gen token {} completed attach CAS",
                            dial.token_id
                        );
                        next.attached_gen = Some(dial.gen);
                        if !next.session_alive {
                            // Counterexample for issue #132: post-mortem install onto dead session!
                            report.post_mortem_installs += 1;
                            if post_mortem_source.is_none() {
                                post_mortem_source = Some(state);
                            }
                        }
                        push(next, "AttachCas(installed)");
                    } else {
                        report.toctou_gen_refusals += 1;
                        push(next, "AttachCas(refused:StaleGeneration)");
                    }
                }
            }

            // 6. Time advances.
            if state.now < MAX_TIME {
                let mut next = state;
                next.now += 1;
                push(next, "Tick");
            }
        }

        if let Some(mut cur) = post_mortem_source {
            let mut trace = vec!["AttachCas(post_mortem_install)"];
            while let Some((prev, label)) = parent.get(&cur) {
                trace.push(label);
                cur = *prev;
            }
            trace.reverse();
            report.minimal_post_mortem_trace = Some(trace);
        }

        report
    }
}

// ============================================================================
// Part 2: Model B — Multi-Slot ToolsHub Lease & Epoch Lifecycle (#125 & #127)
// ============================================================================

mod tools_hub_model {
    use super::*;

    const MAX_TIME: u8 = 3;
    const DEFAULT_TTL: u8 = 1; // Represents 1h default lease.
    const MAX_TTL: u8 = 2; // Represents 24h cap.
    const SESSION_CAP: u8 = 3; // Represents session absolute deadline when `cap` is active.
    const MAX_MINT_OPS: u8 = 3;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    enum CloseReason {
        Takeover,
        ToolsRevoked,
        TtlExpired,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    struct GrantState {
        secret_id: u8,
        mint_now: u8,
        cap: Option<u8>,
        expires_at: u8,
        epoch: u8,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    struct InFlightDial {
        secret_id: u8,
        epoch: u8,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    struct AttachedSocket {
        epoch: u8,
    }

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    struct SlotState {
        grant: Option<GrantState>,
        in_flight: Option<InFlightDial>,
        attached: Option<AttachedSocket>,
        last_close: Option<CloseReason>,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct State {
        now: u8,
        next_epoch: u8,
        slots: [SlotState; 2], // [c1, c2] on the same session
        revoked_epochs: u16,
        expired_secrets: u16,
    }

    #[derive(Default, Debug)]
    pub struct Report {
        pub states_explored: usize,
        pub pre_dedup_transitions: usize,
        pub over_cap_mint_rejections: usize,
        /// #127: live socket stayed attached across a secret rotation (`mint`).
        pub live_socket_survived_rotation: usize,
        /// #127: in-flight dial lost epoch race to `mint` (rotation) and closed with `ToolsRevoked`.
        pub inflight_rejected_by_rotation: usize,
        /// In-flight dial's grant expired at same epoch before `serve_attached` and closed with `ToolsRevoked`.
        pub inflight_rejected_by_expiry: usize,
        /// In-flight dial's grant was removed by `revoke` or `sweep` before `serve_attached` and closed with `ToolsRevoked`.
        pub inflight_rejected_by_missing_grant: usize,
    }

    impl State {
        fn initial() -> Self {
            Self {
                now: 0,
                next_epoch: 1,
                slots: [SlotState::default(); 2],
                revoked_epochs: 0,
                expired_secrets: 0,
            }
        }

        fn mark_expired_if_due(&mut self) {
            for slot in &self.slots {
                if let Some(g) = slot.grant {
                    if g.expires_at <= self.now {
                        self.expired_secrets |= 1 << g.secret_id;
                    }
                }
            }
        }

        fn check_state_invariants(&self) {
            for (idx, slot) in self.slots.iter().enumerate() {
                if let Some(g) = slot.grant {
                    // Invariant 2 (mint-relative bound + cap):
                    // `expires_at <= mint_now + MAX_TTL`, and `<= cap` when `cap` is active.
                    assert!(
                        g.expires_at <= g.mint_now + MAX_TTL,
                        "invariant 2 violated on slot {idx}: expires_at={} > mint_now={} + MAX_TTL={}",
                        g.expires_at,
                        g.mint_now,
                        MAX_TTL
                    );
                    if let Some(cap) = g.cap {
                        assert!(
                            g.expires_at <= cap,
                            "invariant 2 violated on slot {idx}: expires_at={} > cap={}",
                            g.expires_at,
                            cap
                        );
                    }
                }
            }
        }
    }

    pub fn explore() -> Report {
        let mut visited: HashSet<State> = HashSet::new();
        let mut queue: VecDeque<State> = VecDeque::new();
        let mut report = Report::default();

        let init = State::initial();
        visited.insert(init);
        queue.push_back(init);

        while let Some(state) = queue.pop_front() {
            report.states_explored += 1;
            state.check_state_invariants();

            let mut push = |mut next: State| {
                report.pre_dedup_transitions += 1;
                next.mark_expired_if_due();
                next.check_state_invariants();
                if visited.insert(next) {
                    queue.push_back(next);
                }
            };

            // 1. Mint / rotate secret for slot `c` with `ttl` in {DEFAULT_TTL, MAX_TTL, MAX_TTL + 1}
            //    and `cap` in {None, Some(SESSION_CAP)}.
            if state.next_epoch <= MAX_MINT_OPS {
                for slot_idx in 0..2 {
                    for ttl in [DEFAULT_TTL, MAX_TTL, MAX_TTL + 1] {
                        if ttl > MAX_TTL {
                            // `mint_with_ttl_at` rejects `ttl > max_ttl` without modifying state.
                            report.over_cap_mint_rejections += 1;
                            continue;
                        }
                        for cap in [None, Some(SESSION_CAP)] {
                            let mut next = state;
                            let epoch = next.next_epoch;
                            next.next_epoch += 1;
                            if let Some(old) = next.slots[slot_idx].grant {
                                next.revoked_epochs |= 1 << old.epoch;
                                if old.expires_at <= next.now {
                                    next.expired_secrets |= 1 << old.secret_id;
                                }
                            }
                            let raw_exp = next.now + ttl;
                            let expires_at = cap.map_or(raw_exp, |c| raw_exp.min(c));
                            next.slots[slot_idx].grant = Some(GrantState {
                                secret_id: epoch,
                                mint_now: next.now,
                                cap,
                                expires_at,
                                epoch,
                            });
                            // Note: `mint` intentionally leaves any live `attached` socket in place.
                            if next.slots[slot_idx].attached.is_some() {
                                report.live_socket_survived_rotation += 1;
                            }
                            push(next);
                        }
                    }
                }
            }

            // 2. Verify presented secret on slot `c`.
            for slot_idx in 0..2 {
                if state.slots[slot_idx].in_flight.is_none() {
                    for secret_id in 1..state.next_epoch {
                        let mut next = state;
                        let grant = next.slots[slot_idx].grant;
                        let valid = grant
                            .is_some_and(|g| g.expires_at > next.now && g.secret_id == secret_id);
                        if valid {
                            let g = grant.unwrap();
                            // Invariant 1 (verify-time): No secret validates after its epoch is revoked or rotated.
                            assert_eq!(
                                next.revoked_epochs & (1 << g.epoch),
                                0,
                                "invariant 1 violated: revoked epoch {} validated",
                                g.epoch
                            );
                            // Invariant 4 (verify-time): An expired secret never validates at verify().
                            assert_eq!(
                                next.expired_secrets & (1 << secret_id),
                                0,
                                "invariant 4 violated: expired secret {secret_id} validated"
                            );
                            next.slots[slot_idx].in_flight = Some(InFlightDial {
                                secret_id,
                                epoch: g.epoch,
                            });
                        } else if grant.is_some_and(|g| g.expires_at <= next.now) {
                            let g = next.slots[slot_idx].grant.take().unwrap();
                            next.expired_secrets |= 1 << g.secret_id;
                            next.revoked_epochs |= 1 << g.epoch;
                        }
                        push(next);
                    }
                }
            }

            // 3. Complete `serve_attached` for an in-flight dial on slot `c`.
            for slot_idx in 0..2 {
                if let Some(dial) = state.slots[slot_idx].in_flight {
                    let mut next = state;
                    next.slots[slot_idx].in_flight = None;
                    match next.slots[slot_idx].grant {
                        Some(g) if g.expires_at > next.now && g.epoch == dial.epoch => {
                            assert_eq!(
                                next.revoked_epochs & (1 << dial.epoch),
                                0,
                                "invariant 1 violated: revoked epoch {} installed",
                                dial.epoch
                            );
                            if next.slots[slot_idx].attached.is_some() {
                                next.slots[slot_idx].last_close = Some(CloseReason::Takeover);
                            }
                            next.slots[slot_idx].attached =
                                Some(AttachedSocket { epoch: dial.epoch });
                        }
                        Some(g) if g.epoch != dial.epoch => {
                            // #127: concurrent rotation bumped epoch; closes with `ToolsRevoked`.
                            next.slots[slot_idx].last_close = Some(CloseReason::ToolsRevoked);
                            report.inflight_rejected_by_rotation += 1;
                        }
                        Some(_) => {
                            // Same epoch, TTL expired while dial was in-flight; closes with `ToolsRevoked`.
                            next.slots[slot_idx].last_close = Some(CloseReason::ToolsRevoked);
                            report.inflight_rejected_by_expiry += 1;
                        }
                        None => {
                            // Grant removed by `revoke` or `sweep` while dial was in-flight; closes with `ToolsRevoked`.
                            next.slots[slot_idx].last_close = Some(CloseReason::ToolsRevoked);
                            report.inflight_rejected_by_missing_grant += 1;
                        }
                    }
                    push(next);
                }
            }

            // 4. Revoke single slot `c` (`ToolsHub::revoke`).
            for slot_idx in 0..2 {
                if state.slots[slot_idx].grant.is_some() || state.slots[slot_idx].attached.is_some()
                {
                    let mut next = state;
                    let other_idx = 1 - slot_idx;
                    let other_before = next.slots[other_idx];

                    if let Some(g) = next.slots[slot_idx].grant.take() {
                        next.revoked_epochs |= 1 << g.epoch;
                    }
                    next.slots[slot_idx].attached = None;
                    next.slots[slot_idx].last_close = Some(CloseReason::ToolsRevoked);

                    // Structural check: mutating `slots[slot_idx]` preserves `slots[other_idx]`.
                    assert_eq!(
                        next.slots[other_idx], other_before,
                        "invariant 3 structural check failed: revoking slot {slot_idx} affected slot {other_idx}"
                    );
                    push(next);
                }
            }

            // 5. Revoke whole session (`ToolsHub::revoke_session`).
            if state
                .slots
                .iter()
                .any(|s| s.grant.is_some() || s.attached.is_some())
            {
                let mut next = state;
                for slot in &mut next.slots {
                    if let Some(g) = slot.grant.take() {
                        next.revoked_epochs |= 1 << g.epoch;
                    }
                    if slot.attached.take().is_some() || slot.grant.is_none() {
                        slot.last_close = Some(CloseReason::ToolsRevoked);
                    }
                }
                push(next);
            }

            // 6. Sweep expired grants (`ToolsHub::sweep`).
            if state
                .slots
                .iter()
                .any(|s| s.grant.is_some_and(|g| g.expires_at <= state.now))
            {
                let mut next = state;
                for slot in &mut next.slots {
                    if let Some(g) = slot.grant.filter(|g| g.expires_at <= next.now) {
                        next.expired_secrets |= 1 << g.secret_id;
                        next.revoked_epochs |= 1 << g.epoch;
                        slot.grant = None;
                        slot.attached = None;
                        slot.last_close = Some(CloseReason::TtlExpired);
                    }
                }
                push(next);
            }

            // 7. Time advances.
            if state.now < MAX_TIME {
                let mut next = state;
                next.now += 1;
                push(next);
            }
        }

        report
    }
}

// ============================================================================
// Part 3: Real-Code Trace Replay Harness
// ============================================================================

#[derive(Clone)]
struct MiniState {
    hub: Arc<ToolsHub>,
}

async fn mini_tools_ws(
    State(state): State<MiniState>,
    Path((session, computer)): Path<(String, String)>,
    headers: axum::http::HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    let name = SessionName::parse(&session).unwrap();
    let computer_id = ComputerId::parse(&computer).unwrap();
    let Some(token) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let mut presented = SecretBytes::from_slice(token.as_bytes());
    let Ok(epoch) = state
        .hub
        .verify(&name, &computer_id, &mut presented, "replay-test")
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    state.hub.wait_post_verify_gate().await;
    let hub = state.hub.clone();
    upgrade.on_upgrade(move |socket| async move {
        hub.serve_attached(name, computer_id, epoch, socket, "replay-test".into())
            .await;
    })
}

async fn start_mini_hub(hub: Arc<ToolsHub>) -> SocketAddr {
    let app = Router::new()
        .route("/tools/attach/{session}/{computer}", get(mini_tools_ws))
        .with_state(MiniState { hub });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

async fn dial_tools(
    addr: SocketAddr,
    session: &str,
    computer: &str,
    secret: &[u8],
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    tokio_tungstenite::tungstenite::Error,
> {
    let url = format!("ws://{addr}/tools/attach/{session}/{computer}");
    let bearer = format!("Bearer {}", String::from_utf8_lossy(secret));
    let req = tokio_tungstenite::tungstenite::http::Request::builder()
        .uri(url)
        .header("Host", addr.to_string())
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header(
            "Sec-WebSocket-Key",
            tokio_tungstenite::tungstenite::handshake::client::generate_key(),
        )
        .header("Authorization", bearer)
        .body(())
        .unwrap();
    let (ws, _) = tokio_tungstenite::connect_async(req).await?;
    Ok(ws)
}

async fn recv_close_code(
    mut ws: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) -> u16 {
    while let Some(msg) = ws.next().await {
        match msg {
            Ok(ClientMsg::Close(Some(frame))) => return u16::from(frame.code),
            Ok(ClientMsg::Close(None)) => return u16::from(CloseCode::Normal),
            Ok(_) => {}
            Err(_) => break,
        }
    }
    panic!("websocket closed without close frame");
}

async fn assert_ws_stays_open(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    hub: &ToolsHub,
    session: &str,
    computer: &str,
) {
    if let Ok(msg) = tokio::time::timeout(Duration::from_millis(50), ws.next()).await {
        assert!(
            !matches!(msg, None | Some(Ok(ClientMsg::Close(_)))),
            "{computer} socket should remain open, got {msg:?}"
        );
    }
    let summary = hub.summary();
    assert!(
        summary[session]["computers"][computer]["attached"]
            .as_bool()
            .unwrap_or(false),
        "{computer} should remain attached in hub summary: {summary}"
    );
}

// ============================================================================
// Tests
// ============================================================================

#[test]
fn state_model_session_attach_token_invariants_hold() {
    let t0 = Instant::now();
    let report = session_token_model::explore();
    let elapsed = t0.elapsed();

    eprintln!(
        "[session_token_model] states={} pre_dedup_transitions={} toctou_gen_refusals={} alive_check_refusals={} expiry_removals={} post_mortem_installs={} elapsed={:?}",
        report.states_explored,
        report.pre_dedup_transitions,
        report.toctou_gen_refusals,
        report.alive_check_refusals,
        report.expiry_removals,
        report.post_mortem_installs,
        elapsed
    );
    if let Some(trace) = &report.minimal_post_mortem_trace {
        eprintln!(
            "[session_token_model] issue #132 minimal post-mortem trace: {}",
            trace.join(" -> ")
        );
    }

    assert_eq!(report.states_explored, 1023);
    assert_eq!(report.pre_dedup_transitions, 4157);
    assert_eq!(report.post_mortem_installs, 52);
    assert!(
        report.toctou_gen_refusals > 0,
        "expected Renew generation TOCTOU races explored"
    );
    assert!(
        report.expiry_removals > 0,
        "expected expired-token cleanup paths explored"
    );
}

#[test]
fn state_model_tools_hub_invariants_and_issue_127_semantics() {
    let t0 = Instant::now();
    let report = tools_hub_model::explore();
    let elapsed = t0.elapsed();

    eprintln!(
        "[tools_hub_model] states={} pre_dedup_transitions={} over_cap_rejections={} live_survived_rot={} inflight_rot_rejected={} inflight_expiry_rejected={} inflight_missing_rejected={} elapsed={:?}",
        report.states_explored,
        report.pre_dedup_transitions,
        report.over_cap_mint_rejections,
        report.live_socket_survived_rotation,
        report.inflight_rejected_by_rotation,
        report.inflight_rejected_by_expiry,
        report.inflight_rejected_by_missing_grant,
        elapsed
    );

    assert_eq!(report.states_explored, 461_563);
    assert_eq!(report.pre_dedup_transitions, 3_999_891);
    assert!(report.over_cap_mint_rejections > 0);
    assert!(
        report.live_socket_survived_rotation > 0,
        "expected live-socket + rotation interleaving"
    );
    assert!(
        report.inflight_rejected_by_rotation > 0,
        "expected #127 in-flight dial + rotation race"
    );
    assert!(
        report.inflight_rejected_by_expiry > 0,
        "expected in-flight dial + same-epoch expiry race"
    );
    assert!(
        report.inflight_rejected_by_missing_grant > 0,
        "expected in-flight dial + revoke/sweep race"
    );
}

#[test]
fn replay_token_store_generation_and_expiry_invariants() {
    let store = TokenStore::new(Duration::from_millis(250), AuditLogger::default());
    let verifier = store.attach_verifier();
    let s1 = SessionName::parse("sess-1").unwrap();

    // Mint gen 1 -> reusable verify succeeds.
    let m1 = store.mint_for_session(s1.clone(), Generation(1)).unwrap();
    let raw1 = m1.plaintext.as_bytes().to_vec();
    let mut p1 = SecretBytes::new(raw1.clone());
    let g1 = verifier
        .verify(&s1, Generation(1), &mut p1, Some("test"))
        .expect("gen 1 validates");
    assert_eq!(g1.generation, Generation(1));

    // Invariant 1: Revoke + generation bump invalidates gen 1 token.
    store.revoke_session(&s1);
    let mut p1_after_revoke = SecretBytes::new(raw1.clone());
    assert!(matches!(
        verifier.verify(&s1, Generation(1), &mut p1_after_revoke, Some("test")),
        Err(Error::Unauthorized)
    ));

    let m2 = store.mint_for_session(s1.clone(), Generation(2)).unwrap();
    let raw2 = m2.plaintext.as_bytes().to_vec();
    let mut p1_against_gen2 = SecretBytes::new(raw1);
    assert!(matches!(
        verifier.verify(&s1, Generation(2), &mut p1_against_gen2, Some("test")),
        Err(Error::Unauthorized)
    ));

    // Invariant 4 (verify-time): Once expired, token never validates at verify().
    std::thread::sleep(Duration::from_millis(300));
    let mut p2_expired = SecretBytes::new(raw2.clone());
    assert!(matches!(
        verifier.verify(&s1, Generation(2), &mut p2_expired, Some("test")),
        Err(Error::Unauthorized)
    ));
    // Re-minting gen 3 issues a new secret; old expired raw2 still fails.
    let _m3 = store.mint_for_session(s1.clone(), Generation(3)).unwrap();
    let mut p2_revive_attempt = SecretBytes::new(raw2);
    assert!(matches!(
        verifier.verify(&s1, Generation(2), &mut p2_revive_attempt, Some("test")),
        Err(Error::Unauthorized)
    ));
}

#[tokio::test]
async fn replay_tools_hub_multislot_cap_and_issue_127_traces() {
    let max_ttl = Duration::from_secs(24 * 60 * 60);
    let hub = Arc::new(ToolsHub::new(max_ttl, AuditLogger::default()));
    let addr = start_mini_hub(hub.clone()).await;

    let s1 = SessionName::parse("sess-1").unwrap();
    let c1 = ComputerId::parse("mac-1").unwrap();
    let c2 = ComputerId::parse("mac-2").unwrap();

    // Invariant 2: 24h cap enforcement & `min(now + ttl, cap)`.
    assert!(hub
        .mint_with_ttl(&s1, &c1, max_ttl + Duration::from_secs(1))
        .is_err());
    let t0 = Instant::now();
    let cap = t0 + Duration::from_secs(3600);
    let capped = hub
        .mint_with_ttl_at(&s1, &c1, Duration::from_secs(7200), t0, Some(cap))
        .unwrap();
    assert_eq!(capped.expires_at, cap);

    // Mint c1 and c2 and attach live sockets on both.
    let m_c1 = hub.mint(&s1, &c1).unwrap();
    let m_c2 = hub.mint(&s1, &c2).unwrap();
    let mut ws_c1 = dial_tools(addr, "sess-1", "mac-1", m_c1.plaintext.as_bytes())
        .await
        .expect("c1 connects");
    let mut ws_c2 = dial_tools(addr, "sess-1", "mac-2", m_c2.plaintext.as_bytes())
        .await
        .expect("c2 connects");

    // #127 Part A: Rotating c1's secret does NOT evict c1's live socket.
    let m_c1_rot = hub.mint(&s1, &c1).unwrap();
    // Assert BEFORE any revoke that mac-1 is still attached and received no close frame.
    assert_ws_stays_open(&mut ws_c1, &hub, "sess-1", "mac-1").await;
    // Old secret now fails verify.
    let mut stale_c1 = SecretBytes::from_slice(m_c1.plaintext.as_bytes());
    assert!(matches!(
        hub.verify(&s1, &c1, &mut stale_c1, "test"),
        Err(Error::Unauthorized)
    ));

    // Invariant 3: Revoking c1 closes c1 with TOOLS_REVOKED but leaves c2 live & valid.
    assert!(hub.revoke(&s1, &c1, close_code::TOOLS_REVOKED));
    let c1_code = tokio::time::timeout(Duration::from_secs(2), recv_close_code(ws_c1))
        .await
        .expect("c1 closes");
    assert_eq!(c1_code, close_code::TOOLS_REVOKED);
    assert_ws_stays_open(&mut ws_c2, &hub, "sess-1", "mac-2").await;
    let mut valid_c2 = SecretBytes::from_slice(m_c2.plaintext.as_bytes());
    assert!(hub.verify(&s1, &c2, &mut valid_c2, "test").is_ok());

    // `ToolsHub::revoke_session` closes remaining mac-2 with TOOLS_REVOKED.
    assert!(hub.revoke_session(&s1, close_code::TOOLS_REVOKED));
    let c2_code = tokio::time::timeout(Duration::from_secs(2), recv_close_code(ws_c2))
        .await
        .expect("c2 closes on revoke_session");
    assert_eq!(c2_code, close_code::TOOLS_REVOKED);

    // `ToolsHub::sweep` expires short-TTL grant and closes attached socket with TTL_EXPIRED.
    let m_exp = hub
        .mint_with_ttl(&s1, &c1, Duration::from_millis(120))
        .unwrap();
    let ws_exp = dial_tools(addr, "sess-1", "mac-1", m_exp.plaintext.as_bytes())
        .await
        .expect("expiring c1 connects");
    tokio::time::sleep(Duration::from_millis(180)).await;
    hub.sweep(|_| true);
    let exp_code = tokio::time::timeout(Duration::from_secs(2), recv_close_code(ws_exp))
        .await
        .expect("expired socket closes on sweep");
    assert_eq!(exp_code, close_code::TTL_EXPIRED);

    // #127 Part B: In-flight dial loses epoch race to concurrent `mint` (rotation)
    // and receives `TOOLS_REVOKED` (same code as a revoke).
    let _ = m_c1_rot;
    let m_race = hub.mint(&s1, &c1).unwrap();
    let secret_before_rot = m_race.plaintext.as_bytes().to_vec();
    let (entered_rx, release_tx) = hub.arm_post_verify_gate();

    let dial_task =
        tokio::spawn(async move { dial_tools(addr, "sess-1", "mac-1", &secret_before_rot).await });
    tokio::time::timeout(Duration::from_secs(2), entered_rx)
        .await
        .expect("gate entered")
        .unwrap();

    // Rotate secret while dial is in-flight between verify() and serve_attached().
    let _m_after_rot = hub.mint(&s1, &c1).unwrap();
    let _ = release_tx.send(());

    let ws_race = dial_task
        .await
        .unwrap()
        .expect("upgrade completes then closes");
    let race_code = tokio::time::timeout(Duration::from_secs(2), recv_close_code(ws_race))
        .await
        .expect("in-flight dial closes");
    assert_eq!(
        race_code,
        close_code::TOOLS_REVOKED,
        "#127 confirmed: rotation during post-verify window closes with TOOLS_REVOKED"
    );
}

#[test]
fn replay_automation_token_store_generation_rotation_and_expiry_invariants() {
    let store = AutomationTokenStore::new(Duration::from_millis(250), AuditLogger::default());
    let verifier = store.verifier();
    let s1 = SessionName::parse("sess-1").unwrap();

    // Mint gen 1 -> reusable verify succeeds while alive.
    let m1 = store.mint_for_session(s1.clone(), Generation(1)).unwrap();
    let raw1 = m1.plaintext.as_bytes().to_vec();
    let g1 = verifier
        .verify(&s1, Generation(1), true, &raw1, Some("test"))
        .expect("gen 1 validates");
    assert_eq!(g1.generation, Generation(1));

    // Dead session fails verification even with a valid gen-1 token.
    assert!(matches!(
        verifier.verify(&s1, Generation(1), false, &raw1, Some("test")),
        Err(Error::Unauthorized)
    ));

    // Re-minting on the same generation rotates and invalidates the previous token.
    let m1_rot = store.mint_for_session(s1.clone(), Generation(1)).unwrap();
    let raw1_rot = m1_rot.plaintext.as_bytes().to_vec();
    assert!(matches!(
        verifier.verify(&s1, Generation(1), true, &raw1, Some("test")),
        Err(Error::Unauthorized)
    ));
    assert!(verifier
        .verify(&s1, Generation(1), true, &raw1_rot, Some("test"))
        .is_ok());

    // Revoke + generation bump invalidates rotated gen-1 token.
    store.revoke(&s1).unwrap();
    assert!(matches!(
        verifier.verify(&s1, Generation(1), true, &raw1_rot, Some("test")),
        Err(Error::Unauthorized)
    ));

    let m2 = store.mint_for_session(s1.clone(), Generation(2)).unwrap();
    let raw2 = m2.plaintext.as_bytes().to_vec();
    assert!(matches!(
        verifier.verify(&s1, Generation(2), true, &raw1_rot, Some("test")),
        Err(Error::Unauthorized)
    ));

    // Once expired, token never validates at verify(), and re-minting gen 3 does not revive raw2.
    std::thread::sleep(Duration::from_millis(300));
    assert!(matches!(
        verifier.verify(&s1, Generation(2), true, &raw2, Some("test")),
        Err(Error::Unauthorized)
    ));
    let _m3 = store.mint_for_session(s1.clone(), Generation(3)).unwrap();
    assert!(matches!(
        verifier.verify(&s1, Generation(2), true, &raw2, Some("test")),
        Err(Error::Unauthorized)
    ));
}
