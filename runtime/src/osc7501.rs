//! Streaming OSC 7501 agent-state parser (read-only tap on PTY output).
//!
//! # Grammar
//!
//! Pinned to `openabdev/openab-shepherd` commit
//! `19a5370cc86181fb14789fe22bd5151b7b405832` (`docs/adr/native-core.md#L118-L135`):
//!
//! - Framing: `ESC ] 7501 ; <body> <terminator>`
//!   - `ESC` = `0x1b`, `]` = `0x5d`, `;` = `0x3b`.
//!   - `<terminator>` is either `BEL` (`0x07`) or `ST` (`ESC \`, i.e. `0x1b 0x5c`).
//!   - `CAN` (`0x18`) and `SUB` (`0x1a`) abort an in-progress sequence.
//!   - Any other `ESC` inside a non-oversized body (not followed by `\`) aborts
//!     the in-progress sequence as truncated; if followed by `]`, a new OSC
//!     sequence begins immediately.
//!   - An `ESC` inside the `7501;` prefix (`OscPrefix`) aborts the prefix by
//!     transitioning to `IgnoreOscEsc`, which terminates on `\` (`ST`),
//!     restarts a fresh OSC sequence on `]`, or returns to `Ground` on any
//!     other non-`ESC` byte.
//! - Truncation bounds (matching `vte` in shepherd `19a5370`):
//!   - Total `vte` param + `;` separator bytes (`"7501;"` + body) must be `< 1023`,
//!     so `body` is at most [`MAX_BODY_BYTES`] (1017) bytes.
//!   - Total `;`-separated `vte` params must be `< 16`, so `body` may contain at
//!     most [`MAX_BODY_SEMICOLONS`] (13) `;` bytes.
//!   - Any sequence reaching either bound is discarded as a whole when its
//!     terminator arrives. Once a 7501 body exceeds the byte bound, the runtime
//!     ignores all bytes through the sequence terminator/abort byte; embedded
//!     `ESC ] 7501` sequences inside the oversized body do not restart parsing.
//!     This is deliberately stricter than Shepherd/vte's generic `ESC`
//!     resynchronisation.
//! - Body fields: split on `:` into `key=value` fields, splitting each field at
//!   its first `=`.
//!   - Fields containing non-ASCII bytes or no `=` are ignored.
//!   - Unknown keys (such as `app`, `id`, `title`) are ignored.
//!   - The first occurrence of a key wins.
//!   - `state` is required; without it (e.g. capability query `7501;?`), the
//!     report is discarded.
//!   - `state` and `kind` (when present, for *any* state) must be valid words:
//!     1 to [`MAX_WORD_BYTES`] (32) bytes of `[a-z0-9_-]`. Otherwise the entire
//!     report is discarded.
//! - States: `idle`, `working`, `done`, `blocked`, `error`. Any other
//!   well-formed `state` word is reported as [`AgentState::Other`]. Before any
//!   valid report is received, the state is [`AgentState::Unknown`].
//! - `kind`: kept only when `state` is `blocked` (`permission`, `question`,
//!   `auth`, `other`, or any other valid `kind` word mapped to
//!   [`BlockedKind::Other`]). Dropped for all other states.

use serde::Serialize;
use std::time::{Duration, Instant};

/// Shepherd `vte` OSC parameter count ceiling (total `;`-separated params).
const VTE_PARAM_LIMIT: usize = 16;

/// Shepherd `vte` OSC param+separator byte ceiling (`sum(param_lens) + seps < 1023`).
const VTE_TOTAL_LIMIT: usize = 1023;

/// Maximum accepted `;` bytes inside the OSC 7501 body (`7501;` accounts for 2 params).
pub const MAX_BODY_SEMICOLONS: usize = VTE_PARAM_LIMIT - 3; // 13

/// Maximum accepted OSC 7501 body length in bytes (`1023 - b"7501;".len() - 1`).
pub const MAX_BODY_BYTES: usize = VTE_TOTAL_LIMIT - OSC_PREFIX.len() - 1; // 1017

/// Maximum length of a `state` or `kind` word in bytes.
pub const MAX_WORD_BYTES: usize = 32;

const ESC: u8 = 0x1b;
const BEL: u8 = 0x07;
const CAN: u8 = 0x18;
const SUB: u8 = 0x1a;
const OSC_PREFIX: &[u8; 5] = b"7501;";

/// Agent self-reported state from OSC 7501.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentState {
    #[default]
    Unknown,
    Idle,
    Working,
    Done,
    Blocked,
    Error,
    Other,
}

impl AgentState {
    fn from_word(word: &[u8]) -> Self {
        match word {
            b"idle" => Self::Idle,
            b"working" => Self::Working,
            b"done" => Self::Done,
            b"blocked" => Self::Blocked,
            b"error" => Self::Error,
            _ => Self::Other,
        }
    }
}

/// Reason an agent reported `blocked`, when provided in the closed set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockedKind {
    Permission,
    Question,
    Auth,
    Other,
}

impl BlockedKind {
    fn from_word(word: &[u8]) -> Self {
        match word {
            b"permission" => Self::Permission,
            b"question" => Self::Question,
            b"auth" => Self::Auth,
            _ => Self::Other,
        }
    }
}

/// A parsed OSC 7501 report together with the runtime clock instant it arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReportedState {
    pub state: AgentState,
    pub kind: Option<BlockedKind>,
    pub received_at: Instant,
}

/// Serializable snapshot of the current agent state and its age.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct AgentStateSnapshot {
    pub state: AgentState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<BlockedKind>,
    pub state_age_ms: Option<u64>,
}

/// Serializable snapshot of human presence on the attach input stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct HumanPresenceSnapshot {
    pub present: bool,
    pub last_input_age_ms: Option<u64>,
    pub window_secs: u64,
}

impl HumanPresenceSnapshot {
    /// Compute human presence at `now` given the last keystroke instant and window.
    pub fn from_last_input(last_input: Option<Instant>, window: Duration, now: Instant) -> Self {
        let window_secs = window.as_secs();
        match last_input {
            Some(at) => {
                let age = now.saturating_duration_since(at);
                let present = !window.is_zero() && age <= window;
                Self {
                    present,
                    last_input_age_ms: Some(age.as_millis() as u64),
                    window_secs,
                }
            }
            None => Self {
                present: false,
                last_input_age_ms: None,
                window_secs,
            },
        }
    }
}

#[derive(Debug)]
enum ParseState {
    Ground,
    Esc,
    OscPrefix { matched: usize },
    Body,
    BodyEsc,
    IgnoreOsc,
    IgnoreOscEsc,
    DiscardOversized,
    DiscardOversizedEsc,
}

/// Streaming OSC 7501 parser.
///
/// Designed as a read-only tap: it consumes PTY output bytes without modifying
/// them and retains at most [`MAX_BODY_BYTES`] bytes of in-flight OSC 7501 body.
#[derive(Debug)]
pub struct Osc7501Parser {
    state: ParseState,
    body: [u8; MAX_BODY_BYTES],
    body_len: usize,
    current: Option<ReportedState>,
}

impl Default for Osc7501Parser {
    fn default() -> Self {
        Self::new()
    }
}

impl Osc7501Parser {
    pub fn new() -> Self {
        Self {
            state: ParseState::Ground,
            body: [0; MAX_BODY_BYTES],
            body_len: 0,
            current: None,
        }
    }

    /// Feed a live PTY output chunk using [`Instant::now`].
    pub fn process(&mut self, bytes: &[u8]) {
        self.process_at(bytes, Instant::now());
    }

    /// Feed a live PTY output chunk with an explicit clock instant.
    pub fn process_at(&mut self, bytes: &[u8], now: Instant) {
        for &byte in bytes {
            let _ = self.step(byte, now);
        }
    }

    /// Feed a chunk and collect every valid report accepted during it.
    pub fn process_with_events(&mut self, bytes: &[u8], now: Instant) -> Vec<ReportedState> {
        let mut events = Vec::new();
        for &byte in bytes {
            if let Some(report) = self.step(byte, now) {
                events.push(report);
            }
        }
        events
    }

    /// The latest accepted report, or `None` if the session has never reported.
    pub fn current(&self) -> Option<ReportedState> {
        self.current
    }

    /// Snapshot of the current state and its age relative to `now`.
    pub fn snapshot_at(&self, now: Instant) -> AgentStateSnapshot {
        match self.current {
            Some(report) => AgentStateSnapshot {
                state: report.state,
                kind: report.kind,
                state_age_ms: Some(
                    now.saturating_duration_since(report.received_at)
                        .as_millis() as u64,
                ),
            },
            None => AgentStateSnapshot {
                state: AgentState::Unknown,
                kind: None,
                state_age_ms: None,
            },
        }
    }

    fn step(&mut self, byte: u8, now: Instant) -> Option<ReportedState> {
        match self.state {
            ParseState::Ground => {
                if byte == ESC {
                    self.state = ParseState::Esc;
                }
                None
            }
            ParseState::Esc => {
                if byte == b']' {
                    self.state = ParseState::OscPrefix { matched: 0 };
                } else if byte == ESC {
                    self.state = ParseState::Esc;
                } else {
                    self.state = ParseState::Ground;
                }
                None
            }
            ParseState::OscPrefix { matched } => {
                match byte {
                    BEL | CAN | SUB => {
                        self.state = ParseState::Ground;
                    }
                    ESC => {
                        // Abort the partial prefix: `IgnoreOscEsc` ends on `\`, restarts on `]`,
                        // stays in `Esc` on `ESC`, or falls back to `Ground`.
                        self.state = ParseState::IgnoreOscEsc;
                    }
                    b if b == OSC_PREFIX[matched] => {
                        let next = matched + 1;
                        if next == OSC_PREFIX.len() {
                            self.body_len = 0;
                            self.state = ParseState::Body;
                        } else {
                            self.state = ParseState::OscPrefix { matched: next };
                        }
                    }
                    _ => {
                        self.state = ParseState::IgnoreOsc;
                    }
                }
                None
            }
            ParseState::Body => match byte {
                BEL => {
                    let report = self.finish_body(now);
                    self.state = ParseState::Ground;
                    report
                }
                CAN | SUB => {
                    self.body_len = 0;
                    self.state = ParseState::Ground;
                    None
                }
                ESC => {
                    self.state = ParseState::BodyEsc;
                    None
                }
                b => {
                    if self.body_len < MAX_BODY_BYTES {
                        self.body[self.body_len] = b;
                        self.body_len += 1;
                    } else {
                        // Body exceeded MAX_BODY_BYTES: discard the sequence to its terminator.
                        self.body_len = 0;
                        self.state = ParseState::DiscardOversized;
                    }
                    None
                }
            },
            ParseState::BodyEsc => match byte {
                b'\\' => {
                    let report = self.finish_body(now);
                    self.state = ParseState::Ground;
                    report
                }
                b']' => {
                    // Interrupted by a new OSC sequence: drop the truncated one.
                    self.body_len = 0;
                    self.state = ParseState::OscPrefix { matched: 0 };
                    None
                }
                ESC => {
                    self.body_len = 0;
                    self.state = ParseState::Esc;
                    None
                }
                _ => {
                    self.body_len = 0;
                    self.state = ParseState::Ground;
                    None
                }
            },
            ParseState::IgnoreOsc => {
                match byte {
                    BEL | CAN | SUB => self.state = ParseState::Ground,
                    ESC => self.state = ParseState::IgnoreOscEsc,
                    _ => {}
                }
                None
            }
            // Post-ESC state for both `IgnoreOsc` and aborted `OscPrefix` sequences.
            ParseState::IgnoreOscEsc => {
                match byte {
                    b'\\' => self.state = ParseState::Ground,
                    b']' => self.state = ParseState::OscPrefix { matched: 0 },
                    ESC => self.state = ParseState::Esc,
                    _ => self.state = ParseState::Ground,
                }
                None
            }
            ParseState::DiscardOversized => {
                match byte {
                    BEL | CAN | SUB => self.state = ParseState::Ground,
                    ESC => self.state = ParseState::DiscardOversizedEsc,
                    _ => {}
                }
                None
            }
            ParseState::DiscardOversizedEsc => {
                match byte {
                    b'\\' | BEL | CAN | SUB => self.state = ParseState::Ground,
                    ESC => {}
                    _ => self.state = ParseState::DiscardOversized,
                }
                None
            }
        }
    }

    fn finish_body(&mut self, now: Instant) -> Option<ReportedState> {
        let len = self.body_len;
        self.body_len = 0;
        let body = &self.body[..len];
        if body.iter().filter(|&&b| b == b';').count() > MAX_BODY_SEMICOLONS {
            return None;
        }
        let (state, kind) = parse_body(body)?;
        let report = ReportedState {
            state,
            kind,
            received_at: now,
        };
        self.current = Some(report);
        Some(report)
    }
}

fn is_valid_word(word: &[u8]) -> bool {
    !word.is_empty()
        && word.len() <= MAX_WORD_BYTES
        && word
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Parse an OSC 7501 body (`key=value` fields separated by `:`).
pub fn parse_body(body: &[u8]) -> Option<(AgentState, Option<BlockedKind>)> {
    let mut state_val: Option<&[u8]> = None;
    let mut kind_val: Option<&[u8]> = None;

    for field in body.split(|&b| b == b':') {
        if !field.is_ascii() {
            continue;
        }
        let Some(eq) = field.iter().position(|&b| b == b'=') else {
            continue;
        };
        let key = &field[..eq];
        let val = &field[eq + 1..];
        if key == b"state" && state_val.is_none() {
            state_val = Some(val);
        } else if key == b"kind" && kind_val.is_none() {
            kind_val = Some(val);
        }
    }

    let state_bytes = state_val?;
    if !is_valid_word(state_bytes) {
        return None;
    }
    if let Some(kind_bytes) = kind_val {
        if !is_valid_word(kind_bytes) {
            return None;
        }
    }

    let state = AgentState::from_word(state_bytes);
    let kind = if state == AgentState::Blocked {
        kind_val.map(BlockedKind::from_word)
    } else {
        None
    };

    Some((state, kind))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_state_is_unknown_and_quietness_does_not_change_it() {
        let mut parser = Osc7501Parser::new();
        let t0 = Instant::now();
        assert_eq!(
            parser.snapshot_at(t0),
            AgentStateSnapshot {
                state: AgentState::Unknown,
                kind: None,
                state_age_ms: None,
            }
        );

        // Printing arbitrary output for an hour does not infer a state.
        parser.process_at(b"hello world\r\n\x1b[32mgreen\x1b[0m\r\n", t0);
        let t1 = t0 + Duration::from_secs(3600);
        assert_eq!(
            parser.snapshot_at(t1),
            AgentStateSnapshot {
                state: AgentState::Unknown,
                kind: None,
                state_age_ms: None,
            }
        );

        // Once reported, a long silent period preserves the last reported state.
        parser.process_at(b"\x1b]7501;state=working:app=kiro-cli\x07", t1);
        let t2 = t1 + Duration::from_secs(3600);
        assert_eq!(
            parser.snapshot_at(t2),
            AgentStateSnapshot {
                state: AgentState::Working,
                kind: None,
                state_age_ms: Some(3_600_000),
            }
        );
    }

    #[test]
    fn accepts_both_bel_and_st_and_all_states() {
        let mut parser = Osc7501Parser::new();
        let t0 = Instant::now();

        let cases = [
            (
                b"\x1b]7501;state=idle:app=kiro-cli\x07".as_slice(),
                AgentState::Idle,
                None,
            ),
            (
                b"\x1b]7501;state=working\x1b\\".as_slice(),
                AgentState::Working,
                None,
            ),
            (
                b"\x1b]7501;state=done:kind=permission\x07".as_slice(),
                AgentState::Done,
                None,
            ),
            (
                b"\x1b]7501;state=blocked:kind=permission:app=kiro-cli\x1b\\".as_slice(),
                AgentState::Blocked,
                Some(BlockedKind::Permission),
            ),
            (
                b"\x1b]7501;state=blocked:kind=question\x07".as_slice(),
                AgentState::Blocked,
                Some(BlockedKind::Question),
            ),
            (
                b"\x1b]7501;state=blocked:kind=auth\x07".as_slice(),
                AgentState::Blocked,
                Some(BlockedKind::Auth),
            ),
            (
                b"\x1b]7501;state=blocked:kind=other\x07".as_slice(),
                AgentState::Blocked,
                Some(BlockedKind::Other),
            ),
            (
                b"\x1b]7501;state=blocked:kind=custom-unlisted\x07".as_slice(),
                AgentState::Blocked,
                Some(BlockedKind::Other),
            ),
            (
                b"\x1b]7501;state=blocked:kind=elicitation\x07".as_slice(),
                AgentState::Blocked,
                Some(BlockedKind::Other),
            ),
            (
                b"\x1b]7501;state=blocked\x07".as_slice(),
                AgentState::Blocked,
                None,
            ),
            (
                b"\x1b]7501;state=error\x07".as_slice(),
                AgentState::Error,
                None,
            ),
            (
                b"\x1b]7501;state=clear:id=ses_123\x07".as_slice(),
                AgentState::Other,
                None,
            ),
        ];

        for (seq, expected_state, expected_kind) in cases {
            let events = parser.process_with_events(seq, t0);
            assert_eq!(events.len(), 1, "expected 1 event for {seq:?}");
            assert_eq!(events[0].state, expected_state);
            assert_eq!(events[0].kind, expected_kind);
        }
    }

    #[test]
    fn first_occurrence_wins_and_non_ascii_fields_ignored() {
        let mut parser = Osc7501Parser::new();
        let t0 = Instant::now();
        let events = parser.process_with_events(
            b"\x1b]7501;app=opencode:title=\xc3\xa9:state=blocked:kind=auth:state=idle:kind=question\x07",
            t0,
        );
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].state, AgentState::Blocked);
        assert_eq!(events[0].kind, Some(BlockedKind::Auth));
    }

    #[test]
    fn malformed_and_oversized_bodies_do_not_change_state() {
        let mut parser = Osc7501Parser::new();
        let t0 = Instant::now();
        parser.process_at(b"\x1b]7501;state=idle\x07", t0);

        let long_word = format!("\x1b]7501;state={}\x07", "a".repeat(33));
        let prefix = b"state=working:pad=";
        // 5 ("7501;") + 1018 = 1023 (>= VTE_TOTAL_LIMIT) -> discarded.
        let oversized_body = format!(
            "\x1b]7501;{}{}\x07",
            std::str::from_utf8(prefix).unwrap(),
            "x".repeat(MAX_BODY_BYTES + 1 - prefix.len())
        );
        // 16 `;`-separated vte params (`7501;` + 14 `;x` segments) -> discarded.
        let too_many_params = format!("\x1b]7501;state=working:{}\x07", ";x".repeat(14));
        let invalid_cases: Vec<&[u8]> = vec![
            b"\x1b]7501;?\x07",
            b"\x1b]7501;\x07",
            b"\x1b]7501;app=kiro-cli\x07",
            b"\x1b]7501;state=\x07",
            b"\x1b]7501;state=IDLE\x07",
            b"\x1b]7501;state=idle!\x07",
            b"\x1b]7501;state=blocked:kind=BAD\x07",
            b"\x1b]7501;state=blocked:kind=\x07",
            b"\x1b]7501;state=idle:kind=BAD\x07",
            long_word.as_bytes(),
            oversized_body.as_bytes(),
            too_many_params.as_bytes(),
        ];

        for bad in invalid_cases {
            let events = parser.process_with_events(bad, t0 + Duration::from_secs(1));
            assert!(events.is_empty(), "unexpected event for {bad:?}");
            assert_eq!(parser.current().unwrap().state, AgentState::Idle);
        }

        // Exact MAX_BODY_BYTES (1017, total vte 1022 < 1023) and 15 vte params (13 `;` in body) are accepted.
        let exact_max = format!(
            "\x1b]7501;{}{}\x07",
            std::str::from_utf8(prefix).unwrap(),
            "x".repeat(MAX_BODY_BYTES - prefix.len())
        );
        let events = parser.process_with_events(exact_max.as_bytes(), t0 + Duration::from_secs(2));
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].state, AgentState::Working);

        let max_params = format!("\x1b]7501;state=done:{}\x07", ";x".repeat(13));
        let events = parser.process_with_events(max_params.as_bytes(), t0 + Duration::from_secs(3));
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].state, AgentState::Done);
    }

    #[test]
    fn other_osc_and_interrupting_esc_sequences_do_not_disturb_parser() {
        let mut parser = Osc7501Parser::new();
        let t0 = Instant::now();

        // Huge OSC 52 followed by truncated 7501 interrupted by CSI, then valid 7501.
        let mut stream = Vec::new();
        stream.extend_from_slice(b"\x1b]52;c;");
        stream.extend(std::iter::repeat_n(b'A', 4096));
        stream.push(BEL);
        stream.extend_from_slice(b"\x1b]7501;state=error\x1b[0m");
        stream.extend_from_slice(b"\x1b]7501;state=idle\x1b]7501;state=done\x1b\\");

        let events = parser.process_with_events(&stream, t0);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].state, AgentState::Done);
    }

    #[test]
    fn esc_inside_prefix_restarts_osc_on_closing_bracket() {
        let mut parser = Osc7501Parser::new();
        let t0 = Instant::now();

        let events = parser.process_with_events(b"\x1b]75\x1b]7501;state=idle\x07", t0);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].state, AgentState::Idle);
        assert_eq!(events[0].kind, None);
    }

    #[test]
    fn oversized_osc_with_embedded_7501_ignores_to_terminator() {
        let mut parser = Osc7501Parser::new();
        let t0 = Instant::now();
        parser.process_at(b"\x1b]7501;state=idle\x07", t0);

        // Body > MAX_BODY_BYTES (14 + 1004 = 1018 > 1017), containing embedded
        // ESC]7501;state=done\x07 before the terminator: must stay in IgnoreOsc until
        // BEL/ST and must NOT emit `done`.
        let mut bel_stream = Vec::from(&b"\x1b]7501;state=working:"[..]);
        bel_stream.extend(std::iter::repeat_n(b'x', 1004));
        bel_stream.extend_from_slice(b"\x1b]7501;state=done\x07");
        let events = parser.process_with_events(&bel_stream, t0 + Duration::from_secs(1));
        assert!(events.is_empty());
        assert_eq!(parser.current().unwrap().state, AgentState::Idle);

        // Same with ST-terminated embedded sequence, followed by a valid sequence.
        let mut st_stream = Vec::from(&b"\x1b]7501;state=working:"[..]);
        st_stream.extend(std::iter::repeat_n(b'x', 1004));
        st_stream.extend_from_slice(b"\x1b]7501;state=done\x1b\\");
        st_stream.extend_from_slice(b"\x1b]7501;state=working\x07");
        let events = parser.process_with_events(&st_stream, t0 + Duration::from_secs(2));
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].state, AgentState::Working);
    }
}
