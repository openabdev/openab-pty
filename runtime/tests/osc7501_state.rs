//! OSC 7501 state sensing, human presence, fixture property tests, and
//! owner-only/adversary integration tests (issue #99).

use futures_util::{SinkExt, StreamExt};
use openab_pty::admin_auth::AdminAuthenticator;
use openab_pty::audit::AuditLogger;
use openab_pty::config::{self, DEFAULT_HUMAN_PRESENCE_WINDOW_SECS};
use openab_pty::killdomain::{KillDomain, TrackingLimits};
use openab_pty::osc7501::{AgentState, BlockedKind, Osc7501Parser, ReportedState};
use openab_pty::server::{self, AppState, ServerConfig};
use openab_pty::session::{PortablePtySpawner, SessionManager, SessionPolicy};
use openab_pty::token::TokenStore;
use openab_pty::SessionName;
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite;

const IO_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Deserialize)]
struct Manifest {
    fixtures: Vec<FixtureEntry>,
}

#[derive(Deserialize)]
struct FixtureEntry {
    path: String,
    cli_name: String,
    cli_version: String,
    gaps: u64,
    raw_bytes: usize,
    final_state: String,
    final_kind: Option<String>,
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/osc7501")
}

fn load_manifest() -> Manifest {
    let raw = std::fs::read_to_string(fixtures_dir().join("manifest.json"))
        .expect("osc7501 manifest.json must exist");
    serde_json::from_str(&raw).expect("osc7501 manifest.json must parse")
}

fn parse_expected_state(s: &str) -> AgentState {
    match s {
        "unknown" => AgentState::Unknown,
        "idle" => AgentState::Idle,
        "working" => AgentState::Working,
        "done" => AgentState::Done,
        "blocked" => AgentState::Blocked,
        "error" => AgentState::Error,
        "other" => AgentState::Other,
        other => panic!("unexpected state in manifest: {other}"),
    }
}

fn parse_expected_kind(s: Option<&str>) -> Option<BlockedKind> {
    match s {
        None => None,
        Some("permission") => Some(BlockedKind::Permission),
        Some("question") => Some(BlockedKind::Question),
        Some("auth") => Some(BlockedKind::Auth),
        Some("other") => Some(BlockedKind::Other),
        Some(other) => panic!("unexpected kind in manifest: {other}"),
    }
}

fn event_signature(events: &[ReportedState]) -> Vec<(AgentState, Option<BlockedKind>)> {
    events.iter().map(|e| (e.state, e.kind)).collect()
}

/// Extract every `\x1b]7501;...` sequence (terminated by BEL or ST) from a raw
/// recording.
fn extract_osc7501_sequences(raw: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let needle = b"\x1b]7501;";
    let mut i = 0;
    while i + needle.len() <= raw.len() {
        if &raw[i..i + needle.len()] == needle {
            let mut j = i + needle.len();
            while j < raw.len() {
                if raw[j] == 0x07 {
                    out.push(raw[i..=j].to_vec());
                    j += 1;
                    break;
                }
                if raw[j] == 0x1b && j + 1 < raw.len() && raw[j + 1] == b'\\' {
                    out.push(raw[i..=j + 1].to_vec());
                    j += 2;
                    break;
                }
                j += 1;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }
}

#[test]
fn fixtures_have_cli_metadata_and_expected_final_states() {
    let manifest = load_manifest();
    assert!(!manifest.fixtures.is_empty());
    let now = Instant::now();
    for entry in &manifest.fixtures {
        assert!(!entry.cli_name.is_empty());
        assert!(!entry.cli_version.is_empty());
        assert_eq!(entry.gaps, 0, "fixture {} must have gaps=0", entry.path);
        let raw = std::fs::read(fixtures_dir().join(&entry.path))
            .unwrap_or_else(|e| panic!("missing fixture {}: {e}", entry.path));
        assert!(!raw.is_empty(), "empty fixture {}", entry.path);
        assert_eq!(
            raw.len(),
            entry.raw_bytes,
            "fixture {} byte count mismatch",
            entry.path
        );
        let mut parser = Osc7501Parser::new();
        let events = parser.process_with_events(&raw, now);
        assert!(
            !events.is_empty(),
            "expected OSC 7501 reports in {}",
            entry.path
        );
        let last = events.last().unwrap();
        assert_eq!(
            last.state,
            parse_expected_state(&entry.final_state),
            "fixture {}",
            entry.path
        );
        assert_eq!(
            last.kind,
            parse_expected_kind(entry.final_kind.as_deref()),
            "fixture {}",
            entry.path
        );
    }
}

#[test]
fn byte_boundary_property_over_recorded_fixtures() {
    let manifest = load_manifest();
    let now = Instant::now();
    let mut rng = Lcg(0x7501_cafe_babe_0001);

    for entry in &manifest.fixtures {
        let raw = std::fs::read(fixtures_dir().join(&entry.path)).unwrap();
        let mut whole_parser = Osc7501Parser::new();
        let expected = event_signature(&whole_parser.process_with_events(&raw, now));

        // 1. 1-byte-at-a-time streaming over the entire recorded stream.
        let mut byte_parser = Osc7501Parser::new();
        let mut byte_events = Vec::new();
        for b in &raw {
            byte_events.extend(byte_parser.process_with_events(std::slice::from_ref(b), now));
        }
        assert_eq!(
            event_signature(&byte_events),
            expected,
            "1-byte split mismatch on {}",
            entry.path
        );

        // 2. Prime-sized chunks over the entire recorded stream.
        for chunk_len in [7usize, 61, 509] {
            let mut p = Osc7501Parser::new();
            let mut ev = Vec::new();
            for chunk in raw.chunks(chunk_len) {
                ev.extend(p.process_with_events(chunk, now));
            }
            assert_eq!(
                event_signature(&ev),
                expected,
                "chunk({chunk_len}) mismatch on {}",
                entry.path
            );
        }

        // 3. Randomized multi-way splits over the entire recorded stream.
        for trial in 0..25 {
            let mut p = Osc7501Parser::new();
            let mut ev = Vec::new();
            let mut pos = 0;
            while pos < raw.len() {
                let step = ((rng.next() % 1024) as usize).max(1);
                let end = (pos + step).min(raw.len());
                ev.extend(p.process_with_events(&raw[pos..end], now));
                pos = end;
            }
            assert_eq!(
                event_signature(&ev),
                expected,
                "random multi-way split trial {trial} mismatch on {}",
                entry.path
            );
        }

        // 4. Exhaustive every-single-split-point on every extracted OSC 7501 sequence.
        let seqs = extract_osc7501_sequences(&raw);
        assert!(!seqs.is_empty(), "no OSC 7501 sequences in {}", entry.path);
        for seq in seqs {
            let mut ref_p = Osc7501Parser::new();
            let seq_expected = event_signature(&ref_p.process_with_events(&seq, now));
            for split in 0..=seq.len() {
                let mut p = Osc7501Parser::new();
                let mut ev = p.process_with_events(&seq[..split], now);
                ev.extend(p.process_with_events(&seq[split..], now));
                assert_eq!(
                    event_signature(&ev),
                    seq_expected,
                    "split={split} mismatch in seq from {}",
                    entry.path
                );
            }
        }
    }
}

#[test]
fn truncation_property_over_recorded_fixtures() {
    let manifest = load_manifest();
    let now = Instant::now();
    let follow_ups: [&[u8]; 4] = [
        b"\x1b[0mplain text\r\n",
        b"\x1b]0;window title\x07",
        b"\x18\x1a",
        b"\x1b]7501;state=error\x07",
    ];

    for entry in &manifest.fixtures {
        let raw = std::fs::read(fixtures_dir().join(&entry.path)).unwrap();
        let seqs = extract_osc7501_sequences(&raw);
        for seq in seqs {
            // Every strict prefix produces no state change and no panic.
            for cut in 0..seq.len() {
                let mut p = Osc7501Parser::new();
                let ev = p.process_with_events(&seq[..cut], now);
                assert!(
                    ev.is_empty(),
                    "prefix cut={cut} in {} unexpectedly emitted {:?}",
                    entry.path,
                    ev
                );
                assert_eq!(p.snapshot_at(now).state, AgentState::Unknown);

                // Every cut followed by unrelated bytes or a fresh 7501 sequence
                // never guesses the truncated sequence, and parses subsequent
                // valid sequences normally.
                for follow in follow_ups {
                    let mut p2 = Osc7501Parser::new();
                    let mut combined = seq[..cut].to_vec();
                    combined.extend_from_slice(follow);
                    let ev2 = p2.process_with_events(&combined, now);
                    if follow == b"\x1b]7501;state=error\x07" && cut > 0 {
                        assert_eq!(
                            event_signature(&ev2),
                            vec![(AgentState::Error, None)],
                            "cut={cut} followed by valid 7501 in {}",
                            entry.path
                        );
                    } else if cut > 0 {
                        assert!(
                            ev2.is_empty(),
                            "cut={cut} + follow={follow:?} emitted {:?}",
                            ev2
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn human_presence_window_is_configurable_and_defaults_to_300s() {
    let generated = AdminAuthenticator::generate();
    let default_toml = format!(
        "[pty]\nadmin_credential_hash = \"{}\"\n",
        generated.verifier
    );
    let default_cfg = config::validate_projection(&default_toml).unwrap();
    assert_eq!(
        default_cfg.human_presence_window,
        Duration::from_secs(DEFAULT_HUMAN_PRESENCE_WINDOW_SECS)
    );
    assert_eq!(default_cfg.human_presence_window, Duration::from_secs(300));

    let custom_toml = format!(
        "[pty]\nadmin_credential_hash = \"{}\"\nhuman_presence_window = \"45s\"\n",
        generated.verifier
    );
    let custom_cfg = config::validate_projection(&custom_toml).unwrap();
    assert_eq!(custom_cfg.human_presence_window, Duration::from_secs(45));
}

// ---------------------------------------------------------------------------
// Live listener + PTY + Adversary tests (run with `-- --ignored --test-threads=1`)
// ---------------------------------------------------------------------------

struct LiveHarness {
    addr: SocketAddr,
    tools_addr: SocketAddr,
    admin_credential: String,
    manager: Arc<SessionManager>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    stop_tools: Option<tokio::sync::oneshot::Sender<()>>,
    served: Option<tokio::task::JoinHandle<()>>,
    tools_served: Option<tokio::task::JoinHandle<()>>,
}

impl LiveHarness {
    async fn start(scrollback_replay: bool, presence_window_secs: u64) -> Self {
        let audit = AuditLogger::default();
        let generated = AdminAuthenticator::generate();
        let admin_credential =
            String::from_utf8(generated.plaintext.as_bytes().to_vec()).expect("hex credential");
        let toml = format!(
            r#"[pty]
enabled = true
listen = "127.0.0.1:0"
tls_terminated_upstream = true
command = "/bin/sh"
max_sessions = 4
absolute_session_ttl = "12h"
scrollback_kib = 1024
scrollback_replay = {scrollback_replay}
filter_terminal_responses = true
tools_listen = "127.0.0.1:0"
human_presence_window = "{presence_window_secs}s"
admin_credential_hash = "{}"
"#,
            generated.verifier
        );
        let parsed = config::validate_projection(&toml).expect("valid projection");
        let spawner = Arc::new(PortablePtySpawner);
        let kill = Arc::new(KillDomain::new(TrackingLimits::default(), audit.clone()));
        let tokens = TokenStore::new(Duration::from_secs(600), audit.clone());
        let verifier = tokens.attach_verifier();
        let admin = AdminAuthenticator::with_limits(
            &generated.verifier,
            4,
            Duration::from_millis(1),
            audit.clone(),
        )
        .expect("admin authenticator");
        let admin_session_ttl = parsed.admin_session_ttl;
        let policy = SessionPolicy::from_config(&parsed);
        let manager = SessionManager::new(parsed, policy, tokens, audit.clone(), kill, spawner)
            .expect("session manager");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tools_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tools_addr = tools_listener.local_addr().unwrap();

        let state = AppState::new(
            manager.clone(),
            verifier,
            admin,
            audit,
            ServerConfig {
                listen: addr.to_string(),
                tls_terminated_upstream: true,
                drain_grace: Duration::ZERO,
                tick_interval: Duration::from_secs(1),
                tools_attach_ttl: Duration::from_secs(60),
                tools_attach_ttl_ceiling: openab_pty::tools::DEFAULT_TOOLS_ATTACH_MAX_TTL,
                tools_ping_interval: openab_pty::tools::PING_INTERVAL,
                admin_session_ttl,
                ..Default::default()
            },
        );
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let (stop_tools, stopped_tools) = tokio::sync::oneshot::channel::<()>();
        let state_tools = state.clone();
        let served = tokio::spawn(async move {
            let _ = server::serve(state, listener, async move {
                let _ = stopped.await;
            })
            .await;
        });
        let tools_served = tokio::spawn(async move {
            let _ = axum::serve(tools_listener, server::tools_router(state_tools))
                .with_graceful_shutdown(async move {
                    let _ = stopped_tools.await;
                })
                .await;
        });
        Self {
            addr,
            tools_addr,
            admin_credential,
            manager,
            stop: Some(stop),
            stop_tools: Some(stop_tools),
            served: Some(served),
            tools_served: Some(tools_served),
        }
    }

    async fn http(
        addr: SocketAddr,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let auth = bearer
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let body_bytes = body.unwrap_or("");
        let content_headers = if body.is_some() {
            format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body_bytes.len()
            )
        } else {
            String::new()
        };
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}{content_headers}Connection: close\r\n\r\n{body_bytes}"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(IO_TIMEOUT, stream.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let text = String::from_utf8_lossy(&resp).to_string();
        let (head, rest) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        (status, rest.to_string())
    }

    async fn admin(&self, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
        Self::http(self.addr, method, path, Some(&self.admin_credential), body).await
    }

    async fn create_session(&self, name: &str) -> String {
        let body = format!(r#"{{"name":"{name}","rows":24,"cols":80}}"#);
        let (status, resp) = self.admin("POST", "/admin/sessions", Some(&body)).await;
        assert_eq!(status, 200, "create_session failed: {resp}");
        let v: serde_json::Value = serde_json::from_str(&resp).unwrap();
        v["token"].as_str().unwrap().to_string()
    }

    async fn attach_ws(
        &self,
        session: &str,
        token: &str,
        query: &str,
    ) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>
    {
        let url = format!("ws://{}/pty/{session}{query}", self.addr);
        let req = tungstenite::http::Request::builder()
            .uri(url)
            .header("Authorization", format!("Bearer {token}"))
            .header("Host", self.addr.to_string())
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header(
                "Sec-WebSocket-Key",
                tungstenite::handshake::client::generate_key(),
            )
            .body(())
            .unwrap();
        let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
        ws
    }

    async fn shutdown(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(served) = self.served.take() {
            let _ = tokio::time::timeout(IO_TIMEOUT, served).await;
        }
        if let Some(stop_tools) = self.stop_tools.take() {
            let _ = stop_tools.send(());
        }
        if let Some(tools) = self.tools_served.take() {
            let _ = tokio::time::timeout(IO_TIMEOUT, tools).await;
        }
        let _ = self.manager.shutdown().await;
    }
}

#[tokio::test]
#[ignore]
async fn e2e_output_passthrough_replay_and_restart_in_place() {
    let h = LiveHarness::start(true, 300).await;
    let tok1 = h.create_session("tap").await;

    let (st, body) = h.admin("GET", "/admin/sessions/tap/state", None).await;
    assert_eq!(st, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["state"], "unknown");
    assert!(v.get("kind").is_none(), "kind must be omitted when None");
    assert!(v["state_age_ms"].is_null());

    // Contract check for GET /admin/sessions list entry (§3).
    let (st_list, list_body) = h.admin("GET", "/admin/sessions", None).await;
    assert_eq!(st_list, 200);
    let list_json: serde_json::Value = serde_json::from_str(&list_body).unwrap();
    let entry = list_json["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "tap")
        .expect("tap session in list");
    assert_eq!(entry["agent_state"]["state"], "unknown");
    assert!(entry["agent_state"].get("kind").is_none());
    assert!(entry["agent_state"]["state_age_ms"].is_null());
    assert_eq!(entry["human_presence"]["present"], false);
    assert!(entry["human_presence"]["last_input_age_ms"].is_null());
    assert_eq!(entry["human_presence"]["window_secs"], 300);

    let mut ws1 = h.attach_ws("tap", &tok1, "").await;
    ws1.send(tungstenite::Message::Binary(
        b"printf '\\033]7501;?\\007\\033]7501;state=working:app=kiro-cli\\007PASSTHROUGH_%s\\n' OK\n"
            .to_vec()
            .into(),
    ))
    .await
    .unwrap();

    let mut received = Vec::new();
    let deadline = tokio::time::Instant::now() + IO_TIMEOUT;
    loop {
        let msg = tokio::time::timeout_at(deadline, ws1.next())
            .await
            .expect("timed out waiting for output")
            .unwrap()
            .unwrap();
        if let tungstenite::Message::Binary(b) = msg {
            received.extend_from_slice(&b);
            if received.windows(14).any(|w| w == b"PASSTHROUGH_OK") {
                break;
            }
        }
    }
    assert!(
        received
            .windows(b"\x1b]7501;state=working:app=kiro-cli\x07".len())
            .any(|w| w == b"\x1b]7501;state=working:app=kiro-cli\x07"),
        "attach client must receive OSC 7501 bytes untouched"
    );
    assert!(
        received
            .windows(b"\x1b]7501;?\x07".len())
            .any(|w| w == b"\x1b]7501;?\x07"),
        "capability query 7501;? must pass through untouched"
    );

    let (st, body) = h.admin("GET", "/admin/sessions/tap/state", None).await;
    assert_eq!(st, 200);
    let v1: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v1["state"], "working");
    let age1 = v1["state_age_ms"].as_u64().unwrap();

    tokio::time::sleep(Duration::from_millis(60)).await;
    drop(ws1);
    let (st, renew_body) = h.admin("POST", "/admin/sessions/tap/renew", None).await;
    assert_eq!(st, 200);
    let tok2 = serde_json::from_str::<serde_json::Value>(&renew_body).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let mut ws2 = h.attach_ws("tap", &tok2, "?since=0").await;
    let mut replayed = Vec::new();
    let deadline2 = tokio::time::Instant::now() + IO_TIMEOUT;
    loop {
        let msg = tokio::time::timeout_at(deadline2, ws2.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let tungstenite::Message::Binary(b) = msg {
            replayed.extend_from_slice(&b);
            if replayed.windows(14).any(|w| w == b"PASSTHROUGH_OK") {
                break;
            }
        }
    }
    drop(ws2);

    let (st, body2) = h.admin("GET", "/admin/sessions/tap/state", None).await;
    assert_eq!(st, 200);
    let v2: serde_json::Value = serde_json::from_str(&body2).unwrap();
    assert_eq!(v2["state"], "working");
    assert!(
        v2["state_age_ms"].as_u64().unwrap() >= age1 + 50,
        "replay must not reset state timestamp: age1={age1}, v2={v2}"
    );

    let (st, _) = h.admin("POST", "/admin/sessions/tap/restart", None).await;
    assert_eq!(st, 200);
    let (st, body3) = h.admin("GET", "/admin/sessions/tap/state", None).await;
    assert_eq!(st, 200);
    let v3: serde_json::Value = serde_json::from_str(&body3).unwrap();
    assert_eq!(v3["state"], "unknown");
    assert!(v3["state_age_ms"].is_null());
    assert_eq!(v3["human_presence"]["present"], false);
    assert!(v3["human_presence"]["last_input_age_ms"].is_null());

    h.shutdown().await;
}

#[tokio::test]
#[ignore]
async fn e2e_human_presence_ignores_pongs_and_filtered_cap_replies_tracks_keystrokes_and_window() {
    let h = LiveHarness::start(false, 1).await;
    let tok = h.create_session("pres").await;
    let mut ws = h.attach_ws("pres", &tok, "").await;

    let (_, body) = h.admin("GET", "/admin/sessions/pres/state", None).await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["human_presence"]["present"], false);
    assert!(v["human_presence"]["last_input_age_ms"].is_null());
    assert_eq!(v["human_presence"]["window_secs"], 1);

    ws.send(tungstenite::Message::Pong(vec![1, 2, 3].into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (_, body) = h.admin("GET", "/admin/sessions/pres/state", None).await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["human_presence"]["present"], false);
    assert!(v["human_presence"]["last_input_age_ms"].is_null());

    ws.send(tungstenite::Message::Binary(b"\x1b[?1;2c".to_vec().into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (_, body) = h.admin("GET", "/admin/sessions/pres/state", None).await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["human_presence"]["present"], false);
    assert!(v["human_presence"]["last_input_age_ms"].is_null());

    ws.send(tungstenite::Message::Binary(b"echo ok\n".to_vec().into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (_, body) = h.admin("GET", "/admin/sessions/pres/state", None).await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["human_presence"]["present"], true);
    assert!(v["human_presence"]["last_input_age_ms"].as_u64().is_some());

    let name = SessionName::parse("pres").unwrap();
    let future = Instant::now() + Duration::from_secs(5);
    let report = h.manager.session_state_at(&name, future).unwrap();
    assert!(!report.human_presence.present);
    assert!(report.human_presence.last_input_age_ms.unwrap() >= 5_000);

    drop(ws);
    h.shutdown().await;
}

#[tokio::test]
#[ignore]
async fn adversary_state_requires_owner_credential_and_is_unreachable_from_shell_or_tools_loopback()
{
    let h = LiveHarness::start(false, 300).await;
    let attach_tok = h.create_session("adv").await;

    let (st, _) = LiveHarness::http(h.addr, "GET", "/admin/sessions/adv/state", None, None).await;
    assert_eq!(st, 401);
    // LiveHarness arms a 1ms/2ms/4ms per-source backoff on each 401; wait it out
    // so fast loopback probes exercise auth rejection rather than 429 throttling.
    tokio::time::sleep(Duration::from_millis(15)).await;
    let (st, _) = LiveHarness::http(
        h.addr,
        "GET",
        "/admin/sessions/adv/state",
        Some("wrong-cred"),
        None,
    )
    .await;
    assert_eq!(st, 401);
    tokio::time::sleep(Duration::from_millis(15)).await;
    let (st, _) = LiveHarness::http(
        h.addr,
        "GET",
        "/admin/sessions/adv/state",
        Some(&attach_tok),
        None,
    )
    .await;
    assert_eq!(st, 401);
    tokio::time::sleep(Duration::from_millis(15)).await;

    let (st, _) = h
        .admin("POST", "/admin/sessions/adv/state", Some("{}"))
        .await;
    assert_eq!(st, 405);
    let (st, _) = h.admin("DELETE", "/admin/sessions/adv/state", None).await;
    assert_eq!(st, 405);

    let (st, _) =
        LiveHarness::http(h.tools_addr, "GET", "/admin/sessions/adv/state", None, None).await;
    assert_eq!(st, 404);
    let (st, _) = LiveHarness::http(h.tools_addr, "GET", "/state", None, None).await;
    assert_eq!(st, 404);

    let mut ws = h.attach_ws("adv", &attach_tok, "").await;
    let probe_cmd = format!(
        "python3 -c 'import urllib.request, urllib.error\nfor u in [\"http://{}/admin/sessions/adv/state\", \"http://{}/admin/sessions/adv/state\"]:\n try:\n  urllib.request.urlopen(u)\n  print(\"UNEXPECTED_\" + \"OK\")\n except urllib.error.HTTPError as e:\n  print(\"PROBE_\" + \"STATUS\", e.code)\nprint(\"PROBE_\" + \"DONE\")'\n",
        h.addr, h.tools_addr
    );
    ws.send(tungstenite::Message::Binary(probe_cmd.into_bytes().into()))
        .await
        .unwrap();

    let mut out = String::new();
    let deadline = tokio::time::Instant::now() + IO_TIMEOUT;
    loop {
        let msg = tokio::time::timeout_at(deadline, ws.next())
            .await
            .expect("timed out waiting for shell probe")
            .unwrap()
            .unwrap();
        if let tungstenite::Message::Binary(b) = msg {
            out.push_str(&String::from_utf8_lossy(&b));
            if out.contains("PROBE_DONE") {
                break;
            }
        }
    }
    assert!(!out.contains("UNEXPECTED_OK"), "shell leaked state: {out}");
    assert!(
        out.contains("PROBE_STATUS 401"),
        "expected 401 from admin listener: {out}"
    );
    assert!(
        out.contains("PROBE_STATUS 404"),
        "expected 404 from tools listener: {out}"
    );

    drop(ws);
    h.shutdown().await;
}
