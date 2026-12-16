//! End-to-end tests for dry-run floor arbitration, write-ahead audit,
//! OSC 7501 state sensing, draft rule, and automation credential isolation.

use futures_util::{SinkExt, StreamExt};
use openab_pty::admin_auth::AdminAuthenticator;
use openab_pty::audit::{
    AuditError, AuditEvent, AuditKind, AuditLogger, AuditSink, WriterAuditSink,
};
use openab_pty::config;
use openab_pty::floor::FloorRefusalReason;
use openab_pty::killdomain::{KillDomain, SessionKillDomain, TrackingLimits};
use openab_pty::server::{self, AppState, ServerConfig};
use openab_pty::session::{
    PtyControl, PtySpawner, SessionManager, SessionPolicy, SpawnRequest, SpawnedPty, WindowSize,
};
use openab_pty::token::TokenStore;
use openab_pty::Error;
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc as std_mpsc, Arc};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite;

// ---------------------------------------------------------------------------
// Recording Audit Sink & Fake PTY Spawner
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct TestAuditSink {
    events: Mutex<Vec<(Instant, AuditEvent)>>,
    fail_all: AtomicBool,
    fail_on_decision: AtomicBool,
}

impl TestAuditSink {
    fn clear(&self) {
        self.events.lock().clear();
    }

    fn floor_events(&self) -> Vec<(Instant, AuditEvent)> {
        self.events
            .lock()
            .iter()
            .filter(|(_, e)| {
                matches!(
                    e.kind,
                    AuditKind::FloorRequested | AuditKind::FloorGranted | AuditKind::FloorRefused
                )
            })
            .cloned()
            .collect()
    }
}

impl AuditSink for TestAuditSink {
    fn write(&self, event: &AuditEvent) -> Result<(), AuditError> {
        if self.fail_all.load(Ordering::SeqCst) {
            return Err(AuditError("forced audit sink failure".into()));
        }
        if self.fail_on_decision.load(Ordering::SeqCst)
            && matches!(
                event.kind,
                AuditKind::FloorGranted | AuditKind::FloorRefused
            )
        {
            return Err(AuditError("forced decision audit failure".into()));
        }
        self.events.lock().push((Instant::now(), event.clone()));
        Ok(())
    }
}

#[derive(Debug)]
struct FakePtyHandle {
    written: Mutex<Vec<u8>>,
    foreground_pgid: Mutex<Result<Option<i32>, String>>,
    exit_status: Mutex<Option<i32>>,
    output_tx: std_mpsc::Sender<Vec<u8>>,
}

impl FakePtyHandle {
    fn simulate_exit(&self, code: i32) {
        *self.exit_status.lock() = Some(code);
        let _ = self.output_tx.send(Vec::new());
    }
}

struct FakeControl(Arc<FakePtyHandle>);

impl PtyControl for FakeControl {
    fn resize(&self, _size: WindowSize) -> Result<(), Error> {
        Ok(())
    }
    fn try_wait(&self) -> Result<Option<i32>, Error> {
        Ok(*self.0.exit_status.lock())
    }
    fn foreground_pgid(&self) -> Result<Option<i32>, Error> {
        match &*self.0.foreground_pgid.lock() {
            Ok(pgid) => Ok(*pgid),
            Err(msg) => Err(Error::Other(msg.clone())),
        }
    }
}

struct ChannelReader(std_mpsc::Receiver<Vec<u8>>, Vec<u8>);

impl Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.1.is_empty() {
            match self.0.recv() {
                Ok(bytes) if bytes.is_empty() => return Ok(0),
                Ok(bytes) => self.1 = bytes,
                Err(_) => return Ok(0),
            }
        }
        let n = out.len().min(self.1.len());
        out[..n].copy_from_slice(&self.1[..n]);
        self.1.drain(..n);
        Ok(n)
    }
}

struct RecordingWriter(Arc<FakePtyHandle>);

impl Write for RecordingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.written.lock().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

type SpawnedRecord = (String, Vec<(String, String)>, Arc<FakePtyHandle>);

struct FakeSpawner {
    handles: Mutex<Vec<SpawnedRecord>>,
}

impl FakeSpawner {
    fn new() -> Self {
        Self {
            handles: Mutex::new(Vec::new()),
        }
    }

    fn handle_for(&self, session: &str) -> Arc<FakePtyHandle> {
        self.handles
            .lock()
            .iter()
            .rev()
            .find(|(name, _, _)| name == session)
            .map(|(_, _, h)| Arc::clone(h))
            .expect("fake pty handle")
    }

    fn env_for(&self, session: &str) -> Vec<(String, String)> {
        self.handles
            .lock()
            .iter()
            .rev()
            .find(|(name, _, _)| name == session)
            .map(|(_, env, _)| env.clone())
            .expect("fake pty env")
    }
}

impl PtySpawner for FakeSpawner {
    fn spawn(
        &self,
        request: SpawnRequest,
        _containment: &mut SessionKillDomain,
    ) -> Result<SpawnedPty, Error> {
        let (tx, rx) = std_mpsc::channel();
        let pid = 4242;
        let handle = Arc::new(FakePtyHandle {
            written: Mutex::new(Vec::new()),
            foreground_pgid: Mutex::new(Ok(Some(pid))),
            exit_status: Mutex::new(None),
            output_tx: tx,
        });
        self.handles.lock().push((
            request.session.as_str().to_owned(),
            request.env,
            Arc::clone(&handle),
        ));
        Ok(SpawnedPty {
            pid: Some(pid),
            reader: Box::new(ChannelReader(rx, Vec::new())),
            writer: Box::new(RecordingWriter(Arc::clone(&handle))),
            control: Arc::new(FakeControl(handle)),
        })
    }
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

struct FloorHarness {
    addr: SocketAddr,
    admin_credential: String,
    sink: Arc<TestAuditSink>,
    spawner: Arc<FakeSpawner>,
    manager: Arc<SessionManager>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    served: Option<tokio::task::JoinHandle<()>>,
}

impl FloorHarness {
    async fn start(presence_window: Duration) -> Self {
        Self::start_with_ttls(presence_window, Duration::from_secs(900)).await
    }

    async fn start_with_ttls(presence_window: Duration, automation_token_ttl: Duration) -> Self {
        let sink = Arc::new(TestAuditSink::default());
        let audit = AuditLogger::with_sink(sink.clone());
        let generated = AdminAuthenticator::generate();
        let admin_credential = String::from_utf8(generated.plaintext.as_bytes().to_vec()).unwrap();

        let toml_cfg = format!(
            "[pty]\nenabled = true\nlisten = \"127.0.0.1:0\"\ncommand = \"/bin/sh\"\nadmin_credential_hash = \"{}\"\nhuman_presence_window = \"300s\"\nfloor_grant_ttl = \"30s\"\n",
            generated.verifier
        );
        let parsed = config::validate_projection(&toml_cfg).unwrap();
        let policy = SessionPolicy::from_config(&parsed);
        let spawner = Arc::new(FakeSpawner::new());
        let kill = Arc::new(KillDomain::new(TrackingLimits::default(), audit.clone()));
        let tokens = TokenStore::new(Duration::from_secs(600), audit.clone());
        let verifier = tokens.attach_verifier();
        let admin = AdminAuthenticator::with_limits(
            &generated.verifier,
            4,
            Duration::from_millis(1),
            audit.clone(),
        )
        .unwrap();
        let manager = SessionManager::new(
            parsed.clone(),
            policy,
            tokens,
            audit.clone(),
            kill,
            spawner.clone(),
        )
        .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_cfg = ServerConfig {
            human_presence_window: presence_window,
            floor_grant_ttl: Duration::from_secs(30),
            automation_token_ttl,
            ..ServerConfig::default()
        };
        let state = AppState::new(manager.clone(), verifier, admin, audit, server_cfg);
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let served = tokio::spawn(async move {
            let _ = server::serve_with_tools(state, listener, None, async move {
                let _ = stop_rx.await;
            })
            .await;
        });
        Self {
            addr,
            admin_credential,
            sink,
            spawner,
            manager,
            stop: Some(stop_tx),
            served: Some(served),
        }
    }

    async fn http(
        &self,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(self.addr).await.unwrap();
        let body_bytes = body.unwrap_or("");
        let mut req =
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
        if let Some(tok) = bearer {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        if body.is_some() {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body_bytes.len()
            ));
        }
        req.push_str("\r\n");
        req.push_str(body_bytes);
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (status, body.to_owned())
    }

    async fn create_session(&self, name: &str) -> String {
        let body = format!(r#"{{"name":"{name}"}}"#);
        let (status, resp) = self
            .http(
                "POST",
                "/admin/sessions",
                Some(&self.admin_credential),
                Some(&body),
            )
            .await;
        assert_eq!(status, 200, "create session: {resp}");
        let v: Value = serde_json::from_str(&resp).unwrap();
        v["token"].as_str().unwrap().to_owned()
    }

    async fn mint_automation(&self, name: &str) -> String {
        let path = format!("/admin/sessions/{name}/automation-token");
        let (status, resp) = self
            .http("POST", &path, Some(&self.admin_credential), None)
            .await;
        assert_eq!(status, 200, "mint automation: {resp}");
        let v: Value = serde_json::from_str(&resp).unwrap();
        v["token"].as_str().unwrap().to_owned()
    }

    async fn floor(&self, session: &str, auto_token: &str, request_id: &str) -> (u16, Value) {
        let path = format!("/sessions/{session}/floor");
        let body = json!({
            "request_id": request_id,
            "text_sha256": "a".repeat(64),
            "text_len": 12
        })
        .to_string();
        let (status, resp) = self
            .http("POST", &path, Some(auto_token), Some(&body))
            .await;
        let v = serde_json::from_str(&resp).unwrap_or(Value::Null);
        (status, v)
    }

    async fn shutdown(mut self) {
        self.manager.shutdown().await;
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.served.take() {
            let _ = h.await;
        }
    }
}

async fn emit_osc_and_wait(handle: &Arc<FakePtyHandle>, seq: &[u8]) {
    handle.output_tx.send(seq.to_vec()).unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;
}

// ---------------------------------------------------------------------------
// Acceptance tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn floor_all_reason_codes_grant_and_zero_pty_bytes() {
    let h = FloorHarness::start(Duration::from_millis(80)).await;
    let attach_tok = h.create_session("s1").await;
    let auto_tok = h.mint_automation("s1").await;
    let pty = h.spawner.handle_for("s1");

    // 1. Initial state -> unknown_state
    let (st, v) = h.floor("s1", &auto_tok, "r-unknown").await;
    assert_eq!(st, 200);
    assert_eq!(v["decision"], "refused");
    assert_eq!(v["reason"], "unknown_state");
    assert_eq!(v["dry_run"], true);

    // 2. Blocked -> blocked
    emit_osc_and_wait(&pty, b"\x1b]7501;state=blocked:kind=permission\x07").await;
    let (_, v) = h.floor("s1", &auto_tok, "r-blocked").await;
    assert_eq!(v["reason"], "blocked");

    // 3. Working / Done -> not_idle
    emit_osc_and_wait(&pty, b"\x1b]7501;state=working\x07").await;
    let (_, v) = h.floor("s1", &auto_tok, "r-working").await;
    assert_eq!(v["reason"], "not_idle");

    emit_osc_and_wait(&pty, b"\x1b]7501;state=done\x07").await;
    let (_, v) = h.floor("s1", &auto_tok, "r-done").await;
    assert_eq!(v["reason"], "not_idle");

    // 4. Idle + foreground != agent -> foreground_not_agent
    emit_osc_and_wait(&pty, b"\x1b]7501;state=idle\x07").await;
    *pty.foreground_pgid.lock() = Ok(Some(99999));
    let (_, v) = h.floor("s1", &auto_tok, "r-fg-other").await;
    assert_eq!(v["reason"], "foreground_not_agent");

    // tcgetpgrp failure -> foreground_not_agent
    *pty.foreground_pgid.lock() = Err("ENOTTY".into());
    let (_, v) = h.floor("s1", &auto_tok, "r-fg-err").await;
    assert_eq!(v["reason"], "foreground_not_agent");

    // Restore foreground pgid + re-emit idle
    *pty.foreground_pgid.lock() = Ok(Some(4242));
    emit_osc_and_wait(&pty, b"\x1b]7501;state=idle\x07").await;

    // 5. All checks passing -> dry-run granted
    let (_, v) = h.floor("s1", &auto_tok, "r-grant-1").await;
    assert_eq!(v["decision"], "granted");
    assert_eq!(v["dry_run"], true);
    assert_eq!(v["expires_in_secs"], 30);

    // 6. Human present & draft pending via WebSocket attach
    let url = format!("ws://{}/pty/s1", h.addr);
    let mut req = tungstenite::client::IntoClientRequest::into_client_request(url).unwrap();
    req.headers_mut().insert(
        "Authorization",
        format!("Bearer {attach_tok}").parse().unwrap(),
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let _ = ws.next().await; // attach notice

    // Type without Enter -> within window gives human_present
    ws.send(tungstenite::Message::Binary(b"hello".to_vec().into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (_, v) = h.floor("s1", &auto_tok, "r-human").await;
    assert_eq!(v["reason"], "human_present");

    // Pause past presence window -> draft_pending
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (_, v) = h.floor("s1", &auto_tok, "r-draft-1").await;
    assert_eq!(v["reason"], "draft_pending");

    // Turn advance (working -> idle) does NOT clear draft
    emit_osc_and_wait(&pty, b"\x1b]7501;state=working\x07\x1b]7501;state=idle\x07").await;
    let (_, v) = h.floor("s1", &auto_tok, "r-draft-turn").await;
    assert_eq!(v["reason"], "draft_pending");

    // LF does NOT clear draft
    ws.send(tungstenite::Message::Binary(b"\n".to_vec().into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (_, v) = h.floor("s1", &auto_tok, "r-draft-lf").await;
    assert_eq!(v["reason"], "draft_pending");

    // Shift+Enter does NOT clear draft
    ws.send(tungstenite::Message::Binary(b"\x1b[13;2u".to_vec().into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (_, v) = h.floor("s1", &auto_tok, "r-draft-shift").await;
    assert_eq!(v["reason"], "draft_pending");

    // Text after last Enter in same chunk keeps draft set
    ws.send(tungstenite::Message::Binary(b"foo\rbar".to_vec().into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (_, v) = h.floor("s1", &auto_tok, "r-draft-after").await;
    assert_eq!(v["reason"], "draft_pending");

    // Enter (\r) clears draft -> granted once past presence window
    ws.send(tungstenite::Message::Binary(b"\r".to_vec().into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (_, v) = h.floor("s1", &auto_tok, "r-grant-2").await;
    assert_eq!(v["decision"], "granted");

    // Verify floor endpoint wrote ZERO bytes to PTY (only the operator's WebSocket bytes exist)
    let expected_pty_bytes = b"hello\n\x1b[13;2ufoo\rbar\r";
    assert_eq!(pty.written.lock().as_slice(), expected_pty_bytes);

    let _ = ws.close(None).await;
    h.shutdown().await;
}

#[tokio::test]
async fn write_ahead_audit_ordering_failure_and_idempotency() {
    let h = FloorHarness::start(Duration::from_millis(50)).await;
    let _attach_tok = h.create_session("s1").await;
    let auto_tok = h.mint_automation("s1").await;
    let pty = h.spawner.handle_for("s1");
    emit_osc_and_wait(&pty, b"\x1b]7501;state=idle\x07").await;

    // 1. Audit order: both floor_requested and floor_granted exist BEFORE reply returns
    h.sink.clear();
    let (st, v) = h.floor("s1", &auto_tok, "idem-1").await;
    let replied_at = Instant::now();
    assert_eq!(st, 200);
    assert_eq!(v["decision"], "granted");
    let events = h.sink.floor_events();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].1.kind, AuditKind::FloorRequested);
    assert_eq!(events[1].1.kind, AuditKind::FloorGranted);
    assert!(events[0].0 <= events[1].0);
    assert!(events[1].0 <= replied_at);

    // 2. Repeated request_id returns earlier decision and writes NO second pair
    let (_, v2) = h.floor("s1", &auto_tok, "idem-1").await;
    assert_eq!(v, v2);
    assert_eq!(h.sink.floor_events().len(), 2);

    // 3. Forced audit failure on floor_requested -> audit_unavailable (both grantable and refusable)
    h.sink.fail_all.store(true, Ordering::SeqCst);
    let (_, v) = h.floor("s1", &auto_tok, "fail-grant").await;
    assert_eq!(v["reason"], FloorRefusalReason::AuditUnavailable.as_str());
    emit_osc_and_wait(&pty, b"\x1b]7501;state=working\x07").await;
    let (_, v) = h.floor("s1", &auto_tok, "fail-refuse").await;
    assert_eq!(v["reason"], "audit_unavailable");

    // 4. Forced audit failure on decision record -> audit_unavailable
    h.sink.fail_all.store(false, Ordering::SeqCst);
    h.sink.fail_on_decision.store(true, Ordering::SeqCst);
    let (_, v) = h.floor("s1", &auto_tok, "fail-decision").await;
    assert_eq!(v["reason"], "audit_unavailable");

    // Zero bytes written to PTY across all floor calls
    assert!(pty.written.lock().is_empty());

    h.shutdown().await;
}

#[tokio::test]
async fn audit_failure_never_refuses_or_delays_operator_attach_or_typing() {
    let h = FloorHarness::start(Duration::from_secs(300)).await;
    let attach_tok = h.create_session("s1").await;
    let pty = h.spawner.handle_for("s1");

    // Force audit sink to fail
    h.sink.fail_all.store(true, Ordering::SeqCst);

    let url = format!("ws://{}/pty/s1", h.addr);
    let mut req = tungstenite::client::IntoClientRequest::into_client_request(url).unwrap();
    req.headers_mut().insert(
        "Authorization",
        format!("Bearer {attach_tok}").parse().unwrap(),
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let _ = ws.next().await;

    ws.send(tungstenite::Message::Binary(b"ls -la\r".to_vec().into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(pty.written.lock().as_slice(), b"ls -la\r");

    let _ = ws.close(None).await;
    h.shutdown().await;
}

#[tokio::test]
async fn adversary_automation_credential_isolation() {
    let h = FloorHarness::start(Duration::from_secs(300)).await;
    let attach_1 = h.create_session("s1").await;
    let _attach_2 = h.create_session("s2").await;
    let auto_1 = h.mint_automation("s1").await;

    // 1. Automation token is NOT in child env
    let env_1 = h.spawner.env_for("s1");
    assert!(
        !env_1.iter().any(|(_, v)| v.contains(&auto_1)),
        "automation token must never enter child env"
    );

    // 2. Automation token cannot attach as human on /pty/s1
    let url = format!("ws://{}/pty/s1", h.addr);
    let mut req = tungstenite::client::IntoClientRequest::into_client_request(url).unwrap();
    req.headers_mut()
        .insert("Authorization", format!("Bearer {auto_1}").parse().unwrap());
    let err = tokio_tungstenite::connect_async(req).await.unwrap_err();
    assert!(matches!(err, tungstenite::Error::Http(r) if r.status() == 401));

    // 3. Automation token cannot call admin endpoints
    let (st, _) = h.http("GET", "/admin/sessions", Some(&auto_1), None).await;
    assert_eq!(st, 401);

    // 4. Automation token for s1 cannot read s2 state or request s2 floor
    let (st, _) = h
        .http("GET", "/sessions/s2/state", Some(&auto_1), None)
        .await;
    assert_eq!(st, 401);
    let (st, _) = h.floor("s2", &auto_1, "cross-sess").await;
    assert_eq!(st, 401);

    // 5. Unauthenticated (in-session) request cannot read state or request floor
    let (st, _) = h.http("GET", "/sessions/s1/state", None, None).await;
    assert_eq!(st, 401);
    let (st, _) = h.http("POST", "/sessions/s1/floor", None, Some("{}")).await;
    assert_eq!(st, 401);

    // 6. Attach token and admin credential cannot call automation endpoints
    let (st, _) = h
        .http("GET", "/sessions/s1/state", Some(&attach_1), None)
        .await;
    assert_eq!(st, 401);
    let (st, _) = h
        .http("GET", "/sessions/s1/state", Some(&h.admin_credential), None)
        .await;
    assert_eq!(st, 401);

    // 7. Generation bump (renew) invalidates old automation token
    let (st, _) = h
        .http(
            "POST",
            "/admin/sessions/s1/renew",
            Some(&h.admin_credential),
            None,
        )
        .await;
    assert_eq!(st, 200);
    let (st, _) = h
        .http("GET", "/sessions/s1/state", Some(&auto_1), None)
        .await;
    assert_eq!(st, 401);

    h.shutdown().await;
}

#[tokio::test]
async fn osc7501_pinned_grammar_er3_vectors_and_recorded_fixtures() {
    let h = FloorHarness::start(Duration::from_secs(300)).await;
    let _attach = h.create_session("s1").await;
    let auto_tok = h.mint_automation("s1").await;
    let pty = h.spawner.handle_for("s1");

    // B11 ER-3 vectors: unknown keys, missing '=', duplicate non-state keys, CAN/SUB abort, oversized with embedded ESC]7501
    pty.output_tx
        .send(b"\x1b]7501;state=idle:note=hello world\x07".to_vec())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (st, body) = h
        .http("GET", "/sessions/s1/state", Some(&auto_tok), None)
        .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["state"],
        "idle"
    );

    pty.output_tx
        .send(b"\x1b]7501;state=working:broken-field\x07".to_vec())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (_, body) = h
        .http("GET", "/sessions/s1/state", Some(&auto_tok), None)
        .await;
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["state"],
        "working"
    );

    pty.output_tx
        .send(b"\x1b]7501;state=idle:note=first:note=second\x07".to_vec())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (_, body) = h
        .http("GET", "/sessions/s1/state", Some(&auto_tok), None)
        .await;
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["state"],
        "idle"
    );

    // CAN (0x18) and SUB (0x1a) abort mid-sequence -> state stays idle
    pty.output_tx
        .send(b"\x1b]7501;state=done\x18\x07".to_vec())
        .unwrap();
    pty.output_tx
        .send(b"\x1b]7501;state=error\x1a\x07".to_vec())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (_, body) = h
        .http("GET", "/sessions/s1/state", Some(&auto_tok), None)
        .await;
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["state"],
        "idle"
    );

    // Oversized body (>1017 bytes: 14 + 1004 = 1018) containing embedded ESC]7501;state=done\x07 ->
    // stays in IgnoreOsc until terminator; embedded sequence must NOT emit `done`.
    let mut oversized = Vec::from(&b"\x1b]7501;state=working:"[..]);
    oversized.extend(std::iter::repeat_n(b'x', 1004));
    oversized.extend_from_slice(b"\x1b]7501;state=done\x07");
    pty.output_tx.send(oversized).unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (_, body) = h
        .http("GET", "/sessions/s1/state", Some(&auto_tok), None)
        .await;
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["state"],
        "idle"
    );

    // Subsequent valid sequence parses cleanly after terminator.
    pty.output_tx
        .send(b"\x1b]7501;state=working\x07".to_vec())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (_, body) = h
        .http("GET", "/sessions/s1/state", Some(&auto_tok), None)
        .await;
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["state"],
        "working"
    );

    // Replay all 6 recorded #141 fixtures; opencode/03-permission-dialog.raw MUST reach blocked|permission
    let fixtures_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/osc7501");
    for (idx, (rel, expected_state, expected_kind)) in [
        ("kiro/01-startup.raw", "idle", None),
        ("kiro/02-turn.raw", "done", None),
        (
            "kiro/03-permission-dialog.raw",
            "blocked",
            Some("permission"),
        ),
        ("opencode/01-startup.raw", "idle", None),
        ("opencode/02-turn.raw", "idle", None),
        (
            "opencode/03-permission-dialog.raw",
            "blocked",
            Some("permission"),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let sess_name = format!("fix-{idx}");
        let _ = h.create_session(&sess_name).await;
        let tok = h.mint_automation(&sess_name).await;
        let h_pty = h.spawner.handle_for(&sess_name);
        let raw = std::fs::read(fixtures_dir.join(rel)).unwrap();
        h_pty.output_tx.send(raw).unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let (st, body) = h
            .http(
                "GET",
                &format!("/sessions/{sess_name}/state"),
                Some(&tok),
                None,
            )
            .await;
        assert_eq!(st, 200);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["state"], expected_state, "fixture {rel}");
        if let Some(k) = expected_kind {
            assert_eq!(v["kind"], k, "fixture {rel} kind");
            let (fst, fv) = h.floor(&sess_name, &tok, &format!("fix-{sess_name}")).await;
            assert_eq!(fst, 200);
            assert_eq!(fv["decision"], "refused");
            assert_eq!(fv["reason"], "blocked");
        }
        let (dst, _) = h
            .http(
                "DELETE",
                &format!("/admin/sessions/{sess_name}"),
                Some(&h.admin_credential),
                None,
            )
            .await;
        assert_eq!(dst, 200);
    }

    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_32_identical_floor_requests_deduplicate_atomically() {
    let h = FloorHarness::start(Duration::from_secs(300)).await;
    let _attach = h.create_session("s1").await;
    let auto_tok = h.mint_automation("s1").await;
    let pty = h.spawner.handle_for("s1");

    // 1. Granted case: 32 parallel identical requests
    pty.output_tx
        .send(b"\x1b]7501;state=idle\x07".to_vec())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    h.sink.clear();

    let mut handles = Vec::new();
    for _ in 0..32 {
        let addr = h.addr;
        let tok = auto_tok.clone();
        handles.push(tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let body = serde_json::to_string(&json!({
                "request_id": "conc-grant-1",
                "text_sha256": "a".repeat(64),
                "text_len": 5
            }))
            .unwrap();
            let req = format!(
                "POST /sessions/s1/floor HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            stream.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp).into_owned();
            let (_, rbody) = text.split_once("\r\n\r\n").unwrap();
            serde_json::from_str::<Value>(rbody).unwrap()
        }));
    }
    let mut results = Vec::new();
    for handle in handles {
        results.push(handle.await.unwrap());
    }
    for r in &results {
        assert_eq!(r, &results[0]);
        assert_eq!(r["decision"], "granted");
    }
    assert_eq!(
        h.sink.floor_events().len(),
        2,
        "must write exactly 1 requested + 1 granted"
    );
    assert!(pty.written.lock().is_empty(), "zero PTY bytes");

    // 2. Refused case: 32 parallel identical requests
    pty.output_tx
        .send(b"\x1b]7501;state=blocked:kind=permission\x07".to_vec())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    h.sink.clear();

    let mut handles = Vec::new();
    for _ in 0..32 {
        let addr = h.addr;
        let tok = auto_tok.clone();
        handles.push(tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let body = serde_json::to_string(&json!({
                "request_id": "conc-refuse-1",
                "text_sha256": "b".repeat(64),
                "text_len": 7
            }))
            .unwrap();
            let req = format!(
                "POST /sessions/s1/floor HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            stream.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp).into_owned();
            let (_, rbody) = text.split_once("\r\n\r\n").unwrap();
            serde_json::from_str::<Value>(rbody).unwrap()
        }));
    }
    let mut results = Vec::new();
    for handle in handles {
        results.push(handle.await.unwrap());
    }
    for r in &results {
        assert_eq!(r, &results[0]);
        assert_eq!(r["decision"], "refused");
        assert_eq!(r["reason"], "blocked");
    }
    assert_eq!(
        h.sink.floor_events().len(),
        2,
        "must write exactly 1 requested + 1 refused"
    );
    assert!(pty.written.lock().is_empty(), "zero PTY bytes");

    // 3. Same request_id with different text_sha256/text_len is NOT treated as duplicate
    pty.output_tx
        .send(b"\x1b]7501;state=idle\x07".to_vec())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    let body = serde_json::to_string(&json!({
        "request_id": "conc-refuse-1",
        "text_sha256": "c".repeat(64),
        "text_len": 9
    }))
    .unwrap();
    let (st, rbody) = h
        .http("POST", "/sessions/s1/floor", Some(&auto_tok), Some(&body))
        .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&rbody).unwrap()["decision"],
        "granted"
    );

    h.shutdown().await;
}

#[tokio::test]
async fn mint_revoke_delete_state_payload_unknown_fields_and_ttl_expiry() {
    let h = FloorHarness::start_with_ttls(Duration::from_secs(300), Duration::from_secs(1)).await;
    let _attach = h.create_session("s1").await;
    let pty = h.spawner.handle_for("s1");
    pty.output_tx
        .send(b"\x1b]7501;state=blocked:kind=permission\x07".to_vec())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    // F3: mint fails closed when audit fails -> 503, no plaintext, no token stored
    h.sink.fail_all.store(true, Ordering::SeqCst);
    let (st, _) = h
        .http(
            "POST",
            "/admin/sessions/s1/automation-token",
            Some(&h.admin_credential),
            None,
        )
        .await;
    assert_eq!(st, 503);

    // Mint succeeds when audit recovers
    h.sink.fail_all.store(false, Ordering::SeqCst);
    let (st, mint_body) = h
        .http(
            "POST",
            "/admin/sessions/s1/automation-token",
            Some(&h.admin_credential),
            None,
        )
        .await;
    assert_eq!(st, 200);
    let mv: Value = serde_json::from_str(&mint_body).unwrap();
    assert_eq!(mv["expires_in_secs"], 1);
    let tok = mv["token"].as_str().unwrap().to_owned();

    // F11b: GET /sessions/{session}/state 200 payload shape
    let (st, state_body) = h.http("GET", "/sessions/s1/state", Some(&tok), None).await;
    assert_eq!(st, 200);
    let sv: Value = serde_json::from_str(&state_body).unwrap();
    assert_eq!(sv["session"], "s1");
    assert_eq!(sv["generation"], 1);
    assert_eq!(sv["alive"], true);
    assert_eq!(sv["attached"], false);
    assert_eq!(sv["state"], "blocked");
    assert_eq!(sv["kind"], "permission");
    assert!(sv.get("agent_state_age_secs").is_some());
    assert_eq!(sv["human_present"], false);
    assert!(sv.get("last_human_input_age_secs").is_some());
    assert_eq!(sv["draft_pending"], false);
    assert_eq!(sv["foreground_is_agent"], true);

    // F7: FloorRequest rejects unknown fields (e.g. plaintext "text")
    let bad_body = serde_json::to_string(&json!({
        "request_id": "bad-extra-1",
        "text_sha256": "a".repeat(64),
        "text_len": 5,
        "text": "plaintext must be rejected"
    }))
    .unwrap();
    let (st, _) = h
        .http("POST", "/sessions/s1/floor", Some(&tok), Some(&bad_body))
        .await;
    assert_eq!(st, 400);

    // F3: revoke fails closed when audit fails -> 503, token still valid
    h.sink.fail_all.store(true, Ordering::SeqCst);
    let (st, _) = h
        .http(
            "DELETE",
            "/admin/sessions/s1/automation-token",
            Some(&h.admin_credential),
            None,
        )
        .await;
    assert_eq!(st, 503);
    let (st, _) = h.http("GET", "/sessions/s1/state", Some(&tok), None).await;
    assert_eq!(st, 200);

    // F11a: DELETE succeeds -> 204, subsequent GET /state & POST /floor return 401
    h.sink.fail_all.store(false, Ordering::SeqCst);
    let (st, _) = h
        .http(
            "DELETE",
            "/admin/sessions/s1/automation-token",
            Some(&h.admin_credential),
            None,
        )
        .await;
    assert_eq!(st, 204);
    let (st, _) = h.http("GET", "/sessions/s1/state", Some(&tok), None).await;
    assert_eq!(st, 401);
    let (st, _) = h.floor("s1", &tok, "after-del").await;
    assert_eq!(st, 401);

    // F11c: automation_token_ttl expiry (1s) -> 401 after expiry
    let tok2 = h.mint_automation("s1").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (st, _) = h.http("GET", "/sessions/s1/state", Some(&tok2), None).await;
    assert_eq!(st, 401);

    h.shutdown().await;
}

#[tokio::test]
async fn draft_tracker_resets_bracketed_paste_on_disconnect_and_takeover() {
    let h = FloorHarness::start(Duration::from_millis(30)).await;
    let attach_tok = h.create_session("s1").await;
    let auto_tok = h.mint_automation("s1").await;
    let pty = h.spawner.handle_for("s1");
    pty.output_tx
        .send(b"\x1b]7501;state=idle\x07".to_vec())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Human 1 attaches and enters bracketed paste without closing it, then disconnects
    let url = format!("ws://{}/pty/s1", h.addr);
    let mut req1 =
        tungstenite::client::IntoClientRequest::into_client_request(url.clone()).unwrap();
    req1.headers_mut().insert(
        "Authorization",
        format!("Bearer {attach_tok}").parse().unwrap(),
    );
    let (mut ws1, _) = tokio_tungstenite::connect_async(req1).await.unwrap();
    let _ = ws1.next().await;
    ws1.send(tungstenite::Message::Binary(
        b"\x1b[200~mid-paste".to_vec().into(),
    ))
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = ws1.close(None).await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Human 2 attaches and sends CR -> draft_pending must clear!
    let mut req2 =
        tungstenite::client::IntoClientRequest::into_client_request(url.clone()).unwrap();
    req2.headers_mut().insert(
        "Authorization",
        format!("Bearer {attach_tok}").parse().unwrap(),
    );
    let (mut ws2, _) = tokio_tungstenite::connect_async(req2).await.unwrap();
    let _ = ws2.next().await;
    ws2.send(tungstenite::Message::Binary(b"\r".to_vec().into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (_, body) = h
        .http("GET", "/sessions/s1/state", Some(&auto_tok), None)
        .await;
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["draft_pending"],
        false
    );

    // Human 2 starts bracketed paste, Human 3 takes over -> draft_pending resets and CR clears!
    ws2.send(tungstenite::Message::Binary(
        b"\x1b[200~takeover-paste".to_vec().into(),
    ))
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let mut req3 = tungstenite::client::IntoClientRequest::into_client_request(url).unwrap();
    req3.headers_mut().insert(
        "Authorization",
        format!("Bearer {attach_tok}").parse().unwrap(),
    );
    let (mut ws3, _) = tokio_tungstenite::connect_async(req3).await.unwrap();
    let _ = ws3.next().await;
    ws3.send(tungstenite::Message::Binary(b"\r".to_vec().into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (_, body) = h
        .http("GET", "/sessions/s1/state", Some(&auto_tok), None)
        .await;
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["draft_pending"],
        false
    );

    let _ = ws3.close(None).await;
    h.shutdown().await;
}

#[test]
fn production_writer_audit_sink_writes_jsonl_and_fails_closed_on_io_error() {
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);
    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    struct BrokenWriter;
    impl Write for BrokenWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    // 1. WriterAuditSink emits JSONL directly (independent of RUST_LOG=warn)
    let buf = Arc::new(Mutex::new(Vec::new()));
    let audit = AuditLogger::with_sink(Arc::new(WriterAuditSink::new(SharedBuf(Arc::clone(&buf)))));
    let cache = openab_pty::floor::FloorIdempotencyCache::default();
    let view = openab_pty::floor::FloorSessionView {
        session: openab_pty::SessionName::parse("s1").unwrap(),
        generation: openab_pty::Generation(1),
        alive: true,
        attached: false,
        agent_state: openab_pty::osc7501::AgentState::Idle,
        agent_state_age_secs: Some(1),
        last_human_input: None,
        draft_pending: false,
        foreground_is_agent: true,
    };
    let req = openab_pty::floor::FloorRequest {
        request_id: "b11-er4-ok".into(),
        text_sha256: "a".repeat(64),
        text_len: 5,
    };
    let d = openab_pty::floor::evaluate_floor(
        &view,
        &req,
        "h:1",
        openab_pty::floor::FloorEvalTiming {
            human_presence_window: Duration::from_secs(300),
            grant_ttl: Duration::from_secs(30),
            now: Instant::now(),
        },
        &audit,
        &cache,
    );
    assert!(matches!(
        d,
        openab_pty::floor::FloorDecision::Granted {
            expires_in_secs: 30,
            ..
        }
    ));
    let written = String::from_utf8(buf.lock().clone()).unwrap();
    let lines: Vec<&str> = written.lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(
        serde_json::from_str::<Value>(lines[0]).unwrap()["kind"],
        "floor_requested"
    );
    assert_eq!(
        serde_json::from_str::<Value>(lines[1]).unwrap()["kind"],
        "floor_granted"
    );

    // 2. Broken WriterAuditSink fails closed -> audit_unavailable (never silent grant)
    let broken_audit = AuditLogger::with_sink(Arc::new(WriterAuditSink::new(BrokenWriter)));
    let d_fail = openab_pty::floor::evaluate_floor(
        &view,
        &req,
        "h:1",
        openab_pty::floor::FloorEvalTiming {
            human_presence_window: Duration::from_secs(300),
            grant_ttl: Duration::from_secs(30),
            now: Instant::now(),
        },
        &broken_audit,
        &openab_pty::floor::FloorIdempotencyCache::default(),
    );
    assert!(matches!(
        d_fail,
        openab_pty::floor::FloorDecision::Refused {
            reason: FloorRefusalReason::AuditUnavailable,
            ..
        }
    ));
}

#[tokio::test]
#[ignore = "spawns a real PTY process"]
async fn real_pty_foreground_and_dead_session_floor_refusal() {
    let sink = Arc::new(TestAuditSink::default());
    let audit = AuditLogger::with_sink(sink);
    let generated = AdminAuthenticator::generate();
    let admin_cred = String::from_utf8(generated.plaintext.as_bytes().to_vec()).unwrap();
    let toml_cfg = format!(
        "[pty]\nenabled = true\nlisten = \"127.0.0.1:0\"\ncommand = \"/bin/sh\"\nadmin_credential_hash = \"{}\"\n",
        generated.verifier
    );
    let parsed = config::validate_projection(&toml_cfg).unwrap();
    let policy = SessionPolicy::from_config(&parsed);
    let spawner = Arc::new(openab_pty::session::PortablePtySpawner);
    let kill = Arc::new(KillDomain::new(TrackingLimits::default(), audit.clone()));
    let tokens = TokenStore::new(Duration::from_secs(600), audit.clone());
    let verifier = tokens.attach_verifier();
    let admin = AdminAuthenticator::with_limits(
        &generated.verifier,
        4,
        Duration::from_millis(1),
        audit.clone(),
    )
    .unwrap();
    let manager =
        SessionManager::new(parsed, policy, tokens, audit.clone(), kill, spawner).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(
        manager.clone(),
        verifier,
        admin,
        audit,
        ServerConfig::default(),
    );
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn(async move {
        let _ = server::serve_with_tools(state, listener, None, async move {
            let _ = stop_rx.await;
        })
        .await;
    });

    // Helper for HTTP
    let http = |method: &str, path: &str, bearer: Option<&str>, body: Option<&str>| {
        let method = method.to_owned();
        let path = path.to_owned();
        let bearer = bearer.map(str::to_owned);
        let body = body.map(str::to_owned);
        async move {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let b = body.as_deref().unwrap_or("");
            let mut req =
                format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
            if let Some(t) = bearer {
                req.push_str(&format!("Authorization: Bearer {t}\r\n"));
            }
            if body.is_some() {
                req.push_str(&format!(
                    "Content-Type: application/json\r\nContent-Length: {}\r\n",
                    b.len()
                ));
            }
            req.push_str("\r\n");
            req.push_str(b);
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            stream.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp).into_owned();
            let (head, rbody) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
            let st: u16 = head
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            (st, rbody.to_owned())
        }
    };

    let (st, _) = http(
        "POST",
        "/admin/sessions",
        Some(&admin_cred),
        Some(r#"{"name":"real1"}"#),
    )
    .await;
    assert_eq!(st, 200);
    // Attach to drive a foreground command that emits OSC 7501 idle then exits
    let name = openab_pty::SessionName::parse("real1").unwrap();
    let sess = manager.get(&name).unwrap();
    let (st, abody) = http(
        "POST",
        "/admin/sessions/real1/renew",
        Some(&admin_cred),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let attach_tok = serde_json::from_str::<Value>(&abody).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, mbody2) = http(
        "POST",
        "/admin/sessions/real1/automation-token",
        Some(&admin_cred),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let tok = serde_json::from_str::<Value>(&mbody2).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned();

    let url = format!("ws://{addr}/pty/real1");
    let mut ws_req = tungstenite::client::IntoClientRequest::into_client_request(url).unwrap();
    ws_req.headers_mut().insert(
        "Authorization",
        format!("Bearer {attach_tok}").parse().unwrap(),
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
    let _ = ws.next().await;
    ws.send(tungstenite::Message::Binary(
        b"printf '\\033]7501;state=idle\\007'\r".to_vec().into(),
    ))
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    let _ = ws.close(None).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // While alive + idle + foreground_is_agent -> granted
    let fbody = serde_json::to_string(
        &json!({"request_id":"real-alive-1","text_sha256":"a".repeat(64),"text_len":5}),
    )
    .unwrap();
    let (st, resp) = http("POST", "/sessions/real1/floor", Some(&tok), Some(&fbody)).await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&resp).unwrap()["decision"],
        "granted"
    );

    // Exit child -> wait until alive == false -> must refuse, never granted!
    let (st, abody2) = http(
        "POST",
        "/admin/sessions/real1/renew",
        Some(&admin_cred),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let attach_tok2 = serde_json::from_str::<Value>(&abody2).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, mbody3) = http(
        "POST",
        "/admin/sessions/real1/automation-token",
        Some(&admin_cred),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let tok3 = serde_json::from_str::<Value>(&mbody3).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned();

    let url2 = format!("ws://{addr}/pty/real1");
    let mut ws_req2 = tungstenite::client::IntoClientRequest::into_client_request(url2).unwrap();
    ws_req2.headers_mut().insert(
        "Authorization",
        format!("Bearer {attach_tok2}").parse().unwrap(),
    );
    let (mut ws2, _) = tokio_tungstenite::connect_async(ws_req2).await.unwrap();
    let _ = ws2.next().await;
    ws2.send(tungstenite::Message::Binary(b"exit\r".to_vec().into()))
        .await
        .unwrap();
    // Keep ws2 open until the shell exits so detach does not drop the input chunk.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ws_open = true;
    while sess.is_alive() && Instant::now() < deadline {
        if ws_open {
            match tokio::time::timeout(Duration::from_millis(50), ws2.next()).await {
                Ok(None) | Ok(Some(Err(_))) => ws_open = false,
                Ok(Some(Ok(_))) | Err(_) => {}
            }
        } else {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    let _ = ws2.close(None).await;
    assert!(!sess.is_alive());

    // 1. Direct evaluation of the dead real-PTY SessionView must refuse (never Granted).
    let dead_view = sess.floor_view();
    assert!(!dead_view.alive);
    let dead_decision = openab_pty::floor::evaluate_floor(
        &dead_view,
        &openab_pty::floor::FloorRequest {
            request_id: "real-dead-view-1".into(),
            text_sha256: "a".repeat(64),
            text_len: 5,
        },
        "h:real",
        openab_pty::floor::FloorEvalTiming {
            human_presence_window: Duration::from_secs(300),
            grant_ttl: Duration::from_secs(30),
            now: Instant::now(),
        },
        &AuditLogger::default(),
        &openab_pty::floor::FloorIdempotencyCache::default(),
    );
    assert!(matches!(
        dead_decision,
        openab_pty::floor::FloorDecision::Refused {
            reason: FloorRefusalReason::ForegroundNotAgent,
            ..
        }
    ));

    // 2. HTTP automation routes on a dead session deterministically return 401.
    let (st_state, _) = http("GET", "/sessions/real1/state", Some(&tok3), None).await;
    assert_eq!(st_state, 401);
    let fbody2 = serde_json::to_string(
        &json!({"request_id":"real-dead-1","text_sha256":"a".repeat(64),"text_len":5}),
    )
    .unwrap();
    let (st, _) = http("POST", "/sessions/real1/floor", Some(&tok3), Some(&fbody2)).await;
    assert_eq!(st, 401);

    let _ = stop_tx.send(());
    let _ = served.await;
}

#[tokio::test]
async fn dead_session_returns_401_after_self_exit_and_admin_kill() {
    let h = FloorHarness::start(Duration::from_secs(300)).await;
    h.create_session("s1").await;
    let pty = h.spawner.handle_for("s1");
    let tok = h.mint_automation("s1").await;
    let name = openab_pty::SessionName::parse("s1").unwrap();
    let sess = h.manager.get(&name).unwrap();

    // Alive session accepts state/floor.
    let (st, _) = h.http("GET", "/sessions/s1/state", Some(&tok), None).await;
    assert_eq!(st, 200);

    // Simulate child self-exit (token remains in AutomationTokenStore until revoked/replaced).
    pty.simulate_exit(0);
    for _ in 0..40 {
        if !sess.is_alive() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(!sess.is_alive());

    // Self-exited dead session -> deterministic 401 on both GET /state and POST /floor.
    let floor_body = serde_json::to_string(
        &json!({"request_id": "dead-1", "text_sha256": "a".repeat(64), "text_len": 5}),
    )
    .unwrap();
    let (st, _) = h.http("GET", "/sessions/s1/state", Some(&tok), None).await;
    assert_eq!(st, 401);
    let (st, _) = h
        .http("POST", "/sessions/s1/floor", Some(&tok), Some(&floor_body))
        .await;
    assert_eq!(st, 401);

    // Admin kill on a live session -> deterministic 401 on both GET /state and POST /floor.
    h.create_session("s2").await;
    let tok2 = h.mint_automation("s2").await;
    let admin_cred = h.admin_credential.clone();
    let (st, _) = h
        .http("DELETE", "/admin/sessions/s2", Some(&admin_cred), None)
        .await;
    assert_eq!(st, 200);

    let (st, _) = h.http("GET", "/sessions/s2/state", Some(&tok2), None).await;
    assert_eq!(st, 401);
    let (st, _) = h
        .http("POST", "/sessions/s2/floor", Some(&tok2), Some(&floor_body))
        .await;
    assert_eq!(st, 401);

    h.shutdown().await;
}
