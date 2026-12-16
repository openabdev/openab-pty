//! End-to-end tests for dry-run floor arbitration, write-ahead audit,
//! OSC 7501 state sensing, draft rule, and automation credential isolation.

use futures_util::{SinkExt, StreamExt};
use openab_pty::admin_auth::AdminAuthenticator;
use openab_pty::audit::{AuditError, AuditEvent, AuditKind, AuditLogger, AuditSink};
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
    output_tx: std_mpsc::Sender<Vec<u8>>,
}

struct FakeControl(Arc<FakePtyHandle>);

impl PtyControl for FakeControl {
    fn resize(&self, _size: WindowSize) -> Result<(), Error> {
        Ok(())
    }
    fn try_wait(&self) -> Result<Option<i32>, Error> {
        Ok(None)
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
