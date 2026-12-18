//! End-to-end tests for the reverse-attached tools plane: a fake Mac dials
//! `WS /tools/attach/{session}`, and a caller on the loopback MCP endpoint —
//! using the URL the session's *shell* was actually given — reaches it.
//!
//! `#[ignore]`d like `e2e.rs`, for the same reason (sockets and PTY children).
//! Run with `cargo test -p openab-pty -- --ignored --test-threads=1`.

use futures_util::{SinkExt, StreamExt};
use openab_pty::admin_auth::AdminAuthenticator;
use openab_pty::audit::AuditLogger;
use openab_pty::close_code;
use openab_pty::config;
use openab_pty::killdomain::{KillDomain, TrackingLimits};
use openab_pty::server::{self, AppState, ServerConfig};
use openab_pty::session::{
    PortablePtySpawner, SessionManager, SessionPolicy, TOOLS_ENDPOINT_ENV, TOOLS_TOKEN_ENV,
    TOOLS_URL_ENV,
};
use openab_pty::token::TokenStore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite;

const IO_TIMEOUT: Duration = Duration::from_secs(30);

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

struct Harness {
    addr: SocketAddr,
    tools_addr: SocketAddr,
    admin_credential: String,
    manager: Arc<SessionManager>,
    tools: Arc<openab_pty::tools::ToolsHub>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    served: Option<tokio::task::JoinHandle<()>>,
}

impl Harness {
    async fn start(tools_ttl: Duration) -> Self {
        Self::start_with_ping(tools_ttl, openab_pty::tools::PING_INTERVAL).await
    }

    async fn start_with_list_mode(
        tools_ttl: Duration,
        tools_list_mode: openab_pty::tools::ToolsListMode,
    ) -> Self {
        Self::start_full(
            tools_ttl,
            None,
            "12h",
            openab_pty::tools::PING_INTERVAL,
            tools_list_mode,
        )
        .await
    }

    async fn start_with_ping(tools_ttl: Duration, tools_ping_interval: Duration) -> Self {
        Self::start_full(
            tools_ttl,
            None,
            "12h",
            tools_ping_interval,
            openab_pty::tools::ToolsListMode::default(),
        )
        .await
    }

    /// A raised-ceiling harness: `ceiling` is `[pty].tools_attach_ttl_ceiling`
    /// and `absolute` is `[pty].absolute_session_ttl`.
    async fn start_raised(tools_ttl: Duration, ceiling: &str, absolute: &str) -> Self {
        Self::start_full(
            tools_ttl,
            Some(ceiling),
            absolute,
            openab_pty::tools::PING_INTERVAL,
            openab_pty::tools::ToolsListMode::default(),
        )
        .await
    }

    async fn start_full(
        tools_ttl: Duration,
        ceiling: Option<&str>,
        absolute: &str,
        tools_ping_interval: Duration,
        tools_list_mode: openab_pty::tools::ToolsListMode,
    ) -> Self {
        let audit = AuditLogger::default();
        let generated = AdminAuthenticator::generate();
        let admin_credential =
            String::from_utf8(generated.plaintext.as_bytes().to_vec()).expect("hex credential");
        let projection = format!(
            r#"[pty]
enabled = true
listen = "127.0.0.1:0"
tls_terminated_upstream = true
command = "/bin/sh"
max_sessions = 4
absolute_session_ttl = "{absolute}"
scrollback_kib = 1024
scrollback_replay = false
admin_credential_hash = "{}"
tools_listen = "127.0.0.1:0"
tools_attach_ttl = "1h"
{}"#,
            generated.verifier,
            ceiling
                .map(|c| format!("tools_attach_ttl_ceiling = \"{c}\"\n"))
                .unwrap_or_default()
        );
        let parsed = config::validate_projection(&projection).expect("projection validates");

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
        let policy = SessionPolicy::from_config(&parsed);
        let manager =
            SessionManager::new(parsed.clone(), policy, tokens, audit.clone(), kill, spawner)
                .expect("session manager");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tools_listener = server::bind_tools(&parsed.tools_listen).await.unwrap();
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
                // Fast ticks so grant expiry is observable inside a test.
                tick_interval: Duration::from_millis(50),
                tools_attach_ttl: tools_ttl,
                tools_attach_ttl_ceiling: parsed.tools_attach_ttl_ceiling,
                tools_ping_interval,
                admin_session_ttl: parsed.admin_session_ttl,
                tools_list_mode,
                ..ServerConfig::default()
            },
        );
        let tools = state.tools.clone();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let served = tokio::spawn(async move {
            let _ = server::serve_with_tools(state, listener, Some(tools_listener), async move {
                let _ = stopped.await;
            })
            .await;
        });
        Self {
            addr,
            tools_addr,
            admin_credential,
            manager,
            tools,
            stop: Some(stop),
            served: Some(served),
        }
    }

    async fn shutdown(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(served) = self.served.take() {
            let _ = tokio::time::timeout(IO_TIMEOUT, served).await;
        }
        let _ = self.manager.shutdown().await;
    }

    async fn admin(&self, method: &str, path: &str, body: Option<&str>) -> (u16, Value) {
        let (status, raw) =
            http_request(self.addr, method, path, Some(&self.admin_credential), body).await;
        (status, serde_json::from_str(&raw).unwrap_or(Value::Null))
    }

    async fn create(&self, name: &str) -> String {
        let (status, body) = self
            .admin(
                "POST",
                "/admin/sessions",
                Some(&format!(r#"{{"name":"{name}","rows":24,"cols":80}}"#)),
            )
            .await;
        assert_eq!(status, 200, "create failed: {body}");
        body["token"].as_str().unwrap().to_owned()
    }

    async fn mint_tools_response(&self, name: &str, ttl_secs: Option<u64>) -> (u16, Value) {
        let body = ttl_secs.map(|ttl| format!(r#"{{"ttl_secs":{ttl}}}"#));
        self.admin(
            "POST",
            &format!("/admin/sessions/{name}/tools-attach"),
            body.as_deref(),
        )
        .await
    }

    async fn mint_tools(&self, name: &str) -> String {
        let (status, body) = self.mint_tools_response(name, None).await;
        assert_eq!(status, 201, "tools mint failed: {body}");
        assert!(body["verifier"].as_str().unwrap().starts_with("sha256:"));
        body["secret"].as_str().unwrap().to_owned()
    }

    async fn mint_tools_for(&self, name: &str, computer_id: &str) -> String {
        let payload = json!({ "computer_id": computer_id }).to_string();
        let (status, body) = self
            .admin(
                "POST",
                &format!("/admin/sessions/{name}/tools-attach"),
                Some(&payload),
            )
            .await;
        assert_eq!(status, 201, "tools mint for {computer_id} failed: {body}");
        assert_eq!(body["computer_id"], json!(computer_id));
        assert_eq!(
            body["attach"],
            json!(format!("/tools/attach/{name}/{computer_id}"))
        );
        body["secret"].as_str().unwrap().to_owned()
    }

    /// Attach to the PTY, ask the shell for its tools URL, and return it. This
    /// is what makes the tests below honest: the URL under test is the one the
    /// child process was actually handed, not one the test computed.
    async fn shell_tools_url(&self, name: &str, token: &str) -> String {
        self.shell_env(name, token, TOOLS_URL_ENV).await
    }

    /// Ask the session's shell for one environment variable's value.
    async fn shell_env(&self, name: &str, token: &str, var: &str) -> String {
        let mut socket = ws_connect(
            &format!("ws://{}/pty/{name}", self.addr),
            ("authorization", format!("Bearer {token}")),
        )
        .await
        .expect("pty attach");
        // Consume the attach notice.
        let _ = next_text(&mut socket).await;
        socket
            .send(tungstenite::Message::Binary(
                format!("echo TOOLS=${var}=END\n").into_bytes().into(),
            ))
            .await
            .unwrap();
        let mut collected = Vec::new();
        let url = loop {
            let message = tokio::time::timeout(IO_TIMEOUT, socket.next())
                .await
                .expect("timed out waiting for shell output")
                .expect("socket closed")
                .expect("ws error");
            if let tungstenite::Message::Binary(bytes) = message {
                collected.extend_from_slice(&bytes);
                let text = String::from_utf8_lossy(&collected).to_string();
                // Skip the echoed command line: take the last match, which is
                // the expansion.
                if let Some(start) = text
                    .rfind("TOOLS=")
                    .filter(|i| !text[*i..].starts_with("TOOLS=$"))
                {
                    if let Some(end) = text[start..].find("=END") {
                        break text[start + "TOOLS=".len()..start + end].to_string();
                    }
                }
            }
        };
        let _ = socket.close(None).await;
        url
    }
}

// ---------------------------------------------------------------------------
// Clients
// ---------------------------------------------------------------------------

async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    credential: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(credential) = credential {
        request.push_str(&format!("Authorization: Bearer {credential}\r\n"));
    }
    match body {
        Some(body) => {
            request.push_str("Content-Type: application/json\r\n");
            request.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
            request.push_str(body);
        }
        None => request.push_str("\r\n"),
    }
    let mut stream = tokio::time::timeout(IO_TIMEOUT, tokio::net::TcpStream::connect(addr))
        .await
        .expect("connect timeout")
        .expect("connect");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(IO_TIMEOUT, stream.read_to_end(&mut raw))
        .await
        .expect("read timeout")
        .unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let (headers, body) = text.split_once("\r\n\r\n").unwrap_or(("", ""));
    let body = if headers
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        dechunk(body)
    } else {
        body.to_string()
    };
    (status, body)
}

fn dechunk(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    while let Some((size_line, after)) = rest.split_once("\r\n") {
        let size = usize::from_str_radix(size_line.trim(), 16).unwrap_or(0);
        if size == 0 {
            break;
        }
        out.push_str(&after[..size.min(after.len())]);
        rest = after.get(size + 2..).unwrap_or("");
    }
    out
}

/// POST one JSON-RPC message with `Authorization: Bearer <key>` to a full URL.
async fn mcp_post_bearer(url: &str, key: Option<&str>, message: Value) -> (u16, Value) {
    let without_scheme = url.strip_prefix("http://").expect("http url");
    let (host, path) = without_scheme.split_once('/').expect("path");
    let addr: SocketAddr = host.parse().expect("socket addr in url");
    let (status, raw) = http_request(
        addr,
        "POST",
        &format!("/{path}"),
        key,
        Some(&message.to_string()),
    )
    .await;
    (status, serde_json::from_str(&raw).unwrap_or(Value::Null))
}

/// POST one JSON-RPC message to a full loopback URL (`http://host:port/path`).
async fn mcp_post(url: &str, message: Value) -> (u16, Value) {
    let without_scheme = url.strip_prefix("http://").expect("http url");
    let (host, path) = without_scheme.split_once('/').expect("path");
    let addr: SocketAddr = host.parse().expect("socket addr in url");
    let (status, raw) = http_request(
        addr,
        "POST",
        &format!("/{path}"),
        None,
        Some(&message.to_string()),
    )
    .await;
    (status, serde_json::from_str(&raw).unwrap_or(Value::Null))
}

async fn ws_connect(url: &str, header: (&str, String)) -> Result<Socket, u16> {
    ws_connect_with_retry_after(url, header)
        .await
        .map_err(|(status, _)| status)
}

async fn ws_connect_with_retry_after(
    url: &str,
    header: (&str, String),
) -> Result<Socket, (u16, Option<u64>)> {
    use tungstenite::client::IntoClientRequest;
    let mut request = url.to_string().into_client_request().unwrap();
    request.headers_mut().insert(
        tungstenite::http::HeaderName::from_bytes(header.0.as_bytes()).unwrap(),
        tungstenite::http::HeaderValue::from_str(&header.1).unwrap(),
    );
    match tokio::time::timeout(IO_TIMEOUT, tokio_tungstenite::connect_async(request)).await {
        Err(_) => panic!("websocket handshake timed out"),
        Ok(Ok((socket, _))) => Ok(socket),
        Ok(Err(tungstenite::Error::Http(response))) => {
            let retry_after = response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok());
            Err((response.status().as_u16(), retry_after))
        }
        Ok(Err(error)) => panic!("unexpected websocket error: {error}"),
    }
}

async fn next_text(socket: &mut Socket) -> Option<Value> {
    loop {
        let message = tokio::time::timeout(IO_TIMEOUT, socket.next())
            .await
            .expect("timed out waiting for a frame")?
            .ok()?;
        match message {
            tungstenite::Message::Text(text) => return serde_json::from_str(&text).ok(),
            tungstenite::Message::Close(_) => return None,
            _ => continue,
        }
    }
}

/// A stand-in for `oab-instance-mcp`'s reverse-attach client: dials in, then
/// behaves as a tiny MCP server with two tools until the socket closes. Returns
/// the close code it observed.
async fn fake_mac(
    harness_addr: SocketAddr,
    session: &str,
    secret: &str,
    label: &str,
) -> Result<tokio::task::JoinHandle<u16>, u16> {
    fake_mac_url(
        format!("ws://{harness_addr}/tools/attach/{session}"),
        secret,
        label,
        false,
    )
    .await
}

async fn fake_mac_for(
    harness_addr: SocketAddr,
    session: &str,
    computer_id: &str,
    secret: &str,
    label: &str,
) -> Result<tokio::task::JoinHandle<u16>, u16> {
    fake_mac_url(
        format!("ws://{harness_addr}/tools/attach/{session}/{computer_id}"),
        secret,
        label,
        false,
    )
    .await
}

async fn fake_mac_hung_for(
    harness_addr: SocketAddr,
    session: &str,
    computer_id: &str,
    secret: &str,
) -> Result<tokio::task::JoinHandle<u16>, u16> {
    fake_mac_url(
        format!("ws://{harness_addr}/tools/attach/{session}/{computer_id}"),
        secret,
        "hung",
        true,
    )
    .await
}

async fn fake_mac_with_tools(
    url: &str,
    secret: &str,
    label: &str,
    extra_tools: Vec<String>,
) -> Result<tokio::task::JoinHandle<u16>, u16> {
    let label = label.to_owned();
    let mut socket = ws_connect(url, ("authorization", format!("Bearer {secret}"))).await?;
    Ok(tokio::spawn(async move {
        loop {
            let message = match tokio::time::timeout(IO_TIMEOUT, socket.next()).await {
                Ok(Some(Ok(msg))) => msg,
                Ok(Some(Err(_))) | Ok(None) => return 1006,
                Err(_) => return 0,
            };
            let text = match message {
                tungstenite::Message::Text(text) => text.to_string(),
                tungstenite::Message::Close(Some(frame)) => return frame.code.into(),
                tungstenite::Message::Close(None) => return 1005,
                tungstenite::Message::Ping(payload) => {
                    let _ = socket.send(tungstenite::Message::Pong(payload)).await;
                    continue;
                }
                _ => continue,
            };
            let request: Value = serde_json::from_str(&text).unwrap();
            let Some(id) = request.get("id").cloned() else {
                continue;
            };
            let method = request["method"].as_str().unwrap_or_default();
            let result = match method {
                "initialize" => json!({
                    "protocolVersion": "2025-06-18",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "fake-mac", "version": label }
                }),
                "tools/list" => {
                    let mut tools = vec![
                        json!({ "name": "sys_info", "description": "who am I", "inputSchema": { "type": "object" } }),
                    ];
                    for name in &extra_tools {
                        tools.push(json!({ "name": name, "description": "custom", "inputSchema": { "type": "object" } }));
                    }
                    json!({ "tools": tools })
                }
                "tools/call" => {
                    let name = request["params"]["name"].as_str().unwrap_or_default();
                    let text = format!("{label}:{name}");
                    json!({ "content": [{ "type": "text", "text": text }], "isError": false })
                }
                _ => {
                    let reply = json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": "nope" } });
                    let _ = socket
                        .send(tungstenite::Message::Text(reply.to_string().into()))
                        .await;
                    continue;
                }
            };
            let reply = json!({ "jsonrpc": "2.0", "id": id, "result": result });
            if socket
                .send(tungstenite::Message::Text(reply.to_string().into()))
                .await
                .is_err()
            {
                return 1006;
            }
        }
    }))
}

async fn fake_mac_url(
    url: String,
    secret: &str,
    label: &str,
    hang_after_init: bool,
) -> Result<tokio::task::JoinHandle<u16>, u16> {
    let mut socket = ws_connect(&url, ("authorization", format!("Bearer {secret}"))).await?;
    let label = label.to_owned();
    Ok(tokio::spawn(async move {
        loop {
            let message = match tokio::time::timeout(IO_TIMEOUT, socket.next()).await {
                Ok(Some(Ok(message))) => message,
                Ok(Some(Err(_))) | Ok(None) => return 1006,
                Err(_) => return 0,
            };
            let text = match message {
                tungstenite::Message::Text(text) => text.to_string(),
                tungstenite::Message::Close(Some(frame)) => return frame.code.into(),
                tungstenite::Message::Close(None) => return 1005,
                tungstenite::Message::Ping(payload) => {
                    let _ = socket.send(tungstenite::Message::Pong(payload)).await;
                    continue;
                }
                _ => continue,
            };
            let request: Value = serde_json::from_str(&text).unwrap();
            let Some(id) = request.get("id").cloned() else {
                continue;
            };
            let method = request["method"].as_str().unwrap_or_default();
            if hang_after_init && method != "initialize" {
                // Simulate a hung Mac that never answers tools/list or tools/call
                // while still answering WebSocket pings.
                continue;
            }
            let result = match method {
                "initialize" => json!({
                    "protocolVersion": "2025-06-18",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "fake-mac", "version": label }
                }),
                "tools/list" => json!({ "tools": [
                    { "name": "sys_info", "description": "who am I", "inputSchema": { "type": "object" } },
                    { "name": "echo", "description": "echo", "inputSchema": { "type": "object" } }
                ]}),
                "tools/call" => {
                    let name = request["params"]["name"].as_str().unwrap_or_default();
                    let text = match name {
                        "sys_info" => format!("fake mac {label}"),
                        "echo" => request["params"]["arguments"]["text"]
                            .as_str()
                            .unwrap_or("")
                            .to_owned(),
                        _ => format!("unknown tool {name}"),
                    };
                    json!({ "content": [{ "type": "text", "text": text }], "isError": false })
                }
                _ => {
                    let reply = json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": "nope" } });
                    let _ = socket
                        .send(tungstenite::Message::Text(reply.to_string().into()))
                        .await;
                    continue;
                }
            };
            let reply = json!({ "jsonrpc": "2.0", "id": id, "result": result });
            if socket
                .send(tungstenite::Message::Text(reply.to_string().into()))
                .await
                .is_err()
            {
                return 1006;
            }
        }
    }))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn tools_mint_honors_requested_ttl_and_rejects_invalid_values() {
    let h = Harness::start(Duration::from_secs(24 * 60 * 60)).await;
    h.create("lease").await;

    let (status, defaulted) = h.mint_tools_response("lease", None).await;
    assert_eq!(status, 201, "{defaulted}");
    assert_eq!(defaulted["ttl_secs"], json!(3600));
    assert!(defaulted["expires_in_secs"].as_u64().unwrap() >= 3599);

    let (status, four_hours) = h.mint_tools_response("lease", Some(4 * 60 * 60)).await;
    assert_eq!(status, 201, "{four_hours}");
    assert_eq!(four_hours["ttl_secs"], json!(4 * 60 * 60));
    assert!(four_hours["expires_in_secs"].as_u64().unwrap() >= 4 * 60 * 60 - 1);

    for invalid in [0, 24 * 60 * 60 + 1] {
        let (status, body) = h.mint_tools_response("lease", Some(invalid)).await;
        assert_eq!(status, 400, "invalid ttl {invalid} was accepted: {body}");
        assert!(body["error"].as_str().unwrap().contains("ttl_secs"));
    }
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn the_default_ceiling_rejects_above_24h_with_the_cap_in_the_body() {
    // 24h tools_attach_ttl, default ceiling, absolute 1h: the lease may outlive
    // the session (it ends with it), exactly as before the ceiling existed.
    let h = Harness::start_full(
        Duration::from_secs(86400),
        None,
        "1h",
        openab_pty::tools::PING_INTERVAL,
        openab_pty::tools::ToolsListMode::default(),
    )
    .await;
    h.create("def").await;
    let (status, body) = h.mint_tools_response("def", Some(86401)).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(
        body["error"],
        json!("ttl_secs must be between 1 and 86400 (configured tools_attach_ttl maximum)")
    );
    assert_eq!(body["max_ttl_secs"], json!(86400));
    let (status, body) = h.mint_tools_response("def", Some(0)).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["max_ttl_secs"], json!(86400));
    let (status, body) = h.mint_tools_response("def", Some(86400)).await;
    assert_eq!(status, 201, "{body}");
    assert!(body["expires_in_secs"].as_u64().unwrap() >= 86399);
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds a port and spawns shells; run with --ignored --test-threads=1"]
async fn a_raised_ceiling_grants_7d_exactly_when_the_session_outlives_it() {
    let h = Harness::start_raised(Duration::from_secs(7 * 86400), "30d", "8d").await;
    h.create("seven").await;
    let (status, body) = h.mint_tools_response("seven", Some(7 * 86400)).await;
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["expires_in_secs"], json!(604800));
    assert_eq!(body["ttl_secs"], json!(604800));
    // Above tools_attach_ttl: 400 naming the actual cap.
    let (status, body) = h.mint_tools_response("seven", Some(7 * 86400 + 1)).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["max_ttl_secs"], json!(604800));
    assert!(body["error"].as_str().unwrap().contains("604800"));
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds a port and spawns shells; run with --ignored --test-threads=1"]
async fn a_raised_ceiling_never_shortens_a_lease_to_the_remaining_session_time() {
    // absolute 7d: a 7d request cannot fit (the session is already a moment old).
    let h = Harness::start_raised(Duration::from_secs(7 * 86400), "30d", "7d").await;
    h.create("short").await;
    let (status, body) = h.mint_tools_response("short", Some(7 * 86400)).await;
    assert_eq!(status, 400, "{body}");
    let cap = body["max_ttl_secs"].as_u64().unwrap();
    assert!((604790..604800).contains(&cap), "{body}");
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("remaining absolute lifetime"));
    assert!(body["error"].as_str().unwrap().contains(&cap.to_string()));
    // The cap the 400 reported is accepted.
    let (status, body) = h.mint_tools_response("short", Some(cap - 5)).await;
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["expires_in_secs"], json!(cap - 5));
    h.shutdown().await;
    // absolute 12h with a raised ceiling: 7d is refused with the cap, while
    // leases of 24h or less behave exactly as before (24h granted, as today).
    let h = Harness::start_raised(Duration::from_secs(7 * 86400), "30d", "12h").await;
    h.create("half").await;
    let (status, body) = h.mint_tools_response("half", Some(7 * 86400)).await;
    assert_eq!(status, 400, "{body}");
    let cap = body["max_ttl_secs"].as_u64().unwrap();
    assert!((43190..=43200).contains(&cap), "{body}");
    let (status, body) = h.mint_tools_response("half", Some(86401)).await;
    assert_eq!(status, 400, "{body}");
    let (status, body) = h.mint_tools_response("half", Some(86400)).await;
    assert_eq!(status, 201, "{body}");
    assert!(body["expires_in_secs"].as_u64().unwrap() >= 86399, "{body}");
    let (status, body) = h.mint_tools_response("half", Some(3600)).await;
    assert_eq!(status, 201, "{body}");
    assert!(body["expires_in_secs"].as_u64().unwrap() >= 3599, "{body}");
    h.shutdown().await;
    // absolute 1h with a raised ceiling: a 24h mint is granted exactly as at the
    // default ceiling (the lease may outlive the session; it ends with it).
    let h = Harness::start_raised(Duration::from_secs(7 * 86400), "30d", "1h").await;
    h.create("hour").await;
    let (status, body) = h.mint_tools_response("hour", Some(86400)).await;
    assert_eq!(status, 201, "{body}");
    assert!(body["expires_in_secs"].as_u64().unwrap() >= 86399, "{body}");
    assert_eq!(body["ttl_secs"], json!(86400));
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds a port and spawns shells; run with --ignored --test-threads=1"]
async fn a_raised_365d_ceiling_honors_7d_and_365d_leases_end_to_end() {
    let year = 365 * 86400;
    let seven_days = 7 * 86400;
    let h = Harness::start_raised(Duration::from_secs(year), "365d", "366d").await;
    let pty_token = h.create("long-lease").await;
    let url = h.shell_tools_url("long-lease", &pty_token).await;

    // 365d computer-side maximum fits cleanly under a 366d absolute session TTL.
    let (status, year_mint) = h.mint_tools_response("long-lease", Some(year)).await;
    assert_eq!(status, 201, "{year_mint}");
    assert_eq!(year_mint["ttl_secs"], json!(year));
    assert!(year_mint["expires_in_secs"].as_u64().unwrap() >= year - 1);

    // Mint a 7d lease, attach a Mac, describe it, invoke a tool, and revoke.
    let (status, seven_mint) = h.mint_tools_response("long-lease", Some(seven_days)).await;
    assert_eq!(status, 201, "{seven_mint}");
    assert_eq!(seven_mint["ttl_secs"], json!(seven_days));
    assert!(seven_mint["expires_in_secs"].as_u64().unwrap() >= seven_days - 1);
    let secret = seven_mint["secret"].as_str().unwrap().to_owned();

    let mac = fake_mac(h.addr, "long-lease", &secret, "7d")
        .await
        .expect("7d tools attach accepted");

    let mut tools = Vec::new();
    for _ in 0..50 {
        let (_, list) = mcp_post(&url, json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
        tools = list["result"]["tools"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        if tools.len() == 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        tools.len(),
        5,
        "expected Mac tools + local discovery/status tools"
    );

    // Describe on both the admin plane and loopback instance_status (>24h remaining).
    let (status, listing) = h.admin("GET", "/admin/sessions", None).await;
    assert_eq!(status, 200);
    assert_eq!(listing["tools"]["long-lease"]["attached"], json!(true));
    assert!(
        listing["tools"]["long-lease"]["grant_expires_in_secs"]
            .as_u64()
            .unwrap()
            > 86400
    );
    let (_, status_call) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"instance_status","arguments":{}}}),
    )
    .await;
    assert!(
        status_call["result"]["structuredContent"]["grant_expires_in_secs"]
            .as_u64()
            .unwrap()
            > 86400
    );

    let (_, call) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":"req-7d","method":"tools/call","params":{"name":"echo","arguments":{"text":"past-24h"}}}),
    )
    .await;
    assert_eq!(call["result"]["content"][0]["text"], json!("past-24h"));

    let (status, _) = h
        .admin("DELETE", "/admin/sessions/long-lease/tools-attach", None)
        .await;
    assert_eq!(status, 204);
    assert_eq!(mac.await.unwrap(), close_code::TOOLS_REVOKED);
    assert_eq!(
        fake_mac(h.addr, "long-lease", &secret, "after-revoke")
            .await
            .err(),
        Some(401)
    );
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds a port and spawns shells; run with --ignored --test-threads=1"]
async fn the_shell_reaches_a_dialled_in_mac_through_its_loopback_url() {
    let h = Harness::start(Duration::from_secs(60)).await;
    let token = h.create("alpha").await;
    let url = h.shell_tools_url("alpha", &token).await;
    assert!(
        url.starts_with(&format!("http://{}/mcp/alpha/", h.tools_addr)),
        "shell env carries the loopback URL: {url}"
    );

    // Not attached yet: status tool only, and a tool call is a tool error, not a
    // protocol failure.
    let (status, list) =
        mcp_post(&url, json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
    assert_eq!(status, 200);
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["instance_status", "list_computers", "use_computer"]
    );
    let (_, call) = mcp_post(&url, json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sys_info","arguments":{}}})).await;
    assert_eq!(call["result"]["isError"], json!(true));

    // The Mac dials in.
    let secret = h.mint_tools("alpha").await;
    let mac = fake_mac(h.addr, "alpha", &secret, "one")
        .await
        .expect("attach accepted");

    // initialize is answered locally and reports the attach.
    let (_, init) = mcp_post(&url, json!({"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}})).await;
    assert_eq!(
        init["result"]["serverInfo"]["name"],
        json!("openab-pty-tools")
    );
    let (status, _) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .await;
    assert_eq!(status, 202);

    // Wait for the hub's own initialize toward the Mac to land, then list.
    let mut merged = Vec::new();
    for _ in 0..50 {
        let (_, list) = mcp_post(&url, json!({"jsonrpc":"2.0","id":4,"method":"tools/list"})).await;
        merged = list["result"]["tools"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_owned())
            .collect();
        if merged.len() == 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        merged,
        vec![
            "sys_info",
            "echo",
            "instance_status",
            "list_computers",
            "use_computer"
        ],
        "Mac tools plus the local discovery/status tools"
    );

    // A forwarded call keeps the caller's id (a string here) end to end.
    let (_, call) = mcp_post(&url, json!({"jsonrpc":"2.0","id":"req-a","method":"tools/call","params":{"name":"echo","arguments":{"text":"round trip"}}})).await;
    assert_eq!(call["id"], json!("req-a"));
    assert_eq!(call["result"]["content"][0]["text"], json!("round trip"));

    let (_, status_call) = mcp_post(&url, json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"instance_status","arguments":{}}})).await;
    assert_eq!(
        status_call["result"]["structuredContent"]["attached"],
        json!(true)
    );
    assert_eq!(
        status_call["result"]["structuredContent"]["server"]["name"],
        json!("fake-mac")
    );

    // Admin sees it.
    let (_, listing) = h.admin("GET", "/admin/sessions", None).await;
    assert_eq!(listing["tools"]["alpha"]["attached"], json!(true));

    // Revoke: the Mac is told why, and the shell is back to not-attached.
    let (status, _) = h
        .admin("DELETE", "/admin/sessions/alpha/tools-attach", None)
        .await;
    assert_eq!(status, 204);
    assert_eq!(mac.await.unwrap(), close_code::TOOLS_REVOKED);
    let (_, list) = mcp_post(&url, json!({"jsonrpc":"2.0","id":6,"method":"tools/list"})).await;
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 3);
    // And the old secret is dead.
    assert_eq!(
        fake_mac(h.addr, "alpha", &secret, "again").await.err(),
        Some(401)
    );

    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn a_second_mac_replaces_the_first_with_takeover() {
    let h = Harness::start(Duration::from_secs(60)).await;
    let token = h.create("beta").await;
    let url = h.shell_tools_url("beta", &token).await;
    let secret = h.mint_tools("beta").await;
    let first = fake_mac(h.addr, "beta", &secret, "first").await.unwrap();
    // Same secret, redialled: the runtime converges on the newest dialer instead
    // of letting two fight (the 4a spike's Address-in-use storm).
    let second = fake_mac(h.addr, "beta", &secret, "second").await.unwrap();
    assert_eq!(first.await.unwrap(), close_code::TAKEOVER);
    let mut who = String::new();
    for _ in 0..50 {
        let (_, call) = mcp_post(&url, json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sys_info","arguments":{}}})).await;
        who = call["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        if who.contains("second") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(who, "fake mac second");
    h.admin("DELETE", "/admin/sessions/beta/tools-attach", None)
        .await;
    let _ = second.await;
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn grant_expiry_closes_the_mac_with_ttl_expired() {
    let h = Harness::start(Duration::from_millis(400)).await;
    h.create("gamma").await;
    let secret = h.mint_tools("gamma").await;
    let mac = fake_mac(h.addr, "gamma", &secret, "short").await.unwrap();
    assert_eq!(mac.await.unwrap(), close_code::TTL_EXPIRED);
    assert_eq!(
        fake_mac(h.addr, "gamma", &secret, "late").await.err(),
        Some(401)
    );
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn killing_the_session_ends_the_attach() {
    let h = Harness::start(Duration::from_secs(60)).await;
    h.create("delta").await;
    let secret = h.mint_tools("delta").await;
    let mac = fake_mac(h.addr, "delta", &secret, "x").await.unwrap();
    let (status, _) = h.admin("DELETE", "/admin/sessions/delta", None).await;
    assert_eq!(status, 200);
    assert_eq!(mac.await.unwrap(), close_code::SESSION_ENDED);
    h.shutdown().await;
}

/// Issue openabdev/openab-pty#86: a Mac whose receive loop is blocked (a long
/// tool call on a serial client) stops answering pings. The runtime closes it
/// with a code that says so, keeps the grant, tells the agent to wait for the
/// redial, and accepts the redial.
#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn a_ping_silent_mac_is_closed_with_liveness_timeout_and_may_redial() {
    let ping = Duration::from_millis(200);
    let h = Harness::start_with_ping(Duration::from_secs(60), ping).await;
    let token = h.create("eps").await;
    let url = h.shell_tools_url("eps", &token).await;
    let secret = h.mint_tools("eps").await;
    let status_call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"instance_status","arguments":{}}});

    // A Mac that answers pings outlives the budget many times over.
    let healthy = fake_mac(h.addr, "eps", &secret, "healthy").await.unwrap();
    tokio::time::sleep(ping * 10).await;
    let (_, status) = mcp_post(&url, status_call.clone()).await;
    assert_eq!(
        status["result"]["structuredContent"]["attached"],
        json!(true)
    );

    // Replace it with a Mac that never reads, so it never answers a ping.
    let stuck = ws_connect(
        &format!("ws://{}/tools/attach/eps", h.addr),
        ("authorization", format!("Bearer {secret}")),
    )
    .await
    .unwrap();
    assert_eq!(healthy.await.unwrap(), close_code::TAKEOVER);
    // Read the raw TCP stream: a WS client would queue a pong for every ping it
    // reads, which is exactly what this Mac must not do. Unmasked server close
    // frame: 0x88, payload length, then the code big-endian.
    let mut raw = match stuck.into_inner() {
        tokio_tungstenite::MaybeTlsStream::Plain(stream) => stream,
        _ => unreachable!("plain ws:// in tests"),
    };
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match tokio::time::timeout(IO_TIMEOUT, raw.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(n)) => bytes.extend_from_slice(&chunk[..n]),
            Err(_) => panic!("the runtime never closed a ping-silent Mac"),
        }
    }
    let [hi, lo] = close_code::LIVENESS_TIMEOUT.to_be_bytes();
    assert!(
        bytes
            .windows(4)
            .any(|w| w[0] == 0x88 && w[2] == hi && w[3] == lo),
        "no close frame with code {} on the wire",
        close_code::LIVENESS_TIMEOUT
    );

    // The agent is told why and what to do, not just grant_pending=true.
    let mut detached = Value::Null;
    for _ in 0..50 {
        let (_, status) = mcp_post(&url, status_call.clone()).await;
        detached = status["result"]["structuredContent"].clone();
        if !detached["last_detach_reason"].is_null() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(detached["attached"], json!(false), "{detached}");
    assert_eq!(detached["grant_pending"], json!(true), "{detached}");
    assert_eq!(detached["last_detach_reason"], json!("liveness_timeout"));
    assert_eq!(
        detached["last_detach_close_code"],
        json!(close_code::LIVENESS_TIMEOUT)
    );
    assert!(detached["hint"].as_str().unwrap().contains("redials"));
    let (_, call) = mcp_post(&url, json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sys_info","arguments":{}}})).await;
    assert_eq!(call["result"]["isError"], json!(true));
    assert!(call["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("redials"));

    // The grant survived: the same secret redials and serves calls.
    let again = fake_mac(h.addr, "eps", &secret, "again")
        .await
        .expect("redial accepted");
    let mut who = String::new();
    for _ in 0..50 {
        let (_, call) = mcp_post(&url, json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sys_info","arguments":{}}})).await;
        who = call["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        if who == "fake mac again" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(who, "fake mac again");

    // A revoke reads differently: no grant, ask the human.
    h.admin("DELETE", "/admin/sessions/eps/tools-attach", None)
        .await;
    assert_eq!(again.await.unwrap(), close_code::TOOLS_REVOKED);
    let (_, status) = mcp_post(&url, status_call).await;
    let revoked = &status["result"]["structuredContent"];
    assert_eq!(revoked["grant_pending"], json!(false), "{revoked}");
    assert_eq!(revoked["last_detach_reason"], json!("revoked"));
    h.shutdown().await;
}

/// Issue openabdev/openab-pty#88: a lender whose process dies (killed, or a
/// pending SIGTERM/SIGHUP taking effect) drops its TCP connection without a WS
/// close frame. The runtime records that at once as `1000` / `closed`, with no
/// timer involved, keeps the grant and accepts the redial. A lender that is
/// only stopped keeps its socket open and gets `4011` (test above).
#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn a_lender_that_drops_its_socket_is_recorded_as_closed_at_once() {
    lender_drops_its_socket("zeta", SocketEnd::Fin).await;
}

/// The same with a forced RST (`SO_LINGER` 0), which is how a killed process's
/// socket usually reaches the runtime.
#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn a_lender_that_resets_its_socket_is_recorded_as_closed_at_once() {
    lender_drops_its_socket("theta", SocketEnd::Rst).await;
}

/// How the lender's TCP stream goes away, below the WS layer.
enum SocketEnd {
    Fin,
    Rst,
}

async fn lender_drops_its_socket(session: &str, how: SocketEnd) {
    let h = Harness::start(Duration::from_secs(60)).await;
    let token = h.create(session).await;
    let url = h.shell_tools_url(session, &token).await;
    let secret = h.mint_tools(session).await;
    let status_call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"instance_status","arguments":{}}});

    let lender = ws_connect(
        &format!("ws://{}/tools/attach/{session}", h.addr),
        ("authorization", format!("Bearer {secret}")),
    )
    .await
    .unwrap();
    let mut attached = Value::Null;
    for _ in 0..50 {
        let (_, status) = mcp_post(&url, status_call.clone()).await;
        attached = status["result"]["structuredContent"]["attached"].clone();
        if attached == json!(true) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(attached, json!(true));

    // Close the TCP stream under the WS layer, with no close frame: what the
    // runtime sees when the lender's process exits (FIN or RST).
    let raw = match lender.into_inner() {
        tokio_tungstenite::MaybeTlsStream::Plain(stream) => stream,
        _ => unreachable!("plain ws:// in tests"),
    };
    if let SocketEnd::Rst = how {
        raw.set_zero_linger().expect("SO_LINGER 0");
    }
    let dropped = std::time::Instant::now();
    drop(raw);

    let mut detached = Value::Null;
    for _ in 0..100 {
        let (_, status) = mcp_post(&url, status_call.clone()).await;
        detached = status["result"]["structuredContent"].clone();
        if !detached["last_detach_reason"].is_null() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        !detached["last_detach_reason"].is_null(),
        "no detach recorded {:?} after the socket dropped: {detached}",
        dropped.elapsed()
    );
    assert!(
        dropped.elapsed() < openab_pty::tools::PING_INTERVAL / 4,
        "detach took {:?}: a dropped socket must not wait for the ping budget",
        dropped.elapsed()
    );
    assert_eq!(detached["attached"], json!(false), "{detached}");
    assert_eq!(detached["grant_pending"], json!(true), "{detached}");
    assert_eq!(detached["last_detach_reason"], json!("closed"));
    assert_eq!(detached["last_detach_close_code"], json!(1000));
    assert!(detached["hint"].as_str().unwrap().contains("redials"));

    // The grant survived: the same secret redials and serves calls.
    let again = fake_mac(h.addr, session, &secret, "again")
        .await
        .expect("redial accepted");
    let mut who = String::new();
    for _ in 0..50 {
        let (_, call) = mcp_post(&url, json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sys_info","arguments":{}}})).await;
        who = call["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        if who == "fake mac again" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(who, "fake mac again");
    h.admin(
        "DELETE",
        &format!("/admin/sessions/{session}/tools-attach"),
        None,
    )
    .await;
    assert_eq!(again.await.unwrap(), close_code::TOOLS_REVOKED);
    h.shutdown().await;
}

/// Adversary: a shell in session A holds A's loopback URL and can watch A's
/// traffic. It must not be able to mint for B, attach as B's Mac, or call B's
/// tools — and it must not learn whether B exists by probing.
#[tokio::test]
#[ignore = "binds sockets and spawns PTY children"]
async fn a_session_cannot_reach_its_neighbours_tools() {
    let h = Harness::start(Duration::from_secs(60)).await;
    let token_a = h.create("aaa").await;
    let token_b = h.create("bbb").await;
    let url_a = h.shell_tools_url("aaa", &token_a).await;
    let url_b = h.shell_tools_url("bbb", &token_b).await;
    let secret_b = h.mint_tools("bbb").await;
    let mac_b = fake_mac(h.addr, "bbb", &secret_b, "b").await.unwrap();

    // 1. No admin credential, no mint: same 401 as every admin op.
    let (status, _) = http_request(
        h.addr,
        "POST",
        "/admin/sessions/bbb/tools-attach",
        None,
        None,
    )
    .await;
    assert_eq!(status, 401);
    let (status, _) = http_request(
        h.addr,
        "POST",
        "/admin/sessions/bbb/tools-attach",
        Some(&token_a),
        None,
    )
    .await;
    // 401, or 429 once the per-source admin throttle has engaged from the
    // attempt above: either way the mint did not happen.
    assert!(
        status == 401 || status == 429,
        "a PTY attach token is not an admin credential (got {status})"
    );
    let (_, listing) = h.admin("GET", "/admin/sessions", None).await;
    assert_eq!(
        listing["tools"]["aaa"],
        Value::Null,
        "nothing was minted for A by the adversary"
    );

    // 2. A's PTY token does not open B's tools socket, nor A's own.
    assert_eq!(
        ws_connect(
            &format!("ws://{}/tools/attach/bbb", h.addr),
            ("authorization", format!("Bearer {token_a}"))
        )
        .await
        .err(),
        Some(401)
    );
    assert_eq!(
        ws_connect(
            &format!("ws://{}/tools/attach/aaa", h.addr),
            ("authorization", format!("Bearer {token_a}"))
        )
        .await
        .err(),
        Some(401)
    );

    // 3. A's loopback key on B's path, B's key shape guessed, and a nonexistent
    //    session all look identical: 404.
    let key_a = url_a.rsplit('/').next().unwrap().to_owned();
    let base = format!("http://{}", h.tools_addr);
    let probe = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    let (s1, _) = mcp_post(&format!("{base}/mcp/bbb/{key_a}"), probe.clone()).await;
    let (s2, _) = mcp_post(&format!("{base}/mcp/bbb/{}", "0".repeat(64)), probe.clone()).await;
    let (s3, _) = mcp_post(&format!("{base}/mcp/nonexistent/{key_a}"), probe.clone()).await;
    assert_eq!((s1, s2, s3), (404, 404, 404));

    // 4. Meanwhile B, with its own URL, does reach its Mac; A does not.
    let mut b_names = 0usize;
    for _ in 0..50 {
        let (_, list) = mcp_post(&url_b, probe.clone()).await;
        b_names = list["result"]["tools"]
            .as_array()
            .map(Vec::len)
            .unwrap_or(0);
        if b_names == 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(b_names, 5);
    let (_, a_list) = mcp_post(&url_a, probe).await;
    assert_eq!(
        a_list["result"]["tools"].as_array().unwrap().len(),
        3,
        "A sees only local discovery/status tools"
    );

    h.admin("DELETE", "/admin/sessions/bbb/tools-attach", None)
        .await;
    let _ = mac_b.await;
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets"]
async fn the_tools_listener_refuses_a_non_loopback_bind() {
    let error = server::bind_tools("0.0.0.0:0")
        .await
        .expect_err("must refuse");
    assert!(error.to_string().contains("loopback"), "{error}");
    let bad = config::validate_projection(&format!(
        r#"[pty]
enabled = true
listen = "127.0.0.1:0"
command = "/bin/sh"
admin_credential_hash = "{}"
tools_listen = "0.0.0.0:9000"
"#,
        AdminAuthenticator::generate().verifier
    ));
    assert!(
        bad.is_err(),
        "config must refuse a non-loopback tools_listen"
    );
}

/// One static MCP config for a whole workspace: every session posts to the same
/// `$OPENAB_TOOLS_MCP_ENDPOINT` with its own `$OPENAB_TOOLS_MCP_TOKEN`, and each
/// reaches its own computer. This is the shape a shared `mcp.json` needs, since
/// it cannot name a session in its URL. Field finding 2026-09-29: three sessions
/// sharing a URL-pinned config all answered from one computer.
#[tokio::test]
#[ignore = "binds sockets"]
async fn one_static_endpoint_routes_each_session_by_its_bearer_key() {
    let h = Harness::start(Duration::from_secs(60)).await;
    let token_a = h.create("aaa").await;
    let token_b = h.create("bbb").await;

    let endpoint_a = h.shell_env("aaa", &token_a, TOOLS_ENDPOINT_ENV).await;
    let endpoint_b = h.shell_env("bbb", &token_b, TOOLS_ENDPOINT_ENV).await;
    assert_eq!(endpoint_a, format!("http://{}/mcp", h.tools_addr));
    assert_eq!(
        endpoint_a, endpoint_b,
        "the endpoint is the same in every session"
    );

    let key_a = h.shell_env("aaa", &token_a, TOOLS_TOKEN_ENV).await;
    let key_b = h.shell_env("bbb", &token_b, TOOLS_TOKEN_ENV).await;
    assert_eq!(key_a.len(), 64);
    assert_ne!(key_a, key_b);
    let url_a = h.shell_tools_url("aaa", &token_a).await;
    assert!(
        url_a.ends_with(&format!("/mcp/aaa/{key_a}")),
        "the token is the URL's key"
    );

    let secret_a = h.mint_tools("aaa").await;
    let secret_b = h.mint_tools("bbb").await;
    let mac_a = fake_mac(h.addr, "aaa", &secret_a, "A").await.unwrap();
    let mac_b = fake_mac(h.addr, "bbb", &secret_b, "B").await.unwrap();

    let call = json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"sys_info","arguments":{}}});
    let mut answers = (String::new(), String::new());
    for _ in 0..50 {
        let (sa, ra) = mcp_post_bearer(&endpoint_a, Some(&key_a), call.clone()).await;
        let (sb, rb) = mcp_post_bearer(&endpoint_a, Some(&key_b), call.clone()).await;
        assert_eq!((sa, sb), (200, 200));
        answers = (
            ra["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            rb["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        );
        if answers.0 == "fake mac A" && answers.1 == "fake mac B" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(answers, ("fake mac A".to_owned(), "fake mac B".to_owned()));

    // Missing, malformed, unknown, wrong-scheme: all the same 401, nothing routed.
    let probe = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    let (s1, _) = mcp_post_bearer(&endpoint_a, None, probe.clone()).await;
    let (s2, _) = mcp_post_bearer(&endpoint_a, Some("not-hex"), probe.clone()).await;
    let (s3, _) = mcp_post_bearer(&endpoint_a, Some(&"0".repeat(64)), probe.clone()).await;
    let (s4, _) = mcp_post_bearer(&endpoint_a, Some(&key_a[..32]), probe.clone()).await;
    assert_eq!((s1, s2, s3, s4), (401, 401, 401, 401));

    // The key dies with the session: after deleting A, its token routes nowhere.
    h.admin("DELETE", "/admin/sessions/aaa", None).await;
    let (s5, _) = mcp_post_bearer(&endpoint_a, Some(&key_a), probe.clone()).await;
    assert_eq!(s5, 401);
    let (s6, _) = mcp_post_bearer(&endpoint_a, Some(&key_b), probe).await;
    assert_eq!(s6, 200, "B is unaffected");

    h.admin("DELETE", "/admin/sessions/bbb/tools-attach", None)
        .await;
    let _ = mac_a.await;
    let _ = mac_b.await;
    h.shutdown().await;
}

/// Issue openabdev/openab-pty#90: pin verifier-only storage for tools attach.
/// Mints a grant against a real `openab-pty` process with isolated pod state
/// dirs and asserts:
/// 1. `POST /admin/sessions/{s}/tools-attach` returns `secret` once and
///    `verifier` (`sha256:...`).
/// 2. Neither `GET /admin/sessions`, stdout/stderr logs, child session env, nor
///    any file under the pod's state dirs (`HOME`, `TMPDIR`, `etc`, `seed`)
///    contains the plaintext secret (or raw verifier digest).
/// 3. Wrong secret of the exact same length gets `401`, replaying the stored
///    `verifier` (`sha256:...`) or its 64-hex digest gets `401`, and the valid
///    secret attaches (`101`).
#[tokio::test]
#[ignore = "spawns openab-pty, binds sockets, and inspects logs and state dirs"]
async fn tools_attach_persists_and_exposes_only_verifier_not_secret() {
    struct ChildGuard {
        child: std::process::Child,
    }
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    collect_files(&path, out);
                } else {
                    out.push(path);
                }
            }
        }
    }

    let pod_root = tempfile::tempdir().expect("create pod root");
    let pod_home = pod_root.path().join("home");
    let pod_tmp = pod_root.path().join("tmp");
    let pod_etc = pod_root.path().join("etc");
    let pod_seed = pod_root.path().join("seed");
    std::fs::create_dir_all(pod_home.join(".openab")).unwrap();
    std::fs::create_dir_all(&pod_tmp).unwrap();
    std::fs::create_dir_all(&pod_etc).unwrap();
    std::fs::create_dir_all(&pod_seed).unwrap();

    let generated = AdminAuthenticator::generate();
    let admin_cred =
        String::from_utf8(generated.plaintext.as_bytes().to_vec()).expect("hex admin cred");
    let config_path = pod_etc.join("config.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"[pty]
enabled = true
listen = "127.0.0.1:0"
tls_terminated_upstream = true
command = "/bin/sh"
max_sessions = 4
absolute_session_ttl = "1h"
scrollback_kib = 1024
scrollback_replay = false
admin_credential_hash = "{}"
tools_listen = "127.0.0.1:0"
tools_attach_ttl = "1h"
seed_dir = "{}"
"#,
            generated.verifier,
            pod_seed.display()
        ),
    )
    .unwrap();

    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_openab-pty"));
    cmd.arg("--config")
        .arg(&config_path)
        .env("HOME", &pod_home)
        .env("TMPDIR", &pod_tmp)
        .env("NO_COLOR", "1")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().expect("spawn openab-pty");

    let log_buf = Arc::new(Mutex::new(String::new()));
    for stream in [
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
    ]
    .into_iter()
    .flatten()
    {
        let sink = log_buf.clone();
        std::thread::spawn(move || {
            let mut reader = stream;
            let mut chunk = [0u8; 4096];
            while let Ok(n) = reader.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                sink.lock()
                    .unwrap()
                    .push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
        });
    }
    let _guard = ChildGuard { child };

    let deadline = Instant::now() + IO_TIMEOUT;
    let addr: SocketAddr = loop {
        let snapshot = log_buf.lock().unwrap().clone();
        if snapshot.contains("tools plane enabled") {
            if let Some(line) = snapshot
                .lines()
                .find(|l| l.contains("openab-pty listening"))
            {
                if let Some(idx) = line.find("127.0.0.1:") {
                    let rest = &line[idx + "127.0.0.1:".len()..];
                    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if let Ok(port) = digits.parse::<u16>() {
                        break SocketAddr::from(([127, 0, 0, 1], port));
                    }
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "openab-pty did not start listening in time:\n{snapshot}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    // 1. Create session and mint a tools attach grant.
    let (status, create_raw) = http_request(
        addr,
        "POST",
        "/admin/sessions",
        Some(&admin_cred),
        Some(r#"{"name":"verifier-check","rows":24,"cols":80}"#),
    )
    .await;
    assert_eq!(status, 200, "create failed: {create_raw}");
    let create_json: Value = serde_json::from_str(&create_raw).unwrap();
    let pty_token = create_json["token"].as_str().unwrap().to_owned();

    let (status, mint_raw) = http_request(
        addr,
        "POST",
        "/admin/sessions/verifier-check/tools-attach",
        Some(&admin_cred),
        None,
    )
    .await;
    assert_eq!(status, 201, "mint failed: {mint_raw}");
    let mint_json: Value = serde_json::from_str(&mint_raw).unwrap();
    let secret = mint_json["secret"].as_str().unwrap().to_owned();
    let verifier = mint_json["verifier"].as_str().unwrap().to_owned();
    assert_eq!(secret.len(), 64);
    let expected_hex = hex::encode(Sha256::digest(secret.as_bytes()));
    assert_eq!(verifier, format!("sha256:{expected_hex}"));

    // 2. GET /admin/sessions must expose grant metadata without secret or verifier.
    let (status, list_raw) =
        http_request(addr, "GET", "/admin/sessions", Some(&admin_cred), None).await;
    assert_eq!(status, 200);
    let list_json: Value = serde_json::from_str(&list_raw).unwrap();
    assert_eq!(list_json["tools"]["verifier-check"]["granted"], json!(true));
    assert!(!list_raw.contains(&secret), "GET exposed plaintext secret");
    assert!(!list_raw.contains(&verifier), "GET exposed verifier");
    assert!(
        !list_raw.contains(&expected_hex),
        "GET exposed raw verifier digest"
    );

    // 3. Negative attach tests (3 probes < 5-failure ban threshold):
    //    (a) wrong secret of the exact same length -> 401
    let mut wrong_same_len = secret.clone().into_bytes();
    wrong_same_len[0] = if wrong_same_len[0] == b'0' {
        b'1'
    } else {
        b'0'
    };
    let wrong_same_len = String::from_utf8(wrong_same_len).unwrap();
    assert_eq!(wrong_same_len.len(), secret.len());
    assert_eq!(
        ws_connect(
            &format!("ws://{addr}/tools/attach/verifier-check"),
            ("authorization", format!("Bearer {wrong_same_len}"))
        )
        .await
        .err(),
        Some(401),
        "wrong same-length secret must return 401"
    );

    //    (b) replaying the stored verifier (`sha256:...`) as bearer secret -> 401
    assert_eq!(
        ws_connect(
            &format!("ws://{addr}/tools/attach/verifier-check"),
            ("authorization", format!("Bearer {verifier}"))
        )
        .await
        .err(),
        Some(401),
        "replaying sha256: verifier string must return 401"
    );

    //    (c) replaying the stored 64-hex digest alone as bearer secret -> 401
    assert_eq!(
        ws_connect(
            &format!("ws://{addr}/tools/attach/verifier-check"),
            ("authorization", format!("Bearer {expected_hex}"))
        )
        .await
        .err(),
        Some(401),
        "replaying raw verifier digest must return 401"
    );

    // 4. Correct secret attaches cleanly, and GET /admin/sessions still leaks nothing.
    let mac = fake_mac(addr, "verifier-check", &secret, "ok")
        .await
        .expect("correct secret must attach");
    // Axum resolves the WS 101 upgrade before the spawned `on_upgrade` task runs
    // `ToolsHub::serve_attached` to register the slot as attached, so poll until
    // the handler finishes installing it rather than assuming a single-shot read wins.
    let attach_deadline = Instant::now() + IO_TIMEOUT;
    let list_attached_raw = loop {
        let (status, body) =
            http_request(addr, "GET", "/admin/sessions", Some(&admin_cred), None).await;
        assert_eq!(status, 200);
        let parsed: Value = serde_json::from_str(&body).unwrap();
        if parsed["tools"]["verifier-check"]["attached"] == json!(true) {
            break body;
        }
        assert!(
            Instant::now() < attach_deadline,
            "verifier-check did not report attached=true within {IO_TIMEOUT:?}: {body}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(!list_attached_raw.contains(&secret));
    assert!(!list_attached_raw.contains(&verifier));
    assert!(!list_attached_raw.contains(&expected_hex));

    // 5. Child shell environment does not hold the tools-attach secret.
    let mut pty_ws = ws_connect(
        &format!("ws://{addr}/pty/verifier-check"),
        ("authorization", format!("Bearer {pty_token}")),
    )
    .await
    .expect("pty attach");
    let _ = next_text(&mut pty_ws).await;
    pty_ws
        .send(tungstenite::Message::Binary(
            b"env; echo ENV_CHECK_DONE\n".to_vec().into(),
        ))
        .await
        .unwrap();
    let mut env_dump = Vec::new();
    loop {
        let msg = tokio::time::timeout(IO_TIMEOUT, pty_ws.next())
            .await
            .expect("env dump timeout")
            .expect("pty ws closed")
            .expect("pty ws error");
        if let tungstenite::Message::Binary(bytes) = msg {
            env_dump.extend_from_slice(&bytes);
            if String::from_utf8_lossy(&env_dump).contains("ENV_CHECK_DONE") {
                break;
            }
        }
    }
    let _ = pty_ws.close(None).await;
    let env_text = String::from_utf8_lossy(&env_dump);
    assert!(
        !env_text.contains(&secret),
        "child shell environment leaked attach secret"
    );
    assert!(
        !env_text.contains(&expected_hex),
        "child shell environment leaked verifier digest"
    );

    // 6. Revoke and verify close code.
    let (status, _) = http_request(
        addr,
        "DELETE",
        "/admin/sessions/verifier-check/tools-attach",
        Some(&admin_cred),
        None,
    )
    .await;
    assert_eq!(status, 204);
    assert_eq!(mac.await.unwrap(), close_code::TOOLS_REVOKED);

    let (status, _) = http_request(
        addr,
        "DELETE",
        "/admin/sessions/verifier-check",
        Some(&admin_cred),
        None,
    )
    .await;
    assert_eq!(status, 200);

    // 7. Logs never contain plaintext secret or raw verifier digest (only fingerprint).
    let logs = log_buf.lock().unwrap().clone();
    assert!(
        logs.contains("ToolsGrantMinted"),
        "expected audit mint event in logs:\n{logs}"
    );
    assert!(
        logs.contains("ToolsAuthFailure"),
        "expected audit failure event in logs:\n{logs}"
    );
    assert!(
        logs.contains("ToolsGrantRevoked"),
        "expected audit revoke event in logs:\n{logs}"
    );
    assert!(
        !logs.contains(&secret),
        "plaintext secret leaked into runtime logs:\n{logs}"
    );
    assert!(
        !logs.contains(&expected_hex),
        "raw verifier digest leaked into runtime logs:\n{logs}"
    );

    // 8. Files under pod state dirs (HOME, TMPDIR, etc, seed) never contain secret/verifier.
    let mut files = Vec::new();
    collect_files(pod_root.path(), &mut files);
    assert!(
        !files.is_empty(),
        "expected at least config.toml in pod_root"
    );
    for file in files {
        let content = std::fs::read(&file).unwrap_or_default();
        let text = String::from_utf8_lossy(&content);
        assert!(
            !text.contains(&secret),
            "plaintext secret persisted under pod state dir: {}",
            file.display()
        );
        assert!(
            !text.contains(&verifier),
            "verifier persisted under pod state dir: {}",
            file.display()
        );
        assert!(
            !text.contains(&expected_hex),
            "raw verifier digest persisted under pod state dir: {}",
            file.display()
        );
    }
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn multi_computer_attach_aggregates_isolates_timeouts_and_revokes_independently() {
    let h = Harness::start(Duration::from_secs(60)).await;
    let token = h.create("multi").await;
    let url = h.shell_tools_url("multi", &token).await;

    let secret_a = h.mint_tools_for("multi", "mac-a").await;
    let secret_b = h.mint_tools_for("multi", "mac-b").await;

    let mac_a = fake_mac_for(h.addr, "multi", "mac-a", &secret_a, "alpha")
        .await
        .expect("mac-a attach");
    let mac_b = fake_mac_for(h.addr, "multi", "mac-b", &secret_b, "bravo")
        .await
        .expect("mac-b attach");

    // Neither computer evicted the other, and tools/list aggregates both with
    // `<computer>__<tool>` prefixes.
    let mut names = Vec::new();
    for _ in 0..50 {
        let (status, list) =
            mcp_post(&url, json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
        assert_eq!(status, 200);
        names = list["result"]["tools"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_owned())
            .collect();
        if names.len() == 7 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        names,
        vec![
            "mac-a__sys_info",
            "mac-a__echo",
            "mac-b__sys_info",
            "mac-b__echo",
            "instance_status",
            "list_computers",
            "use_computer"
        ]
    );

    // Concurrent tools/call routes to each computer independently.
    let (res_a, res_b) = tokio::join!(
        mcp_post(
            &url,
            json!({"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"mac-a__sys_info","arguments":{}}})
        ),
        mcp_post(
            &url,
            json!({"jsonrpc":"2.0","id":"b","method":"tools/call","params":{"name":"mac-b__sys_info","arguments":{}}})
        ),
    );
    assert_eq!(
        res_a.1["result"]["content"][0]["text"],
        json!("fake mac alpha")
    );
    assert_eq!(
        res_b.1["result"]["content"][0]["text"],
        json!("fake mac bravo")
    );

    // Attach a 3rd hung Mac: tools/list must still return mac-a and mac-b
    // within TOOLS_LIST_TIMEOUT (not blocked for REQUEST_TIMEOUT=120s), and a
    // slow/hung tools/call on mac-hung must not block concurrent calls on mac-b.
    let secret_hung = h.mint_tools_for("multi", "mac-hung").await;
    let mac_hung = fake_mac_hung_for(h.addr, "multi", "mac-hung", &secret_hung)
        .await
        .expect("mac-hung attach");

    let start = Instant::now();
    let (_, list_with_hung) =
        mcp_post(&url, json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})).await;
    assert!(
        start.elapsed() < Duration::from_secs(15),
        "tools/list with hung Mac took too long: {:?}",
        start.elapsed()
    );
    let list_names: Vec<&str> = list_with_hung["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(list_names.contains(&"mac-a__sys_info"));
    assert!(list_names.contains(&"mac-b__sys_info"));
    assert!(list_names.contains(&"instance_status"));

    let url_clone = url.clone();
    let hung_call = tokio::spawn(async move {
        mcp_post(&url_clone, json!({"jsonrpc":"2.0","id":"h","method":"tools/call","params":{"name":"mac-hung__sys_info","arguments":{}}})).await
    });
    let call_b_start = Instant::now();
    let (_, fast_b) = mcp_post(&url, json!({"jsonrpc":"2.0","id":"b2","method":"tools/call","params":{"name":"mac-b__echo","arguments":{"text":"still fast"}}})).await;
    assert!(call_b_start.elapsed() < Duration::from_secs(2));
    assert_eq!(fast_b["result"]["content"][0]["text"], json!("still fast"));
    hung_call.abort();

    // Revoking mac-a closes mac-a with TOOLS_REVOKED and leaves mac-b working.
    let (status, _) = h
        .admin(
            "DELETE",
            "/admin/sessions/multi/tools-attach?computer_id=mac-a",
            None,
        )
        .await;
    assert_eq!(status, 204);
    assert_eq!(mac_a.await.unwrap(), close_code::TOOLS_REVOKED);

    let (_, still_b) = mcp_post(&url, json!({"jsonrpc":"2.0","id":"b3","method":"tools/call","params":{"name":"mac-b__echo","arguments":{"text":"alive"}}})).await;
    assert_eq!(still_b["result"]["content"][0]["text"], json!("alive"));

    // Clean up remaining slots.
    h.admin(
        "DELETE",
        "/admin/sessions/multi/tools-attach?all=true",
        None,
    )
    .await;
    assert_eq!(mac_b.await.unwrap(), close_code::TOOLS_REVOKED);
    assert_eq!(mac_hung.await.unwrap(), close_code::TOOLS_REVOKED);
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn same_computer_id_second_connection_triggers_takeover_and_cleans_old_socket() {
    let h = Harness::start(Duration::from_secs(60)).await;
    let token = h.create("takeover").await;
    let url = h.shell_tools_url("takeover", &token).await;
    let secret = h.mint_tools_for("takeover", "mac-1").await;

    let first = fake_mac_for(h.addr, "takeover", "mac-1", &secret, "first")
        .await
        .expect("first attach");
    let second = fake_mac_for(h.addr, "takeover", "mac-1", &secret, "second")
        .await
        .expect("second attach");

    assert_eq!(first.await.unwrap(), close_code::TAKEOVER);

    let mut who = String::new();
    for _ in 0..50 {
        let (_, call) = mcp_post(&url, json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mac-1__sys_info","arguments":{}}})).await;
        who = call["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        if who.contains("second") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(who, "fake mac second");

    h.admin(
        "DELETE",
        "/admin/sessions/takeover/tools-attach/mac-1",
        None,
    )
    .await;
    assert_eq!(second.await.unwrap(), close_code::TOOLS_REVOKED);
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn duplicate_computer_id_contention_rate_limits_with_retry_after_recovery() {
    let h = Harness::start(Duration::from_secs(60)).await;
    h.create("storm").await;
    let secret = h.mint_tools_for("storm", "mac-dup").await;

    let mut handles = Vec::new();
    let mut advertised_retry_after = None;
    for i in 0..12 {
        let url = format!("ws://{}/tools/attach/storm/mac-dup", h.addr);
        match ws_connect_with_retry_after(&url, ("authorization", format!("Bearer {secret}"))).await
        {
            Ok(mut socket) => {
                handles.push(tokio::spawn(async move {
                    while let Some(Ok(msg)) = socket.next().await {
                        if let tungstenite::Message::Close(frame) = msg {
                            return frame.map_or(1005, |f| f.code.into());
                        }
                    }
                    1006
                }));
            }
            Err((status, retry_after)) => {
                assert_eq!(status, 429, "expected 429 rate-limit, got {status}");
                let secs = retry_after.expect("429 must include Retry-After header");
                assert!(
                    (1..=5).contains(&secs),
                    "Retry-After {secs} outside expected 1..=5 range (attempt {i})"
                );
                if advertised_retry_after.is_none() {
                    advertised_retry_after = Some(secs);
                }
            }
        }
    }
    let wait_secs = advertised_retry_after.expect("rapid duplicate reconnects must trigger 429");

    // Wait the advertised Retry-After seconds (ceil-rounded, so no second 429).
    tokio::time::sleep(Duration::from_secs(wait_secs)).await;
    let recovered = fake_mac_for(h.addr, "storm", "mac-dup", &secret, "recovered")
        .await
        .expect("attach must succeed after waiting advertised Retry-After");
    handles.push(recovered);

    // Revoke and ensure all accepted sockets exited cleanly (TAKEOVER or TOOLS_REVOKED).
    h.admin("DELETE", "/admin/sessions/storm/tools-attach/mac-dup", None)
        .await;
    for handle in handles {
        let code = handle.await.unwrap();
        assert!(
            code == close_code::TAKEOVER || code == close_code::TOOLS_REVOKED,
            "unexpected close code {code}"
        );
    }
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn offline_computer_redial_after_revoke_gets_401() {
    let h = Harness::start(Duration::from_secs(60)).await;
    let token = h.create("offline").await;
    let url = h.shell_tools_url("offline", &token).await;
    let secret = h.mint_tools_for("offline", "mac-off").await;

    // Attach once, then simulate the computer going offline by closing its WS.
    let mut socket = ws_connect(
        &format!("ws://{}/tools/attach/offline/mac-off", h.addr),
        ("authorization", format!("Bearer {secret}")),
    )
    .await
    .expect("initial attach");
    let _ = socket.close(None).await;
    drop(socket);

    // Wait briefly for the hub to observe the disconnect, then revoke while offline.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (status, _) = h
        .admin(
            "DELETE",
            "/admin/sessions/offline/tools-attach?computer_id=mac-off",
            None,
        )
        .await;
    assert_eq!(status, 204);

    // Computer wakes up / resumes and tries to redial with its old secret -> 401.
    let err = fake_mac_for(h.addr, "offline", "mac-off", &secret, "resumed")
        .await
        .err();
    assert_eq!(err, Some(401));

    // Confirm it cannot provide any tools.
    let (_, list) = mcp_post(&url, json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["instance_status", "list_computers", "use_computer"]
    );

    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn revoke_during_post_verify_window_prevents_slot_install_and_serving() {
    let h = Harness::start(Duration::from_secs(60)).await;
    let token = h.create("toctou").await;
    let url = h.shell_tools_url("toctou", &token).await;

    let secret_a = h.mint_tools_for("toctou", "mac-a").await;
    let mac_a = fake_mac_for(h.addr, "toctou", "mac-a", &secret_a, "alpha")
        .await
        .expect("mac-a attach");

    let secret_b = h.mint_tools_for("toctou", "mac-b").await;
    let (entered_rx, release_tx) = h.tools.arm_post_verify_gate();

    let addr = h.addr;
    let secret_b_clone = secret_b.clone();
    let mac_b_dial = tokio::spawn(async move {
        fake_mac_for(addr, "toctou", "mac-b", &secret_b_clone, "bravo").await
    });

    // Wait until mac-b has passed verify() and is paused before upgrade/install.
    tokio::time::timeout(IO_TIMEOUT, entered_rx)
        .await
        .expect("gate entered")
        .expect("entered sender");

    // Revoke mac-b inside the verify->install window.
    let (status, _) = h
        .admin("DELETE", "/admin/sessions/toctou/tools-attach/mac-b", None)
        .await;
    assert_eq!(status, 204);

    // Release the upgrade; serve_attached must reject installation with TOOLS_REVOKED (4010).
    let _ = release_tx.send(());
    let handle = mac_b_dial
        .await
        .unwrap()
        .expect("upgrade completes and closes with TOOLS_REVOKED");
    let code = tokio::time::timeout(IO_TIMEOUT, handle)
        .await
        .expect("revoked socket closes")
        .unwrap();
    assert_eq!(code, close_code::TOOLS_REVOKED);

    // mac-b must never appear in tools/list and must serve no calls; mac-a is unaffected.
    let (_, list) = mcp_post(&url, json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
    let list_names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(!list_names.iter().any(|n| n.starts_with("mac-b__")));
    assert!(list_names.contains(&"mac-a__sys_info"));

    let (_, call_b) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"mac-b__sys_info","arguments":{}}}),
    )
    .await;
    assert_eq!(call_b["result"]["isError"], json!(true));

    let (_, call_a) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mac-a__sys_info","arguments":{}}}),
    )
    .await;
    assert_eq!(
        call_a["result"]["content"][0]["text"],
        json!("fake mac alpha")
    );

    h.admin("DELETE", "/admin/sessions/toctou/tools-attach/mac-a", None)
        .await;
    assert_eq!(mac_a.await.unwrap(), close_code::TOOLS_REVOKED);
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn default_slot_double_underscore_tools_do_not_misroute_to_named_slot() {
    let h = Harness::start(Duration::from_secs(60)).await;
    let token = h.create("dunder").await;
    let url = h.shell_tools_url("dunder", &token).await;

    let secret_def = h.mint_tools("dunder").await;
    let secret_b = h.mint_tools_for("dunder", "mac-b").await;

    let mac_def = fake_mac_with_tools(
        &format!("ws://{}/tools/attach/dunder", h.addr),
        &secret_def,
        "def",
        vec!["legacy__tool".into(), "mac-b__exec".into()],
    )
    .await
    .expect("default attach");
    let mac_b = fake_mac_with_tools(
        &format!("ws://{}/tools/attach/dunder/mac-b", h.addr),
        &secret_b,
        "mac-b",
        vec!["exec".into()],
    )
    .await
    .expect("mac-b attach");

    let (_, list) = mcp_post(&url, json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
    let list_names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(list_names.contains(&"sys_info"));
    assert!(list_names.contains(&"default__legacy__tool"));
    assert!(list_names.contains(&"default__mac-b__exec"));
    assert!(list_names.contains(&"mac-b__exec"));

    // Default tools with `__` reach default with their full original name.
    let (_, res_legacy) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"default__legacy__tool","arguments":{}}}),
    )
    .await;
    assert_eq!(
        res_legacy["result"]["content"][0]["text"],
        json!("def:legacy__tool")
    );

    let (_, res_def_exec) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"default__mac-b__exec","arguments":{}}}),
    )
    .await;
    assert_eq!(
        res_def_exec["result"]["content"][0]["text"],
        json!("def:mac-b__exec")
    );

    // Named slot's tool reaches mac-b with `exec`.
    let (_, res_b_exec) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"mac-b__exec","arguments":{}}}),
    )
    .await;
    assert_eq!(
        res_b_exec["result"]["content"][0]["text"],
        json!("mac-b:exec")
    );

    // Unprefixed `legacy__tool` fails closed (never silently crosses machines).
    let (_, res_unprefixed) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"legacy__tool","arguments":{}}}),
    )
    .await;
    assert_eq!(res_unprefixed["result"]["isError"], json!(true));

    h.admin(
        "DELETE",
        "/admin/sessions/dunder/tools-attach?all=true",
        None,
    )
    .await;
    assert_eq!(mac_def.await.unwrap(), close_code::TOOLS_REVOKED);
    assert_eq!(mac_b.await.unwrap(), close_code::TOOLS_REVOKED);
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn legacy_delete_without_selector_revokes_only_default_slot() {
    let h = Harness::start(Duration::from_secs(60)).await;
    let token = h.create("legdel").await;
    let url = h.shell_tools_url("legdel", &token).await;

    let secret_def = h.mint_tools("legdel").await;
    let secret_a = h.mint_tools_for("legdel", "mac-a").await;

    let mac_def = fake_mac_url(
        format!("ws://{}/tools/attach/legdel", h.addr),
        &secret_def,
        "default",
        false,
    )
    .await
    .expect("default attach");
    let mac_a = fake_mac_for(h.addr, "legdel", "mac-a", &secret_a, "alpha")
        .await
        .expect("mac-a attach");

    // Selector-less legacy DELETE revokes ONLY default; mac-a stays attached and serving.
    let (status, _) = h
        .admin("DELETE", "/admin/sessions/legdel/tools-attach", None)
        .await;
    assert_eq!(status, 204);
    assert_eq!(mac_def.await.unwrap(), close_code::TOOLS_REVOKED);

    let (_, res_a) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mac-a__sys_info","arguments":{}}}),
    )
    .await;
    assert_eq!(
        res_a["result"]["content"][0]["text"],
        json!("fake mac alpha")
    );

    h.admin(
        "DELETE",
        "/admin/sessions/legdel/tools-attach?all=true",
        None,
    )
    .await;
    assert_eq!(mac_a.await.unwrap(), close_code::TOOLS_REVOKED);
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn unknown_method_without_default_slot_returns_deterministic_method_not_found() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn fake_mac_counting_unknown(
        url: String,
        secret: &str,
        label: &str,
        unknown_count: Arc<AtomicUsize>,
    ) -> Result<tokio::task::JoinHandle<u16>, u16> {
        let label = label.to_owned();
        let mut socket = ws_connect(&url, ("authorization", format!("Bearer {secret}"))).await?;
        Ok(tokio::spawn(async move {
            loop {
                let message = match tokio::time::timeout(IO_TIMEOUT, socket.next()).await {
                    Ok(Some(Ok(msg))) => msg,
                    Ok(Some(Err(_))) | Ok(None) => return 1006,
                    Err(_) => return 0,
                };
                let text = match message {
                    tungstenite::Message::Text(text) => text.to_string(),
                    tungstenite::Message::Close(Some(frame)) => return frame.code.into(),
                    tungstenite::Message::Close(None) => return 1005,
                    tungstenite::Message::Ping(payload) => {
                        let _ = socket.send(tungstenite::Message::Pong(payload)).await;
                        continue;
                    }
                    _ => continue,
                };
                let request: Value = serde_json::from_str(&text).unwrap();
                let Some(id) = request.get("id").cloned() else {
                    continue;
                };
                let method = request["method"].as_str().unwrap_or_default();
                let result = match method {
                    "initialize" => json!({
                        "protocolVersion": "2025-06-18",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "fake-mac", "version": label }
                    }),
                    "tools/list" => json!({ "tools": [
                        { "name": "sys_info", "description": "who am I", "inputSchema": { "type": "object" } }
                    ]}),
                    "tools/call" => {
                        let name = request["params"]["name"].as_str().unwrap_or_default();
                        let text = format!("{label}:{name}");
                        json!({ "content": [{ "type": "text", "text": text }], "isError": false })
                    }
                    _ => {
                        unknown_count.fetch_add(1, Ordering::SeqCst);
                        let reply = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32099, "message": "fake-mac-unknown" }
                        });
                        let _ = socket
                            .send(tungstenite::Message::Text(reply.to_string().into()))
                            .await;
                        continue;
                    }
                };
                let reply = json!({ "jsonrpc": "2.0", "id": id, "result": result });
                if socket
                    .send(tungstenite::Message::Text(reply.to_string().into()))
                    .await
                    .is_err()
                {
                    return 1006;
                }
            }
        }))
    }

    let h = Harness::start(Duration::from_secs(60)).await;
    let token = h.create("unkmeth").await;
    let url = h.shell_tools_url("unkmeth", &token).await;

    let secret_a = h.mint_tools_for("unkmeth", "mac-a").await;
    let secret_b = h.mint_tools_for("unkmeth", "mac-b").await;
    let count_a = Arc::new(AtomicUsize::new(0));
    let count_b = Arc::new(AtomicUsize::new(0));
    let mac_a = fake_mac_counting_unknown(
        format!("ws://{}/tools/attach/unkmeth/mac-a", h.addr),
        &secret_a,
        "alpha",
        Arc::clone(&count_a),
    )
    .await
    .expect("mac-a");
    let mac_b = fake_mac_counting_unknown(
        format!("ws://{}/tools/attach/unkmeth/mac-b", h.addr),
        &secret_b,
        "bravo",
        Arc::clone(&count_b),
    )
    .await
    .expect("mac-b");

    // Wait until both named slots are installed and visible in tools/list.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let (_, list) = mcp_post(
            &url,
            json!({"jsonrpc":"2.0","id":100,"method":"tools/list"}),
        )
        .await;
        let names: Vec<&str> = list["result"]["tools"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|t| t["name"].as_str())
            .collect();
        if names.contains(&"mac-a__sys_info") && names.contains(&"mac-b__sys_info") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for both mac-a__sys_info and mac-b__sys_info: {names:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let (_, r1) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":1,"method":"resources/list"}),
    )
    .await;
    let (_, r2) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":2,"method":"resources/list"}),
    )
    .await;
    assert_eq!(r1["error"]["code"], json!(-32601), "r1: {r1}");
    assert_eq!(r2["error"]["code"], json!(-32601), "r2: {r2}");
    assert!(
        r1["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("no computer is selected or attached to this session"),
        "unexpected r1 message: {r1}"
    );
    assert!(
        r2["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("no computer is selected or attached to this session"),
        "unexpected r2 message: {r2}"
    );
    assert_eq!(
        count_a.load(Ordering::SeqCst),
        0,
        "mac-a should not receive unknown method"
    );
    assert_eq!(
        count_b.load(Ordering::SeqCst),
        0,
        "mac-b should not receive unknown method"
    );

    h.admin(
        "DELETE",
        "/admin/sessions/unkmeth/tools-attach?all=true",
        None,
    )
    .await;
    assert_eq!(mac_a.await.unwrap(), close_code::TOOLS_REVOKED);
    assert_eq!(mac_b.await.unwrap(), close_code::TOOLS_REVOKED);
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn revoke_closes_backpressured_socket() {
    let h = Harness::start(Duration::from_secs(60)).await;
    let token = h.create("bp").await;
    let url = h.shell_tools_url("bp", &token).await;
    let secret = h.mint_tools_for("bp", "mac-bp").await;

    // Connect a fake Mac that NEVER reads from its socket after handshake.
    let mut socket = ws_connect(
        &format!("ws://{}/tools/attach/bp/mac-bp", h.addr),
        ("authorization", format!("Bearer {secret}")),
    )
    .await
    .expect("attach");

    // Flood outbound requests to fill `to_mac` queue (MAX_INFLIGHT_PER_SESSION = 64).
    let mut inflight = Vec::new();
    for i in 0..64 {
        let u = url.clone();
        inflight.push(tokio::spawn(async move {
            mcp_post(
                &u,
                json!({"jsonrpc":"2.0","id":i,"method":"tools/call","params":{"name":"mac-bp__sys_info","arguments":{}}}),
            )
            .await
        }));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Revoke while the queue is backpressured and the Mac is not reading.
    let start = Instant::now();
    let (status, _) = h
        .admin("DELETE", "/admin/sessions/bp/tools-attach/mac-bp", None)
        .await;
    assert_eq!(status, 204);

    // Every pending loopback call must fail promptly (not hang until REQUEST_TIMEOUT).
    for call in inflight {
        let (_, resp) = tokio::time::timeout(Duration::from_secs(5), call)
            .await
            .expect("inflight call must unblock on revoke")
            .unwrap();
        assert!(
            resp["error"]["code"].is_i64() || resp["result"]["isError"] == json!(true),
            "expected JSON-RPC error or tool isError after revoke: {resp}"
        );
    }
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "revoke on backpressured socket took too long: {:?}",
        start.elapsed()
    );

    // Now drain the Mac's read side: it must observe close/EOF within bounded time.
    let closed_or_eof = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(Ok(msg)) = socket.next().await {
            if matches!(msg, tungstenite::Message::Close(_)) {
                return true;
            }
        }
        true
    })
    .await
    .expect("backpressured socket must close within bounded time");
    assert!(closed_or_eof);

    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn mixed_default_and_named_slots_attach_and_route_independently() {
    let h = Harness::start(Duration::from_secs(60)).await;
    let token = h.create("mixed").await;
    let url = h.shell_tools_url("mixed", &token).await;

    let secret_def = h.mint_tools("mixed").await;
    let secret_b = h.mint_tools_for("mixed", "mac-b").await;
    let mac_def = fake_mac_url(
        format!("ws://{}/tools/attach/mixed", h.addr),
        &secret_def,
        "def",
        false,
    )
    .await
    .expect("default attach");
    let mac_b = fake_mac_for(h.addr, "mixed", "mac-b", &secret_b, "bravo")
        .await
        .expect("mac-b attach");

    let (_, list) = mcp_post(&url, json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"sys_info"));
    assert!(names.contains(&"mac-b__sys_info"));
    assert!(names.contains(&"instance_status"));

    let (_, r_def) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sys_info","arguments":{}}}),
    )
    .await;
    assert_eq!(r_def["result"]["content"][0]["text"], json!("fake mac def"));

    let (_, r_b) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mac-b__sys_info","arguments":{}}}),
    )
    .await;
    assert_eq!(r_b["result"]["content"][0]["text"], json!("fake mac bravo"));

    // F8: instance_status `computers` array shape when multiple slots are attached.
    let (_, status_resp) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"instance_status","arguments":{}}}),
    )
    .await;
    let sc = &status_resp["result"]["structuredContent"];
    assert_eq!(sc["attached"], json!(true));
    assert_eq!(sc["session"], json!("mixed"));
    let computers = sc["computers"].as_array().expect("computers array");
    assert_eq!(computers.len(), 2);
    let comp_ids: Vec<&str> = computers
        .iter()
        .map(|c| c["computer_id"].as_str().unwrap())
        .collect();
    assert!(comp_ids.contains(&"default"));
    assert!(comp_ids.contains(&"mac-b"));
    for comp in computers {
        assert_eq!(comp["attached"], json!(true));
        assert!(comp["grant_expires_in_secs"].is_u64());
    }

    h.admin(
        "DELETE",
        "/admin/sessions/mixed/tools-attach?all=true",
        None,
    )
    .await;
    assert_eq!(mac_def.await.unwrap(), close_code::TOOLS_REVOKED);
    assert_eq!(mac_b.await.unwrap(), close_code::TOOLS_REVOKED);
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn invalid_computer_id_http_layer_returns_400_admin_and_401_attach() {
    let h = Harness::start(Duration::from_secs(60)).await;
    h.create("badid").await;

    for bad in ["bad__id", "bad.id"] {
        let (st_mint, _) = h
            .admin(
                "POST",
                "/admin/sessions/badid/tools-attach",
                Some(&format!(r#"{{"computer_id":"{bad}"}}"#)),
            )
            .await;
        assert_eq!(st_mint, 400, "mint with {bad:?} must return 400");

        let (st_del_q, _) = h
            .admin(
                "DELETE",
                &format!("/admin/sessions/badid/tools-attach?computer_id={bad}"),
                None,
            )
            .await;
        assert_eq!(st_del_q, 400, "delete query with {bad:?} must return 400");

        let (st_del_p, _) = h
            .admin(
                "DELETE",
                &format!("/admin/sessions/badid/tools-attach/{bad}"),
                None,
            )
            .await;
        assert_eq!(st_del_p, 400, "delete path with {bad:?} must return 400");

        let ws_err = ws_connect(
            &format!("ws://{}/tools/attach/badid/{bad}", h.addr),
            ("authorization", "Bearer dummy".to_owned()),
        )
        .await
        .err();
        assert_eq!(ws_err, Some(401), "attach with {bad:?} must return 401");
    }

    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn redial_hint_returned_when_only_named_slot_holds_grant() {
    let h = Harness::start(Duration::from_secs(60)).await;
    let token = h.create("hintonly").await;
    let url = h.shell_tools_url("hintonly", &token).await;

    let _secret = h.mint_tools_for("hintonly", "mac-only").await;

    let (_, call_named) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mac-only__sys_info","arguments":{}}}),
    )
    .await;
    assert_eq!(call_named["result"]["isError"], json!(true));
    assert_eq!(
        call_named["result"]["content"][0]["text"],
        json!(openab_pty::tools::REDIAL_HINT)
    );

    let (_, call_unprefixed) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sys_info","arguments":{}}}),
    )
    .await;
    assert_eq!(call_unprefixed["result"]["isError"], json!(true));
    assert_eq!(
        call_unprefixed["result"]["content"][0]["text"],
        json!(openab_pty::tools::REDIAL_HINT)
    );

    let (_, status_resp) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"instance_status","arguments":{}}}),
    )
    .await;
    let sc = &status_resp["result"]["structuredContent"];
    assert_eq!(sc["attached"], json!(false));
    assert_eq!(sc["grant_pending"], json!(true));
    assert_eq!(sc["hint"], json!(openab_pty::tools::REDIAL_HINT));

    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn delete_all_and_computer_id_returns_400_without_revoking_either_slot() {
    let h = Harness::start(Duration::from_secs(60)).await;
    let token = h.create("mutexcl").await;
    let url = h.shell_tools_url("mutexcl", &token).await;

    let secret_def = h.mint_tools("mutexcl").await;
    let secret_a = h.mint_tools_for("mutexcl", "mac-a").await;
    let mac_def = fake_mac_url(
        format!("ws://{}/tools/attach/mutexcl", h.addr),
        &secret_def,
        "def",
        false,
    )
    .await
    .expect("default attach");
    let mac_a = fake_mac_for(h.addr, "mutexcl", "mac-a", &secret_a, "alpha")
        .await
        .expect("mac-a attach");

    let (status, body) = h
        .admin(
            "DELETE",
            "/admin/sessions/mutexcl/tools-attach?all=true&computer_id=mac-a",
            None,
        )
        .await;
    assert_eq!(status, 400, "expected 400 Bad Request, got {body}");

    // Neither slot's grant or socket was revoked.
    let (_, res_def) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sys_info","arguments":{}}}),
    )
    .await;
    assert_eq!(
        res_def["result"]["content"][0]["text"],
        json!("fake mac def")
    );

    let (_, res_a) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"mac-a__sys_info","arguments":{}}}),
    )
    .await;
    assert_eq!(
        res_a["result"]["content"][0]["text"],
        json!("fake mac alpha")
    );

    h.admin(
        "DELETE",
        "/admin/sessions/mutexcl/tools-attach?all=true",
        None,
    )
    .await;
    assert_eq!(mac_def.await.unwrap(), close_code::TOOLS_REVOKED);
    assert_eq!(mac_a.await.unwrap(), close_code::TOOLS_REVOKED);
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn discovery_list_use_bare_and_prefixed_routing_in_same_session() {
    let h = Harness::start(Duration::from_secs(60)).await;
    let token = h.create("disc1").await;
    let url = h.shell_tools_url("disc1", &token).await;

    let secret_a = h.mint_tools_for("disc1", "mac-a").await;
    let secret_b = h.mint_tools_for("disc1", "mac-b").await;
    let mac_a = fake_mac_for(h.addr, "disc1", "mac-a", &secret_a, "alpha")
        .await
        .expect("mac-a attach");
    let mac_b = fake_mac_for(h.addr, "disc1", "mac-b", &secret_b, "bravo")
        .await
        .expect("mac-b attach");

    // 1. list_computers returns both attached computers, neither selected yet.
    let (_, list_comp) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_computers","arguments":{}}}),
    )
    .await;
    let sc = &list_comp["result"]["structuredContent"];
    assert_eq!(sc["selected_computer"], Value::Null);
    let comps = sc["computers"].as_array().unwrap();
    assert_eq!(comps.len(), 2);
    assert_eq!(comps[0]["computer_id"], json!("mac-a"));
    assert_eq!(comps[0]["attached"], json!(true));
    assert_eq!(comps[0]["selected"], json!(false));
    assert!(comps[0]["grant_expires_in_secs"].is_u64());
    assert_eq!(comps[1]["computer_id"], json!("mac-b"));
    assert_eq!(comps[1]["attached"], json!(true));
    assert_eq!(comps[1]["selected"], json!(false));

    // 2. Bare-name call before use_computer fails closed.
    let (_, bare_before) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sys_info","arguments":{}}}),
    )
    .await;
    assert_eq!(bare_before["result"]["isError"], json!(true));
    let err_text = bare_before["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(err_text.contains("list_computers"));
    assert!(err_text.contains("use_computer"));

    // 3. use_computer("mac-a") selects mac-a; bare-name call routes to mac-a.
    let (_, use_a) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"use_computer","arguments":{"computer_id":"mac-a"}}}),
    )
    .await;
    assert_eq!(use_a["result"]["isError"], json!(false));
    assert_eq!(
        use_a["result"]["structuredContent"]["computer_id"],
        json!("mac-a")
    );

    let (_, bare_a) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sys_info","arguments":{}}}),
    )
    .await;
    assert_eq!(
        bare_a["result"]["content"][0]["text"],
        json!("fake mac alpha")
    );

    // 4. Prefixed mac-b__sys_info in the same session routes to mac-b without
    //    changing the selected computer.
    let (_, pref_b) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"mac-b__sys_info","arguments":{}}}),
    )
    .await;
    assert_eq!(
        pref_b["result"]["content"][0]["text"],
        json!("fake mac bravo")
    );

    // list_computers reflects mac-a selected and cached sys_info for mac-a.
    let (_, list_after) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"list_computers","arguments":{}}}),
    )
    .await;
    let sc_after = &list_after["result"]["structuredContent"];
    assert_eq!(sc_after["selected_computer"], json!("mac-a"));
    assert_eq!(sc_after["computers"][0]["selected"], json!(true));
    assert_eq!(
        sc_after["computers"][0]["sys_info"],
        json!("fake mac alpha")
    );
    assert_eq!(sc_after["computers"][1]["selected"], json!(false));

    h.admin(
        "DELETE",
        "/admin/sessions/disc1/tools-attach?all=true",
        None,
    )
    .await;
    assert_eq!(mac_a.await.unwrap(), close_code::TOOLS_REVOKED);
    assert_eq!(mac_b.await.unwrap(), close_code::TOOLS_REVOKED);
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn selection_invalidated_on_grant_revoke_and_fails_closed() {
    let h = Harness::start(Duration::from_secs(60)).await;
    let token = h.create("revksel").await;
    let url = h.shell_tools_url("revksel", &token).await;

    let secret_a = h.mint_tools_for("revksel", "mac-a").await;
    let secret_b = h.mint_tools_for("revksel", "mac-b").await;
    let mac_a = fake_mac_for(h.addr, "revksel", "mac-a", &secret_a, "alpha")
        .await
        .expect("mac-a attach");
    let mac_b = fake_mac_for(h.addr, "revksel", "mac-b", &secret_b, "bravo")
        .await
        .expect("mac-b attach");

    let (_, use_a) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"use_computer","arguments":{"computer_id":"mac-a"}}}),
    )
    .await;
    assert_eq!(use_a["result"]["isError"], json!(false));

    let (_, bare_ok) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sys_info","arguments":{}}}),
    )
    .await;
    assert_eq!(
        bare_ok["result"]["content"][0]["text"],
        json!("fake mac alpha")
    );

    // Revoke mac-a only.
    let (st, _) = h
        .admin("DELETE", "/admin/sessions/revksel/tools-attach/mac-a", None)
        .await;
    assert_eq!(st, 204);
    assert_eq!(mac_a.await.unwrap(), close_code::TOOLS_REVOKED);

    // Bare-name call must fail closed now.
    let (_, bare_after_revoke) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sys_info","arguments":{}}}),
    )
    .await;
    assert_eq!(bare_after_revoke["result"]["isError"], json!(true));
    let err_text = bare_after_revoke["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(err_text.contains("list_computers"));
    assert!(err_text.contains("use_computer"));

    // Prefixed mac-b__sys_info still works.
    let (_, pref_b) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"mac-b__sys_info","arguments":{}}}),
    )
    .await;
    assert_eq!(
        pref_b["result"]["content"][0]["text"],
        json!("fake mac bravo")
    );

    h.admin(
        "DELETE",
        "/admin/sessions/revksel/tools-attach?all=true",
        None,
    )
    .await;
    assert_eq!(mac_b.await.unwrap(), close_code::TOOLS_REVOKED);
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn bare_vs_prefixed_routing_in_same_session_does_not_collide() {
    let h = Harness::start(Duration::from_secs(60)).await;
    let token = h.create("shared").await;
    let url = h.shell_tools_url("shared", &token).await;

    let secret_a = h.mint_tools_for("shared", "mac-a").await;
    let secret_b = h.mint_tools_for("shared", "mac-b").await;
    let mac_a = fake_mac_for(h.addr, "shared", "mac-a", &secret_a, "alpha")
        .await
        .expect("mac-a attach");
    let mac_b = fake_mac_for(h.addr, "shared", "mac-b", &secret_b, "bravo")
        .await
        .expect("mac-b attach");

    // Caller A selects mac-a.
    let (_, use_a) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"use_computer","arguments":{"computer_id":"mac-a"}}}),
    )
    .await;
    assert_eq!(use_a["result"]["isError"], json!(false));

    // Caller A uses bare names while Caller B concurrently uses mac-b__ prefixed channel.
    let url_a = url.clone();
    let url_b = url.clone();
    let (res_a, res_b) = tokio::join!(
        async move {
            let mut out = Vec::new();
            for i in 0..5 {
                let (_, r) = mcp_post(
                    &url_a,
                    json!({"jsonrpc":"2.0","id":100+i,"method":"tools/call","params":{"name":"sys_info","arguments":{}}}),
                )
                .await;
                out.push(
                    r["result"]["content"][0]["text"]
                        .as_str()
                        .unwrap()
                        .to_owned(),
                );
            }
            out
        },
        async move {
            let mut out = Vec::new();
            for i in 0..5 {
                let (_, r) = mcp_post(
                    &url_b,
                    json!({"jsonrpc":"2.0","id":200+i,"method":"tools/call","params":{"name":"mac-b__sys_info","arguments":{}}}),
                )
                .await;
                out.push(
                    r["result"]["content"][0]["text"]
                        .as_str()
                        .unwrap()
                        .to_owned(),
                );
            }
            out
        }
    );
    assert!(res_a.iter().all(|t| t == "fake mac alpha"));
    assert!(res_b.iter().all(|t| t == "fake mac bravo"));

    h.admin(
        "DELETE",
        "/admin/sessions/shared/tools-attach?all=true",
        None,
    )
    .await;
    assert_eq!(mac_a.await.unwrap(), close_code::TOOLS_REVOKED);
    assert_eq!(mac_b.await.unwrap(), close_code::TOOLS_REVOKED);
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn switchable_tools_list_modes_always_prefixed_vs_dynamic_list_changed() {
    use openab_pty::tools::ToolsListMode;

    // Part A: AlwaysPrefixed mode
    {
        let h =
            Harness::start_with_list_mode(Duration::from_secs(60), ToolsListMode::AlwaysPrefixed)
                .await;
        let token = h.create("modepref").await;
        let url = h.shell_tools_url("modepref", &token).await;

        let secret_a = h.mint_tools_for("modepref", "mac-a").await;
        let secret_b = h.mint_tools_for("modepref", "mac-b").await;
        let mac_a = fake_mac_for(h.addr, "modepref", "mac-a", &secret_a, "alpha")
            .await
            .expect("mac-a attach");
        let mac_b = fake_mac_for(h.addr, "modepref", "mac-b", &secret_b, "bravo")
            .await
            .expect("mac-b attach");

        let (_, list) = mcp_post(&url, json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
        let names: Vec<&str> = list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"instance_status"));
        assert!(names.contains(&"list_computers"));
        assert!(names.contains(&"use_computer"));
        assert!(names.contains(&"mac-a__sys_info"));
        assert!(names.contains(&"mac-b__sys_info"));
        assert!(!names.contains(&"sys_info"));

        // use_computer sets bare-name routing target even in AlwaysPrefixed mode.
        let (_, use_a) = mcp_post(
            &url,
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"use_computer","arguments":{"computer_id":"mac-a"}}}),
        )
        .await;
        assert_eq!(
            use_a["result"]["structuredContent"]["list_changed_notified"],
            json!(false)
        );
        let (_, bare_a) = mcp_post(
            &url,
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sys_info","arguments":{}}}),
        )
        .await;
        assert_eq!(
            bare_a["result"]["content"][0]["text"],
            json!("fake mac alpha")
        );

        h.admin(
            "DELETE",
            "/admin/sessions/modepref/tools-attach?all=true",
            None,
        )
        .await;
        assert_eq!(mac_a.await.unwrap(), close_code::TOOLS_REVOKED);
        assert_eq!(mac_b.await.unwrap(), close_code::TOOLS_REVOKED);
        h.shutdown().await;
    }

    // Part B: DynamicListChanged mode (Q3 hybrid)
    {
        let h = Harness::start_with_list_mode(
            Duration::from_secs(60),
            ToolsListMode::DynamicListChanged,
        )
        .await;
        let token = h.create("modedyn").await;
        let url = h.shell_tools_url("modedyn", &token).await;

        let secret_a = h.mint_tools_for("modedyn", "mac-a").await;
        let secret_b = h.mint_tools_for("modedyn", "mac-b").await;
        let mac_a = fake_mac_for(h.addr, "modedyn", "mac-a", &secret_a, "alpha")
            .await
            .expect("mac-a attach");
        let mac_b = fake_mac_for(h.addr, "modedyn", "mac-b", &secret_b, "bravo")
            .await
            .expect("mac-b attach");

        // Open SSE notification stream on GET /mcp/{session}/{key}.
        let path = url
            .strip_prefix(&format!("http://{}", h.tools_addr))
            .expect("tools url path")
            .to_owned();
        let mut sse_stream = tokio::net::TcpStream::connect(h.tools_addr).await.unwrap();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nAccept: text/event-stream\r\nConnection: keep-alive\r\n\r\n",
            h.tools_addr
        );
        sse_stream.write_all(req.as_bytes()).await.unwrap();
        let mut hdr_buf = vec![0u8; 512];
        let n = tokio::time::timeout(IO_TIMEOUT, sse_stream.read(&mut hdr_buf))
            .await
            .unwrap()
            .unwrap();
        let hdr_str = String::from_utf8_lossy(&hdr_buf[..n]);
        assert!(
            hdr_str.starts_with("HTTP/1.1 200"),
            "expected 200 SSE response, got: {hdr_str}"
        );

        // Before use_computer: only discovery tools are listed.
        let (_, list_before) =
            mcp_post(&url, json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
        let names_before: Vec<&str> = list_before["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names_before,
            vec!["instance_status", "list_computers", "use_computer"]
        );

        // Select mac-a -> emits notifications/tools/list_changed and exposes bare-name tools.
        let (_, use_a) = mcp_post(
            &url,
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"use_computer","arguments":{"computer_id":"mac-a"}}}),
        )
        .await;
        assert_eq!(
            use_a["result"]["structuredContent"]["list_changed_notified"],
            json!(true)
        );

        let mut sse_buf = vec![0u8; 1024];
        let sse_n = tokio::time::timeout(IO_TIMEOUT, sse_stream.read(&mut sse_buf))
            .await
            .unwrap()
            .unwrap();
        let sse_chunk = String::from_utf8_lossy(&sse_buf[..sse_n]);
        assert!(
            sse_chunk.contains("notifications/tools/list_changed"),
            "expected list_changed notification in SSE stream, got: {sse_chunk}"
        );

        let (_, list_after) =
            mcp_post(&url, json!({"jsonrpc":"2.0","id":3,"method":"tools/list"})).await;
        let names_after: Vec<&str> = list_after["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert!(names_after.contains(&"sys_info"));
        assert!(names_after.contains(&"instance_status"));
        assert!(names_after.contains(&"list_computers"));
        assert!(names_after.contains(&"use_computer"));
        assert!(!names_after.contains(&"mac-a__sys_info"));
        assert!(!names_after.contains(&"mac-b__sys_info"));

        // Bare-name call goes to mac-a; prefixed mac-b__sys_info still works statelessly.
        let (_, bare_a) = mcp_post(
            &url,
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sys_info","arguments":{}}}),
        )
        .await;
        assert_eq!(
            bare_a["result"]["content"][0]["text"],
            json!("fake mac alpha")
        );
        let (_, pref_b) = mcp_post(
            &url,
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"mac-b__sys_info","arguments":{}}}),
        )
        .await;
        assert_eq!(
            pref_b["result"]["content"][0]["text"],
            json!("fake mac bravo")
        );

        h.admin(
            "DELETE",
            "/admin/sessions/modedyn/tools-attach?all=true",
            None,
        )
        .await;
        assert_eq!(mac_a.await.unwrap(), close_code::TOOLS_REVOKED);
        assert_eq!(mac_b.await.unwrap(), close_code::TOOLS_REVOKED);
        h.shutdown().await;
    }
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn invalidated_selection_never_falls_back_to_default_slot() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Helper: spawn a fake Mac that counts every tools/call it receives.
    async fn counting_fake_mac(
        url: String,
        secret: &str,
        label: &str,
        calls: Arc<AtomicUsize>,
    ) -> Result<tokio::task::JoinHandle<u16>, u16> {
        let mut socket = ws_connect(&url, ("authorization", format!("Bearer {secret}"))).await?;
        let label = label.to_owned();
        Ok(tokio::spawn(async move {
            loop {
                let Some(Ok(msg)) = socket.next().await else {
                    return 1006;
                };
                let text = match msg {
                    tungstenite::Message::Text(t) => t,
                    tungstenite::Message::Close(Some(f)) => return f.code.into(),
                    tungstenite::Message::Close(None) => return 1005,
                    tungstenite::Message::Ping(p) => {
                        let _ = socket.send(tungstenite::Message::Pong(p)).await;
                        continue;
                    }
                    _ => continue,
                };
                let req: Value = serde_json::from_str(&text).unwrap();
                let Some(id) = req.get("id").cloned() else {
                    continue;
                };
                let result = match req["method"].as_str().unwrap_or_default() {
                    "initialize" => json!({
                        "protocolVersion": "2025-06-18",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "fake-mac", "version": label }
                    }),
                    "tools/list" => json!({
                        "tools": [
                            { "name": "sys_info", "description": "who am I", "inputSchema": { "type": "object" } }
                        ]
                    }),
                    "tools/call" => {
                        calls.fetch_add(1, Ordering::SeqCst);
                        json!({ "content": [{ "type": "text", "text": format!("fake mac {label}") }], "isError": false })
                    }
                    _ => continue,
                };
                let reply = json!({ "jsonrpc": "2.0", "id": id, "result": result });
                if socket
                    .send(tungstenite::Message::Text(reply.to_string().into()))
                    .await
                    .is_err()
                {
                    return 1006;
                }
            }
        }))
    }

    // 1. Revoke invalidation + 2. Rotate (re-mint) invalidation.
    {
        let h = Harness::start(Duration::from_secs(60)).await;
        let token = h.create("f1inv").await;
        let url = h.shell_tools_url("f1inv", &token).await;

        let default_calls = Arc::new(AtomicUsize::new(0));
        let secret_def = h.mint_tools("f1inv").await;
        let mac_def = counting_fake_mac(
            format!("ws://{}/tools/attach/f1inv", h.addr),
            &secret_def,
            "def",
            default_calls.clone(),
        )
        .await
        .expect("default attach");

        let secret_a = h.mint_tools_for("f1inv", "mac-a").await;
        let mac_a = fake_mac_for(h.addr, "f1inv", "mac-a", &secret_a, "alpha")
            .await
            .expect("mac-a attach");

        // Select mac-a.
        let (_, use_a) = mcp_post(
            &url,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"use_computer","arguments":{"computer_id":"mac-a"}}}),
        )
        .await;
        assert_eq!(use_a["result"]["isError"], json!(false));

        // (1) Revoke mac-a -> bare-name call must fail closed and default receives 0 calls.
        let (st, _) = h
            .admin("DELETE", "/admin/sessions/f1inv/tools-attach/mac-a", None)
            .await;
        assert_eq!(st, 204);
        assert_eq!(mac_a.await.unwrap(), close_code::TOOLS_REVOKED);

        let (_, bare_after_revoke) = mcp_post(
            &url,
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sys_info","arguments":{}}}),
        )
        .await;
        assert_eq!(bare_after_revoke["result"]["isError"], json!(true));
        assert_eq!(default_calls.load(Ordering::SeqCst), 0);

        // (2) Re-mint & attach mac-a, select it, then rotate/re-mint mac-a ->
        // epoch changes, selection is invalidated, bare-name call fails closed.
        let secret_a2 = h.mint_tools_for("f1inv", "mac-a").await;
        let mac_a2 = fake_mac_for(h.addr, "f1inv", "mac-a", &secret_a2, "alpha2")
            .await
            .expect("mac-a reattach");
        let (_, use_a2) = mcp_post(
            &url,
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"use_computer","arguments":{"computer_id":"mac-a"}}}),
        )
        .await;
        assert_eq!(use_a2["result"]["isError"], json!(false));

        // Rotate grant for mac-a (new epoch).
        let _secret_a3 = h.mint_tools_for("f1inv", "mac-a").await;
        let (_, bare_after_rotate) = mcp_post(
            &url,
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sys_info","arguments":{}}}),
        )
        .await;
        assert_eq!(bare_after_rotate["result"]["isError"], json!(true));
        assert_eq!(default_calls.load(Ordering::SeqCst), 0);

        h.admin(
            "DELETE",
            "/admin/sessions/f1inv/tools-attach?all=true",
            None,
        )
        .await;
        assert_eq!(mac_def.await.unwrap(), close_code::TOOLS_REVOKED);
        assert_eq!(mac_a2.await.unwrap(), close_code::TOOLS_REVOKED);
        h.shutdown().await;
    }

    // 3. Expiry invalidation (with default still attached and valid).
    {
        let h = Harness::start(Duration::from_secs(60)).await;
        let token = h.create("f1exp").await;
        let url = h.shell_tools_url("f1exp", &token).await;

        let default_calls = Arc::new(AtomicUsize::new(0));
        let secret_def = h.mint_tools("f1exp").await;
        let mac_def = counting_fake_mac(
            format!("ws://{}/tools/attach/f1exp", h.addr),
            &secret_def,
            "def",
            default_calls.clone(),
        )
        .await
        .expect("default attach");

        // Mint mac-a with 1s TTL.
        let (st, body) = h
            .admin(
                "POST",
                "/admin/sessions/f1exp/tools-attach",
                Some(r#"{"computer_id":"mac-a","ttl_secs":1}"#),
            )
            .await;
        assert_eq!(st, 201);
        let secret_a = body["secret"].as_str().unwrap().to_owned();
        let mac_a = fake_mac_for(h.addr, "f1exp", "mac-a", &secret_a, "alpha")
            .await
            .expect("mac-a attach");

        let (_, use_a) = mcp_post(
            &url,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"use_computer","arguments":{"computer_id":"mac-a"}}}),
        )
        .await;
        assert_eq!(use_a["result"]["isError"], json!(false));

        // Wait for 1s TTL to expire.
        tokio::time::sleep(Duration::from_millis(1200)).await;

        let (_, bare_after_expiry) = mcp_post(
            &url,
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sys_info","arguments":{}}}),
        )
        .await;
        assert_eq!(bare_after_expiry["result"]["isError"], json!(true));
        assert_eq!(default_calls.load(Ordering::SeqCst), 0);

        let _ = mac_a.await;
        h.admin(
            "DELETE",
            "/admin/sessions/f1exp/tools-attach?all=true",
            None,
        )
        .await;
        assert_eq!(mac_def.await.unwrap(), close_code::TOOLS_REVOKED);
        h.shutdown().await;
    }
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn dynamic_list_changed_excludes_double_underscore_tools_from_bare_listing() {
    use openab_pty::tools::ToolsListMode;

    let h =
        Harness::start_with_list_mode(Duration::from_secs(60), ToolsListMode::DynamicListChanged)
            .await;
    let token = h.create("f2coll").await;
    let url = h.shell_tools_url("f2coll", &token).await;

    let secret_a = h.mint_tools_for("f2coll", "mac-a").await;
    let secret_b = h.mint_tools_for("f2coll", "mac-b").await;
    let mac_a = fake_mac_with_tools(
        &format!("ws://{}/tools/attach/f2coll/mac-a", h.addr),
        &secret_a,
        "alpha",
        vec!["mac-b__exec".to_owned()],
    )
    .await
    .expect("mac-a attach");
    let mac_b = fake_mac_with_tools(
        &format!("ws://{}/tools/attach/f2coll/mac-b", h.addr),
        &secret_b,
        "bravo",
        vec!["exec".to_owned()],
    )
    .await
    .expect("mac-b attach");

    let (_, use_a) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"use_computer","arguments":{"computer_id":"mac-a"}}}),
    )
    .await;
    assert_eq!(use_a["result"]["isError"], json!(false));

    let (_, list) = mcp_post(&url, json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})).await;
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"sys_info"));
    assert!(
        !names.contains(&"mac-b__exec"),
        "double-underscore tool from mac-a must not be listed bare: {names:?}"
    );

    // Calling mac-a__mac-b__exec via prefixed direct channel routes to mac-a.
    let (_, direct) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mac-a__mac-b__exec","arguments":{}}}),
    )
    .await;
    assert_eq!(
        direct["result"]["content"][0]["text"],
        json!("alpha:mac-b__exec")
    );

    h.admin(
        "DELETE",
        "/admin/sessions/f2coll/tools-attach?all=true",
        None,
    )
    .await;
    assert_eq!(mac_a.await.unwrap(), close_code::TOOLS_REVOKED);
    assert_eq!(mac_b.await.unwrap(), close_code::TOOLS_REVOKED);
    h.shutdown().await;
}

#[tokio::test]
#[ignore = "binds sockets and spawns a PTY child"]
async fn synchronous_grant_expiry_blocks_prefixed_and_bare_calls_before_sweep() {
    let h = Harness::start(Duration::from_secs(60)).await;
    let token = h.create("syncexp").await;
    let url = h.shell_tools_url("syncexp", &token).await;

    let (st, body) = h
        .admin(
            "POST",
            "/admin/sessions/syncexp/tools-attach",
            Some(r#"{"computer_id":"mac-a","ttl_secs":1}"#),
        )
        .await;
    assert_eq!(st, 201);
    let secret_a = body["secret"].as_str().unwrap().to_owned();
    let mac_a = fake_mac_for(h.addr, "syncexp", "mac-a", &secret_a, "alpha")
        .await
        .expect("mac-a attach");

    let (_, use_a) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"use_computer","arguments":{"computer_id":"mac-a"}}}),
    )
    .await;
    assert_eq!(use_a["result"]["isError"], json!(false));

    // Wait just past 1s TTL.
    tokio::time::sleep(Duration::from_millis(1100)).await;

    let (_, pref) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"mac-a__sys_info","arguments":{}}}),
    )
    .await;
    assert_eq!(pref["result"]["isError"], json!(true));

    let (_, bare) = mcp_post(
        &url,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sys_info","arguments":{}}}),
    )
    .await;
    assert_eq!(bare["result"]["isError"], json!(true));

    let _ = mac_a.await;
    h.shutdown().await;
}
