//! Colocated ACP agent broker over a Unix domain socket (#83).
//!
//! When `PTY_ACP_SOCKET` (`[pty].acp_socket`) is configured, the runtime listens
//! on a Unix domain socket (never TCP) and starts one non-interactive agent
//! process per accepted connection using the runtime-configured `acp_argv`.
//!
//! Security boundaries:
//! - Directory must be owned by the runtime's euid and have mode `0700`.
//! - Socket file is chmod `0600`.
//! - Every accepted connection is verified with peer credentials (`SO_PEERCRED` on
//!   Linux, `getpeereid` via Tokio `peer_cred` on Unix); uid mismatches are
//!   closed and audited.
//! - One JSON preamble line carries `cwd` (must canonicalize under workspace
//!   root) and `env` (must pass `is_env_name` and may never replace allowlisted
//!   or `LD_*`/`DYLD_*`/`PTY_*` variables).
//! - The agent inherits `child_env` (allowlist + `PTY_FORWARD_*`), never the
//!   runtime's own secrets (`PTY_ADMIN_HASH`, `PTY_KEYS`), and runs in its own
//!   process group (`setpgid(0, 0)`) on plain pipes (no PTY).

use crate::audit::{AuditEvent, AuditKind, AuditLogger};
use crate::config::is_env_name;
use crate::session::{child_env, utf8_env, ENV_ALLOWLIST, ENV_ALLOWLIST_PREFIXES};
use crate::Error;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader};
use tokio::sync::{watch, Mutex};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

/// Maximum preamble line size in bytes (64 KiB).
pub const MAX_PREAMBLE_BYTES: usize = 64 * 1024;
/// Maximum time allowed for the client to send the preamble line.
pub const PREAMBLE_TIMEOUT: Duration = Duration::from_secs(5);
/// Grace period between `SIGTERM` and `SIGKILL` when tearing down an agent's process group.
pub const AGENT_TEARDOWN_GRACE: Duration = Duration::from_secs(5);
/// Maximum length of a single sanitized stderr log line.
const MAX_STDERR_LINE_BYTES: usize = 1024;
/// Stderr rate limit: burst capacity and sustained lines per second.
const STDERR_BURST: u32 = 50;
const STDERR_LINES_PER_SEC: u32 = 20;

/// Policy/tuning knobs for the ACP broker (overridable in tests).
#[derive(Clone, Debug)]
pub struct AcpBrokerConfig {
    pub socket_path: PathBuf,
    pub argv: Vec<String>,
    pub max_agents: usize,
    pub workspace_root: PathBuf,
    pub preamble_timeout: Duration,
    pub teardown_grace: Duration,
}

impl AcpBrokerConfig {
    pub fn new(socket_path: PathBuf, argv: Vec<String>, max_agents: usize) -> Self {
        let workspace_root =
            PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/workspace".to_string()));
        Self {
            socket_path,
            argv,
            max_agents,
            workspace_root,
            preamble_timeout: PREAMBLE_TIMEOUT,
            teardown_grace: AGENT_TEARDOWN_GRACE,
        }
    }
}

#[derive(Debug, Deserialize)]
struct AcpPreamble {
    openab_attach: u64,
    cwd: String,
    #[serde(default)]
    env: BTreeMap<String, String>,
}

/// Shared state for tracking active ACP agent connections.
pub struct AcpBroker {
    config: AcpBrokerConfig,
    audit: AuditLogger,
    active_agents: Arc<AtomicUsize>,
    next_conn_id: AtomicU64,
}

impl AcpBroker {
    pub fn new(config: AcpBrokerConfig, audit: AuditLogger) -> Self {
        Self {
            config,
            audit,
            active_agents: Arc::new(AtomicUsize::new(0)),
            next_conn_id: AtomicU64::new(1),
        }
    }

    pub fn active_agents(&self) -> usize {
        self.active_agents.load(Ordering::Acquire)
    }

    pub fn max_agents(&self) -> usize {
        self.config.max_agents
    }
}

/// RAII guard that decrements `active_agents` when dropped.
struct AgentSlot {
    counter: Arc<AtomicUsize>,
}

impl AgentSlot {
    fn try_acquire(counter: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let mut current = counter.load(Ordering::Acquire);
        loop {
            if current >= max {
                return None;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        counter: Arc::clone(counter),
                    })
                }
                Err(observed) => current = observed,
            }
        }
    }
}

impl Drop for AgentSlot {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(unix)]
fn current_euid() -> u32 {
    unsafe { libc::geteuid() as u32 }
}

#[cfg(unix)]
const MAX_SUN_PATH_BYTES: usize = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        103
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        107
    }
};

/// Validate that a Unix socket path fits within the platform `sun_path` limit.
#[cfg(unix)]
pub fn validate_socket_path_len(path: &Path) -> Result<(), Error> {
    let len = path.as_os_str().as_encoded_bytes().len();
    if len > MAX_SUN_PATH_BYTES {
        return Err(Error::Config(format!(
            "acp_socket ({}) exceeds Unix socket path limit ({len} > {MAX_SUN_PATH_BYTES} bytes)",
            path.display()
        )));
    }
    Ok(())
}

/// Bind the ACP Unix domain socket after validating directory ownership/mode
/// and cleaning up any stale socket file. Refuses if a live listener already
/// answers on `path`.
#[cfg(unix)]
pub fn bind_acp_socket(path: &Path) -> Result<UnixListener, Error> {
    if !path.is_absolute() {
        return Err(Error::Config(format!(
            "acp_socket ({}) must be an absolute path",
            path.display()
        )));
    }
    validate_socket_path_len(path)?;
    let parent = path.parent().ok_or_else(|| {
        Error::Config(format!(
            "acp_socket ({}) must have a parent directory",
            path.display()
        ))
    })?;

    let euid = current_euid();
    match std::fs::symlink_metadata(parent) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(Error::Config(format!(
                    "refusing to listen on {}: {} is not a directory",
                    path.display(),
                    parent.display()
                )));
            }
            if meta.uid() != euid {
                return Err(Error::Config(format!(
                    "refusing to listen on {}: directory {} is owned by uid {}, expected uid {}",
                    path.display(),
                    parent.display(),
                    meta.uid(),
                    euid
                )));
            }
            let mode = meta.mode() & 0o7777;
            if mode != 0o700 {
                return Err(Error::Config(format!(
                    "refusing to listen on {}: directory {} must have mode 0700 (got {:04o})",
                    path.display(),
                    parent.display(),
                    mode
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(parent)
                .map_err(Error::Io)?;
        }
        Err(err) => return Err(Error::Io(err)),
    }

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(Error::Config(format!(
                    "refusing to listen on {}: existing path is not a unix socket",
                    path.display()
                )));
            }
            match std::os::unix::net::UnixStream::connect(path) {
                Ok(_) => {
                    return Err(Error::Config(format!(
                        "refusing to listen on {}: a live listener already answers on the path",
                        path.display()
                    )));
                }
                Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                    let recheck = std::fs::symlink_metadata(path).map_err(Error::Io)?;
                    if !recheck.file_type().is_socket() {
                        return Err(Error::Config(format!(
                            "refusing to listen on {}: existing path is not a unix socket",
                            path.display()
                        )));
                    }
                    std::fs::remove_file(path).map_err(Error::Io)?;
                }
                Err(err) => return Err(Error::Io(err)),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(Error::Io(err)),
    }

    let listener = UnixListener::bind(path).map_err(Error::Io)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(Error::Io)?;
    Ok(listener)
}

/// Serve the ACP Unix socket until `shutdown` resolves, then wait for all
/// active agent process groups to terminate and be reaped.
#[cfg(unix)]
pub async fn serve_acp<S>(
    broker: Arc<AcpBroker>,
    listener: UnixListener,
    shutdown: S,
) -> Result<(), Error>
where
    S: std::future::Future<Output = ()> + Send + 'static,
{
    serve_acp_with_expected_uid(broker, listener, current_euid(), shutdown).await
}

#[cfg(unix)]
async fn serve_acp_with_expected_uid<S>(
    broker: Arc<AcpBroker>,
    listener: UnixListener,
    expected_uid: u32,
    shutdown: S,
) -> Result<(), Error>
where
    S: std::future::Future<Output = ()> + Send + 'static,
{
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));

    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                let _ = shutdown_tx.send(true);
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _addr)) => {
                        let conn_id = broker.next_conn_id.fetch_add(1, Ordering::Relaxed);
                        let broker_clone = Arc::clone(&broker);
                        let rx = shutdown_rx.clone();
                        let handle = tokio::spawn(async move {
                            handle_connection(broker_clone, stream, conn_id, expected_uid, rx).await;
                        });
                        let mut guard = tasks.lock().await;
                        guard.retain(|h| !h.is_finished());
                        guard.push(handle);
                    }
                    Err(err) => {
                        tracing::warn!(%err, "acp socket accept error");
                    }
                }
            }
        }
    }

    let handles = {
        let mut guard = tasks.lock().await;
        std::mem::take(&mut *guard)
    };
    for handle in handles {
        let _ = handle.await;
    }

    let _ = std::fs::remove_file(&broker.config.socket_path);
    Ok(())
}

#[cfg(unix)]
async fn handle_connection(
    broker: Arc<AcpBroker>,
    stream: UnixStream,
    conn_id: u64,
    expected_uid: u32,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let cred = match stream.peer_cred() {
        Ok(c) => c,
        Err(err) => {
            broker.audit.record_best_effort(
                AuditEvent::new(AuditKind::AcpPeerRejected)
                    .source(format!("acp:{conn_id}"))
                    .detail(format!("peer_cred_error:{err}")),
            );
            return;
        }
    };
    if verify_peer_uid(cred.uid(), expected_uid, conn_id, &broker.audit).is_err() {
        return;
    }

    let (read_half, mut write_half) = stream.into_split();

    // Acquire the agent slot before reading the preamble so a peer cannot
    // bypass `max_agents` (`busy`) by holding half-sent preambles open.
    let Some(slot) = AgentSlot::try_acquire(&broker.active_agents, broker.config.max_agents) else {
        broker.audit.record_best_effort(
            AuditEvent::new(AuditKind::AcpPreambleRejected)
                .source(format!("acp:{conn_id}"))
                .detail("busy"),
        );
        let _ = write_error(&mut write_half, "busy").await;
        return;
    };

    let mut reader = BufReader::new(read_half);

    let line = tokio::select! {
        _ = shutdown_rx.changed() => return,
        res = read_bounded_line(
            &mut reader,
            MAX_PREAMBLE_BYTES,
            broker.config.preamble_timeout,
        ) => match res {
            Ok(Some(line)) => line,
            Ok(None) => return,
            Err(reason) => {
                broker.audit.record_best_effort(
                    AuditEvent::new(AuditKind::AcpPreambleRejected)
                        .source(format!("acp:{conn_id}"))
                        .detail(reason),
                );
                let _ = write_error(&mut write_half, reason).await;
                return;
            }
        }
    };

    let preamble: AcpPreamble = match serde_json::from_str(&line) {
        Ok(p) => p,
        Err(_) => {
            broker.audit.record_best_effort(
                AuditEvent::new(AuditKind::AcpPreambleRejected)
                    .source(format!("acp:{conn_id}"))
                    .detail("invalid_json"),
            );
            let _ = write_error(&mut write_half, "invalid preamble").await;
            return;
        }
    };

    if preamble.openab_attach != 1 {
        broker.audit.record_best_effort(
            AuditEvent::new(AuditKind::AcpPreambleRejected)
                .source(format!("acp:{conn_id}"))
                .detail("unsupported_version"),
        );
        let _ = write_error(&mut write_half, "unsupported openab_attach version").await;
        return;
    }

    let canonical_cwd = match validate_cwd(&preamble.cwd, &broker.config.workspace_root) {
        Ok(p) => p,
        Err(msg) => {
            broker.audit.record_best_effort(
                AuditEvent::new(AuditKind::AcpPreambleRejected)
                    .source(format!("acp:{conn_id}"))
                    .detail("invalid_cwd"),
            );
            let _ = write_error(&mut write_half, msg).await;
            return;
        }
    };

    if let Err(msg) = validate_preamble_env(&preamble.env) {
        broker.audit.record_best_effort(
            AuditEvent::new(AuditKind::AcpPreambleRejected)
                .source(format!("acp:{conn_id}"))
                .detail("invalid_env"),
        );
        let _ = write_error(&mut write_half, msg).await;
        return;
    }

    let workspace_str = broker.config.workspace_root.to_string_lossy().into_owned();
    let env = match build_agent_env(utf8_env(), &workspace_str, preamble.env) {
        Ok(env) => env,
        Err(msg) => {
            broker.audit.record_best_effort(
                AuditEvent::new(AuditKind::AcpPreambleRejected)
                    .source(format!("acp:{conn_id}"))
                    .detail("invalid_env"),
            );
            let _ = write_error(&mut write_half, msg).await;
            return;
        }
    };

    let Some(program) = broker.config.argv.first().filter(|s| !s.is_empty()) else {
        tracing::error!(conn_id, "ACP broker misconfigured: empty argv");
        let _ = write_error(&mut write_half, "misconfigured").await;
        return;
    };
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(&broker.config.argv[1..])
        .current_dir(&canonical_cwd)
        .env_clear()
        .envs(env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(false);

    // Put the agent in its own process group so teardown signals the whole group.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            tracing::error!(conn_id, %err, "failed to spawn ACP agent");
            let _ = write_error(&mut write_half, "spawn failed").await;
            return;
        }
    };

    let pid = child.id().unwrap_or(0);
    if write_half.write_all(b"{\"ok\":true}\n").await.is_err() || write_half.flush().await.is_err()
    {
        let _ = terminate_pgid_and_reap(&mut child, pid, broker.config.teardown_grace).await;
        return;
    }

    broker.audit.record_best_effort(
        AuditEvent::new(AuditKind::AcpAgentStart)
            .source(format!("acp:{conn_id}"))
            .detail(format!(
                "pid={pid} active_agents={}",
                broker.active_agents()
            )),
    );

    let mut child_stdin = child.stdin.take().expect("stdin piped");
    let mut child_stdout = child.stdout.take().expect("stdout piped");
    let child_stderr = child.stderr.take().expect("stderr piped");

    let stderr_task = tokio::spawn(drain_stderr(conn_id, pid, child_stderr));

    let exit_reason = {
        let in_copy = tokio::io::copy(&mut reader, &mut child_stdin);
        let out_copy = tokio::io::copy(&mut child_stdout, &mut write_half);
        tokio::pin!(in_copy);
        tokio::pin!(out_copy);

        tokio::select! {
            _ = &mut in_copy => 0u8,
            _ = &mut out_copy => 1u8,
            _ = shutdown_rx.changed() => 2u8,
        }
    };
    drop(child_stdin);
    if exit_reason != 0 {
        let _ = write_half.shutdown().await;
    }
    let exit_status = terminate_pgid_and_reap(&mut child, pid, broker.config.teardown_grace).await;

    let _ = stderr_task.await;
    drop(slot);

    let status_desc = match exit_status {
        Ok(status) => format!("{status}"),
        Err(err) => format!("wait_error:{err}"),
    };
    broker.audit.record_best_effort(
        AuditEvent::new(AuditKind::AcpAgentExit)
            .source(format!("acp:{conn_id}"))
            .detail(format!(
                "pid={pid} status={status_desc} active_agents={}",
                broker.active_agents()
            )),
    );
}

#[cfg(unix)]
async fn terminate_pgid_and_reap(
    child: &mut tokio::process::Child,
    pid: u32,
    grace: Duration,
) -> io::Result<ExitStatus> {
    // Always signal the process group before waiting/reaping so background
    // grandchildren holding stderr open are terminated even if the leader
    // already exited on its own.
    if pid > 0 {
        unsafe {
            libc::killpg(pid as libc::pid_t, libc::SIGTERM);
        }
    }
    let deadline = tokio::time::Instant::now() + grace;
    let status = match tokio::time::timeout_at(deadline, child.wait()).await {
        Ok(res) => res,
        Err(_) => {
            if pid > 0 {
                unsafe {
                    libc::killpg(pid as libc::pid_t, libc::SIGKILL);
                }
            }
            child.wait().await
        }
    };
    if pid > 0 {
        let pgid = pid as libc::pid_t;
        let mut sent_kill = false;
        loop {
            let alive = unsafe { libc::kill(-pgid, 0) } == 0
                || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH);
            if !alive {
                break;
            }
            if !sent_kill && tokio::time::Instant::now() >= deadline {
                unsafe {
                    libc::killpg(pgid, libc::SIGKILL);
                }
                sent_kill = true;
            } else if sent_kill
                && tokio::time::Instant::now() >= deadline + Duration::from_millis(500)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    status
}

async fn read_bounded_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Option<String>, &'static str> {
    let read_fut = async {
        let mut buf = Vec::new();
        loop {
            let available = reader.fill_buf().await.map_err(|_| "read error")?;
            if available.is_empty() {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err("incomplete preamble");
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if buf.len() + take > max_bytes {
                    return Err("preamble too large");
                }
                buf.extend_from_slice(&available[..pos]);
                reader.consume(take);
                if buf.last() == Some(&b'\r') {
                    buf.pop();
                }
                let text = String::from_utf8(buf).map_err(|_| "preamble not utf-8")?;
                return Ok(Some(text));
            }
            if buf.len() + available.len() > max_bytes {
                return Err("preamble too large");
            }
            let len = available.len();
            buf.extend_from_slice(available);
            reader.consume(len);
        }
    };

    match tokio::time::timeout(timeout, read_fut).await {
        Ok(res) => res,
        Err(_) => Err("preamble timeout"),
    }
}

async fn write_error<W: AsyncWriteExt + Unpin>(writer: &mut W, msg: &str) -> io::Result<()> {
    let payload = serde_json::json!({ "ok": false, "error": msg });
    let mut line = payload.to_string();
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    writer.shutdown().await
}

fn validate_cwd(cwd: &str, workspace_root: &Path) -> Result<PathBuf, &'static str> {
    let cwd_path = Path::new(cwd);
    if !cwd_path.is_absolute() {
        return Err("cwd must be absolute");
    }
    let canonical_root =
        std::fs::canonicalize(workspace_root).map_err(|_| "workspace root unavailable")?;
    let canonical_cwd = std::fs::canonicalize(cwd_path).map_err(|_| "cwd does not exist")?;
    if !canonical_cwd.is_dir() {
        return Err("cwd is not a directory");
    }
    if !canonical_cwd.starts_with(&canonical_root) {
        return Err("cwd outside workspace");
    }
    Ok(canonical_cwd)
}

const INTERPRETER_INJECTION_VARS: &[&str] = &[
    "NODE_OPTIONS",
    "NODE_EXTRA_CA_CERTS",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "RUBYOPT",
    "RUBYLIB",
    "PERL5OPT",
    "PERL5LIB",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "IFS",
    "GCONV_PATH",
    "HOSTALIASES",
];

fn is_forbidden_override(name: &str) -> bool {
    ENV_ALLOWLIST.contains(&name)
        || ENV_ALLOWLIST_PREFIXES.iter().any(|p| name.starts_with(p))
        || INTERPRETER_INJECTION_VARS.contains(&name)
        || name.starts_with("LD_")
        || name.starts_with("DYLD_")
        || name.starts_with("PTY_")
}

fn build_agent_env<I>(
    source: I,
    workspace: &str,
    preamble_env: BTreeMap<String, String>,
) -> Result<Vec<(String, String)>, &'static str>
where
    I: IntoIterator<Item = (String, String)>,
{
    let mut env = child_env(source, workspace, None);
    for (k, v) in preamble_env {
        if env.iter().any(|(existing, _)| existing == &k) {
            return Err("env cannot replace allowlisted or runtime variable");
        }
        env.push((k, v));
    }
    Ok(env)
}

fn validate_preamble_env(env: &BTreeMap<String, String>) -> Result<(), &'static str> {
    for (k, v) in env {
        if !is_env_name(k) {
            return Err("invalid env variable name");
        }
        if v.contains('\0') {
            return Err("invalid env variable value");
        }
        if is_forbidden_override(k) {
            return Err("env cannot replace allowlisted or runtime variable");
        }
    }
    Ok(())
}

fn sanitize_stderr_line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_STDERR_LINE_BYTES));
    for ch in raw.chars() {
        if out.len() >= MAX_STDERR_LINE_BYTES {
            out.push_str("...");
            break;
        }
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

async fn drain_stderr(conn_id: u64, pid: u32, stderr: tokio::process::ChildStderr) {
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    let mut tokens: f64 = STDERR_BURST as f64;
    let mut last = Instant::now();
    let mut suppressed: u64 = 0;

    loop {
        line.clear();
        match reader.read_line(&mut line).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let now = Instant::now();
                let elapsed = now.duration_since(last).as_secs_f64();
                last = now;
                tokens =
                    (tokens + elapsed * (STDERR_LINES_PER_SEC as f64)).min(STDERR_BURST as f64);
                if tokens >= 1.0 {
                    tokens -= 1.0;
                    if suppressed > 0 {
                        tracing::warn!(conn_id, pid, suppressed, "acp agent stderr rate-limited");
                        suppressed = 0;
                    }
                    let clean = sanitize_stderr_line(line.trim_end_matches(&['\r', '\n'][..]));
                    tracing::warn!(conn_id, pid, line = %clean, "acp agent stderr");
                } else {
                    suppressed += 1;
                }
            }
        }
    }
    if suppressed > 0 {
        tracing::warn!(conn_id, pid, suppressed, "acp agent stderr rate-limited");
    }
}

fn verify_peer_uid(
    got_uid: u32,
    expected_uid: u32,
    conn_id: u64,
    audit: &AuditLogger,
) -> Result<(), ()> {
    if got_uid != expected_uid {
        audit.record_best_effort(
            AuditEvent::new(AuditKind::AcpPeerRejected)
                .source(format!("acp:{conn_id}"))
                .detail(format!(
                    "uid_mismatch:got={got_uid},expected={expected_uid}"
                )),
        );
        return Err(());
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    fn test_broker_config(
        socket_path: PathBuf,
        workspace: PathBuf,
        argv: Vec<String>,
    ) -> AcpBrokerConfig {
        AcpBrokerConfig {
            socket_path,
            argv,
            max_agents: 2,
            workspace_root: workspace,
            preamble_timeout: Duration::from_secs(2),
            teardown_grace: Duration::from_millis(300),
        }
    }

    fn cfg_grace_plus_margin(broker: &AcpBroker) -> Duration {
        broker.config.teardown_grace + Duration::from_secs(5)
    }

    #[tokio::test]
    async fn round_trip_preamble_initialize_and_kills_pgid_with_no_zombie() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let workspace = dir.path().join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let sock_dir = dir.path().join("sock");
        std::fs::create_dir(&sock_dir).unwrap();
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = sock_dir.join("agent.sock");
        let pid_file = dir.path().join("pids.txt");

        let script = format!(
            "sleep 60 & echo $$ $! > {}; read line; printf '%s\n' '{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"protocolVersion\":1}}}}'; sleep 60",
            pid_file.display()
        );
        let cfg = test_broker_config(
            sock_path.clone(),
            workspace.clone(),
            vec!["/bin/sh".into(), "-c".into(), script],
        );
        let broker = Arc::new(AcpBroker::new(cfg, AuditLogger::default()));
        let listener = bind_acp_socket(&sock_path).unwrap();
        assert_eq!(
            std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let broker_run = Arc::clone(&broker);
        let server_task = tokio::spawn(async move {
            serve_acp(broker_run, listener, async move {
                let _ = stop_rx.await;
            })
            .await
        });

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);

        let preamble = serde_json::json!({
            "openab_attach": 1,
            "cwd": workspace.to_string_lossy(),
            "env": { "OPENAB_SESSION_TOKEN": "tok-test-123" }
        });
        w.write_all(format!("{preamble}\n").as_bytes())
            .await
            .unwrap();

        let mut resp = String::new();
        reader.read_line(&mut resp).await.unwrap();
        assert_eq!(resp.trim(), r#"{"ok":true}"#);
        assert_eq!(broker.active_agents(), 1);

        w.write_all(br#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#.as_slice())
            .await
            .unwrap();
        w.write_all(b"\n").await.unwrap();
        let mut init_resp = String::new();
        reader.read_line(&mut init_resp).await.unwrap();
        assert!(init_resp.contains(r#""protocolVersion":1"#), "{init_resp}");

        // Close client socket -> must kill agent's process group and reap with no zombie.
        drop(w);
        drop(reader);

        let deadline = Instant::now() + cfg_grace_plus_margin(&broker);
        while Instant::now() < deadline {
            if broker.active_agents() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(broker.active_agents(), 0);

        let pids_text = std::fs::read_to_string(&pid_file).unwrap();
        for tok in pids_text.split_whitespace() {
            let pid: libc::pid_t = tok.parse().unwrap();
            let rc = unsafe { libc::kill(pid, 0) };
            assert_eq!(rc, -1, "process {pid} should be dead");
            let err = io::Error::last_os_error();
            assert_eq!(err.raw_os_error(), Some(libc::ESRCH));
            let mut status = 0;
            let wrc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
            assert_eq!(wrc, -1, "process {pid} must be reaped (no zombie)");
        }

        let _ = stop_tx.send(());
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn agent_env_excludes_runtime_secrets_and_includes_preamble_env() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let sock_dir = dir.path().join("sock");
        std::fs::create_dir(&sock_dir).unwrap();
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = sock_dir.join("agent.sock");

        let cfg = test_broker_config(
            sock_path.clone(),
            workspace.clone(),
            vec!["/usr/bin/env".into()],
        );
        let broker = Arc::new(AcpBroker::new(cfg, AuditLogger::default()));
        let listener = bind_acp_socket(&sock_path).unwrap();

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            serve_acp(broker, listener, async move {
                let _ = stop_rx.await;
            })
            .await
        });

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        let preamble = serde_json::json!({
            "openab_attach": 1,
            "cwd": workspace.to_string_lossy(),
            "env": { "OPENAB_SESSION_TOKEN": "tok-env-check" }
        });
        w.write_all(format!("{preamble}\n").as_bytes())
            .await
            .unwrap();

        let mut resp = String::new();
        reader.read_line(&mut resp).await.unwrap();
        assert_eq!(resp.trim(), r#"{"ok":true}"#);

        let mut all_env = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut reader, &mut all_env)
            .await
            .unwrap();
        assert!(all_env.contains("OPENAB_SESSION_TOKEN=tok-env-check\n"));
        assert!(!all_env.contains("PTY_ADMIN_HASH="));
        assert!(!all_env.contains("PTY_KEYS="));

        // Also verify child_env directly drops runtime-only variables.
        let built = child_env(
            vec![
                ("PATH".into(), "/usr/bin".into()),
                ("PTY_ADMIN_HASH".into(), "sha256:secret".into()),
                ("PTY_KEYS".into(), "secret-keys".into()),
                ("PTY_FORWARD_KIRO_KEY".into(), "kiro-secret".into()),
            ],
            "/workspace",
            None,
        );
        let map: BTreeMap<_, _> = built.into_iter().collect();
        assert!(!map.contains_key("PTY_ADMIN_HASH"));
        assert!(!map.contains_key("PTY_KEYS"));
        assert_eq!(map.get("KIRO_KEY").map(String::as_str), Some("kiro-secret"));

        let _ = stop_tx.send(());
        server_task.await.unwrap().unwrap();
    }

    #[test]
    fn refuses_wrong_directory_mode_and_owner() {
        let dir = tempfile::tempdir().unwrap();
        for mode in [0o770, 0o755, 0o750] {
            let bad_mode = dir.path().join(format!("bad_mode_{mode:o}"));
            std::fs::create_dir(&bad_mode).unwrap();
            std::fs::set_permissions(&bad_mode, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = bind_acp_socket(&bad_mode.join("agent.sock")).unwrap_err();
            assert!(err.to_string().contains("0700"), "{mode:o}: {err}");
        }

        if current_euid() != 0 {
            let err = bind_acp_socket(Path::new("/openab-test-agent.sock")).unwrap_err();
            assert!(err.to_string().contains("owned by uid"), "{err}");
        }
    }

    #[test]
    fn refuses_overlong_socket_path() {
        let long = format!("/{}/agent.sock", "a".repeat(MAX_SUN_PATH_BYTES + 10));
        let err = bind_acp_socket(Path::new(&long)).unwrap_err();
        assert!(
            err.to_string().contains("exceeds Unix socket path limit"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn refuses_live_listener_and_cleans_stale_socket() {
        let dir = tempfile::tempdir().unwrap();
        let sock_dir = dir.path().join("sock");
        std::fs::create_dir(&sock_dir).unwrap();
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = sock_dir.join("agent.sock");

        let live = UnixListener::bind(&sock_path).unwrap();
        let err = bind_acp_socket(&sock_path).unwrap_err();
        assert!(err.to_string().contains("live listener"), "{err}");
        drop(live);
        tokio::time::sleep(Duration::from_millis(20)).await;

        assert!(sock_path.exists());
        let rebound = bind_acp_socket(&sock_path).unwrap();
        drop(rebound);
    }

    #[test]
    fn peer_uid_mismatch_is_rejected() {
        let euid = current_euid();
        assert!(verify_peer_uid(euid, euid, 1, &AuditLogger::default()).is_ok());
        assert!(verify_peer_uid(euid.saturating_add(1), euid, 1, &AuditLogger::default()).is_err());
    }

    #[tokio::test]
    async fn refuses_bad_cwds_envs_oversized_slow_and_over_max_agents() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let sock_dir = dir.path().join("sock");
        std::fs::create_dir(&sock_dir).unwrap();
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = sock_dir.join("agent.sock");

        let mut cfg = test_broker_config(
            sock_path.clone(),
            workspace.clone(),
            vec!["/bin/cat".into()],
        );
        cfg.max_agents = 1;
        cfg.preamble_timeout = Duration::from_millis(100);
        let broker = Arc::new(AcpBroker::new(cfg, AuditLogger::default()));
        let listener = bind_acp_socket(&sock_path).unwrap();

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            serve_acp(broker, listener, async move {
                let _ = stop_rx.await;
            })
            .await
        });

        async fn send_preamble_expect_err(sock_path: &Path, line: &str) -> String {
            let stream = UnixStream::connect(sock_path).await.unwrap();
            let (r, mut w) = stream.into_split();
            w.write_all(line.as_bytes()).await.unwrap();
            let mut resp = String::new();
            BufReader::new(r).read_line(&mut resp).await.unwrap();
            resp
        }

        // 1. cwd outside workspace
        let bad_cwd = serde_json::json!({
            "openab_attach": 1,
            "cwd": outside.to_string_lossy(),
            "env": {}
        });
        let resp = send_preamble_expect_err(&sock_path, &format!("{bad_cwd}\n")).await;
        assert!(resp.contains("cwd outside workspace"), "{resp}");

        // 2. env replacing allowlisted / LD_* / PTY_* / interpreter injection variable
        for bad_var in [
            "HOME",
            "PATH",
            "LC_ALL",
            "LD_PRELOAD",
            "PTY_ADMIN_HASH",
            "NODE_OPTIONS",
            "PYTHONPATH",
            "BASH_ENV",
        ] {
            let mut env_map = BTreeMap::new();
            env_map.insert(bad_var, "x");
            let bad_env = serde_json::json!({
                "openab_attach": 1,
                "cwd": workspace.to_string_lossy(),
                "env": env_map
            });
            let resp = send_preamble_expect_err(&sock_path, &format!("{bad_env}\n")).await;
            assert!(resp.contains(r#""ok":false"#), "{bad_var}: {resp}");
        }

        // 3. oversized preamble
        let big = "a".repeat(MAX_PREAMBLE_BYTES + 10);
        let resp = send_preamble_expect_err(&sock_path, &format!("{big}\n")).await;
        assert!(resp.contains("preamble too large"), "{resp}");

        // 4. slow preamble
        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (r, mut w) = stream.into_split();
        w.write_all(br#"{"openab_attach":1"#).await.unwrap();
        let mut resp = String::new();
        BufReader::new(r).read_line(&mut resp).await.unwrap();
        assert!(resp.contains("preamble timeout"), "{resp}");

        // 5. over max_agents (1)
        let ok_line = format!(
            "{}\n",
            serde_json::json!({
                "openab_attach": 1,
                "cwd": workspace.to_string_lossy(),
                "env": {}
            })
        );
        let s1 = UnixStream::connect(&sock_path).await.unwrap();
        let (r1, mut w1) = s1.into_split();
        w1.write_all(ok_line.as_bytes()).await.unwrap();
        let mut resp1 = String::new();
        let mut r1 = BufReader::new(r1);
        r1.read_line(&mut resp1).await.unwrap();
        assert_eq!(resp1.trim(), r#"{"ok":true}"#);

        let resp2 = send_preamble_expect_err(&sock_path, &ok_line).await;
        assert!(resp2.contains(r#""error":"busy""#), "{resp2}");

        drop(w1);
        drop(r1);
        let _ = stop_tx.send(());
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn half_line_preambles_cannot_exceed_max_agents() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let sock_dir = dir.path().join("sock");
        std::fs::create_dir(&sock_dir).unwrap();
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = sock_dir.join("agent.sock");

        let mut cfg = test_broker_config(
            sock_path.clone(),
            workspace.clone(),
            vec!["/bin/cat".into()],
        );
        cfg.max_agents = 2;
        cfg.preamble_timeout = Duration::from_secs(5);
        let broker = Arc::new(AcpBroker::new(cfg, AuditLogger::default()));
        let listener = bind_acp_socket(&sock_path).unwrap();

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let broker_run = Arc::clone(&broker);
        let server_task = tokio::spawn(async move {
            serve_acp(broker_run, listener, async move {
                let _ = stop_rx.await;
            })
            .await
        });

        // Hold max_agents (2) connections with incomplete half-line preambles.
        let mut held = Vec::new();
        for _ in 0..2 {
            let stream = UnixStream::connect(&sock_path).await.unwrap();
            let (r, mut w) = stream.into_split();
            w.write_all(br#"{"openab_attach":1"#).await.unwrap();
            held.push((r, w));
        }

        for _ in 0..50 {
            if broker.active_agents() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(broker.active_agents(), 2);

        // A 3rd connection must immediately get `busy` without waiting for the 5s timeout.
        let s3 = UnixStream::connect(&sock_path).await.unwrap();
        let (r3, mut w3) = s3.into_split();
        let ok_line = format!(
            "{}\n",
            serde_json::json!({
                "openab_attach": 1,
                "cwd": workspace.to_string_lossy(),
                "env": {}
            })
        );
        w3.write_all(ok_line.as_bytes()).await.unwrap();
        let mut resp3 = String::new();
        tokio::time::timeout(
            Duration::from_secs(1),
            BufReader::new(r3).read_line(&mut resp3),
        )
        .await
        .expect("busy response must be immediate")
        .unwrap();
        assert!(resp3.contains(r#""error":"busy""#), "{resp3}");

        drop(held);
        let _ = stop_tx.send(());
        server_task.await.unwrap().unwrap();
        assert_eq!(broker.active_agents(), 0);
    }

    #[tokio::test]
    async fn agent_self_exit_kills_grandchild_holding_stderr_and_releases_slot() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let sock_dir = dir.path().join("sock");
        std::fs::create_dir(&sock_dir).unwrap();
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = sock_dir.join("agent.sock");
        let pid_file = dir.path().join("grandchild.pid");

        // Leader exits immediately while background grandchild keeps stderr open.
        let script = format!("sleep 60 >&2 & echo $! > {}; exit 0", pid_file.display());
        let cfg = test_broker_config(
            sock_path.clone(),
            workspace.clone(),
            vec!["/bin/sh".into(), "-c".into(), script],
        );
        let broker = Arc::new(AcpBroker::new(cfg, AuditLogger::default()));
        let listener = bind_acp_socket(&sock_path).unwrap();

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let broker_run = Arc::clone(&broker);
        let server_task = tokio::spawn(async move {
            serve_acp(broker_run, listener, async move {
                let _ = stop_rx.await;
            })
            .await
        });

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        let preamble = serde_json::json!({
            "openab_attach": 1,
            "cwd": workspace.to_string_lossy(),
            "env": {}
        });
        w.write_all(format!("{preamble}\n").as_bytes())
            .await
            .unwrap();
        let mut resp = String::new();
        reader.read_line(&mut resp).await.unwrap();
        assert_eq!(resp.trim(), r#"{"ok":true}"#);

        // Agent self-exit must close the client connection.
        let mut eof_buf = String::new();
        let n = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::io::AsyncReadExt::read_to_string(&mut reader, &mut eof_buf),
        )
        .await
        .expect("connection must close when agent exits")
        .unwrap();
        assert_eq!(n, 0);

        let deadline = Instant::now() + cfg_grace_plus_margin(&broker);
        while Instant::now() < deadline {
            if broker.active_agents() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(broker.active_agents(), 0);

        let gpid: libc::pid_t = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let rc = unsafe { libc::kill(gpid, 0) };
        assert_eq!(rc, -1, "grandchild {gpid} should be dead");
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));

        let _ = stop_tx.send(());
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn real_connection_peer_uid_mismatch_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let sock_dir = dir.path().join("sock");
        std::fs::create_dir(&sock_dir).unwrap();
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = sock_dir.join("agent.sock");

        let cfg = test_broker_config(
            sock_path.clone(),
            workspace.clone(),
            vec!["/bin/cat".into()],
        );
        let broker = Arc::new(AcpBroker::new(cfg, AuditLogger::default()));
        let listener = bind_acp_socket(&sock_path).unwrap();

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let broker_run = Arc::clone(&broker);
        let wrong_uid = current_euid().saturating_add(1);
        let server_task = tokio::spawn(async move {
            serve_acp_with_expected_uid(broker_run, listener, wrong_uid, async move {
                let _ = stop_rx.await;
            })
            .await
        });

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (r, mut w) = stream.into_split();
        let preamble = serde_json::json!({
            "openab_attach": 1,
            "cwd": workspace.to_string_lossy(),
            "env": {}
        });
        let _ = w.write_all(format!("{preamble}\n").as_bytes()).await;
        let mut resp = String::new();
        match BufReader::new(r).read_line(&mut resp).await {
            Ok(n) => assert_eq!(
                n, 0,
                "peer_cred mismatch must close without response: {resp}"
            ),
            Err(err) => assert!(
                matches!(
                    err.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
                ),
                "unexpected read error on peer_cred rejection: {err}"
            ),
        }
        assert_eq!(broker.active_agents(), 0);

        let _ = stop_tx.send(());
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn runtime_shutdown_terminates_live_agent() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let sock_dir = dir.path().join("sock");
        std::fs::create_dir(&sock_dir).unwrap();
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = sock_dir.join("agent.sock");
        let pid_file = dir.path().join("live.pid");

        let script = format!("echo $$ > {}; sleep 60", pid_file.display());
        let cfg = test_broker_config(
            sock_path.clone(),
            workspace.clone(),
            vec!["/bin/sh".into(), "-c".into(), script],
        );
        let broker = Arc::new(AcpBroker::new(cfg, AuditLogger::default()));
        let listener = bind_acp_socket(&sock_path).unwrap();

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let broker_run = Arc::clone(&broker);
        let server_task = tokio::spawn(async move {
            serve_acp(broker_run, listener, async move {
                let _ = stop_rx.await;
            })
            .await
        });

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        let preamble = serde_json::json!({
            "openab_attach": 1,
            "cwd": workspace.to_string_lossy(),
            "env": {}
        });
        w.write_all(format!("{preamble}\n").as_bytes())
            .await
            .unwrap();
        let mut resp = String::new();
        reader.read_line(&mut resp).await.unwrap();
        assert_eq!(resp.trim(), r#"{"ok":true}"#);
        assert_eq!(broker.active_agents(), 1);

        // Wait until pid_file is written, then trigger runtime shutdown with client still open.
        for _ in 0..50 {
            if pid_file.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _ = stop_tx.send(());
        tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("shutdown must terminate live agent")
            .unwrap()
            .unwrap();

        assert_eq!(broker.active_agents(), 0);
        let pid: libc::pid_t = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
    }

    #[tokio::test]
    async fn concurrent_busy_race_and_release_reconnect() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let sock_dir = dir.path().join("sock");
        std::fs::create_dir(&sock_dir).unwrap();
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = sock_dir.join("agent.sock");

        let mut cfg = test_broker_config(
            sock_path.clone(),
            workspace.clone(),
            vec!["/bin/cat".into()],
        );
        cfg.max_agents = 1;
        let broker = Arc::new(AcpBroker::new(cfg, AuditLogger::default()));
        let listener = bind_acp_socket(&sock_path).unwrap();

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let broker_run = Arc::clone(&broker);
        let server_task = tokio::spawn(async move {
            serve_acp(broker_run, listener, async move {
                let _ = stop_rx.await;
            })
            .await
        });

        let ok_line = format!(
            "{}\n",
            serde_json::json!({
                "openab_attach": 1,
                "cwd": workspace.to_string_lossy(),
                "env": {}
            })
        );

        // Fire 6 concurrent connections against max_agents = 1.
        let mut futs = Vec::new();
        for _ in 0..6 {
            let p = sock_path.clone();
            let line = ok_line.clone();
            futs.push(tokio::spawn(async move {
                let s = UnixStream::connect(&p).await.unwrap();
                let (r, mut w) = s.into_split();
                w.write_all(line.as_bytes()).await.unwrap();
                let mut reader = BufReader::new(r);
                let mut resp = String::new();
                reader.read_line(&mut resp).await.unwrap();
                (resp, reader, w)
            }));
        }

        let mut winners = Vec::new();
        let mut busy_count = 0usize;
        for f in futs {
            let (resp, r, w) = f.await.unwrap();
            if resp.trim() == r#"{"ok":true}"# {
                winners.push((r, w));
            } else {
                assert!(resp.contains(r#""error":"busy""#), "{resp}");
                busy_count += 1;
            }
        }
        assert_eq!(winners.len(), 1);
        assert_eq!(busy_count, 5);

        // Drop the winner -> slot is released and a new connection succeeds.
        drop(winners);
        let deadline = Instant::now() + cfg_grace_plus_margin(&broker);
        while Instant::now() < deadline {
            if broker.active_agents() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(broker.active_agents(), 0);

        let s_next = UnixStream::connect(&sock_path).await.unwrap();
        let (r_next, mut w_next) = s_next.into_split();
        w_next.write_all(ok_line.as_bytes()).await.unwrap();
        let mut resp_next = String::new();
        BufReader::new(r_next)
            .read_line(&mut resp_next)
            .await
            .unwrap();
        assert_eq!(resp_next.trim(), r#"{"ok":true}"#);

        drop(w_next);
        let _ = stop_tx.send(());
        server_task.await.unwrap().unwrap();
    }

    #[test]
    fn rejects_forwarded_target_env_override() {
        let mut preamble_env = BTreeMap::new();
        preamble_env.insert("KIRO_KEY".into(), "hijacked".into());
        let err = build_agent_env(
            vec![
                ("PATH".into(), "/usr/bin".into()),
                ("PTY_FORWARD_KIRO_KEY".into(), "real-secret".into()),
            ],
            "/workspace",
            preamble_env,
        )
        .unwrap_err();
        assert!(err.contains("cannot replace"), "{err}");
    }

    #[tokio::test]
    async fn empty_argv_returns_misconfigured_without_panic() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let sock_dir = dir.path().join("sock");
        std::fs::create_dir(&sock_dir).unwrap();
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = sock_dir.join("agent.sock");

        let cfg = test_broker_config(sock_path.clone(), workspace.clone(), vec![]);
        let broker = Arc::new(AcpBroker::new(cfg, AuditLogger::default()));
        let listener = bind_acp_socket(&sock_path).unwrap();

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            serve_acp(broker, listener, async move {
                let _ = stop_rx.await;
            })
            .await
        });

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (r, mut w) = stream.into_split();
        let preamble = serde_json::json!({
            "openab_attach": 1,
            "cwd": workspace.to_string_lossy(),
            "env": {}
        });
        w.write_all(format!("{preamble}\n").as_bytes())
            .await
            .unwrap();
        let mut resp = String::new();
        BufReader::new(r).read_line(&mut resp).await.unwrap();
        assert!(resp.contains(r#""error":"misconfigured""#), "{resp}");

        let _ = stop_tx.send(());
        server_task.await.unwrap().unwrap();
    }
}
