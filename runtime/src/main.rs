//! `openab-pty` binary.
//!
//! **Startup order is load-bearing**, and it is the reason this is not a
//! three-line `#[tokio::main]`:
//!
//! 1. `PR_SET_DUMPABLE=0` (fail-closed on Linux) — **before any secret is read**.
//!    On Linux this is the only barrier that stops a same-UID session child from
//!    reading this process through `/proc/<pid>/mem`, `/proc/<pid>/fd`, or
//!    `ptrace`. It must precede reading the projection, because the projection
//!    carries the admin verifier, and it must precede minting anything.
//! 2. Validate the delivered projection (fail-closed). A poisoned projection —
//!    `[secrets.refs]`, a `${secrets.*}` interpolation, a broker section, an
//!    interpolated or malformed `admin_credential_hash` — is a startup error,
//!    never a silently degraded auth posture.
//! 3. Kill-domain tier selection, logging the active tier and what it does not
//!    promise. An operator who required Tier 2 is refused here: it is not
//!    implemented, and best effort must never be served under a guarantee's name.
//! 4. Seeded state, applied into $HOME before anything can observe the workspace.
//!    Then bind, behind the fail-closed listener guard (accepting nothing yet).
//! 5. The image's startup hook, if any (`--startup-hook`): after seeding so it
//!    layers on top of whatever the seed delivered, after binding so it is handed
//!    the bound tools address. Best-effort, never fatal. The hook execs, so it is
//!    an ordinary dumpable process for up to its timeout; that is safe only
//!    because it is handed the session env allowlist, not this process's
//!    environment, and because no session exists yet to read it.
//! 6. Serve.
//!
//! Graceful shutdown runs the same order in reverse: notice → grace →
//! `close_code::RUNTIME_REPLACED` → session teardown.

use anyhow::{bail, Context, Result};
use clap::Parser;
use openab_pty::admin_auth::{parse_verifier_hash, AdminAuthenticator};
use openab_pty::audit::{hash_fingerprint, AuditLogger};
use openab_pty::config::{self, PtyConfig};
use openab_pty::containment::{self, ContainmentStatus};
use openab_pty::killdomain::{self, establish_subreaper, KillDomain, TrackingLimits};
use openab_pty::server::{self, AppState, ServerConfig};
use openab_pty::session::{PortablePtySpawner, SessionManager, SessionPolicy};
use openab_pty::token::TokenStore;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "openab-pty",
    version,
    about = "OpenAB PTY runtime — remote sandboxed terminal sessions (internal, unpublished)"
)]
struct Cli {
    /// Path to the delivered `[pty]` projection.
    #[arg(
        short,
        long,
        value_name = "FILE",
        default_value = "/etc/openab-pty/config.toml"
    )]
    config: PathBuf,

    /// Validate a projection and exit. Same validator the runtime applies at
    /// startup, exposed so an operator can check a hand-generated projection and
    /// CI can reuse it as a guard test.
    #[arg(long, value_name = "FILE")]
    validate_projection: Option<PathBuf>,

    /// Generate a bootstrap admin credential and its verifier hash, then exit.
    /// The credential is printed once, to the operator's terminal, and is never
    /// stored by the runtime; only the `sha256:` verifier belongs in a projection.
    #[arg(long)]
    generate_admin_credential: bool,

    /// An executable the image provides, run once after seeding and before
    /// serving — where an image wires its own CLI's config (e.g. the tools
    /// MCP). Set by the image's entrypoint, not an operator knob. Best-effort:
    /// a failure or timeout is logged and serving continues.
    #[arg(long, value_name = "FILE")]
    startup_hook: Option<PathBuf>,
}

fn main() -> Result<()> {
    // DEFERRED: a JSON logging layer. Nothing ingests these logs yet;
    // `tracing`'s text output is what an operator reads with
    // `kubectl logs`/`ecs execute-command` today, and the
    // audit trail — the part that must be machine-readable — is already
    // structured and serialised by `crate::audit`.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();

    // (1) Containment first. Nothing above this line reads a credential, and
    // nothing below it may run if the barrier could not be established.
    match containment::establish_transient_secret_barrier() {
        Ok(ContainmentStatus::Active) => {
            tracing::info!("transient-secret barrier active (PR_SET_DUMPABLE=0)")
        }
        Ok(ContainmentStatus::Unsupported) => tracing::warn!(
            "PR_SET_DUMPABLE is Linux-only and this is not Linux: the same-UID containment \
             model does NOT hold on this platform. Non-Linux targets are out of scope for the \
             MVP and must not be treated as protected"
        ),
        Err(error) => {
            // Fail closed: refuse to serve *before* reading any credential input.
            bail!("refusing to start: could not establish PR_SET_DUMPABLE=0 ({error})");
        }
    }

    if cli.generate_admin_credential {
        return print_generated_admin_credential();
    }

    if let Some(path) = cli.validate_projection.as_ref() {
        return validate_only(path);
    }

    // (2) Fail-closed projection validation.
    let projection = config::validate_projection_file(&cli.config)
        .map_err(|error| anyhow::anyhow!("{error}"))
        .with_context(|| format!("invalid PTY projection at {}", cli.config.display()))?;
    if !projection.enabled {
        bail!(
            "[pty].enabled is false in {}: refusing to serve a disabled runtime",
            cli.config.display()
        );
    }

    let stale_config_days = config::config_file_age_days(&cli.config);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building the Tokio runtime")?;
    runtime.block_on(run(projection, cli.startup_hook, stale_config_days))
}

fn print_generated_admin_credential() -> Result<()> {
    let generated = AdminAuthenticator::generate();
    // Printed to stdout on the operator's trusted side only. It is never written
    // to a config file, never placed in an environment variable, and never
    // retained by the runtime — only the verifier below is delivered.
    println!(
        "credential: {}",
        String::from_utf8_lossy(generated.plaintext.as_bytes())
    );
    println!("admin_credential_hash = \"{}\"", generated.verifier);
    Ok(())
}

fn validate_only(path: &PathBuf) -> Result<()> {
    match config::validate_projection_file(path) {
        Ok(projection) => {
            println!("{}: OK", path.display());
            println!("  listen                  = {}", projection.listen);
            println!(
                "  command                 = {}",
                projection.command.display()
            );
            println!("  max_sessions            = {}", projection.max_sessions);
            println!(
                "  absolute_session_ttl    = {}s",
                projection.absolute_session_ttl.as_secs()
            );
            println!(
                "  kill_domain_tier        = {}",
                projection.kill_domain_requirement.as_config_value()
            );
            if !projection.acp_socket.is_empty() {
                println!("  acp_socket              = {}", projection.acp_socket);
                println!("  acp_max_agents          = {}", projection.acp_max_agents);
            }
            if let Ok(verifier) = parse_verifier_hash(&projection.admin_credential_hash) {
                println!(
                    "  admin_verifier          = {}",
                    hash_fingerprint(&verifier)
                );
            }
            println!(
                "  admin_session_ttl       = {}s",
                projection.admin_session_ttl.as_secs()
            );
            if let Some(days) = config::config_file_age_days(path) {
                println!(
                    "  warning                 = config file is {days}d old (>= {}d); consider rotating the bootstrap admin credential (docs/admin-credential-rotation.md)",
                    config::BOOTSTRAP_CREDENTIAL_ROTATION_WARN_DAYS
                );
            }
            // The tier is never surfaced without its guarantee label, here
            // included: `describe()` carries the BEST-EFFORT wording the ADR
            // requires wherever the tier appears.
            match killdomain::resolve_tier(projection.kill_domain_requirement) {
                Ok(tier) => println!("  {}", tier.describe()),
                Err(error) => {
                    // A validator that prints OK for a projection the runtime
                    // refuses to start on is a broken measurement.
                    eprintln!("{}: REJECTED: {error}", path.display());
                    std::process::exit(1);
                }
            }
            Ok(())
        }
        Err(error) => {
            // A non-zero exit is what makes this usable as a CI guard.
            eprintln!("{}: REJECTED: {error}", path.display());
            std::process::exit(1);
        }
    }
}

async fn run(
    projection: PtyConfig,
    startup_hook: Option<PathBuf>,
    stale_config_days: Option<u64>,
) -> Result<()> {
    let audit = AuditLogger::production_stderr();

    // (3) Kill domain. Reaping first (best effort, never fail-closed), then the
    // operator-actionable log line. Tier 2 is not implemented, so an operator
    // who required it is refused here rather than served best effort.
    let subreaper = establish_subreaper();
    tracing::info!(?subreaper, "child-subreaper status");

    let tier = killdomain::resolve_tier(projection.kill_domain_requirement)
        .map_err(|error| anyhow::anyhow!("{error}"))
        .context("kill-domain tier selection")?;
    tracing::info!("{}", tier.describe());
    let kill = Arc::new(KillDomain::new(TrackingLimits::default(), audit.clone()));

    let spawner = Arc::new(PortablePtySpawner);
    // (4) Seed before any session machinery exists, not merely before binding. /workspace is one trust zone shared by every
    // session, so a session must never be able to observe a half-applied archive --
    // and an agent whose steering files arrived late is an agent that behaved like a
    // different one for its first few seconds.
    //
    // A failure here refuses to serve. The alternative is a host that looks healthy
    // while missing the instructions that define it.
    if !projection.seed_dir.is_empty() {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/workspace".to_string());
        // Two minutes: enough for a realistic bundle of steering files and skills,
        // and short enough that a mistake in the seed directory cannot hold a
        // deployment in PROVISIONING indefinitely.
        let budget = std::time::Duration::from_secs(120);
        let applied = openab_pty::seed::apply_dir(
            std::path::Path::new(&projection.seed_dir),
            std::path::Path::new(&home),
            budget,
        )
        .context("refusing to serve: seeded state could not be applied")?;
        if applied.archives.is_empty() {
            tracing::info!("seed: nothing to apply");
        }
    }

    let tokens = TokenStore::new(projection.attach_token_ttl, audit.clone());
    let verifier = tokens.attach_verifier();
    let admin =
        AdminAuthenticator::from_verifier_hash(&projection.admin_credential_hash, audit.clone())
            .map_err(|error| anyhow::anyhow!("{error}"))
            .context("admin verifier")?;
    tracing::info!(
        verifier = admin.verifier_fingerprint(),
        "remote admin plane enabled: the credential is the only boundary (no in-container admin \
         socket exists, and locality authorizes nothing)"
    );
    if let Some(days) = stale_config_days {
        tracing::warn!(
            days,
            verifier = admin.verifier_fingerprint(),
            "bootstrap admin credential config has not been updated in >= {} days; rotate per docs/admin-credential-rotation.md",
            config::BOOTSTRAP_CREDENTIAL_ROTATION_WARN_DAYS
        );
    }

    let policy = SessionPolicy::from_config(&projection);
    let listen = projection.listen.clone();
    let admin_hash = projection.admin_credential_hash.clone();
    let tls_terminated_upstream = projection.tls_terminated_upstream;
    let server_config = ServerConfig {
        listen: listen.clone(),
        tls_terminated_upstream,
        drain_grace: Duration::from_secs(3),
        tick_interval: Duration::from_secs(1),
        tools_attach_ttl: projection.tools_attach_ttl,
        tools_attach_ttl_ceiling: projection.tools_attach_ttl_ceiling,
        tools_ping_interval: openab_pty::tools::PING_INTERVAL,
        admin_session_ttl: projection.admin_session_ttl,
        tools_list_mode: projection.tools_list_mode,
        human_presence_window: projection.human_presence_window,
        floor_grant_ttl: projection.floor_grant_ttl,
        automation_token_ttl: projection.automation_token_ttl,
    };
    let tools_listen = projection.tools_listen.clone();
    let acp_socket = projection.acp_socket.clone();
    let acp_argv = projection.acp_argv.clone();
    let acp_max_agents = projection.acp_max_agents;

    let manager = SessionManager::new(projection, policy, tokens, audit.clone(), kill, spawner)
        .map_err(|error| anyhow::anyhow!("{error}"))
        .context("session manager")?;

    // (4) Bind behind the fail-closed guard. `listen` may be empty when
    // `acp_socket` is configured (agent-only container).
    let listener = if listen.is_empty() {
        tracing::info!("PTY listener disabled (listen is empty; ACP socket mode only)");
        None
    } else {
        let listener = server::bind(&listen, &admin_hash, tls_terminated_upstream)
            .await
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        let local = listener
            .local_addr()
            .map(|addr| addr.to_string())
            .unwrap_or_else(|_| listen.clone());
        tracing::info!(
            listen = %local,
            tls_terminated_upstream,
            "openab-pty listening: GET /pty/{{session}} attaches, /admin/* is the whole admin plane"
        );
        Some(listener)
    };

    // Optional ACP Unix socket broker (#83).
    #[cfg(unix)]
    let acp_bound = if acp_socket.is_empty() {
        None
    } else {
        let path = PathBuf::from(&acp_socket);
        let acp_listener = openab_pty::acp::bind_acp_socket(&path)
            .map_err(|error| anyhow::anyhow!("{error}"))
            .with_context(|| format!("binding ACP socket at {}", path.display()))?;
        let broker = Arc::new(openab_pty::acp::AcpBroker::new(
            openab_pty::acp::AcpBrokerConfig::new(path.clone(), acp_argv, acp_max_agents),
            audit.clone(),
        ));
        tracing::info!(
            acp_socket = %path.display(),
            acp_max_agents,
            "ACP unix socket broker listening"
        );
        Some((broker, acp_listener))
    };
    #[cfg(not(unix))]
    let acp_bound: Option<()> = if acp_socket.is_empty() {
        None
    } else {
        bail!("acp_socket is only supported on Unix targets");
    };

    // Loopback-only, re-checked on the bound address. Disabled unless configured:
    // an unauthenticated surface is not something to enable by default.
    let tools_listener = if tools_listen.is_empty() {
        None
    } else {
        Some(
            server::bind_tools(&tools_listen)
                .await
                .map_err(|error| anyhow::anyhow!("{error}"))?,
        )
    };

    // (5) The image's startup hook. After the seed, so a seeded config file is
    // what the hook edits rather than what overwrites the hook's edit; after the
    // binds, so it is handed the tools address actually bound (the one sessions
    // get) rather than re-deriving it; before serving, so no session exists and
    // none can see a half-written config. It gets the session env allowlist,
    // never this process's environment. See `openab_pty::hook`.
    if let Some(hook) = startup_hook {
        let tools_bound = tools_listener
            .as_ref()
            .and_then(|listener| listener.local_addr().ok())
            .map(|addr| addr.to_string());
        // Not std::env::vars(): a non-UTF-8 variable must not panic the boot.
        let env =
            openab_pty::hook::hook_env(openab_pty::session::utf8_env(), tools_bound.as_deref());
        // Best-effort end to end: even the blocking task itself failing (a
        // panic inside it) is a warning, never a reason to refuse to serve.
        if let Err(error) = tokio::task::spawn_blocking(move || {
            openab_pty::hook::run_startup_hook(&hook, &env, openab_pty::hook::STARTUP_HOOK_TIMEOUT)
        })
        .await
        {
            tracing::warn!(%error, "startup hook task failed; serving anyway");
        }
    }

    // (6) Serve.
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    #[cfg(unix)]
    let acp_broker = acp_bound.as_ref().map(|(broker, _)| Arc::clone(broker));

    let pty_fut = async {
        if let Some(listener) = listener {
            let mut state = AppState::new(manager, verifier, admin, audit, server_config);
            #[cfg(unix)]
            if let Some(broker) = acp_broker {
                if let Some(state_mut) = Arc::get_mut(&mut state) {
                    state_mut.acp = Some(broker);
                }
            }
            let mut rx = shutdown_rx.clone();
            server::serve_with_tools(state, listener, tools_listener, async move {
                let _ = rx.wait_for(|&v| v).await;
            })
            .await
            .map_err(|error| anyhow::anyhow!("{error}"))
        } else {
            Ok(())
        }
    };

    #[cfg(unix)]
    let acp_fut = async {
        if let Some((broker, acp_listener)) = acp_bound {
            let mut rx = shutdown_rx.clone();
            openab_pty::acp::serve_acp(broker, acp_listener, async move {
                let _ = rx.wait_for(|&v| v).await;
            })
            .await
            .map_err(|error| anyhow::anyhow!("{error}"))
        } else {
            Ok(())
        }
    };
    #[cfg(not(unix))]
    let acp_fut = async {
        let _ = acp_bound;
        Ok::<(), anyhow::Error>(())
    };

    tokio::try_join!(pty_fut, acp_fut)?;
    tracing::info!("openab-pty stopped");
    Ok(())
}

/// SIGTERM (the container path) or Ctrl-C (the interactive one).
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(signal) => signal,
                Err(error) => {
                    tracing::warn!(%error, "SIGTERM handler unavailable; Ctrl-C only");
                    let _ = tokio::signal::ctrl_c().await;
                    return;
                }
            };
        tokio::select! {
            _ = term.recv() => tracing::info!("SIGTERM received"),
            _ = tokio::signal::ctrl_c() => tracing::info!("interrupt received"),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
