//! Validation of the delivered, least-privilege `[pty]` configuration projection.
//!
//! This crate never resolves cloud secrets. The projection is materialized outside
//! the PTY trust boundary, and the validator rejects any evidence that a broker
//! config, cloud reference, or unresolved `${secrets.*}` value leaked into it.
//!
//! The projection is deliberately **small**: only values the ADR names as
//! operator-facing behaviour are knobs. Liveness, takeover, and teardown-grace
//! values are constants in [`crate::session`] — nobody asked to configure them
//! and no telemetry exists to tune them, so an unknown `[pty]` key is a startup
//! error rather than a silently-ignored one.

use crate::admin_auth::parse_verifier_hash;
use crate::session::{MISSED_PINGS_BEFORE_DETACHED, PING_INTERVAL, TTL_WARNING_LEAD};
use crate::tools::ToolsListMode;
use crate::Error;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use toml::Value;

/// Age after which a static on-disk projection triggers a rotation reminder for
/// the bootstrap admin credential verifier.
pub const BOOTSTRAP_CREDENTIAL_ROTATION_WARN_DAYS: u64 = 90;

/// Default human-presence window in seconds (issue #99 / decision document D1 Q2).
pub const DEFAULT_HUMAN_PRESENCE_WINDOW_SECS: u64 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KillDomainRequirement {
    Tier1Allowed,
    /// Retained so an operator who requires the hard guarantee is refused at
    /// startup. Tier 2 is not implemented — see [`crate::killdomain`].
    Tier2Required,
}

impl KillDomainRequirement {
    /// The `kill_domain_tier` token that produces this value.
    ///
    /// Surfaces (`--validate-projection`, logs) must print *this*, not the Debug
    /// name: `Tier1Allowed` is not accepted by [`parse_kill_domain`], so printing
    /// it hands the operator a value their config will reject.
    pub fn as_config_value(self) -> &'static str {
        match self {
            Self::Tier1Allowed => "tier1",
            Self::Tier2Required => "tier2-required",
        }
    }
}

#[derive(Clone, Debug)]
pub struct PtyConfig {
    pub enabled: bool,
    pub listen: String,
    pub tls_terminated_upstream: bool,
    pub command: PathBuf,
    pub max_sessions: usize,
    pub absolute_session_ttl: Duration,
    /// Lifetime of an attach token.
    ///
    /// Earned by dogfooding rather than added speculatively: the hardcoded
    /// 15-minute default made the product's headline case -- leave, come back
    /// later from another device -- unreachable, because the token died while
    /// the session lived for hours, and the only way back in was an
    /// admin-authenticated renew. A knob the operator hit three times in one
    /// session is a different thing from a knob nobody asked for.
    pub attach_token_ttl: Duration,
    pub detached_idle_ttl: Duration,
    pub scrollback_kib: usize,
    pub scrollback_replay: bool,
    /// Strip emulator-generated terminal capability replies before they reach the PTY.
    /// Default-on preserves compatibility with Ink CLIs; deployments whose TUI
    /// requires DA/CPR negotiation (currently Devin) opt out explicitly.
    pub filter_terminal_responses: bool,
    /// Literal `sha256:<64 lowercase hex>`; retained as a verifier, never a credential.
    pub admin_credential_hash: String,
    pub kill_domain_requirement: KillDomainRequirement,
    /// Directory of `*.tar.gz` archives to apply into `$HOME` before serving.
    ///
    /// Empty means no seeding, which is the default and what every deployment did
    /// before this existed. The runtime does not fetch these: something with
    /// credentials puts them there, and this only applies them. See `crate::seed`.
    pub seed_dir: String,
    /// Loopback address for the tools MCP listener (`POST /mcp/{session}/{key}`),
    /// the endpoint a coding CLI in a session reaches a reverse-attached Mac
    /// through. Empty (the default) disables the tools plane entirely: no
    /// listener, and `/tools/attach` refuses every upgrade. Must be loopback;
    /// this surface is unauthenticated by design and its boundary is the pod.
    pub tools_listen: String,
    /// Upper bound on a tools-attach grant requested by the admin plane.
    /// A request with no `ttl_secs` remains one hour; Connect/Remote may request
    /// up to this operator-controlled ceiling.
    pub tools_attach_ttl: Duration,
    /// The operator's permission to exceed the 24h default lease maximum
    /// (`24h..=365d`, default `24h`). `tools_attach_ttl` may not exceed it. While
    /// it is `24h` the runtime behaves exactly as before; raising it also
    /// enforces `min(tools_attach_ttl, session's remaining absolute TTL)`.
    pub tools_attach_ttl_ceiling: Duration,
    /// Upper bound on short-lived admin session tokens minted from the
    /// bootstrap credential (`1s..=24h`, default `1h`).
    pub admin_session_ttl: Duration,
    /// How `tools/list` exposes attached computers' tools (`always_prefixed` or
    /// `dynamic_list_changed`, default `always_prefixed`).
    pub tools_list_mode: ToolsListMode,
    /// Optional Unix domain socket path for the colocated ACP agent broker.
    /// Empty (the default) disables the ACP socket listener entirely.
    pub acp_socket: String,
    /// Command + args executed per ACP socket connection. Runtime-owned;
    /// clients cannot supply or override it.
    pub acp_argv: Vec<String>,
    /// Maximum concurrent ACP agent processes served on `acp_socket` (default 2).
    pub acp_max_agents: usize,
    /// Window within which a human keystroke on the attach input stream marks
    /// the operator as present (default `300s`).
    pub human_presence_window: Duration,
    /// Short expiry advertised on a dry-run floor grant (default `30s`, minimum `1s`).
    pub floor_grant_ttl: Duration,
    /// Lifetime of a per-session automation credential (default `900s`, minimum `1s`).
    pub automation_token_ttl: Duration,
}

const PTY_KEYS: &[&str] = &[
    "enabled",
    "listen",
    "tls_terminated_upstream",
    "command",
    "max_sessions",
    "absolute_session_ttl",
    "attach_token_ttl",
    "detached_idle_ttl",
    "scrollback_kib",
    "scrollback_replay",
    "filter_terminal_responses",
    "admin_credential_hash",
    "kill_domain_tier",
    "seed_dir",
    "tools_listen",
    "tools_attach_ttl",
    "tools_attach_ttl_ceiling",
    "admin_session_ttl",
    "tools_list_mode",
    "acp_socket",
    "acp_argv",
    "acp_max_agents",
    "human_presence_window",
    "floor_grant_ttl",
    "automation_token_ttl",
];

/// Parse and fail-closed validate a delivered PTY projection.
///
/// This is intentionally reusable by startup, `--validate-projection`, and CI
/// guard tests. It accepts literals and `${VAR}` expansion only; no cloud resolver
/// is linked or invoked here. `admin_credential_hash` is stricter: it is literal
/// only, so an unset or poisoned env expression can never disable admin auth.
pub fn validate_projection(input: &str) -> Result<PtyConfig, Error> {
    let mut root: Value = toml::from_str(input)
        .map_err(|error| Error::Config(format!("invalid TOML projection: {error}")))?;
    reject_unsafe_values(&root)?;

    let root_table = root
        .as_table_mut()
        .ok_or_else(|| Error::Config("PTY projection root must be a TOML table".into()))?;
    if root_table.contains_key("secrets") {
        return Err(Error::Config(
            "[secrets.refs] is forbidden in a delivered PTY projection".into(),
        ));
    }
    let sections: BTreeSet<&str> = root_table.keys().map(String::as_str).collect();
    if sections != BTreeSet::from(["pty"]) {
        return Err(Error::Config(format!(
            "PTY projection may contain only [pty], found [{}]; broker sections and shared source config are forbidden",
            sections.into_iter().collect::<Vec<_>>().join(", ")
        )));
    }

    let pty = root_table
        .get_mut("pty")
        .and_then(Value::as_table_mut)
        .ok_or_else(|| Error::Config("[pty] must be a table".into()))?;
    for key in pty.keys() {
        if !PTY_KEYS.contains(&key.as_str()) {
            return Err(Error::Config(format!("unknown [pty] key {key:?}")));
        }
    }

    // The verifier is checked before interpolation. A fail-open here would let a
    // poisoned projection turn off remote admin authentication entirely.
    let raw_hash = required_string(pty, "admin_credential_hash")?.to_owned();
    if raw_hash.is_empty() || raw_hash.contains("${") {
        return Err(Error::Config(
            "admin_credential_hash must be a non-empty literal verifier hash; interpolation is forbidden"
                .into(),
        ));
    }
    parse_verifier_hash(&raw_hash)?;

    interpolate_table(pty)?;
    let config = PtyConfig {
        enabled: bool_with_default(pty, "enabled", false)?,
        listen: string_with_default(pty, "listen", "0.0.0.0:8090")?.to_owned(),
        tls_terminated_upstream: bool_with_default(pty, "tls_terminated_upstream", true)?,
        command: PathBuf::from(string_with_default(pty, "command", "/bin/bash")?),
        max_sessions: usize_with_default(pty, "max_sessions", 4)?,
        absolute_session_ttl: duration_with_default(pty, "absolute_session_ttl", "12h")?,
        attach_token_ttl: duration_with_default(pty, "attach_token_ttl", "15m")?,
        detached_idle_ttl: duration_with_default(pty, "detached_idle_ttl", "30m")?,
        scrollback_kib: usize_with_default(pty, "scrollback_kib", 1024)?,
        scrollback_replay: bool_with_default(pty, "scrollback_replay", false)?,
        filter_terminal_responses: bool_with_default(pty, "filter_terminal_responses", true)?,
        admin_credential_hash: raw_hash,
        seed_dir: string_with_default(pty, "seed_dir", "")?.to_string(),
        tools_listen: string_with_default(pty, "tools_listen", "")?.to_string(),
        tools_attach_ttl: duration_with_default(pty, "tools_attach_ttl", "24h")?,
        tools_attach_ttl_ceiling: duration_with_default(pty, "tools_attach_ttl_ceiling", "24h")?,
        admin_session_ttl: duration_with_default(pty, "admin_session_ttl", "1h")?,
        tools_list_mode: parse_tools_list_mode(string_with_default(
            pty,
            "tools_list_mode",
            "always_prefixed",
        )?)?,
        human_presence_window: duration_with_default(pty, "human_presence_window", "300s")?,
        floor_grant_ttl: duration_with_default(pty, "floor_grant_ttl", "30s")?,
        automation_token_ttl: duration_with_default(pty, "automation_token_ttl", "900s")?,
        kill_domain_requirement: parse_kill_domain(string_with_default(
            pty,
            "kill_domain_tier",
            "tier1",
        )?)?,
        acp_socket: string_with_default(pty, "acp_socket", "")?.to_string(),
        acp_argv: string_array_with_default(pty, "acp_argv")?,
        acp_max_agents: usize_with_default(pty, "acp_max_agents", 2)?,
    };
    validate_lifecycle(&config)?;
    if config.human_presence_window.is_zero() {
        return Err(Error::Config(
            "human_presence_window must be non-zero".into(),
        ));
    }
    if config.floor_grant_ttl < Duration::from_secs(1) {
        return Err(Error::Config("floor_grant_ttl must be at least 1s".into()));
    }
    if config.automation_token_ttl < Duration::from_secs(1) {
        return Err(Error::Config(
            "automation_token_ttl must be at least 1s".into(),
        ));
    }
    validate_admission(&config)?;
    Ok(config)
}

/// Read a local delivered projection and run the same validation used at startup.
pub fn validate_projection_file(path: impl AsRef<Path>) -> Result<PtyConfig, Error> {
    let content = std::fs::read_to_string(path)?;
    validate_projection(&content)
}

/// Return whole days elapsed since `modified` if it is at least
/// [`BOOTSTRAP_CREDENTIAL_ROTATION_WARN_DAYS`].
pub fn stale_config_age_days(modified: SystemTime, now: SystemTime) -> Option<u64> {
    let days = now.duration_since(modified).ok()?.as_secs() / 86_400;
    (days >= BOOTSTRAP_CREDENTIAL_ROTATION_WARN_DAYS).then_some(days)
}

/// Check the on-disk projection's modification timestamp for rotation staleness.
/// Ephemeral container boots rewrite `/tmp/openab-pty/config.toml` every start
/// and return `None`; static host deployments with an untouched projection older
/// than 90 days surface a reminder.
pub fn config_file_age_days(path: impl AsRef<Path>) -> Option<u64> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    stale_config_age_days(modified, SystemTime::now())
}

fn reject_unsafe_values(value: &Value) -> Result<(), Error> {
    match value {
        Value::String(value) => {
            if value.contains("${secrets.") {
                return Err(Error::Config(
                    "${secrets.*} interpolation is forbidden in a PTY projection".into(),
                ));
            }
            if value.contains("://") {
                return Err(Error::Config(
                    "remote/cloud URI references are forbidden in a PTY projection".into(),
                ));
            }
            Ok(())
        }
        Value::Array(values) => values.iter().try_for_each(reject_unsafe_values),
        Value::Table(values) => values.values().try_for_each(reject_unsafe_values),
        _ => Ok(()),
    }
}

fn interpolate_table(table: &mut toml::map::Map<String, Value>) -> Result<(), Error> {
    for (key, value) in table {
        if key == "admin_credential_hash" {
            continue;
        }
        if let Value::String(text) = value {
            *text = interpolate_env(text)?;
        }
    }
    Ok(())
}

fn interpolate_env(input: &str) -> Result<String, Error> {
    let mut output = String::with_capacity(input.len());
    let mut remainder = input;
    while let Some(start) = remainder.find("${") {
        output.push_str(&remainder[..start]);
        let after_open = &remainder[start + 2..];
        let Some(end) = after_open.find('}') else {
            return Err(Error::Config("unterminated ${VAR} interpolation".into()));
        };
        let name = &after_open[..end];
        if !is_env_name(name) {
            return Err(Error::Config(format!(
                "invalid interpolation ${{{name}}}; only ${{VAR}} environment values are allowed"
            )));
        }
        let value = std::env::var(name).map_err(|_| {
            Error::Config(format!(
                "environment variable {name:?} required by PTY projection is unset"
            ))
        })?;
        if value.contains("://") || value.contains("${secrets.") {
            return Err(Error::Config(format!(
                "environment value {name:?} resolves to a forbidden remote/cloud reference"
            )));
        }
        output.push_str(&value);
        remainder = &after_open[end + 1..];
    }
    output.push_str(remainder);
    Ok(output)
}

pub fn is_env_name(name: &str) -> bool {
    let mut chars = name.bytes();
    matches!(chars.next(), Some(b) if b.is_ascii_alphabetic() || b == b'_')
        && chars.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn required_string<'a>(
    table: &'a toml::map::Map<String, Value>,
    key: &str,
) -> Result<&'a str, Error> {
    table
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Config(format!("[pty].{key} must be a string and is required")))
}

fn string_with_default<'a>(
    table: &'a toml::map::Map<String, Value>,
    key: &str,
    default: &'a str,
) -> Result<&'a str, Error> {
    match table.get(key) {
        None => Ok(default),
        Some(value) => value
            .as_str()
            .ok_or_else(|| Error::Config(format!("[pty].{key} must be a string"))),
    }
}

fn bool_with_default(
    table: &toml::map::Map<String, Value>,
    key: &str,
    default: bool,
) -> Result<bool, Error> {
    match table.get(key) {
        None => Ok(default),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| Error::Config(format!("[pty].{key} must be a boolean"))),
    }
}

fn usize_with_default(
    table: &toml::map::Map<String, Value>,
    key: &str,
    default: usize,
) -> Result<usize, Error> {
    match table.get(key).and_then(Value::as_integer) {
        None if !table.contains_key(key) => Ok(default),
        Some(value) if value >= 0 => {
            usize::try_from(value).map_err(|_| Error::Config(format!("[pty].{key} is too large")))
        }
        _ => Err(Error::Config(format!(
            "[pty].{key} must be a non-negative integer"
        ))),
    }
}

fn duration_with_default(
    table: &toml::map::Map<String, Value>,
    key: &str,
    default: &str,
) -> Result<Duration, Error> {
    parse_duration(key, string_with_default(table, key, default)?)
}

fn string_array_with_default(
    table: &toml::map::Map<String, Value>,
    key: &str,
) -> Result<Vec<String>, Error> {
    match table.get(key) {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(ToOwned::to_owned)
                    .ok_or_else(|| Error::Config(format!("[pty].{key} elements must be strings")))
            })
            .collect(),
        Some(_) => Err(Error::Config(format!(
            "[pty].{key} must be an array of strings"
        ))),
    }
}

fn parse_duration(key: &str, value: &str) -> Result<Duration, Error> {
    let split = value
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| Error::Config(format!("{key} needs a unit (s, m, h, d)")))?;
    let (number, unit) = value.split_at(split);
    let amount: u64 = number
        .parse()
        .map_err(|_| Error::Config(format!("{key} must be a positive integer duration")))?;
    if amount == 0 {
        return Err(Error::Config(format!("{key} must be greater than zero")));
    }
    let seconds = match unit {
        "s" => Some(amount),
        "m" => amount.checked_mul(60),
        "h" => amount.checked_mul(60 * 60),
        "d" => amount.checked_mul(24 * 60 * 60),
        _ => return Err(Error::Config(format!("{key} unit must be s, m, h, or d"))),
    }
    .ok_or_else(|| Error::Config(format!("{key} overflows")))?;
    Ok(Duration::from_secs(seconds))
}

fn parse_kill_domain(value: &str) -> Result<KillDomainRequirement, Error> {
    match value {
        "tier1" => Ok(KillDomainRequirement::Tier1Allowed),
        "tier2-required" => Ok(KillDomainRequirement::Tier2Required),
        _ => Err(Error::Config(
            "kill_domain_tier must be tier1 or tier2-required".into(),
        )),
    }
}

fn parse_tools_list_mode(value: &str) -> Result<ToolsListMode, Error> {
    match value {
        "always_prefixed" => Ok(ToolsListMode::AlwaysPrefixed),
        "dynamic_list_changed" => Ok(ToolsListMode::DynamicListChanged),
        _ => Err(Error::Config(
            "tools_list_mode must be always_prefixed or dynamic_list_changed".into(),
        )),
    }
}

/// Cross-field checks between the two configurable TTLs and the fixed liveness
/// constants. A projection whose idle TTL fires before a half-open socket can be
/// detected, or before the client-visible warning can be sent, is a startup
/// error rather than a liveness model nobody reviewed.
fn validate_lifecycle(config: &PtyConfig) -> Result<(), Error> {
    let detach_after = PING_INTERVAL
        .checked_mul(MISSED_PINGS_BEFORE_DETACHED)
        .ok_or_else(|| Error::Config("liveness constants overflow".into()))?;
    if detach_after >= config.detached_idle_ttl {
        return Err(Error::Config(
            "detached_idle_ttl must be longer than the fixed ping interval × missed-ping budget \
             so half-open sockets detach before idle teardown"
                .into(),
        ));
    }
    if TTL_WARNING_LEAD >= config.detached_idle_ttl {
        return Err(Error::Config(
            "detached_idle_ttl must be longer than the fixed TTL warning lead so the expiry \
             warning precedes teardown"
                .into(),
        ));
    }
    if config.attach_token_ttl > config.absolute_session_ttl {
        return Err(Error::Config(format!(
            "attach_token_ttl ({:?}) must not exceed absolute_session_ttl ({:?}): a token \
             that outlives every session it could attach to only widens theft exposure",
            config.attach_token_ttl, config.absolute_session_ttl
        )));
    }
    if config.absolute_session_ttl < config.detached_idle_ttl {
        return Err(Error::Config(
            "absolute_session_ttl must not be shorter than detached_idle_ttl".into(),
        ));
    }
    if config.tools_attach_ttl.is_zero() {
        return Err(Error::Config("tools_attach_ttl must be non-zero".into()));
    }
    let ceiling = config.tools_attach_ttl_ceiling;
    if ceiling < crate::tools::DEFAULT_TOOLS_ATTACH_MAX_TTL
        || ceiling > crate::tools::MAX_TOOLS_ATTACH_CEILING
    {
        return Err(Error::Config(format!(
            "tools_attach_ttl_ceiling must be between 24h and 365d, got {ceiling:?}"
        )));
    }
    if config.tools_attach_ttl > ceiling {
        // At the default ceiling the text is the pre-existing one, byte for byte.
        return Err(Error::Config(
            if ceiling == crate::tools::DEFAULT_TOOLS_ATTACH_MAX_TTL {
                format!(
                    "tools_attach_ttl must not exceed the hard 24h lease maximum ({:?})",
                    crate::tools::DEFAULT_TOOLS_ATTACH_MAX_TTL
                )
            } else {
                format!("tools_attach_ttl must not exceed tools_attach_ttl_ceiling ({ceiling:?})")
            },
        ));
    }
    if config.admin_session_ttl.is_zero()
        || config.admin_session_ttl > crate::admin_auth::MAX_ADMIN_SESSION_TTL
    {
        return Err(Error::Config(format!(
            "admin_session_ttl must be between 1s and 24h, got {:?}",
            config.admin_session_ttl
        )));
    }
    if !config.tools_listen.is_empty() && !crate::server::bind_is_loopback(&config.tools_listen) {
        // Fail closed. The tools listener carries no credential of its own: its
        // whole boundary is "only this pod can reach it", which a non-loopback
        // bind silently removes.
        return Err(Error::Config(format!(
            "tools_listen ({}) must bind loopback: the tools MCP surface is unauthenticated and \
             may only be reachable from inside the pod",
            config.tools_listen
        )));
    }
    Ok(())
}

fn validate_admission(config: &PtyConfig) -> Result<(), Error> {
    if config.listen.is_empty() && config.acp_socket.is_empty() {
        return Err(Error::Config(
            "listen must not be empty unless acp_socket is configured".into(),
        ));
    }
    if config.listen.is_empty() && !config.tools_listen.is_empty() {
        return Err(Error::Config(
            "tools_listen requires listen to be configured".into(),
        ));
    }
    if config.max_sessions == 0 {
        return Err(Error::Config("max_sessions must be non-zero".into()));
    }
    if config.command.as_os_str().is_empty() || !config.command.is_absolute() {
        return Err(Error::Config(
            "command must be a non-empty absolute local path".into(),
        ));
    }
    if !config.acp_socket.is_empty() {
        let sock_path = Path::new(&config.acp_socket);
        if !sock_path.is_absolute() {
            return Err(Error::Config(
                "acp_socket must be a non-empty absolute path".into(),
            ));
        }
        #[cfg(unix)]
        crate::acp::validate_socket_path_len(sock_path)?;
        if config.acp_argv.is_empty() || config.acp_argv[0].is_empty() {
            return Err(Error::Config(
                "acp_argv must be a non-empty array when acp_socket is set".into(),
            ));
        }
        if config.acp_max_agents == 0 {
            return Err(Error::Config(
                "acp_max_agents must be non-zero when acp_socket is set".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn valid() -> String {
        format!(
            r#"[pty]
enabled = true
listen = "0.0.0.0:8090"
tls_terminated_upstream = true
command = "/bin/bash"
max_sessions = 4
absolute_session_ttl = "12h"
scrollback_kib = 1024
scrollback_replay = false
admin_credential_hash = "{HASH}"
"#
        )
    }

    #[test]
    fn accepts_materialized_projection() {
        let config = validate_projection(&valid()).unwrap();
        assert_eq!(config.max_sessions, 4);
        assert_eq!(config.detached_idle_ttl, Duration::from_secs(30 * 60));
        assert!(
            config.filter_terminal_responses,
            "omitted config must preserve the existing safe default"
        );
        assert_eq!(
            config.kill_domain_requirement,
            KillDomainRequirement::Tier1Allowed
        );
    }

    #[test]
    fn terminal_response_filter_can_be_explicitly_disabled() {
        let config =
            validate_projection(&format!("{}filter_terminal_responses = false\n", valid()))
                .expect("Devin deployments need terminal capability replies");
        assert!(!config.filter_terminal_responses);
    }

    #[test]
    fn terminal_response_filter_rejects_non_boolean_values() {
        let error = validate_projection(&format!(
            "{}filter_terminal_responses = \"false\"\n",
            valid()
        ))
        .expect_err("a quoted boolean must fail closed");
        assert!(
            error.to_string().contains("filter_terminal_responses"),
            "{error}"
        );
    }

    #[test]
    fn the_two_configurable_ttls_round_trip_into_session_policy() {
        let config = validate_projection(&format!("{}detached_idle_ttl = \"40m\"\n", valid()))
            .expect("both TTLs are operator-facing");
        let policy = crate::session::SessionPolicy::from_config(&config);
        assert_eq!(policy.absolute_ttl, config.absolute_session_ttl);
        assert_eq!(policy.detached_idle_ttl, Duration::from_secs(40 * 60));
        // Everything else is a constant, not a knob.
        assert_eq!(policy.ping_interval, PING_INTERVAL);
        assert_eq!(
            policy.missed_pings_before_detached,
            MISSED_PINGS_BEFORE_DETACHED
        );
        assert_eq!(policy.ttl_warning_lead, TTL_WARNING_LEAD);
        assert_eq!(
            policy.max_takeovers_per_window,
            crate::session::MAX_TAKEOVERS_PER_WINDOW
        );
        assert_eq!(policy.takeover_window, crate::session::TAKEOVER_WINDOW);
        assert_eq!(policy.teardown_grace, crate::session::TEARDOWN_GRACE);
    }

    #[test]
    fn long_ttl_8760h_idle_and_8760h_absolute_round_trip_exactly() {
        let config = validate_projection(&format!(
            "{}detached_idle_ttl = \"8760h\"\n",
            valid().replace(
                "absolute_session_ttl = \"12h\"",
                "absolute_session_ttl = \"8760h\"",
            )
        ))
        .expect("a 365-day idle and absolute lifetime is a valid projection");
        let year = Duration::from_secs(8760 * 60 * 60);
        assert_eq!(config.detached_idle_ttl, year);
        assert_eq!(config.absolute_session_ttl, year);
        let policy = crate::session::SessionPolicy::from_config(&config);
        assert_eq!(policy.detached_idle_ttl, year);
        assert_eq!(policy.absolute_ttl, year);
    }

    #[test]
    fn long_ttl_720h_idle_and_365d_absolute_round_trip_exactly() {
        let config = validate_projection(&format!(
            "{}detached_idle_ttl = \"720h\"\n",
            valid().replace(
                "absolute_session_ttl = \"12h\"",
                "absolute_session_ttl = \"365d\"",
            )
        ))
        .expect("a 30-day idle TTL under a 365-day absolute lifetime is valid");
        let thirty_days = Duration::from_secs(30 * 24 * 60 * 60);
        let year = Duration::from_secs(365 * 24 * 60 * 60);
        assert_eq!(config.detached_idle_ttl, thirty_days);
        assert_eq!(config.absolute_session_ttl, year);
        let policy = crate::session::SessionPolicy::from_config(&config);
        assert_eq!(policy.detached_idle_ttl, thirty_days);
        assert_eq!(policy.absolute_ttl, year);
    }

    #[test]
    fn long_ttl_720h_absolute_shorter_than_8760h_idle_is_rejected() {
        let error = validate_projection(&format!(
            "{}detached_idle_ttl = \"8760h\"\n",
            valid().replace(
                "absolute_session_ttl = \"12h\"",
                "absolute_session_ttl = \"720h\"",
            )
        ))
        .expect_err("an absolute lifetime shorter than the idle TTL must fail closed");
        assert!(
            error
                .to_string()
                .contains("must not be shorter than detached_idle_ttl"),
            "{error}"
        );
    }

    #[test]
    fn withdrawn_knobs_are_rejected_as_unknown_keys() {
        // The liveness/admission values are constants now. An operator who still
        // sets one must be told, not silently ignored.
        for key in [
            "ping_interval = \"15s\"",
            "missed_pings_before_detached = 2",
            "ttl_warning_lead = \"20s\"",
            "max_takeovers_per_window = 7",
            "takeover_window = \"2m\"",
            "teardown_grace = \"9s\"",
            "replay_queue_kib = 256",
            "outbound_backlog_kib = 256",
            "fixed_session_overhead_kib = 512",
            "runtime_baseline_kib = 16384",
            "container_memory_request_kib = 32768",
            "per_session_disk_kib = 1024",
            "volume_capacity_kib = 1024",
            "volume_overhead_kib = 1024",
        ] {
            let error = validate_projection(&format!("{}{key}\n", valid()))
                .expect_err("a withdrawn knob must fail closed");
            assert!(
                error.to_string().contains("unknown [pty] key"),
                "{key}: {error}"
            );
        }
    }

    #[test]
    fn ttl_values_are_rejected_when_out_of_range_or_incompatible() {
        for (projection, constraint) in [
            (
                format!("{}detached_idle_ttl = \"0s\"\n", valid()),
                "greater than zero",
            ),
            (
                format!("{}detached_idle_ttl = \"30s\"\n", valid()),
                "half-open sockets detach before idle teardown",
            ),
            (
                valid().replace(
                    "absolute_session_ttl = \"12h\"",
                    "absolute_session_ttl = \"29m\"",
                ),
                "must not be shorter than detached_idle_ttl",
            ),
            (
                format!("{}tools_attach_ttl = \"0s\"\n", valid()),
                "tools_attach_ttl must be greater than zero",
            ),
            (
                format!("{}tools_attach_ttl = \"25h\"\n", valid()),
                "hard 24h lease maximum",
            ),
        ] {
            let error =
                validate_projection(&projection).expect_err("incompatible TTLs must fail closed");
            assert!(error.to_string().contains(constraint), "{error}");
        }
    }

    #[test]
    fn the_default_ceiling_is_24h_and_keeps_the_hard_maximum_message() {
        let config = validate_projection(&valid()).expect("default projection validates");
        assert_eq!(
            config.tools_attach_ttl_ceiling,
            crate::tools::DEFAULT_TOOLS_ATTACH_MAX_TTL
        );
        let error = validate_projection(&format!("{}tools_attach_ttl = \"25h\"\n", valid()))
            .expect_err("25h above the default ceiling");
        assert!(
            error
                .to_string()
                .ends_with("tools_attach_ttl must not exceed the hard 24h lease maximum (86400s)"),
            "{error}"
        );
        // An explicit 24h ceiling is the default, not a raised one.
        let error = validate_projection(&format!(
            "{}tools_attach_ttl_ceiling = \"24h\"\ntools_attach_ttl = \"25h\"\n",
            valid()
        ))
        .expect_err("25h above an explicit 24h ceiling");
        assert!(
            error.to_string().contains("hard 24h lease maximum"),
            "{error}"
        );
    }

    #[test]
    fn a_raised_ceiling_admits_a_longer_tools_attach_ttl() {
        for (ceiling, ttl) in [
            ("7d", "7d"),
            ("30d", "7d"),
            ("365d", "365d"),
            ("365d", "25h"),
        ] {
            let config = validate_projection(&format!(
                "{}tools_attach_ttl_ceiling = \"{ceiling}\"\ntools_attach_ttl = \"{ttl}\"\n",
                valid().replace(
                    "absolute_session_ttl = \"12h\"",
                    "absolute_session_ttl = \"366d\""
                )
            ))
            .unwrap_or_else(|error| panic!("{ceiling}/{ttl}: {error}"));
            assert!(config.tools_attach_ttl <= config.tools_attach_ttl_ceiling);
        }
    }

    #[test]
    fn ceiling_and_tools_attach_ttl_must_be_consistent() {
        for (extra, constraint) in [
            // above the ceiling, raised: the new message names the ceiling
            (
                "tools_attach_ttl_ceiling = \"7d\"\ntools_attach_ttl = \"8d\"\n",
                "tools_attach_ttl must not exceed tools_attach_ttl_ceiling",
            ),
            // ceiling above 365d
            (
                "tools_attach_ttl_ceiling = \"366d\"\n",
                "tools_attach_ttl_ceiling must be between 24h and 365d",
            ),
            (
                "tools_attach_ttl_ceiling = \"8761h\"\n",
                "tools_attach_ttl_ceiling must be between 24h and 365d",
            ),
            // ceiling below the 24h default
            (
                "tools_attach_ttl_ceiling = \"23h\"\n",
                "tools_attach_ttl_ceiling must be between 24h and 365d",
            ),
            // ceiling below an explicit tools_attach_ttl at default
            (
                "tools_attach_ttl_ceiling = \"24h\"\ntools_attach_ttl = \"48h\"\n",
                "hard 24h lease maximum",
            ),
        ] {
            let error = validate_projection(&format!("{}{extra}", valid()))
                .expect_err("inconsistent ceiling must fail closed");
            assert!(error.to_string().contains(constraint), "{extra}: {error}");
        }
    }

    #[test]
    fn rejects_secret_table_cloud_references_and_broker_sections() {
        for poisoned in [
            format!("[secrets.refs]\nx = \"aws-sm://x\"\n{}", valid()),
            valid().replace("/bin/bash", "aws-sm://openab/pty#command"),
            format!("[discord]\nbot_token = \"x\"\n{}", valid()),
        ] {
            assert!(
                validate_projection(&poisoned).is_err(),
                "must fail closed: {poisoned}"
            );
        }
    }

    #[test]
    fn rejects_both_verifier_poisoning_cases() {
        let interpolation = valid().replace(HASH, "${secrets.pty_admin_hash}");
        assert!(
            validate_projection(&interpolation).is_err(),
            "secrets interpolation must fail"
        );
        let env_interpolation = valid().replace(HASH, "${PTY_ADMIN_HASH}");
        assert!(
            validate_projection(&env_interpolation).is_err(),
            "verifier env interpolation must fail"
        );
        let malformed = valid().replace(HASH, "sha256:not-a-verifier");
        assert!(
            validate_projection(&malformed).is_err(),
            "malformed verifier must fail"
        );
        let empty = valid().replace(HASH, "");
        assert!(
            validate_projection(&empty).is_err(),
            "empty verifier must fail"
        );
    }

    #[test]
    fn accepts_explicit_tier_two_requirement_so_startup_can_refuse_it() {
        // Parsing succeeds; `killdomain::resolve_tier` is what refuses, loudly.
        let config = validate_projection(&format!(
            "{}kill_domain_tier = \"tier2-required\"\n",
            valid()
        ))
        .unwrap();
        assert_eq!(
            config.kill_domain_requirement,
            KillDomainRequirement::Tier2Required
        );
        assert!(crate::killdomain::resolve_tier(config.kill_domain_requirement).is_err());
    }

    #[test]
    fn the_printed_tier_vocabulary_is_the_one_config_accepts() {
        // `--validate-projection` used to print the Debug name (`Tier1Allowed`),
        // which `parse_kill_domain` rejects — so copying the validator's own
        // output into a projection produced an invalid projection.
        for requirement in [
            KillDomainRequirement::Tier1Allowed,
            KillDomainRequirement::Tier2Required,
        ] {
            assert_eq!(
                parse_kill_domain(requirement.as_config_value()).unwrap(),
                requirement
            );
        }
    }

    #[test]
    fn admin_session_ttl_defaults_to_1h_and_is_bounded_by_24h() {
        let default_cfg = validate_projection(&valid()).unwrap();
        assert_eq!(
            default_cfg.admin_session_ttl,
            crate::admin_auth::DEFAULT_ADMIN_SESSION_TTL
        );

        let custom = validate_projection(&format!("{}admin_session_ttl = \"4h\"\n", valid()))
            .expect("4h admin_session_ttl is within 24h");
        assert_eq!(custom.admin_session_ttl, Duration::from_secs(4 * 3600));

        let err = validate_projection(&format!("{}admin_session_ttl = \"25h\"\n", valid()))
            .expect_err("above 24h must fail closed");
        assert!(err.to_string().contains("admin_session_ttl"), "{err}");
    }

    #[test]
    fn stale_config_age_warns_only_at_or_above_threshold() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(200 * 86_400);
        let fresh = now - Duration::from_secs(89 * 86_400 + 86_399);
        assert_eq!(stale_config_age_days(fresh, now), None);

        let boundary = now - Duration::from_secs(90 * 86_400);
        assert_eq!(stale_config_age_days(boundary, now), Some(90));

        let old = now - Duration::from_secs(120 * 86_400);
        assert_eq!(stale_config_age_days(old, now), Some(120));
    }

    #[test]
    fn acp_socket_defaults_to_disabled() {
        let config = validate_projection(&valid()).unwrap();
        assert!(config.acp_socket.is_empty());
        assert!(config.acp_argv.is_empty());
        assert_eq!(config.acp_max_agents, 2);
    }

    #[test]
    fn acp_socket_validates_path_argv_and_max_agents() {
        let ok = format!(
            "{}acp_socket = \"/run/openab-agent/agent.sock\"\nacp_argv = [\"kiro-cli\", \"acp\"]\nacp_max_agents = 3\n",
            valid()
        );
        let config = validate_projection(&ok).unwrap();
        assert_eq!(config.acp_socket, "/run/openab-agent/agent.sock");
        assert_eq!(config.acp_argv, vec!["kiro-cli", "acp"]);
        assert_eq!(config.acp_max_agents, 3);

        let rel = format!(
            "{}acp_socket = \"relative.sock\"\nacp_argv = [\"kiro-cli\"]\n",
            valid()
        );
        assert!(validate_projection(&rel).is_err());

        let no_argv = format!("{}acp_socket = \"/run/openab-agent/agent.sock\"\n", valid());
        assert!(validate_projection(&no_argv).is_err());

        let zero_max = format!(
            "{}acp_socket = \"/run/openab-agent/agent.sock\"\nacp_argv = [\"kiro-cli\"]\nacp_max_agents = 0\n",
            valid()
        );
        assert!(validate_projection(&zero_max).is_err());
    }

    #[test]
    fn empty_listen_allowed_only_with_acp_socket() {
        let without_acp = format!(
            r#"[pty]
enabled = true
listen = ""
command = "/bin/bash"
max_sessions = 4
absolute_session_ttl = "12h"
scrollback_kib = 1024
scrollback_replay = false
admin_credential_hash = "{HASH}"
"#
        );
        assert!(validate_projection(&without_acp).is_err());

        let with_acp = format!(
            "{without_acp}acp_socket = \"/run/openab-agent/agent.sock\"\nacp_argv = [\"kiro-cli\", \"acp\"]\n"
        );
        let cfg = validate_projection(&with_acp).unwrap();
        assert!(cfg.listen.is_empty());
        assert_eq!(cfg.acp_socket, "/run/openab-agent/agent.sock");
    }
}
