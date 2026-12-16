#!/usr/bin/env bash
# Materialise the [pty] projection, then hand off to the runtime.
#
# The hash is a non-reversible verifier, so carrying it in the environment is
# acceptable; the credential itself never appears here, in argv, or on disk.
set -euo pipefail

if [[ -z "${PTY_ADMIN_HASH:-}" ]]; then
    echo "openab-pty-entrypoint: PTY_ADMIN_HASH is required (sha256:<64 hex>)" >&2
    echo "  generate one with: openab-pty --generate-admin-credential" >&2
    exit 64
fi

# Every PTY_* value below is interpolated into a generated TOML document, so a
# value carrying a quote or a newline can close its own string and append keys.
# These come from the deployment — a pod spec or a task definition — which is
# already a trusted surface: anyone who can set them can set the image. So this is
# not a privilege boundary. It is about failing here, naming the variable, instead
# of failing two steps later as a TOML parse error that names a line number in a
# file the operator never wrote.
#
# The numeric fields are the sharper edge: they are interpolated bare, so they
# need no quote to escape at all.
die() { echo "openab-pty-entrypoint: $1" >&2; exit 64; }

# Overridable only so deploy/ecs/test-entrypoint.sh can substitute a stub.
PTY_BIN="${OPENAB_PTY_BIN:-/usr/local/bin/openab-pty}"

for var in PTY_LISTEN PTY_COMMAND PTY_ABSOLUTE_TTL PTY_IDLE_TTL PTY_TOKEN_TTL \
           PTY_ADMIN_HASH PTY_SEED_DIR PTY_CONFIG_DIR PTY_TOOLS_LISTEN PTY_TOOLS_ATTACH_TTL \
           PTY_TOOLS_ATTACH_TTL_CEILING PTY_ADMIN_SESSION_TTL PTY_ACP_SOCKET; do
    case ${!var:-} in
        *'"'* | *'\'* | *$'\n'*)
            die "$var must not contain a quote, backslash or newline: it is interpolated into config.toml" ;;
    esac
done

PTY_ACP_MAX_AGENTS="${PTY_ACP_MAX_AGENTS:-2}"
for var in PTY_MAX_SESSIONS PTY_SCROLLBACK_KIB PTY_ACP_MAX_AGENTS; do
    [[ ${!var:-} =~ ^[0-9]+$ ]] || die "$var must be a bare non-negative integer, got: ${!var:-}"
done

PTY_ACP_ARGV="${PTY_ACP_ARGV:-[]}"
case "$PTY_ACP_ARGV" in
    *$'
'*) die "PTY_ACP_ARGV must be a single-line JSON array" ;;
    \[*\]) : ;;
    *) die "PTY_ACP_ARGV must be a JSON array, e.g. ["kiro-cli","acp"]" ;;
esac

PTY_FILTER_TERMINAL_RESPONSES="${PTY_FILTER_TERMINAL_RESPONSES:-true}"
case "$PTY_FILTER_TERMINAL_RESPONSES" in
    true|false) : ;;
    *) die "PTY_FILTER_TERMINAL_RESPONSES must be true or false, got: $PTY_FILTER_TERMINAL_RESPONSES" ;;
esac

case ${PTY_ADMIN_HASH} in
    sha256:*) : ;;
    *) die "PTY_ADMIN_HASH must start with sha256: (length ${#PTY_ADMIN_HASH})" ;;
esac

CONFIG_DIR="${PTY_CONFIG_DIR:-/tmp/openab-pty}"
mkdir -p "$CONFIG_DIR"
CONFIG="$CONFIG_DIR/config.toml"

# tls_terminated_upstream is false and honest: the listener is loopback-only, so
# nothing is served off-loopback at all. Reachability comes from the tailscale
# sidecar sharing this task's network namespace and proxying inbound connections
# to localhost, and the encrypted hop is WireGuard rather than a claimed
# upstream TLS terminator.
umask 077
cat > "$CONFIG" <<EOF
[pty]
enabled = true
listen = "${PTY_LISTEN:-}"
tls_terminated_upstream = false
command = "${PTY_COMMAND}"
max_sessions = ${PTY_MAX_SESSIONS}
absolute_session_ttl = "${PTY_ABSOLUTE_TTL}"
detached_idle_ttl = "${PTY_IDLE_TTL}"
attach_token_ttl = "${PTY_TOKEN_TTL}"
scrollback_kib = ${PTY_SCROLLBACK_KIB}
scrollback_replay = false
filter_terminal_responses = ${PTY_FILTER_TERMINAL_RESPONSES}
admin_credential_hash = "${PTY_ADMIN_HASH}"
seed_dir = "${PTY_SEED_DIR:-}"
# Reverse-attached tools (a Mac lends its OpenAB Computer tools to one session).
# Empty disables the plane; the runtime refuses anything but loopback here.
tools_listen = "${PTY_TOOLS_LISTEN:-}"
tools_attach_ttl = "${PTY_TOOLS_ATTACH_TTL:-24h}"
tools_attach_ttl_ceiling = "${PTY_TOOLS_ATTACH_TTL_CEILING:-24h}"
admin_session_ttl = "${PTY_ADMIN_SESSION_TTL:-1h}"
acp_socket = "${PTY_ACP_SOCKET:-}"
acp_argv = ${PTY_ACP_ARGV}
acp_max_agents = ${PTY_ACP_MAX_AGENTS}
EOF

# Fail before serving rather than after: the same validator the runtime applies
# at startup, so a bad projection is a clear message instead of a crash loop.
"$PTY_BIN" --validate-projection "$CONFIG"

# The image's startup hook wires its own CLI's config (today: the tools MCP into
# kiro-cli, #39). The runtime runs it after seeding, so a seeded config is what
# it edits rather than what overwrites it. Optional: an image without it, such
# as the local-build deploy/ecs/Dockerfile, just runs without a hook.
HOOK=/usr/local/libexec/openab-pty/startup-hook
if [[ -x $HOOK ]]; then
    exec "$PTY_BIN" --config "$CONFIG" --startup-hook "$HOOK" "$@"
fi
exec "$PTY_BIN" --config "$CONFIG" "$@"
