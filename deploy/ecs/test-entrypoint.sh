#!/usr/bin/env bash
# Render test for deploy/ecs/entrypoint.sh: the tools-attach ceiling reaches the
# generated config.toml, defaults to 24h, and a quote in it is refused.
# A stub stands in for the runtime (OPENAB_PTY_BIN), so no build is needed.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat > "$work/stub" <<'STUB'
#!/usr/bin/env bash
exit 0
STUB
chmod +x "$work/stub"

run() { # run <extra env assignment>... ; renders into $work/cfg
    env -i PATH="$PATH" OPENAB_PTY_BIN="$work/stub" PTY_CONFIG_DIR="$work/cfg" \
        PTY_ADMIN_HASH="sha256:$(printf '0%.0s' {1..64})" PTY_LISTEN=127.0.0.1:8090 \
        PTY_COMMAND=/bin/sh PTY_MAX_SESSIONS=4 PTY_ABSOLUTE_TTL=12h PTY_IDLE_TTL=30m \
        PTY_TOKEN_TTL=15m PTY_SCROLLBACK_KIB=1024 PTY_SEED_DIR= PTY_TOOLS_LISTEN= \
        "$@" bash "$here/entrypoint.sh"
}

fail() { echo "FAIL: $1" >&2; exit 1; }

run
grep -qx 'tools_attach_ttl_ceiling = "24h"' "$work/cfg/config.toml" \
    || fail "default ceiling is not rendered as 24h"
grep -qx 'admin_session_ttl = "1h"' "$work/cfg/config.toml" \
    || fail "default admin_session_ttl is not rendered as 1h"

run PTY_TOOLS_ATTACH_TTL=7d PTY_TOOLS_ATTACH_TTL_CEILING=30d PTY_ADMIN_SESSION_TTL=4h
grep -qx 'tools_attach_ttl_ceiling = "30d"' "$work/cfg/config.toml" \
    || fail "PTY_TOOLS_ATTACH_TTL_CEILING override is not rendered"
grep -qx 'tools_attach_ttl = "7d"' "$work/cfg/config.toml" \
    || fail "PTY_TOOLS_ATTACH_TTL override is not rendered"
grep -qx 'admin_session_ttl = "4h"' "$work/cfg/config.toml" \
    || fail "PTY_ADMIN_SESSION_TTL override is not rendered"

set +e
run PTY_TOOLS_ATTACH_TTL_CEILING='30d"
evil = "x' 2>/dev/null
status=$?
set -e
[[ $status -eq 64 ]] || fail "a quote in the ceiling must exit 64, got $status"

run PTY_ACP_SOCKET=/run/openab-agent/agent.sock PTY_ACP_ARGV='["kiro-cli","acp","--agent","openab-bot"]' PTY_ACP_MAX_AGENTS=3 PTY_LISTEN=""
grep -qx 'acp_socket = "/run/openab-agent/agent.sock"' "$work/cfg/config.toml" \
    || fail "PTY_ACP_SOCKET override is not rendered"
grep -qx 'acp_argv = \["kiro-cli","acp","--agent","openab-bot"\]' "$work/cfg/config.toml" \
    || fail "PTY_ACP_ARGV override is not rendered"
grep -qx 'acp_max_agents = 3' "$work/cfg/config.toml" \
    || fail "PTY_ACP_MAX_AGENTS override is not rendered"
grep -qx 'listen = ""' "$work/cfg/config.toml" \
    || fail "empty PTY_LISTEN is not rendered"

echo "ok"

