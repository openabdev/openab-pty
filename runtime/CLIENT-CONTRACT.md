# openab-pty client contract

Implementation spec for a native client (macOS first, then iOS). Every shape
below was captured from the running Phase 1 runtime, not transcribed from the
source, so it reflects what a client will actually receive. One exception,
marked where it stands: §10 is a design proposal — session-state reporting
and floor arbitration — rather than behaviour captured from the running runtime.

**Status:** implementation spec, not a tutorial. It describes the wire contract a
client must satisfy; it does not walk a user through using one.

---

## 1. What the client stores

```
connection profile = { base URL, bootstrap admin credential }
```

Two values, in the Keychain. Everything else is derived: short-lived admin
session tokens come from `POST /admin/auth/sessions`, session names come from
the API, attach tokens are minted by the client, stream offsets are tracked in
memory.

This makes the client the **operator**, which is what the ADR intends by
"tokens are returned only to the external control client". It does not weaken the
sandbox: the container holds only a SHA-256 verifier, never the credential, so a
session child still has nothing to authenticate with.
See [`../docs/admin-credential-rotation.md`](../docs/admin-credential-rotation.md)
for rotating the bootstrap credential.

**Two trust levels exist. Pick the second.**

| Level | Holds | Can do | Consequence |
|---|---|---|---|
| Attach-only | base URL + one attach token | attach to one named session until the token expires | dies at token expiry with no recovery path |
| **Operator** | base URL + admin credential | everything below, including minting its own tokens | self-sufficient |

Attach-only is why dogfooding kept stalling: expiry left no way back in without
an operator issuing a new token by hand.

## 2. Transport

- `wss://` wherever the deployment terminates TLS at an Ingress (the ADR's MVP
  default). Plain `ws://` is only defensible inside a WireGuard tailnet, which
  the runtime acknowledges by requiring `tls_terminated_upstream = true` before
  it will bind off-loopback at all.
- **Native clients send `Authorization: Bearer <token>`.** The
  `Sec-WebSocket-Protocol: openab.bearer.<token>` form exists solely because
  browsers cannot set headers on an upgrade. Do not use it.
- `Origin` is never consulted by the runtime. Possession of a valid attach token
  is the entire authorization, by decision, not oversight.

## 3. Admin API

Routine admin operations (`/admin/sessions*`, `tools-attach`) should present a
**short-lived admin session token** minted via `POST /admin/auth/sessions`
rather than presenting the static bootstrap credential on every request. The
bootstrap credential remains accepted on `/admin/sessions*` for backwards
compatibility with existing clients, while `/admin/auth/sessions` mint and
bulk-revoke operations require the bootstrap credential exclusively (`403` for a
session token). Missing or wrong credentials return `401` with an empty body
(or `429` once throttled) and are counted against a per-source failure throttle.

### `POST /admin/auth/sessions` — bootstrap credential only

Mints a short-lived, revocable admin session token (256-bit CSPRNG with
`oab_adm_` prefix; stored in memory as a SHA-256 hash only). Optional body
`{"ttl_secs": 3600}`; defaults to `[pty].admin_session_ttl` (`1h`, configurable
up to `24h`). Zero or above the configured maximum returns `400` with
`"max_ttl_secs"`.

`201 Created`:

```json
{ "session_id": "h:0123456789abcdef", "token": "oab_adm_<64 hex>",
  "expires_in_secs": 3600, "ttl_secs": 3600 }
```

- `token` is returned **once** and is not retained by the runtime.
- Presenting a session token to `POST /admin/auth/sessions` returns `403`
  (session tokens cannot mint new admin sessions).

### `GET /admin/auth/sessions`

Accepts either the bootstrap credential or a valid admin session token. Returns
active (unexpired) admin sessions:

```json
{ "sessions": [ { "id": "h:0123456789abcdef", "expires_in_secs": 3592,
                    "age_secs": 8, "source": "127.0.0.1" } ] }
```

### `DELETE /admin/auth/sessions/{id}` and `DELETE /admin/auth/sessions`

- `DELETE /admin/auth/sessions/current` (with an admin session token) revokes
  that session immediately (`204 No Content`). Calling `current` with the
  bootstrap credential returns `400`.
- `DELETE /admin/auth/sessions/{id}` revokes a specific `session_id` (`204` or
  `404`). An admin session token may only revoke itself (`403` for any other
  `{id}`).
- `DELETE /admin/auth/sessions` (bootstrap credential only; `403` for a session
  token) revokes every active admin session immediately (`204`).

### `GET /admin/sessions`

```json
{
  "sessions": [
    { "name": "laptop", "generation": 1, "alive": true, "attached": false,
      "bytes_written": 28, "tier": "tier1-best-effort-process-group",
      "teardown_best_effort": true, "absolute_ttl_best_effort": true,
      "agent_state": { "state": "unknown", "state_age_ms": null },
      "human_presence": { "present": false, "last_input_age_ms": null, "window_secs": 300 } }
  ],
  "draining": false,
  "kill_domain": { "tier": "tier1-best-effort-process-group",
                   "teardown_best_effort": true, "absolute_ttl_best_effort": true,
                   "leaked_processes": 0, "tracked_processes": 3,
                   "tracked_process_ceiling": 512,
                   "subreaper": { "status": "active" } },
  "metrics": { "sessions_created": 4, "self_exits": 1, "ttl_expired": 0,
               "takeovers": 0, "takeovers_rate_limited": 0,
               "admission_rejected": 0 },
  "abuse": { "upgrade_failures": 5, "upgrade_bans": 0, "admin_auth_failures": 0,
             "malformed_frames": 0, "oversize_frames": 0,
             "input_backpressure_disconnects": 0 }
}
```

`teardown_best_effort` and `absolute_ttl_best_effort` are `true` under the
default kill domain (Tier 1). **Surface that honestly** — the ADR requires
best-effort semantics be labelled wherever they appear, and a client that implies
a hard guarantee is misreporting.

In `agent_state`, `kind` is omitted when absent (and only emitted when `state`
is `"blocked"` with a `kind`); `state_age_ms` and
`human_presence.last_input_age_ms` serialize as `null` before any report or
human input is observed (see §10.1).

### `POST /admin/sessions` — body `{"name":"laptop"}`

```json
{ "session": "laptop", "generation": 1,
  "token": "<64 hex chars>", "token_expires_in_secs": 43199 }
```

Names are `[a-z0-9-]{1,32}`; anything else returns
`{"error":"invalid session name \"BAD NAME\": expected [a-z0-9-]{1,32}"}`.
Validate client-side so the user sees it before a round trip.

Optional request fields: `rows`, `cols`, and `colorterm`.

- **`colorterm` (optional string):** declares 24-bit color capability (`"truecolor"` or `"24bit"`) to inject `COLORTERM` into the child shell environment.
  - Allowed values: `"truecolor"` or `"24bit"`. Any other string returns HTTP `400` with `{"error":"colorterm must be \"truecolor\" or \"24bit\""}`.
  - Non-string JSON values (for example numbers or booleans) are rejected by the JSON request extractor with HTTP `422`.
  - Validation order: JSON extraction (`422`) → auth/drain gate → `name` (`400`) → `rows`/`cols` size (`500` with `{"error":"internal error"}`) → `colorterm` (`400`) → session creation (`409` on duplicate name, or session capacity limit).
  - Omitting `"colorterm"` or passing explicit JSON `null` injects nothing and preserves prior behavior (including any operator `PTY_FORWARD_COLORTERM` forward). When present, the API-declared value overrides `PTY_FORWARD_COLORTERM` without duplicates.
  - Fixed at create time and inherited across `POST /admin/sessions/{name}/restart` (both live and tombstoned restarts); cannot be changed on `/renew` or after creation.
  - Clients must declare `"truecolor"` or `"24bit"` only when their terminal renderer supports 24-bit RGB SGR.

### `POST /admin/sessions/{name}/renew`

Same response shape. **The session process survives**; scrollback is kept. The
generation is bumped, so every outstanding token for that session dies at once,
and an attached connection is evicted with `4003`.

### `POST /admin/sessions/{name}/restart`

For reattach-to-dead: same name, fresh process, new generation, empty scrollback.

### `DELETE /admin/sessions/{name}`

Attached clients close with `4008`.

Errors are `{"error":"..."}`, e.g. `no such session: nosuch`,
`session capacity exceeded (limit 3)`.

## 4. Attach

```
GET /pty/{session}                  Authorization: Bearer <attach-token>
GET /pty/{session}?since=N          resume from stream offset N
GET /pty/{session}?since=N&tail=B   cap replay to at most the last B bytes
```

First text frame after upgrade:

```json
{ "v": 1, "type": "attach-notice", "stream_offset": 28,
  "ephemeral_workspace": true, "teardown_best_effort": true,
  "externalise_with": "git push (lifecycle hooks are backup, not primary)" }
```

- **Keep `stream_offset` and advance it by every payload byte received.** Pass it
  as `?since=` on reconnect to replay only what was missed. The first client
  ignored this and restarted from scratch every time.
- **Bounded tail replay (`?tail=B`).** Constrained clients (such as mobile
  clients on slow links) may pass `tail=<bytes>` on any attach — with or without
  `?since=` — to cap the replay at `B` trailing bytes (recommended default:
  `65536`). When `missed <= B` (or `tail` is absent), replay is unchanged. When
  `missed > B`, the runtime skips the leading `missed - B` bytes, emits a single
  `gap` frame whose `bytes_dropped` equals `missed - B` plus any bytes already
  evicted from the ring buffer, and replays only the last `B` bytes before live
  output (`tail=0` skips the entire missed range and emits `gap` with `0`
  replayed bytes). `stream_offset` in `attach-notice` remains absolute, and a
  client that declares `tail` **must** reset its emulator (RIS /
  `resetToInitialState`) on the resulting `gap` before feeding the tail, because
  the slice can begin mid-escape-sequence.
- `ephemeral_workspace` must reach the user. The workspace does not survive pod
  replacement, and a terminal looks exactly like a local shell, so the assumption
  runs the other way unless stated.

Frames after that: **binary = PTY bytes**, **text = control JSON**.

Client → server control: `{"v":1,"type":"resize","cols":120,"rows":40}`,
`{"v":1,"type":"ping"}`, `{"v":1,"type":"detach"}`. Strict allowlist —
unknown types and out-of-range values count toward an abuse metric and
disconnect after three.

Server → client control: `gap` (with `bytes_dropped`, on ring-buffer overflow —
clear and redraw rather than rendering a sliced ANSI stream) and `ttl-warning`
(precedes forced teardown).

### 4.1 PTY output is not sanitised — that part is yours

Binary frames are the shell's bytes, **verbatim**, with one narrow exception.
The runtime answers *static* terminal-capability queries the child emits — Device
Attributes (DA1/DA2), DSR status plus the DEC private `?` statuses SwiftTerm
answers, kitty-keyboard flags, and OSC 10/11/12 colour — at the source, mirroring
the reference client, and strips those queries from the
PTY → client stream so they never reach you or the ring buffer. This lets a
program negotiate even when no client is attached, and stops a `?since=` replay
from re-answering a query into a shell with no reader. Everything else is passed
through untouched — a runtime that stripped general escape sequences would break
the programs people attach to it.

Two behaviours of that proxy are worth knowing. The kitty query (`CSI ? u`) is
answered with the flag state the client actually applied: the runtime watches
`CSI >` / `CSI <` / `CSI = … u` (push/pop/set) go by on their way to you and keeps
the same per-screen stack your emulator does, so an app that pushes flags and then
queries is told its push succeeded. The mirror **assumes** a fresh emulator on
an attach without `?since=`, and an emulator reset (RIS / `resetToInitialState`,
what Connect does) as the way you clear-and-redraw on a `gap`. In those two
cases the runtime resets its mirror and re-reads the replay you are about to be
sent; a contiguous resume (including `?since=0` with nothing evicted) keeps it.
If your client clears a gap without resetting its emulator, or after a
mid-stream backlog `gap`, the kitty answer can disagree with your emulator until
the app sets its flags again. And OSC replies reuse the query's own
terminator — a `BEL`-terminated query gets a `BEL`-terminated reply — rather than
always `ESC \`; both are legal, and echoing the query's framing is what xterm
does.

Queries your emulator would not answer are passed through rather than invented:
tertiary DA (`CSI = c`), `CSI ? 996 n` / `CSI ? 998 n`, and the palette query
`OSC 4`, whose values are your emulator's and not the runtime's to report.

**Cursor Position Report (`CSI 6 n`, and its DEC form `CSI ? 6 n`) is the
exception to the exception.** The
runtime has no screen model, so it cannot answer CPR; it passes the query through
to you. If a program queries the cursor position, **your emulator must answer it**
(SwiftTerm does so automatically). Because CPR is not consumed at the source it
still rides the ring buffer, so a replay can re-deliver a CPR query — answer only
queries that arrive live, not those replayed from history, or the answer echoes
into the shell. (Answering CPR at the source awaits an embedded VT state machine;
see openabdev/openab-pty#15.)

The consequence for you: **the byte stream is untrusted input to your renderer.**
Whatever runs in that shell — an agent CLI, a compromised dependency, a file the
user `cat`s — chooses those bytes. Depending on what you feed them to, escape
sequences can set the window title, write the system clipboard (OSC 52), emit
hyperlinks (OSC 8), request a reply that your emulator will answer, or simply
desynchronise your parser.

So decide, explicitly rather than by default:

- Which OSC and DCS sequences you pass to your emulator. Clipboard writes and
  title changes are the ones with effects outside the terminal view.
- Whether your emulator answers queries, and if so that those replies go back over
  the socket as input — the runtime's filter exists precisely because they do.
- What you do with a `gap`: clear and redraw. Resuming mid-sequence hands your
  parser a truncated escape.

A client that pipes frames straight into a full-featured emulator inherits every
capability that emulator has. That is a client-side decision, and the runtime
cannot make it for you without ceasing to be a terminal.

## 5. Close codes

| Code | Meaning | Client action |
|---|---|---|
| 4001 | idle or absolute TTL elapsed | offer to create a new session |
| 4002 | another connection took over | offer to take it back; explain single-attach |
| 4003 | admin renewed the token | reconnect with the new token |
| 4004 | the shell exited | offer `restart` — **not** "expired" |
| 4005 | client too slow to drain | reconnect; consider a larger buffer |
| 4006 | runtime replaced (pod/task) | say the workspace was reset |
| 4007 | capacity or admission bound | show the limit; do not auto-retry hard |
| 4008 | operator killed it | say so plainly |
| 4009 | internal fault | do not invite retry-create |
| 4010 | tools grant revoked (tools socket only, §9) | the session lives; the lent Mac was withdrawn |
| 4011 | liveness timeout: no frame within the ping budget (tools socket only, §9) | redial with backoff; the grant is untouched |
| **1006** | **the browser/WS layer never opened** | see below |

`1006` is not ours. It is what a client reports when the upgrade itself was
rejected, because the HTTP status is not visible at that layer. **Treat
"close 1006 with no prior open" as "the server refused the handshake".**

## 6. Disambiguating 401 — required, not optional

The runtime returns `401` for an expired token *and* for a session that does not
exist, deliberately, so session names cannot be enumerated. The two need
opposite responses, and guessing gets it wrong: during dogfooding a user was told
"your token expired" when the audit log showed
`SessionKill termination=Some(SelfExit)` — the shell had exited and the session
needed recreating.

On a rejected attach:

1. `GET /admin/sessions`
2. name present → the token is stale → `renew`, then retry attach silently
3. name absent → the session is gone → offer to create it, saying the previous
   shell exited

This keeps the anti-enumeration property in the runtime and puts the
disambiguation where the credential already is.

## 7. Two things that decide whether it feels good

Both are client-side. The runtime measured **1.0 ms** echo round-trip from its
own host, against **78–82 ms** from a laptop on WiFi, so nothing on the server
moves this number.

- **Local echo prediction.** Draw typed characters immediately, reconcile against
  the server echo. Without it, every character waits a full round trip. This is
  the largest single lever on perceived quality.
- **Keepalive while focused.** Latency was bimodal — a few samples at 4 ms among
  many at ~80 ms, with 0% packet loss and 41.5 ms of jitter — which is WiFi power
  saving, not distance. The protocol's own ping is 15–30 s, three orders of
  magnitude too slow to hold a radio awake. Ping every ~50 ms while the terminal
  has focus. Cheaper than prediction and it removes much of the same pain.

Do not attempt to fix either by changing the network path: the LAN path was
measured and was **not** better than the tailnet path. ICMP is not a proxy for
small-packet TCP over WiFi.

## 8. Minimum viable client

1. Store `{base URL, bootstrap admin credential}` in the Keychain
2. Mint a short-lived admin session token (`POST /admin/auth/sessions`)
3. List sessions (`Authorization: Bearer <admin-session-token>`)
4. Create one if absent
5. Attach with `Authorization: Bearer <attach-token>`
6. Track `stream_offset`; reconnect with `?since=`
7. On `401`, disambiguate per §6 and recover without involving the user
8. Revoke the admin session (`DELETE /admin/auth/sessions/current`) on exit
9. Ping every ~50 ms while focused
10. Local echo prediction

Steps 1–8 are "works". Steps 9–10 are "feels good". Never silently swallow input
into a closed socket — that presented as data corruption when the real cause was
a takeover.

## 9. Tools attach — a Mac lends its tools to one session

This section is for a **different client**: not the terminal, but the machine
whose tools a coding CLI inside a session should be able to call — in practice
`oab-instance-mcp` on a Mac. Design of record:
[reverse attach](https://github.com/openabdev/openab-computer/blob/main/docs/adr/reverse-attach.md).
The rule that shaped it: **the pod initiates nothing.** The Mac dials in, the pod
stores only a hash, and the CLI talks to a loopback URL with no credential in it.

```
  CLI in session S                  runtime                              Mac(s)
  POST $OPENAB_TOOLS_MCP_URL  ──►  mux by (S, computer_id) ◄── WS /tools/attach/S/{computer} ◄── dials in
  (http://127.0.0.1:8091/mcp/S/<key>)                          Authorization: Bearer <secret>
```

Three parties, three credentials, none shared:

| Party | Holds | Gets it from |
|---|---|---|
| operator (Connect / Remote, or a curl) | admin session token (minted from bootstrap credential) | §1, §3 |
| the Mac | attach **secret** for one session | operator, out of band, after `POST …/tools-attach` |
| the CLI in the session | per-session loopback **key**, inside the URL | its own environment, set at spawn |

The plane is off unless the deployment sets `tools_listen` (image env
`PTY_TOOLS_LISTEN`). Off means: no loopback listener, `/tools/attach` refuses
every upgrade with `401`, and the mint endpoint returns `501`.

### 9.1 Admin: mint and revoke

```
POST   /admin/sessions/{session}/tools-attach            Authorization: Bearer <admin-session-token>
       optional JSON: {"ttl_secs": 14400, "computer_id": "mac-1"}
DELETE /admin/sessions/{session}/tools-attach/{computer} Authorization: Bearer <admin-session-token>
DELETE /admin/sessions/{session}/tools-attach            Authorization: Bearer <admin-session-token>
       optional query: ?all=true  |  ?computer_id=<id> (compat)
```

`POST` → `201`:

```json
{ "session": "laptop",
  "computer_id": "mac-1",
  "secret": "b1f0…64 lowercase hex…",
  "verifier": "sha256:…",
  "expires_in_secs": 14400,
  "ttl_secs": 14400,
  "attach": "/tools/attach/laptop/mac-1" }
```

- `computer_id` is optional (`[a-zA-Z0-9_-]{1,64}` without `__`). When omitted,
  it defaults to `"default"` and `attach` is `"/tools/attach/{session}"`. Invalid
  `computer_id` returns `400`.

- `secret` is returned **once**. The runtime keeps only `verifier`. Hand the secret
  to the Mac; do not store it anywhere the runtime can see.

- **Epoch-race close reason on in-flight attach**: `serve_attached()` validates
  the grant epoch under lock before installing the socket (fail-closed). If an
  in-flight dial loses a race before install, the runtime closes with
  `TOOLS_REVOKED` (`4010`) and distinguishes the close reason:
  - Grant missing or expired: `"tools grant revoked by the admin plane"`
  - Grant rotated (live grant exists with a newer epoch): `"tools grant rotated before attach (epoch mismatch)"`
    When a dialer receives the rotation reason, it must obtain the new secret
    out-of-band and must not redial with the same secret.
- Minting again **rotates** the secret and resets the TTL. A Mac already attached
  stays attached; a Mac that redials must present the new secret. This is how a
  grant is renewed: mint before expiry, hand over the new secret.
- Omit the body (or omit `ttl_secs`) for a **one-hour** grant. Connect/Remote
  request one of 1/2/4/12/24 hours (or longer, where the operator allows it) by sending seconds. `tools_attach_ttl` is the
  operator's ceiling, default **24h** in bare TOML projections (env `PTY_TOOLS_ATTACH_TTL`) and hard-capped at 24h unless
  `tools_attach_ttl_ceiling` is raised; it is not the default lease. The shipped
  container images and deployment manifests set `PTY_TOOLS_ATTACH_TTL_CEILING=365d`,
  `PTY_TOOLS_ATTACH_TTL=365d`, `PTY_ABSOLUTE_TTL=366d`, and `PTY_IDLE_TTL=365d` to
  align with `openab-computer`'s 365-day configurable lease maximum (while the
  computer daemon keeps its own 24h default unless raised with `--max-lease`). `ttl_secs = 0` or a request above the configured ceiling is `400` with an
  error naming the maximum — never a successful response with a silent shorter
  lease. The session's own absolute TTL can still end it first.
  A `400` also carries the cap as `"max_ttl_secs": <u64>` beside `"error"`, so a
  client can show it and retry with a value that fits.
  **Longer leases are opt-in in bare TOML projections and enabled in the shipped
  deployments.** `[pty].tools_attach_ttl_ceiling` (default `24h` when omitted
  from a bare `config.toml`; `24h..=365d`; env `PTY_TOOLS_ATTACH_TTL_CEILING` in
  the image, set to `365d` in `Dockerfile` and `deploy/`) is the operator's
  permission to exceed 24h, and `tools_attach_ttl` may not exceed it. At the
  default, nothing changes: 24h is the hard maximum and the session's absolute
  TTL still ends a lease without a `400`. Once the ceiling is above 24h, a
  mint of more than 24h is accepted only if `ttl_secs <= min(tools_attach_ttl, whole seconds left
  of absolute_session_ttl)`, otherwise `400` with that minimum as `max_ttl_secs`;
  an accepted grant reports `expires_in_secs` equal to `ttl_secs` and is never
  silently shortened. Mints of 24h or less behave exactly as at the default. The operator must raise `tools_attach_ttl_ceiling`,
  `tools_attach_ttl` and `absolute_session_ttl` (default `12h`) together;
  `detached_idle_ttl` can still end a detached session earlier.
- `404` if the session does not exist; `501` if the plane is off.

`DELETE` → `204` once names parse (revoking nothing is not an error). It drops the
grant(s) and closes any attached Mac(s) with **`4010`**:

- `DELETE /admin/sessions/{session}/tools-attach/{computer}` revokes that
  computer's slot (`400` if `computer` is invalid).
- `DELETE /admin/sessions/{session}/tools-attach` with no selector preserves
  legacy single-slot semantics and revokes **only** the `default` slot
  (`?computer_id=...` is accepted as a compatibility shim).
- `DELETE /admin/sessions/{session}/tools-attach?all=true` revokes **all** slots
  for the session (`400` if combined with `computer_id`).

`GET /admin/sessions` gains a `tools` object keyed by session:

```json
"tools": { "laptop": { "granted": true, "grant_expires_in_secs": 3412,
                        "attached": true, "peer": "100.74.35.49:53102" } }
```

### 9.2 The Mac: `GET /tools/attach/{session}/{computer}` (legacy `GET /tools/attach/{session}`)

WebSocket upgrade with `Authorization: Bearer <secret>`. Same anti-enumeration rule as `/pty`: a missing session,
an invalid `computer_id`, a wrong secret, an expired grant and a disabled plane are all an indistinguishable
`401`, counted against the same per-source upgrade throttle (`429` after five in
a minute).

In addition, each `(session, computer_id)` slot has a per-slot attach rate limit
(5 attaches per 5 s window, 5 s cooldown) returning `429` with a ceil-rounded
`Retry-After` header (`1..=5` s).

Once upgraded, **the Mac is the MCP server and the runtime is its MCP client.**
Text frames carry plain MCP JSON-RPC, no envelope:

1. The runtime sends `initialize` (`protocolVersion` `2025-06-18`, `clientInfo`
   `openab-pty`). Answer it; the `serverInfo` you return is what `instance_status`
   reports to the CLI. The runtime then sends `notifications/initialized`.
2. Every `tools/list`, `tools/call` and any other request the CLI issues arrives
   with a runtime-assigned integer `id`. Reply with the same `id`. Ids are
   rewritten on both sides; never assume they match the CLI's.
3. The runtime pings every 20 s and closes with **`4011`** after more than three
   intervals (60–80 s) with no inbound frame of any kind. Answer WS pings (any
   library does); nothing else is required. A ping is answered only while your WS
   layer is reading, so **keep a receive outstanding while a tool call runs**: a
   client that handles one frame at a time goes silent for the length of its
   longest call and is closed mid-call. Missed pings count even while a request
   is in flight; the runtime cannot tell a busy Mac from a half-open TCP path any
   other way. `4011` leaves the grant valid, so redial.
   A Mac that is **stopped but alive** (SIGSTOP, a debugger pause, a frozen
   process) gets `4011` too: its kernel keeps ACKing pings, but the process
   never reads them, so no pong comes back. SIGSTOP alone does not produce
   `1000`. The runtime records **`1000` / `closed`** when it sees a clean WS
   close, or when the transport reports EOF or an error, before the liveness
   timer fires. It records the detach as soon as the transport reports the
   closure; how long that takes depends on the network path, not on a runtime
   timer. One reproduced cause is the lender's **process exiting** (a crash,
   `SIGKILL`, `SIGHUP` without a handler, a pending `SIGTERM` that takes effect
   on `SIGCONT`): the OS tears the socket down with a FIN or RST and no WS close
   frame. A reset somewhere on the TCP path (a relay or sidecar) looks the same
   to the runtime while the lender is still alive. A lender that loses power or
   its network sends neither, and gets `4011`. So `1000` shortly after
   stopping a lender says the connection closed; it does not by itself say why.
   The exact cause of the event in
   [#88](https://github.com/openabdev/openab-pty/issues/88) is unknown.
4. Notifications you send (e.g. `notifications/tools/list_changed`) are accepted
   and dropped — there is no push channel toward the CLI. Requests you send are
   answered `-32601` except `ping`.
5. Frames up to 16 MiB are accepted from the Mac (screenshots are large). The
   runtime holds at most 64 requests in flight per session and answers the CLI
   with a JSON-RPC error after 120 s without your reply; you are not told.

**One Mac per `(session, computer_id)` slot.** Multiple distinct `computer_id`s
may attach to the same session simultaneously without evicting one another. A
second upgrade for the **same** `(session, computer_id)` **replaces** the first,
which is closed with `4002`. A dialer that redials on disconnect therefore
converges instead of fighting an incumbent; this is deliberate, and the reason is
in the 4a spike (openabdev/openab-pty#37): two dialers on one session produced 418
failed attaches in minutes.

Close codes you will see on this socket:

| Code | Meaning | Dialer action |
|---|---|---|
| 4001 | the grant's TTL elapsed | stop; a human must mint again |
| 4002 | replaced by a newer attach for this session | stop; the newer one is you or a peer |
| 4004 | the session ended (killed, exited, expired) | stop; nothing to attach to |
| 4006 | runtime replaced (pod/task) | back off, redial while the grant should still be valid; the verifier is gone with the pod, so expect `401` until re-minted |
| 4010 | grant revoked by the admin plane | stop |
| 4011 | liveness timeout: no frame (not even a pong) within the ping budget | redial with backoff while the grant is valid; fix whatever blocked your receive loop |
| 1000 | you closed, or the socket dropped without a close frame (your process exited, or the TCP path reset) | redial with backoff while the grant is valid |

Retry ownership is yours: redial for the remainder of the grant, with backoff.
Stop only on the close codes the table marks stop (4001, 4002, 4004, 4010);
the handshake statuses that stop are in the next table. Redial on every other
close code, including `1006` and codes this table does not list. The runtime
never sends `1006`: your WebSocket library reports it locally when the socket
drops without a close frame. This socket never sends `4003` either (that is
`/pty`'s renew code, §5), and when the runtime added `4011` the lenders that
redial by default needed no change. A redial against a grant that is gone ends
at the handshake `401` below. The pod cannot reach you.

Handshake status on the upgrade:

| Status | From | Dialer action |
|---|---|---|
| `101` / other `2xx` | `101` is a normal upgrade; another `2xx` means something answered without upgrading | redial with backoff if the socket does not come up |
| `401` | any credential, grant or session problem (above) | stop; a human must mint again |
| `429` (with `Retry-After`) | the per-source upgrade throttle | wait, then redial |
| `503` | the runtime is draining for shutdown | back off, redial |
| other `5xx` | the runtime or a proxy in front of it is unwell | back off, redial |
| anything else (`400`, `403`, `404`, …) | a malformed upgrade, a wrong URL, or a proxy refusing it | stop and report it; a redial will not change it |

### 9.3 The CLI: `$OPENAB_TOOLS_MCP_URL`

Every session child is spawned with

```
OPENAB_TOOLS_MCP_URL=http://127.0.0.1:<tools port>/mcp/<session>/<64-hex key>
OPENAB_TOOLS_MCP_ENDPOINT=http://127.0.0.1:<tools port>/mcp
OPENAB_TOOLS_MCP_TOKEN=<the same 64-hex key>
```

Two equivalent ways in, to the same session's tools:

- `POST $OPENAB_TOOLS_MCP_URL` — the session is in the path.
- `POST $OPENAB_TOOLS_MCP_ENDPOINT` with `Authorization: Bearer $OPENAB_TOOLS_MCP_TOKEN` —
  the endpoint is **identical in every session**; the key selects the session.
  Missing, malformed or unknown key → `401` (`WWW-Authenticate: Bearer`),
  indistinguishable. Use this form whenever the CLI's MCP config is a file shared
  by several sessions (a workspace `.kiro/settings/mcp.json`, a repo `.mcp.json`):
  such a file cannot name one session in its URL, and a URL pinned to one session
  silently routes every session to that session's computer.

Point the CLI's MCP config at one of them as a Streamable HTTP server. The runtime
does not edit any CLI's config; whatever installs the CLI does that. Properties:

- `POST` one JSON-RPC object → one JSON response, `200`. A notification → `202`,
  empty body. `GET` → `405`: there is no server-to-client stream, and saying so
  beats holding an SSE connection that never carries a frame.
- Wrong or missing key, or unknown session → `404`, indistinguishable, so a caller
  cannot enumerate sessions. `GET /healthz` → `ok`.
- `initialize` is answered **locally** by the runtime (`serverInfo.name`
  `openab-pty-tools`), attached or not, with `instructions` that say which.
- `tools/list` aggregates all attached slots for the session concurrently (5 s
  per-slot timeout so one hung Mac does not stall discovery of other slots)
  **plus** `instance_status`, a tool the runtime answers itself. Tools from named
  slots are prefixed `<computer>__<tool>`; tools from the `default` slot are
  unprefixed unless a tool name contains `__`, in which case it is prefixed
  `default__<tool>` to prevent cross-computer misrouting. When nothing is attached
  the list is exactly `[instance_status]` — not empty, not an error — so an
  agent can tell "no hands were lent" from "the endpoint is broken".
- `tools/call <computer>__<tool>` routes `<tool>` to `<computer>`; unprefixed
  tool names route to `default`. Unknown JSON-RPC methods forward to `default`
  if attached, or return `-32601` when no `default` slot is attached.
- `tools/call instance_status` →
  - single `default` slot attached:
    `{"attached": true, "session": …, "computer_id": "default", "peer": …, "attached_for_secs": …, "in_flight": …, "server": {serverInfo}, "grant_expires_in_secs": …}`
  - multiple slots or a named slot attached:
    `{"attached": true, "session": …, "computers": [{"attached": true, "session": …, "computer_id": …, "peer": …, "attached_for_secs": …, "in_flight": …, "server": {serverInfo}, "grant_expires_in_secs": …}, …], "peer": …, "server": …, "in_flight": …}` (top-level `peer`/`server`/`in_flight` kept for backward compatibility)
  - nothing attached:
    `{"attached": false, "session": …, "grant_pending": bool, "last_detach_reason": …, "last_detach_close_code": …, "last_detach_secs_ago": …, "hint": "…"}`.
  `last_detach_reason` is `null` (never detached) or one of `liveness_timeout`,
  `closed`, `revoked`, `ttl_expired` or `session_ended` (`closed`, code `1000`,
  covers both a clean close from the Mac and a socket that dropped without a close
  frame, e.g. because the Mac's process exited); `runtime_replaced` and
  `takeover` are reserved and not recorded today (a drain removes every socket
  before closing it, and a replaced socket does not record a detach because a
  newer one is attached). With `grant_pending: true`
  the Mac is expected to redial on its own; `hint` tells the agent to wait and
  check again rather than ask the human to lend the Mac again.
- `tools/call <anything else>` while not attached → a **tool** result with
  `isError: true` and a message telling the agent to wait for the redial (grant
  still valid) or to ask the human (no grant), rather than a
  protocol error that would make an MCP client tear the server down.
- Mac unreachable mid-call → JSON-RPC error `-32001` (not attached), `-32002`
  (too many in flight), `-32003` (timeout). The socket is torn down and the next
  `tools/list` is back to `[instance_status]`.
- The key is the session's; a restart-in-place spawns a new shell with a new key,
  and the old one stops working. The listener is loopback-bound and the runtime
  refuses to start otherwise — but it **is** reachable from the tailnet through
  the sidecar like every other loopback port, which is why the key exists.

#### Wiring the URL into the coding CLI

The runtime sets the env vars; it does **not** edit the CLI's config, and knows no
CLI's config format. The **image** does that: each variant is built for one CLI,
and ships a startup hook (`deploy/hooks/startup-hook.sh`, installed at
`/usr/local/libexec/openab-pty/startup-hook`) that the runtime runs once, after
seeding and binding and before serving. The hook writes the session-independent
form below, so the CLI starts with the `computer` server present and needs no
`mcp add`. The runtime hands the hook the session environment allowlist (never
its own environment) plus `OPENAB_PTY_TOOLS_LISTEN`, the tools address it
actually bound — the same one sessions see in `OPENAB_TOOLS_MCP_ENDPOINT`.

**What the hook writes today (kiro-cli).** When the tools plane is on and
`kiro-cli` is on `PATH`:

- a terminal-only agent, `~/.kiro/agents/openab-terminal.json`, gets
  `mcpServers.computer` = the block below plus `@computer/*` in `allowedTools`.
  A new file also gets `tools: ["*"]`, `includeMcpJson: true` (the user's
  `mcp.json` servers still load) and `kiro_default`'s resources. Keys already in
  the file are kept; a file with another `name`, or a `computer` entry the hook
  did not write (recognised by its header), is left alone with a warning.
- that agent becomes kiro's default: `chat.defaultAgent` in
  `~/.kiro/settings/cli.json` (the key `kiro-cli agent set-default` writes), but
  only when the key is absent or empty. A default the user chose, `kiro_default`
  included, is kept with a one-line notice; `computer` is then reachable with
  `kiro-cli chat --agent openab-terminal`.
- `~/.kiro/settings/mcp.json` is no longer written: anything else under the same
  HOME (a colocated bot) reads it and has no session token (#76). The
  `computer` entry earlier versions wrote there is removed, matched by name and
  exact shape (`url` `http://<listen>/mcp`, the header below, nothing else);
  every other entry, and the file's key order and mode, are kept. Another
  process sharing HOME stays clear of `computer` only if it starts kiro with an
  explicit `--agent` (`kiro-cli acp --agent <agent>`); without one it gets the
  default agent, and `kiro-cli chat --no-interactive` starts the default agent's
  servers even with `--agent` (measured, kiro-cli 2.35.2).
- other agent files are not touched. `@computer/*` trust earlier versions
  appended to them stays, since it cannot be told from a user's own.
- a file that is not exactly one JSON object, or whose `mcpServers` /
  `allowedTools` has the wrong type, is left byte-identical; a dangling symlink,
  a symlink that resolves outside `~/.kiro`, or a path that is not a regular
  file, is left alone.
- with the tools plane off, only the server entries the hook wrote (exact
  shape) are removed again, from the agent and from `mcp.json`. The agent, its
  trust and the default agent stay.

The hook is best-effort: any failure is logged and the runtime serves anyway.
Other CLIs are not wired yet — the env vars and the manual steps below apply, and
adding one is a function in the hook, not a runtime change.

The server is configured before any session exists, but what it *serves* depends
on whether a Mac is lent: with none attached, `tools/list` answers only
`instance_status`. kiro lists tools when a chat starts and this endpoint pushes
no `tools/list_changed` over plain `POST`, so a chat opened before the Mac was
lent needs a restart (or a fresh `tools/list`) to see the Mac's tools.

**Preferred — one config for every session.** The file never changes, across
sessions, restarts or re-lends, as long as the CLI expands environment variables in
HTTP headers. `kiro-cli` does (`${VAR}` in `headers`; it does **not** expand `url`):

```json
{
  "mcpServers": {
    "computer": {
      "url": "http://127.0.0.1:<tools port>/mcp",
      "headers": { "Authorization": "Bearer ${OPENAB_TOOLS_MCP_TOKEN}" }
    }
  }
}
```

The port is fixed by `PTY_TOOLS_LISTEN`, so the URL is a constant. Each CLI process
expands `${OPENAB_TOOLS_MCP_TOKEN}` from its own session's environment.

**Per session — only when the config is private to one session.** For `kiro-cli`
(2.13+), inside the session shell:

```sh
kiro-cli mcp add --name computer --url "$OPENAB_TOOLS_MCP_URL" --scope global
```

`mcp add` registers the server but does not trust its tools, so each call prompts.
To pre-trust them, list them in the agent config's `allowedTools` under the
`@<server>/<tool>` naming — for the `computer` server,
`@computer/screenshot`, `@computer/browser_navigate`, … A
`~/.kiro/agents/<agent>.json` with both the server and
the allowlist means the agent starts with the Mac's tools already usable:

```json
{
  "name": "kiro_default",
  "mcpServers": { "computer": { "url": "http://127.0.0.1:<port>/mcp/<session>/<key>" } },
  "allowedTools": ["@computer/screenshot", "@computer/mouse", "@computer/key", "@computer/osascript",
                   "@computer/browser_navigate", "@computer/browser_snapshot", "@computer/browser_evaluate", "…"]
}
```

Alternatively, per invocation:
`kiro-cli chat --trust-tools=@computer/screenshot,@computer/browser_navigate,…`.
Other CLIs use their own MCP config shape; the URL is the same plain loopback URL.

The URL path remains `/mcp/<session>/<key>`. A live URL such as
`/mcp/mac/606e…` means the **PTY session is named `mac`**; it is not the MCP
server alias and must not be rewritten to `/mcp/computer/…`. A session named
`work` gets `/mcp/work/<key>` while the Kiro alias stays `computer`.

Migration from the pre-platform-neutral alias:

```sh
kiro-cli mcp remove --name mac
kiro-cli mcp add --name computer --url "$OPENAB_TOOLS_MCP_URL" --scope global
```

Update `@mac/*` entries in an agent's `allowedTools` to `@computer/*` at the same
time; keeping both aliases duplicates every served tool.

**Caveat — the key rotates** (this is what the header form above avoids). The `<key>` in `$OPENAB_TOOLS_MCP_URL` is per session
*generation*: a restart-in-place, or tearing down and re-lending a Mac, mints a new
URL, and any config that hard-codes the old one (both `mcp.json` and the agent's
`allowedTools` server entry) must be updated. Re-run `mcp add`, or read
`$OPENAB_TOOLS_MCP_URL` again, after each re-lend. The hook-written form above
never needs this ([#39](https://github.com/openabdev/openab-pty/issues/39)).

### 9.4 Minimum viable lender

1. Operator: `POST /admin/sessions/{s}/tools-attach` (optionally `{"computer_id": "mac-1"}`), hand `secret` to the Mac.
2. Mac: open `ws(s)://<runtime>/tools/attach/{s}/{computer}` (or `/tools/attach/{s}` for `default`) with `Authorization: Bearer <secret>`.
3. Mac: answer `initialize`, then serve `tools/list` / `tools/call` as an MCP server.
4. Mac: on close 4001/4002/4004/4010, or a handshake status other than
   `101`/`2xx`/`429`/`5xx`, stop. On any other close (1000, 1006, 4006, 4011,
   an unlisted code), `101`/`2xx`, `429` or `5xx`, redial with backoff while
   the grant is valid.
5. Operator: `DELETE …/tools-attach` to withdraw; `POST` again before expiry to renew.

The CLI side is zero steps: on a variant the image's startup hook knows (today
`kiro-cli`) the `computer` server is already configured and trusted; on any
other, the URL is already in its environment.

## 10. Shared session and floor control — Shepherd as an outer layer (optional)

§§10.1–10.2 describe the implemented read-only sensing, per-session automation
credential, and dry-run floor arbitration surfaces of the running runtime. Live
PTY injection (`approval_required`, `floor_busy`, and atomic paste+submit) is
not yet implemented and remains a design proposal, recorded here because it
changes what a client may assume once enabled. It has
two halves: proposed runtime behaviour — session-state reporting and
input-floor arbitration — and the way a client and
[openab-shepherd](https://github.com/openabdev/openab-shepherd) combine over
one shared session. An earlier draft of this section specified a
client-side-only plane in which Shepherd owned separate panes; this version
replaces that model. Shepherd's pane-owning mode remains available to
deployments that prefer strict separation; nothing below requires it.

**The model.** One session, one PTY stream, two kinds of writer. The
operator attaches as in §4 and drives the terminal directly — native
rendering at the client's own geometry, keystrokes unmediated, takeover at
any moment. The agent CLI runs as the foreground program of that same
session. Shepherd does not own a second terminal in this model; it acts as
an outer layer, in the style of a routine: it observes the session, and at
the right moments submits a message to be typed into it — a resume, a
nudge, the next task — the way a routine hands work to a bot.

![Shared session + floor control](images/floor-control-en.png)

![共享 Session ＋ Floor Control](images/floor-control-zh.png)

**Session state.** The runtime tracks and reports, per session: `working`
(a turn is in progress), `idle` (the turn has ended and the foreground
program is waiting at its prompt), `blocked` (the foreground program is
waiting on a permission dialog or an equivalent modal prompt), and whether
a human is present (an attach client is connected and has sent input
recently). State must rest on a hard signal where the CLI offers one (for
example an OSC status sequence). Output quietness alone never establishes
`idle`: an agent mid-turn can produce no output for a long stretch, and a
submission made on that guess lands inside a running turn.

**Floor arbitration.** Shepherd never writes to the PTY itself. It submits
a message and requests the input floor; the runtime grants the floor only
when all of the following hold:

- the session state is `idle` — turn ended, prompt waiting;
- no human input within the presence window, or no attach client connected;
- the foreground program is the agent CLI. At a bare shell prompt the floor
  is never granted: a submitted message there is a shell command, not a
  prompt, and this mechanism does not execute shell commands.

On grant, the runtime writes the message as a single atomic write
(bracketed paste where the program asks for it) followed by its submission
keystroke. The floor is revoked the moment a turn starts or a human
keystroke arrives, whichever comes first. An injection is therefore
all-or-nothing and cannot interleave with operator typing.

**Blocked is not idle.** While the state is `blocked`, free-form submission
is refused outright. The only automation permitted against a dialog is
answering it under the dialog discipline: `allow_once` and `deny_once`
only, and never an "always allow" affordance. A refusal is surfaced to the
operator, not retried around.

**The operator is never gated.** Floor control constrains the automation
layer only. The operator's attach stream (§4) is never throttled, queued or
refused by this mechanism, and the runtime cannot distinguish the operator's
keystrokes from a reason to revoke the floor — they are simply senior to
it. Policy in this section governs Shepherd and routines, not the owner's
hands at their own terminal.

**Audit.** Every granted injection is recorded — submitting identity,
source routine where known, timestamp, message — and the record is visible
to attach clients. Injected text is indistinguishable from typed text in
the stream itself; the audit record is where its provenance lives.

**What the client stores.** §1's two values, plus — only in a client that
implements this section — the Shepherd bearer <redacted>, in the Keychain with
the same handling as the admin credential. When floor control is implemented, there will be three credentials, none
shared: the admin credential (§1), attach tokens (§4), and the proposed Shepherd
automation credential (not yet implemented; until floor control lands, state
reads in §10.1 require the owner's admin credential per #99 §5).

**Conformance.** This section is optional in full. A runtime that does not
implement it is described completely by §§1–9; a client that implements
only §§1–9 remains a complete, conformant client, and §8's minimum viable
client is unchanged.

### 10.1 Read-only session state and human presence (`GET /admin/sessions/{session}/state`)

Implemented as the read-only, owner-only sensing slice (#99 §5; no floor grant,
no Shepherd automation credential, and no PTY write path):

- **Owner-only, read-only:** `GET /admin/sessions/{session}/state` requires the
  owner's admin credential (`admin_gate`) and returns `200` with JSON:
  ```json
  {
    "session": "work",
    "generation": 1,
    "alive": true,
    "attached": true,
    "state": "blocked",
    "kind": "permission",
    "state_age_ms": 420,
    "human_presence": {
      "present": true,
      "last_input_age_ms": 1500,
      "window_secs": 300
    }
  }
  ```
  `kind` is omitted when absent; `state_age_ms` and
  `human_presence.last_input_age_ms` are `null` before any report or human
  input. Error responses: `400` on invalid session name, `401` on
  missing/invalid/non-admin credential (`429` when source backoff is active,
  `503` when verification concurrency is busy), `404` on unknown session, and
  `405` on non-`GET`/`HEAD` methods. It is
  never exposed on the loopback tools listener (`/mcp`) or to the session's
  own shell.
- **OSC 7501 grammar** (pinned to `openabdev/openab-shepherd` commit
  `19a5370cc86181fb14789fe22bd5151b7b405832`, `docs/adr/native-core.md#L118-L135`):
  - `ESC ] 7501 ; <body>` terminated by `BEL` (`0x07`) or `ST` (`ESC \`).
  - Matches shepherd's `vte` truncation bounds: sequences with `>= 16`
    `;`-separated params (i.e. `> 13` `;` bytes in `<body>`) or `>= 1023` total
    param+separator bytes (i.e. `<body>` `> 1017` bytes) are discarded as a
    whole without changing state, as are truncated or malformed sequences. Once
    a 7501 body exceeds the byte bound, the runtime ignores all bytes through
    the sequence terminator/abort byte; embedded `ESC ] 7501` sequences inside
    the oversized body do not restart parsing. This is deliberately stricter
    than Shepherd/vte's generic `ESC` resynchronisation.
  - `<body>` splits on `:` into ASCII `key=value` fields (split at the first
    `=`). `state` is required; unknown keys are ignored; the first occurrence of
    a key wins.
  - Valid words (`state` and `kind`) are 1–32 bytes of `[a-z0-9_-]`. `kind` (when
    present) is validated for *every* state — an invalid `kind` discards the
    entire report.
  - Reported states: `idle`, `working`, `done`, `blocked`, `error`, `other`
    (for any other well-formed `state` word), or `unknown` (before any valid
    report or after `restart_in_place`).
  - `kind` is retained only when `state` is `blocked`: `permission`,
    `question`, `auth`, and `other` are preserved; any other valid `kind` word
    maps to `other` (omitted when no `kind` was sent or for any
    non-`blocked` state).
  - **Untrusted self-report:** `state` and `kind` come from the child PTY
    stream and are untrusted self-reports; consumers MUST NOT auto-kill,
    takeover, or make privileged decisions based on reported state alone.
  - Capability queries (`7501;?`) pass through unchanged and are not answered by
    the runtime (deliberate deviation from shepherd ADR L125 per #99 §6).
- **Human presence:** updated only by non-filtered keystroke bytes on the attach
  input stream (not by WebSocket pongs, and not by stripped capability replies
  **when `filter_terminal_responses = true`**). When
  `filter_terminal_responses = false`, or for deliberately unstripped terminal
  responses (such as CPR, OSC 4, and XTVERSION) as well as focus and mouse
  reports, those bytes are forwarded and refresh presence. The presence window
  is configured via `[pty].human_presence_window` (default `300s`).

### 10.2 Dry-run floor endpoint, automation credential, and write-ahead audit

**Admin credential endpoints (`POST` / `DELETE /admin/sessions/{session}/automation-token`).**
Both endpoints require the owner's admin credential (`admin_gate`, checked
first-line).

- `POST /admin/sessions/{session}/automation-token`:
  - Mints a 256-bit CSPRNG token (`oab_aut_<64 hex>`), stores only its SHA-256
    hash bound to `(session, generation)`, writes `automation_token_minted` to
    the audit log **before** storing or returning the token, and returns `200`:
    ```json
    {
      "token": "oab_aut_...",
      "session": "work",
      "generation": 1,
      "expires_in_secs": 900
    }
    ```
  - `expires_in_secs` reports the configured `[pty].automation_token_ttl`
    (the original TTL in seconds, not remaining time; default `900s`, minimum
    `1s`; decoupled from `attach_token_ttl`). Re-minting replaces and
    invalidates the previous token; `renew`/`restart` (generation bump) and
    runtime restart invalidate in-memory tokens.
  - Errors: `admin_gate` failures (`401` on invalid/missing admin credential,
    `413` on oversized auth header, `429` under source backoff, `503` when the
    auth gate is busy), `400` on invalid session name, `404` on unknown
    session, `409` on dead session, `503` if the audit write fails (token is
    not stored and plaintext is not returned).
- `DELETE /admin/sessions/{session}/automation-token`:
  - Writes `automation_token_revoked` to the audit log **before** removing an
    active token, and is idempotent: returns `204 No Content` even if no token
    is active or the session is unknown/already gone. Session `kill` also
    revokes any active automation token.
  - Errors: `admin_gate` failures (`401`, `413`, `429`, `503`), `400` on
    invalid session name, `503` if the audit write fails (token remains active
    until revocation succeeds).

**Automation state endpoint (`GET /sessions/{session}/state`).**
Requires the per-session automation bearer token (checked before any other work;
`401` on missing, invalid, wrong-session, wrong-generation, expired token, or
when the target session is dead (`!alive`) or unknown/absent — whether still
remembered in the manager or already forgotten). Returns `200` with flattened
JSON:

```json
{
  "session": "work",
  "generation": 1,
  "alive": true,
  "attached": false,
  "state": "blocked",
  "kind": "permission",
  "agent_state_age_secs": 12,
  "human_present": false,
  "last_human_input_age_secs": null,
  "draft_pending": false,
  "foreground_is_agent": true
}
```

`kind` is retained only when `state` is `blocked` (and omitted otherwise);
`agent_state_age_secs` and `last_human_input_age_secs` are `null` before any
report or human input.

**Dry-run floor request and decision (`POST /sessions/{session}/floor`).**
Requires the per-session automation bearer token (checked **before** JSON
parsing; `401` on auth failure, including when the target session is dead
(`!alive`) or unknown/absent — whether still remembered or already forgotten)
and enforces a 4 KiB body limit (`413` if exceeded). The request body is a
closed JSON object (`deny_unknown_fields`):

```json
{
  "request_id": "<1..128 bytes of [A-Za-z0-9_.:-]>",
  "text_sha256": "<64 lowercase hex>",
  "text_len": 42
}
```

Any unknown field (such as plaintext `"text"`), malformed JSON, or invalid
`request_id`/`text_sha256` returns `400 Bad Request`. In dry-run mode the
endpoint never writes to the PTY and returns `200` with either:

- `granted`: `{ "decision": "granted", "dry_run": true, "request_id", "session", "generation", "expires_in_secs" }`
  (`expires_in_secs` reports the configured `[pty].floor_grant_ttl` — the
  original TTL in seconds, not remaining time; default `30s`, minimum `1s`,
  including on cached idempotent replays).
- `refused`: `{ "decision": "refused", "dry_run": true, "request_id", "session", "generation", "reason" }`.

**Idempotency (`request_id`).** Keyed atomically by
`(session, generation, credential_fingerprint, request_id, text_sha256, text_len)`
with in-flight deduplication so concurrent identical requests evaluate and audit
at most once and return identical responses. Binding `(text_sha256, text_len)`
into the idempotency key is a deliberate deviation from `#100` (which keyed
only on `request_id`) so reusing a `request_id` with different payload text
never returns a stale cached decision. The bounded in-memory cache (256
entries, FIFO eviction) deliberately **does not cache `audit_unavailable`** so
callers can retry once the audit sink recovers.

**Reason codes and precedence.** The closed set of refusal reason codes is:
`audit_unavailable`, `unknown_state`, `blocked`, `not_idle`, `human_present`,
`draft_pending`, `foreground_not_agent`, `approval_required` (reserved), and
`floor_busy` (reserved). When multiple checks fail, the response `reason`
reports the first failing check in that precedence order, and the audit record
lists all failing checks. Until `done` semantics are settled in §10, only a
reported `idle` state (via shared OSC 7501 sensing in §10.1) passes `not_idle`.
HTTP automation routes reject dead (`!alive`) or unknown sessions with `401` at
auth time; as defense-in-depth, direct `evaluate_floor` calls on a dead
`FloorSessionView` (`alive == false`) also refuse with `foreground_not_agent`
and never grant.

**Human presence and draft rule.** `human_present` is `true` iff an attach
client is connected (`attached == true`) and `last_human_input` is within
`[pty].human_presence_window` (`age <= window`, default `300s`). Any human
keystroke byte sets `draft_pending`; only an unmodified CR (`\r`) or unmodified
`CSI 13 u` (`\x1b[13u`) outside bracketed paste clears it (unless bytes follow
the last Enter in the same chunk). `DraftTracker` resets `in_bracketed_paste`
and partial escape state on client disconnect/takeover and re-aligns on stray
`ESC` bytes. LF (`\n`), modified Enter (such as Shift+Enter), cursor keys,
timers, and turn advances never clear the draft.

**Foreground check.** The PTY master's foreground process group (`tcgetpgrp`)
must match the process group of the session's spawned leader (and `alive` must
be `true`); any mismatch, dead session, or read failure refuses with
`foreground_not_agent`.

**Write-ahead audit.** Production wires a fallible JSON-lines `stderr` sink
(`AuditLogger::production_stderr`) independent of `RUST_LOG` filtering. Every
floor evaluation writes `floor_requested` before evaluating checks and
`floor_granted` or `floor_refused` before returning the decision. If either
audit write fails, the response is `audit_unavailable` (uncached). Existing
lifecycle events remain best-effort so an audit failure never refuses or delays
operator attach or typing.
