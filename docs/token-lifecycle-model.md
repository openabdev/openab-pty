# Attach-Token & ToolsHub Lease Lifecycle State-Model Pilot (`#129`)

This document describes the bounded deterministic state-enumeration model and real-code trace replay implemented in [`runtime/tests/token_lifecycle_model.rs`](../runtime/tests/token_lifecycle_model.rs) for issue `#129`.

## 1. Extracted State Machines

The attach-token and tools-attach lifecycles span four modules:
- [`runtime/src/token.rs`](../runtime/src/token.rs) (`TokenStore`, `AttachVerifier`, `DEFAULT_ATTACH_TOKEN_TTL = 15m`, SHA-256 hash storage)
- [`runtime/src/session.rs`](../runtime/src/session.rs) (`SessionManager::renew`, `kill`, `attach_with_replay_tail`, `Generation` fence)
- [`runtime/src/tools.rs`](../runtime/src/tools.rs) (`ToolsHub`, multi-slot `(SessionName, ComputerId)` grants, `DEFAULT_TOOLS_ATTACH_TTL = 1h`, `DEFAULT_TOOLS_ATTACH_MAX_TTL = 24h`, `epoch` fence, `serve_attached`, `sweep`)
- [`runtime/src/server.rs`](../runtime/src/server.rs) (`admin_tools_mint`, `tools_attach` WebSocket upgrade + `wait_post_verify_gate`)

### Model A: Session Attach-Token & Generation (`TokenStore` + `SessionManager`)
- **Actors**: Session owner (`create`), admin/revoker (`renew`, `kill`), attaching client (`verify` -> `attach_with_replay_tail` CAS), and time (`tick`).
- **Mechanics**:
  1. `mint_for_session(session, generation)` generates a 32-byte random token, hex-encodes it, stores `sha256(encoded)` with `generation` and `expires_at = now + 15m`, and returns the plaintext once.
  2. `renew` locks `session.state`, bumps `generation += 1`, calls `tokens.revoke_session(name)` *under the state lock*, evicts any attached subscriber with `close_code::RENEWED`, and mints a new token for the new generation.
  3. `AttachVerifier::verify` hashes the presented secret, checks `expires_at > now && stored.generation == generation && hash == stored.hash`, and removes expired entries on failed observation.
  4. `SessionManager::attach_with_replay_tail` re-checks `session.is_alive() && state.generation == generation` under `session.state` lock before installing the connection.

### Model B: Multi-Slot `ToolsHub` Lease & Epoch (`ToolsHub`)
- **Actors**: Admin (`mint`, `revoke`, `revoke_session`), Mac client (`verify` -> `serve_attached`), maintenance (`sweep`), and time (`tick`).
- **Mechanics**:
  1. Grants are keyed by `SlotKey = (SessionName, ComputerId)` (`#125` multi-slot isolation).
  2. `mint_with_ttl_at` rejects `ttl == 0` or `ttl > max_ttl` (`24h` default), computes `expires_at = min(now + ttl, cap)`, increments `next_epoch`, and overwrites `grants[(session, computer)]`. It intentionally leaves any already-attached socket open ("new secret, same connection").
  3. `verify` checks `grant.expires_at > now && hash == grant.hash` and returns `grant.epoch`.
  4. `serve_attached` re-checks `grants.get(&key).is_some_and(|g| g.expires_at > now && g.epoch == grant_epoch)` before installing the socket into `attached[key]` (evicting an incumbent on the *same* slot with `close_code::TAKEOVER`). On mismatch or missing grant, it closes the dial with `close_code::TOOLS_REVOKED`.

## 2. Surprises / Code-vs-Expectation Notes

1. **Post-verify token TTL vs. generation fence (`SessionManager`)**: `AttachVerifier::verify` checks `expires_at > now` at HTTP upgrade, whereas `SessionManager::attach_with_replay_tail` checks `session_alive && state.generation == generation` (not `token.expires_at`). If a token's 15m TTL elapses *between* `verify` and `attach_with_replay_tail` while the session generation is unchanged, the connection still installs (the session's own `absolute_deadline` / `idle_timeout` governs session lifetime). By contrast, any `renew` or `kill` (generation bump/revocation) aborts the in-flight attach.
2. **24h cap semantics (`ToolsHub::mint_with_ttl_at`)**: Renewing a tools lease does not stack `old_expires_at + ttl`; each `mint` sets `expires_at = min(now + ttl, cap)` with `ttl <= max_ttl` (`24h`). In `server.rs` (`admin_tools_mint`), `cap` (`session.absolute_deadline`) is passed when `tools_attach_ttl_ceiling > 24h && ttl > 24h`.
3. **`#127` Rotation vs. Revoke asymmetry**:
   - **Live socket + rotation**: `ToolsHub::mint` keeps an already-attached socket open (`live_survived_rotation`).
   - **In-flight dial + rotation**: If `ToolsHub::mint` runs *between* `verify()` and `serve_attached()`, `g.epoch != grant_epoch` triggers the exact same rejection path as `revoke()` and closes the dial with `close_code::TOOLS_REVOKED` (`inflight_rejected_by_rotation`). A dialer holding the pre-rotation secret then receives `401 Unauthorized` on redial until given the rotated secret.

## 3. State-Space Exploration & Invariant Results

Executed via `cargo test --test token_lifecycle_model -- --nocapture` (pure Rust BFS with `HashSet<State>` + `VecDeque<State>`, zero new dependencies):

| Model | States Explored | Transitions Explored | Key Interleavings Observed | Wall Time |
| --- | ---: | ---: | --- | ---: |
| `session_token_model` | 629 | 2,975 | 187 TOCTOU refusals, 256 expiry removals | ~9.5 ms |
| `tools_hub_model` | 169,457 | 1,382,609 | 31,592 live sockets surviving rotation, 89,560 in-flight rotation rejections (`#127`), 18,064 in-flight revoke rejections | ~1.57 s |

### Invariants Checked
1. **No token/secret validates after its generation/epoch is revoked or bumped**: **HELD** in both models and replayed against `TokenStore` + `ToolsHub`.
2. **A lease never extends past its 24h cap under any renewal interleaving**: **HELD** (`expires_at <= mint_now + MAX_TTL`, and `<= cap` when `cap` is set; `ttl > max_ttl` rejected).
3. **Revoking one session slot never invalidates another slot's live session (multi-slot isolation)**: **HELD** across all `RevokeSlot` transitions in `tools_hub_model` and confirmed on real `ToolsHub` with live WebSocket connections on `(sess-1, mac-1)` and `(sess-1, mac-2)`.
4. **An expired token/secret cannot be revived by any subsequent operation**: **HELD** in both models and replayed against `TokenStore` + `ToolsHub`.

No previously unknown production bug was found on `main`; the `#127` rotation-vs-revoke behavior matches the existing open issue [`#127`](https://github.com/openabdev/openab-pty/issues/127).

## 4. Pilot Evaluation & Recommendation

- **Time to write**: ~30 minutes (reading `token.rs`/`tools.rs`/`session.rs`/`server.rs`, writing the two bounded BFS models + real-code WebSocket replay tests, and verifying on `macmini`).
- **What it caught / confirmed**:
  - Confirmed the `#127` in-flight rotation race (`TOOLS_REVOKED` close on epoch mismatch while live sockets survive rotation) in both the exhaustive model and real `ToolsHub` replay.
  - Surfaced the exact boundary between token TTL (checked at `verify`) and generation fence (checked at `attach_with_replay_tail`).
  - Verified multi-slot isolation (`#125`) across all 169,457 reachable `ToolsHub` states.
- **Recommendation**: **(a) Keep as a CI gate for lifecycle changes** (and optionally **(b) extend to the pairing-code flow** if its concurrency surface grows). Running a pure-Rust state-enumeration test inside `cargo test` takes ~1.6s, requires zero external toolchains (no TLA+/Java/TLC in CI) and zero new Cargo dependencies, and pairs directly with real-code trace replay in the same file.
