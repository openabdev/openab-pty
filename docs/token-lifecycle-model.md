# Attach-Token & ToolsHub Lease Lifecycle State-Model Pilot (`#129`)

This document describes the bounded deterministic state-enumeration model and real-code trace replay implemented in [`runtime/tests/token_lifecycle_model.rs`](../runtime/tests/token_lifecycle_model.rs) for issue `#129`.

## 1. Extracted State Machines

The attach-token and tools-attach lifecycles span four modules:
- [`runtime/src/token.rs`](../runtime/src/token.rs) (`TokenStore`, `AttachVerifier`, `DEFAULT_ATTACH_TOKEN_TTL = 15m`, SHA-256 hash storage)
- [`runtime/src/session.rs`](../runtime/src/session.rs) (`SessionManager::renew`, `kill` / `teardown`, `attach_with_replay_tail`, `Generation` fence)
- [`runtime/src/tools.rs`](../runtime/src/tools.rs) (`ToolsHub`, multi-slot `(SessionName, ComputerId)` grants, `DEFAULT_TOOLS_ATTACH_TTL = 1h`, `DEFAULT_TOOLS_ATTACH_MAX_TTL = 24h`, `epoch` fence, `serve_attached`, `sweep`)
- [`runtime/src/server.rs`](../runtime/src/server.rs) (`admin_tools_mint`, `tools_attach` WebSocket upgrade + `wait_post_verify_gate`, `serve_attached`)

### Model A: Session Attach-Token & Generation (`TokenStore` + `SessionManager`)
- **Actors**: Session owner (`create`), admin/revoker (`renew`, `kill`), attaching client (`verify` -> pre-lock `is_alive()` -> `attach_with_replay_tail` CAS), and time (`tick`).
- **Mechanics**:
  1. `mint_for_session(session, generation)` generates a 32-byte random token, hex-encodes it, stores `sha256(encoded)` with `generation` and `expires_at = now + 15m`, and returns the plaintext once.
  2. `renew` locks `session.state`, bumps `generation += 1`, calls `tokens.revoke_session(name)` *under the state lock*, evicts any attached subscriber with `close_code::RENEWED`, and mints a new token for the new generation.
  3. `AttachVerifier::verify` hashes the presented secret, checks `expires_at > now && stored.generation == generation && hash == stored.hash`, and removes expired entries on failed observation.
  4. `SessionManager::attach_with_replay_tail` checks `session.is_alive()` atomically *outside* `session.state.lock()` (`session.rs:1502`), then acquires `session.state.lock()` and checks **only** `state.generation != generation` (`session.rs:1513-1516`).
  5. `SessionManager::teardown` (`session.rs:1761-1777`) sets `state.alive = false`, clears `owner_conn`, takes `subscriber`, and revokes tokens, **without bumping `state.generation`**.

### Model B: Multi-Slot `ToolsHub` Lease & Epoch (`ToolsHub`)
- **Actors**: Admin (`mint`, `revoke`, `revoke_session`), Mac client (`verify` -> `serve_attached`), maintenance (`sweep`), and time (`tick`).
- **Mechanics**:
  1. Grants are keyed by `SlotKey = (SessionName, ComputerId)` (`#125` multi-slot isolation).
  2. `mint_with_ttl_at` rejects `ttl == 0` or `ttl > max_ttl` (`24h` default), computes `expires_at = min(now + ttl, cap)`, increments `next_epoch`, and overwrites `grants[(session, computer)]`. It intentionally leaves any already-attached socket open ("new secret, same connection").
  3. `verify` checks `grant.expires_at > now && hash == grant.hash` and returns `grant.epoch`.
  4. `serve_attached` re-checks `grants.get(&key).is_some_and(|g| g.expires_at > now && g.epoch == grant_epoch)` before installing the socket into `attached[key]` (evicting an incumbent on the *same* slot with `close_code::TAKEOVER`). On mismatch or missing grant, it closes the dial with `close_code::TOOLS_REVOKED`.

## 2. Findings & Code-vs-Expectation Notes

1. **Counterexample Discovered — Post-mortem attach install on `kill`/`teardown` (`#132`)**:
   Because `SessionManager::attach_with_replay_tail` reads `session.is_alive()` *outside* `session.state.lock()` (`session.rs:1502`), checks only `state.generation` inside the lock (`:1513-1516`), and `teardown` (`:1761-1777`) clears `alive` without bumping `state.generation`, a `kill`/`teardown` landing between `:1502` and `:1513` allows `attach_with_replay_tail` to install `owner_conn` and `Outbound` onto a torn-down session whose `subscriber.take().close()` already ran. `server.rs::serve_attached` (`server.rs:749-815`) performs no downstream `is_alive()` check.
   - **Minimal BFS trace** (52 reachable post-mortem install states in Model A):
     `Create(gen=1) -> Verify -> PreLockAliveCheck(alive=true) -> Kill/Teardown(alive=false, gen_unbumped) -> AttachCas(post_mortem_install)`
   - **Filed production issue**: [`openabdev/openab-pty#132`](https://github.com/openabdev/openab-pty/issues/132) (no production code change in this PR).
2. **Post-verify token TTL vs. generation fence (`SessionManager`)**: `AttachVerifier::verify` checks `expires_at > now` at HTTP upgrade, whereas `SessionManager::attach_with_replay_tail` checks `state.generation` (not `token.expires_at`). If a token's 15m TTL elapses *between* `verify` and `attach_with_replay_tail` while the session generation is unchanged, the attach completes on the generation fence (session lifetime is governed by `absolute_deadline` / `idle_timeout`).
3. **24h cap semantics (`ToolsHub::mint_with_ttl_at`)**: Renewing a tools lease does not stack `old_expires_at + ttl`; each `mint` sets `expires_at = min(now + ttl, cap)` with `ttl <= max_ttl`. In `server.rs` (`admin_tools_mint`), `cap` (`session.absolute_deadline`) is passed only in raised mode (`tools_attach_ttl_ceiling > 24h && ttl > 24h`).
4. **`#127` Rotation vs. Revoke asymmetry**:
   - **Live socket + rotation**: `ToolsHub::mint` keeps an already-attached socket open (`live_survived_rot`).
   - **In-flight dial + rotation**: If `ToolsHub::mint` runs *between* `verify()` and `serve_attached()`, `g.epoch != grant_epoch` triggers the same rejection path as `revoke()` and closes the dial with `close_code::TOOLS_REVOKED` (`inflight_rot_rejected`). A dialer holding the pre-rotation secret then receives `401 Unauthorized` on redial until given the rotated secret.

## 3. State-Space Exploration, Replay Scope & Invariant Results

Executed via `cargo test --locked --test token_lifecycle_model -- --nocapture` (pure Rust BFS with `HashSet<State>` + `VecDeque<State>`, zero new dependencies):

| Model | States Explored | Pre-Dedup Transitions | Key Interleavings Observed | Wall Time |
| --- | ---: | ---: | --- | ---: |
| `session_token_model` | 1,023 | 4,157 | 135 gen TOCTOU refusals, 103 alive-check refusals, 256 expiry removals, 52 post-mortem installs (`#132`) | ~4.96 ms |
| `tools_hub_model` | 461,563 | 3,999,891 | 76,380 over-cap mint rejections, 172,416 live sockets surviving rotation, 93,646 in-flight rotation rejections (`#127`), 185,380 in-flight same-epoch expiry rejections, 30,710 in-flight missing-grant rejections | ~5.32 s |

### Invariants Checked
1. **No token/secret validates after its generation is bumped or its grant/epoch is revoked**: **HELD** for generation-bump (`renew`) and grant/epoch revocation in both models and in `TokenStore` / `ToolsHub` replays. *(On `kill`/`teardown`, `generation` is not bumped — see `#132` above for the resulting post-mortem `AttachCas` window.)*
2. **A lease never extends past its 24h cap under any renewal interleaving**: **Mint-relative bound + cap HELD in Model B** (`expires_at <= mint_now + MAX_TTL`, `expires_at <= cap` when `cap` is active, and `ttl > MAX_TTL` rejected across 76,380 transitions). **Production `24h` / `min(now + ttl, cap)` path** is covered by directed `ToolsHub::mint_with_ttl` / `mint_with_ttl_at` replay (the `server.rs` raised-ceiling `admin_tools_mint` wiring is covered by `tools_e2e.rs`, not replayed here).
3. **Revoking one session slot never invalidates another slot's live session (multi-slot isolation)**: **Structural in Model B** (`RevokeSlot` mutates only `slots[slot_idx]`, preserving `slots[1 - slot_idx]`); **behaviorally evidenced by real-`ToolsHub` replay** with live WebSockets on `(sess-1, mac-1)` and `(sess-1, mac-2)`. Cross-session isolation (two sessions sharing a computer ID) is **out of scope** for this pilot (covered by `tools_e2e.rs`).
4. **An expired token/secret cannot be revived by any subsequent operation (verify-time)**: **HELD at `verify()`** — no expired token/secret validates at `verify()` in either model or in `TokenStore` / `ToolsHub` replays. As noted in §2.2, an attach already past `verify()` completes on the generation/epoch fence.

### Replay Scope & Uncovered Surfaces
- **Exercised directly by replay**: `TokenStore` (`mint_for_session`, `revoke_session`), `AttachVerifier` (`verify`, expiry cleanup), and `ToolsHub` (`mint`, `mint_with_ttl`, `mint_with_ttl_at`, `verify`, `arm_post_verify_gate`, `serve_attached`, `revoke`, `revoke_session`, `sweep`, `summary`). Revoke-during-post-verify-window is also covered end-to-end by `runtime/tests/tools_e2e.rs::revoke_during_post_verify_window_prevents_slot_install_and_serving`.
- **Not replayed in this file**: `SessionManager` (`renew`, `kill`, `attach_with_replay_tail` — modeled in Model A and proven at code level in `#132`), `server.rs` HTTP attach/upgrade rate & failure limiters, and `admin_tools_mint` raised-ceiling wiring.

## 4. Pilot Evaluation & Recommendation

- **Time to write**: ~30 minutes initial implementation + ~20 minutes Round 1 remodel and `#132` analysis.
- **What it caught / confirmed**:
  - **Caught a real production race (`#132`)** in `SessionManager::attach_with_replay_tail` vs. `teardown` once the pre-lock `is_alive()` check and unbumped `teardown` generation were modeled faithfully.
  - Confirmed the `#127` in-flight rotation race (`TOOLS_REVOKED` close on epoch mismatch while live sockets survive rotation) in both the exhaustive model (93,646 rotation-race transitions) and real `ToolsHub` replay.
  - Surfaced the exact boundary between verify-time token TTL and CAS-time generation fencing.
- **Recommendation**: **(a) Keep as a CI gate for lifecycle changes** (and optionally **(b) extend to the pairing-code flow** if its concurrency surface grows). Running a pure-Rust state-enumeration test inside `cargo test` takes ~5.3s, requires zero external toolchains (no TLA+/Java/TLC in CI) and zero new Cargo dependencies, and already paid for itself by catching `#132`.
