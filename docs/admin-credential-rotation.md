# Bootstrap Admin Credential Rotation Runbook

`openab-pty` separates **bootstrap authentication** from **day-to-day admin
operations**:

- **Bootstrap admin credential** — a 256-bit CSPRNG secret held only by the
  operator's trusted keychain/vault. Only its non-reversible `sha256:<64 hex>`
  verifier enters the runtime's configuration (`admin_credential_hash` /
  `PTY_ADMIN_HASH`).
- **Short-lived admin session tokens** — minted from the bootstrap credential
  via `POST /admin/auth/sessions`, stored in memory as SHA-256 hashes only,
  bounded in lifetime (`[pty].admin_session_ttl`, default `1h`, max `24h`), and
  explicitly revocable (`DELETE /admin/auth/sessions/{id|current}` or
  `DELETE /admin/auth/sessions`). Routine admin calls (`/admin/sessions*`,
  `tools-attach`) should present a short-lived admin session token rather than
  the static bootstrap credential.

Because the bootstrap verifier is static across restarts until replaced, treat
rotation as a first-class operational procedure.

---

## When to rotate

Rotate the bootstrap admin credential on any of the following triggers:

1. **Scheduled cadence (every 90 days).**
   - For static on-disk projections (`--config /path/to/config.toml`),
     `openab-pty` checks the file's modification timestamp at startup and in
     `--validate-projection` and emits a warning once the file is **>= 90 days**
     old.
   - For container deployments where the entrypoint materializes a fresh
     `/tmp/openab-pty/config.toml` on every boot from Kubernetes Secrets or AWS
     Secrets Manager, track secret age in your secret manager and verify the
     active verifier fingerprint (`verifier = h:...`) in startup logs.
2. **Operator offboarding or device replacement.** Any machine or keychain that
   ever held the plaintext bootstrap credential and leaves control must trigger
   rotation.
3. **Suspected exposure or anomalous auth traffic.** Unexpected
   `AdminSessionMinted` or `AdminAuthFailure` audit records, or accidental paste
   into logs/shell history.

**Impact of rotation:** Rolling the runtime to load the new verifier tears down
in-memory admin sessions, PTY sessions, and reverse-attached tools grants.
Attached terminal clients receive WebSocket close `4006` (`RUNTIME_REPLACED`).
Schedule a brief maintenance window or drain active sessions first unless
rotating for an active incident.

---

## 1. Generate a new credential + verifier pair

Run on a trusted operator workstation (never inside a managed PTY session, and
never write the plaintext into container config, env, or git):

```bash
# Using the shipped container image:
PAIR=$(docker run --rm --entrypoint /usr/local/bin/openab-pty \
  ghcr.io/openabdev/openab-pty:pre-beta-kiro --generate-admin-credential)

# Or using the local openab-pty binary directly:
# PAIR=$(openab-pty --generate-admin-credential)

NEW_CRED=$(printf '%s\n' "$PAIR" | sed -n 's/^credential: //p')
NEW_HASH=$(printf '%s\n' "$PAIR" | sed -n 's/^admin_credential_hash = "\(.*\)"$/\1/p')
unset PAIR

# Sanity-check the pair matches before touching any deployment:
EXPECTED_HASH="sha256:$(printf '%s' "$NEW_CRED" | sha256sum | cut -d' ' -f1)"
test "$NEW_HASH" = "$EXPECTED_HASH"
printf 'New verifier: %s\n' "$NEW_HASH"
```

Store `NEW_CRED` immediately in your operator password manager / keychain (do
not overwrite `OLD_CRED` until step 6 confirms the old credential is dead).

---

## 2. Revoke active admin sessions before cutover

While the old runtime is still serving (or immediately before replacing it),
invalidate all outstanding short-lived admin session tokens:

```bash
curl -sS -o /dev/null -w "%{http_code}\n" \
  -X DELETE \
  -H "Authorization: Bearer $OLD_CRED" \
  "$BASE_URL/admin/auth/sessions"
# Expected: 204
```

Confirm none remain:

```bash
curl -sS -H "Authorization: Bearer $OLD_CRED" "$BASE_URL/admin/auth/sessions"
# Expected: {"sessions":[]}
```

---

## 3. Replace the verifier in configuration and roll the runtime

### Option A: Static host `config.toml`

Update `admin_credential_hash` atomically in a `0600` file, validate the
projection with `openab-pty --validate-projection` (note the new
`admin_verifier = h:...` fingerprint), and restart the service:

```bash
umask 077
awk -v hash="$NEW_HASH" '
  /^admin_credential_hash[[:space:]]*=/ {
    print "admin_credential_hash = \"" hash "\""
    next
  }
  { print }
' /etc/openab-pty/config.toml > /etc/openab-pty/config.toml.new

openab-pty --validate-projection /etc/openab-pty/config.toml.new
# Expected:
#   /etc/openab-pty/config.toml.new: OK
#     ...
#     admin_verifier          = h:<new 16-hex fingerprint>
#     admin_session_ttl       = 3600s

mv /etc/openab-pty/config.toml.new /etc/openab-pty/config.toml
# Restart the openab-pty process/service (SIGTERM -> graceful drain -> start).
```

### Option B: Kubernetes (`deploy/k8s/pod-tailscale.yaml`)

Update only `openab-pty` (`admin-hash`), leaving `openab-pty-tailscale`
untouched, and recreate the pod so it reads the updated Secret:

```bash
kubectl -n openab-pty create secret generic openab-pty \
  --from-literal=admin-hash="$NEW_HASH" \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl -n openab-pty delete pod openab-pty
kubectl -n openab-pty apply -f deploy/k8s/pod-tailscale.yaml
kubectl -n openab-pty logs openab-pty -c openab-pty | grep "remote admin plane enabled"
# Confirm verifier=h:... matches the new verifier fingerprint.
```

### Option C: ECS Fargate (`deploy/ecs/pty-kiro.yaml`)

Update `PTY_ADMIN_HASH` in AWS Secrets Manager (preserving `TS_AUTHKEY`) and
restart the service:

```bash
aws secretsmanager put-secret-value \
  --secret-id openab-pty/kiro \
  --region us-east-1 \
  --secret-string "{\"PTY_ADMIN_HASH\":\"$NEW_HASH\",\"TS_AUTHKEY\":\"<existing key>\"}"

ecsctl restart pty-kiro
ecsctl log pty-kiro -n 50 | grep "remote admin plane enabled"
```

---

## 4. Redistribute the new plaintext credential

1. Deliver `$NEW_CRED` to each authorized operator or client machine via your
   team's encrypted secret store / keychain sync (never via chat logs, shell
   scripts committed to git, container env vars, or CLI flags).
2. Remove `$OLD_CRED` from every operator keychain once step 5 passes.

---

## 5. Verify the old credential is dead and the new session flow works

First, confirm the **old** bootstrap credential is rejected on both session
minting and routine endpoints. Note that repeated rejected attempts trigger the
per-source failure throttle, so **both `401` and `429` prove refusal**:

```bash
OLD_AUTH_CODE=$(curl -sS -o /dev/null -w "%{http_code}" \
  -X POST \
  -H "Authorization: Bearer $OLD_CRED" \
  "$BASE_URL/admin/auth/sessions")
echo "old cred POST /admin/auth/sessions -> $OLD_AUTH_CODE"
test "$OLD_AUTH_CODE" = "401" -o "$OLD_AUTH_CODE" = "429"

OLD_LIST_CODE=$(curl -sS -o /dev/null -w "%{http_code}" \
  -H "Authorization: Bearer $OLD_CRED" \
  "$BASE_URL/admin/sessions")
echo "old cred GET /admin/sessions -> $OLD_LIST_CODE"
test "$OLD_LIST_CODE" = "401" -o "$OLD_LIST_CODE" = "429"
```

Next, verify the **new** bootstrap credential mints a short-lived admin session
token, that the session token drives routine admin operations (and cannot mint
another session token), and that explicit revocation immediately kills it:

```bash
# 1. Mint a short-lived admin session token with the new bootstrap credential:
MINT_JSON=$(curl -fsS -X POST \
  -H "Authorization: Bearer $NEW_CRED" \
  -H "Content-Type: application/json" \
  -d '{"ttl_secs":900}' \
  "$BASE_URL/admin/auth/sessions")
ADMIN_TOKEN=$(printf '%s' "$MINT_JSON" | jq -r '.token')

# 2. Routine admin calls use the short-lived session token (not $NEW_CRED):
curl -fsS -H "Authorization: Bearer $ADMIN_TOKEN" "$BASE_URL/admin/sessions" >/dev/null
curl -fsS -H "Authorization: Bearer $ADMIN_TOKEN" "$BASE_URL/admin/auth/sessions"

# 3. Confirm a session token cannot mint another session token (403):
MINT_FROM_SESS=$(curl -sS -o /dev/null -w "%{http_code}" \
  -X POST \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  "$BASE_URL/admin/auth/sessions")
test "$MINT_FROM_SESS" = "403"

# 4. Revoke the short-lived session token and confirm it is dead (401/429):
REVOKE_CODE=$(curl -sS -o /dev/null -w "%{http_code}" \
  -X DELETE \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  "$BASE_URL/admin/auth/sessions/current")
test "$REVOKE_CODE" = "204"

DEAD_SESS_CODE=$(curl -sS -o /dev/null -w "%{http_code}" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  "$BASE_URL/admin/sessions")
test "$DEAD_SESS_CODE" = "401" -o "$DEAD_SESS_CODE" = "429"
unset OLD_CRED NEW_CRED NEW_HASH ADMIN_TOKEN MINT_JSON
```
