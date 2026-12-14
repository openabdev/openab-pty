#!/usr/bin/env python3
"""Gate A verifier and self-hosted-default Runtime macOS CI fallback watchdog."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import urllib.request
from typing import Any

ALLOWED_ASSOCIATIONS = {"OWNER", "MEMBER", "COLLABORATOR"}
HOSTED_LABEL = "ci-hosted"
SELFHOSTED_CONTEXT = "CI/Runtime macOS (self-hosted)"
HOSTED_CONTEXT = "CI/Runtime macOS (hosted fallback)"
LEGACY_CI_CHECK_NAME = "runtime (macos-15)"
SELFHOSTED_TART_JOB_NAME = "Runtime macOS (Tart)"
SELFHOSTED_GATE_JOB_NAME = "Re-verify Gate A & SHA binding"
QUEUE_FALLBACK_SECS = 5 * 60
_RUN_ID_RE = re.compile(r"/actions/runs/(\d+)")


def parse_iso(ts: str) -> dt.datetime:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    return dt.datetime.fromisoformat(ts).astimezone(dt.timezone.utc)


def gate_a_eligible(pr: dict[str, Any], repo: str) -> tuple[bool, str]:
    """Authoritative Gate A check (shared by watchdog and gate job; dispatcher bash is fail-fast pre-filter).
    Return (eligible, reason) enforcing Gate A: same-repo branch + trusted author."""
    if pr.get("state") != "open":
        return False, f"PR state is {pr.get('state')!r}, not 'open'"
    head_repo = ((pr.get("head") or {}).get("repo") or {}).get("full_name")
    if head_repo != repo:
        return False, f"fork PR rejected ({head_repo!r} != {repo!r})"
    assoc = pr.get("author_association")
    if assoc not in ALLOWED_ASSOCIATIONS:
        return False, f"author_association {assoc!r} not in {sorted(ALLOWED_ASSOCIATIONS)}"
    return True, "ok"


def verify_dispatch_pr(pr: dict[str, Any], repo: str, expected_sha: str) -> tuple[bool, str]:
    """Re-verify Gate A, absence of ci-hosted override, and exact head SHA binding."""
    ok, reason = gate_a_eligible(pr, repo)
    if not ok:
        return False, reason
    labels = {lbl.get("name") for lbl in pr.get("labels") or []}
    if HOSTED_LABEL in labels:
        return False, f"override label {HOSTED_LABEL!r} is set"
    actual_sha = (pr.get("head") or {}).get("sha")
    if actual_sha != expected_sha:
        return False, f"head SHA mismatch ({actual_sha!r} != {expected_sha!r})"
    return True, "ok"


def verify_hosted_pr(pr: dict[str, Any], repo: str, expected_sha: str) -> tuple[bool, str]:
    """Re-verify Gate A and exact head SHA binding for hosted fallback dispatches."""
    ok, reason = gate_a_eligible(pr, repo)
    if not ok:
        return False, reason
    actual_sha = (pr.get("head") or {}).get("sha")
    if actual_sha != expected_sha:
        return False, f"head SHA mismatch ({actual_sha!r} != {expected_sha!r})"
    return True, "ok"


def extract_selfhosted_status(statuses: list[dict[str, Any]]) -> tuple[int | None, str | None]:
    """Return (run_id, status_timestamp) for the latest self-hosted commit status, if any."""
    for st in statuses:
        if st.get("context") == SELFHOSTED_CONTEXT:
            m = _RUN_ID_RE.search(st.get("target_url") or "")
            run_id = int(m.group(1)) if m else None
            ts = st.get("updated_at") or st.get("created_at")
            return run_id, ts
    return None, None


def extract_selfhosted_run_id(statuses: list[dict[str, Any]]) -> int | None:
    """Return the workflow run ID from the latest self-hosted commit status target_url, if any."""
    run_id, _ = extract_selfhosted_status(statuses)
    return run_id


def find_selfhosted_run_id(runs: list[dict[str, Any]], pr_number: int, head_sha: str) -> int | None:
    """Fallback lookup by deterministic run-name when gate failed before writing commit status."""
    expected_prefix = f"Runtime self-hosted PR #{pr_number} ({head_sha})"
    for run in runs:
        title = run.get("display_title") or run.get("name") or ""
        if title.startswith(expected_prefix) and run.get("id") is not None:
            return int(run["id"])
    return None


def has_existing_fallback(
    statuses: list[dict[str, Any]],
    fallback_runs: list[dict[str, Any]],
    pr_number: int,
    head_sha: str,
) -> bool:
    """One-shot per head: return True if hosted fallback is active or has already reported for (pr_number, head_sha)."""
    for st in statuses:
        if st.get("context") == HOSTED_CONTEXT:
            return True
    expected_prefix = f"Runtime hosted fallback PR #{pr_number} ({head_sha})"
    for run in fallback_runs:
        title = run.get("display_title") or run.get("name") or ""
        if title.startswith(expected_prefix):
            status = run.get("status")
            conclusion = run.get("conclusion")
            if status in {"queued", "in_progress", "waiting"} or conclusion == "success":
                return True
    return False


def has_legacy_hosted_check(check_runs: list[dict[str, Any]]) -> bool:
    """Return True only if pre-flip ci.yml 'runtime (macos-15)' completed with a terminal result (success/failure)."""
    for cr in check_runs:
        if (
            cr.get("name") == LEGACY_CI_CHECK_NAME
            and cr.get("status") == "completed"
            and cr.get("conclusion") in {"success", "failure"}
        ):
            return True
    return False


def needs_hosted_fallback(
    *,
    now: dt.datetime,
    pr: dict[str, Any],
    repo: str,
    jobs: list[dict[str, Any]],
    dispatch_ts: str | None = None,
    commit_ts: str | None = None,
) -> tuple[bool, str]:
    """Decide whether a Gate A PR's self-hosted Tart run failed or stalled (>5m queued/missing)."""
    labels = {lbl.get("name") for lbl in pr.get("labels") or []}
    if HOSTED_LABEL in labels:
        return False, "already labelled ci-hosted"
    ok, reason = gate_a_eligible(pr, repo)
    if not ok:
        return False, reason

    tart_jobs = [j for j in jobs if j.get("name") == SELFHOSTED_TART_JOB_NAME]
    gate_jobs = [j for j in jobs if j.get("name") == SELFHOSTED_GATE_JOB_NAME]

    for job in gate_jobs + tart_jobs:
        status = job.get("status")
        conclusion = job.get("conclusion")
        if status == "completed" and conclusion in {"failure", "cancelled", "timed_out"}:
            return True, f"self-hosted job {job.get('name')!r} ended with {conclusion!r}"

    if tart_jobs:
        job = tart_jobs[0]
        status = job.get("status")
        conclusion = job.get("conclusion")
        if status in {"queued", "waiting"} and job.get("created_at"):
            age_secs = (now - parse_iso(job["created_at"])).total_seconds()
            if age_secs > QUEUE_FALLBACK_SECS:
                return True, f"self-hosted Tart job queued for {int(age_secs)}s (> {QUEUE_FALLBACK_SECS}s)"
            return False, f"self-hosted Tart job queued for {int(age_secs)}s (<= {QUEUE_FALLBACK_SECS}s)"
        return False, f"self-hosted Tart job status={status!r} conclusion={conclusion!r}"

    ref_ts = dispatch_ts
    if not ref_ts:
        for gj in gate_jobs:
            if gj.get("created_at"):
                ref_ts = gj["created_at"]
                break
    if not ref_ts:
        ref_ts = commit_ts or (pr.get("head") or {}).get("committed_at") or pr.get("created_at")
    if ref_ts:
        age_secs = (now - parse_iso(ref_ts)).total_seconds()
        if age_secs > QUEUE_FALLBACK_SECS:
            return True, f"no self-hosted Tart job active after {int(age_secs)}s (> {QUEUE_FALLBACK_SECS}s)"
        return False, f"awaiting self-hosted run ({int(age_secs)}s <= {QUEUE_FALLBACK_SECS}s)"
    return False, "no self-hosted Tart job or timestamp"


class GitHubClient:
    def __init__(self, token: str) -> None:
        self.token = token

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        url = f"https://api.github.com{path}"
        data = json.dumps(body).encode() if body is not None else None
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "openab-pty-runtime-watchdog/1.0",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode()
            return json.loads(raw) if raw else None


def cmd_verify_dispatch(gh: GitHubClient, repo: str, pr_number: int, head_sha: str) -> int:
    pr = gh.request("GET", f"/repos/{repo}/pulls/{pr_number}")
    ok, reason = verify_dispatch_pr(pr, repo, head_sha)
    if not ok:
        print(f"::error::Self-hosted dispatch gate refused PR #{pr_number}: {reason}", file=sys.stderr)
        return 1
    print(f"Gate A verified for PR #{pr_number} at {head_sha}")
    return 0


def cmd_verify_hosted(gh: GitHubClient, repo: str, pr_number: int, head_sha: str) -> int:
    pr = gh.request("GET", f"/repos/{repo}/pulls/{pr_number}")
    ok, reason = verify_hosted_pr(pr, repo, head_sha)
    if not ok:
        print(f"::error::Hosted fallback gate refused PR #{pr_number}: {reason}", file=sys.stderr)
        return 1
    print(f"Hosted fallback Gate A verified for PR #{pr_number} at {head_sha}")
    return 0


def cmd_watch(gh: GitHubClient, repo: str) -> int:
    now = dt.datetime.now(dt.timezone.utc)
    prs = gh.request("GET", f"/repos/{repo}/pulls?state=open&per_page=30")
    workflow_runs_cache: list[dict[str, Any]] | None = None
    fallback_runs_cache: list[dict[str, Any]] | None = None
    for pr in prs:
        num = pr["number"]
        sha = (pr.get("head") or {}).get("sha")
        if not sha:
            continue
        ok, _ = gate_a_eligible(pr, repo)
        if not ok:
            continue
        try:
            combined = gh.request("GET", f"/repos/{repo}/commits/{sha}/status")
            statuses = combined.get("statuses", []) if isinstance(combined, dict) else []
            statuses_list = statuses if isinstance(statuses, list) else []
            run_id, dispatch_ts = extract_selfhosted_status(statuses_list)
            if run_id is None:
                if workflow_runs_cache is None:
                    runs_resp = gh.request(
                        "GET",
                        f"/repos/{repo}/actions/workflows/runtime-selfhosted.yml/runs?event=workflow_dispatch&per_page=100",
                    )
                    workflow_runs_cache = runs_resp.get("workflow_runs", []) if isinstance(runs_resp, dict) else []
                run_id = find_selfhosted_run_id(workflow_runs_cache, num, sha)
            jobs: list[dict[str, Any]] = []
            if run_id is not None:
                jobs = gh.request("GET", f"/repos/{repo}/actions/runs/{run_id}/jobs?per_page=50").get("jobs", [])

            commit_ts: str | None = None
            if run_id is None and dispatch_ts is None:
                cr_resp = gh.request("GET", f"/repos/{repo}/commits/{sha}/check-runs?per_page=50")
                check_runs = cr_resp.get("check_runs", []) if isinstance(cr_resp, dict) else []
                if has_legacy_hosted_check(check_runs if isinstance(check_runs, list) else []):
                    print(f"PR #{num} ({sha[:7]}): hosted_fallback=False (legacy head covered by ci.yml)")
                    continue
                commit_resp = gh.request("GET", f"/repos/{repo}/commits/{sha}")
                if isinstance(commit_resp, dict):
                    commit_obj = commit_resp.get("commit") or {}
                    commit_ts = (
                        (commit_obj.get("committer") or {}).get("date")
                        or (commit_obj.get("author") or {}).get("date")
                    )

            trigger, reason = needs_hosted_fallback(
                now=now, pr=pr, repo=repo, jobs=jobs, dispatch_ts=dispatch_ts, commit_ts=commit_ts
            )
            print(f"PR #{num} ({sha[:7]}): hosted_fallback={trigger} ({reason})")
            if trigger:
                if fallback_runs_cache is None:
                    fb_resp = gh.request(
                        "GET",
                        f"/repos/{repo}/actions/workflows/runtime-hosted-fallback.yml/runs?event=workflow_dispatch&per_page=100",
                    )
                    fallback_runs_cache = fb_resp.get("workflow_runs", []) if isinstance(fb_resp, dict) else []
                already_dispatched = has_existing_fallback(statuses_list, fallback_runs_cache, num, sha)
                if not already_dispatched:
                    gh.request(
                        "POST",
                        f"/repos/{repo}/actions/workflows/runtime-hosted-fallback.yml/dispatches",
                        {"ref": "main", "inputs": {"pr_number": str(num), "head_sha": sha}},
                    )
                else:
                    print(f"PR #{num} ({sha[:7]}): fallback already active/present; reconciling ci-hosted label only")
                gh.request("POST", f"/repos/{repo}/issues/{num}/labels", {"labels": [HOSTED_LABEL]})
        except Exception as exc:
            print(f"PR #{num} ({sha[:7]}): watchdog error: {exc}", file=sys.stderr)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_verify = sub.add_parser("verify-dispatch")
    p_verify.add_argument("--repo", required=True)
    p_verify.add_argument("--pr", type=int, required=True)
    p_verify.add_argument("--sha", required=True)
    p_verify_hosted = sub.add_parser("verify-hosted")
    p_verify_hosted.add_argument("--repo", required=True)
    p_verify_hosted.add_argument("--pr", type=int, required=True)
    p_verify_hosted.add_argument("--sha", required=True)
    p_watch = sub.add_parser("watch")
    p_watch.add_argument("--repo", required=True)
    args = parser.parse_args()

    token = os.environ["GH_TOKEN"]
    gh = GitHubClient(token)
    if args.cmd == "verify-dispatch":
        return cmd_verify_dispatch(gh, args.repo, args.pr, args.sha)
    if args.cmd == "verify-hosted":
        return cmd_verify_hosted(gh, args.repo, args.pr, args.sha)
    return cmd_watch(gh, args.repo)


if __name__ == "__main__":
    sys.exit(main())
