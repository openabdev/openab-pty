#!/usr/bin/env python3
"""Layer 2 & Layer 3 watchdog for openab-pty nightly-images.yml (issue #116)."""

from __future__ import annotations

import datetime as dt
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable

MAX_AUTO_RETRIES = 2  # run_attempt 1 -> 0 retries, 2 -> 1 retry, 3 -> 2 retries (exhausted)
CRON_BUFFER_MINUTES = (7, 30)  # 06:23 UTC cron + ~67m buffer -> backfill after 07:30 UTC
STALE_HOURS = 24.0
ISSUE_TITLE_PREFIX = "[nightly-alert]"
WATCHDOG_LABEL = "nightly-watchdog"


@dataclass
class AlertPayload:
    reason: str
    run_url: str
    failed_jobs: list[str]
    classification: str
    retries_attempted: int
    impact: str

    def alert_key(self) -> str:
        return f"{self.reason} | {self.run_url}"

    def format_markdown(self) -> str:
        jobs_str = ", ".join(self.failed_jobs) if self.failed_jobs else "none (missing run / stale tags)"
        return (
            f"### {ISSUE_TITLE_PREFIX} {self.reason}\n\n"
            f"- **Run:** {self.run_url}\n"
            f"- **Failed/cancelled job(s):** {jobs_str}\n"
            f"- **Classification:** `{self.classification}`\n"
            f"- **Automatic retries attempted:** `{self.retries_attempted}` (budget `{MAX_AUTO_RETRIES}`)\n"
            f"- **Impact:** {self.impact}\n"
            f"<!-- alert-key: {self.alert_key()} -->\n"
        )


def parse_iso(ts: str) -> dt.datetime:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    return dt.datetime.fromisoformat(ts).astimezone(dt.timezone.utc)


def classify_run(run: dict[str, Any], jobs: list[dict[str, Any]]) -> tuple[str, list[str]]:
    """Return (classification, bad_job_names). Never classifies genuine failure as infra cancel."""
    failed = [j["name"] for j in jobs if j.get("conclusion") == "failure"]
    cancelled = [j["name"] for j in jobs if j.get("conclusion") == "cancelled"]
    timed_out = [j["name"] for j in jobs if j.get("conclusion") == "timed_out"]
    if failed:
        return "genuine failure", failed + cancelled + timed_out
    if cancelled or run.get("conclusion") == "cancelled":
        return "infra cancel", cancelled or [run.get("name", "nightly images")]
    return f"other ({run.get('conclusion', 'unknown')})", timed_out or [run.get("name", "nightly images")]


def evaluate(
    *,
    now: dt.datetime,
    runs: list[dict[str, Any]],
    jobs_by_run: dict[int, list[dict[str, Any]]],
    ghcr_created: dt.datetime | None,
    ghcr_error: str | None = None,
) -> dict[str, Any]:
    """Pure decision engine returning actions: dispatch_missing, rerun_id, alert (AlertPayload|None), resolved."""
    non_pr_runs = [r for r in runs if r.get("event") in ("schedule", "workflow_dispatch")]
    today_str = now.date().isoformat()
    # Both scheduled runs and same-day workflow_dispatch backfills satisfy today's run (F2).
    has_today_run = any(
        r.get("created_at", "").startswith(today_str)
        for r in non_pr_runs
    )
    past_buffer = (now.hour, now.minute) >= CRON_BUFFER_MINUTES
    dispatch_missing = past_buffer and not has_today_run

    rerun_id: int | None = None
    alert: AlertPayload | None = None
    resolved = False

    latest = non_pr_runs[0] if non_pr_runs else None
    if latest and latest.get("status") == "completed":
        concl = latest.get("conclusion")
        if concl == "success":
            resolved = True
        else:
            run_id = int(latest["id"])
            jobs = jobs_by_run.get(run_id, [])
            classification, bad_jobs = classify_run(latest, jobs)
            attempt = int(latest.get("run_attempt") or 1)
            retries_attempted = max(0, attempt - 1)
            if classification == "infra cancel" and retries_attempted < MAX_AUTO_RETRIES:
                rerun_id = run_id
            else:
                reason = (
                    "nightly retry budget exhausted"
                    if classification == "infra cancel"
                    else f"nightly {classification}"
                )
                alert = AlertPayload(
                    reason=reason,
                    run_url=latest.get("html_url", "n/a"),
                    failed_jobs=bad_jobs,
                    classification=classification,
                    retries_attempted=retries_attempted,
                    impact="nightly-* tags did not publish; fleet may remain on an older nightly build.",
                )

    # Symptom-level backstop (F3): nightly-antigravity is the shared canary for the nightly-*
    # variant matrix (all variants publish from the same nightly-images.yml matrix run).
    if ghcr_created is not None:
        age_hours = (now - ghcr_created).total_seconds() / 3600.0
        if age_hours > STALE_HOURS:
            resolved = False
            if alert is None:
                alert = AlertPayload(
                    reason=f"nightly-antigravity GHCR canary tag stale ({age_hours:.1f}h > {STALE_HOURS:.0f}h)",
                    run_url=latest.get("html_url", "n/a") if latest else "n/a",
                    failed_jobs=[],
                    classification="stale >24h",
                    retries_attempted=max(0, int(latest.get("run_attempt") or 1) - 1) if latest else 0,
                    impact=f"nightly-antigravity canary tag frozen for {age_hours:.1f}h (last built {ghcr_created.isoformat()}); fleet may be on a stale build.",
                )
            else:
                alert.impact = (
                    f"nightly-antigravity canary tag frozen for {age_hours:.1f}h (last built {ghcr_created.isoformat()}); "
                    f"fleet may be on a stale build."
                )
    elif ghcr_error and alert is None:
        resolved = False
        alert = AlertPayload(
            reason="unable to verify GHCR nightly-antigravity canary tag freshness",
            run_url=latest.get("html_url", "n/a") if latest else "n/a",
            failed_jobs=[],
            classification="ghcr probe error",
            retries_attempted=0,
            impact=f"GHCR canary probe failed ({ghcr_error}); tag freshness unknown.",
        )

    return {
        "dispatch_missing": dispatch_missing,
        "rerun_id": rerun_id,
        "alert": alert,
        "resolved": resolved,
    }


class GitHubClient:
    def __init__(self, repo: str, token: str) -> None:
        self.repo = repo
        self.token = token

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        url = f"https://api.github.com{path}"
        data = json.dumps(body).encode() if body is not None else None
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read()
            return json.loads(raw) if raw else {}


def fetch_ghcr_created(image: str = "openabdev/openab-pty", tag: str = "nightly-antigravity") -> dt.datetime:
    with urllib.request.urlopen(
        f"https://ghcr.io/token?scope=repository:{image}:pull&service=ghcr.io", timeout=15
    ) as r:
        tok = json.loads(r.read())["token"]
    headers = {"Authorization": f"Bearer {tok}"}
    accept = (
        "application/vnd.oci.image.index.v1+json,"
        "application/vnd.docker.distribution.manifest.list.v2+json,"
        "application/vnd.oci.image.manifest.v1+json,"
        "application/vnd.docker.distribution.manifest.v2+json"
    )
    req = urllib.request.Request(
        f"https://ghcr.io/v2/{image}/manifests/{tag}",
        headers={**headers, "Accept": accept},
    )
    with urllib.request.urlopen(req, timeout=15) as r:
        m = json.loads(r.read())
    if "manifests" in m:
        child = m["manifests"][0]["digest"]
        req2 = urllib.request.Request(
            f"https://ghcr.io/v2/{image}/manifests/{child}",
            headers={**headers, "Accept": accept},
        )
        with urllib.request.urlopen(req2, timeout=15) as r2:
            m = json.loads(r2.read())
    cfg_digest = m["config"]["digest"]
    req3 = urllib.request.Request(f"https://ghcr.io/v2/{image}/blobs/{cfg_digest}", headers=headers)
    with urllib.request.urlopen(req3, timeout=15) as r3:
        cfg = json.loads(r3.read())
    return parse_iso(cfg["created"])


def post_discord(webhook_url: str, markdown: str) -> None:
    if not webhook_url:
        return
    payload = json.dumps({"content": markdown[:1900]}).encode()
    req = urllib.request.Request(
        webhook_url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "openab-pty-watchdog/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15):
        pass


def upsert_tracking_issue(gh: GitHubClient, alert: AlertPayload) -> bool:
    """Create or update the single open tracking issue; return True only on new incident or run/reason change."""
    body = alert.format_markdown()
    marker = f"<!-- alert-key: {alert.alert_key()} -->"
    label_q = urllib.parse.quote(WATCHDOG_LABEL)
    issues = gh.request("GET", f"/repos/{gh.repo}/issues?state=open&labels={label_q}&per_page=100")
    existing = next((i for i in issues if i.get("title", "").startswith(ISSUE_TITLE_PREFIX)), None)
    if existing:
        num = existing["number"]
        existing_body = existing.get("body") or ""
        changed = marker not in existing_body
        if changed:
            gh.request(
                "PATCH",
                f"/repos/{gh.repo}/issues/{num}",
                {"title": f"{ISSUE_TITLE_PREFIX} {alert.reason}", "body": body},
            )
        gh.request("POST", f"/repos/{gh.repo}/issues/{num}/comments", {"body": body})
        return changed
    gh.request(
        "POST",
        f"/repos/{gh.repo}/issues",
        {"title": f"{ISSUE_TITLE_PREFIX} {alert.reason}", "body": body, "labels": [WATCHDOG_LABEL]},
    )
    return True


def close_tracking_issue_if_open(gh: GitHubClient) -> None:
    label_q = urllib.parse.quote(WATCHDOG_LABEL)
    issues = gh.request("GET", f"/repos/{gh.repo}/issues?state=open&labels={label_q}&per_page=100")
    existing = next((i for i in issues if i.get("title", "").startswith(ISSUE_TITLE_PREFIX)), None)
    if existing:
        num = existing["number"]
        gh.request(
            "POST",
            f"/repos/{gh.repo}/issues/{num}/comments",
            {"body": "Resolved: latest nightly run succeeded and GHCR canary tag is fresh (<24h)."},
        )
        gh.request("PATCH", f"/repos/{gh.repo}/issues/{num}", {"state": "closed"})


def apply_decision(
    gh: GitHubClient,
    repo: str,
    webhook: str,
    res: dict[str, Any],
    notify: Callable[[str, str], None] = post_discord,
) -> None:
    if res["dispatch_missing"]:
        gh.request("POST", f"/repos/{repo}/actions/workflows/nightly-images.yml/dispatches", {"ref": "main"})
    if res["rerun_id"] is not None:
        gh.request("POST", f"/repos/{repo}/actions/runs/{res['rerun_id']}/rerun-failed-jobs")
    if res["alert"] is not None:
        if upsert_tracking_issue(gh, res["alert"]):
            notify(webhook, res["alert"].format_markdown())
    elif res["resolved"]:
        close_tracking_issue_if_open(gh)


def main() -> int:
    repo = os.environ["GITHUB_REPOSITORY"]
    token = os.environ["GITHUB_TOKEN"]
    webhook = os.environ.get("DISCORD_WEBHOOK", "")
    gh = GitHubClient(repo, token)

    runs_data = gh.request("GET", f"/repos/{repo}/actions/workflows/nightly-images.yml/runs?per_page=10")
    runs = runs_data.get("workflow_runs", [])
    non_pr = [r for r in runs if r.get("event") in ("schedule", "workflow_dispatch")]
    jobs_by_run: dict[int, list[dict[str, Any]]] = {}
    if non_pr and non_pr[0].get("status") == "completed" and non_pr[0].get("conclusion") != "success":
        rid = int(non_pr[0]["id"])
        jobs_by_run[rid] = gh.request("GET", f"/repos/{repo}/actions/runs/{rid}/jobs?per_page=100").get("jobs", [])

    ghcr_created = None
    ghcr_error = None
    try:
        ghcr_created = fetch_ghcr_created()
    except Exception as exc:  # noqa: BLE001
        ghcr_error = str(exc)

    res = evaluate(
        now=dt.datetime.now(dt.timezone.utc),
        runs=runs,
        jobs_by_run=jobs_by_run,
        ghcr_created=ghcr_created,
        ghcr_error=ghcr_error,
    )
    print(f"watchdog decision: dispatch_missing={res['dispatch_missing']} rerun_id={res['rerun_id']} alert={res['alert'] is not None} resolved={res['resolved']}")
    apply_decision(gh, repo, webhook, res)
    return 0


if __name__ == "__main__":
    sys.exit(main())
