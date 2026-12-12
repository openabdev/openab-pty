#!/usr/bin/env python3
"""Unit tests covering issue #116 Layer 2 & Layer 3 watchdog acceptance cases."""

import datetime as dt
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent))
import nightly_watchdog as nw  # noqa: E402

NOW = dt.datetime(2026, 12, 11, 10, 0, tzinfo=dt.timezone.utc)
FRESH = NOW - dt.timedelta(hours=2)
STALE = NOW - dt.timedelta(hours=26)


class WatchdogTests(unittest.TestCase):
    def test_cancelled_run_within_budget_reruns_without_alert(self) -> None:
        runs = [{"id": 101, "event": "schedule", "status": "completed", "conclusion": "failure", "run_attempt": 1, "created_at": "2026-12-11T06:23:00Z", "html_url": "https://example/101"}]
        jobs = {101: [{"name": "ci / runtime (macos-15)", "conclusion": "cancelled"}]}
        res = nw.evaluate(now=NOW, runs=runs, jobs_by_run=jobs, ghcr_created=FRESH)
        self.assertFalse(res["dispatch_missing"])
        self.assertEqual(res["rerun_id"], 101)
        self.assertIsNone(res["alert"])

    def test_cancelled_run_exhausted_budget_alerts(self) -> None:
        runs = [{"id": 102, "event": "schedule", "status": "completed", "conclusion": "failure", "run_attempt": 3, "created_at": "2026-12-11T06:23:00Z", "html_url": "https://example/102"}]
        jobs = {102: [{"name": "ci / runtime (macos-15)", "conclusion": "cancelled"}]}
        res = nw.evaluate(now=NOW, runs=runs, jobs_by_run=jobs, ghcr_created=STALE)
        self.assertIsNone(res["rerun_id"])
        self.assertIsNotNone(res["alert"])
        self.assertEqual(res["alert"].classification, "infra cancel")
        self.assertEqual(res["alert"].retries_attempted, 2)
        self.assertIn("26.0h", res["alert"].impact)

    def test_genuine_failure_never_reruns_and_alerts(self) -> None:
        runs = [{"id": 103, "event": "schedule", "status": "completed", "conclusion": "failure", "run_attempt": 1, "created_at": "2026-12-11T06:23:00Z", "html_url": "https://example/103"}]
        jobs = {103: [{"name": "ci / runtime (ubuntu-24.04)", "conclusion": "failure"}]}
        res = nw.evaluate(now=NOW, runs=runs, jobs_by_run=jobs, ghcr_created=FRESH)
        self.assertIsNone(res["rerun_id"])
        self.assertIsNotNone(res["alert"])
        self.assertEqual(res["alert"].classification, "genuine failure")
        self.assertEqual(res["alert"].failed_jobs, ["ci / runtime (ubuntu-24.04)"])

    def test_missing_scheduled_run_is_dispatched(self) -> None:
        runs = [{"id": 99, "event": "schedule", "status": "completed", "conclusion": "success", "run_attempt": 1, "created_at": "2026-12-10T06:23:00Z", "html_url": "https://example/99"}]
        res = nw.evaluate(now=NOW, runs=runs, jobs_by_run={}, ghcr_created=FRESH)
        self.assertTrue(res["dispatch_missing"])
        self.assertIsNone(res["alert"])

    def test_stale_ghcr_triggers_symptom_alert_even_when_run_succeeded(self) -> None:
        runs = [{"id": 104, "event": "schedule", "status": "completed", "conclusion": "success", "run_attempt": 1, "created_at": "2026-12-11T06:23:00Z", "html_url": "https://example/104"}]
        res = nw.evaluate(now=NOW, runs=runs, jobs_by_run={}, ghcr_created=STALE)
        self.assertIsNotNone(res["alert"])
        self.assertEqual(res["alert"].classification, "stale >24h")
        self.assertFalse(res["resolved"])

    def test_discord_alert_deduped_across_consecutive_ticks_f1(self) -> None:
        class FakeGH:
            def __init__(self) -> None:
                self.repo = "openabdev/openab-pty"
                self.issues: list[dict] = []
                self.comments: list[tuple[int, str]] = []
                self.queries: list[str] = []

            def request(self, method: str, path: str, body: dict | None = None):
                if method == "GET" and "/issues?" in path:
                    self.queries.append(path)
                    return [i for i in self.issues if i["state"] == "open"]
                if method == "POST" and path.endswith("/issues"):
                    num = len(self.issues) + 1
                    self.issues.append({
                        "number": num,
                        "state": "open",
                        "title": body["title"],
                        "body": body["body"],
                        "labels": body.get("labels", []),
                    })
                    return {"number": num}
                if method == "PATCH" and "/issues/" in path:
                    num = int(path.rsplit("/", 1)[-1])
                    for i in self.issues:
                        if i["number"] == num:
                            i.update(body or {})
                    return {}
                if method == "POST" and path.endswith("/comments"):
                    num = int(path.rsplit("/", 2)[-2])
                    self.comments.append((num, body["body"]))
                    return {}
                raise AssertionError(f"unexpected {method} {path}")

        gh = FakeGH()
        discord_posts: list[str] = []
        runs = [{"id": 103, "event": "schedule", "status": "completed", "conclusion": "failure", "run_attempt": 1, "created_at": "2026-12-11T06:23:00Z", "html_url": "https://example/103"}]
        jobs = {103: [{"name": "ci / runtime (ubuntu-24.04)", "conclusion": "failure"}]}
        res = nw.evaluate(now=NOW, runs=runs, jobs_by_run=jobs, ghcr_created=FRESH)

        # Tick 1: opens tracking issue with label and sends 1 Discord alert.
        nw.apply_decision(gh, gh.repo, "https://discord.invalid/hook", res, notify=lambda _u, m: discord_posts.append(m))
        self.assertEqual(len(gh.issues), 1)
        self.assertEqual(gh.issues[0]["labels"], [nw.WATCHDOG_LABEL])
        self.assertIn(f"labels={nw.WATCHDOG_LABEL}&per_page=100", gh.queries[0])
        self.assertEqual(len(discord_posts), 1)

        # Tick 2: same incident -> comments on tracking issue, no duplicate Discord post.
        nw.apply_decision(gh, gh.repo, "https://discord.invalid/hook", res, notify=lambda _u, m: discord_posts.append(m))
        self.assertEqual(len(gh.issues), 1)
        self.assertEqual(len(gh.comments), 1)
        self.assertEqual(len(discord_posts), 1)

        # Tick 3: new failed run -> updates tracking issue and fires Discord alert on transition.
        runs2 = [{"id": 105, "event": "schedule", "status": "completed", "conclusion": "failure", "run_attempt": 1, "created_at": "2026-12-11T08:00:00Z", "html_url": "https://example/105"}]
        jobs2 = {105: [{"name": "ci / runtime (ubuntu-24.04)", "conclusion": "failure"}]}
        res2 = nw.evaluate(now=NOW, runs=runs2, jobs_by_run=jobs2, ghcr_created=FRESH)
        nw.apply_decision(gh, gh.repo, "https://discord.invalid/hook", res2, notify=lambda _u, m: discord_posts.append(m))
        self.assertEqual(len(discord_posts), 2)

    def test_backfill_workflow_dispatch_counts_as_today_run_f2(self) -> None:
        runs = [
            {"id": 201, "event": "workflow_dispatch", "status": "in_progress", "conclusion": None, "run_attempt": 1, "created_at": "2026-12-11T09:15:00Z", "html_url": "https://example/201"},
            {"id": 99, "event": "schedule", "status": "completed", "conclusion": "success", "run_attempt": 1, "created_at": "2026-12-10T06:23:00Z", "html_url": "https://example/99"},
        ]
        res = nw.evaluate(now=NOW, runs=runs, jobs_by_run={}, ghcr_created=FRESH)
        self.assertFalse(res["dispatch_missing"])

    def test_stale_only_alert_deduped_across_growing_ages_f5(self) -> None:
        class FakeGH:
            def __init__(self) -> None:
                self.repo = "openabdev/openab-pty"
                self.issues: list[dict] = []
                self.comments: list[tuple[int, str]] = []

            def request(self, method: str, path: str, body: dict | None = None):
                if method == "GET" and "/issues?" in path:
                    return [i for i in self.issues if i["state"] == "open"]
                if method == "POST" and path.endswith("/issues"):
                    num = len(self.issues) + 1
                    self.issues.append({
                        "number": num,
                        "state": "open",
                        "title": body["title"],
                        "body": body["body"],
                        "labels": body.get("labels", []),
                    })
                    return {"number": num}
                if method == "PATCH" and "/issues/" in path:
                    num = int(path.rsplit("/", 1)[-1])
                    for i in self.issues:
                        if i["number"] == num:
                            i.update(body or {})
                    return {}
                if method == "POST" and path.endswith("/comments"):
                    num = int(path.rsplit("/", 2)[-2])
                    self.comments.append((num, body["body"]))
                    return {}
                raise AssertionError(f"unexpected {method} {path}")

        gh = FakeGH()
        discord_posts: list[str] = []
        frozen = NOW - dt.timedelta(hours=26)
        runs = [{"id": 104, "event": "schedule", "status": "completed", "conclusion": "success", "run_attempt": 1, "created_at": "2026-12-11T06:23:00Z", "html_url": "https://example/104"}]

        for offset_h in (0, 6, 12):  # ages 26h, 32h, 38h over the same frozen ghcr_created
            tick_now = NOW + dt.timedelta(hours=offset_h)
            res = nw.evaluate(now=tick_now, runs=runs, jobs_by_run={}, ghcr_created=frozen)
            self.assertIsNotNone(res["alert"])
            nw.apply_decision(gh, gh.repo, "https://discord.invalid/hook", res, notify=lambda _u, m: discord_posts.append(m))

        self.assertEqual(len(gh.issues), 1)
        self.assertEqual(len(gh.comments), 2)
        self.assertEqual(len(discord_posts), 1)


if __name__ == "__main__":
    unittest.main()
