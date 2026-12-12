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


if __name__ == "__main__":
    unittest.main()
