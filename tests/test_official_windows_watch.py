#!/usr/bin/env python3
"""Offline unit tests for Phase 4 weekly official Windows build watcher."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import watch_official_windows_builds as watch  # noqa: E402


class OfficialWindowsWatchTests(unittest.TestCase):
    def test_windows_binary_asset_filtering(self):
        self.assertTrue(watch.is_windows_binary_asset("timescaledb-postgresql-18-windows-amd64.zip"))
        self.assertTrue(watch.is_windows_binary_asset("hypopg-1.4.1-pg16-x64.zip"))
        self.assertTrue(watch.is_windows_binary_asset("pg_trickle-0.108.3-pg18-windows-amd64.zip"))
        self.assertTrue(watch.is_windows_binary_asset("oracle_fdw-2.9.0-pg18-win64.zip"))

        # Reject non-Windows, source, checksums, and detached signatures
        self.assertFalse(watch.is_windows_binary_asset("timescaledb-2.32.3-linux-amd64.zip"))
        self.assertFalse(watch.is_windows_binary_asset("timescaledb-2.32.3-darwin-arm64.zip"))
        self.assertFalse(watch.is_windows_binary_asset("hypopg-1.4.1.tar.gz"))
        self.assertFalse(watch.is_windows_binary_asset("pgroonga-4.1.1-postgresql-18-x64.zip.asc"))
        self.assertFalse(watch.is_windows_binary_asset("timescaledb-windows-amd64.zip.sha256"))
        self.assertFalse(watch.is_windows_binary_asset("pg_show_plans-src-win64.zip"))

    def test_extract_pg_majors(self):
        self.assertEqual(watch.extract_pg_majors_from_asset("timescaledb-postgresql-18-windows-amd64.zip"), ["18"])
        self.assertEqual(watch.extract_pg_majors_from_asset("hypopg-1.4.1-pg16-x64.zip"), ["16"])
        self.assertEqual(watch.extract_pg_majors_from_asset("oracle_fdw-2.9.0-pg15-win64.zip"), ["15"])
        self.assertEqual(watch.extract_pg_majors_from_asset("generic-windows-x64.zip"), [])

    def test_parse_cybertec_directory_handles_v_and_rel_tags_and_skips_snapshots(self):
        html = """
        <a href="pg_show_plans-18-public-v2.1.8-1.zip">pg_show_plans</a>
        <a href="pg_permissions-18-public-REL_1_4_1-1.zip">pg_permissions</a>
        <a href="pg_squeeze-18-public-REL1_9_1-1.zip">pg_squeeze</a>
        <a href="pg_failover_slots-18-public-v1.2.1-1-g7c04231-v1.2.1.zip">snapshot</a>
        """
        parsed = watch.parse_cybertec_directory(html, "18")
        self.assertIn("pg_show_plans", parsed)
        self.assertEqual(parsed["pg_show_plans"][0]["version"], "2.1.8")
        self.assertIn("pg_permissions", parsed)
        self.assertEqual(parsed["pg_permissions"][0]["version"], "1.4.1")
        self.assertIn("pg_squeeze", parsed)
        self.assertEqual(parsed["pg_squeeze"][0]["version"], "1.9.1")
        self.assertNotIn("pg_failover_slots", parsed)

    def test_parse_osgeo_directory(self):
        html = '<a href="postgis-bundle-pg18-3.7.0x64.zip">bundle</a>'
        rows = watch.parse_osgeo_directory(html, "18")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["version"], "3.7.0")
        self.assertEqual(rows[0]["pgMajor"], "18")

    def test_evaluate_changes_only_triggers_on_new_or_expanded_pg(self):
        baseline = {
            "schemaVersion": watch.SCHEMA_BASELINE,
            "knownOfficial": {
                "pg_show_plans": {
                    "upstreamRepository": "cybertec-postgresql/pg_show_plans",
                    "pgMajors": ["15", "16", "17", "18"],
                },
                "timescaledb": {
                    "upstreamRepository": "timescale/timescaledb",
                    "pgMajors": ["16", "17", "18"],
                },
            },
        }
        direct_get = {
            "pg_show_plans": {"pgMajors": ["15", "16", "17", "18"], "versions": ["2.1.8"]},
        }

        # Case 1: Unchanged -> no actionable findings
        observed_same = {
            "pg_show_plans": {
                "extension": "pg_show_plans",
                "upstreamRepository": "cybertec-postgresql/pg_show_plans",
                "selfBuiltVersion": "2.1.8",
                "selfBuiltPgMajors": ["15", "16", "17", "18", "19"],
                "officialPgMajors": ["15", "16", "17", "18"],
                "sources": [{"sourceKind": "official-directory:cybertec", "releaseTag": "2.1.8", "pgMajors": ["15", "16", "17", "18"]}],
            },
            "timescaledb": {
                "extension": "timescaledb",
                "upstreamRepository": "timescale/timescaledb",
                "selfBuiltVersion": "2.32.2",
                "selfBuiltPgMajors": ["16", "17", "18"],
                "officialPgMajors": ["16", "17", "18"],
                "sources": [{"sourceKind": "github-releases", "releaseTag": "2.32.3", "pgMajors": ["16", "17", "18"]}],
            },
        }
        report_same = watch.evaluate_changes(observed_same, baseline, direct_get)
        self.assertFalse(report_same["hasActionableChanges"])
        self.assertEqual(report_same["actionableCount"], 0)
        self.assertEqual(report_same["unchangedKnownCount"], 2)
        self.assertTrue(report_same["readOnly"])
        self.assertFalse(report_same["autoPrAuthorized"])
        self.assertFalse(report_same["autoSwitchAuthorized"])

        # Case 2: PG19 added to pg_show_plans + brand-new official build for wal2json
        observed_expanded = dict(observed_same)
        observed_expanded["pg_show_plans"] = {
            **observed_same["pg_show_plans"],
            "officialPgMajors": ["15", "16", "17", "18", "19"],
            "sources": [{"sourceKind": "official-directory:cybertec", "releaseTag": "2.1.9", "pgMajors": ["15", "16", "17", "18", "19"]}],
        }
        observed_expanded["wal2json"] = {
            "extension": "wal2json",
            "upstreamRepository": "eulerto/wal2json",
            "selfBuiltVersion": "2.6",
            "selfBuiltPgMajors": ["15", "16", "17", "18", "19"],
            "officialPgMajors": ["17", "18"],
            "sources": [{"sourceKind": "github-releases", "releaseTag": "wal2json_2_7", "pgMajors": ["17", "18"]}],
        }
        report_exp = watch.evaluate_changes(observed_expanded, baseline, direct_get)
        self.assertTrue(report_exp["hasActionableChanges"])
        self.assertEqual(report_exp["actionableCount"], 2)
        by_ext = {f["extension"]: f for f in report_exp["findings"]}
        self.assertEqual(by_ext["pg_show_plans"]["changeType"], "PG_COVERAGE_EXPANDED")
        self.assertEqual(by_ext["pg_show_plans"]["newPgMajors"], ["19"])
        self.assertEqual(by_ext["wal2json"]["changeType"], "NEW_OFFICIAL_BUILD")
        self.assertEqual(by_ext["wal2json"]["newPgMajors"], ["17", "18"])

    def test_baseline_and_runbook_and_workflow_invariants(self):
        baseline_path = ROOT / "external" / "official-windows-watch-baseline.json"
        self.assertTrue(baseline_path.is_file())
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        self.assertEqual(baseline["schemaVersion"], watch.SCHEMA_BASELINE)
        self.assertTrue(baseline["readOnly"])
        self.assertIn("pg_show_plans", baseline["knownOfficial"])
        self.assertEqual(baseline["knownOfficial"]["pg_show_plans"]["pgMajors"], ["15", "16", "17", "18"])

        runbook_path = ROOT / watch.RUNBOOK_PATH
        self.assertTrue(runbook_path.is_file())
        runbook = runbook_path.read_text(encoding="utf-8")
        for required in ("pg_show_plans", "SHA-256", "コミュニティビルド", "逆移行", "9b40d733da7b308d8e8a4cd7b6ee236b924962699967504b1cd524125cc4ac1a"):
            self.assertIn(required, runbook)

        wf_path = ROOT / ".github" / "workflows" / "official-windows-watch.yml"
        self.assertTrue(wf_path.is_file())
        wf = wf_path.read_text(encoding="utf-8")
        self.assertIn("schedule:", wf)
        self.assertIn("workflow_dispatch:", wf)
        self.assertIn("contents: read", wf)
        self.assertNotIn("contents: write", wf)
        self.assertNotIn("pull-requests: write", wf)
        self.assertNotIn("id-token: write", wf)
        self.assertNotIn("gh pr create", wf)
        self.assertNotIn("git push", wf)


if __name__ == "__main__":
    unittest.main()
