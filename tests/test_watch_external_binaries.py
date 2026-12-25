#!/usr/bin/env python3
"""Offline unit tests for scheduled external binary watch (new releases & SHA drift)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import external_new_stable_watch as stable_watch  # noqa: E402
import watch_external_binaries as ext_watch  # noqa: E402


class ExternalBinaryWatchTests(unittest.TestCase):
    def test_tag_key_supports_pgbouncer_and_psqlodbc_and_rejects_mimalloc(self):
        self.assertEqual((1, 26, 2, 0), stable_watch.tag_key("pgbouncer_1_26_2"))
        self.assertEqual((18, 0, 10, 0), stable_watch.tag_key("REL-18_00_0010"))
        self.assertEqual((0, 110, 0, 0), stable_watch.tag_key("v0.110.0"))
        self.assertIsNone(stable_watch.tag_key("REL-18_00_0010-mimalloc"))
        self.assertIsNone(stable_watch.tag_key("pgbouncer_1_27_0_rc1"))

    def test_real_catalog_tier_splitting(self):
        all_recs = ext_watch.load_pinned_external_records(ROOT, tier="all")
        daily_recs = ext_watch.load_pinned_external_records(ROOT, tier="daily")
        weekly_recs = ext_watch.load_pinned_external_records(ROOT, tier="weekly")

        self.assertEqual(len(all_recs), len(daily_recs) + len(weekly_recs))
        self.assertEqual({r["item"] for r in daily_recs}, {"pg_trickle", "psqlodbc"})
        self.assertTrue({"oracle_fdw", "pg_crash", "postgis", "pg_show_plans", "pg_jis", "pgbouncer"}.issubset({r["item"] for r in weekly_recs}))
        self.assertEqual(len(all_recs), 26)

    def test_github_new_stable_and_same_version_drift_and_missing(self):
        pinned = [
            {
                "ledger": "direct-get",
                "item": "pg_trickle",
                "tier": "daily",
                "providerKind": "github-releases",
                "pgMajor": "18",
                "upstreamVersion": "0.108.3",
                "assetName": "pg_trickle-0.108.3-pg18-windows-amd64.zip",
                "originalBytes": 7029107,
                "originalSha256": "a" * 64,
                "originalProviderUrl": "https://github.com/trickle-labs/pg-trickle/releases/download/v0.108.3/pg_trickle-0.108.3-pg18-windows-amd64.zip",
                "releaseTag": "v0.108.3",
                "sourceRepo": "trickle-labs/pg-trickle",
                "releaseId": 404988260,
                "assetId": 616203967,
            }
        ]
        old_rel = {
            "id": 404988260,
            "tag_name": "v0.108.3",
            "draft": False,
            "prerelease": False,
            "published_at": "2026-10-06T00:00:00Z",
            "assets": [
                {
                    "id": 616203967,
                    "name": "pg_trickle-0.108.3-pg18-windows-amd64.zip",
                    "size": 7029107,
                    "digest": "sha256:" + "a" * 64,
                    "state": "uploaded",
                }
            ],
        }
        new_rel = {
            "id": 491982525,
            "tag_name": "v0.110.0",
            "draft": False,
            "prerelease": False,
            "published_at": "2026-12-21T23:02:40Z",
            "assets": [
                {
                    "id": 918343389,
                    "name": "pg_trickle-0.110.0-pg18-windows-amd64.zip",
                    "size": 5722808,
                    "digest": "sha256:" + "b" * 64,
                    "state": "uploaded",
                }
            ],
        }

        # Case 1: New stable release detected, no drift on pinned
        findings = ext_watch.evaluate_github_item(
            "pg_trickle", pinned, [new_rel, old_rel], {"v0.108.3": old_rel}
        )
        self.assertEqual([f["changeType"] for f in findings], ["NEW_STABLE_RELEASE"])
        self.assertEqual(findings[0]["detectedVersion"], "0.110.0")

        # Case 2: Same-version SHA drift on pinned release
        drifted_rel = json.loads(json.dumps(old_rel))
        drifted_rel["assets"][0]["digest"] = "sha256:" + "f" * 64
        drifted_rel["assets"][0]["size"] = 7029108
        findings_drift = ext_watch.evaluate_github_item(
            "pg_trickle", pinned, [drifted_rel], {"v0.108.3": drifted_rel}
        )
        self.assertEqual([f["changeType"] for f in findings_drift], ["SAME_VERSION_SHA_DRIFT"])
        self.assertEqual(findings_drift[0]["severity"], "critical")

        # Case 3: Pinned release disappeared
        findings_missing = ext_watch.evaluate_github_item(
            "pg_trickle", pinned, [], {"v0.108.3": None}
        )
        self.assertEqual([f["changeType"] for f in findings_missing], ["PINNED_ASSET_MISSING"])

    def test_psqlodbc_ignores_mimalloc_and_detects_standard_release(self):
        pinned = [
            {
                "ledger": "standalone-get",
                "item": "psqlodbc",
                "tier": "daily",
                "providerKind": "github-releases",
                "pgMajor": None,
                "upstreamVersion": "18.00.0006",
                "assetName": "psqlodbc_x64.msi",
                "originalBytes": 4587520,
                "originalSha256": "1" * 64,
                "originalProviderUrl": "https://github.com/postgresql-interfaces/psqlodbc/releases/download/REL-18_00_0006/psqlodbc_x64.msi",
                "releaseTag": "REL-18_00_0006",
                "sourceRepo": "postgresql-interfaces/psqlodbc",
                "releaseId": 0,
                "assetId": 0,
            }
        ]
        old_rel = {
            "id": 1,
            "tag_name": "REL-18_00_0006",
            "draft": False,
            "prerelease": False,
            "published_at": "2026-11-02T00:00:00Z",
            "assets": [{"id": 10, "name": "psqlodbc_x64.msi", "size": 4587520, "digest": "sha256:" + "1" * 64, "state": "uploaded"}],
        }
        mimalloc_rel = {
            "id": 2,
            "tag_name": "REL-18_00_0010-mimalloc",
            "draft": False,
            "prerelease": False,
            "published_at": "2026-12-24T10:52:58Z",
            "assets": [{"id": 20, "name": "psqlodbc_x64.msi", "size": 5033984, "state": "uploaded"}],
        }
        # Only mimalloc newer -> must NOT alert
        none_findings = ext_watch.evaluate_github_item(
            "psqlodbc", pinned, [mimalloc_rel, old_rel], {"REL-18_00_0006": old_rel}
        )
        self.assertEqual(none_findings, [])

        # Standard REL-18_00_0010 present -> MUST alert
        std_rel = {
            "id": 3,
            "tag_name": "REL-18_00_0010",
            "draft": False,
            "prerelease": False,
            "published_at": "2026-12-24T10:53:35Z",
            "assets": [
                {"id": 30, "name": "psqlodbc_x64.msi", "size": 4718592, "state": "uploaded"},
                {"id": 31, "name": "psqlodbc_x86.msi", "size": 4177920, "state": "uploaded"},
            ],
        }
        std_findings = ext_watch.evaluate_github_item(
            "psqlodbc", pinned, [std_rel, mimalloc_rel, old_rel], {"REL-18_00_0006": old_rel}
        )
        self.assertEqual([f["changeType"] for f in std_findings], ["NEW_STABLE_RELEASE"])
        self.assertEqual(std_findings[0]["detectedVersion"], "18.00.0010")

    def test_osgeo_postgis_detects_new_bundle_and_same_version_drift(self):
        pinned = [
            {
                "ledger": "direct-get",
                "item": "postgis",
                "tier": "weekly",
                "providerKind": "osgeo",
                "pgMajor": "18",
                "upstreamVersion": "3.7.0",
                "assetName": "postgis-bundle-pg18-3.7.0x64.zip",
                "originalBytes": 83605951,
                "originalSha256": "c" * 64,
                "originalProviderUrl": "https://download-cache.osgeo.org/postgis/windows/pg18/postgis-bundle-pg18-3.7.0x64.zip",
                "releaseTag": "3.7.0",
                "sourceRepo": "postgis/postgis",
                "releaseId": 0,
                "assetId": 0,
            }
        ]
        # Same version, same bytes/sha -> clean
        html_same = '<a href="postgis-bundle-pg18-3.7.0x64.zip">3.7.0</a>'
        clean = ext_watch.evaluate_osgeo_postgis(
            pinned,
            {"18": html_same},
            http_prober=lambda url, verify_bytes=False: {"exists": True, "status": 200, "bytes": 83605951, "sha256": "c" * 64},
            verify_bytes=True,
        )
        self.assertEqual(clean, [])

        # In-place re-roll (same version 3.7.0, different SHA/bytes) + 3.7.1 published
        html_new = '<a href="postgis-bundle-pg18-3.7.1x64.zip">3.7.1</a>'
        both = ext_watch.evaluate_osgeo_postgis(
            pinned,
            {"18": html_new},
            http_prober=lambda url, verify_bytes=False: {"exists": True, "status": 200, "bytes": 83605999, "sha256": "d" * 64},
            verify_bytes=True,
        )
        self.assertEqual({f["changeType"] for f in both}, {"SAME_VERSION_SHA_DRIFT", "NEW_STABLE_RELEASE"})

    def test_cybertec_detects_drift_and_pg_expansion(self):
        pinned = [
            {
                "ledger": "direct-get",
                "item": "pg_show_plans",
                "tier": "weekly",
                "providerKind": "cybertec",
                "pgMajor": "18",
                "upstreamVersion": "2.1.8",
                "assetName": "pg_show_plans-18-public-v2.1.8-1.zip",
                "originalBytes": 41267,
                "originalSha256": "e" * 64,
                "originalProviderUrl": "https://repository.cybertec.at/windows/public/18/extension/pg_show_plans-18-public-v2.1.8-1.zip",
                "releaseTag": "cybertec-v2.1.8-1",
                "sourceRepo": "cybertec-postgresql/pg_show_plans",
                "releaseId": 0,
                "assetId": 0,
            }
        ]
        html = {
            "18": '<a href="pg_show_plans-18-public-v2.1.8-1.zip">pg18</a>',
            "19": '<a href="pg_show_plans-19-public-v2.1.8-1.zip">pg19</a>',
        }
        findings = ext_watch.evaluate_cybertec_item(
            "pg_show_plans",
            pinned,
            html,
            http_prober=lambda url, verify_bytes=False: {"exists": True, "status": 200, "bytes": 41267, "sha256": "e" * 64},
            verify_bytes=True,
        )
        self.assertEqual([f["changeType"] for f in findings], ["PG_COVERAGE_EXPANDED"])
        self.assertEqual(findings[0]["newPgMajors"], ["19"])

    def test_report_guardrails_and_workflow_invariants(self):
        report = ext_watch.build_report(
            tier="daily",
            records=[{"item": "pg_trickle"}],
            findings=[],
            errors=[],
            scanned_at="2026-12-25T00:00:00Z",
            verify_bytes=False,
        )
        self.assertTrue(report["readOnly"])
        self.assertFalse(report["downloadAuthorized"])
        self.assertFalse(report["publicationAuthorized"])
        self.assertFalse(report["autoPrAuthorized"])
        self.assertFalse(report["autoSwitchAuthorized"])
        self.assertFalse(report["hasActionableChanges"])
        self.assertFalse(report["hasCriticalDrift"])

        wf_path = ROOT / ".github" / "workflows" / "external-binary-watch.yml"
        self.assertTrue(wf_path.is_file())
        wf = wf_path.read_text(encoding="utf-8")
        self.assertIn('cron: "20 3 * * *"', wf)
        self.assertIn('cron: "30 2 * * 1"', wf)
        self.assertIn("contents: read", wf)
        self.assertIn("issues: write", wf)
        self.assertNotIn("contents: write", wf)
        self.assertNotIn("pull-requests: write", wf)
        self.assertNotIn("id-token: write", wf)
        self.assertNotIn("gh pr create", wf)
        self.assertNotIn("git push", wf)

        design_doc = ROOT / ext_watch.DESIGN_DOC_PATH
        self.assertTrue(design_doc.is_file())


if __name__ == "__main__":
    unittest.main()
