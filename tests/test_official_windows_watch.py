#!/usr/bin/env python3
"""Offline unit tests for Phase 4 weekly official Windows build watcher."""

from __future__ import annotations

import io
import json
import sys
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import watch_official_windows_builds as watch  # noqa: E402


def _make_zip_bytes(entries: list[str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in entries:
            zf.writestr(name, b"stub")
    return buf.getvalue()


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

    def test_zip_content_inspection_rejects_linux_deb_and_accepts_windows_dll(self):
        # Parse Central Directory from real in-memory ZIP bytes
        deb_zip = _make_zip_bytes(["pg-textsearch-postgresql-17_1.6.1-1_amd64.deb"])
        deb_names, needed = watch.parse_zip_central_directory_names(deb_zip)
        self.assertIsNone(needed)
        self.assertEqual(deb_names, ["pg-textsearch-postgresql-17_1.6.1-1_amd64.deb"])
        self.assertFalse(watch.is_windows_zip_contents(deb_names))

        win_zip = _make_zip_bytes(["lib/hypopg.dll", "share/extension/hypopg.control"])
        win_names, needed = watch.parse_zip_central_directory_names(win_zip)
        self.assertIsNone(needed)
        self.assertEqual(win_names, ["lib/hypopg.dll", "share/extension/hypopg.control"])
        self.assertTrue(watch.is_windows_zip_contents(win_names))

        # pg_textsearch: amd64.zip containing only Linux .deb must NOT be reported as Windows
        pg_textsearch_releases = [
            {
                "tag_name": "v1.6.1",
                "html_url": "https://github.com/timescale/pg_textsearch/releases/tag/v1.6.1",
                "published_at": "2026-12-05T01:10:24Z",
                "assets": [
                    {
                        "name": "pg-textsearch-v1.6.1-pg17-amd64.zip",
                        "size": 1108921,
                        "browser_download_url": "https://example.invalid/pg-textsearch-pg17.zip",
                    },
                    {
                        "name": "pg-textsearch-v1.6.1-pg18-amd64.zip",
                        "size": 1120041,
                        "browser_download_url": "https://example.invalid/pg-textsearch-pg18.zip",
                    },
                ],
            }
        ]
        self.assertIsNone(
            watch.inspect_github_releases(
                "timescale/pg_textsearch",
                pg_textsearch_releases,
                zip_inspector=lambda url, size: ["pg-textsearch-postgresql-17_1.6.1-1_amd64.deb"],
            )
        )

        # Ambiguous amd64.zip where inspection fails (returns None) is also rejected
        self.assertIsNone(
            watch.inspect_github_releases(
                "timescale/pg_textsearch",
                pg_textsearch_releases,
                zip_inspector=lambda url, size: None,
            )
        )

        # hypopg: x64.zip containing lib/hypopg.dll IS accepted
        hypopg_releases = [
            {
                "tag_name": "1.4.1",
                "html_url": "https://github.com/HypoPG/hypopg/releases/tag/1.4.1",
                "published_at": "2024-03-01T00:00:00Z",
                "assets": [
                    {
                        "name": "hypopg-1.4.1-pg16-x64.zip",
                        "size": 22997,
                        "browser_download_url": "https://example.invalid/hypopg-1.4.1-pg16-x64.zip",
                    }
                ],
            }
        ]
        obs = watch.inspect_github_releases(
            "HypoPG/hypopg",
            hypopg_releases,
            zip_inspector=lambda url, size: ["lib/hypopg.dll", "share/extension/hypopg.control"],
        )
        self.assertIsNotNone(obs)
        self.assertEqual(obs["releaseTag"], "1.4.1")
        self.assertEqual(obs["pgMajors"], ["16"])

    def test_select_latest_self_built_release_and_hypopg_current_version(self):
        # Verify real catalog packages/hypopg.json selects latestReleaseId (1.4.6, PG 15-19),
        # not releases[0] (1.4.4, PG 15 only).
        extensions = {e["extension"]: e for e in watch.load_self_built_extensions(ROOT)}
        self.assertIn("hypopg", extensions)
        self.assertEqual(extensions["hypopg"]["selfBuiltVersion"], "1.4.6")
        self.assertEqual(extensions["hypopg"]["selfBuiltPgMajors"], ["15", "16", "17", "18", "19"])

        # Verify fallback when latestReleaseId is absent
        synthetic = {
            "releases": [
                {"releaseId": 1, "publishedAt": "2026-01-01T00:00:00Z", "packages": [{"pgMajor": "15", "version": "1.0.0"}]},
                {"releaseId": 2, "publishedAt": "2026-06-01T00:00:00Z", "packages": [{"pgMajor": "15", "version": "1.2.0"}, {"pgMajor": "16", "version": "1.2.0"}]},
            ]
        }
        chosen = watch.select_latest_self_built_release(synthetic)
        self.assertEqual(chosen["releaseId"], 2)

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

    def test_evaluate_changes_detects_version_catchup_and_preserves_timescaledb_hold(self):
        baseline = {
            "schemaVersion": watch.SCHEMA_BASELINE,
            "knownOfficial": {
                "pg_permissions": {
                    "upstreamRepository": "cybertec-postgresql/pg_permissions",
                    "officialVersion": "1.4.1",
                    "pgMajors": ["15", "16", "17", "18"],
                    "sources": [{"sourceKind": "official-directory:cybertec", "releaseTag": "1.4.1", "pgMajors": ["15", "16", "17", "18"]}],
                },
                "pg_squeeze": {
                    "upstreamRepository": "Cybertec-PostgreSQL/pg_squeeze",
                    "officialVersion": "1.9.1",
                    "pgMajors": ["15", "16", "17", "18"],
                    "sources": [{"sourceKind": "official-directory:cybertec", "releaseTag": "1.9.1", "pgMajors": ["15", "16", "17", "18"]}],
                },
                "timescaledb": {
                    "upstreamRepository": "timescale/timescaledb",
                    "officialVersion": "2.32.3",
                    "pgMajors": ["16", "17", "18"],
                    "sources": [{"sourceKind": "github-releases", "releaseTag": "2.32.3", "pgMajors": ["16", "17", "18"]}],
                    "holdReason": "TSL bundled",
                },
            },
        }

        # Still lagging (1.5 < 1.6) + timescaledb already >= self-built -> no alerts
        observed_still_behind = {
            "pg_permissions": {
                "extension": "pg_permissions",
                "upstreamRepository": "cybertec-postgresql/pg_permissions",
                "selfBuiltVersion": "1.6",
                "selfBuiltPgMajors": ["15", "16", "17", "18", "19"],
                "officialVersion": "1.5",
                "officialPgMajors": ["15", "16", "17", "18"],
                "sources": [{"sourceKind": "official-directory:cybertec", "releaseTag": "1.5", "pgMajors": ["15", "16", "17", "18"]}],
            },
            "pg_squeeze": {
                "extension": "pg_squeeze",
                "upstreamRepository": "Cybertec-PostgreSQL/pg_squeeze",
                "selfBuiltVersion": "1.9.6",
                "selfBuiltPgMajors": ["15", "16", "17", "18", "19"],
                "officialVersion": "1.9.1",
                "officialPgMajors": ["15", "16", "17", "18"],
                "sources": [{"sourceKind": "official-directory:cybertec", "releaseTag": "1.9.1", "pgMajors": ["15", "16", "17", "18"]}],
            },
            "timescaledb": {
                "extension": "timescaledb",
                "upstreamRepository": "timescale/timescaledb",
                "selfBuiltVersion": "2.32.2",
                "selfBuiltPgMajors": ["16", "17", "18"],
                "officialVersion": "2.32.3",
                "officialPgMajors": ["16", "17", "18"],
                "sources": [{"sourceKind": "github-releases", "releaseTag": "2.32.3", "pgMajors": ["16", "17", "18"]}],
            },
        }
        report_behind = watch.evaluate_changes(observed_still_behind, baseline, {})
        self.assertFalse(report_behind["hasActionableChanges"])
        self.assertEqual(report_behind["unchangedKnownCount"], 3)

        # pg_permissions catches up to 1.6 (same PG majors) and pg_squeeze catches up to 1.9.6 AND adds PG 19
        observed_caught_up = dict(observed_still_behind)
        observed_caught_up["pg_permissions"] = {
            **observed_still_behind["pg_permissions"],
            "officialVersion": "1.6",
            "sources": [{"sourceKind": "official-directory:cybertec", "releaseTag": "1.6", "pgMajors": ["15", "16", "17", "18"]}],
        }
        observed_caught_up["pg_squeeze"] = {
            **observed_still_behind["pg_squeeze"],
            "officialVersion": "1.9.6",
            "officialPgMajors": ["15", "16", "17", "18", "19"],
            "sources": [{"sourceKind": "official-directory:cybertec", "releaseTag": "1.9.6", "pgMajors": ["15", "16", "17", "18", "19"]}],
        }
        report_up = watch.evaluate_changes(observed_caught_up, baseline, {})
        self.assertTrue(report_up["hasActionableChanges"])
        self.assertEqual(report_up["actionableCount"], 2)
        by_ext = {f["extension"]: f for f in report_up["findings"]}
        self.assertEqual(by_ext["pg_permissions"]["changeType"], "VERSION_CAUGHT_UP")
        self.assertTrue(by_ext["pg_permissions"]["versionCaughtUp"])
        self.assertEqual(by_ext["pg_permissions"]["newPgMajors"], [])
        self.assertEqual(by_ext["pg_squeeze"]["changeType"], "PG_COVERAGE_AND_VERSION_CAUGHT_UP")
        self.assertTrue(by_ext["pg_squeeze"]["versionCaughtUp"])
        self.assertEqual(by_ext["pg_squeeze"]["newPgMajors"], ["19"])
        self.assertIn("timescaledb", report_up["unchangedKnown"])

        # Markdown report renders both findings cleanly
        md = watch.render_markdown_report(report_up, 50, [])
        self.assertIn("VERSION_CAUGHT_UP", md)
        self.assertIn("PG_COVERAGE_AND_VERSION_CAUGHT_UP", md)

    def test_baseline_and_runbook_and_workflow_invariants(self):
        baseline_path = ROOT / "external" / "official-windows-watch-baseline.json"
        self.assertTrue(baseline_path.is_file())
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        self.assertEqual(baseline["schemaVersion"], watch.SCHEMA_BASELINE)
        self.assertTrue(baseline["readOnly"])
        self.assertIn("pg_show_plans", baseline["knownOfficial"])
        self.assertEqual(baseline["knownOfficial"]["pg_show_plans"]["pgMajors"], ["15", "16", "17", "18"])
        # pg_textsearch only ships Linux .deb inside its .zip assets and must not be in baseline
        self.assertNotIn("pg_textsearch", baseline["knownOfficial"])
        # timescaledb remains recorded as held due to TSL bundling
        self.assertIn("timescaledb", baseline["knownOfficial"])
        self.assertIn("TSL", baseline["knownOfficial"]["timescaledb"].get("holdReason", ""))

        runbook_path = ROOT / watch.RUNBOOK_PATH
        self.assertTrue(runbook_path.is_file())
        runbook = runbook_path.read_text(encoding="utf-8")
        for required in (
            "pg_show_plans",
            "SHA-256",
            "コミュニティビルド",
            "逆移行",
            "9b40d733da7b308d8e8a4cd7b6ee236b924962699967504b1cd524125cc4ac1a",
            "VERSION_CAUGHT_UP",
            "TSL",
        ):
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



    def test_provider_results_distinguish_status_and_render_table(self):
        ok = watch.summarize_provider_result(targets_scanned=3, detected_count=2, errors=[])
        partial = watch.summarize_provider_result(
            targets_scanned=3, detected_count=1, errors=["GitHub Releases org/repo: timeout"]
        )
        err = watch.summarize_provider_result(
            targets_scanned=1, detected_count=0, errors=["OSGeo official directory: HTTP 503"]
        )
        skipped = watch.summarize_provider_result(
            targets_scanned=0, detected_count=0, errors=[], skipped=True
        )
        self.assertEqual(ok["status"], "OK")
        self.assertEqual(partial["status"], "PARTIAL")
        self.assertEqual(err["status"], "ERROR")
        self.assertEqual(skipped["status"], "SKIPPED")

        providers = {
            "github-releases": partial,
            "cybertec": ok,
            "osgeo": err,
        }
        report = {
            "unchangedKnownCount": 2,
            "actionableCount": 0,
            "fingerprint": "0" * 16,
            "findings": [],
            "providerResults": providers,
        }
        md = watch.render_markdown_report(report, 10, partial["errors"] + err["errors"])
        self.assertIn("### Provider Scan Results", md)
        self.assertIn("| `github-releases` | `PARTIAL` | 3 | 1 | 1 |", md)
        self.assertIn("| `cybertec` | `OK` | 3 | 2 | 0 |", md)
        self.assertIn("| `osgeo` | `ERROR` | 1 | 0 | 1 |", md)

    def test_external_windows_sources_doc_references_active_watch_workflow(self):
        doc_text = (watch.ROOT / "docs/issue-112-external-windows-sources.md").read_text(encoding="utf-8")
        self.assertIn(".github/workflows/official-windows-watch.yml", doc_text)
        self.assertNotIn("workflow `issue112-external-discovery.yml` runs on", doc_text)
        self.assertNotIn("`issue112-osgeo-readonly.yml` workflow runs hostile", doc_text)


if __name__ == "__main__":
    unittest.main()
