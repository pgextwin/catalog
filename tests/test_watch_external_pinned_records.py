"""Offline contract tests for scripts/watch_external_pinned_records.py."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import watch_external_pinned_records as watcher


class ExternalPinnedWatchTests(unittest.TestCase):
    def test_real_catalog_records_all_classified_into_daily_or_weekly(self):
        all_recs = watcher.load_pinned_records(ROOT, tier="all")
        daily_recs = watcher.load_pinned_records(ROOT, tier="daily")
        weekly_recs = watcher.load_pinned_records(ROOT, tier="weekly")

        self.assertEqual(len(all_recs), len(daily_recs) + len(weekly_recs))
        self.assertGreaterEqual(len(all_recs), 26)
        self.assertEqual({r["item"] for r in daily_recs}, {"pg_trickle", "psqlodbc"})
        self.assertEqual(
            {r["item"] for r in weekly_recs},
            {"oracle_fdw", "pg_crash", "postgis", "pg_show_plans", "pg_jis", "pgbouncer"},
        )
        for rec in all_recs:
            self.assertIn(rec["providerKind"], ("github", "osgeo", "cybertec"))

    def test_github_new_stable_and_ignores_mimalloc_and_prerelease(self):
        recs = [
            {
                "kind": "standalone",
                "item": "psqlodbc",
                "tier": "daily",
                "providerKind": "github",
                "sourceRepo": "postgresql-interfaces/psqlodbc",
                "pgMajor": None,
                "upstreamVersion": "18.00.0006",
                "releaseTag": "REL-18_00_0006",
                "assetName": "psqlodbc_x64.msi",
                "assetId": 0,
                "originalBytes": 4587520,
                "originalSha256": "a" * 64,
                "originalProviderUrl": "https://github.com/postgresql-interfaces/psqlodbc/releases/download/REL-18_00_0006/psqlodbc_x64.msi",
            }
        ]
        releases = [
            {
                "id": 3,
                "tag_name": "REL-18_00_0010-mimalloc",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-12-24T10:52:58Z",
                "assets": [
                    {
                        "id": 999,
                        "name": "psqlodbc_x64.msi",
                        "size": 5033984,
                        "digest": "sha256:" + "f" * 64,
                        "state": "uploaded",
                        "browser_download_url": "https://github.com/postgresql-interfaces/psqlodbc/releases/download/REL-18_00_0010-mimalloc/psqlodbc_x64.msi",
                    }
                ],
            },
            {
                "id": 4,
                "tag_name": "REL-18_00_0010",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-12-24T10:53:35Z",
                "assets": [
                    {
                        "id": 933958662,
                        "name": "psqlodbc_x64.msi",
                        "size": 4718592,
                        "digest": "sha256:" + "b" * 64,
                        "state": "uploaded",
                        "browser_download_url": "https://github.com/postgresql-interfaces/psqlodbc/releases/download/REL-18_00_0010/psqlodbc_x64.msi",
                    }
                ],
            },
            {
                "id": 1,
                "tag_name": "REL-18_00_0006",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-11-20T00:00:00Z",
                "assets": [
                    {
                        "id": 100,
                        "name": "psqlodbc_x64.msi",
                        "size": 4587520,
                        "digest": "sha256:" + "a" * 64,
                        "state": "uploaded",
                        "browser_download_url": "https://github.com/postgresql-interfaces/psqlodbc/releases/download/REL-18_00_0006/psqlodbc_x64.msi",
                    }
                ],
            },
        ]
        findings = watcher.evaluate_github_group("psqlodbc", "postgresql-interfaces/psqlodbc", recs, releases)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["changeType"], "NEW_STABLE_RELEASE")
        self.assertEqual(findings[0]["detectedTag"], "REL-18_00_0010")

    def test_github_same_version_sha_drift_and_missing_asset(self):
        recs = [
            {
                "kind": "external",
                "item": "pg_trickle",
                "tier": "daily",
                "providerKind": "github",
                "sourceRepo": "trickle-labs/pg-trickle",
                "pgMajor": "18",
                "upstreamVersion": "0.108.3",
                "releaseTag": "v0.108.3",
                "assetName": "pg_trickle-0.108.3-pg18-windows-amd64.zip",
                "assetId": 616203967,
                "originalBytes": 7029107,
                "originalSha256": "c" * 64,
                "originalProviderUrl": "https://github.com/trickle-labs/pg-trickle/releases/download/v0.108.3/pg_trickle-0.108.3-pg18-windows-amd64.zip",
            }
        ]
        drifted_releases = [
            {
                "id": 404988260,
                "tag_name": "v0.108.3",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-10-06T17:39:38Z",
                "assets": [
                    {
                        "id": 616203967,
                        "name": "pg_trickle-0.108.3-pg18-windows-amd64.zip",
                        "size": 7029107,
                        "digest": "sha256:" + "d" * 64,
                        "state": "uploaded",
                        "browser_download_url": recs[0]["originalProviderUrl"],
                    }
                ],
            }
        ]
        findings = watcher.evaluate_github_group("pg_trickle", "trickle-labs/pg-trickle", recs, drifted_releases)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["changeType"], "SAME_VERSION_SHA_DRIFT")
        self.assertEqual(findings[0]["severity"], "high")
        self.assertIn("sha256 changed", findings[0]["reason"])

        missing_findings = watcher.evaluate_github_group("pg_trickle", "trickle-labs/pg-trickle", recs, [])
        self.assertEqual(len(missing_findings), 1)
        self.assertEqual(missing_findings[0]["changeType"], "PINNED_ASSET_MISSING")

    def test_osgeo_ignores_exe_only_and_detects_zip_and_sha_drift(self):
        recs = [
            {
                "kind": "external",
                "item": "postgis",
                "tier": "weekly",
                "providerKind": "osgeo",
                "sourceRepo": "postgis/postgis",
                "pgMajor": "15",
                "upstreamVersion": "3.6.2",
                "releaseTag": "3.6.2",
                "assetName": "postgis-bundle-pg15-3.6.2x64.zip",
                "assetId": 0,
                "originalBytes": 123986945,
                "originalSha256": "1" * 64,
                "originalProviderUrl": "https://download-cache.osgeo.org/postgis/windows/pg15/archive/postgis-bundle-pg15-3.6.2x64.zip",
            },
            {
                "kind": "external",
                "item": "postgis",
                "tier": "weekly",
                "providerKind": "osgeo",
                "sourceRepo": "postgis/postgis",
                "pgMajor": "18",
                "upstreamVersion": "3.7.0",
                "releaseTag": "3.7.0",
                "assetName": "postgis-bundle-pg18-3.7.0x64.zip",
                "assetId": 0,
                "originalBytes": 83605951,
                "originalSha256": "2" * 64,
                "originalProviderUrl": "https://download-cache.osgeo.org/postgis/windows/pg18/postgis-bundle-pg18-3.7.0x64.zip",
            },
        ]
        # PG15 has only 3.7.0 .exe (no .zip) -> should NOT trigger NEW_STABLE_RELEASE
        # PG18 has 3.7.1 .zip AND same-version 3.7.0 SHA drift -> triggers both!
        listings = {
            "15": ["postgis-bundle-pg15x64-setup-3.7.0-1.exe"],
            "18": ["postgis-bundle-pg18-3.7.0x64.zip", "postgis-bundle-pg18-3.7.1x64.zip"],
        }
        live_checks = {
            recs[0]["originalProviderUrl"]: {"status": 200, "bytes": 123986945, "sha256": "1" * 64},
            recs[1]["originalProviderUrl"]: {"status": 200, "bytes": 83605951, "sha256": "9" * 64},
        }
        findings = watcher.evaluate_osgeo_records(recs, listings, live_checks=live_checks)
        types = {(f["pgMajor"], f["changeType"]) for f in findings}
        self.assertEqual(types, {("18", "SAME_VERSION_SHA_DRIFT"), ("18", "NEW_STABLE_RELEASE")})

    def test_cybertec_ignores_git_snapshot_and_detects_new_and_drift(self):
        html = (
            '<a href="pg_show_plans-18-public-v2.1.8-1.zip">a</a>'
            '<a href="pg_show_plans-18-public-v2.1.9-g1234abcd-1.zip">snap</a>'
            '<a href="pg_show_plans-18-public-v2.2.0-1.zip">new</a>'
        )
        parsed = watcher.parse_cybertec_directory(html)
        self.assertEqual(len(parsed), 2)
        rec = {
            "kind": "external",
            "item": "pg_show_plans",
            "tier": "weekly",
            "providerKind": "cybertec",
            "sourceRepo": "cybertec-postgresql/pg_show_plans",
            "pgMajor": "18",
            "upstreamVersion": "2.1.8",
            "releaseTag": "cybertec-v2.1.8-1",
            "assetName": "pg_show_plans-18-public-v2.1.8-1.zip",
            "assetId": 0,
            "originalBytes": 41267,
            "originalSha256": "3" * 64,
            "originalProviderUrl": "https://repository.cybertec.at/windows/public/18/extension/pg_show_plans-18-public-v2.1.8-1.zip",
        }
        findings = watcher.evaluate_cybertec_records(
            [rec],
            {"18": parsed},
            live_checks={rec["originalProviderUrl"]: {"status": 200, "bytes": 41268, "sha256": "4" * 64}},
        )
        self.assertEqual({f["changeType"] for f in findings}, {"SAME_VERSION_SHA_DRIFT", "NEW_STABLE_RELEASE"})

    def test_report_policy_flags_and_deterministic_fingerprint(self):
        recs = watcher.load_pinned_records(ROOT, tier="daily")
        finding = {
            "changeType": "NEW_STABLE_RELEASE",
            "severity": "info",
            "item": "pg_trickle",
            "tier": "daily",
            "providerKind": "github",
            "sourceRepo": "trickle-labs/pg-trickle",
            "pgMajors": ["18"],
            "pinnedVersion": "0.108.3",
            "pinnedTag": "v0.108.3",
            "detectedTag": "v0.110.0",
            "releaseUrl": "https://github.com/trickle-labs/pg-trickle/releases/tag/v0.110.0",
        }
        r1 = watcher.build_report(tier="daily", records=recs, findings=[finding], warnings=[], scanned_at="2026-12-25T00:00:00Z")
        r2 = watcher.build_report(tier="daily", records=recs, findings=[finding], warnings=[], scanned_at="2026-12-26T00:00:00Z")
        self.assertTrue(r1["readOnly"])
        self.assertFalse(r1["autoPrAuthorized"])
        self.assertFalse(r1["autoMergeAuthorized"])
        self.assertFalse(r1["downloadAuthorized"])
        self.assertFalse(r1["publicationAuthorized"])
        self.assertEqual(r1["fingerprint"], r2["fingerprint"])
        self.assertEqual(r1["newReleaseCount"], 1)
        self.assertEqual(r1["driftCount"], 0)
        md = watcher.render_markdown(r1)
        self.assertIn(f"Fingerprint: `{r1['fingerprint']}`", md)
        self.assertIn("`pg_trickle`", md)

    def test_read_bounded_rejects_truncated_body(self):
        import http.client
        import io

        class FakeResp:
            headers = {"Content-Length": "100"}

            def __init__(self):
                self._buf = io.BytesIO(b"short")

            def read(self, n=-1):
                return self._buf.read(n)

        with self.assertRaises(http.client.IncompleteRead):
            watcher._read_bounded(FakeResp(), 1000)


if __name__ == "__main__":
    unittest.main()
