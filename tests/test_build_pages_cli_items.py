#!/usr/bin/env python3
"""build_pages.render_cli_included_items: standalone multi-architecture labels.

Two standalone records for the same item and version (e.g. psqlODBC x64 and
x86 MSIs) must render as distinct lines carrying the architecture parsed
from assetName; a lone record keeps its historical label without a suffix.
"""
from pathlib import Path
import sys
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_pages


def driver_record(asset_name, version="18.00.0006"):
    return {
        "item": "psqlodbc",
        "category": "drivers",
        "pgMajor": None,
        "upstreamVersion": version,
        "assetName": asset_name,
    }


class CliIncludedItemsArchTests(TestCase):
    def test_two_architectures_render_distinct_lines_en(self):
        html = build_pages.render_cli_included_items(
            [],
            [driver_record("psqlodbc_x64.msi"), driver_record("psqlodbc_x86.msi")],
            "en",
        )
        self.assertIn("<li>Drivers: psqlODBC 18.00.0006 (x64)</li>", html)
        self.assertIn("<li>Drivers: psqlODBC 18.00.0006 (x86)</li>", html)

    def test_two_architectures_render_distinct_lines_ja(self):
        html = build_pages.render_cli_included_items(
            [],
            [driver_record("psqlodbc_x64.msi"), driver_record("psqlodbc_x86.msi")],
            "ja",
        )
        self.assertIn("<li>ドライバ：psqlODBC 18.00.0006（x64）</li>", html)
        self.assertIn("<li>ドライバ：psqlODBC 18.00.0006（x86）</li>", html)

    def test_single_record_keeps_plain_label(self):
        html = build_pages.render_cli_included_items(
            [], [driver_record("psqlodbc_13_02_0000-x64.zip", "13.02.0000")], "en"
        )
        self.assertEqual("<li>Drivers: psqlODBC 13.02</li>", html)


    def test_osgeo_bundle_renders_pgrouting_and_pgsphere(self):
        direct = [
            {
                "extension": "postgis",
                "pgMajor": "15",
                "upstreamVersion": "3.6.2",
                "pgroutingVersion": "4.0.1",
                "pgSphereVersion": "1.5.2",
                "assetName": "postgis-bundle-pg15-3.6.2x64.zip",
            },
            {
                "extension": "postgis",
                "pgMajor": "16",
                "upstreamVersion": "3.7.0",
                "pgroutingVersion": "4.0.3",
                "pgSphereVersion": "1.5.2",
                "assetName": "postgis-bundle-pg16-3.7.0x64.zip",
            },
        ]
        en_html = build_pages.render_cli_included_items(direct, [], "en")
        ja_html = build_pages.render_cli_included_items(direct, [], "ja")
        self.assertIn("<li>PostGIS/pgRouting/pgSphere bundles: PostgreSQL 15–16</li>", en_html)
        self.assertIn("<li>PostGIS／pgRouting／pgSphereバンドル：PostgreSQL 15～16</li>", ja_html)

    def test_bundle_alias_skips_pg_major_without_version_field(self):
        direct = [
            {
                "extension": "postgis",
                "pgMajor": "15",
                "upstreamVersion": "3.6.2",
                "pgroutingVersion": "4.0.1",
                "pgSphereVersion": "1.5.2",
                "assetName": "postgis-bundle-pg15-3.6.2x64.zip",
            },
            {
                "extension": "postgis",
                "pgMajor": "20",
                "upstreamVersion": "3.8.0",
                "pgroutingVersion": "4.1.0",
                "assetName": "postgis-bundle-pg20-3.8.0x64.zip",
            },
        ]
        decisions = {
            "decisions": {},
            "packageDetails": {},
            "bundleAliases": [
                {
                    "sourceItem": "postgis",
                    "bundledItem": "pgrouting",
                    "versionField": "pgroutingVersion",
                    "versionPrefix": "PostGIS ",
                    "note": {"en": "Same package", "ja": "同梱"},
                },
                {
                    "sourceItem": "postgis",
                    "bundledItem": "pg_sphere",
                    "versionField": "pgSphereVersion",
                    "versionPrefix": "PostGIS ",
                    "note": {"en": "Same package", "ja": "同梱"},
                },
            ],
            "suppressWindowsBinarySources": [],
        }
        records = build_pages.build_landscape_browse_records([], direct, [], decisions)
        by_name = {r["name"]: r for r in records}
        self.assertEqual([p["pgMajor"] for p in by_name["pgrouting"]["packages"]["external-direct"]], ["15", "20"])
        self.assertEqual([p["pgMajor"] for p in by_name["pg_sphere"]["packages"]["external-direct"]], ["15"])


if __name__ == "__main__":
    main()
