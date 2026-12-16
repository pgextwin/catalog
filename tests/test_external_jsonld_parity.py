#!/usr/bin/env python3
"""Unit tests for P2-2: order-independent external package JSON-LD correspondence."""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from scripts import build_pages

ROOT = Path(__file__).resolve().parents[1]
JSON_LD_RE = re.compile(r'<script type="application/ld\+json">(.*?)</script>', re.DOTALL)


def extract_software_app(html_fragment: str) -> dict:
    m = JSON_LD_RE.search(html_fragment)
    assert m is not None, "Missing JSON-LD script block"
    doc = json.loads(m.group(1))
    return next(node for node in doc["@graph"] if node.get("@type") == "SoftwareApplication")


class ExternalJsonLdParityTests(unittest.TestCase):
    def setUp(self):
        self.ui = {"navCatalogTab": "Catalog", "navCliTab": "CLI", "unknown": "Unknown"}

    def test_postgis_per_pg_versions_are_order_independent(self):
        pkgs = [
            {
                "extension": "postgis",
                "pgMajor": "15",
                "upstreamVersion": "3.6.2",
                "assetName": "postgis-bundle-pg15-3.6.2x64.zip",
                "originalProviderUrl": "https://download-cache.osgeo.org/postgis/windows/pg15/postgis-bundle-pg15-3.6.2x64.zip",
                "latest": True,
            },
            {
                "extension": "postgis",
                "pgMajor": "16",
                "upstreamVersion": "3.7.0",
                "assetName": "postgis-bundle-pg16-3.7.0x64.zip",
                "originalProviderUrl": "https://download-cache.osgeo.org/postgis/windows/pg16/postgis-bundle-pg16-3.7.0x64.zip",
                "latest": True,
            },
            {
                "extension": "postgis",
                "pgMajor": "19",
                "upstreamVersion": "3.7.0",
                "assetName": "postgis-bundle-pg19-3.7.0x64.zip",
                "originalProviderUrl": "https://download-cache.osgeo.org/postgis/windows/pg19/postgis-bundle-pg19-3.7.0x64.zip",
                "latest": True,
            },
        ]
        record = {"name": "postgis", "upstreamRepository": "postgis/postgis"}
        forward_html = build_pages.build_external_package_json_ld(
            "en", "https://pgextwin.github.io/catalog/", record, "PostGIS",
            "Spatial database extender", "OSGeo", "15-19", "GPL-2.0-or-later",
            pkgs, None, self.ui,
        )
        reversed_html = build_pages.build_external_package_json_ld(
            "en", "https://pgextwin.github.io/catalog/", record, "PostGIS",
            "Spatial database extender", "OSGeo", "15-19", "GPL-2.0-or-later",
            list(reversed(pkgs)), None, self.ui,
        )
        self.assertEqual(forward_html, reversed_html)

        app = extract_software_app(forward_html)
        self.assertEqual(app["softwareVersion"], "3.7.0")
        self.assertEqual(
            app["downloadUrl"],
            "https://download-cache.osgeo.org/postgis/windows/pg19/postgis-bundle-pg19-3.7.0x64.zip",
        )
        parts = app["hasPart"]
        self.assertEqual(len(parts), 3)
        by_req = {p["softwareRequirements"]: p for p in parts}
        self.assertEqual(by_req["PostgreSQL 15 (Windows x64)"]["softwareVersion"], "3.6.2")
        self.assertTrue(by_req["PostgreSQL 15 (Windows x64)"]["downloadUrl"].endswith("postgis-bundle-pg15-3.6.2x64.zip"))
        self.assertEqual(by_req["PostgreSQL 16 (Windows x64)"]["softwareVersion"], "3.7.0")
        self.assertTrue(by_req["PostgreSQL 16 (Windows x64)"]["downloadUrl"].endswith("postgis-bundle-pg16-3.7.0x64.zip"))
        self.assertEqual(by_req["PostgreSQL 19 (Windows x64)"]["softwareVersion"], "3.7.0")
        self.assertTrue(by_req["PostgreSQL 19 (Windows x64)"]["downloadUrl"].endswith("postgis-bundle-pg19-3.7.0x64.zip"))

    def test_psqlodbc_x64_and_x86_are_order_independent(self):
        pkgs = [
            {
                "item": "psqlodbc",
                "pgMajor": None,
                "upstreamVersion": "18.00.0006",
                "assetName": "psqlodbc_x86.msi",
                "originalProviderUrl": "https://ftp.postgresql.org/pub/odbc/versions.old/msi/psqlodbc_18_00_0006-x86.zip",
                "latest": True,
            },
            {
                "item": "psqlodbc",
                "pgMajor": None,
                "upstreamVersion": "18.00.0006",
                "assetName": "psqlodbc_x64.msi",
                "originalProviderUrl": "https://ftp.postgresql.org/pub/odbc/versions.old/msi/psqlodbc_18_00_0006-x64.zip",
                "latest": True,
            },
        ]
        record = {"name": "psqlodbc", "upstreamRepository": "postgresql-interfaces/psqlodbc"}
        html_a = build_pages.build_external_package_json_ld(
            "en", "https://pgextwin.github.io/catalog/", record, "psqlODBC",
            "Official PostgreSQL ODBC driver", "PostgreSQL", "", "LGPL-2.0-or-later",
            pkgs, None, self.ui,
        )
        html_b = build_pages.build_external_package_json_ld(
            "en", "https://pgextwin.github.io/catalog/", record, "psqlODBC",
            "Official PostgreSQL ODBC driver", "PostgreSQL", "", "LGPL-2.0-or-later",
            list(reversed(pkgs)), None, self.ui,
        )
        self.assertEqual(html_a, html_b)

        app = extract_software_app(html_a)
        self.assertEqual(app["operatingSystem"], "Windows x64, Windows x86")
        self.assertEqual(app["softwareVersion"], "18.00.0006")
        self.assertTrue(app["downloadUrl"].endswith("-x64.zip"))
        parts = app["hasPart"]
        self.assertEqual(len(parts), 2)
        self.assertEqual(parts[0]["operatingSystem"], "Windows x64")
        self.assertTrue(parts[0]["downloadUrl"].endswith("-x64.zip"))
        self.assertEqual(parts[1]["operatingSystem"], "Windows x86")
        self.assertTrue(parts[1]["downloadUrl"].endswith("-x86.zip"))


if __name__ == "__main__":
    unittest.main()
