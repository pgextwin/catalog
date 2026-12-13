#!/usr/bin/env python3
"""Tests for site/data/not-included.json, Website rendering, and README drift check."""

from __future__ import annotations

import copy
import json
import sys
import tempfile
from pathlib import Path
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_pages  # noqa: E402
import sync_not_included_readme  # noqa: E402


class NotIncludedSourceAndSyncTests(TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cfg = json.loads((ROOT / "site" / "data" / "not-included.json").read_text(encoding="utf-8"))
        cls.ui = json.loads((ROOT / "site" / "i18n" / "ui.json").read_text(encoding="utf-8"))

    def test_not_included_json_valid_and_matches_catalog(self) -> None:
        validated = build_pages.validate_not_included_config(self.cfg)
        self.assertEqual(validated["schemaVersion"], 1)
        errors = sync_not_included_readme.validate_against_catalog(ROOT, self.cfg)
        self.assertEqual(errors, [])

    def test_readme_en_and_ja_in_sync_with_not_included_json(self) -> None:
        errors = sync_not_included_readme.check_readme_sync(ROOT, self.cfg)
        self.assertEqual(errors, [])

    def test_readme_drift_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            # Symlink/copy required catalog inputs
            for rel in ("index.json", "README.md", "README_ja.md"):
                (tmp_root / rel).write_text((ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")
            (tmp_root / "external").mkdir()
            for rel in (
                "external/direct-get.json",
                "external/standalone-get.json",
                "external/official-windows-watch-baseline.json",
            ):
                (tmp_root / rel).write_text((ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")

            # Introduce drift in README.md
            readme = (tmp_root / "README.md").read_text(encoding="utf-8")
            (tmp_root / "README.md").write_text(readme.replace("PGroonga", "PGroonga-DRIFT", 1), encoding="utf-8")
            errors = sync_not_included_readme.check_readme_sync(tmp_root, self.cfg)
            self.assertTrue(any("README.md is out of sync" in e for e in errors), errors)

    def test_validate_rejects_non_https_url(self) -> None:
        bad = copy.deepcopy(self.cfg)
        bad["tiers"][0]["items"][0]["officialUrl"] = "http://example.com/insecure"
        with self.assertRaises(ValueError):
            build_pages.validate_not_included_config(bad)

    def test_validate_rejects_duplicate_item_id(self) -> None:
        bad = copy.deepcopy(self.cfg)
        bad["tiers"][1]["items"][0]["id"] = bad["tiers"][0]["items"][0]["id"]
        with self.assertRaises(ValueError):
            build_pages.validate_not_included_config(bad)

    def test_render_not_included_section_en_and_ja(self) -> None:
        dist_names = {"timescaledb", "hypopg", "pg_qualstats", "pg_permissions", "pg_squeeze"}
        for lang in ("en", "ja"):
            rendered = build_pages.render_not_included_section(
                self.cfg, lang, self.ui, distributed_names=dist_names
            )
            self.assertIn('id="not-included-heading"', rendered)
            self.assertIn('data-not-included-tier="cli-unsupported"', rendered)
            self.assertIn('data-not-included-tier="official-not-adopted-self-built"', rendered)
            for tier in self.cfg["tiers"]:
                self.assertIn(tier["heading"][lang], rendered)
                for item in tier["items"]:
                    self.assertIn(item["displayName"][lang], rendered)
                    self.assertIn(item["officialUrl"], rendered)
                    self.assertIn(item["officialLabel"][lang], rendered)
                    self.assertIn(build_pages.esc(item["reason"][lang]), rendered)
            # Self-built items link back to catalog download cards
            self.assertIn('href="#extension-timescaledb"', rendered)
            self.assertIn('href="#extension-hypopg"', rendered)
            # CLI-unsupported items do NOT link to #extension-*
            self.assertNotIn('href="#extension-pgroonga"', rendered)

    def test_build_site_places_not_included_outside_extensions_grid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "pages-out"
            manifest = build_pages.build_site(ROOT / "site" / "inputs.json", out_dir)
            self.assertEqual(manifest["counts"]["notIncludedCliUnsupported"], 9)
            self.assertEqual(manifest["counts"]["notIncludedOfficialNotAdopted"], 5)
            for lang in ("en", "ja"):
                html_text = (out_dir / lang / "index.html").read_text(encoding="utf-8")
                ext_start = html_text.index('<div id="extensions"')
                ni_start = html_text.index('class="info not-included-section"')
                self.assertGreater(ni_start, ext_start)
                self.assertIn('href="#not-included-heading"', html_text)
                self.assertIn('data-not-included-id="pgroonga"', html_text)
                self.assertIn('data-not-included-id="timescaledb"', html_text)


    def test_timescaledb_tsl_non_adoption_guidance_en_and_ja(self) -> None:
        self_built_tier = next(
            t for t in self.cfg["tiers"] if t["id"] == "official-not-adopted-self-built"
        )
        ts = next(item for item in self_built_tier["items"] if item["id"] == "timescaledb")
        self.assertEqual(ts["officialUrl"], "https://github.com/timescale/timescaledb/releases")
        self.assertIn("TSL", ts["officialLabel"]["en"])
        self.assertIn("TSL", ts["officialLabel"]["ja"])
        self.assertIn("Apache-2.0", ts["reason"]["en"])
        self.assertIn("non-OSI", ts["reason"]["en"])
        self.assertIn("LICENSE/NOTICE", ts["reason"]["en"])
        self.assertIn("TSL", ts["reason"]["en"])
        self.assertIn("Apache-2.0", ts["reason"]["ja"])
        self.assertIn("非 OSI", ts["reason"]["ja"])
        self.assertIn("LICENSE/NOTICE", ts["reason"]["ja"])
        self.assertIn("TSL", ts["reason"]["ja"])


if __name__ == "__main__":
    main()
