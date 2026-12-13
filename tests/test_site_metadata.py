#!/usr/bin/env python3
"""Tests for Website catalog metadata snapshot, refresh logic, and unified card rendering."""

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
import refresh_site_metadata  # noqa: E402


class SiteMetadataSnapshotTests(TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.snapshot_path = ROOT / "site" / "snapshots" / "catalog-metadata.json"
        cls.snapshot = json.loads(cls.snapshot_path.read_text(encoding="utf-8"))

    def test_committed_snapshot_is_valid_and_complete(self) -> None:
        errors = refresh_site_metadata.validate_catalog_metadata(
            self.snapshot, repo_root=ROOT, require_complete=True
        )
        self.assertEqual(errors, [])
        self.assertGreaterEqual(len(self.snapshot["upstreamRepositories"]), 55)
        self.assertEqual(len(self.snapshot["selfBuiltAssetSizes"]), 50)

    def test_archived_and_null_release_repos_are_faithfully_recorded(self) -> None:
        h3 = self.snapshot["upstreamRepositories"]["zachasme/h3-pg"]
        self.assertIsNone(h3["latestReleaseTag"])
        self.assertIsNone(h3["latestReleaseDate"])
        self.assertIsNone(h3["latestReleaseKind"])
        self.assertTrue(h3["archived"])
        self.assertIsNotNone(h3["lastCommitDate"])

        odbc = self.snapshot["upstreamRepositories"]["CartoDB/odbc_fdw"]
        self.assertTrue(odbc["archived"])
        self.assertEqual(odbc["latestReleaseTag"], "0.5.2.3")
        self.assertEqual(odbc["latestReleaseKind"], "tag")

    def test_validate_rejects_fabricated_or_inconsistent_metadata(self) -> None:
        # 1. Partial null release fields (tag present without date)
        bad_rel = copy.deepcopy(self.snapshot)
        bad_rel["upstreamRepositories"]["pgvector/pgvector"]["latestReleaseDate"] = None
        self.assertTrue(refresh_site_metadata.validate_catalog_metadata(bad_rel))

        # 2. Invalid calendar date
        bad_date = copy.deepcopy(self.snapshot)
        bad_date["upstreamRepositories"]["pgvector/pgvector"]["lastCommitDate"] = "2026-02-30"
        self.assertTrue(refresh_site_metadata.validate_catalog_metadata(bad_date))

        # 3. Non-positive byte size
        bad_size = copy.deepcopy(self.snapshot)
        first_asset = next(iter(bad_size["selfBuiltAssetSizes"]["vector"]["assets"]))
        bad_size["selfBuiltAssetSizes"]["vector"]["assets"][first_asset] = 0
        self.assertTrue(refresh_site_metadata.validate_catalog_metadata(bad_size))

        # 4. Future collectedAtUtc
        bad_future = copy.deepcopy(self.snapshot)
        bad_future["collectedAtUtc"] = "2099-01-01T00:00:00Z"
        self.assertTrue(refresh_site_metadata.validate_catalog_metadata(bad_future))

        # 5. Non-boolean archived flag
        bad_arch = copy.deepcopy(self.snapshot)
        bad_arch["upstreamRepositories"]["pgvector/pgvector"]["archived"] = "false"
        self.assertTrue(refresh_site_metadata.validate_catalog_metadata(bad_arch))

    def test_parse_upstream_repo_node_handles_release_tag_packaging_and_empty(self) -> None:
        # Prefers newer stable version tag over stale GitHub Release, ignores debian/ and rc tags.
        node_tag_ahead = {
            "isArchived": False,
            "defaultBranchRef": {"target": {"committedDate": "2026-11-19T12:00:00Z"}},
            "latestRelease": {"tagName": "REL1_9_4", "publishedAt": "2026-07-29T10:00:00Z"},
            "refs": {
                "nodes": [
                    {"name": "debian/1.9.6-1", "target": {"committedDate": "2026-12-01T00:00:00Z"}},
                    {"name": "v2.0.0-rc1", "target": {"committedDate": "2026-11-25T00:00:00Z"}},
                    {"name": "REL1_9_6", "target": {"tagger": {"date": "2026-11-19T15:30:00+02:00"}}},
                ]
            },
        }
        parsed = refresh_site_metadata.parse_upstream_repo_node(node_tag_ahead)
        self.assertEqual(parsed["latestReleaseTag"], "REL1_9_6")
        self.assertEqual(parsed["latestReleaseDate"], "2026-11-19")
        self.assertEqual(parsed["latestReleaseKind"], "tag")
        self.assertEqual(parsed["lastCommitDate"], "2026-11-19")
        self.assertFalse(parsed["archived"])

        # Empty releases + empty tags stays null (never fabricated).
        node_empty = {
            "isArchived": True,
            "defaultBranchRef": {"target": {"committedDate": "2025-12-30T08:36:08Z"}},
            "latestRelease": None,
            "refs": {"nodes": []},
        }
        parsed_empty = refresh_site_metadata.parse_upstream_repo_node(node_empty)
        self.assertIsNone(parsed_empty["latestReleaseTag"])
        self.assertIsNone(parsed_empty["latestReleaseDate"])
        self.assertIsNone(parsed_empty["latestReleaseKind"])
        self.assertEqual(parsed_empty["lastCommitDate"], "2025-12-30")
        self.assertTrue(parsed_empty["archived"])


class WebsiteUnifiedMetadataRenderingTests(TestCase):
    def test_format_byte_size_and_range(self) -> None:
        self.assertEqual(build_pages.format_byte_size(512), "512 B")
        self.assertEqual(build_pages.format_byte_size(14_860), "14.9 KB")
        self.assertEqual(build_pages.format_byte_size(365_436), "365 KB")
        self.assertEqual(build_pages.format_byte_size(123_986_945), "124.0 MB")
        self.assertIsNone(build_pages.format_byte_size(0))
        self.assertEqual(build_pages.format_byte_size_range([125_100, 125_400]), "125 KB")
        self.assertEqual(build_pages.format_byte_size_range([83_588_096, 123_986_945]), "83.6 MB–124.0 MB")

    def test_build_site_renders_unified_metadata_in_en_and_ja(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "pages-out"
            manifest = build_pages.build_site(ROOT / "site" / "inputs.json", out_dir)
            self.assertIn("catalogMetadata", manifest)
            self.assertEqual(manifest["catalogMetadata"]["path"], "site/snapshots/catalog-metadata.json")
            self.assertEqual(manifest["catalogMetadata"]["selfBuiltExtensionCount"], 50)

            en_html = (out_dir / "en" / "index.html").read_text(encoding="utf-8")
            ja_html = (out_dir / "ja" / "index.html").read_text(encoding="utf-8")
            en_cli_html = (out_dir / "en" / "cli.html").read_text(encoding="utf-8")
            ja_cli_html = (out_dir / "ja" / "cli.html").read_text(encoding="utf-8")

            # Metadata collection date note rendered in both locales
            collected_date = manifest["catalogMetadata"]["collectedAtUtc"][:10]
            self.assertIn(f"last collected on {collected_date} UTC", en_html)
            self.assertIn(f"最終取得日：{collected_date} UTC", ja_html)

            # Purpose tags & compact modal architecture rendered on home
            self.assertIn("extensionTags", manifest)
            self.assertEqual(manifest["extensionTags"]["taggedExtensionCount"], 50)
            self.assertIn('id="tag-chips"', en_html)
            self.assertIn('id="sort-select"', en_html)
            self.assertIn('id="detail-dialog"', en_html)
            # Landscape is consolidated on the CLI page, not duplicated on home
            self.assertNotIn('id="landscape-grid"', en_html)
            self.assertIn('id="landscape-grid"', en_cli_html)

            # Self-built card: vector has origin, verification, upstream link/release/commit, and size
            self.assertIn("Sigstore build provenance + SPDX SBOM", en_html)
            self.assertIn("Sigstore ビルド来歴証明＋SPDX SBOM", ja_html)
            self.assertIn('href="https://github.com/pgvector/pgvector"', en_html)
            self.assertIn("v1.0.0 (2026-12-08 UTC)", en_html)
            self.assertIn("v1.0.0 (2026-12-08 UTC)", ja_html)

            # Hybrid card: pg_show_plans explicitly shows both self-built and external PG ranges
            self.assertIn("pgextwin self-built (PG 15–19) · official external also in CLI (PG 15–18)", en_html)
            self.assertIn("pgextwin 自前ビルド（PG 15–19）・CLI では上流公式版も対応（PG 15–18）", ja_html)

            # Archived / no-release card: h3 shows Archived badge and None/なし (never fabricated)
            self.assertIn('href="https://github.com/zachasme/h3-pg"', en_html)
            self.assertIn("meta-badge--archived", en_html)
            self.assertIn("<dt>Upstream latest release</dt><dd>None</dd>", en_html)
            self.assertIn("<dt>上流最新リリース</dt><dd>なし</dd>", ja_html)

            # External & standalone cards on CLI page show license, origin, verification, PG range, size, upstream link
            self.assertIn("Upstream official binary (OSGeo)", en_cli_html)
            self.assertIn("上流公式バイナリ（OSGeo）", ja_cli_html)
            self.assertIn("Community binary (semihkiroglu/pglogical-windows)", en_cli_html)
            self.assertIn("コミュニティビルド（semihkiroglu/pglogical-windows）", ja_cli_html)
            self.assertIn('href="https://github.com/2ndQuadrant/pglogical"', en_cli_html)
            self.assertIn('href="https://github.com/pgbouncer/pgbouncer"', en_cli_html)
            self.assertIn("83.6 MB–124.0 MB", en_cli_html)
            self.assertIn("SHA-256 &amp; size pinned at intake (2026-12-12 UTC)", en_cli_html)
            self.assertIn("取り込み時に SHA-256・サイズを固定（2026-12-12 UTC）", ja_cli_html)

    def test_extension_tags_validation_rejects_missing_or_unknown_tags(self) -> None:
        inputs_cfg = json.loads((ROOT / "site" / "inputs.json").read_text(encoding="utf-8"))
        dist_names = {r["name"] for r in build_pages.load_distributed_records(ROOT, inputs_cfg["catalogPaths"])}
        tags_doc, sha = build_pages.load_extension_tags(ROOT, inputs_cfg, distributed_names=dist_names)
        self.assertIsNotNone(sha)
        self.assertGreaterEqual(len(tags_doc["tags"]), 5)
        self.assertTrue(dist_names.issubset(set(tags_doc["extensions"].keys())))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            bad_path = tmp_root / "tags.json"
            bad_doc = copy.deepcopy(tags_doc)
            bad_doc["extensions"]["vector"] = ["nonexistent-tag"]
            bad_path.write_text(json.dumps(bad_doc), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Unknown tag"):
                build_pages.load_extension_tags(tmp_root, {"extensionTagsPath": "tags.json"}, distributed_names=dist_names)

            missing_doc = copy.deepcopy(tags_doc)
            missing_doc["extensions"].pop("vector")
            bad_path.write_text(json.dumps(missing_doc), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Missing extension tags"):
                build_pages.load_extension_tags(tmp_root, {"extensionTagsPath": "tags.json"}, distributed_names=dist_names)

    def test_mismatched_release_tag_gracefully_omits_self_built_size(self) -> None:
        ui = json.loads((ROOT / "site" / "i18n" / "ui.json").read_text(encoding="utf-8"))
        desc_i18n = json.loads((ROOT / "site" / "i18n" / "descriptions.json").read_text(encoding="utf-8"))
        scen_i18n = json.loads((ROOT / "site" / "i18n" / "scenarios.json").read_text(encoding="utf-8"))
        pg_lc, _ = build_pages.load_postgresql_lifecycle(
            ROOT,
            json.loads((ROOT / "site" / "inputs.json").read_text(encoding="utf-8"))["postgresqlLifecycle"],
            False,
        )
        records = build_pages.load_distributed_records(
            ROOT, json.loads((ROOT / "site" / "inputs.json").read_text(encoding="utf-8"))["catalogPaths"]
        )
        vector_rec = next(r for r in records if r["name"] == "vector")
        stale_meta = {
            "collectedAtUtc": "2026-12-13T00:00:00Z",
            "upstreamRepositories": {},
            "selfBuiltAssetSizes": {
                "vector": {
                    "releaseTag": "vector/v0.0.1-windows.1",
                    "assets": {"vector-v1.0.0-pg19-windows-x64.zip": 999999},
                }
            },
        }
        card_html, _ = build_pages.render_distribution_card(
            vector_rec, "en", ui, desc_i18n, scen_i18n, pg_lc, "2026-12-13", catalog_metadata=stale_meta
        )
        self.assertNotIn("asset-size", card_html)
        self.assertNotIn("Package size", card_html)


if __name__ == "__main__":
    main()
