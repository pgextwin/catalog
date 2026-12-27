"""Unit tests for build_registry_candidate.py + compile_feed.py end-to-end integration."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from build_registry_candidate import DEFAULT_BUILD_REPO_ID, DEFAULT_CATALOG_REPO_ID, build_registry
from compile_feed import InvalidRegistry, compile_feed

SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64
SHA_D = "d" * 64
COMMIT = "1" * 40


def sample_central_inventory() -> dict:
    return {
        "packages": [
            {
                "name": "plpgsql_check",
                "displayName": "plpgsql_check",
                "summary": "Linter for PL/pgSQL functions.",
                "category": "extensions",
                "routes": [
                    {
                        "providerId": "pgextwin-build",
                        "priority": 10,
                        "pgMajors": [15, 16, 17, 18, 19],
                        "release": {
                            "version": "2.12.1",
                            "packagingRevision": 1,
                            "license": "MIT",
                            "evidenceRefs": [
                                {"kind": "license", "url": "https://github.com/okbob/plpgsql_check/blob/v2.12.1/LICENSE", "sha256": SHA_A},
                                {"kind": "provenance", "url": "https://github.com/pgextwin/build/attestations/1", "sha256": SHA_B},
                                {"kind": "sbom", "url": "https://github.com/pgextwin/build/releases/download/plpgsql_check/v2.12.1-windows.1/plpgsql_check.spdx.json", "sha256": SHA_C},
                            ],
                            "assets": [
                                {
                                    "pgMajor": pg,
                                    "architecture": "x64",
                                    "assetKind": "zip",
                                    "aliases": [],
                                    "releaseTag": "plpgsql_check/v2.12.1-windows.1",
                                    "assetName": f"plpgsql_check-2.12.1-pg{pg}-windows-x64.zip",
                                    "downloadUrl": f"https://github.com/pgextwin/build/releases/download/plpgsql_check/v2.12.1-windows.1/plpgsql_check-2.12.1-pg{pg}-windows-x64.zip",
                                    "sha256": SHA_D,
                                    "bytes": 65536,
                                    "zipProfile": "standard",
                                    "repositoryId": DEFAULT_BUILD_REPO_ID,
                                    "releaseId": 900001,
                                    "assetId": 800000 + pg,
                                }
                                for pg in (15, 16, 17, 18, 19)
                            ],
                        },
                    }
                ],
            }
        ]
    }


def sample_external_inventory() -> dict:
    return {
        "providers": [
            {
                "id": "osgeo-postgis",
                "origin": "external",
                "sourceUrl": "https://download-cache.osgeo.org/postgis/windows/",
                "githubRepository": None,
                "githubRepositoryId": None,
                "hosts": ["download-cache.osgeo.org"],
            }
        ],
        "packages": [
            {
                "name": "postgis",
                "displayName": "PostGIS",
                "summary": "Spatial database extender.",
                "category": "spatial",
                "routes": [
                    {
                        "providerId": "osgeo-postgis",
                        "priority": 10,
                        "pgMajors": [18],
                        "release": {
                            "version": "3.6.0",
                            "packagingRevision": 1,
                            "license": "GPL-2.0-or-later",
                            "evidenceRefs": [
                                {"kind": "license", "url": "https://github.com/postgis/postgis/blob/3.6.0/LICENSE.TXT", "sha256": SHA_A},
                                {"kind": "upstream", "url": "https://download-cache.osgeo.org/postgis/windows/pg18/", "sha256": SHA_B},
                                {"kind": "original-get", "url": "https://download-cache.osgeo.org/postgis/windows/pg18/postgis-bundle-pg18-3.6.0x64.zip", "sha256": SHA_C},
                            ],
                            "assets": [
                                {
                                    "pgMajor": 18,
                                    "architecture": "x64",
                                    "assetKind": "zip",
                                    "aliases": [
                                        {"name": "pgrouting", "version": "3.8.0"},
                                        {"name": "pg_sphere", "version": "1.5.1"},
                                    ],
                                    "releaseTag": "3.6.0",
                                    "assetName": "postgis-bundle-pg18-3.6.0x64.zip",
                                    "downloadUrl": "https://download-cache.osgeo.org/postgis/windows/pg18/postgis-bundle-pg18-3.6.0x64.zip",
                                    "sha256": SHA_D,
                                    "bytes": 1048576,
                                    "zipProfile": "large-bundle",
                                    "repositoryId": None,
                                    "releaseId": None,
                                    "assetId": None,
                                }
                            ],
                        },
                    }
                ],
            }
        ],
    }


class BuildRegistryCandidateTests(unittest.TestCase):
    def test_builds_and_compiles_central_plus_external(self) -> None:
        reg = build_registry(
            central_inventory=sample_central_inventory(),
            external_inventory=sample_external_inventory(),
            build_repository_id=DEFAULT_BUILD_REPO_ID,
            supported_pg_majors=[15, 16, 17, 18, 19],
            reviewed_by="pgextwin-owner",
            reviewed_at="2026-12-28",
        )
        feed = compile_feed(
            reg,
            catalog_commit=COMMIT,
            catalog_repository_id=DEFAULT_CATALOG_REPO_ID,
            build_repository_id=DEFAULT_BUILD_REPO_ID,
        )
        self.assertEqual(feed["catalogRepositoryId"], DEFAULT_CATALOG_REPO_ID)
        self.assertEqual(feed["buildRepositoryId"], DEFAULT_BUILD_REPO_ID)
        self.assertEqual(len(feed["items"]), 6)

    def test_missing_release_id_fails_closed(self) -> None:
        broken = sample_central_inventory()
        broken["packages"][0]["routes"][0]["release"]["assets"][0]["releaseId"] = None
        reg = build_registry(
            central_inventory=broken,
            external_inventory=None,
            build_repository_id=DEFAULT_BUILD_REPO_ID,
            supported_pg_majors=[15, 16, 17, 18, 19],
            reviewed_by="pgextwin-owner",
            reviewed_at="2026-12-28",
        )
        with self.assertRaises(InvalidRegistry):
            compile_feed(
                reg,
                catalog_commit=COMMIT,
                catalog_repository_id=DEFAULT_CATALOG_REPO_ID,
                build_repository_id=DEFAULT_BUILD_REPO_ID,
            )

    def test_cli_end_to_end_and_compile_feed_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            c_path = base / "central.json"
            e_path = base / "external.json"
            r_path = base / "registry.json"
            f_path = base / "catalog-latest.json"
            c_path.write_text(json.dumps(sample_central_inventory()), encoding="utf-8")
            e_path.write_text(json.dumps(sample_external_inventory()), encoding="utf-8")
            res1 = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "build_registry_candidate.py"),
                    "--central-inventory",
                    str(c_path),
                    "--external-inventory",
                    str(e_path),
                    "--reviewed-by",
                    "pgextwin-owner",
                    "--reviewed-at",
                    "2026-12-28",
                    "--output",
                    str(r_path),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res1.returncode, 0, res1.stderr)
            self.assertIn("REGISTRY_CANDIDATE_OK packages=2 items=6", res1.stdout)
            res2 = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "compile_feed.py"),
                    "--registry",
                    str(r_path),
                    "--catalog-commit",
                    COMMIT,
                    "--catalog-repository-id",
                    str(DEFAULT_CATALOG_REPO_ID),
                    "--build-repository-id",
                    str(DEFAULT_BUILD_REPO_ID),
                    "--output",
                    str(f_path),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertIn("CANDIDATE_ONLY items=6", res2.stdout)


if __name__ == "__main__":
    unittest.main()
