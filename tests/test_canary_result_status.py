#!/usr/bin/env python3
"""Unit tests for P1-3 canary 4-way classification and publication-diff manifest targets."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from scripts import canary_result_status as crs

ROOT = Path(__file__).resolve().parents[1]


class CanaryResultStatusTests(unittest.TestCase):
    def test_executed_pass_requires_both_live_fetch_jobs_success(self):
        res = crs.classify_canary_result(
            publication_ready=True,
            publication_reason="published",
            anonymous_result="success",
            authenticated_result="success",
        )
        self.assertEqual(res["status"], crs.STATUS_EXECUTED_PASS)
        self.assertTrue(res["liveFetchVerified"])
        self.assertFalse(res["shouldFail"])

    def test_skipped_never_counts_as_live_fetch_pass(self):
        for anon, auth in (
            ("skipped", "skipped"),
            ("success", "skipped"),
            ("skipped", "success"),
            ("failure", "success"),
            ("cancelled", "success"),
        ):
            with self.subTest(anon=anon, auth=auth):
                res = crs.classify_canary_result(
                    publication_ready=True,
                    publication_reason="published",
                    anonymous_result=anon,
                    authenticated_result=auth,
                )
                self.assertEqual(res["status"], crs.STATUS_UNVERIFIED)
                self.assertFalse(res["liveFetchVerified"])
                self.assertTrue(res["shouldFail"])

    def test_reused_and_out_of_scope_and_unverified_when_not_ready(self):
        reused = crs.classify_canary_result(
            publication_ready=False,
            publication_reason="reused",
            anonymous_result="skipped",
            authenticated_result="skipped",
        )
        self.assertEqual(reused["status"], crs.STATUS_REUSED)
        self.assertFalse(reused["liveFetchVerified"])
        self.assertFalse(reused["shouldFail"])

        oos = crs.classify_canary_result(
            publication_ready=False,
            publication_reason="out_of_scope",
            anonymous_result="skipped",
            authenticated_result="skipped",
        )
        self.assertEqual(oos["status"], crs.STATUS_OUT_OF_SCOPE)
        self.assertFalse(oos["liveFetchVerified"])
        self.assertFalse(oos["shouldFail"])

        unv = crs.classify_canary_result(
            publication_ready=False,
            publication_reason="unverified_failure",
            anonymous_result="skipped",
            authenticated_result="skipped",
        )
        self.assertEqual(unv["status"], crs.STATUS_UNVERIFIED)
        self.assertFalse(unv["liveFetchVerified"])
        self.assertFalse(unv["shouldFail"])

    def test_manifest_diff_generates_targets_from_publication_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            pkg_dir = Path(tmp) / "packages"
            pkg_dir.mkdir()
            # 1. Central extension up to date
            (pkg_dir / "hypopg.json").write_text(json.dumps({
                "name": "hypopg",
                "repository": "pgextwin/hypopg",
                "latestReleaseId": 100,
                "releases": [{
                    "releaseId": 100,
                    "releaseTag": "hypopg/v1.4.6-windows.1",
                    "repository": "pgextwin/build",
                    "packages": [{"pgMajor": "15"}, {"pgMajor": "18"}],
                }],
            }), encoding="utf-8")
            # 2. Central extension with tag mismatch (new publication)
            (pkg_dir / "pgq.json").write_text(json.dumps({
                "name": "pgq",
                "repository": "pgextwin/build",
                "latestReleaseId": 200,
                "releases": [{
                    "releaseId": 200,
                    "releaseTag": "pgq/v3.5.3-windows.1",
                    "repository": "pgextwin/build",
                    "packages": [{"pgMajor": "15"}, {"pgMajor": "16"}, {"pgMajor": "19"}],
                }],
            }), encoding="utf-8")
            # 3. Central extension missing from manifest
            (pkg_dir / "timescaledb.json").write_text(json.dumps({
                "name": "timescaledb",
                "repository": "pgextwin/build",
                "latestReleaseId": 300,
                "releases": [{
                    "releaseId": 300,
                    "releaseTag": "timescaledb/v2.32.2-windows.1",
                    "repository": "pgextwin/build",
                    "packages": [{"pgMajor": "16"}, {"pgMajor": "17"}, {"pgMajor": "18"}],
                }],
            }), encoding="utf-8")
            # 4. Legacy non-central extension (ignored)
            (pkg_dir / "legacy_ext.json").write_text(json.dumps({
                "name": "legacy_ext",
                "repository": "pgextwin/legacy_ext",
                "latestReleaseId": 400,
                "releases": [{
                    "releaseId": 400,
                    "releaseTag": "v1.0.0-windows.1",
                    "repository": "pgextwin/legacy_ext",
                    "packages": [{"pgMajor": "15"}],
                }],
            }), encoding="utf-8")

            manifests = [
                {"extension": "hypopg", "od01Tag": "hypopg/v1.4.6-windows.1", "stageStatus": "COMPLETE_T0_T3"},
                {"extension": "pgq", "od01Tag": "pgq/v3.5.2-windows.1", "stageStatus": "COMPLETE_T0_T3"},
                {"extension": "obsolete_ext", "od01Tag": "obsolete_ext/v0.1.0-windows.1", "stageStatus": "COMPLETE_T0_T3"},
            ]

            diff = crs.compute_manifest_update_targets(pkg_dir, manifests)
            self.assertEqual(diff["centralExtensionCount"], 3)
            self.assertEqual(diff["upToDateCount"], 1)
            self.assertEqual(diff["updateTargetCount"], 2)
            self.assertEqual(diff["staleManifestExtensions"], ["obsolete_ext"])
            by_ext = {t["extension"]: t for t in diff["updateTargets"]}
            self.assertEqual(by_ext["pgq"]["action"], "UPDATE_MANIFEST")
            self.assertEqual(by_ext["pgq"]["reason"], "tag_mismatch")
            self.assertEqual(by_ext["pgq"]["manifestTag"], "pgq/v3.5.2-windows.1")
            self.assertEqual(by_ext["pgq"]["publishedTag"], "pgq/v3.5.3-windows.1")
            self.assertEqual(by_ext["timescaledb"]["action"], "CREATE_MANIFEST")
            self.assertEqual(by_ext["timescaledb"]["reason"], "missing_manifest")
            self.assertEqual(by_ext["timescaledb"]["pgMajors"], ["16", "17", "18"])

    def test_canary_workflow_wires_4way_classifier(self):
        wf_text = (ROOT / ".github/workflows/cli-authenticated-latest-canary.yml").read_text(encoding="utf-8")
        self.assertIn("scripts/canary_result_status.py classify", wf_text)
        self.assertIn("EXECUTED_PASS / REUSED / OUT_OF_SCOPE / UNVERIFIED", wf_text)
        self.assertIn("reason=out_of_scope", wf_text)


    def test_workflow_run_chains_scoped_to_main_and_canary_deduplicated(self):
        root = Path(__file__).resolve().parents[1]
        for wf in (
            ".github/workflows/cli-signed-catalog-feed.yml",
            ".github/workflows/external-public-get-e2e.yml",
            ".github/workflows/auto-merge-verified-release.yml",
            ".github/workflows/cli-authenticated-latest-canary.yml",
        ):
            text = (root / wf).read_text(encoding="utf-8")
            self.assertIn("branches: [main]", text, f"{wf} must scope workflow_run to main")
        canary = (root / ".github/workflows/cli-authenticated-latest-canary.yml").read_text(encoding="utf-8")
        self.assertIn("group: pgextwin-cli-latest-canary-${{ github.event.workflow_run.head_sha }}", canary)
        self.assertIn("github.event.workflow_run.run_attempt == 1", canary)
        self.assertIn("needs.publication.result != 'skipped'", canary)

if __name__ == "__main__":
    unittest.main()
