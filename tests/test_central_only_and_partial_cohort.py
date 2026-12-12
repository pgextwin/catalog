#!/usr/bin/env python3
"""Tests for central-only repository support and Option A v3 feed partial-cohort exclusion."""
from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from jsonschema import Draft202012Validator, FormatChecker

from scripts import (
    build_pages,
    catalog_auto_delta,
    catalog_release_drift,
    cli_signed_feed,
    identity_records,
    package_ledger,
    validate_catalog,
    validate_landscape,
    verified_release_record,
    verify_signed_fleet_release,
)

ROOT = Path(__file__).resolve().parents[1]
CENTRAL_REPO = package_ledger.CENTRAL_REPOSITORY
CENTRAL_REPO_ID = package_ledger.CENTRAL_REPOSITORY_ID
SHA_A = "a" * 40
SHA_B = "b" * 40
DIGEST_17 = "1" * 64
DIGEST_18 = "2" * 64
DIGEST_19 = "3" * 64
SBOM_17 = "4" * 64
SBOM_18 = "5" * 64
SBOM_19 = "6" * 64


def make_central_only_identity(
    name: str = "pg_synth_central",
    *,
    central_only: bool = True,
    repository: str | None = None,
    registration_source: str = "first-release-registry",
) -> dict:
    dist: dict = {
        "repository": repository if repository is not None else (CENTRAL_REPO if central_only else f"pgextwin/{name}"),
        "license": "PostgreSQL",
        "ledgerPath": f"packages/{name}.json",
    }
    if central_only:
        dist["centralOnly"] = True
    return {
        "schemaVersion": 1,
        "name": name,
        "upstreamRepository": f"example/{name}",
        "description": "Synthetic central-only extension for testing",
        "intake": {
            "class": "distributed",
            "distributionAllowed": True,
            "registrationSource": registration_source,
            "expectedUpstreamRepository": f"example/{name}",
            "sealedUpstream": True,
        },
        "distribution": dist,
        "research": {
            "lastReviewed": "2026-12-08",
            "evidenceUrls": [
                f"https://github.com/example/{name}",
                f"https://github.com/pgextwin/build/releases/tag/{name}/v1.0.0-windows.1",
            ],
            "windowsBinarySources": [],
        },
    }


def make_central_only_ledger(
    name: str = "pg_synth_central",
    *,
    majors: tuple[str, ...] = ("17", "18", "19"),
    top_repo: str = CENTRAL_REPO,
    top_repo_id: int = CENTRAL_REPO_ID,
    row_repo: str | None = CENTRAL_REPO,
    row_repo_id: int | None = CENTRAL_REPO_ID,
    tag: str | None = None,
    capabilities_repo: str = CENTRAL_REPO,
) -> dict:
    tag = tag or f"{name}/v1.0.0-windows.1"
    digests = {"14": "0" * 64, "15": "7" * 64, "16": "8" * 64, "17": DIGEST_17, "18": DIGEST_18, "19": DIGEST_19, "20": "9" * 64}
    sboms = {"14": "a" * 64, "15": "b" * 64, "16": "c" * 64, "17": SBOM_17, "18": SBOM_18, "19": SBOM_19, "20": "d" * 64}
    packages = []
    for idx, major in enumerate(majors, start=1):
        asset = f"{name}-v1.0.0-pg{major}-windows-x64.zip"
        sbom_asset = f"{name}-v1.0.0-pg{major}-windows-x64.spdx.json"
        packages.append(
            {
                "pgMajor": major,
                "version": "1.0.0",
                "asset": asset,
                "assetId": 990000000 + idx,
                "sha256": digests[major],
                "license": {
                    "name": "PostgreSQL",
                    "evidenceUrls": [
                        f"https://github.com/pgextwin/build/blob/{SHA_A}/extensions/{name}/licenses/LICENSE"
                    ],
                },
                "evidence": {
                    "buildProvenanceAttestation": {"available": True},
                    "sbom": {
                        "available": True,
                        "asset": sbom_asset,
                        "downloadUrl": f"https://github.com/{CENTRAL_REPO}/releases/download/{tag}/{sbom_asset}",
                        "sha256": sboms[major],
                    },
                    "sbomAttestation": {"available": True},
                    "vulnerabilityReport": {"available": False},
                },
            }
        )
    rel: dict = {
        "releaseTag": tag,
        "releaseId": 990000000,
        "publishedAt": "2026-12-08T15:55:10Z",
        "checksumsAsset": "SHA256SUMS.txt",
        "packages": packages,
    }
    if row_repo is not None:
        rel["repository"] = row_repo
    if row_repo_id is not None:
        rel["repositoryId"] = row_repo_id
    return {
        "schemaVersion": 1,
        "name": name,
        "displayName": name,
        "description": "Synthetic central-only extension for testing",
        "repository": top_repo,
        "license": "PostgreSQL",
        "architecture": "x64",
        "runtime": {
            "sharedPreloadLibraries": [name],
            "requirements": {
                "extensionCreation": "required",
                "preload": "shared",
                "backgroundWorker": False,
                "clientExecutable": {"required": False, "packagePaths": []},
            },
        },
        "capabilities": {
            "testContractVersion": 2,
            "coverage": {
                "createExtension": "covered",
                "backgroundWorker": "not-applicable",
                "clientExecutable": "not-applicable",
                "serverLogAssertions": "not-covered",
                "upgrade": "not-covered",
            },
            "functionalScenarios": [
                {
                    "id": "basic-check",
                    "description": "Verify extension loads and answers a basic query.",
                    "evidence": ["sql-result"],
                }
            ],
        },
        "capabilitiesSource": {
            "repository": capabilities_repo,
            "path": f"extensions/{name}/tests/test-contract.json",
            "commit": SHA_A,
        },
        "upstream": {"repository": f"example/{name}"},
        "repositoryId": top_repo_id,
        "latestReleaseId": 990000000,
        "unavailableMajors": [],
        "releases": [rel],
    }


class CentralOnlySupportTests(unittest.TestCase):
    def _copy_catalog(self, dest: Path) -> Path:
        for directory in ("config", "packages", "identities", "schema"):
            shutil.copytree(ROOT / directory, dest / directory)
        shutil.copy2(ROOT / "index.json", dest / "index.json")
        return dest

    def _add_extension(self, root: Path, identity: dict, ledger: dict) -> None:
        name = identity["name"]
        (root / "identities" / f"{name}.json").write_bytes(package_ledger.json_bytes(identity))
        (root / "packages" / f"{name}.json").write_bytes(package_ledger.json_bytes(ledger))
        identities = {
            p.stem: package_ledger.read_record(p)
            for p in sorted((root / "identities").glob("*.json"))
        }
        v3_index = identity_records.build_index_v3(identities)
        (root / "index.json").write_bytes(package_ledger.json_bytes(v3_index))

    def test_identity_schema_enforces_explicit_central_only_marker(self):
        schema = json.loads((ROOT / "schema" / "identity.schema.json").read_text("utf-8"))
        validator = Draft202012Validator(schema, format_checker=FormatChecker())

        valid = make_central_only_identity(central_only=True)
        self.assertEqual(list(validator.iter_errors(valid)), [])

        # Missing centralOnly marker with pgextwin/build must be rejected by schema.
        missing_marker = make_central_only_identity(central_only=False, repository=CENTRAL_REPO)
        self.assertTrue(list(validator.iter_errors(missing_marker)))

        # centralOnly=true with per-extension repo must be rejected by schema.
        wrong_repo = make_central_only_identity(central_only=True, repository="pgextwin/pg_synth_central")
        self.assertTrue(list(validator.iter_errors(wrong_repo)))

        # centralOnly=false with pgextwin/build must be rejected by schema.
        false_marker = make_central_only_identity(central_only=False, repository=CENTRAL_REPO)
        false_marker["distribution"]["centralOnly"] = False
        self.assertTrue(list(validator.iter_errors(false_marker)))

    def test_package_ledger_accepts_central_only_and_rejects_unmarked_or_mismatched(self):
        ledger = make_central_only_ledger()
        rel = ledger["releases"][0]

        # Without central_only=True, top-level pgextwin/build fails closed.
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.resolve_release_source(ledger, rel)
        self.assertEqual(ctx.exception.code, "V04_REPOSITORY_MISMATCH")
        with self.assertRaises(package_ledger.LedgerTripleError):
            package_ledger.validate_ledger_semantics(ledger, expected_name="pg_synth_central")
        self.assertEqual(package_ledger.classify_release_route(ledger, rel), "H-07")

        # With central_only=True, central-only ledger succeeds cleanly.
        src = package_ledger.resolve_release_source(ledger, rel, central_only=True)
        self.assertEqual(src.route, "central")
        self.assertEqual(src.repository, CENTRAL_REPO)
        self.assertEqual(src.repository_id, CENTRAL_REPO_ID)
        sources = package_ledger.validate_ledger_semantics(
            ledger, expected_name="pg_synth_central", central_only=True
        )
        self.assertEqual([s.route for s in sources], ["central"])
        self.assertEqual(
            package_ledger.classify_release_route(ledger, rel, central_only=True), "H-02"
        )
        view = package_ledger.website_record(ledger, central_only=True)
        self.assertEqual(view["repository"], CENTRAL_REPO)

        # Central-only rejects wrong repositoryId, legacy top-level repo, or omitted row repo.
        bad_id = make_central_only_ledger(top_repo_id=12345)
        with self.assertRaises(package_ledger.LedgerTripleError):
            package_ledger.validate_ledger_semantics(bad_id, expected_name="pg_synth_central", central_only=True)

        bad_top = make_central_only_ledger(top_repo="pgextwin/pg_synth_central")
        with self.assertRaises(package_ledger.LedgerTripleError):
            package_ledger.validate_ledger_semantics(bad_top, expected_name="pg_synth_central", central_only=True)

        omitted_row = make_central_only_ledger(row_repo=None, row_repo_id=None, tag="v1.0.0-windows.1")
        with self.assertRaises(package_ledger.LedgerTripleError):
            package_ledger.resolve_release_source(omitted_row, omitted_row["releases"][0], central_only=True)
        self.assertEqual(
            package_ledger.classify_release_route(omitted_row, omitted_row["releases"][0], central_only=True),
            "H-07",
        )

    def test_validate_catalog_landscape_and_pages_support_central_only_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_catalog(Path(tmp))
            identity = make_central_only_identity()
            ledger = make_central_only_ledger()
            self._add_extension(root, identity, ledger)

            errors, count = validate_catalog.validate_catalog(verify_remote=False, root=root)
            self.assertEqual(errors, [])
            self.assertEqual(count, 51)
            self.assertEqual(validate_landscape.validate_landscape(root), [])

            records = build_pages.load_distributed_records(
                root,
                {"index": "index.json", "identitiesDir": "identities", "packagesDir": "packages"},
            )
            synth = next(r for r in records if r["name"] == "pg_synth_central")
            self.assertEqual(synth["repository"], CENTRAL_REPO)
            self.assertEqual(sorted(synth["postgresql"].keys()), ["17", "18", "19"])

            # Removing centralOnly from identity while ledger stays pgextwin/build must fail closed everywhere.
            bad_id = copy.deepcopy(identity)
            del bad_id["distribution"]["centralOnly"]
            (root / "identities" / "pg_synth_central.json").write_bytes(package_ledger.json_bytes(bad_id))
            vc_errors, _ = validate_catalog.validate_catalog(verify_remote=False, root=root)
            self.assertTrue(vc_errors)
            self.assertTrue(validate_landscape.validate_landscape(root))
            with self.assertRaises(ValueError):
                build_pages.load_distributed_records(
                    root,
                    {"index": "index.json", "identitiesDir": "identities", "packagesDir": "packages"},
                )

            # Historical-core extension (hypopg) cannot opt into centralOnly.
            (root / "identities" / "pg_synth_central.json").write_bytes(package_ledger.json_bytes(identity))
            hypo_id = package_ledger.read_record(root / "identities" / "hypopg.json")
            hypo_id["distribution"]["centralOnly"] = True
            hypo_id["distribution"]["repository"] = CENTRAL_REPO
            (root / "identities" / "hypopg.json").write_bytes(package_ledger.json_bytes(hypo_id))
            vc_errors2, _ = validate_catalog.validate_catalog(verify_remote=False, root=root)
            self.assertTrue(any("centralOnly" in e for e in vc_errors2), vc_errors2)

    def test_verified_release_record_and_auto_delta_and_drift_support_central_only(self):
        identity = make_central_only_identity()
        ledger = make_central_only_ledger()

        with tempfile.TemporaryDirectory() as tmp:
            id_path = Path(tmp) / "pg_synth_central.json"
            id_path.write_bytes(package_ledger.json_bytes(identity))
            read_back = verified_release_record.read_identity(id_path, expected_name="pg_synth_central")
            self.assertTrue(identity_records.is_central_only_identity(read_back))

            # Unmarked identity claiming pgextwin/build is denied.
            bad_path = Path(tmp) / "pg_synth_central.json"
            bad_id = copy.deepcopy(identity)
            del bad_id["distribution"]["centralOnly"]
            bad_path.write_bytes(package_ledger.json_bytes(bad_id))
            with self.assertRaises(verified_release_record.Denied):
                verified_release_record.read_identity(bad_path, expected_name="pg_synth_central")

        with patch.dict(
            verified_release_record.INTAKE_ALLOWED,
            {"pg_synth_central": "example/pg_synth_central"},
        ), patch.dict(
            verified_release_record.FIRST_RELEASE_SOURCES,
            {"pg_synth_central": "example/pg_synth_central"},
        ), patch.dict(
            verified_release_record.DISTRIBUTED_IDENTITIES,
            {"pg_synth_central": identity},
        ):
            cand = verified_release_record.candidate_from_identity_and_ledger(identity, ledger)
            self.assertEqual(cand["repository"], CENTRAL_REPO)

            # Auto-delta routes both initial and existing central-only extensions to pgextwin/build.
            self.assertEqual(
                catalog_auto_delta.release_source_repository("pg_synth_central", None, identity=identity),
                CENTRAL_REPO,
            )
            self.assertEqual(
                catalog_auto_delta.release_source_repository("pg_synth_central", ledger, identity=identity),
                CENTRAL_REPO,
            )
            # Without centralOnly identity, a ledger claiming pgextwin/build fails closed in auto-delta.
            with self.assertRaises(catalog_auto_delta.Denied):
                catalog_auto_delta.release_source_repository(
                    "pg_synth_central",
                    ledger,
                    identity=make_central_only_identity(central_only=False),
                )

            # Drift classifier supports central-only when explicit identity is supplied, fails closed without it.
            releases = [
                {
                    "tag_name": "hypopg/v1.4.6-windows.1",
                    "draft": False,
                    "prerelease": False,
                    "published_at": "2026-12-07T02:49:29Z",
                    "target_commitish": SHA_B,
                    "assets": [{"name": "other.zip"}],
                },
                {
                    "tag_name": "pg_synth_central/v1.0.0-windows.1",
                    "draft": False,
                    "prerelease": False,
                    "published_at": "2026-12-08T15:55:10Z",
                    "target_commitish": SHA_A,
                    "assets": [{"name": "pg_synth_central-v1.0.0-pg17-windows-x64.zip"}],
                },
            ]
            with patch.dict(
                catalog_release_drift.INTAKE_ALLOWED,
                {"pg_synth_central": "example/pg_synth_central"},
            ):
                res = catalog_release_drift.classify(ledger, releases, identity=identity)
                self.assertEqual(res["status"], "NO_CHANGE")
                self.assertEqual(res["repository"], CENTRAL_REPO)
                with self.assertRaises(catalog_release_drift.Denied):
                    catalog_release_drift.classify(ledger, releases, identity=None)

    def test_verify_signed_fleet_release_skips_per_extension_repo_api_only_for_central_only(self):
        # Verify the conditional in verify_signed_fleet_release.generate() directly:
        # central_only extensions do not fetch repos/pgextwin/<name>, while legacy-repo
        # extensions on the central route still require repos/pgextwin/<name>.
        src = (ROOT / "scripts" / "verify_signed_fleet_release.py").read_text("utf-8")
        self.assertIn("central_only = identity_records.is_central_only_identity(identity_doc)", src)
        self.assertIn("if central_only:\n        repository_id = package_ledger.CENTRAL_REPOSITORY_ID", src)
        self.assertIn('repo_identity = api("repos/" + extension_repo)', src)


class PartialCohortFeedV3Tests(unittest.TestCase):
    def _copy_catalog(self, dest: Path) -> Path:
        for directory in ("config", "packages", "identities", "schema"):
            shutil.copytree(ROOT / directory, dest / directory)
        shutil.copy2(ROOT / "index.json", dest / "index.json")
        return dest

    def _add_extension(self, root: Path, identity: dict, ledger: dict) -> None:
        name = identity["name"]
        (root / "identities" / f"{name}.json").write_bytes(package_ledger.json_bytes(identity))
        (root / "packages" / f"{name}.json").write_bytes(package_ledger.json_bytes(ledger))
        identities = {
            p.stem: package_ledger.read_record(p)
            for p in sorted((root / "identities").glob("*.json"))
        }
        v3_index = identity_records.build_index_v3(identities)
        (root / "index.json").write_bytes(package_ledger.json_bytes(v3_index))

    def test_pg17_19_central_extension_excluded_and_26_baseline_feed_byte_identical(self):
        head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        admissions = package_ledger.git_admissions(ROOT)
        baseline_excluded = []
        baseline_feed = cli_signed_feed.build_feed(
            ROOT, head_sha, load_admission=admissions, excluded_partial_cohort=baseline_excluded
        )
        self.assertEqual(baseline_excluded, [("pg_textsearch", ["15", "16"]), ("timescaledb", ["15"])])
        self.assertEqual(len(baseline_feed["extensions"]), 48)
        baseline_bytes = cli_signed_feed.canonical(baseline_feed)

        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_catalog(Path(tmp))
            self._add_extension(
                root,
                make_central_only_identity("pg_synth_central"),
                make_central_only_ledger("pg_synth_central", majors=("17", "18", "19")),
            )

            excluded = []
            feed = cli_signed_feed.build_feed(
                root, head_sha, load_admission=admissions, excluded_partial_cohort=excluded
            )
            self.assertEqual(
                excluded,
                [("pg_synth_central", ["15", "16"]), ("pg_textsearch", ["15", "16"]), ("timescaledb", ["15"])],
            )
            self.assertEqual(cli_signed_feed.canonical(feed), baseline_bytes)
            self.assertNotIn("pg_synth_central", {e["extension"] for e in feed["extensions"]})
            # Shipped-CLI v0.7.0 safety invariant: every included extension covers all required majors.
            required = set(feed["postgresqlMajors"])
            for entry in feed["extensions"]:
                latest = next(
                    r for r in entry["releases"] if r["releaseTag"] == entry["latestReleaseTag"]
                )
                self.assertTrue(required <= {p["pgMajor"] for p in latest["packages"]})

    def test_cli_entrypoint_logs_excluded_partial_cohort_to_stderr(self):
        head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # Create a minimal git repo with one full-cohort extension (orafce) + one partial-cohort central-only extension.
            repo = tmp_path / "cat"
            repo.mkdir()
            for cmd in (
                ["git", "init", "-b", "main"],
                ["git", "config", "user.name", "Test"],
                ["git", "config", "user.email", "test@example.invalid"],
            ):
                subprocess.check_call(cmd, cwd=repo, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            shutil.copytree(ROOT / "config", repo / "config")
            (repo / "packages").mkdir()
            (repo / "identities").mkdir()
            orafce_ledger = copy.deepcopy(package_ledger.read_record(ROOT / "packages" / "orafce.json"))
            orafce_ledger["releases"] = [copy.deepcopy(package_ledger.current_release(orafce_ledger))]
            (repo / "packages" / "orafce.json").write_bytes(package_ledger.json_bytes(orafce_ledger))
            shutil.copy2(ROOT / "identities" / "orafce.json", repo / "identities" / "orafce.json")
            self._add_extension(
                repo,
                make_central_only_identity("pg_synth_central"),
                make_central_only_ledger("pg_synth_central", majors=("17", "18", "19")),
            )
            subprocess.check_call(["git", "add", "."], cwd=repo, stdout=subprocess.DEVNULL)
            subprocess.check_call(["git", "commit", "-m", "seed"], cwd=repo, stdout=subprocess.DEVNULL)
            sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
            subprocess.check_call(["git", "update-ref", "refs/remotes/origin/main", sha], cwd=repo)

            out_file = tmp_path / "catalog-latest.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "cli_signed_feed.py"),
                    "--catalog",
                    str(repo),
                    "--commit",
                    sha,
                    "--output",
                    str(out_file),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("CATALOG_FEED_EXCLUDED_PARTIAL_COHORT=pg_synth_central MISSING_MAJORS=15,16", proc.stderr)
            self.assertIn("CATALOG_FEED_READY=", proc.stdout)
            emitted = json.loads(out_file.read_text("utf-8"))
            self.assertEqual([e["extension"] for e in emitted["extensions"]], ["orafce"])

    def test_partial_cohort_still_fails_closed_on_malformed_or_unexpected_majors(self):
        head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        admissions = package_ledger.git_admissions(ROOT)

        def run_with_ledger(ledger_doc, identity_doc=None):
            with tempfile.TemporaryDirectory() as tmp:
                root = self._copy_catalog(Path(tmp))
                self._add_extension(
                    root,
                    identity_doc or make_central_only_identity("pg_synth_central"),
                    ledger_doc,
                )
                return cli_signed_feed.build_feed(root, head_sha, load_admission=admissions)

        # 1) Unexpected major outside allowed window (PG20) must still fail closed.
        with self.assertRaises(ValueError):
            run_with_ledger(make_central_only_ledger("pg_synth_central", majors=("17", "18", "20")))

        # 2) Bad digest on partial-cohort extension must still fail closed.
        bad_digest = make_central_only_ledger("pg_synth_central", majors=("17", "18", "19"))
        bad_digest["releases"][0]["packages"][0]["sha256"] = "not-a-sha256"
        with self.assertRaises(ValueError):
            run_with_ledger(bad_digest)

        # 3) Duplicate assetId on partial-cohort extension must still fail closed.
        dup_asset = make_central_only_ledger("pg_synth_central", majors=("17", "18", "19"))
        dup_asset["releases"][0]["packages"][1]["assetId"] = dup_asset["releases"][0]["packages"][0]["assetId"]
        with self.assertRaises(ValueError):
            run_with_ledger(dup_asset)

        # 4) Zero overlap with allowed window (only EOL PG14) must still fail closed.
        with self.assertRaises(ValueError):
            run_with_ledger(make_central_only_ledger("pg_synth_central", majors=("14",)))

        # 5) Unmarked identity claiming pgextwin/build must fail closed.
        unmarked_id = make_central_only_identity("pg_synth_central", central_only=False)
        with self.assertRaises(ValueError):
            run_with_ledger(make_central_only_ledger("pg_synth_central", majors=("17", "18", "19")), unmarked_id)

        # 6) Optional major present ONLY on excluded partial-cohort extension must NOT leak into feed header.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copytree(ROOT / "config", root / "config")
            (root / "packages").mkdir()
            (root / "identities").mkdir()
            # pg_store_plans covers 15..18 only (no PG19).
            sp_ledger = copy.deepcopy(package_ledger.read_record(ROOT / "packages" / "pg_store_plans.json"))
            sp_ledger["releases"] = [copy.deepcopy(package_ledger.current_release(sp_ledger))]
            (root / "packages" / "pg_store_plans.json").write_bytes(package_ledger.json_bytes(sp_ledger))
            shutil.copy2(ROOT / "identities" / "pg_store_plans.json", root / "identities" / "pg_store_plans.json")
            self._add_extension(
                root,
                make_central_only_identity("pg_synth_central"),
                make_central_only_ledger("pg_synth_central", majors=("17", "18", "19")),
            )
            feed = cli_signed_feed.build_feed(root, head_sha, load_admission=admissions)
            self.assertEqual([e["extension"] for e in feed["extensions"]], ["pg_store_plans"])
            self.assertNotIn("optionalPostgresqlMajor", feed)


if __name__ == "__main__":
    unittest.main()
