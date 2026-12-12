"""PR-C1 (F21-08 / M-04) hybrid package ledger schema, validator, and feed test suite.

Covers TC1-01..TC1-22 and mandatory negative cases NC1-01..NC1-28.
"""

import copy
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from jsonschema import Draft202012Validator, FormatChecker, ValidationError
from referencing import Registry, Resource

from scripts import cli_signed_feed, package_ledger, release_inventory

ROOT = Path(__file__).resolve().parents[1]
VALIDATE_SPEC = importlib.util.spec_from_file_location(
    "validate_catalog_hybrid_under_test", ROOT / "scripts" / "validate_catalog.py"
)
validate_catalog = importlib.util.module_from_spec(VALIDATE_SPEC)
sys.modules[VALIDATE_SPEC.name] = validate_catalog
VALIDATE_SPEC.loader.exec_module(validate_catalog)

CENTRAL_REPO = "pgextwin/build"
CENTRAL_REPO_ID = 1405931353
COMMIT_A = "a" * 40
COMMIT_B = "b" * 40
COMMIT_C = "c" * 40
SHA_1 = "1" * 64
SHA_2 = "2" * 64
SHA_3 = "3" * 64
SHA_4 = "4" * 64


def make_central_marker(
    *,
    extension: str,
    od01_tag: str,
    protected_main_sha: str,
    k3_verified: bool = True,
    pg_major: str = "15",
) -> str:
    payload = {
        "extension": extension,
        "k3AdmissionVerified": k3_verified,
        "od01Tag": od01_tag,
        "pgMajor": pg_major,
        "protectedMainSha": protected_main_sha,
        "signingRunAttempt": 1,
        "signingRunId": 987654321,
        "zipSha256": [SHA_1],
    }
    return "Central signed release\n" + package_ledger.CENTRAL_PROVENANCE_PREFIX + json.dumps(
        payload, sort_keys=True
    )


def make_legacy_marker(
    *,
    repository: str,
    release_tag: str,
    packaging_commit: str,
) -> str:
    payload = {
        "schemaVersion": 1,
        "authorizationMode": "automatic-schedule",
        "repository": repository,
        "releaseTag": release_tag,
        "packagingCommit": packaging_commit,
        "sourceRunId": 111111,
        "sourceRunAttempt": 1,
        "sourceWorkflow": ".github/workflows/update-watch.yml",
        "publisherRepository": CENTRAL_REPO,
        "publisherRunId": 222222,
        "publisherRunAttempt": 1,
        "publisherMainSha": COMMIT_B,
        "publisherWorkflow": ".github/workflows/publisher-candidate-intake.yml",
        "publisherAppId": 5451798,
        "approvalProvenance": "INDEPENDENT_LIVE_SCHEDULE_AND_SIGNED_SOURCE",
    }
    return (
        "Legacy signed release\n"
        + package_ledger.LEGACY_PROVENANCE_PREFIX
        + json.dumps(payload, separators=(",", ":"), sort_keys=True)
        + package_ledger.LEGACY_PROVENANCE_SUFFIX
    )


def legacy_only_ledger(ledger: dict) -> dict:
    """Legacy-rows-only view of a ledger.

    All 26 extensions are central after pg_repack's D1, so no live ledger
    still has a legacy latest row; tests that need one use this view. The
    admission block is stripped from the copied rows: it is attached when a
    row is demoted to history, and current_release rejects a latest row
    carrying one, so the view reconstructs each row as it stood while latest.
    """
    rows = [r for r in ledger["releases"] if "repository" not in r]
    out = copy.deepcopy(ledger)
    out["releases"] = rows
    out["latestReleaseId"] = rows[-1]["releaseId"]
    for row in out["releases"]:
        row.pop("admission", None)
        row.pop("legacyInventoryCommit", None)
    # A major covered by the latest legacy row cannot stay listed unavailable
    # (pg_repack: PG14 was marked unavailable when the PG15-19 row superseded
    # the PG14-only row; while that row was latest, unavailableMajors was []).
    covered = {p["pgMajor"] for p in rows[-1]["packages"]}
    out["unavailableMajors"] = [m for m in ledger.get("unavailableMajors", []) if m not in covered]
    return out


def make_hybrid_ledger(
    base_name: str = "pg_permissions",
    *,
    new_version: str = "1.7",
    new_tag_suffix: str = "v1.7-windows.1",
    new_release_id: int = 500000001,
    asset_id_base: int = 880000000,
    admission_commit: str = COMMIT_A,
    per_pg_versions: dict[str, str] | None = None,
) -> tuple[dict, dict]:
    """Build a synthetic hybrid ledger (legacy history row + central latest row) from a real ledger."""
    before = package_ledger.read_record(ROOT / "packages" / f"{base_name}.json")
    after = copy.deepcopy(before)
    old_latest = package_ledger.current_release(after)
    old_latest["admission"] = {"catalogCommit": admission_commit}

    central_tag = f"{base_name}/{new_tag_suffix}"
    new_packages = []
    for idx, old_pkg in enumerate(old_latest["packages"], start=1):
        major = old_pkg["pgMajor"]
        ver = per_pg_versions.get(major, f"{major}.99") if per_pg_versions else new_version
        asset = f"{base_name}-{ver.replace('.', '_')}-pg{major}-windows-x64.zip"
        digest = f"{idx:064x}"
        evidence = copy.deepcopy(old_pkg["evidence"])
        stem = asset.removesuffix(".zip")
        for field, suffix, salt in (
            ("sbom", ".spdx.json", 100),
            ("vulnerabilityReport", ".vulnerabilities.json", 200),
        ):
            state = evidence.get(field)
            if isinstance(state, dict) and state.get("available") is True:
                ev_asset = stem + suffix
                state["asset"] = ev_asset
                state["downloadUrl"] = (
                    f"https://github.com/{CENTRAL_REPO}/releases/download/{central_tag}/{ev_asset}"
                )
                state["sha256"] = f"{idx + salt:064x}"
        pkg = {
            "pgMajor": major,
            "version": ver,
            "asset": asset,
            "assetId": asset_id_base + idx,
            "sha256": digest,
            "license": {
                "name": old_pkg["license"]["name"],
                "evidenceUrls": [
                    f"https://github.com/{CENTRAL_REPO}/blob/{COMMIT_A}/extensions/{base_name}/licenses/LICENSE"
                ],
            },
            "evidence": evidence,
        }
        if "upstreamRef" in old_pkg:
            pkg["upstreamRef"] = f"v{ver}"
        new_packages.append(pkg)

    central_row = {
        "releaseTag": central_tag,
        "releaseId": new_release_id,
        "repository": CENTRAL_REPO,
        "repositoryId": CENTRAL_REPO_ID,
        "publishedAt": "2026-12-02T00:00:00Z",
        "checksumsAsset": "SHA256SUMS.txt",
        "packages": new_packages,
    }
    after["latestReleaseId"] = new_release_id
    after["releases"] = sorted(
        [*after["releases"], central_row], key=lambda rel: rel["releaseTag"]
    )
    return before, after


def make_release_api_payload(
    *,
    repository: str,
    release_row: dict,
    target_commitish: str,
    body: str,
) -> tuple[dict, bytes]:
    tag = release_row["releaseTag"]
    checksum_lines = []
    assets = []
    ev_id = release_row["releaseId"] + 50000
    for pkg in release_row["packages"]:
        name = pkg["asset"]
        digest = pkg["sha256"]
        checksum_lines.append(f"{digest}  {name}")
        assets.append(
            {
                "name": name,
                "id": pkg["assetId"],
                "state": "uploaded",
                "digest": "sha256:" + digest,
                "browser_download_url": f"https://github.com/{repository}/releases/download/{tag}/{name}",
            }
        )
        evidence = pkg.get("evidence") or {}
        for field in ("sbom", "vulnerabilityReport"):
            state = evidence.get(field)
            if isinstance(state, dict) and state.get("available") is True:
                ev_id += 1
                ev_name = state["asset"]
                ev_sha = state["sha256"]
                checksum_lines.append(f"{ev_sha}  {ev_name}")
                assets.append(
                    {
                        "name": ev_name,
                        "id": ev_id,
                        "state": "uploaded",
                        "digest": "sha256:" + ev_sha,
                        "browser_download_url": (
                            f"https://github.com/{repository}/releases/download/{tag}/{ev_name}"
                        ),
                    }
                )
    checksum_bytes = ("\n".join(checksum_lines) + "\n").encode("utf-8")
    assets.append(
        {
            "name": release_row.get("checksumsAsset", "SHA256SUMS.txt"),
            "id": release_row["releaseId"] + 9000,
            "state": "uploaded",
            "size": len(checksum_bytes),
            "digest": "sha256:" + hashlib.sha256(checksum_bytes).hexdigest(),
            "browser_download_url": (
                f"https://github.com/{repository}/releases/download/{tag}/"
                f"{release_row.get('checksumsAsset', 'SHA256SUMS.txt')}"
            ),
        }
    )
    payload = {
        "id": release_row["releaseId"],
        "tag_name": tag,
        "target_commitish": target_commitish,
        "draft": False,
        "prerelease": False,
        "published_at": release_row["publishedAt"],
        "html_url": f"https://github.com/{repository}/releases/tag/{tag}",
        "body": body,
        "assets": assets,
    }
    return payload, checksum_bytes


class PackageLedgerHybridTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ext_schema = json.loads(
            (ROOT / "schema" / "extension.schema.json").read_text(encoding="utf-8")
        )
        cls.ledger_schema = json.loads(
            (ROOT / "schema" / "package-ledger.schema.json").read_text(encoding="utf-8")
        )
        Draft202012Validator.check_schema(cls.ext_schema)
        Draft202012Validator.check_schema(cls.ledger_schema)
        registry = Registry().with_resource(
            cls.ext_schema["$id"], Resource.from_contents(cls.ext_schema)
        )
        cls.ledger_validator = Draft202012Validator(
            cls.ledger_schema, registry=registry, format_checker=FormatChecker()
        )
        cls.ext_validator = Draft202012Validator(
            cls.ext_schema, format_checker=FormatChecker()
        )

    def assert_triple_error(self, expected_code: str, fn, *args, **kwargs):
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(ctx.exception.code, expected_code, str(ctx.exception))

    def test_tc1_01_all_26_real_ledgers_pass_extended_schema_and_semantics(self):
        from scripts import identity_records

        paths = sorted((ROOT / "packages").glob("*.json"))
        self.assertEqual(len(paths), 50)
        for path in paths:
            with self.subTest(ledger=path.name):
                ledger = package_ledger.read_record(path)
                identity = package_ledger.read_record(ROOT / "identities" / path.name)
                central_only = identity_records.is_central_only_identity(identity)
                self.ledger_validator.validate(ledger)
                sources = package_ledger.validate_ledger_semantics(
                    ledger, expected_name=path.stem, central_only=central_only
                )
                if path.stem in {"pg_permissions", "pgaudit", "pgtap", "hypopg", "pg_partman", "plpgsql_check", "orafce", "pg_stat_monitor", "pldebugger", "pg_hint_plan", "pg_repack"}:
                    self.assertEqual({src.route for src in sources}, {"legacy", "central"})
                elif path.stem in {"pg_bigm", "pg_track_settings", "pg_profile", "pg_wait_sampling", "pg_failover_slots", "wal2json", "set_user", "pg_show_plans", "pg_qualstats", "odbc_fdw", "pg_squeeze", "pg_variables", "pg_store_plans", "pg_cron", "pg_ivm", "pg_textsearch", "pgmq", "system_stats", "h3", "duckdb_fdw", "powa", "index_advisor", "rum", "http", "credcheck", "roaringbitmap", "pg_tle", "pg_incremental", "vector", "timeseries", "pg_dbms_metadata", "pgfr_record", "pgfr_analyze", "pg_statviz", "pgfaceting", "pgbouncer_fdw", "pgq", "sslutils", "timescaledb"}:
                    self.assertEqual({src.route for src in sources}, {"central"})
                else:
                    self.assertTrue(all(src.route == "legacy" for src in sources))

    def test_tc1_02_hybrid_ledger_schema_accepts_legacy_history_and_central_latest(self):
        _, hybrid = make_hybrid_ledger("pg_permissions")
        self.ledger_validator.validate(hybrid)
        sources = package_ledger.validate_ledger_semantics(
            hybrid, expected_name="pg_permissions"
        )
        routes = {src.route for src in sources}
        self.assertEqual(routes, {"legacy", "central"})

    def test_tc1_03_pilot_variants_including_per_postgresql_scheme(self):
        # pg_permissions (single version), pg_bigm (single version), pgaudit (perPostgresql)
        for ext, per_pg in (
            ("pg_permissions", None),
            ("pg_bigm", None),
            ("pgaudit", {"15": "1.7.99", "16": "16.99", "17": "17.99", "18": "18.99"}),
        ):
            with self.subTest(extension=ext):
                _, hybrid = make_hybrid_ledger(
                    ext,
                    new_version="9.9",
                    new_tag_suffix="v9.9-windows.1",
                    per_pg_versions=per_pg,
                )
                self.ledger_validator.validate(hybrid)
                package_ledger.validate_ledger_semantics(hybrid, expected_name=ext)
                projected = package_ledger.website_record(hybrid)
                self.ext_validator.validate(projected)
                self.assertEqual(projected["repository"], CENTRAL_REPO)

        # Also test central history + central latest
        _, hybrid = make_hybrid_ledger("pg_permissions", new_version="1.7", new_tag_suffix="v1.7-windows.1")
        hybrid2 = copy.deepcopy(hybrid)
        prev_central = package_ledger.current_release(hybrid2)
        prev_central["admission"] = {"catalogCommit": COMMIT_B}
        next_central = copy.deepcopy(prev_central)
        del next_central["admission"]
        next_central["releaseTag"] = "pg_permissions/v1.8-windows.1"
        next_central["releaseId"] = 500000002
        for idx, pkg in enumerate(next_central["packages"], start=1):
            pkg["version"] = "1.8"
            pkg["asset"] = f"pg_permissions-1_8-pg{pkg['pgMajor']}-windows-x64.zip"
            pkg["assetId"] = 890000000 + idx
            pkg["sha256"] = f"{idx + 10:064x}"
        hybrid2["latestReleaseId"] = 500000002
        hybrid2["releases"] = sorted(
            [*hybrid2["releases"], next_central], key=lambda rel: rel["releaseTag"]
        )
        self.ledger_validator.validate(hybrid2)
        package_ledger.validate_ledger_semantics(hybrid2, expected_name="pg_permissions")

    def test_tc1_04_legacy_rows_preserved_and_mutation_rejected_nc1_15_nc1_16(self):
        before, hybrid = make_hybrid_ledger("pg_permissions")
        package_ledger.assert_legacy_rows_preserved(before, hybrid)

        # NC1-15: mutating legacy row sha256 or adding repository fields must fail
        mutated_sha = copy.deepcopy(hybrid)
        old_row = [r for r in mutated_sha["releases"] if "repository" not in r][0]
        old_row["packages"][0]["sha256"] = SHA_4
        self.assert_triple_error(
            "C1_LEGACY_ROW_MUTATION_FORBIDDEN",
            package_ledger.assert_legacy_rows_preserved,
            before,
            mutated_sha,
        )

        mutated_repo = copy.deepcopy(hybrid)
        old_row2 = [r for r in mutated_repo["releases"] if "repository" not in r][0]
        old_row2["repository"] = "pgextwin/pg_permissions"
        old_row2["repositoryId"] = before["repositoryId"]
        self.assert_triple_error(
            "C1_LEGACY_ROW_MUTATION_FORBIDDEN",
            package_ledger.assert_legacy_rows_preserved,
            before,
            mutated_repo,
        )

        # NC1-16: latest row carrying admission or legacyInventoryCommit is rejected
        for forbidden_key, val in (
            ("admission", {"catalogCommit": COMMIT_A}),
            ("legacyInventoryCommit", COMMIT_A),
        ):
            with self.subTest(forbidden_key=forbidden_key):
                bad_latest = copy.deepcopy(hybrid)
                latest_row = [
                    r for r in bad_latest["releases"] if r["releaseId"] == bad_latest["latestReleaseId"]
                ][0]
                latest_row[forbidden_key] = val
                with self.assertRaises(ValueError):
                    package_ledger.current_release(bad_latest)

    def test_tc1_05_resolve_release_source_and_v04_negatives_nc1_01_to_nc1_03(self):
        _, hybrid = make_hybrid_ledger("pg_permissions")
        legacy_row = [r for r in hybrid["releases"] if "repository" not in r][0]
        central_row = package_ledger.current_release(hybrid)

        legacy_src = package_ledger.resolve_release_source(hybrid, legacy_row)
        self.assertEqual(legacy_src.route, "legacy")
        self.assertEqual(legacy_src.repository, "pgextwin/pg_permissions")
        self.assertTrue(legacy_src.inferred_from_top_level)

        explicit_legacy = copy.deepcopy(legacy_row)
        explicit_legacy["repository"] = "pgextwin/pg_permissions"
        explicit_legacy["repositoryId"] = hybrid["repositoryId"]
        explicit_src = package_ledger.resolve_release_source(hybrid, explicit_legacy)
        self.assertEqual(explicit_src.route, "legacy")
        self.assertFalse(explicit_src.inferred_from_top_level)

        central_src = package_ledger.resolve_release_source(hybrid, central_row)
        self.assertEqual(central_src.route, "central")
        self.assertEqual(central_src.repository, CENTRAL_REPO)
        self.assertEqual(central_src.repository_id, CENTRAL_REPO_ID)

        # NC1-01: partial pair (only repository or only repositoryId)
        for drop_key in ("repository", "repositoryId"):
            with self.subTest(case="NC1-01", drop=drop_key):
                bad = copy.deepcopy(hybrid)
                row = package_ledger.current_release(bad)
                del row[drop_key]
                with self.assertRaises(ValidationError):
                    self.ledger_validator.validate(bad)
                self.assert_triple_error(
                    "V04_REPOSITORY_MISMATCH",
                    package_ledger.resolve_release_source,
                    bad,
                    row,
                )

        # NC1-02: forged repositoryId for pgextwin/build
        bad_id = copy.deepcopy(hybrid)
        row_id = package_ledger.current_release(bad_id)
        row_id["repositoryId"] = 999999
        with self.assertRaises(ValidationError):
            self.ledger_validator.validate(bad_id)
        self.assert_triple_error(
            "V04_REPOSITORY_MISMATCH",
            package_ledger.resolve_release_source,
            bad_id,
            row_id,
        )

        # NC1-03: foreign extension repository
        bad_repo = copy.deepcopy(hybrid)
        row_repo = package_ledger.current_release(bad_repo)
        row_repo["repository"] = "pgextwin/pg_bigm"
        row_repo["releaseTag"] = "v1.2-windows.1"
        self.assert_triple_error(
            "V04_REPOSITORY_MISMATCH",
            package_ledger.resolve_release_source,
            bad_repo,
            row_repo,
        )

    def test_tc1_06_validate_release_tag_and_v06_negatives_nc1_08_to_nc1_12(self):
        self.assertEqual(
            release_inventory.validate_release_tag(
                CENTRAL_REPO, "pg_permissions/v1.7-windows.1", extension="pg_permissions"
            ),
            "pg_permissions",
        )
        self.assertEqual(
            release_inventory.validate_release_tag(
                "pgextwin/pg_permissions", "v1.6-windows.1", extension="pg_permissions"
            ),
            "pg_permissions",
        )

        _, hybrid = make_hybrid_ledger("pg_permissions")

        # NC1-08: central repo with unprefixed legacy tag
        bad_nc08 = copy.deepcopy(hybrid)
        row_nc08 = package_ledger.current_release(bad_nc08)
        row_nc08["releaseTag"] = "v1.7-windows.1"
        with self.assertRaises(ValidationError):
            self.ledger_validator.validate(bad_nc08)
        self.assert_triple_error(
            "V06_RELEASE_TAG_MISMATCH",
            package_ledger.resolve_release_source,
            bad_nc08,
            row_nc08,
        )

        # NC1-09: legacy repo with slash tag
        bad_nc09 = copy.deepcopy(hybrid)
        row_nc09 = [r for r in bad_nc09["releases"] if "repository" not in r][0]
        row_nc09["releaseTag"] = "pg_permissions/v1.6-windows.1"
        with self.assertRaises(ValidationError):
            self.ledger_validator.validate(bad_nc09)
        self.assert_triple_error(
            "V06_RELEASE_TAG_MISMATCH",
            package_ledger.resolve_release_source,
            bad_nc09,
            row_nc09,
        )

        # NC1-10 (CB70-01): cross-extension slash tag
        bad_nc10 = copy.deepcopy(hybrid)
        row_nc10 = package_ledger.current_release(bad_nc10)
        row_nc10["releaseTag"] = "pg_bigm/v1.2-windows.1"
        self.assert_triple_error(
            "V06_RELEASE_TAG_MISMATCH",
            package_ledger.resolve_release_source,
            bad_nc10,
            row_nc10,
        )
        with self.assertRaises(ValueError):
            release_inventory.validate_release_tag(
                CENTRAL_REPO, "pg_bigm/v1.2-windows.1", extension="pg_permissions"
            )

        # NC1-11 (CB70-02): prefix collision (pg_stat vs pg_stat_monitor)
        with self.assertRaises(ValueError):
            release_inventory.validate_release_tag(
                CENTRAL_REPO, "pg_stat_monitor/v2.4.1-windows.1", extension="pg_stat"
            )
        pg_stat_ledger = copy.deepcopy(hybrid)
        pg_stat_ledger["name"] = "pg_stat"
        pg_stat_ledger["repository"] = "pgextwin/pg_stat"
        row_nc11 = package_ledger.current_release(pg_stat_ledger)
        row_nc11["releaseTag"] = "pg_stat_monitor/v2.4.1-windows.1"
        self.assert_triple_error(
            "V06_RELEASE_TAG_MISMATCH",
            package_ledger.resolve_release_source,
            pg_stat_ledger,
            row_nc11,
        )

        # NC1-12: double slash / traversal / malformed tags
        for bad_tag in (
            "pg_permissions/sub/v1.0-windows.1",
            "../v1.0-windows.1",
            "pg_permissions/",
            "/v1.0-windows.1",
        ):
            with self.subTest(bad_tag=bad_tag):
                bad_nc12 = copy.deepcopy(hybrid)
                row_nc12 = package_ledger.current_release(bad_nc12)
                row_nc12["releaseTag"] = bad_tag
                with self.assertRaises(ValidationError):
                    self.ledger_validator.validate(bad_nc12)
                self.assert_triple_error(
                    "V06_RELEASE_TAG_MISMATCH",
                    package_ledger.resolve_release_source,
                    bad_nc12,
                    row_nc12,
                )

    def test_tc1_07_release_inventory_central_zip_matching_and_nc1_21(self):
        _, hybrid = make_hybrid_ledger("pg_permissions")
        central_row = package_ledger.current_release(hybrid)
        tag = central_row["releaseTag"]
        release_payload, _ = make_release_api_payload(
            repository=CENTRAL_REPO,
            release_row=central_row,
            target_commitish=COMMIT_A,
            body=make_central_marker(
                extension="pg_permissions", od01_tag=tag, protected_main_sha=COMMIT_A
            ),
        )
        rel_id, assets = release_inventory.release_assets(
            CENTRAL_REPO, tag, release_payload, extension="pg_permissions"
        )
        self.assertEqual(rel_id, central_row["releaseId"])
        first_pkg = central_row["packages"][0]
        matched_id = release_inventory.match_zip(
            CENTRAL_REPO, tag, first_pkg["pgMajor"], first_pkg, assets, extension="pg_permissions"
        )
        self.assertEqual(matched_id, first_pkg["assetId"])

        # NC1-21: spoofed "build-..." ZIP filename under pgextwin/build must be rejected
        spoof_name = f"build-1.7-pg{first_pkg['pgMajor']}-windows-x64.zip"
        spoof_assets = dict(assets)
        spoof_assets[spoof_name] = {
            "name": spoof_name,
            "id": 9999999,
            "state": "uploaded",
            "digest": "sha256:" + first_pkg["sha256"],
            "browser_download_url": f"https://github.com/{CENTRAL_REPO}/releases/download/{tag}/{spoof_name}",
        }
        spoof_pkg = {**first_pkg, "asset": spoof_name, "assetId": 9999999}
        with self.assertRaises(ValueError):
            release_inventory.match_zip(
                CENTRAL_REPO, tag, first_pkg["pgMajor"], spoof_pkg, spoof_assets, extension="pg_permissions"
            )

    def test_tc1_08_website_record_projects_central_latest_with_raw_slash_urls(self):
        _, hybrid = make_hybrid_ledger("pg_permissions")
        projected = package_ledger.website_record(hybrid)
        self.ext_validator.validate(projected)
        self.assertEqual(projected["repository"], CENTRAL_REPO)
        self.assertEqual(
            projected["latest"]["releaseUrl"],
            "https://github.com/pgextwin/build/releases/tag/pg_permissions/v1.7-windows.1",
        )
        pg15 = projected["postgresql"]["15"]
        self.assertTrue(
            pg15["downloadUrl"].startswith(
                "https://github.com/pgextwin/build/releases/download/pg_permissions/v1.7-windows.1/pg_permissions-"
            )
        )

    def test_tc1_09_pin_release_central_and_legacy_modes(self):
        before, hybrid = make_hybrid_ledger("pg_permissions")
        central_row = package_ledger.current_release(hybrid)
        projected = package_ledger.website_record(hybrid)
        tag = central_row["releaseTag"]
        release_payload, _ = make_release_api_payload(
            repository=CENTRAL_REPO,
            release_row=central_row,
            target_commitish=COMMIT_A,
            body=make_central_marker(
                extension="pg_permissions", od01_tag=tag, protected_main_sha=COMMIT_A
            ),
        )
        licenses = {p["pgMajor"]: p["license"] for p in central_row["packages"]}
        pinned_central = package_ledger.pin_release(
            projected,
            release_payload,
            licenses,
            expected_packaging_commit=COMMIT_A,
            require_marker=True,
        )
        self.assertEqual(pinned_central["repository"], CENTRAL_REPO)
        self.assertEqual(pinned_central["repositoryId"], CENTRAL_REPO_ID)
        self.assertEqual(pinned_central["releaseTag"], tag)

        # Legacy pin_release omits row-level repository/repositoryId
        legacy_before = legacy_only_ledger(package_ledger.read_record(ROOT / "packages" / "pg_repack.json"))
        legacy_row = package_ledger.current_release(legacy_before)
        legacy_proj = package_ledger.website_record(legacy_before)
        legacy_payload, _ = make_release_api_payload(
            repository="pgextwin/pg_repack",
            release_row=legacy_row,
            target_commitish=COMMIT_B,
            body=make_legacy_marker(
                repository="pgextwin/pg_repack",
                release_tag=legacy_row["releaseTag"],
                packaging_commit=COMMIT_B,
            ),
        )
        legacy_licenses = {p["pgMajor"]: p["license"] for p in legacy_row["packages"]}
        pinned_legacy = package_ledger.pin_release(legacy_proj, legacy_payload, legacy_licenses)
        self.assertNotIn("repository", pinned_legacy)
        self.assertNotIn("repositoryId", pinned_legacy)

    def test_tc1_10_select_release_by_id_and_tag_and_nc1_20(self):
        _, hybrid = make_hybrid_ledger("pg_permissions")
        legacy_row = [r for r in hybrid["releases"] if "repository" not in r][0]
        central_row = package_ledger.current_release(hybrid)

        self.assertIs(
            package_ledger.select_release(hybrid, release_id=legacy_row["releaseId"]),
            legacy_row,
        )
        self.assertIs(
            package_ledger.select_release(hybrid, release_tag=central_row["releaseTag"]),
            central_row,
        )
        self.assertIs(
            package_ledger.select_release(
                hybrid,
                release_id=central_row["releaseId"],
                release_tag=central_row["releaseTag"],
            ),
            central_row,
        )

        # NC1-20: mismatched releaseId/releaseTag or nonexistent target
        self.assert_triple_error(
            "V06_RELEASE_TAG_MISMATCH",
            package_ledger.select_release,
            hybrid,
            release_id=legacy_row["releaseId"],
            release_tag=central_row["releaseTag"],
        )
        self.assert_triple_error(
            "V06_RELEASE_TAG_MISMATCH",
            package_ledger.select_release,
            hybrid,
            release_id=999999999,
        )

    def test_tc1_11_verify_release_triple_accepts_consistent_central_and_legacy(self):
        _, hybrid = make_hybrid_ledger("pg_permissions")
        central_row = package_ledger.current_release(hybrid)
        legacy_row = [r for r in hybrid["releases"] if "repository" not in r][0]

        central_payload, _ = make_release_api_payload(
            repository=CENTRAL_REPO,
            release_row=central_row,
            target_commitish=COMMIT_A,
            body=make_central_marker(
                extension="pg_permissions",
                od01_tag=central_row["releaseTag"],
                protected_main_sha=COMMIT_A,
            ),
        )
        central_manifest = {
            "sourceRepository": {"name": CENTRAL_REPO, "id": CENTRAL_REPO_ID},
            "releaseTag": central_row["releaseTag"],
            "packagingCommitSha": COMMIT_A,
        }
        res_central = package_ledger.verify_release_triple(
            hybrid,
            central_payload,
            release_id=central_row["releaseId"],
            release_tag=central_row["releaseTag"],
            observed_repository=CENTRAL_REPO,
            observed_repository_id=CENTRAL_REPO_ID,
            manifest_package=central_manifest,
            expected_packaging_commit=COMMIT_A,
        )
        self.assertEqual(res_central["route"], "central")
        self.assertEqual(res_central["packagingCommit"], COMMIT_A)

        legacy_payload, _ = make_release_api_payload(
            repository="pgextwin/pg_permissions",
            release_row=legacy_row,
            target_commitish=COMMIT_B,
            body=make_legacy_marker(
                repository="pgextwin/pg_permissions",
                release_tag=legacy_row["releaseTag"],
                packaging_commit=COMMIT_B,
            ),
        )
        legacy_manifest = {
            "sourceRepository": {
                "name": "pgextwin/pg_permissions",
                "id": hybrid["repositoryId"],
            },
            "releaseTag": legacy_row["releaseTag"],
            "packagingCommitSha": COMMIT_B,
        }
        res_legacy = package_ledger.verify_release_triple(
            hybrid,
            legacy_payload,
            release_id=legacy_row["releaseId"],
            release_tag=legacy_row["releaseTag"],
            observed_repository="pgextwin/pg_permissions",
            observed_repository_id=hybrid["repositoryId"],
            manifest_package=legacy_manifest,
            expected_packaging_commit=COMMIT_B,
        )
        self.assertEqual(res_legacy["route"], "legacy")
        self.assertEqual(res_legacy["packagingCommit"], COMMIT_B)

    def test_tc1_12_verify_release_triple_negatives_nc1_04_to_nc1_07_and_nc1_13(self):
        _, hybrid = make_hybrid_ledger("pg_permissions")
        central_row = package_ledger.current_release(hybrid)
        legacy_row = [r for r in hybrid["releases"] if "repository" not in r][0]
        good_central, _ = make_release_api_payload(
            repository=CENTRAL_REPO,
            release_row=central_row,
            target_commitish=COMMIT_A,
            body=make_central_marker(
                extension="pg_permissions",
                od01_tag=central_row["releaseTag"],
                protected_main_sha=COMMIT_A,
            ),
        )
        good_manifest = {
            "sourceRepository": {"name": CENTRAL_REPO, "id": CENTRAL_REPO_ID},
            "releaseTag": central_row["releaseTag"],
            "packagingCommitSha": COMMIT_A,
        }

        # NC1-04: target_commitish disagrees with marker
        bad_tc = copy.deepcopy(good_central)
        bad_tc["target_commitish"] = COMMIT_B
        self.assert_triple_error(
            "V05_PACKAGING_COMMIT_MISMATCH",
            package_ledger.verify_release_triple,
            hybrid,
            bad_tc,
            release_id=central_row["releaseId"],
        )

        # NC1-05: missing marker or branch name "main" in protectedMainSha
        no_marker = copy.deepcopy(good_central)
        no_marker["body"] = "No provenance marker"
        self.assert_triple_error(
            "V05_PACKAGING_COMMIT_MISMATCH",
            package_ledger.verify_release_triple,
            hybrid,
            no_marker,
            release_id=central_row["releaseId"],
        )
        branch_marker = copy.deepcopy(good_central)
        branch_marker["body"] = make_central_marker(
            extension="pg_permissions",
            od01_tag=central_row["releaseTag"],
            protected_main_sha="main",
        )
        self.assert_triple_error(
            "V05_PACKAGING_COMMIT_MISMATCH",
            package_ledger.verify_release_triple,
            hybrid,
            branch_marker,
            release_id=central_row["releaseId"],
        )

        # NC1-06: manifest packagingCommitSha mismatch
        bad_manifest = {**good_manifest, "packagingCommitSha": COMMIT_C}
        self.assert_triple_error(
            "V05_PACKAGING_COMMIT_MISMATCH",
            package_ledger.verify_release_triple,
            hybrid,
            good_central,
            release_id=central_row["releaseId"],
            manifest_package=bad_manifest,
        )

        # NC1-07: cross-route marker injection (legacy marker on central & central marker on legacy)
        cross_central = copy.deepcopy(good_central)
        cross_central["body"] = make_legacy_marker(
            repository="pgextwin/pg_permissions",
            release_tag="v1.7-windows.1",
            packaging_commit=COMMIT_A,
        )
        self.assert_triple_error(
            "C1_CROSS_ROUTE_FALLBACK_FORBIDDEN",
            package_ledger.verify_release_triple,
            hybrid,
            cross_central,
            release_id=central_row["releaseId"],
        )

        cross_legacy, _ = make_release_api_payload(
            repository="pgextwin/pg_permissions",
            release_row=legacy_row,
            target_commitish=COMMIT_B,
            body=make_central_marker(
                extension="pg_permissions",
                od01_tag="pg_permissions/v1.6-windows.1",
                protected_main_sha=COMMIT_B,
            ),
        )
        self.assert_triple_error(
            "C1_CROSS_ROUTE_FALLBACK_FORBIDDEN",
            package_ledger.verify_release_triple,
            hybrid,
            cross_legacy,
            release_id=legacy_row["releaseId"],
        )

        # NC1-13: release id / tag_name mismatch
        bad_id = copy.deepcopy(good_central)
        bad_id["id"] = central_row["releaseId"] + 1
        self.assert_triple_error(
            "V06_RELEASE_TAG_MISMATCH",
            package_ledger.verify_release_triple,
            hybrid,
            bad_id,
            release_id=central_row["releaseId"],
        )

        bad_src_manifest = {
            "sourceRepository": {"name": "pgextwin/pg_permissions", "id": hybrid["repositoryId"]},
            "releaseTag": central_row["releaseTag"],
            "packagingCommitSha": COMMIT_A,
        }
        self.assert_triple_error(
            "V04_REPOSITORY_MISMATCH",
            package_ledger.verify_release_triple,
            hybrid,
            good_central,
            release_id=central_row["releaseId"],
            manifest_package=bad_src_manifest,
        )

    def test_tc1_13_cross_route_fallback_forbidden_nc1_14(self):
        _, hybrid = make_hybrid_ledger("pg_permissions")
        central_row = package_ledger.current_release(hybrid)
        good_central, _ = make_release_api_payload(
            repository=CENTRAL_REPO,
            release_row=central_row,
            target_commitish=COMMIT_A,
            body=make_central_marker(
                extension="pg_permissions",
                od01_tag=central_row["releaseTag"],
                protected_main_sha=COMMIT_A,
            ),
        )
        # Attempt fallback to legacy repo
        self.assert_triple_error(
            "C1_CROSS_ROUTE_FALLBACK_FORBIDDEN",
            package_ledger.verify_release_triple,
            hybrid,
            good_central,
            release_id=central_row["releaseId"],
            observed_repository="pgextwin/pg_permissions",
        )
        # Attempt fallback to stripped unprefixed tag
        stripped = copy.deepcopy(good_central)
        stripped["tag_name"] = "v1.7-windows.1"
        self.assert_triple_error(
            "C1_CROSS_ROUTE_FALLBACK_FORBIDDEN",
            package_ledger.verify_release_triple,
            hybrid,
            stripped,
            release_id=central_row["releaseId"],
        )

    def _copy_catalog_to_temp(self) -> Path:
        tmp = Path(tempfile.mkdtemp(prefix="pr-c1-catalog-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        for rel in ("index.json", "config", "schema", "identities", "packages"):
            src = ROOT / rel
            dst = tmp / rel
            if src.is_dir():
                shutil.copytree(src, dst)
            else:
                shutil.copy2(src, dst)
        return tmp

    def test_tc1_14_validate_catalog_accepts_hybrid_ledger_in_temp_copy(self):
        tmp = self._copy_catalog_to_temp()
        _, hybrid = make_hybrid_ledger("pg_permissions")
        (tmp / "packages" / "pg_permissions.json").write_bytes(
            package_ledger.json_bytes(hybrid)
        )
        errors, count = validate_catalog.validate_catalog(verify_remote=False, root=tmp)
        self.assertEqual(errors, [])
        self.assertEqual(count, 50)

    def test_tc1_15_validate_catalog_negatives_nc1_24_nc1_25_nc1_26(self):
        # NC1-24: history row corruption must not slip past validate_catalog
        tmp = self._copy_catalog_to_temp()
        _, hybrid = make_hybrid_ledger("pg_permissions")
        old_row = [r for r in hybrid["releases"] if "repository" not in r][0]
        old_row["repository"] = CENTRAL_REPO
        old_row["repositoryId"] = CENTRAL_REPO_ID
        # old_row still has unprefixed legacy tag -> V-06 / schema mismatch
        (tmp / "packages" / "pg_permissions.json").write_bytes(
            package_ledger.json_bytes(hybrid)
        )
        errors, _ = validate_catalog.validate_catalog(verify_remote=False, root=tmp)
        self.assertTrue(errors, "Corrupted history row must be rejected by validate_catalog")

        # NC1-25: spoofing pgextwin/build in projected record when ledger latest is legacy
        identity = package_ledger.read_record(ROOT / "identities" / "pg_repack.json")
        legacy_ledger = legacy_only_ledger(package_ledger.read_record(ROOT / "packages" / "pg_repack.json"))
        spoofed_projected = package_ledger.website_record(legacy_ledger)
        spoofed_projected["repository"] = CENTRAL_REPO
        dist_errors = validate_catalog.validate_identity_distribution(
            "pg_repack", identity, spoofed_projected, ledger=legacy_ledger
        )
        self.assertTrue(dist_errors)

        # NC1-26: invalid capabilitiesSource.repository
        bad_cap_legacy = package_ledger.website_record(legacy_ledger)
        bad_cap_legacy["capabilitiesSource"]["repository"] = CENTRAL_REPO
        self.assertTrue(
            validate_catalog.validate_record_semantics("pg_repack", bad_cap_legacy)
        )
        _, hybrid2 = make_hybrid_ledger("pg_permissions")
        bad_cap_central = package_ledger.website_record(hybrid2)
        bad_cap_central["capabilitiesSource"]["repository"] = "pgextwin/other_ext"
        self.assertTrue(
            validate_catalog.validate_record_semantics("pg_permissions", bad_cap_central)
        )

    def test_tc1_16_validate_catalog_verify_release_central_slash_tag_and_nc1_28(self):
        _, hybrid = make_hybrid_ledger("pg_permissions")
        central_row = package_ledger.current_release(hybrid)
        projected = package_ledger.website_record(hybrid)
        tag = central_row["releaseTag"]
        release_payload, checksum_bytes = make_release_api_payload(
            repository=CENTRAL_REPO,
            release_row=central_row,
            target_commitish=COMMIT_A,
            body=make_central_marker(
                extension="pg_permissions", od01_tag=tag, protected_main_sha=COMMIT_A
            ),
        )
        expected_api_url = (
            "https://api.github.com/repos/pgextwin/build/releases/tags/"
            "pg_permissions%2Fv1.7-windows.1"
        )
        expected_checksum_url = (
            "https://github.com/pgextwin/build/releases/download/"
            "pg_permissions/v1.7-windows.1/SHA256SUMS.txt"
        )

        called_urls = []

        def fake_get(url, *, token=None, accept="application/vnd.github+json"):
            called_urls.append(url)
            if url == expected_api_url:
                return json.dumps(release_payload).encode("utf-8"), {}
            if url == expected_checksum_url:
                return checksum_bytes, {"Content-Type": "text/plain"}
            raise AssertionError(f"Unexpected URL: {url}")

        with patch.object(validate_catalog, "http_get", side_effect=fake_get):
            errors = validate_catalog.verify_release(
                projected,
                "token",
                pinned=central_row,
                ledger=hybrid,
                expected_packaging_commit=COMMIT_A,
                require_packaging_commit=True,
            )
        self.assertEqual(errors, [])
        self.assertEqual(called_urls, [expected_api_url, expected_checksum_url])

        # NC1-28: target_commitish mismatch fails closed with single API call (no fallback)
        bad_payload = copy.deepcopy(release_payload)
        bad_payload["target_commitish"] = COMMIT_C
        with patch.object(
            validate_catalog,
            "http_get",
            return_value=(json.dumps(bad_payload).encode("utf-8"), {}),
        ) as mock_get:
            bad_errors = validate_catalog.verify_release(
                projected, "token", pinned=central_row, ledger=hybrid
            )
        self.assertTrue(bad_errors)
        self.assertIn("V05_PACKAGING_COMMIT_MISMATCH", bad_errors[0])
        mock_get.assert_called_once_with(expected_api_url, token="token")

        # ../latest still yields exact legacy error message without network call
        unsafe = copy.deepcopy(projected)
        unsafe["latest"]["releaseTag"] = "../latest"
        with patch.object(validate_catalog, "http_get") as mock_get2:
            self.assertEqual(
                validate_catalog.verify_release(unsafe, None),
                ["unsafe Catalog-pinned Release tag"],
            )
        mock_get2.assert_not_called()

    def test_tc1_17_cli_signed_feed_builds_hybrid_feed_with_git_admissions(self):
        tmp = self._copy_catalog_to_temp()
        subprocess.run(["git", "init", "-q"], cwd=tmp, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp, check=True)
        subprocess.run(["git", "add", "."], cwd=tmp, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "baseline"], cwd=tmp, check=True)
        commit_1 = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=tmp, text=True
        ).strip()

        # Commit 2: add central release on top of legacy release
        _, hybrid_1 = make_hybrid_ledger(
            "pg_permissions",
            new_version="1.7",
            new_tag_suffix="v1.7-windows.1",
            new_release_id=500000001,
            asset_id_base=880000000,
            admission_commit=commit_1,
        )
        (tmp / "packages" / "pg_permissions.json").write_bytes(
            package_ledger.json_bytes(hybrid_1)
        )
        subprocess.run(["git", "add", "packages/pg_permissions.json"], cwd=tmp, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "central-1"], cwd=tmp, check=True)
        commit_2 = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=tmp, text=True
        ).strip()

        # Commit 3: add second central release so first central release becomes central history
        hybrid_2 = copy.deepcopy(hybrid_1)
        prev_central = package_ledger.current_release(hybrid_2)
        prev_central["admission"] = {"catalogCommit": commit_2}
        next_central = copy.deepcopy(prev_central)
        del next_central["admission"]
        next_central["releaseTag"] = "pg_permissions/v1.8-windows.1"
        next_central["releaseId"] = 500000002
        for idx, pkg in enumerate(next_central["packages"], start=1):
            pkg["version"] = "1.8"
            pkg["asset"] = f"pg_permissions-1_8-pg{pkg['pgMajor']}-windows-x64.zip"
            pkg["assetId"] = 890000000 + idx
            pkg["sha256"] = f"{idx + 20:064x}"
        hybrid_2["latestReleaseId"] = 500000002
        hybrid_2["releases"] = sorted(
            [*hybrid_2["releases"], next_central], key=lambda rel: rel["releaseTag"]
        )
        (tmp / "packages" / "pg_permissions.json").write_bytes(
            package_ledger.json_bytes(hybrid_2)
        )
        subprocess.run(["git", "add", "packages/pg_permissions.json"], cwd=tmp, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "central-2"], cwd=tmp, check=True)
        commit_3 = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=tmp, text=True
        ).strip()
        subprocess.run(
            ["git", "update-ref", "refs/remotes/origin/main", commit_3],
            cwd=tmp,
            check=True,
        )

        # Use a custom load_admission for pre-existing legacy rows in other 25 packages
        base_loader = package_ledger.git_admissions(ROOT)
        tmp_loader = package_ledger.git_admissions(tmp)

        def combined_loader(commit, name):
            if commit in (commit_1, commit_2, commit_3):
                return tmp_loader(commit, name)
            return base_loader(commit, name)

        feed = cli_signed_feed.build_feed(tmp, commit_3, load_admission=combined_loader)
        ext_entry = [e for e in feed["extensions"] if e["extension"] == "pg_permissions"][0]
        self.assertEqual(ext_entry["latestReleaseTag"], "pg_permissions/v1.8-windows.1")
        by_tag = {r["releaseTag"]: r for r in ext_entry["releases"]}
        self.assertNotIn("repository", by_tag["v1.4.1-windows.2"])
        self.assertNotIn("repositoryId", by_tag["v1.4.1-windows.2"])
        self.assertEqual(by_tag["pg_permissions/v1.7-windows.1"]["repository"], CENTRAL_REPO)
        self.assertEqual(by_tag["pg_permissions/v1.7-windows.1"]["repositoryId"], CENTRAL_REPO_ID)
        self.assertEqual(by_tag["pg_permissions/v1.8-windows.1"]["repository"], CENTRAL_REPO)
        self.assertEqual(by_tag["pg_permissions/v1.8-windows.1"]["repositoryId"], CENTRAL_REPO_ID)

    def test_tc1_18_cli_signed_feed_negatives_nc1_22_nc1_23_nc1_27(self):
        _, hybrid = make_hybrid_ledger("pg_permissions")
        central_row = copy.deepcopy(package_ledger.current_release(hybrid))
        central_row["admission"] = {"catalogCommit": COMMIT_A}

        # NC1-22: central history row must never fall back to v2 admission
        def v2_loader(_commit, _name):
            return {"schemaVersion": 2, "name": "pg_permissions", "repository": "pgextwin/pg_permissions"}

        self.assert_triple_error(
            "C1_CROSS_ROUTE_FALLBACK_FORBIDDEN",
            cli_signed_feed.verify_ledger_admission,
            "pg_permissions",
            CENTRAL_REPO_ID,
            central_row,
            v2_loader,
            repository=CENTRAL_REPO,
        )

        # NC1-23: get_repo_json route restrictions
        with patch.object(cli_signed_feed, "get_api_json", return_value={}) as mock_api:
            cli_signed_feed.get_repo_json(
                CENTRAL_REPO, "/releases/tags/pg_permissions%2Fv1.7-windows.1"
            )
            mock_api.assert_called_once()
        for bad_route in (
            "/contents/packages/pg_permissions.json",
            "/releases/tags/pg_permissions/v1.7-windows.1",
            "/releases/tags/../latest",
        ):
            with self.subTest(bad_route=bad_route):
                with self.assertRaisesRegex(ValueError, "Unexpected Release route"):
                    cli_signed_feed.get_repo_json(CENTRAL_REPO, bad_route)

        # NC1-27: duplicate (pgMajor, version) across releases in same ledger
        dup_ver = copy.deepcopy(hybrid)
        legacy_row = [r for r in dup_ver["releases"] if "repository" not in r][0]
        central_latest = package_ledger.current_release(dup_ver)
        central_latest["packages"][0]["version"] = legacy_row["packages"][0]["version"]
        self.assert_triple_error(
            "H07_TRIPLE_CONTRADICTION",
            package_ledger.validate_ledger_semantics,
            dup_ver,
            expected_name="pg_permissions",
        )

    def test_tc1_19_four_entrypoints_agree_on_accept_and_reject(self):
        _, valid_hybrid = make_hybrid_ledger("pg_permissions")

        bad_cases = {}
        # V-04 wrong repo ID
        c1 = copy.deepcopy(valid_hybrid)
        package_ledger.current_release(c1)["repositoryId"] = 12345
        bad_cases["V04_wrong_id"] = c1
        # V-06 central unprefixed tag
        c2 = copy.deepcopy(valid_hybrid)
        package_ledger.current_release(c2)["releaseTag"] = "v1.7-windows.1"
        bad_cases["V06_central_unprefixed"] = c2
        # V-06 CB70-01 cross-extension tag
        c3 = copy.deepcopy(valid_hybrid)
        package_ledger.current_release(c3)["releaseTag"] = "pg_bigm/v1.7-windows.1"
        bad_cases["CB70_01_cross_ext"] = c3
        # H-08 schemaVersion 2
        c4 = copy.deepcopy(valid_hybrid)
        c4["schemaVersion"] = 2
        bad_cases["H08_schema_v2"] = c4

        for label, bad_ledger in bad_cases.items():
            with self.subTest(case=label):
                # 1) package_ledger.validate_ledger_semantics must reject
                with self.assertRaises(package_ledger.LedgerTripleError):
                    package_ledger.validate_ledger_semantics(bad_ledger, expected_name="pg_permissions")
                # 2) validate_catalog must reject
                tmp = self._copy_catalog_to_temp()
                (tmp / "packages" / "pg_permissions.json").write_bytes(
                    package_ledger.json_bytes(bad_ledger)
                )
                vc_errors, _ = validate_catalog.validate_catalog(verify_remote=False, root=tmp)
                self.assertTrue(vc_errors)
                # 3) cli_signed_feed.build_feed must reject
                with self.assertRaises(ValueError):
                    cli_signed_feed.build_feed(
                        tmp,
                        COMMIT_A,
                        load_admission=package_ledger.git_admissions(ROOT),
                    )

    def test_tc1_20_h08_schema_version_unknown_fields_and_duplicate_keys_nc1_17_to_nc1_19(self):
        _, hybrid = make_hybrid_ledger("pg_permissions")

        # NC1-17: unsupported schemaVersion values
        for bad_ver in (2, 0, "1", True, None):
            with self.subTest(schemaVersion=bad_ver):
                bad = copy.deepcopy(hybrid)
                if bad_ver is None:
                    del bad["schemaVersion"]
                else:
                    bad["schemaVersion"] = bad_ver
                with self.assertRaises(ValidationError):
                    self.ledger_validator.validate(bad)
                self.assert_triple_error(
                    "H08_UNSUPPORTED_SCHEMA_VERSION",
                    package_ledger.validate_ledger_semantics,
                    bad,
                    expected_name="pg_permissions",
                )

        # NC1-18: unknown fields at top-level, release row, and package row
        for loc, mutate in (
            ("top", lambda d: d.update(sourceRepository="pgextwin/build")),
            ("release", lambda d: package_ledger.current_release(d).update(packagingCommit=COMMIT_A)),
            ("package", lambda d: package_ledger.current_release(d)["packages"][0].update(extraFlag=True)),
        ):
            with self.subTest(unknown_field_at=loc):
                bad = copy.deepcopy(hybrid)
                mutate(bad)
                with self.assertRaises(ValidationError):
                    self.ledger_validator.validate(bad)

        # NC1-19: duplicate JSON key rejected by strict_object
        dup_json = '{"schemaVersion": 1, "repository": "pgextwin/a", "repository": "pgextwin/b"}'
        with self.assertRaisesRegex(ValueError, "Duplicate JSON key"):
            package_ledger.strict_object(dup_json)

    def test_tc1_21_package_ledger_cli_projects_real_and_hybrid_ledgers(self):
        # All 26 extensions are central after pg_repack's D1, so no live
        # ledger still projects a legacy repository via the CLI; the legacy
        # projection path is covered by tc1_09 (pin_release) and the
        # website_record unit tests.
        for central_ext in ("pg_permissions", "pg_bigm", "pgaudit", "pg_track_settings", "pgtap", "pg_profile", "hypopg", "pg_wait_sampling", "pg_failover_slots", "wal2json", "set_user", "pg_show_plans", "pg_qualstats", "odbc_fdw", "pg_squeeze", "pg_partman", "pg_variables", "pg_store_plans", "pg_cron", "plpgsql_check", "pg_ivm", "orafce", "pg_stat_monitor", "pldebugger", "pg_hint_plan", "pg_repack", "pg_textsearch", "pgmq", "system_stats", "h3", "duckdb_fdw", "powa", "index_advisor", "rum", "http", "credcheck", "roaringbitmap", "pg_tle", "pg_incremental", "vector", "timeseries", "pg_dbms_metadata", "pgfr_record", "pgfr_analyze", "pg_statviz", "pgfaceting", "pgbouncer_fdw", "pgq", "sslutils", "timescaledb"):
            proc_central_real = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "package_ledger.py"), central_ext],
                cwd=ROOT,
                capture_output=True,
                check=True,
            )
            projected_central_real = json.loads(proc_central_real.stdout.decode("utf-8"))
            self.ext_validator.validate(projected_central_real)
            self.assertEqual(projected_central_real["repository"], CENTRAL_REPO)

        tmp = self._copy_catalog_to_temp()
        _, hybrid = make_hybrid_ledger("pg_permissions")
        (tmp / "packages" / "pg_permissions.json").write_bytes(
            package_ledger.json_bytes(hybrid)
        )
        proc2 = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "package_ledger.py"), "pg_permissions"],
            cwd=tmp,
            capture_output=True,
            check=True,
        )
        projected2 = json.loads(proc2.stdout.decode("utf-8"))
        self.ext_validator.validate(projected2)
        self.assertEqual(projected2["repository"], CENTRAL_REPO)

    def test_tc1_22_real_26_ledgers_canonical_feed_matches_baseline(self):
        head_sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip()
        excluded = []
        feed = cli_signed_feed.build_feed(ROOT, head_sha, excluded_partial_cohort=excluded)
        # Option A: pg_textsearch (PG17-19 only) is explicitly excluded from the v3 feed
        # so shipped CLI clients only see the 33 full-cohort extensions (including pgmq, system_stats, h3, duckdb_fdw, powa, index_advisor, and rum).
        self.assertEqual(excluded, [("pg_textsearch", ["15", "16"]), ("timescaledb", ["15"])])
        self.assertEqual(len(feed["extensions"]), 48)
        feed_names = {e["extension"] for e in feed["extensions"]}
        self.assertNotIn("pg_textsearch", feed_names)
        self.assertNotIn("timescaledb", feed_names)
        self.assertIn("pgmq", feed_names)
        self.assertIn("system_stats", feed_names)
        self.assertIn("h3", feed_names)
        self.assertIn("duckdb_fdw", feed_names)
        self.assertIn("powa", feed_names)
        self.assertIn("index_advisor", feed_names)
        self.assertIn("rum", feed_names)
        self.assertIn("http", feed_names)
        self.assertIn("credcheck", feed_names)
        self.assertIn("roaringbitmap", feed_names)
        self.assertIn("pg_tle", feed_names)
        self.assertIn("pg_incremental", feed_names)
        self.assertIn("vector", feed_names)
        self.assertIn("timeseries", feed_names)
        self.assertIn("pg_dbms_metadata", feed_names)
        self.assertIn("pgfr_record", feed_names)
        self.assertIn("pgfr_analyze", feed_names)
        self.assertIn("pg_statviz", feed_names)
        self.assertIn("pgfaceting", feed_names)
        self.assertIn("pgbouncer_fdw", feed_names)
        self.assertIn("pgq", feed_names)
        self.assertIn("sslutils", feed_names)
        for ext in feed["extensions"]:
            for rel in ext["releases"]:
                if ext["extension"] in {"pg_permissions", "pg_bigm", "pgaudit", "pg_track_settings", "pgtap", "pg_profile", "hypopg", "pg_wait_sampling", "pg_failover_slots", "wal2json", "set_user", "pg_show_plans", "pg_qualstats", "odbc_fdw", "pg_squeeze", "pg_partman", "pg_variables", "pg_store_plans", "pg_cron", "plpgsql_check", "pg_ivm", "orafce", "pg_stat_monitor", "pldebugger", "pg_hint_plan", "pg_repack", "pgmq", "system_stats", "h3", "duckdb_fdw", "powa", "index_advisor", "rum", "http", "credcheck", "roaringbitmap", "pg_tle", "pg_incremental", "vector", "timeseries", "pg_dbms_metadata", "pgfr_record", "pgfr_analyze", "pg_statviz", "pgfaceting", "pgbouncer_fdw", "pgq", "sslutils"} and rel["releaseTag"].startswith(f"{ext['extension']}/"):
                    self.assertEqual(rel["repository"], CENTRAL_REPO)
                    self.assertEqual(rel["repositoryId"], CENTRAL_REPO_ID)
                else:
                    self.assertNotIn("repository", rel)
                    self.assertNotIn("repositoryId", rel)


if __name__ == "__main__":
    unittest.main()
