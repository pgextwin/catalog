"""PR-C3 (F21-10 / M-04) tests for legacy release selection and freeze records.

Covers TC3-01..TC3-03 and mandatory negative cases NC3-01..NC3-07.
"""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from scripts import legacy_record_freeze, package_ledger

ROOT = Path(__file__).resolve().parents[1]
PILOT_EXTENSIONS = ("pg_permissions", "pg_bigm", "pgaudit")
COMMIT_TARGET = "3af065c2a6e9a1e3297b31bc99c942b87165aa3a"
COMMIT_OTHER = "9" * 40
COMMIT_PUBLISHER = "d0cece8c5ea811fec350c4bfafe7f80f9ebfcfa8"


def _make_legacy_marker_payload(
    *,
    repository: str,
    release_tag: str,
    packaging_commit: str = COMMIT_TARGET,
) -> dict:
    return {
        "schemaVersion": 1,
        "authorizationMode": "owner-signed-main-issue-comment",
        "approvalProvenance": "INDEPENDENT_LIVE_OWNER_MAIN_SIGNING_AND_PUBLISH_REQUEST",
        "repository": repository,
        "releaseTag": release_tag,
        "packagingCommit": packaging_commit,
        "sourceRunId": 44886891851,
        "sourceRunAttempt": 1,
        "sourceWorkflow": ".github/workflows/chat-signed-main.yml",
        "publisherRepository": "pgextwin/build",
        "publisherRunId": 44887576080,
        "publisherRunAttempt": 1,
        "publisherMainSha": COMMIT_PUBLISHER,
        "publisherWorkflow": ".github/workflows/publisher-candidate-intake.yml",
        "publisherAppId": 5451798,
        "requestCommentId": 7060294699,
        "sourceSigningCommentId": 7060201303,
        "sourceKind": "OWNER_ISSUE_COMMENT_MAIN_SIGNING",
    }


def _make_legacy_release_body(payload: dict) -> str:
    return (
        "# Legacy release notes\n\n"
        + package_ledger.LEGACY_PROVENANCE_PREFIX
        + json.dumps(payload, sort_keys=True, separators=(",", ":"))
        + package_ledger.LEGACY_PROVENANCE_SUFFIX
        + "\n"
    )


def _make_central_marker_body(*, extension: str, od01_tag: str, sha: str = COMMIT_TARGET) -> str:
    payload = {
        "extension": extension,
        "k3AdmissionVerified": True,
        "od01Tag": od01_tag,
        "pgMajor": "15",
        "protectedMainSha": sha,
        "signingRunAttempt": 1,
        "signingRunId": 987654321,
        "zipSha256": ["1" * 64],
    }
    return (
        "Central release\n"
        + package_ledger.CENTRAL_PROVENANCE_PREFIX
        + json.dumps(payload, sort_keys=True)
    )


def _make_release_meta(
    ledger: dict,
    row: dict,
    *,
    target_commitish: str = COMMIT_TARGET,
    body: str | None = None,
) -> dict:
    assets = [
        {
            "id": pkg["assetId"],
            "name": pkg["asset"],
            "size": 30000 + idx * 100,
            "digest": f"sha256:{pkg['sha256']}",
            "state": "uploaded",
        }
        for idx, pkg in enumerate(row["packages"], start=1)
    ]
    meta = {
        "id": row["releaseId"],
        "tag_name": row["releaseTag"],
        "draft": False,
        "prerelease": False,
        "published_at": row.get("publishedAt") or "2026-10-11T12:00:00Z",
        "target_commitish": target_commitish,
        "assets": assets,
    }
    if body is not None:
        meta["body"] = body
    return meta


class LegacyRecordFreezeTests(unittest.TestCase):
    def _load_pilot_ledger(self, name: str) -> dict:
        return package_ledger.read_record(ROOT / "packages" / f"{name}.json")

    def _latest_legacy_release_id(self, ledger: dict) -> int:
        # All 26 extensions are central after pg_repack's D1, so no live
        # ledger still has a legacy latest row; select the latest legacy row.
        return [r["releaseId"] for r in ledger["releases"] if "repository" not in r][-1]

    def test_tc3_01_pilot_ledgers_select_classify_and_build_draft_freeze_records(self):
        checked = 0
        for ext in PILOT_EXTENSIONS:
            ledger = self._load_pilot_ledger(ext)
            legacy_rows = [r for r in reversed(ledger["releases"]) if "repository" not in r and "publishedAt" in r]
            if not legacy_rows:
                continue
            checked += 1
            with self.subTest(extension=ext):
                latest = legacy_rows[0]

                by_id = legacy_record_freeze.select_legacy_release(ledger, release_id=latest["releaseId"])
                by_tag = legacy_record_freeze.select_legacy_release(ledger, release_tag=latest["releaseTag"])
                self.assertIs(by_id, latest)
                self.assertIs(by_tag, latest)

                marker_payload = _make_legacy_marker_payload(
                    repository=ledger["repository"],
                    release_tag=latest["releaseTag"],
                    packaging_commit=COMMIT_TARGET,
                )
                body = _make_legacy_release_body(marker_payload)
                route = legacy_record_freeze.classify_authoritative_route(
                    ledger,
                    latest,
                    body,
                    target_commitish=COMMIT_TARGET,
                )
                self.assertEqual(route, "marker")

                parsed = package_ledger.extract_provenance_marker(
                    body,
                    route="legacy",
                    expected_repository=ledger["repository"],
                    expected_tag=latest["releaseTag"],
                    expected_extension=ext,
                )
                release_meta = _make_release_meta(ledger, latest, target_commitish=COMMIT_TARGET, body=body)
                record = legacy_record_freeze.build_freeze_record(
                    ledger,
                    latest,
                    release_meta,
                    route=route,
                    marker=parsed,
                )
                self.assertFalse(record["frozen"])
                self.assertEqual(record["authoritativeRoute"], "marker")
                self.assertEqual(record["extension"], ext)
                self.assertEqual(record["repository"], f"pgextwin/{ext}")
                self.assertEqual(len(record["fixedInputs"]["zips"]), len(latest["packages"]))
                legacy_record_freeze.validate_freeze_record(record, ledger)
        self.assertGreaterEqual(checked, 1)

    def test_tc3_02_manual_route_without_marker_is_accepted(self):
        ledger = self._load_pilot_ledger("pg_repack")
        row = legacy_record_freeze.select_legacy_release(ledger, release_id=self._latest_legacy_release_id(ledger))
        manual_body = "# Manual operator release\nNo automatic provenance marker.\n"

        route = legacy_record_freeze.classify_authoritative_route(ledger, row, manual_body)
        self.assertEqual(route, "manual")

        release_meta = _make_release_meta(ledger, row, target_commitish=COMMIT_TARGET, body=manual_body)
        record = legacy_record_freeze.build_freeze_record(
            ledger,
            row,
            release_meta,
            route="manual",
            marker=None,
        )
        self.assertFalse(record["frozen"])
        self.assertEqual(record["authoritativeRoute"], "manual")
        self.assertEqual(record["atTheTimeAuthorization"]["authorizationMode"], "manual-operator")
        legacy_record_freeze.validate_freeze_record(record, ledger)

    def test_tc3_03_freeze_record_roundtrip_and_verified_once_fixture(self):
        ledger = self._load_pilot_ledger("pg_permissions")
        legacy_row = next(r for r in ledger["releases"] if "repository" not in r)
        row = legacy_record_freeze.select_legacy_release(ledger, release_id=legacy_row["releaseId"])
        marker_payload = _make_legacy_marker_payload(
            repository=ledger["repository"],
            release_tag=row["releaseTag"],
            packaging_commit=COMMIT_TARGET,
        )
        body = _make_legacy_release_body(marker_payload)
        release_meta = _make_release_meta(ledger, row, target_commitish=COMMIT_TARGET, body=body)
        verification = {
            "status": "VERIFIED_ONCE",
            "verifierEntrypoint": "scripts/verify_signed_fleet_release.py",
            "targetRunRef": {
                "repository": "pgextwin/pg_permissions",
                "sourceRunId": 44886891851,
                "publisherRunId": 44887576080,
            },
            "historicalAdmissionCommit": COMMIT_PUBLISHER,
        }
        record = legacy_record_freeze.build_freeze_record(
            ledger,
            row,
            release_meta,
            route="marker",
            marker=marker_payload,
            verification=verification,
            frozen=True,
        )
        roundtripped = json.loads(json.dumps(record))
        legacy_record_freeze.validate_freeze_record(roundtripped, ledger)
        self.assertTrue(roundtripped["frozen"])
        self.assertEqual(roundtripped["verification"]["status"], "VERIFIED_ONCE")

    def test_nc3_01_selector_both_or_neither_rejected(self):
        ledger = self._load_pilot_ledger("pg_permissions")
        row = package_ledger.current_release(ledger)

        with self.assertRaises(legacy_record_freeze.LegacyFreezeError) as ctx_none:
            legacy_record_freeze.select_legacy_release(ledger)
        self.assertEqual(ctx_none.exception.code, "C3_INVALID_SELECTOR")

        with self.assertRaises(legacy_record_freeze.LegacyFreezeError) as ctx_both:
            legacy_record_freeze.select_legacy_release(
                ledger,
                release_id=row["releaseId"],
                release_tag=row["releaseTag"],
            )
        self.assertEqual(ctx_both.exception.code, "C3_INVALID_SELECTOR")

    def test_nc3_02_mismatched_release_id_and_tag_rejected(self):
        ledger = self._load_pilot_ledger("pg_repack")
        self.assertGreaterEqual(len(ledger["releases"]), 2)
        row_a = legacy_record_freeze.select_legacy_release(
            ledger, release_id=self._latest_legacy_release_id(ledger))
        # Only one legacy row remains after pg_repack's D1; clone it as a
        # second legacy row so the id/tag mismatch can point at two different
        # legacy rows (no live ledger still has two).
        row_b = copy.deepcopy(row_a)
        row_b["releaseId"] = row_a["releaseId"] + 1
        row_b["releaseTag"] = "v1.5.3-windows.3"
        ledger["releases"].append(row_b)
        self.assertNotEqual(row_a["releaseId"], row_b["releaseId"])
        self.assertNotEqual(row_a["releaseTag"], row_b["releaseTag"])

        marker_payload = _make_legacy_marker_payload(
            repository=ledger["repository"],
            release_tag=row_a["releaseTag"],
            packaging_commit=COMMIT_TARGET,
        )
        body = _make_legacy_release_body(marker_payload)
        release_meta = _make_release_meta(ledger, row_a, target_commitish=COMMIT_TARGET, body=body)
        record = legacy_record_freeze.build_freeze_record(
            ledger,
            row_a,
            release_meta,
            route="marker",
            marker=marker_payload,
        )
        record["releaseTag"] = row_b["releaseTag"]
        with self.assertRaises(legacy_record_freeze.LegacyFreezeError) as ctx:
            legacy_record_freeze.validate_freeze_record(record, ledger)
        self.assertEqual(ctx.exception.code, "C3_AMBIGUOUS_RELEASE_SELECTOR")

        bad_meta = copy.deepcopy(release_meta)
        bad_meta["tag_name"] = row_b["releaseTag"]
        with self.assertRaises(legacy_record_freeze.LegacyFreezeError) as ctx_meta:
            legacy_record_freeze.build_freeze_record(
                ledger,
                row_a,
                bad_meta,
                route="marker",
                marker=marker_payload,
            )
        self.assertEqual(ctx_meta.exception.code, "C3_RELEASE_METADATA_MISMATCH")

    def test_nc3_03_central_marker_in_legacy_body_rejected(self):
        ledger = self._load_pilot_ledger("pg_repack")
        row = legacy_record_freeze.select_legacy_release(ledger, release_id=self._latest_legacy_release_id(ledger))
        central_body = _make_central_marker_body(
            extension="pg_repack",
            od01_tag="pg_repack/v1.5.3-windows.2",
            sha=COMMIT_TARGET,
        )
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            legacy_record_freeze.classify_authoritative_route(ledger, row, central_body)
        self.assertEqual(ctx.exception.code, "C1_CROSS_ROUTE_FALLBACK_FORBIDDEN")

    def test_nc3_04_marker_packaging_commit_vs_target_commitish_mismatch_rejected(self):
        ledger = self._load_pilot_ledger("pg_repack")
        row = legacy_record_freeze.select_legacy_release(ledger, release_id=self._latest_legacy_release_id(ledger))
        marker_payload = _make_legacy_marker_payload(
            repository=ledger["repository"],
            release_tag=row["releaseTag"],
            packaging_commit=COMMIT_TARGET,
        )
        body = _make_legacy_release_body(marker_payload)

        with self.assertRaises(legacy_record_freeze.LegacyFreezeError) as ctx_classify:
            legacy_record_freeze.classify_authoritative_route(
                ledger,
                row,
                body,
                target_commitish=COMMIT_OTHER,
            )
        self.assertEqual(ctx_classify.exception.code, "C3_MARKER_COMMIT_MISMATCH")

        release_meta = _make_release_meta(ledger, row, target_commitish=COMMIT_OTHER)
        with self.assertRaises(legacy_record_freeze.LegacyFreezeError) as ctx_build:
            legacy_record_freeze.build_freeze_record(
                ledger,
                row,
                release_meta,
                route="marker",
                marker=marker_payload,
            )
        self.assertEqual(ctx_build.exception.code, "C3_MARKER_COMMIT_MISMATCH")

    def test_nc3_05_frozen_true_without_verified_once_rejected(self):
        ledger = self._load_pilot_ledger("pg_repack")
        row = legacy_record_freeze.select_legacy_release(ledger, release_id=self._latest_legacy_release_id(ledger))
        marker_payload = _make_legacy_marker_payload(
            repository=ledger["repository"],
            release_tag=row["releaseTag"],
            packaging_commit=COMMIT_TARGET,
        )
        body = _make_legacy_release_body(marker_payload)
        release_meta = _make_release_meta(ledger, row, target_commitish=COMMIT_TARGET, body=body)

        with self.assertRaises(legacy_record_freeze.LegacyFreezeError) as ctx_build:
            legacy_record_freeze.build_freeze_record(
                ledger,
                row,
                release_meta,
                route="marker",
                marker=marker_payload,
                verification=None,
                frozen=True,
            )
        self.assertEqual(ctx_build.exception.code, "C3_FROZEN_WITHOUT_VERIFICATION")

        draft = legacy_record_freeze.build_freeze_record(
            ledger,
            row,
            release_meta,
            route="marker",
            marker=marker_payload,
            frozen=False,
        )
        draft["frozen"] = True
        with self.assertRaises(legacy_record_freeze.LegacyFreezeError) as ctx_val:
            legacy_record_freeze.validate_freeze_record(draft, ledger)
        self.assertEqual(ctx_val.exception.code, "C3_FROZEN_WITHOUT_VERIFICATION")

    def test_nc3_06_fixed_inputs_missing_or_extra_asset_rejected(self):
        ledger = self._load_pilot_ledger("pg_permissions")
        legacy_row = next(r for r in ledger["releases"] if "repository" not in r)
        row = legacy_record_freeze.select_legacy_release(ledger, release_id=legacy_row["releaseId"])
        marker_payload = _make_legacy_marker_payload(
            repository=ledger["repository"],
            release_tag=row["releaseTag"],
            packaging_commit=COMMIT_TARGET,
        )
        body = _make_legacy_release_body(marker_payload)
        release_meta = _make_release_meta(ledger, row, target_commitish=COMMIT_TARGET, body=body)
        record = legacy_record_freeze.build_freeze_record(
            ledger,
            row,
            release_meta,
            route="marker",
            marker=marker_payload,
        )

        missing_one = copy.deepcopy(record)
        missing_one["fixedInputs"]["zips"].pop()
        with self.assertRaises(legacy_record_freeze.LegacyFreezeError) as ctx_missing:
            legacy_record_freeze.validate_freeze_record(missing_one, ledger)
        self.assertEqual(ctx_missing.exception.code, "C3_FIXED_INPUT_MISMATCH")

        extra_one = copy.deepcopy(record)
        extra_entry = copy.deepcopy(extra_one["fixedInputs"]["zips"][0])
        extra_entry["assetId"] = 999999999
        extra_entry["asset"] = "pg_permissions-REL_1_6-pg20-windows-x64.zip"
        extra_entry["pgMajor"] = "20"
        extra_one["fixedInputs"]["zips"].append(extra_entry)
        with self.assertRaises(legacy_record_freeze.LegacyFreezeError) as ctx_extra:
            legacy_record_freeze.validate_freeze_record(extra_one, ledger)
        self.assertEqual(ctx_extra.exception.code, "C3_FIXED_INPUT_MISMATCH")

    def test_nc3_07_tampered_repository_or_tag_in_freeze_record_rejected(self):
        ledger = self._load_pilot_ledger("pg_repack")
        row = legacy_record_freeze.select_legacy_release(ledger, release_id=self._latest_legacy_release_id(ledger))
        marker_payload = _make_legacy_marker_payload(
            repository=ledger["repository"],
            release_tag=row["releaseTag"],
            packaging_commit=COMMIT_TARGET,
        )
        body = _make_legacy_release_body(marker_payload)
        release_meta = _make_release_meta(ledger, row, target_commitish=COMMIT_TARGET, body=body)
        record = legacy_record_freeze.build_freeze_record(
            ledger,
            row,
            release_meta,
            route="marker",
            marker=marker_payload,
        )

        bad_repo = copy.deepcopy(record)
        bad_repo["repository"] = "pgextwin/build"
        with self.assertRaises(legacy_record_freeze.LegacyFreezeError) as ctx_repo:
            legacy_record_freeze.validate_freeze_record(bad_repo, ledger)
        self.assertEqual(ctx_repo.exception.code, "C3_FREEZE_RECORD_INVALID")

        bad_tag = copy.deepcopy(record)
        bad_tag["releaseTag"] = "v99.0-windows.1"
        with self.assertRaises(legacy_record_freeze.LegacyFreezeError) as ctx_tag:
            legacy_record_freeze.validate_freeze_record(bad_tag, ledger)
        self.assertEqual(ctx_tag.exception.code, "C3_RELEASE_NOT_FOUND")


if __name__ == "__main__":
    unittest.main()
