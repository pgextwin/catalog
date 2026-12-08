"""Adversarial exact pglogical 2.4.8-w1 four-asset signed source parser tests (OFFLINE)."""
import copy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from validate_public_get_pin import Denied, ROW_KEYS, scan, validate_document  # noqa: E402

NOW = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)
INTAKE = ROOT / "config/issue112-pglogical-248-direct-get-intake-v1.json"


def signed_example():
    intake = json.loads(INTAKE.read_text(encoding="utf-8"))
    records = []
    for row in intake["records"]:
        r = {key: row[key] for key in ROW_KEYS if key in row}
        r.update(approvedOperation="ORIGINAL_PROVIDER_GET_ONLY",
                 downloadAuthorized=True, mirrorAuthorized=False)
        records.append(r)
    return {
        "schemaVersion": "pgextwin-external-direct-get-admission/v1",
        "sourceKind": "EXTERNAL_GITHUB_RELEASE_ASSET",
        "issuerRepository": "pgextwin/build",
        "issuerCommit": "a" * 40,
        "catalogCommit": "b" * 40,
        "issuerEvent": "workflow_dispatch",
        "issuerRunId": 987654321,
        "issuerRunAttempt": 1,
        "ownerActor": "ShutenOishi",
        "ownerId": 27071164,
        "publisherEnvironment": "external-direct-provider-publisher",
        "publisherAppId": 5609317,
        "approvedOperation": "ORIGINAL_PROVIDER_GET_ONLY",
        "issuedAt": "2026-12-08T12:00:00Z",
        "expiresAt": "2026-12-09T12:00:00Z",
        "downloadAuthorized": True,
        "mirrorAuthorized": False,
        "redistributionAuthorized": False,
        "records": records,
    }


class PgLogicalSignedPinTests(unittest.TestCase):
    def test_four_exact_assets_and_expiry(self):
        doc = signed_example()
        self.assertEqual(
            validate_document(doc, "run-987654321", now=NOW, source="pglogical"),
            "ACTIVE",
        )
        self.assertEqual(
            validate_document(doc, "run-987654321", now=NOW + timedelta(hours=25),
                              source="pglogical"),
            "EXPIRED_ARCHIVE_DOWNLOAD_DENY",
        )
        with self.assertRaises(Denied):
            validate_document(doc, "run-987654321", now=NOW, source="hypopg")

    def test_no_source_identity_hash_or_notice_substitution(self):
        for name, field, value in (
            ("sha", "originalSha256", "0" * 64),
            ("source", "sourceRepo", "laurenz/oracle_fdw"),
            ("asset", "assetId", 1),
            ("major", "pgMajor", "14"),
            ("license", "licenseUrl", "https://other.invalid/LICENSE"),
            ("mirror", "mirrorAuthorized", True),
            ("download_false", "downloadAuthorized", False),
            ("notice_missing_third_party", "noticeTreatment", "PostgreSQL License only " * 6),
            ("dep_missing_run", "dependencyTreatment", "semihkiroglu/pglogical-windows without run id " * 4),
            ("pg19_forgery", "targetEnvironment", "EDB PostgreSQL 19.0 Windows x64 community binary " * 2),
        ):
            doc = copy.deepcopy(signed_example())
            doc["records"][1][field] = value
            with self.subTest(case=name), self.assertRaises(Denied):
                validate_document(doc, "run-987654321", now=NOW, source="pglogical")

    def test_missing_extra_or_reordered_records_denied(self):
        base = signed_example()["records"]
        for records in (
            base[:3],
            base + [base[0]],
            list(reversed(base)),
        ):
            doc = signed_example()
            doc["records"] = records
            with self.assertRaises(Denied):
                validate_document(doc, "run-987654321", now=NOW, source="pglogical")

    def test_unsigned_intake_cannot_pass_as_signed_admission(self):
        source = json.loads(INTAKE.read_text(encoding="utf-8"))
        self.assertFalse(source["downloadAuthorized"])
        self.assertFalse(source["independentSignedAdmission"])
        with self.assertRaises(Denied):
            validate_document(source, "run-987654321", now=NOW, source="pglogical")

    def test_scan_accepts_two_file_layout_and_denies_zip_or_unknown_source(self):
        with tempfile.TemporaryDirectory() as d:
            parent = Path(d) / "external/signed-direct-get"
            entry = parent / "pglogical/run-987654321"
            entry.mkdir(parents=True)
            (entry / "external-get-admission.json").write_text(
                json.dumps(signed_example()), encoding="utf-8")
            (entry / "attestation.json").write_bytes(b"x" * 250)
            result = scan(d, now=NOW, online=False)
            self.assertEqual(len(result), 1)
            self.assertEqual(result[0]["source"], "pglogical")
            self.assertEqual(result[0]["status"], "ACTIVE")
            self.assertFalse(result[0]["mirrorAuthorized"])
            self.assertFalse(result[0]["redistributionAuthorized"])

            (entry / "pglogical-2.4.8-pg18-w1-x64.zip").write_bytes(b"fake")
            with self.assertRaises(Denied):
                scan(d, now=NOW, online=False)
            (entry / "pglogical-2.4.8-pg18-w1-x64.zip").unlink()

            (parent / "oracle_fdw").mkdir()
            with self.assertRaises(Denied):
                scan(d, now=NOW, online=False)


if __name__ == "__main__":
    unittest.main()
