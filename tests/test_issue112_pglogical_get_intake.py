"""Read-only exact-byte pglogical 2.4.8-w1 4-PG cohort intake; no signed admission."""
import copy
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from external_direct_get_intake import inspect_intake, validate_intake  # noqa: E402
from external_direct_link_review import strict_read  # noqa: E402

PATH = ROOT / "config/issue112-pglogical-248-direct-get-intake-v1.json"
EXPECTED = {
    "15": (541766450, 176749,
           "ff60107d6adef9a5b61dc2b78214f8ac9831a8df8f230a9cd9c90e7f7d3ebef2"),
    "16": (541766449, 176275,
           "be599b6d3171cbb4d12d26bab51f909cb179af3ad7b4b6768c5fb89f4dec1157"),
    "17": (541766446, 176170,
           "3cba8b233db52835ca62586d337132c816c42237151716e57dfa28a860633d7b"),
    "18": (541766448, 176460,
           "1f69a4528b506a1bda01b8171f83d44268bbefe08b0adab49e00788c26d52eb3"),
}


class PgLogicalDirectGetIntakeTests(unittest.TestCase):
    def setUp(self):
        self.doc = strict_read(PATH)

    def snapshot(self):
        assets = [
            {
                "id": row["assetId"],
                "name": row["assetName"],
                "size": row["originalBytes"],
                "digest": "sha256:" + row["originalSha256"],
                "state": "uploaded",
                "browser_download_url": row["originalProviderUrl"],
            }
            for row in self.doc["records"]
        ]
        return {
            "semihkiroglu/pglogical-windows": {
                "repository": {
                    "full_name": "semihkiroglu/pglogical-windows",
                    "id": 1324318750,
                    "html_url": "https://github.com/semihkiroglu/pglogical-windows",
                },
                "release": {
                    "id": 381578857,
                    "tag_name": "2.4.8-w1",
                    "draft": False,
                    "prerelease": False,
                    "html_url": "https://github.com/semihkiroglu/pglogical-windows/releases/tag/2.4.8-w1",
                    "assets": assets,
                },
            }
        }

    def test_four_review_only_exact_source_records(self):
        rows = validate_intake(self.doc)
        self.assertEqual(len(rows), 4)
        self.assertEqual([r["pgMajor"] for r in rows], ["15", "16", "17", "18"])
        for row in rows:
            identity = (row["assetId"], row["originalBytes"], row["originalSha256"])
            self.assertEqual(identity, EXPECTED[row["pgMajor"]])
            self.assertEqual((row["repositoryId"], row["releaseId"], row["releaseTag"]),
                             (1324318750, 381578857, "2.4.8-w1"))
            self.assertEqual(row["sourceRepo"], "semihkiroglu/pglogical-windows")
            self.assertEqual(row["providerType"], "community")
            self.assertEqual(row["licenseSpdx"], "PostgreSQL")
            self.assertEqual(row["licenseUrl"],
                             "https://github.com/semihkiroglu/pglogical-windows/blob/2.4.8-w1/LICENSE")
            self.assertIn("https://github.com/2ndQuadrant/pglogical/blob/REL2_4_8/COPYRIGHT",
                          row["noticeTreatment"])
            self.assertIn("https://github.com/semihkiroglu/pglogical-windows/blob/2.4.8-w1/THIRD_PARTY_NOTICES.md",
                          row["noticeTreatment"])
            self.assertEqual((row["runtimeEvidence"]["runId"],
                              row["runtimeEvidence"]["event"],
                              row["runtimeEvidence"]["headSha"]),
                             (43443993355, "pull_request",
                              "be04287af8da83c990446e1f8950d836a197ddb9"))
            self.assertFalse(row["downloadAuthorized"])
            self.assertFalse(row["mirrorAuthorized"])
            self.assertFalse(row["sourcePublisherAuthorized"])

        report = inspect_intake(document=self.doc)
        self.assertEqual(report["sourceSpecificCandidates"], 4)
        self.assertEqual(report["metadataMatchesWithoutAuthenticatingSnapshots"], 0)
        self.assertEqual(report["state"], "CANDIDATE_ONLY_PUBLISH_DENY")
        self.assertEqual(report["approvalIssuer"], "NONE")
        self.assertFalse(report["downloadAuthorized"])
        self.assertFalse(report["independentSigstoreAuthorizedPin"])
        self.assertFalse(report["mirrorAuthorized"])
        self.assertFalse(report["redistributionAuthorized"])

        pg18_only = copy.deepcopy(self.doc)
        pg18_only["records"] = [pg18_only["records"][-1]]
        pg18_report = inspect_intake(ROOT, pg18_only, self.snapshot())
        self.assertEqual(pg18_report["metadataMatchesWithoutAuthenticatingSnapshots"], 1)
        self.assertFalse(pg18_report["downloadAuthorized"])
        self.assertEqual(pg18_report["approvalIssuer"], "NONE")

    def test_asset_substitution_and_hash_tampering_denied(self):
        pg18_only = copy.deepcopy(self.doc)
        pg18_only["records"] = [pg18_only["records"][-1]]
        pg18_only["records"][0]["originalSha256"] = "0" * 64
        with self.assertRaises(ValueError):
            inspect_intake(ROOT, pg18_only, self.snapshot())

        doc = copy.deepcopy(self.doc)
        doc["records"][1]["assetId"] = doc["records"][0]["assetId"]
        with self.assertRaises(ValueError):
            validate_intake(doc)

        doc = copy.deepcopy(self.doc)
        doc["records"][2]["sourceRepo"] = "pgextwin/catalog"
        with self.assertRaises(ValueError):
            validate_intake(doc)

    def test_privilege_elevation_and_duplicates_denied(self):
        for key in ("downloadAuthorized", "publicationAuthorized",
                    "independentSignedAdmission", "mirrorAuthorized",
                    "redistributionAuthorized"):
            doc = copy.deepcopy(self.doc)
            doc[key] = True
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_intake(doc)
        for key in ("sourcePublisherAuthorized", "downloadAuthorized", "mirrorAuthorized"):
            doc = copy.deepcopy(self.doc)
            doc["records"][0][key] = True
            with self.subTest(row_key=key), self.assertRaises(ValueError):
                validate_intake(doc)
        doc = copy.deepcopy(self.doc)
        doc["records"].append(copy.deepcopy(doc["records"][0]))
        with self.assertRaises(ValueError):
            validate_intake(doc)

    def test_forged_license_url_pg_major_and_runtime_event_denied(self):
        for key, value in (
            ("originalSha256", "not-a-sha256"),
            ("originalProviderUrl", "https://example.invalid/pglogical.zip"),
            ("licenseUrl", "https://github.com/semihkiroglu/pglogical-windows/blob/main/LICENSE"),
            ("pgMajor", "19"),
            ("targetEnvironment", "Linux x64"),
        ):
            doc = copy.deepcopy(self.doc)
            doc["records"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_intake(doc)
        for bad_event in ("workflow_dispatch", "schedule", "issue_comment"):
            doc = copy.deepcopy(self.doc)
            doc["records"][0]["runtimeEvidence"]["event"] = bad_event
            with self.subTest(event=bad_event), self.assertRaises(ValueError):
                validate_intake(doc)

    def test_exact_json_is_deny_only_and_no_zip(self):
        self.assertTrue(PATH.is_file())
        self.assertFalse(any(p.suffix in (".zip", ".exe", ".7z") for p in PATH.parent.iterdir()))
        self.assertFalse(self.doc["downloadAuthorized"])
        self.assertFalse(self.doc["publicationAuthorized"])
        self.assertEqual(self.doc["authorizationIssuer"], "NONE")


if __name__ == "__main__":
    unittest.main()
