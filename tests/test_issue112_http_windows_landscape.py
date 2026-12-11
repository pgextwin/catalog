"""Issue #112: http transitioned to central-only distributed release; external community ZIPs remain unaudited."""
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from scripts import identity_records


ROOT = Path(__file__).resolve().parents[1]


class HttpWindowsResearchBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.identity = json.loads(
            (ROOT / "identities/http.json").read_text(encoding="utf-8")
        )
        cls.entry = identity_records.project_landscape_v1(cls.identity)
        cls.catalog = json.loads((ROOT / "index.json").read_text(encoding="utf-8"))
        cls.schema = json.loads(
            (ROOT / "schema/landscape-extension.schema.json").read_text(encoding="utf-8")
        )

    def test_distributed_entry_is_schema_valid_and_central_only(self):
        validator = Draft202012Validator(self.schema, format_checker=FormatChecker())
        self.assertEqual([], list(validator.iter_errors(self.entry)))
        http_entries = [
            item for item in self.catalog["identities"] if item["name"] == "http"
        ]
        self.assertEqual(len(http_entries), 1)
        self.assertEqual(http_entries[0]["intakeClass"], "distributed")
        self.assertEqual(http_entries[0]["ledgerPath"], "packages/http.json")
        self.assertIn("http", self.catalog["extensions"])
        self.assertEqual(self.entry["pgextwinCatalogName"], "http")
        self.assertEqual(self.entry["name"], "http")
        self.assertEqual(self.entry["status"], "implemented")
        self.assertEqual(self.identity["distribution"]["repository"], "pgextwin/build")
        self.assertTrue(self.identity["distribution"]["centralOnly"])
        self.assertEqual(self.entry["windowsBinarySources"], [])

    def test_audited_per_major_urls_remain_research_only(self):
        doc = (ROOT / "docs/issue-112-http-windows-source-intake.md").read_text(
            encoding="utf-8"
        )
        for major, version in ((14, "1.5.0"), (15, "1.6.1"),
                               (16, "1.6.1"), (17, "1.7.1"), (18, "1.7.1")):
            with self.subTest(pg=major):
                self.assertIn(
                    f"https://www.postgresonline.com/downloads/pg{major}http_w64.zip",
                    doc,
                )
                self.assertIn(f"| {major} | {version} |", doc)
        self.assertIn("Cryptographic original-byte verification", doc)
        self.assertIn("NOT VERIFIED", doc)
        self.assertIn("PUBLIC_GET_DENY / MIRROR_DENY / RELEASE_DENY", doc)
        self.assertIn("Do not fabricate such IDs", doc)


if __name__ == "__main__":
    unittest.main()
