#!/usr/bin/env python3
"""Unit tests for the unified signed catalog feed v4 schema, generator, and external validator."""
import copy
import json
import subprocess
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from scripts import cli_signed_feed, package_ledger, validate_catalog

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schema" / "catalog-feed-v4.schema.json"
SHA_A = "a" * 40
HEX_1 = "1" * 64
HEX_2 = "2" * 64
HEX_3 = "3" * 64
HEX_4 = "4" * 64


def make_external_record(
    *,
    extension="pg_trickle",
    pg_major="18",
    version="0.108.3",
    asset="pg_trickle-0.108.3-pg18-windows-amd64.zip",
    url="https://github.com/trickle-labs/pg-trickle/releases/download/v0.108.3/pg_trickle-0.108.3-pg18-windows-amd64.zip",
    sha256=HEX_1,
    size=7029107,
    zip_profile="standard",
    upstream_verification=None,
    release_tag="v0.108.3",
    source_repo="trickle-labs/pg-trickle",
    repo_id=1164857056,
    release_id=404988260,
    asset_id=616203967,
):
    rec = {
        "extension": extension,
        "pgMajor": pg_major,
        "upstreamVersion": version,
        "assetName": asset,
        "originalProviderUrl": url,
        "originalSha256": sha256,
        "originalBytes": size,
        "license": "Apache-2.0",
        "latest": True,
        "licenseEvidence": [
            {
                "url": "https://github.com/trickle-labs/pg-trickle/blob/v0.108.3/LICENSE",
                "file": "LICENSE",
                "sha256": HEX_2,
            }
        ],
    }
    if zip_profile is not None:
        rec["zipProfile"] = zip_profile
    if upstream_verification is not None:
        rec["upstreamVerification"] = upstream_verification
    if release_tag is not None:
        rec["releaseTag"] = release_tag
    if source_repo is not None:
        rec["sourceRepo"] = source_repo
    if repo_id is not None:
        rec["repositoryId"] = repo_id
    if release_id is not None:
        rec["releaseId"] = release_id
    if asset_id is not None:
        rec["assetId"] = asset_id
    return rec


def make_standalone_record(
    *,
    item="psqlodbc",
    category="drivers",
    version="18.00.0006",
    asset="psqlodbc_x64.msi",
    url="https://github.com/postgresql-interfaces/psqlodbc/releases/download/REL-18_00_0006/psqlodbc_x64.msi",
    sha256=HEX_3,
    size=4587520,
    zip_profile=None,
):
    rec = {
        "item": item,
        "category": category,
        "pgMajor": None,
        "upstreamVersion": version,
        "assetName": asset,
        "originalProviderUrl": url,
        "originalSha256": sha256,
        "originalBytes": size,
        "license": "LGPL-2.0-or-later",
        "latest": True,
        "licenseEvidence": [
            {
                "url": "https://raw.githubusercontent.com/postgresql-interfaces/psqlodbc/96fa03dbc968c40920c907bf18d3b4cbd8efeebc/license.txt",
                "file": "license.txt",
                "sha256": HEX_4,
            }
        ],
    }
    if zip_profile is not None:
        rec["zipProfile"] = zip_profile
    return rec


class UnifiedFeedV4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(cls.schema)
        cls.validator = Draft202012Validator(cls.schema, format_checker=FormatChecker())
        cls.head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        cls.admissions = staticmethod(package_ledger.git_admissions(ROOT))

    def test_real_catalog_generates_valid_v4_unified_feed(self):
        feed = cli_signed_feed.build_feed(ROOT, self.head_sha, load_admission=self.admissions)
        self.validator.validate(feed)
        self.assertEqual(feed["schemaVersion"], "pgextwin-signed-catalog-feed/v4")
        names = {e["extension"] for e in feed["extensions"]}
        self.assertEqual(len(names), 60)
        self.assertIn("pg_textsearch", names)
        self.assertIn("timescaledb", names)
        self.assertIn("tdigest", names)
        for ext_name in ("oracle_fdw", "pg_crash", "pg_trickle", "pglogical", "postgis", "pgbouncer", "psqlodbc"):
            self.assertIn(ext_name, names)
        self.assertNotIn("pgvector", names)
        self.assertNotIn("pgroonga", names)
        by_name = {e["extension"]: e for e in feed["extensions"]}
        psp = by_name["pg_show_plans"]
        self.assertEqual({r["origin"] for r in psp["releases"]}, {"central", "external"})
        psp_ext_latest = [
            p["pgMajor"]
            for r in psp["releases"]
            if r["origin"] == "external"
            for p in r["packages"]
            if p.get("isLatest") is True
        ]
        psp_central_latest = [
            p["pgMajor"]
            for r in psp["releases"]
            if r["origin"] == "central"
            for p in r["packages"]
            if p.get("isLatest") is True
        ]
        self.assertEqual(psp_ext_latest, ["15", "16", "17", "18"])
        self.assertEqual(psp_central_latest, ["15", "16", "17", "18", "19"])
        external_bulk_latest = [
            (entry["extension"], p["pgMajor"], p["origin"], p["version"])
            for entry in feed["extensions"]
            for r in entry["releases"]
            for p in r["packages"]
            if p.get("isLatest") is True and p["origin"] in ("external", "standalone")
        ]
        self.assertEqual(len(external_bulk_latest), 26)
        self.assertEqual(
            [row[1:] for row in external_bulk_latest if row[0] == "pg_jis"],
            [(pg, "external", "1.0.0") for pg in ("15", "16", "17", "18", "19")],
        )
        self.assertEqual(
            [row[1] for row in external_bulk_latest if row[0] == "pg_show_plans"],
            ["15", "16", "17", "18"],
        )
        official_majors = {(row[0], row[1]) for row in external_bulk_latest}
        all_source_resolved = [
            (entry["extension"], p["pgMajor"], p["origin"], p["version"])
            for entry in feed["extensions"]
            for r in entry["releases"]
            for p in r["packages"]
            if p.get("isLatest") is True
            and not (p["origin"] in ("central", "legacy") and (entry["extension"], p["pgMajor"]) in official_majors)
        ]
        self.assertEqual(len(all_source_resolved), 277)
        psp_resolved = {row[1]: row[2] for row in all_source_resolved if row[0] == "pg_show_plans"}
        self.assertEqual(
            psp_resolved,
            {"15": "external", "16": "external", "17": "external", "18": "external", "19": "central"},
        )
        # Single external item and exact --version entries remain selectable
        self.assertIn(("pg_show_plans", "18", "external", "2.1.8"), external_bulk_latest)
        self.assertIn(("oracle_fdw", "18", "external", "2.9.0"), external_bulk_latest)
        pglogical = by_name["pglogical"]
        self.assertEqual(pglogical["origin"], "central")
        self.assertEqual(
            [p["pgMajor"] for p in pglogical["releases"][0]["packages"]],
            ["15", "16", "17", "18", "19"],
        )
        postgis = by_name["postgis"]
        self.assertEqual(postgis["origin"], "external")
        self.assertEqual(
            [p["pgMajor"] for p in postgis["releases"][0]["packages"]],
            ["15", "16", "17", "18", "19"],
        )
        for entry in feed["extensions"]:
            self.assertIn(entry["origin"], ("central", "legacy", "external", "standalone"))
            for rel in entry["releases"]:
                self.assertIn(rel["origin"], ("central", "legacy", "external", "standalone"))
                for pkg in rel["packages"]:
                    self.assertEqual(pkg["origin"], rel["origin"])
                    self.assertTrue(pkg["downloadUrl"].startswith("https://"))
                    self.assertIn("strength", pkg["upstreamVerification"])
                    self.assertIn("method", pkg["upstreamVerification"])

    def test_external_large_bundle_and_standalone_records_validate_against_v4_schema(self):
        ext_records = [
            make_external_record(),
            make_external_record(
                extension="postgis",
                pg_major="18",
                version="3.7.0",
                asset="postgis-bundle-pg18-3.7.0x64.zip",
                url="https://download-cache.osgeo.org/postgis/windows/pg18/postgis-bundle-pg18-3.7.0x64.zip",
                sha256=HEX_2,
                size=130_000_000,
                zip_profile="large-bundle",
                upstream_verification={
                    "strength": "https-pin-only",
                    "method": "intake-byte-hash-pin",
                    "notes": "Verified real bytes at intake; pinned via Sigstore-signed catalog feed.",
                },
                release_tag=None,
                source_repo=None,
                repo_id=None,
                release_id=None,
                asset_id=None,
            ),
            # EOL PG14 external record is cleanly omitted when cohort starts at PG15.
            make_external_record(
                extension="oracle_fdw",
                pg_major="14",
                version="2.9.0",
                asset="oracle_fdw-2.9.0-pg14-win64.zip",
                url="https://github.com/laurenz/oracle_fdw/releases/download/ORACLE_FDW_2_9_0/oracle_fdw-2.9.0-pg14-win64.zip",
                sha256=HEX_3,
                size=375533,
                release_tag="ORACLE_FDW_2_9_0",
                source_repo="laurenz/oracle_fdw",
            ),
            make_external_record(
                extension="oracle_fdw",
                pg_major="18",
                version="2.9.0",
                asset="oracle_fdw-2.9.0-pg18-win64.zip",
                url="https://github.com/laurenz/oracle_fdw/releases/download/ORACLE_FDW_2_9_0/oracle_fdw-2.9.0-pg18-win64.zip",
                sha256=HEX_4,
                size=365101,
                release_tag="ORACLE_FDW_2_9_0",
                source_repo="laurenz/oracle_fdw",
            ),
        ]
        standalone_records = [
            make_standalone_record(),
            make_standalone_record(
                item="pgbouncer",
                category="tools",
                version="1.26.1",
                asset="pgbouncer-1.26.1-windows-x86_64.zip",
                url="https://github.com/pgbouncer/pgbouncer/releases/download/pgbouncer_1_26_1/pgbouncer-1.26.1-windows-x86_64.zip",
                sha256=HEX_1,
                size=2540874,
                zip_profile="standard",
            ),
        ]
        feed = cli_signed_feed.build_feed(
            ROOT,
            self.head_sha,
            load_admission=self.admissions,
            external_records=ext_records,
            standalone_records=standalone_records,
        )
        self.validator.validate(feed)
        by_name = {e["extension"]: e for e in feed["extensions"]}

        pglogical = by_name["pglogical"]
        self.assertEqual(pglogical["origin"], "central")
        self.assertEqual(
            [p["pgMajor"] for p in pglogical["releases"][0]["packages"]],
            ["15", "16", "17", "18", "19"],
        )
        postgis = by_name["postgis"]
        self.assertEqual(postgis["origin"], "external")
        self.assertEqual(postgis["releases"][0]["packages"][0]["zipProfile"], "large-bundle")
        self.assertEqual(
            postgis["releases"][0]["packages"][0]["upstreamVerification"]["strength"],
            "https-pin-only",
        )

        oracle = by_name["oracle_fdw"]
        self.assertEqual([p["pgMajor"] for p in oracle["releases"][0]["packages"]], ["18"])

        psqlodbc = by_name["psqlodbc"]
        self.assertEqual(psqlodbc["origin"], "standalone")
        self.assertEqual(psqlodbc["category"], "drivers")
        self.assertIsNone(psqlodbc["releases"][0]["packages"][0]["pgMajor"])
        self.assertNotIn("zipProfile", psqlodbc["releases"][0]["packages"][0])

        pgbouncer = by_name["pgbouncer"]
        self.assertEqual(pgbouncer["origin"], "standalone")
        self.assertEqual(pgbouncer["releases"][0]["packages"][0]["zipProfile"], "standard")

    def test_hybrid_extension_merge_supports_external_and_central_releases(self):
        # Simulates Phase 0 decision (3): pg_show_plans having external official PG15-18 alongside central PG19.
        ext_records = [
            make_external_record(
                extension="pg_show_plans",
                pg_major="18",
                version="2.1.8-official",
                asset="pg_show_plans-2.1.8-pg18-win64.zip",
                url="https://repository.cybertec.at/windows/public/18/extension/pg_show_plans-2.1.8-pg18-win64.zip",
                sha256=HEX_3,
                size=123456,
                release_tag="cybertec-2.1.8",
                source_repo=None,
                repo_id=None,
                release_id=None,
                asset_id=None,
            )
        ]
        feed = cli_signed_feed.build_feed(
            ROOT,
            self.head_sha,
            load_admission=self.admissions,
            external_records=ext_records,
        )
        self.validator.validate(feed)
        entry = next(e for e in feed["extensions"] if e["extension"] == "pg_show_plans")
        origins = {rel["origin"] for rel in entry["releases"]}
        self.assertEqual(origins, {"central", "legacy", "external"} & origins)
        self.assertIn("central", origins)
        self.assertIn("external", origins)
        ext_pkgs = [p for r in entry["releases"] if r["origin"] == "external" for p in r["packages"]]
        self.assertEqual([(p["pgMajor"], p["isLatest"]) for p in ext_pkgs], [("18", True)])
        central_latest = [
            p["pgMajor"]
            for r in entry["releases"]
            if r["origin"] == "central"
            for p in r["packages"]
            if p.get("isLatest") is True
        ]
        self.assertIn("19", central_latest)

    def test_external_validator_passes_real_files_and_rejects_tampered_records(self):
        self.assertEqual(validate_catalog.validate_external_catalog_files(ROOT), [])

        valid_doc = {
            "schemaVersion": "pgextwin-external-direct-get/v1",
            "records": [make_external_record()],
        }
        self.assertEqual(
            validate_catalog.validate_external_record_list(
                valid_doc, label="external/direct-get.json", kind="external"
            ),
            [],
        )

        # 1. Non-HTTPS URL rejected
        bad_url = copy.deepcopy(valid_doc)
        bad_url["records"][0]["originalProviderUrl"] = "http://example.com/pg_trickle-0.108.3-pg18-windows-amd64.zip"
        self.assertTrue(
            validate_catalog.validate_external_record_list(bad_url, label="test", kind="external")
        )

        # 2. URL filename mismatch rejected
        bad_asset_url = copy.deepcopy(valid_doc)
        bad_asset_url["records"][0]["originalProviderUrl"] = "https://example.com/different.zip"
        self.assertTrue(
            validate_catalog.validate_external_record_list(bad_asset_url, label="test", kind="external")
        )

        # 3. Bad SHA-256 rejected
        bad_sha = copy.deepcopy(valid_doc)
        bad_sha["records"][0]["originalSha256"] = "not-a-sha"
        self.assertTrue(
            validate_catalog.validate_external_record_list(bad_sha, label="test", kind="external")
        )

        # 4. Missing licenseEvidence rejected
        bad_lic = copy.deepcopy(valid_doc)
        bad_lic["records"][0]["licenseEvidence"] = []
        self.assertTrue(
            validate_catalog.validate_external_record_list(bad_lic, label="test", kind="external")
        )

        # 5. Invalid zipProfile rejected
        bad_profile = copy.deepcopy(valid_doc)
        bad_profile["records"][0]["zipProfile"] = "huge-zip"
        self.assertTrue(
            validate_catalog.validate_external_record_list(bad_profile, label="test", kind="external")
        )

        # 6. Invalid upstreamVerification rejected
        bad_uv = copy.deepcopy(valid_doc)
        bad_uv["records"][0]["upstreamVerification"] = {"strength": "magic", "method": "intake-byte-hash-pin"}
        self.assertTrue(
            validate_catalog.validate_external_record_list(bad_uv, label="test", kind="external")
        )

        # 7. Duplicate URL rejected
        dup_url = copy.deepcopy(valid_doc)
        dup_url["records"].append(copy.deepcopy(valid_doc["records"][0]))
        self.assertTrue(
            validate_catalog.validate_external_record_list(dup_url, label="test", kind="external")
        )


    def test_postgis_bundle_aliases_in_v4_feed_and_no_unsigned_fallback_in_program_cs(self):
        feed = cli_signed_feed.build_feed(ROOT, self.head_sha, load_admission=self.admissions)
        self.validator.validate(feed)
        postgis = next(e for e in feed["extensions"] if e["extension"] == "postgis")
        pkgs = [p for r in postgis["releases"] for p in r["packages"]]
        self.assertEqual(len(pkgs), 5)
        for pkg in pkgs:
            aliases = {a["extension"]: a["version"] for a in pkg.get("aliases", [])}
            self.assertIn("pgrouting", aliases)
            self.assertIn("pg_sphere", aliases)
            self.assertEqual(aliases["pg_sphere"], "1.5.2")
            self.assertEqual(aliases["pgrouting"], "4.0.1" if pkg["pgMajor"] == "15" else "4.0.3")

        program_cs = (ROOT / "dotnet/src/PgExtWin.Cli/Program.cs").read_text(encoding="utf-8")
        self.assertNotIn("ExternalSignedCatalogCohort", program_cs)

if __name__ == "__main__":
    unittest.main()
