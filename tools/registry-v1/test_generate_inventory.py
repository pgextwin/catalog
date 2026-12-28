"""Tests for generate_inventory.py.  All asset identities are synthetic fixtures."""
from __future__ import annotations

import copy
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from generate_inventory import ASSET_SCHEMA, SUPPLY_SCHEMA, generate
from test_inventory_consistency import DATA, strict_json

BUILD_ID = 1512723678


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def direct_record(name, pg, version, repo, repo_id, tag, asset, host_url=None, **extra):
    url = host_url or f"https://github.com/{repo}/releases/download/{tag}/{asset}"
    record = {"extension": name, "pgMajor": str(pg), "upstreamVersion": version,
              "sourceRepo": repo, "repositoryId": repo_id,
              "releaseId": 5000 + pg if repo_id else 0,
              "assetId": 6000 + pg if repo_id else 0,
              "releaseTag": tag, "assetName": asset, "originalProviderUrl": url,
              "originalBytes": 100000, "originalSha256": sha(asset),
              "license": "PostgreSQL", "latest": True, "zipProfile": "standard",
              "licenseEvidence": [{"url": f"https://example.invalid/{name}/LICENSE",
                                   "sha256": sha(name + "license"), "file": "LICENSE"}]}
    record.update(extra)
    return record


def make_legacy(base: Path, baseline):
    (base / "packages").mkdir(parents=True)
    (base / "identities").mkdir()
    (base / "external").mkdir()
    for manifest in baseline["buildManifests"]:
        name = manifest["name"]
        versions = {pg: ("19.0" if name == "pgaudit" and pg == 19 else
                         "1.7.2" if name == "pgaudit" else "1.0.0")
                    for pg in manifest["pgMajors"]}
        doc = {"name": name, "displayName": name, "description": f"{name} fixture summary.",
               "license": "PostgreSQL", "latestReleaseId": 42,
               "releases": [{"releaseId": 42, "releaseTag": f"{name}/v1.0.0-windows.1",
                             "packages": [{"pgMajor": str(pg), "version": versions[pg],
                                           "license": {"name": "PostgreSQL"}}
                                          for pg in manifest["pgMajors"]]}]}
        (base / "packages" / f"{name}.json").write_text(json.dumps(doc))
    (base / "index.json").write_text(json.dumps(
        {"extensions": [m["name"] for m in baseline["buildManifests"]]}))
    direct = []
    for pg in (15, 16, 17, 18):
        direct.append(direct_record("oracle_fdw", pg, "2.9.0", "laurenz/oracle_fdw", 14332609,
                                    "ORACLE_FDW_2_9_0", f"oracle_fdw-2.9.0-pg{pg}-win64.zip"))
        direct.append(direct_record(
            "pg_crash", pg, "0.3", "cybertec-postgresql/pg_crash", 0, "v0.3",
            f"pg_crash-{pg}-public-v0.3-1.zip",
            host_url=f"https://repository.cybertec.at/windows/public/{pg}/extension/pg_crash-{pg}-public-v0.3-1.zip"))
        direct.append(direct_record(
            "pg_show_plans", pg, "2.1.8", "cybertec-postgresql/pg_show_plans", 0,
            "cybertec-v2.1.8-1", f"pg_show_plans-{pg}-public-v2.1.8-1.zip",
            host_url=f"https://repository.cybertec.at/windows/public/{pg}/extension/pg_show_plans-{pg}-public-v2.1.8-1.zip"))
    direct.append(direct_record("pg_trickle", 18, "0.110.0", "trickle-labs/pg-trickle",
                                1164857056, "v0.110.0", "pg_trickle-0.110.0-pg18-windows-amd64.zip"))
    for pg in (15, 16, 17, 18, 19):
        version = "3.6.2" if pg == 15 else "3.7.0"
        direct.append(direct_record(
            "postgis", pg, version, "postgis/postgis", 0, version,
            f"postgis-bundle-pg{pg}-{version}x64.zip",
            host_url=f"https://download-cache.osgeo.org/postgis/windows/pg{pg}/postgis-bundle-pg{pg}-{version}x64.zip",
            zipProfile="large-bundle", provider="osgeo",
            pgroutingVersion="4.0.1" if pg == 15 else "4.0.3", pgSphereVersion="1.5.2"))
        direct.append(direct_record("pg_jis", pg, "1.0.0", "ShutenOishi/pg_jis", 1504187507,
                                    "v1.0.0", f"pg_jis-v1.0.0-pg{pg}-windows-x64.zip"))
    assert len(direct) == 23
    (base / "external/direct-get.json").write_text(json.dumps(
        {"schemaVersion": "pgextwin-external-direct-get/v1", "records": direct}))
    standalone = []
    for item, category, version, asset, repo, tag in (
            ("pgbouncer", "tools", "1.26.2", "pgbouncer-1.26.2-windows-x86_64.zip",
             "pgbouncer/pgbouncer", "pgbouncer_1_26_2"),
            ("psqlodbc", "drivers", "18.00.0010", "psqlodbc_x64.msi",
             "postgresql-interfaces/psqlodbc", "REL-18_00_0010"),
            ("psqlodbc", "drivers", "18.00.0010", "psqlodbc_x86.msi",
             "postgresql-interfaces/psqlodbc", "REL-18_00_0010")):
        record = {"item": item, "category": category, "pgMajor": None,
                  "upstreamVersion": version, "assetName": asset, "originalBytes": 200000,
                  "originalSha256": sha(asset),
                  "originalProviderUrl": f"https://github.com/{repo}/releases/download/{tag}/{asset}",
                  "license": "ISC", "latest": True,
                  "licenseEvidence": [{"url": f"https://example.invalid/{item}/LICENSE",
                                       "sha256": sha(item + "license"), "file": "LICENSE"}]}
        if asset.endswith(".zip"):
            record["zipProfile"] = "standard"
        standalone.append(record)
    (base / "external/standalone-get.json").write_text(json.dumps(
        {"schemaVersion": "pgextwin-standalone-get/v1", "records": standalone}))
    (base / "identities/postgis.json").write_text(json.dumps(
        {"name": "postgis", "displayName": "PostGIS", "description": "Spatial fixture."}))
    for name in ("oracle_fdw", "pg_crash", "pg_trickle"):
        (base / "identities" / f"{name}.json").write_text(json.dumps(
            {"name": name, "description": f"{name} fixture summary."}))


def make_asset_manifest(baseline):
    assets, asset_id = [], 900000
    for manifest in baseline["buildManifests"]:
        name = manifest["name"]
        tag_version = "19.0" if name == "pgaudit" else "1.0.0"
        tag = f"{name}/v{tag_version}-windows.1"
        for pg in manifest["pgMajors"]:
            asset_id += 1
            asset = f"{name}-{tag_version}-pg{pg}-windows-x64.zip"
            assets.append({"package": name, "pgMajor": pg, "architecture": "x64",
                           "tag": tag, "assetName": asset,
                           "url": f"https://github.com/pgextwin/build/releases/download/{tag}/{asset}",
                           "bytes": 100000, "sha256": sha(asset), "repositoryId": BUILD_ID,
                           "releaseId": 700000 + len(name), "assetId": asset_id})
            sbom = asset[:-4] + ".spdx.json"
            assets.append({"assetName": sbom,
                           "url": f"https://github.com/pgextwin/build/releases/download/{tag}/{sbom}",
                           "bytes": 1000, "sha256": sha(sbom), "repositoryId": BUILD_ID,
                           "releaseId": 700000 + len(name), "assetId": asset_id + 500000})
    for item, pg_arch, asset, repo_id, tag in (
            ("pgbouncer", "x64", "pgbouncer-1.26.2-windows-x86_64.zip", 111, "pgbouncer_1_26_2"),
            ("psqlodbc", "x64", "psqlodbc_x64.msi", 222, "REL-18_00_0010"),
            ("psqlodbc", "x86", "psqlodbc_x86.msi", 222, "REL-18_00_0010")):
        repo = "pgbouncer/pgbouncer" if item == "pgbouncer" else "postgresql-interfaces/psqlodbc"
        assets.append({"package": item, "pgMajor": None, "architecture": pg_arch, "tag": tag,
                       "assetName": asset,
                       "url": f"https://github.com/{repo}/releases/download/{tag}/{asset}",
                       "bytes": 200000, "sha256": sha(asset), "repositoryId": repo_id,
                       "releaseId": 8000, "assetId": 8100 + sum(asset.encode())})
    assets.append({"assetName": "pgextwin.exe", "bytes": 1, "sha256": sha("cli")})
    return {"schema": ASSET_SCHEMA, "assets": assets}


def make_supply(baseline):
    packages = {}
    for manifest in baseline["buildManifests"]:
        name = manifest["name"]
        packages[name] = {"evidenceRefsByOrigin": {"central": [
            {"kind": "license", "url": f"https://example.invalid/{name}/LICENSE",
             "sha256": sha(name + "license")},
            {"kind": "provenance", "url": f"https://example.invalid/{name}/provenance",
             "sha256": sha(name + "provenance")}]}}
    packages["pgaudit"]["versionsByPgMajor"] = {
        str(pg): ("19.0" if pg == 19 else "1.7.2") for pg in (15, 16, 17, 18, 19)}
    packages["anon"]["parityBySlot"] = {"15": {"parity": "noted", "sourcePatch": "runtime_patch",
                                               "parityReasons": ["os_behavior"]}}
    for name in ("oracle_fdw", "pg_crash", "pg_show_plans", "pg_trickle", "postgis",
                 "pg_jis", "pgbouncer", "psqlodbc"):
        packages.setdefault(name, {})["evidenceRefs"] = [
            {"kind": "upstream", "url": f"https://example.invalid/{name}/upstream",
             "sha256": sha(name + "upstream")}]
    for name in ("pg_jis", "pgbouncer", "psqlodbc"):
        packages[name]["summary"] = f"{name} fixture summary."
    packages["postgis"]["category"] = "spatial"
    return {"schema": SUPPLY_SCHEMA,
            "defaults": {"category": "extensions",
                         "priorities": {"central": 10, "external": 20, "standalone": 10}},
            "packages": packages}


class GenerateInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.baseline = strict_json(ROOT / DATA)
        cls.tmp = tempfile.TemporaryDirectory()
        cls.legacy = Path(cls.tmp.name) / "catalog-dev"
        make_legacy(cls.legacy, cls.baseline)
        cls.assets = make_asset_manifest(cls.baseline)
        cls.supply = make_supply(cls.baseline)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_generate(self, assets=None, supply=None, **kwargs):
        return generate(root=ROOT, legacy=self.legacy,
                        asset_manifest=self.assets if assets is None else assets,
                        supply=self.supply if supply is None else supply,
                        mode="dry-run", **kwargs)

    def test_complete_inventory_compiles_to_318_feed_items(self):
        central, external, report = self.run_generate(
            reviewed_by="fixture-reviewer", reviewed_at="2026-12-28",
            catalog_commit="1" * 40)
        self.assertTrue(report["complete"], report["unresolved"][:5])
        self.assertFalse(report["genuine"])
        self.assertEqual(report["counts"]["centralAssets"], 296)
        self.assertEqual(report["counts"]["externalAssets"], 23)
        self.assertEqual(report["counts"]["standaloneAssets"], 3)
        self.assertEqual(report["counts"]["packages"], 70)
        self.assertEqual(report["counts"]["feedItems"], 318)
        self.assertEqual(len(central["packages"]), 63)
        postgis = next(p for p in external["packages"] if p["name"] == "postgis")
        self.assertEqual(postgis["category"], "spatial")
        self.assertEqual([r["release"]["version"] for r in postgis["routes"]], ["3.6.2", "3.7.0"])
        aliases = postgis["routes"][0]["release"]["assets"][0]["aliases"]
        self.assertEqual([a["name"] for a in aliases], ["pg_sphere", "pgrouting"])
        pgaudit = next(p for p in central["packages"] if p["name"] == "pgaudit")
        self.assertEqual({r["release"]["version"] for r in pgaudit["routes"]},
                         {"1.7.2", "19.0"})
        anon15 = next(p for p in central["packages"] if p["name"] == "anon")[
            "routes"][0]["release"]["assets"][0]
        self.assertEqual(anon15["parity"], "noted")
        self.assertIn("sbom", {r["kind"] for r in next(
            p for p in central["packages"] if p["name"] == "anon")["routes"][0]["release"]["evidenceRefs"]})

    def test_missing_central_asset_fails_closed(self):
        assets = copy.deepcopy(self.assets)
        assets["assets"] = [a for a in assets["assets"]
                            if not (a.get("package") == "anon" and a.get("pgMajor") == 15)]
        _, _, report = self.run_generate(assets=assets)
        self.assertFalse(report["complete"])
        self.assertTrue(any(u["package"] == "anon" and u["field"] == "releaseAsset"
                            for u in report["unresolved"]))

    def test_no_supply_lists_category_summary_evidence_priority(self):
        _, _, report = self.run_generate(supply={})
        fields = {u["field"] for u in report["unresolved"]}
        self.assertTrue({"category", "summary", "evidenceRefs", "priority"} <= fields)

    def test_heterogeneous_version_without_supply_fails_closed(self):
        supply = copy.deepcopy(self.supply)
        del supply["packages"]["pgaudit"]["versionsByPgMajor"]
        _, _, report = self.run_generate(supply=supply)
        rows = [u for u in report["unresolved"]
                if u["package"] == "pgaudit" and u["field"] == "version"]
        self.assertEqual(len(rows), 5)
        self.assertEqual(rows[0]["candidateFromLegacy"], "1.7.2")

    def test_standalone_supplement_mismatch_fails_closed(self):
        assets = copy.deepcopy(self.assets)
        entry = next(a for a in assets["assets"] if a.get("package") == "pgbouncer")
        entry["sha256"] = sha("different")
        _, _, report = self.run_generate(assets=assets)
        self.assertTrue(any(u["package"] == "pgbouncer" and u["field"] == "releaseAsset"
                            for u in report["unresolved"]))

    def test_duplicate_asset_id_fails_closed(self):
        assets = copy.deepcopy(self.assets)
        central = [a for a in assets["assets"] if a.get("package") == "anon"]
        central[1]["assetId"] = central[0]["assetId"]
        _, _, report = self.run_generate(assets=assets)
        self.assertTrue(any(u["field"] == "assetId" for u in report["unresolved"]))


if __name__ == "__main__":
    unittest.main()
