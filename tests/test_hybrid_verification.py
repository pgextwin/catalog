"""PR-C2 (F21-09 / M-04) hybrid verification V-01..V-10 and central receipt binding tests.

Covers TC2-01..TC2-06 and mandatory negative cases NC2-01..NC2-12.
"""

import copy
import importlib.util
import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from scripts import package_ledger

ROOT = Path(__file__).resolve().parents[1]
VALIDATE_SPEC = importlib.util.spec_from_file_location(
    "validate_catalog_c2_under_test", ROOT / "scripts" / "validate_catalog.py"
)
validate_catalog = importlib.util.module_from_spec(VALIDATE_SPEC)
sys.modules[VALIDATE_SPEC.name] = validate_catalog
VALIDATE_SPEC.loader.exec_module(validate_catalog)

CENTRAL_REPO = package_ledger.CENTRAL_REPOSITORY
CENTRAL_REPO_ID = package_ledger.CENTRAL_REPOSITORY_ID
COMMIT_MAIN = "a" * 40
COMMIT_CATALOG = "b" * 40
COMMIT_OTHER = "c" * 40
X06_TAG = "cli-v0.6.1"
X06_COMMIT = "a51931f686dd9ba8be475603357b6c7a6abc2280"
X06_SIZE = "13687750"
X06_SHA256 = "471bab6f96b99e439bb82e40f549bef395fb0ec8f7b709fa0a6717d1a4c7536b"


def make_central_marker(
    *,
    extension: str,
    od01_tag: str,
    protected_main_sha: str,
    k3_verified: bool = True,
) -> str:
    payload = {
        "extension": extension,
        "k3AdmissionVerified": k3_verified,
        "od01Tag": od01_tag,
        "pgMajor": "15",
        "protectedMainSha": protected_main_sha,
        "signingRunAttempt": 1,
        "signingRunId": 987654321,
        "zipSha256": ["1" * 64],
    }
    return (
        "Central signed release\n"
        + package_ledger.CENTRAL_PROVENANCE_PREFIX
        + json.dumps(payload, sort_keys=True)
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


def make_hybrid_ledger(base_name: str = "pg_permissions", before: dict | None = None) -> tuple[dict, dict, dict]:
    """Return (before_ledger, hybrid_ledger, central_row) built from a real ledger."""
    if before is None:
        before = package_ledger.read_record(ROOT / "packages" / f"{base_name}.json")
    after = copy.deepcopy(before)
    old_latest = package_ledger.current_release(after)
    old_latest["admission"] = {"catalogCommit": COMMIT_MAIN}

    central_tag = f"{base_name}/v9.9-windows.1"
    new_release_id = 600000001
    new_packages = []
    for idx, old_pkg in enumerate(old_latest["packages"], start=1):
        major = old_pkg["pgMajor"]
        asset = f"{base_name}-9_9-pg{major}-windows-x64.zip"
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
            "version": "9.9",
            "asset": asset,
            "assetId": 910000000 + idx,
            "sha256": digest,
            "license": {
                "name": old_pkg["license"]["name"],
                "evidenceUrls": [
                    f"https://github.com/{CENTRAL_REPO}/blob/{COMMIT_MAIN}/extensions/{base_name}/licenses/LICENSE"
                ],
            },
            "evidence": evidence,
        }
        if "upstreamRef" in old_pkg:
            pkg["upstreamRef"] = "v9.9"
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
    return before, after, central_row


def make_central_release_obj(
    *,
    extension: str,
    central_row: dict,
    protected_main_sha: str = COMMIT_MAIN,
    marker_main_sha: str | None = None,
) -> dict:
    tag = central_row["releaseTag"]
    body = make_central_marker(
        extension=extension,
        od01_tag=tag,
        protected_main_sha=protected_main_sha if marker_main_sha is None else marker_main_sha,
    )
    return {
        "id": central_row["releaseId"],
        "tag_name": tag,
        "draft": False,
        "prerelease": False,
        "published_at": central_row["publishedAt"],
        "html_url": f"https://github.com/{CENTRAL_REPO}/releases/tag/{tag}",
        "target_commitish": protected_main_sha,
        "body": body,
    }


def make_manifest_and_receipt(
    *,
    extension: str,
    central_row: dict,
    protected_main_sha: str = COMMIT_MAIN,
    catalog_commit: str = COMMIT_CATALOG,
    stage_status: str = package_ledger.CENTRAL_MANIFEST_STAGE_COMPLETE,
    extra_receipt_rows: list[dict] | None = None,
    t2_mode: str = "zip",
) -> tuple[dict, dict]:
    tag = central_row["releaseTag"]
    rel_id = central_row["releaseId"]
    pub_at = central_row["publishedAt"]
    rel_url = f"https://github.com/{CENTRAL_REPO}/releases/tag/{tag}"

    entries = []
    receipt_packages = []
    for idx, pkg in enumerate(sorted(central_row["packages"], key=lambda p: (int(p["pgMajor"]), p["asset"])), start=1):
        pg_int = int(pkg["pgMajor"])
        fname = pkg["asset"]
        sha = pkg["sha256"]
        size = 10000 + idx * 123
        rel_path = f"{extension}/{pg_int}/{fname}"
        if t2_mode == "sbom":
            t2_file = fname.removesuffix(".zip") + ".spdx.json"
            t2_sha = f"{idx + 100:064x}"
            t2_size = 3015 + idx
        elif t2_mode == "zip":
            t2_file = fname
            t2_sha = sha
            t2_size = size
        else:
            raise ValueError(f"Unsupported t2_mode: {t2_mode!r}")
        handoffs = {
            "T0": {
                "schemaVersion": 1,
                "stage": "T0",
                "extension": extension,
                "pgMajor": pg_int,
                "fileName": fname,
                "sha256": sha,
                "size": size,
                "previousStage": None,
                "previousSha256": None,
            },
            "T1": {
                "schemaVersion": 1,
                "stage": "T1",
                "extension": extension,
                "pgMajor": pg_int,
                "fileName": fname,
                "sha256": sha,
                "size": size,
                "previousStage": "T0",
                "previousSha256": sha,
            },
            "T2": {
                "schemaVersion": 1,
                "stage": "T2",
                "extension": extension,
                "pgMajor": pg_int,
                "fileName": t2_file,
                "sha256": t2_sha,
                "size": t2_size,
                "previousStage": "T1",
                "previousSha256": sha,
            },
        }
        cli_rcpt = None
        if stage_status == package_ledger.CENTRAL_MANIFEST_STAGE_COMPLETE:
            cli_rcpt = {
                "catalogCommit": catalog_commit,
                "source": package_ledger.CLI_RECEIPT_SOURCE,
                "verificationLevel": package_ledger.CLI_RECEIPT_VERIFICATION_LEVEL,
                "signatureVerified": False,
                "provenanceVerified": False,
                "publicationAuthorized": False,
                "distributionAuthorized": False,
                "installAuthorized": False,
                "relativePath": rel_path,
                "bytes": size,
                "sha256": sha,
                "zipCount": len(central_row["packages"]),
            }
        entries.append(
            {
                "extension": extension,
                "pgMajor": pg_int,
                "fileName": fname,
                "sha256": sha,
                "size": size,
                "handoffs": handoffs,
                "release": {
                    "tag": tag,
                    "releaseId": rel_id,
                    "releaseUrl": rel_url,
                    "assetId": pkg["assetId"],
                    "assetName": fname,
                    "assetSha256": sha,
                    "assetSize": size,
                    "publishedAt": pub_at,
                },
                "cliReceipt": cli_rcpt,
            }
        )
        receipt_packages.append(
            {
                "extension": extension,
                "pgMajor": pkg["pgMajor"],
                "relativePath": rel_path,
                "bytes": size,
                "sha256": sha,
                "catalogCommit": catalog_commit,
                "repositoryId": CENTRAL_REPO_ID,
                "releaseTag": tag,
                "releaseId": rel_id,
                "assetId": pkg["assetId"],
            }
        )

    if extra_receipt_rows:
        receipt_packages.extend(extra_receipt_rows)

    manifest = {
        "schemaVersion": 1,
        "extension": extension,
        "signingRunId": 987654321,
        "signingRunAttempt": 1,
        "protectedMainSha": protected_main_sha,
        "od01Tag": tag,
        "stageStatus": stage_status,
        "expectedTargetCount": len(entries),
        "entries": entries,
    }
    receipt = {
        "schemaVersion": "pgextwin-cli-batch-download/v1",
        "source": package_ledger.CLI_RECEIPT_SOURCE,
        "verificationLevel": package_ledger.CLI_RECEIPT_VERIFICATION_LEVEL,
        "signatureVerified": False,
        "provenanceVerified": False,
        "publicationAuthorized": False,
        "distributionAuthorized": False,
        "installAuthorized": False,
        "releaseMetadataVerified": False,
        "zipCount": len(receipt_packages),
        "packages": receipt_packages,
    }
    return manifest, receipt


class HybridVerificationPositiveTests(unittest.TestCase):
    """TC2-01..TC2-06 positive acceptance tests."""

    def test_tc2_01_classify_release_route_decision_table(self):
        before, hybrid, central_row = make_hybrid_ledger(
            "pg_repack",
            before=legacy_only_ledger(package_ledger.read_record(ROOT / "packages" / "pg_repack.json")),
        )
        legacy_row_only = package_ledger.current_release(before)
        legacy_row_in_hybrid = next(
            r for r in hybrid["releases"] if r["releaseId"] != central_row["releaseId"]
        )

        # H-08: unsupported schemaVersion
        bad_schema = copy.deepcopy(before)
        bad_schema["schemaVersion"] = 2

        # H-04: unpublished candidate (releaseId == 0 or missing from published_release_ids)
        unpublished_row = copy.deepcopy(legacy_row_only)
        unpublished_row["releaseId"] = 0

        # H-07: missing/contradictory triple (missing repositoryId on central row)
        broken_triple_row = copy.deepcopy(central_row)
        del broken_triple_row["repositoryId"]

        cases = [
            ("H-08_unsupported_schema", bad_schema, legacy_row_only, None, None, "H-08"),
            ("H-04_unpublished_id0", before, unpublished_row, False, None, "H-04"),
            (
                "H-04_catalog_state_missing",
                before,
                legacy_row_only,
                False,
                {"published_release_ids": {999999999}},
                "H-04",
            ),
            ("H-07_missing_repo_id", hybrid, broken_triple_row, True, None, "H-07"),
            ("H-02_central_row", hybrid, central_row, True, None, "H-02"),
            ("H-03_legacy_with_central", hybrid, legacy_row_in_hybrid, True, None, "H-03"),
            ("H-01_legacy_only", before, legacy_row_only, False, None, "H-01"),
            ("H-01_inferred_no_central", before, legacy_row_only, None, None, "H-01"),
            ("H-03_inferred_with_central", hybrid, legacy_row_in_hybrid, None, None, "H-03"),
        ]
        for label, ledger, rel, has_central, state, expected in cases:
            with self.subTest(label=label):
                actual = package_ledger.classify_release_route(
                    ledger,
                    rel,
                    has_central_rows=has_central,
                    catalog_state=state,
                )
                self.assertEqual(actual, expected)

    def test_tc2_02_mixed_ledger_validates_in_validate_catalog(self):
        _, hybrid, central_row = make_hybrid_ledger("pg_permissions")
        routes = [
            package_ledger.classify_release_route(hybrid, rel)
            for rel in hybrid["releases"]
        ]
        self.assertIn("H-02", routes)
        self.assertIn("H-03", routes)
        self.assertEqual(validate_catalog.validate_ledger_routes(hybrid), [])

        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            for sub in ("schema", "identities", "packages"):
                shutil.copytree(ROOT / sub, tmp_root / sub)
            shutil.copy2(ROOT / "index.json", tmp_root / "index.json")
            (tmp_root / "packages" / "pg_permissions.json").write_bytes(
                package_ledger.json_bytes(hybrid)
            )
            errors, count = validate_catalog.validate_catalog(verify_remote=False, root=tmp_root)
            self.assertEqual(errors, [])
            self.assertEqual(count, 46)
            self.assertEqual(
                package_ledger.classify_release_route(hybrid, central_row), "H-02"
            )

    def test_tc2_03_complete_central_manifest_and_receipt_binding_passes(self):
        _, hybrid, central_row = make_hybrid_ledger("pg_permissions")
        rel_obj = make_central_release_obj(extension="pg_permissions", central_row=central_row)
        manifest, receipt = make_manifest_and_receipt(
            extension="pg_permissions", central_row=central_row
        )
        # Single-extension receipt
        self.assertIsNone(
            package_ledger.verify_central_receipt_binding(
                hybrid,
                central_row,
                manifest,
                receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=rel_obj,
            )
        )

    def test_tc2_03c_cross_commit_manifest_and_receipt_binding_passes(self):
        """Each artifact binds to its own declared catalogCommit; cross-artifact commit equality is not required."""
        _, manifest_ledger, manifest_row = make_hybrid_ledger("pg_permissions")
        receipt_ledger = copy.deepcopy(manifest_ledger)
        receipt_row = package_ledger.current_release(receipt_ledger)
        rel_obj = make_central_release_obj(extension="pg_permissions", central_row=manifest_row)

        manifest, receipt = make_manifest_and_receipt(
            extension="pg_permissions",
            central_row=manifest_row,
            catalog_commit=COMMIT_CATALOG,
        )
        # Simulate Phase B V-09 running against a later catalog main commit (COMMIT_OTHER)
        for row in receipt["packages"]:
            row["catalogCommit"] = COMMIT_OTHER

        # Explicit receipt_ledger + receipt_release + receipt_catalog_commit
        self.assertIsNone(
            package_ledger.verify_central_receipt_binding(
                manifest_ledger,
                manifest_row,
                manifest,
                receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=rel_obj,
                receipt_ledger=receipt_ledger,
                receipt_release=receipt_row,
                receipt_catalog_commit=COMMIT_OTHER,
            )
        )

        # Auto-selecting receipt_release from receipt_ledger (receipt_release=None)
        self.assertIsNone(
            package_ledger.verify_central_receipt_binding(
                manifest_ledger,
                manifest_row,
                manifest,
                receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=rel_obj,
                receipt_ledger=receipt_ledger,
                receipt_catalog_commit=COMMIT_OTHER,
            )
        )
        # Mixed cohort receipt containing rows from other (legacy) extensions as well
        extra_row = {
            "extension": "hypopg",
            "pgMajor": "17",
            "relativePath": "hypopg/17/hypopg-1.4.2-pg17-windows-x64.zip",
            "bytes": 12345,
            "sha256": "9" * 64,
        }
        manifest2, mixed_receipt = make_manifest_and_receipt(
            extension="pg_permissions",
            central_row=central_row,
            extra_receipt_rows=[extra_row],
        )
        self.assertIsNone(
            package_ledger.verify_central_receipt_binding(
                hybrid,
                central_row,
                manifest2,
                mixed_receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=rel_obj,
            )
        )

    def test_tc2_03b_complete_central_manifest_with_sbom_t2_handoff_passes(self):
        _, hybrid, central_row = make_hybrid_ledger("pg_permissions")
        rel_obj = make_central_release_obj(extension="pg_permissions", central_row=central_row)
        manifest, receipt = make_manifest_and_receipt(
            extension="pg_permissions", central_row=central_row, t2_mode="sbom"
        )
        t2 = manifest["entries"][0]["handoffs"]["T2"]
        self.assertTrue(t2["fileName"].endswith(".spdx.json"))
        self.assertNotEqual(t2["sha256"], manifest["entries"][0]["sha256"])
        self.assertNotEqual(t2["size"], manifest["entries"][0]["size"])
        self.assertEqual(t2["previousStage"], "T1")
        self.assertEqual(t2["previousSha256"], manifest["entries"][0]["handoffs"]["T1"]["sha256"])

        self.assertIsNone(
            package_ledger.verify_central_receipt_binding(
                hybrid,
                central_row,
                manifest,
                receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=rel_obj,
            )
        )

    def test_tc2_03c_cross_commit_manifest_and_receipt_binding_passes(self):
        """Each artifact binds to its own declared catalogCommit; cross-artifact commit equality is not required."""
        _, manifest_ledger, manifest_row = make_hybrid_ledger("pg_permissions")
        receipt_ledger = copy.deepcopy(manifest_ledger)
        receipt_row = package_ledger.current_release(receipt_ledger)
        rel_obj = make_central_release_obj(extension="pg_permissions", central_row=manifest_row)

        manifest, receipt = make_manifest_and_receipt(
            extension="pg_permissions",
            central_row=manifest_row,
            catalog_commit=COMMIT_CATALOG,
        )
        # Simulate Phase B V-09 running against a later catalog main commit (COMMIT_OTHER)
        for row in receipt["packages"]:
            row["catalogCommit"] = COMMIT_OTHER

        # Explicit receipt_ledger + receipt_release + receipt_catalog_commit
        self.assertIsNone(
            package_ledger.verify_central_receipt_binding(
                manifest_ledger,
                manifest_row,
                manifest,
                receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=rel_obj,
                receipt_ledger=receipt_ledger,
                receipt_release=receipt_row,
                receipt_catalog_commit=COMMIT_OTHER,
            )
        )

        # Auto-selecting receipt_release from receipt_ledger (receipt_release=None)
        self.assertIsNone(
            package_ledger.verify_central_receipt_binding(
                manifest_ledger,
                manifest_row,
                manifest,
                receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=rel_obj,
                receipt_ledger=receipt_ledger,
                receipt_catalog_commit=COMMIT_OTHER,
            )
        )

    def test_tc2_04_all_26_real_ledgers_classify_cleanly(self):
        from scripts import identity_records

        ledger_paths = sorted((ROOT / "packages").glob("*.json"))
        self.assertEqual(len(ledger_paths), 46)
        total_rows = 0
        central_count = 0
        for path in ledger_paths:
            ledger = package_ledger.read_record(path)
            identity = package_ledger.read_record(ROOT / "identities" / path.name)
            central_only = identity_records.is_central_only_identity(identity)
            self.assertEqual(
                validate_catalog.validate_ledger_routes(ledger, central_only=central_only), []
            )
            has_central = any(
                rel.get("repository") == CENTRAL_REPO for rel in ledger["releases"]
            )
            for rel in ledger["releases"]:
                route = package_ledger.classify_release_route(
                    ledger, rel, central_only=central_only
                )
                if rel.get("repository") == CENTRAL_REPO:
                    self.assertEqual(route, "H-02", msg=f"{path.name} {rel['releaseTag']}")
                    central_count += 1
                elif has_central:
                    self.assertEqual(route, "H-03", msg=f"{path.name} {rel['releaseTag']}")
                else:
                    self.assertEqual(route, "H-01", msg=f"{path.name} {rel['releaseTag']}")
                total_rows += 1
        self.assertEqual(central_count, 47)
        self.assertEqual(total_rows, 58)

    def test_tc2_05_v09_workflow_static_invariants(self):
        wf_path = ROOT / ".github" / "workflows" / "cli-v09-fixed-cli-measurement.yml"
        self.assertTrue(wf_path.is_file(), "V-09 workflow file must exist")
        text = wf_path.read_text(encoding="utf-8")

        # X-06 pinned constants
        self.assertIn(X06_TAG, text)
        self.assertIn(X06_COMMIT, text)
        self.assertIn(X06_SIZE, text)
        self.assertIn(X06_SHA256, text)

        # Trigger: workflow_dispatch only
        on_block = re.search(r"^on:\s*\n((?:[ \t]+.*\n)+)", text, re.MULTILINE)
        self.assertIsNotNone(on_block)
        trigger_keys = re.findall(r"^\s{2}([a-zA-Z0-9_-]+):", on_block.group(1), re.MULTILINE)
        self.assertEqual(trigger_keys, ["workflow_dispatch"])

        # Permissions: contents: read only, no write scopes anywhere
        perm_block = re.search(r"^permissions:\s*\n((?:[ \t]+.*\n)+)", text, re.MULTILINE)
        self.assertIsNotNone(perm_block)
        self.assertEqual(perm_block.group(1).strip(), "contents: read")
        self.assertNotRegex(text, r":\s*write\b")

        # Protected main guard (matching cli-published-e2e.yml)
        self.assertIn("github.repository == 'pgextwin/catalog' && github.ref == 'refs/heads/main'", text)
        self.assertIn("repos/pgextwin/catalog/branches/main", text)
        self.assertIn("runs-on: windows-latest", text)

        # Must not write to releases, ledgers, or feeds
        self.assertNotIn("gh release create", text)
        self.assertNotIn("gh release upload", text)
        self.assertNotIn("git push", text)

    def test_tc2_06_ps1_central_binding_extension_preserves_legacy_contract(self):
        ps1_path = ROOT / "scripts" / "check-cli-signed-feed-receipt.ps1"
        text = ps1_path.read_text(encoding="utf-8")

        # Mandatory original 3 parameters preserved and optional CentralManifestPath added
        self.assertIn("[Parameter(Mandatory)][string]$Source", text)
        self.assertIn("[Parameter(Mandatory)][string]$Folder", text)
        self.assertIn("[Parameter(Mandatory)]$Receipt", text)
        self.assertRegex(text, r"\[string\]\$CentralManifestPath\s*=\s*''")

        # Central branch checks pinned $Source ledger and manifest metadata
        self.assertIn("pgextwin/build", text)
        self.assertIn("COMPLETE_T0_T3", text)
        self.assertIn("cliReceipt", text)

        # U-07 §3.5: ps1 must never touch/rehash ZIP bytes
        self.assertNotIn("Get-FileHash", text)


class HybridVerificationNegativeTests(unittest.TestCase):
    """NC2-01..NC2-12 mandatory fail-closed negative tests."""

    def setUp(self):
        self.before, self.hybrid, self.central_row = make_hybrid_ledger("pg_permissions")
        self.rel_obj = make_central_release_obj(
            extension="pg_permissions", central_row=self.central_row
        )
        self.manifest, self.receipt = make_manifest_and_receipt(
            extension="pg_permissions", central_row=self.central_row
        )

    def test_nc2_01_broken_handoff_chain_t1_previous_sha_rejected(self):
        self.manifest["entries"][0]["handoffs"]["T1"]["previousSha256"] = "f" * 64
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.verify_central_receipt_binding(
                self.hybrid,
                self.central_row,
                self.manifest,
                self.receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=self.rel_obj,
            )
        self.assertEqual(ctx.exception.code, "C2_HANDOFF_CHAIN_MISMATCH")

    def test_nc2_01b_broken_handoff_chain_sbom_t2_tamper_rejected(self):
        sbom_manifest, sbom_receipt = make_manifest_and_receipt(
            extension="pg_permissions", central_row=self.central_row, t2_mode="sbom"
        )
        entry0 = sbom_manifest["entries"][0]
        expected_sbom = entry0["fileName"].removesuffix(".zip") + ".spdx.json"
        cases = [
            ("t2_previous_sha_tamper", lambda m: m["entries"][0]["handoffs"]["T2"].__setitem__("previousSha256", "f" * 64)),
            ("t2_previous_stage_tamper", lambda m: m["entries"][0]["handoffs"]["T2"].__setitem__("previousStage", "T0")),
            ("t2_wrong_version_sbom_name", lambda m: m["entries"][0]["handoffs"]["T2"].__setitem__("fileName", expected_sbom.replace("9_9", "9_8"))),
            ("t2_wrong_major_sbom_name", lambda m: m["entries"][0]["handoffs"]["T2"].__setitem__("fileName", expected_sbom.replace(f"-pg{entry0['pgMajor']}-", "-pg99-"))),
            ("t2_non_spdx_extension", lambda m: m["entries"][0]["handoffs"]["T2"].__setitem__("fileName", entry0["fileName"].removesuffix(".zip") + ".vulnerabilities.json")),
            ("t2_invalid_sha256_length", lambda m: m["entries"][0]["handoffs"]["T2"].__setitem__("sha256", "a" * 70)),
            ("t2_invalid_sha256_uppercase", lambda m: m["entries"][0]["handoffs"]["T2"].__setitem__("sha256", "A" * 64)),
            ("t2_zero_size", lambda m: m["entries"][0]["handoffs"]["T2"].__setitem__("size", 0)),
            ("t2_negative_size", lambda m: m["entries"][0]["handoffs"]["T2"].__setitem__("size", -1)),
            ("t2_bool_size", lambda m: m["entries"][0]["handoffs"]["T2"].__setitem__("size", True)),
            ("t2_wrong_pg_major", lambda m: m["entries"][0]["handoffs"]["T2"].__setitem__("pgMajor", entry0["pgMajor"] + 1)),
            ("t2_wrong_extension", lambda m: m["entries"][0]["handoffs"]["T2"].__setitem__("extension", "pg_cron")),
            (
                "t1_cannot_use_sbom_artifact",
                lambda m: m["entries"][0]["handoffs"]["T1"].update(
                    {"fileName": expected_sbom, "sha256": "b" * 64, "size": 3015}
                ),
            ),
        ]
        for label, mutate in cases:
            with self.subTest(label=label):
                bad_manifest = copy.deepcopy(sbom_manifest)
                mutate(bad_manifest)
                with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
                    package_ledger.verify_central_receipt_binding(
                        self.hybrid,
                        self.central_row,
                        bad_manifest,
                        sbom_receipt,
                        catalog_commit=COMMIT_CATALOG,
                        release_obj=self.rel_obj,
                    )
                self.assertEqual(ctx.exception.code, "C2_HANDOFF_CHAIN_MISMATCH")

        # ZIP-form T2 with tampered sha256 must also still fail closed
        bad_zip_t2 = copy.deepcopy(self.manifest)
        bad_zip_t2["entries"][0]["handoffs"]["T2"]["sha256"] = "d" * 64
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.verify_central_receipt_binding(
                self.hybrid,
                self.central_row,
                bad_zip_t2,
                self.receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=self.rel_obj,
            )
        self.assertEqual(ctx.exception.code, "C2_HANDOFF_CHAIN_MISMATCH")

    def test_nc2_02_central_marker_protected_main_sha_mismatch_h09_no_fallback(self):
        bad_rel_obj = make_central_release_obj(
            extension="pg_permissions",
            central_row=self.central_row,
            protected_main_sha=COMMIT_MAIN,
            marker_main_sha=COMMIT_OTHER,
        )
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.verify_central_receipt_binding(
                self.hybrid,
                self.central_row,
                self.manifest,
                self.receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=bad_rel_obj,
            )
        self.assertEqual(ctx.exception.code, "C2_H09_PROVENANCE_MISMATCH")

    def test_nc2_03_awaiting_cli_receipt_manifest_rejected_as_incomplete(self):
        awaiting_manifest, receipt = make_manifest_and_receipt(
            extension="pg_permissions",
            central_row=self.central_row,
            stage_status=package_ledger.CENTRAL_MANIFEST_STAGE_AWAITING_RECEIPT,
        )
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.verify_central_receipt_binding(
                self.hybrid,
                self.central_row,
                awaiting_manifest,
                receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=self.rel_obj,
            )
        self.assertEqual(ctx.exception.code, "C2_MANIFEST_AWAITING_CLI_RECEIPT")

    def test_nc2_04_extra_zip_entry_in_manifest_rejected(self):
        extra = copy.deepcopy(self.manifest["entries"][0])
        extra["pgMajor"] = 99
        extra["fileName"] = "pg_permissions-9_9-pg99-windows-x64.zip"
        self.manifest["entries"].append(extra)
        self.manifest["expectedTargetCount"] = len(self.manifest["entries"])
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.verify_central_receipt_binding(
                self.hybrid,
                self.central_row,
                self.manifest,
                self.receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=self.rel_obj,
            )
        self.assertEqual(ctx.exception.code, "C2_MANIFEST_TARGET_SET_MISMATCH")

    def test_nc2_05_missing_zip_entry_in_manifest_rejected(self):
        self.manifest["entries"].pop()
        self.manifest["expectedTargetCount"] = len(self.manifest["entries"])
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.verify_central_receipt_binding(
                self.hybrid,
                self.central_row,
                self.manifest,
                self.receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=self.rel_obj,
            )
        self.assertEqual(ctx.exception.code, "C2_MANIFEST_TARGET_SET_MISMATCH")

    def test_nc2_06_catalog_commit_mismatch_rejected(self):
        self.manifest["entries"][0]["cliReceipt"]["catalogCommit"] = COMMIT_OTHER
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.verify_central_receipt_binding(
                self.hybrid,
                self.central_row,
                self.manifest,
                self.receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=self.rel_obj,
            )
        self.assertEqual(ctx.exception.code, "C2_CATALOG_COMMIT_MISMATCH")

    def test_nc2_06b_per_artifact_commit_binding_fail_closed(self):
        receipt_ledger = copy.deepcopy(self.hybrid)
        receipt_row = package_ledger.current_release(receipt_ledger)
        cross_receipt = copy.deepcopy(self.receipt)
        for row in cross_receipt["packages"]:
            row["catalogCommit"] = COMMIT_OTHER

        # 1. Cross-commit receipt without supplying receipt_ledger/receipt_catalog_commit fails closed
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.verify_central_receipt_binding(
                self.hybrid,
                self.central_row,
                self.manifest,
                cross_receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=self.rel_obj,
            )
        self.assertEqual(ctx.exception.code, "C2_CATALOG_COMMIT_MISMATCH")

        # 2. receipt_catalog_commit != catalog_commit without receipt_ledger fails closed
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.verify_central_receipt_binding(
                self.hybrid,
                self.central_row,
                self.manifest,
                cross_receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=self.rel_obj,
                receipt_catalog_commit=COMMIT_OTHER,
            )
        self.assertEqual(ctx.exception.code, "C2_INVALID_INPUT")

        # 3. receipt_ledger without receipt_catalog_commit fails closed
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.verify_central_receipt_binding(
                self.hybrid,
                self.central_row,
                self.manifest,
                cross_receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=self.rel_obj,
                receipt_ledger=receipt_ledger,
                receipt_release=receipt_row,
            )
        self.assertEqual(ctx.exception.code, "C2_INVALID_INPUT")

        # 4. receipt_release without receipt_ledger fails closed
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.verify_central_receipt_binding(
                self.hybrid,
                self.central_row,
                self.manifest,
                cross_receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=self.rel_obj,
                receipt_release=receipt_row,
            )
        self.assertEqual(ctx.exception.code, "C2_INVALID_INPUT")

        # 5. Invalid receipt_catalog_commit format fails closed
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.verify_central_receipt_binding(
                self.hybrid,
                self.central_row,
                self.manifest,
                cross_receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=self.rel_obj,
                receipt_ledger=receipt_ledger,
                receipt_release=receipt_row,
                receipt_catalog_commit="not-a-sha",
            )
        self.assertEqual(ctx.exception.code, "C2_CATALOG_COMMIT_MISMATCH")

        # 6. Receipt row declares wrong or missing catalogCommit against explicit receipt_catalog_commit
        mixed_receipt = copy.deepcopy(cross_receipt)
        mixed_receipt["packages"][0]["catalogCommit"] = COMMIT_CATALOG
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.verify_central_receipt_binding(
                self.hybrid,
                self.central_row,
                self.manifest,
                mixed_receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=self.rel_obj,
                receipt_ledger=receipt_ledger,
                receipt_release=receipt_row,
                receipt_catalog_commit=COMMIT_OTHER,
            )
        self.assertEqual(ctx.exception.code, "C2_CATALOG_COMMIT_MISMATCH")

        missing_commit_receipt = copy.deepcopy(cross_receipt)
        del missing_commit_receipt["packages"][0]["catalogCommit"]
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.verify_central_receipt_binding(
                self.hybrid,
                self.central_row,
                self.manifest,
                missing_commit_receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=self.rel_obj,
                receipt_ledger=receipt_ledger,
                receipt_release=receipt_row,
                receipt_catalog_commit=COMMIT_OTHER,
            )
        self.assertEqual(ctx.exception.code, "C2_CATALOG_COMMIT_MISMATCH")

        # 7. receipt_ledger at receipt_catalog_commit is still legacy (not H-02) -> fails closed
        legacy_rcpt_ledger = copy.deepcopy(self.before)
        legacy_rel = next(
            r for r in legacy_rcpt_ledger["releases"] if r.get("repository") != CENTRAL_REPO
        )
        legacy_rel.pop("admission", None)
        legacy_rel.pop("legacyInventoryCommit", None)
        legacy_rcpt_ledger["latestReleaseId"] = legacy_rel["releaseId"]
        legacy_rcpt_ledger["releases"] = [legacy_rel]
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.verify_central_receipt_binding(
                self.hybrid,
                self.central_row,
                self.manifest,
                cross_receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=self.rel_obj,
                receipt_ledger=legacy_rcpt_ledger,
                receipt_catalog_commit=COMMIT_OTHER,
            )
        self.assertEqual(ctx.exception.code, "C2_CENTRAL_ROUTE_REQUIRED")

        # 8. receipt_ledger at receipt_catalog_commit disagrees on package sha256 or assetId -> fails closed
        for field, bad_val in (("sha256", "f" * 64), ("assetId", 999999999)):
            with self.subTest(receipt_ledger_tamper=field):
                bad_rcpt_ledger = copy.deepcopy(receipt_ledger)
                bad_rcpt_row = package_ledger.current_release(bad_rcpt_ledger)
                bad_rcpt_row["packages"][0][field] = bad_val
                with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
                    package_ledger.verify_central_receipt_binding(
                        self.hybrid,
                        self.central_row,
                        self.manifest,
                        cross_receipt,
                        catalog_commit=COMMIT_CATALOG,
                        release_obj=self.rel_obj,
                        receipt_ledger=bad_rcpt_ledger,
                        receipt_release=bad_rcpt_row,
                        receipt_catalog_commit=COMMIT_OTHER,
                    )
                self.assertEqual(ctx.exception.code, "C2_RECEIPT_BINDING_MISMATCH")

        # 9. Cross-release mismatch (manifest v1 at COMMIT_CATALOG, receipt+receipt_ledger v2 at COMMIT_OTHER)
        v2_ledger = copy.deepcopy(receipt_ledger)
        v2_row = package_ledger.current_release(v2_ledger)
        v2_row["releaseTag"] = "pg_permissions/v9.10-windows.1"
        v2_row["releaseId"] = 600000002
        v2_ledger["latestReleaseId"] = 600000002
        v2_receipt = copy.deepcopy(cross_receipt)
        for row in v2_receipt["packages"]:
            row["releaseTag"] = "pg_permissions/v9.10-windows.1"
            row["releaseId"] = 600000002
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.verify_central_receipt_binding(
                self.hybrid,
                self.central_row,
                self.manifest,
                v2_receipt,
                catalog_commit=COMMIT_CATALOG,
                release_obj=self.rel_obj,
                receipt_ledger=v2_ledger,
                receipt_release=v2_row,
                receipt_catalog_commit=COMMIT_OTHER,
            )
        self.assertEqual(ctx.exception.code, "C2_RECEIPT_BINDING_MISMATCH")

    def test_nc2_07_receipt_sha256_or_bytes_tamper_rejected(self):
        # Tamper sha256
        rcpt_bad_sha = copy.deepcopy(self.receipt)
        rcpt_bad_sha["packages"][0]["sha256"] = "e" * 64
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.verify_central_receipt_binding(
                self.hybrid,
                self.central_row,
                self.manifest,
                rcpt_bad_sha,
                catalog_commit=COMMIT_CATALOG,
                release_obj=self.rel_obj,
            )
        self.assertEqual(ctx.exception.code, "C2_RECEIPT_BINDING_MISMATCH")

        # Tamper bytes
        rcpt_bad_bytes = copy.deepcopy(self.receipt)
        rcpt_bad_bytes["packages"][0]["bytes"] += 1
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.verify_central_receipt_binding(
                self.hybrid,
                self.central_row,
                self.manifest,
                rcpt_bad_bytes,
                catalog_commit=COMMIT_CATALOG,
                release_obj=self.rel_obj,
            )
        self.assertEqual(ctx.exception.code, "C2_RECEIPT_BINDING_MISMATCH")

    def test_nc2_08_receipt_boolean_invariant_flags_true_rejected(self):
        for flag in package_ledger.CLI_RECEIPT_FALSE_FLAGS:
            with self.subTest(target="receipt", flag=flag):
                bad_receipt = copy.deepcopy(self.receipt)
                bad_receipt[flag] = True
                with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
                    package_ledger.verify_central_receipt_binding(
                        self.hybrid,
                        self.central_row,
                        self.manifest,
                        bad_receipt,
                        catalog_commit=COMMIT_CATALOG,
                        release_obj=self.rel_obj,
                    )
                self.assertEqual(ctx.exception.code, "C2_RECEIPT_INVARIANT_VIOLATION")

            with self.subTest(target="manifest.cliReceipt", flag=flag):
                bad_manifest = copy.deepcopy(self.manifest)
                bad_manifest["entries"][0]["cliReceipt"][flag] = True
                with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
                    package_ledger.verify_central_receipt_binding(
                        self.hybrid,
                        self.central_row,
                        bad_manifest,
                        self.receipt,
                        catalog_commit=COMMIT_CATALOG,
                        release_obj=self.rel_obj,
                    )
                self.assertEqual(ctx.exception.code, "C2_RECEIPT_INVARIANT_VIOLATION")

    def test_nc2_09_unpublished_candidate_in_distributed_ledger_rejected_v08(self):
        bad_ledger = copy.deepcopy(self.before)
        unpublished = copy.deepcopy(bad_ledger["releases"][0])
        unpublished["releaseId"] = 0
        unpublished["releaseTag"] = "v9.9-windows.1"
        bad_ledger["releases"].append(unpublished)

        self.assertEqual(
            package_ledger.classify_release_route(bad_ledger, unpublished), "H-04"
        )
        route_errors = validate_catalog.validate_ledger_routes(bad_ledger)
        self.assertTrue(any("H-04" in err for err in route_errors))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            for sub in ("schema", "identities", "packages"):
                shutil.copytree(ROOT / sub, tmp_root / sub)
            shutil.copy2(ROOT / "index.json", tmp_root / "index.json")
            (tmp_root / "packages" / "pg_permissions.json").write_bytes(
                package_ledger.json_bytes(bad_ledger)
            )
            errors, _ = validate_catalog.validate_catalog(verify_remote=False, root=tmp_root)
            self.assertTrue(any("H-04" in err for err in errors))

    def test_nc2_10_central_row_missing_triple_field_maps_to_h07(self):
        broken_row = copy.deepcopy(self.central_row)
        del broken_row["repositoryId"]
        self.assertEqual(
            package_ledger.classify_release_route(self.hybrid, broken_row, has_central_rows=True),
            "H-07",
        )
        broken_ledger = copy.deepcopy(self.hybrid)
        broken_ledger["releases"] = [
            broken_row if r["releaseId"] == self.central_row["releaseId"] else r
            for r in broken_ledger["releases"]
        ]
        route_errors = validate_catalog.validate_ledger_routes(broken_ledger)
        self.assertTrue(any("H-07" in err for err in route_errors))
        with self.assertRaises(package_ledger.LedgerTripleError):
            package_ledger.validate_ledger_semantics(broken_ledger, expected_name="pg_permissions")

    def test_nc2_11_central_repo_with_non_slash_tag_fails_closed(self):
        bad_shape = copy.deepcopy(self.central_row)
        bad_shape["releaseTag"] = "v9.9-windows.1"
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.classify_release_route(self.hybrid, bad_shape, has_central_rows=True)
        self.assertEqual(ctx.exception.code, "C2_ROUTE_UNCLASSIFIED")

    def test_nc2_12_legacy_row_failure_cannot_fallback_to_central_evidence_h10(self):
        legacy_before = legacy_only_ledger(package_ledger.read_record(ROOT / "packages" / "pg_repack.json"))
        legacy_row = package_ledger.current_release(legacy_before)
        self.assertEqual(
            package_ledger.classify_release_route(legacy_before, legacy_row), "H-01"
        )
        # Central provenance marker injected on legacy route must fail closed (no fallback)
        fake_legacy_release = {
            "id": legacy_row["releaseId"],
            "tag_name": legacy_row["releaseTag"],
            "draft": False,
            "prerelease": False,
            "published_at": legacy_row["publishedAt"],
            "html_url": f"https://github.com/pgextwin/pg_repack/releases/tag/{legacy_row['releaseTag']}",
            "target_commitish": COMMIT_MAIN,
            "body": make_central_marker(
                extension="pg_repack",
                od01_tag=f"pg_repack/{legacy_row['releaseTag']}",
                protected_main_sha=COMMIT_MAIN,
            ),
        }
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
            package_ledger.verify_release_triple(
                legacy_before,
                fake_legacy_release,
                release_id=legacy_row["releaseId"],
                release_tag=legacy_row["releaseTag"],
                observed_repository="pgextwin/pg_repack",
            )
        self.assertEqual(ctx.exception.code, "C1_CROSS_ROUTE_FALLBACK_FORBIDDEN")

        # Attempting to bind central receipt to a legacy H-01 row must also fail closed
        with self.assertRaises(package_ledger.LedgerTripleError) as ctx2:
            package_ledger.verify_central_receipt_binding(
                legacy_before,
                legacy_row,
                self.manifest,
                self.receipt,
                catalog_commit=COMMIT_CATALOG,
            )
        self.assertEqual(ctx2.exception.code, "C2_CENTRAL_ROUTE_REQUIRED")


if __name__ == "__main__":
    unittest.main()
