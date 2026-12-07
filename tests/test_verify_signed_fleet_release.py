#!/usr/bin/env python3
"""Offline fail-closed Release byte, metadata, and operator provenance fixtures."""
import base64
from contextlib import chdir
import copy
from datetime import date
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from scripts import verify_signed_fleet_release as verifier
from scripts import package_ledger
from scripts import verified_release_record


def sha(data):
    return hashlib.sha256(data).hexdigest()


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


def fixture(root, name="pg_hint_plan", second_run=902):
    packaging = "c" * 40
    if name == "pg_hint_plan":
        per = {
            "14": {"ref": "REL14_1_4_4", "version": "1.4.4", "commit": "a"*40},
            "15": {"ref": "REL15_1_5_3", "version": "1.5.3", "commit": "b"*40},
        }
        up = {"repository": "ossc-db/pg_hint_plan", "perPostgresql": per}
    else:
        up = {"repository": "orafce/orafce", "ref": "VERSION_4_16_13",
              "version": "4.16.13", "commit": "a"*40}
    repo = "pgextwin/" + name
    manifest = {"name": name, "upstream": up, "postgresql": {"majors": [14, 15]}}
    contract = {"contractVersion": 2, "extension": name,
                "runtimeRequirements": {"backgroundWorker": False},
                "coverage": {}, "functionalScenarios": []}
    for m in (14, 15):
        s = up["perPostgresql"][str(m)] if "perPostgresql" in up else up
        prefix = name + "-" + s["ref"] + "-pg" + str(m) + "-windows-x64"
        pkg = {"schemaVersion": 1, "buildMode": "release-attested",
               "package": {"name": name, "platform": "windows", "architecture": "x64"},
               "upstream": {"repository": up["repository"], "ref": s["ref"],
                            "version": s["version"], "commit": s["commit"]},
               "source": {"packagingRepository": repo, "packagingCommit": packaging},
               "postgresql": {"major": m},
               "workflowRun": {"id": second_run, "ref": "refs/heads/main",
                               "event": "workflow_dispatch"}}
        with ZipFile(root / (prefix + ".zip"), "w") as zipped:
            zipped.writestr("PACKAGE-INFO.json", json.dumps(pkg))
        (root / (prefix + ".spdx.json")).write_text(json.dumps({"spdxVersion": "SPDX-2.3"}))
        (root / (prefix + ".vulnerabilities.json")).write_text(json.dumps({"matches": []}))
    names = sorted(p.name for p in root.iterdir())
    sums = {n: verifier.digest(root / n) for n in names}
    (root / "SHA256SUMS.txt").write_text(
        "".join(v + "  " + k + "\n" for k, v in sorted(sums.items())))
    assets = [{"name": f.name, "state": "uploaded", "size": f.stat().st_size,
               "digest": "sha256:" + verifier.digest(f)} for f in root.iterdir()]
    return {"assets": assets}, manifest, contract, packaging


class SignedEvidenceTests(unittest.TestCase):
    def make(self, name="pg_hint_plan"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        return root, *fixture(root, name)

    def test_absent_first_release_stays_absent_without_published_attested_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "packages"
            directory.mkdir()
            (Path(tmp) / "identities").mkdir()
            for name, version in (("pgtap", "1.3.4"),
                                  ("pg_variables", "1.2.1"),
                                  ("pg_store_plans", "1.10")):
                with self.subTest(extension=name):
                    target = directory / (name + ".json")
                    with patch.object(verifier, "api", return_value={
                        "tag_name": "v" + version + "-windows.1",
                        "draft": True, "prerelease": False,
                        "published_at": None
                    }):
                        with self.assertRaises(verifier.Denied):
                            verifier.generate(name, "v" + version + "-windows.1", target)
                    self.assertFalse(target.exists())

    def test_new_pg_repack_tag_denied_when_manifest_cannot_repin_postgresql_license(self):
        name = "pg_repack"
        repo = f"pgextwin/{name}"
        commit = "c" * 40
        tag = "v1.5.4-windows.1"
        manifest = {"name": name, "postgresql": {"majors": [15]},
                    "upstream": {"repository": "reorg/pg_repack", "version": "1.5.4",
                                 "ref": "ver_1.5.4", "commit": "d" * 40},
                    "license": {"files": [{"repositoryPath": "COPYRIGHT", "upstreamPath": "COPYRIGHT"}]}}
        contract = {"extension": name, "contractVersion": 2}
        release = {"tag_name": tag, "draft": False, "prerelease": False,
                   "published_at": "2026-11-21T11:30:00Z", "target_commitish": commit}
        root = Path(__file__).resolve().parents[1]
        old_ledger = legacy_only_ledger(package_ledger.read_record(root / "packages" / f"{name}.json"))
        old = package_ledger.current_release(old_ledger)
        old["publishedAt"] = "2026-10-20T12:00:00Z"
        # The only remaining legacy row is PG14-only; clone it as PG15 so the
        # license repin check has a PG15 package to examine.
        pg14 = next(p for p in old["packages"] if p["pgMajor"] == "14")
        pg15 = copy.deepcopy(pg14)
        pg15["pgMajor"] = "15"
        old["packages"].append(pg15)
        for row in old["packages"]:
            if row["pgMajor"] == "15":
                row["license"]["evidenceUrls"].append(
                    f"https://github.com/postgres/postgres/blob/{'b' * 40}/COPYRIGHT")
        original = package_ledger.json_bytes(old_ledger)
        lifecycle = {"postgresql": [{"major": major, "eol": "2030-01-01"} for major in range(14, 19)]}
        with tempfile.TemporaryDirectory() as tmp:
            pkg_dir = Path(tmp) / "packages"
            pkg_dir.mkdir()
            id_dir = Path(tmp) / "identities"
            id_dir.mkdir()
            target = pkg_dir / f"{name}.json"
            target.write_bytes(original)
            (id_dir / f"{name}.json").write_bytes((root / "identities" / f"{name}.json").read_bytes())
            with (patch.object(verifier, "api", side_effect=[release, {"status": "ahead"}, {
                      "encoding": "base64", "content": base64.b64encode(json.dumps(lifecycle).encode())}]),
                  patch.object(verifier, "verify_release_tag"),
                  patch.object(verifier, "pinned_json", side_effect=[manifest, contract]),
                  patch.object(verifier, "gh"),
                  patch.object(verifier, "verify_payload", return_value=({}, {}, 902, [None])),
                  patch.object(verifier, "verify_main_run"),
                  patch.object(verifier, "verify_release_attestations"),
                  patch.object(verifier, "map_verified_release") as mapper):
                with self.assertRaisesRegex(verifier.Denied,
                                            "no verified new license source for PG15: postgres/postgres/COPYRIGHT"):
                    verifier.generate(name, tag, target)
                mapper.assert_not_called()
            self.assertEqual(target.read_bytes(), original)

    def test_generate_uses_identity_and_ledger_and_records_identity_blob_sha(self):
        root = Path(__file__).resolve().parents[1]
        name = "pg_repack"
        commit = "c" * 40
        tag = "v1.5.4-windows.1"
        old_ledger = legacy_only_ledger(package_ledger.read_record(root / "packages" / f"{name}.json"))
        current = package_ledger.current_release(old_ledger)
        manifest = {
            "name": name,
            "postgresql": {"majors": [15]},
            "upstream": {"repository": "reorg/pg_repack", "version": "1.5.4",
                         "ref": "ver_1.5.4", "commit": "d" * 40},
            "license": {"files": [{"repositoryPath": "LICENSE"}]},
        }
        contract = {
            "extension": name, "contractVersion": 2,
            "runtimeRequirements": {"preload": "none"},
            "coverage": {"upgrade": "not-covered"},
            "functionalScenarios": [{"id": "smoke", "description": "smoke", "evidence": ["sql-result"]}],
        }
        release = {
            "id": current["releaseId"] + 10, "tag_name": tag, "draft": False, "prerelease": False,
            "html_url": f"https://github.com/pgextwin/{name}/releases/tag/{tag}",
            "published_at": "2026-11-25T12:00:00Z", "target_commitish": commit,
            "assets": [
                {"name": "SHA256SUMS.txt", "id": 1, "state": "uploaded",
                 "digest": "sha256:" + ("e" * 64),
                 "browser_download_url": f"https://github.com/pgextwin/{name}/releases/download/{tag}/SHA256SUMS.txt"},
                {"name": f"{name}-ver_1.5.4-pg15-windows-x64.zip", "id": 2, "state": "uploaded",
                 "digest": "sha256:" + ("f" * 64),
                 "browser_download_url": f"https://github.com/pgextwin/{name}/releases/download/{tag}/{name}-ver_1.5.4-pg15-windows-x64.zip"},
                {"name": f"{name}-ver_1.5.4-pg15-windows-x64.spdx.json", "id": 3, "state": "uploaded",
                 "digest": "sha256:" + ("f" * 64),
                 "browser_download_url": f"https://github.com/pgextwin/{name}/releases/download/{tag}/{name}-ver_1.5.4-pg15-windows-x64.spdx.json"},
                {"name": f"{name}-ver_1.5.4-pg15-windows-x64.vulnerabilities.json", "id": 4, "state": "uploaded",
                 "digest": "sha256:" + ("f" * 64),
                 "browser_download_url": f"https://github.com/pgextwin/{name}/releases/download/{tag}/{name}-ver_1.5.4-pg15-windows-x64.vulnerabilities.json"},
            ],
        }
        assets_map = {a["name"]: a for a in release["assets"]}
        digests = {a["name"]: a["digest"].removeprefix("sha256:") for a in release["assets"]}
        lifecycle = {"postgresql": [{"major": 15, "eol": "2030-01-01"}, *[{"major": m, "eol": "2020-01-01"} for m in range(16, 20)]]}
        repo_meta = {"id": old_ledger["repositoryId"], "full_name": f"pgextwin/{name}"}
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "packages").mkdir()
            (ws / "identities").mkdir()
            (ws / "packages" / f"{name}.json").write_bytes(package_ledger.json_bytes(old_ledger))
            id_file = ws / "identities" / f"{name}.json"
            id_file.write_bytes((root / "identities" / f"{name}.json").read_bytes())
            expected_blob = verified_release_record.identity_blob_sha(id_file)

            def fake_api(path):
                if path == f"repos/pgextwin/{name}/releases/tags/{tag}":
                    return release
                if path == f"repos/pgextwin/{name}/compare/{commit}...main":
                    return {"status": "ahead"}
                if path == "repos/pgextwin/build/contents/metadata/postgresql.json?ref=main":
                    return {"encoding": "base64", "content": base64.b64encode(json.dumps(lifecycle).encode()).decode()}
                if path.startswith(f"repos/pgextwin/{name}/contents/") or path.startswith("repos/reorg/pg_repack/contents/"):
                    return {"type": "file", "path": path.split("/contents/")[1].split("?")[0], "size": 100}
                if path == f"repos/pgextwin/{name}":
                    return repo_meta
                raise AssertionError("unexpected api path: " + path)

            with (patch.object(verifier, "api", side_effect=fake_api),
                  patch.object(verifier, "verify_release_tag"),
                  patch.object(verifier, "pinned_json", side_effect=[manifest, contract]),
                  patch.object(verifier, "gh"),
                  patch.object(verifier, "verify_payload", return_value=(assets_map, digests, 902, [object()])),
                  patch.object(verifier, "verify_main_run"),
                  patch.object(verifier, "verify_release_attestations", return_value="a" * 40),
                  patch.object(verifier, "admission_commit", return_value="b" * 40)):
                mapped, audit = verifier.generate(name, tag, ws / "packages" / f"{name}.json")
            self.assertEqual(audit["identityBlobSha"], expected_blob)
            self.assertTrue(audit["recordChanged"])
            self.assertEqual(mapped["latestReleaseId"], release["id"])
            self.assertFalse((ws / "extensions").exists())

            # Missing identity on existing ledger must fail closed.
            id_file.unlink()
            with (patch.object(verifier, "api", side_effect=fake_api),
                  patch.object(verifier, "verify_release_tag"),
                  patch.object(verifier, "pinned_json", side_effect=[manifest, contract]),
                  patch.object(verifier, "gh"),
                  patch.object(verifier, "verify_payload", return_value=(assets_map, digests, 902, [object()])),
                  patch.object(verifier, "verify_main_run"),
                  patch.object(verifier, "verify_release_attestations", return_value="a" * 40)):
                with self.assertRaisesRegex(verifier.Denied, "Catalog identity missing"):
                    verifier.generate(name, tag, ws / "packages" / f"{name}.json")

            # First-intake with no identity file on disk records identityBlobSha=None.
            (ws / "packages" / f"{name}.json").unlink()
            with patch.dict(verifier.FIRST_RELEASE_SOURCES, {"pgtap": "theory/pgtap"}):
                pgtap_manifest = {
                    "name": "pgtap", "postgresql": {"majors": [15]},
                    "upstream": {"repository": "theory/pgtap", "version": "1.3.4",
                                 "ref": "v1.3.4", "commit": "d" * 40},
                }
                pgtap_contract = {**contract, "extension": "pgtap"}
                pgtap_tag = "v1.3.4-windows.1"
                pgtap_rel = {
                    "id": 999, "tag_name": pgtap_tag, "draft": False, "prerelease": False,
                    "html_url": f"https://github.com/pgextwin/pgtap/releases/tag/{pgtap_tag}",
                    "published_at": "2026-11-25T12:00:00Z", "target_commitish": commit,
                    "assets": [
                        {"name": "SHA256SUMS.txt", "id": 1, "state": "uploaded",
                         "digest": "sha256:" + ("e" * 64),
                         "browser_download_url": f"https://github.com/pgextwin/pgtap/releases/download/{pgtap_tag}/SHA256SUMS.txt"},
                        {"name": "pgtap-v1.3.4-pg15-windows-x64.zip", "id": 2, "state": "uploaded",
                         "digest": "sha256:" + ("f" * 64),
                         "browser_download_url": f"https://github.com/pgextwin/pgtap/releases/download/{pgtap_tag}/pgtap-v1.3.4-pg15-windows-x64.zip"},
                        {"name": "pgtap-v1.3.4-pg15-windows-x64.spdx.json", "id": 3, "state": "uploaded",
                         "digest": "sha256:" + ("f" * 64),
                         "browser_download_url": f"https://github.com/pgextwin/pgtap/releases/download/{pgtap_tag}/pgtap-v1.3.4-pg15-windows-x64.spdx.json"},
                        {"name": "pgtap-v1.3.4-pg15-windows-x64.vulnerabilities.json", "id": 4, "state": "uploaded",
                         "digest": "sha256:" + ("f" * 64),
                         "browser_download_url": f"https://github.com/pgextwin/pgtap/releases/download/{pgtap_tag}/pgtap-v1.3.4-pg15-windows-x64.vulnerabilities.json"},
                    ],
                }
                pgtap_assets = {a["name"]: a for a in pgtap_rel["assets"]}
                pgtap_digests = {a["name"]: a["digest"].removeprefix("sha256:") for a in pgtap_rel["assets"]}

                def pgtap_api(path):
                    if path == f"repos/pgextwin/pgtap/releases/tags/{pgtap_tag}":
                        return pgtap_rel
                    if path == f"repos/pgextwin/pgtap/compare/{commit}...main":
                        return {"status": "ahead"}
                    if path == "repos/pgextwin/build/contents/metadata/postgresql.json?ref=main":
                        return {"encoding": "base64", "content": base64.b64encode(json.dumps(lifecycle).encode()).decode()}
                    if path == "repos/pgextwin/pgtap":
                        return {"id": 1425678353, "full_name": "pgextwin/pgtap"}
                    raise AssertionError("unexpected api path: " + path)

                with (patch.object(verifier, "api", side_effect=pgtap_api),
                      patch.object(verifier, "verify_release_tag"),
                      patch.object(verifier, "pinned_json", side_effect=[pgtap_manifest, pgtap_contract]),
                      patch.object(verifier, "gh"),
                      patch.object(verifier, "verify_payload", return_value=(pgtap_assets, pgtap_digests, 902, [object()])),
                      patch.object(verifier, "verify_main_run"),
                      patch.object(verifier, "verify_release_attestations", return_value="a" * 40)):
                    _, first_audit = verifier.generate("pgtap", pgtap_tag, ws / "packages" / "pgtap.json")
                self.assertIsNone(first_audit["identityBlobSha"])

    def test_main_writes_only_package_ledger_and_rejects_extensions_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            fake_audit = {"status": "VERIFIED", "recordChanged": True, "identityBlobSha": "a" * 40}
            fake_ledger = {"schemaVersion": 1, "name": "pg_repack"}
            with chdir(ws), patch.object(verifier, "generate", return_value=(fake_ledger, fake_audit)):
                with patch("sys.argv", ["verify_signed_fleet_release.py", "--extension", "pg_repack",
                                        "--release-tag", "v1.5.4-windows.1",
                                        "--record-output", "extensions/pg_repack.json"]):
                    self.assertEqual(verifier.main(), 2)
                self.assertFalse((ws / "extensions").exists())
                out_file = ws / "github_output.txt"
                stdout = io.StringIO()
                with patch.dict(os.environ, {"GITHUB_OUTPUT": str(out_file)}), \
                     patch("sys.argv", ["verify_signed_fleet_release.py", "--extension", "pg_repack",
                                        "--release-tag", "v1.5.4-windows.1",
                                        "--record-output", "packages/pg_repack.json"]), \
                     patch("sys.stdout", stdout):
                    self.assertEqual(verifier.main(), 0)
                self.assertTrue((ws / "packages" / "pg_repack.json").is_file())
                self.assertFalse((ws / "extensions").exists())
                self.assertEqual(json.loads(stdout.getvalue())["identityBlobSha"], "a" * 40)
                self.assertIn("identity_blob_sha=" + ("a" * 40), out_file.read_text("utf-8"))

    def test_rollover_verifies_and_repins_packaging_and_per_major_upstream_license_files(self):
        _, _, manifest, _, commit = self.make()
        repo = "pgextwin/pg_hint_plan"
        upstream = "ossc-db/pg_hint_plan"
        previous = {str(major): {"name": "BSD", "evidenceUrls": [
            f"https://github.com/{repo}/blob/{'e' * 40}/NOTICE",
            f"https://github.com/{upstream}/blob/{'f' * 40}/LICENSE",
        ]} for major in (14, 15)}

        def load_file(route):
            path = route.split("/contents/")[1].split("?")[0]
            return {"type": "file", "path": path, "size": 100}

        with patch.object(verifier, "api", side_effect=load_file) as api:
            rows = verifier.verified_licenses(repo, commit, manifest, [14, 15], "BSD", previous)
        for major, upstream_commit in (("14", "a" * 40), ("15", "b" * 40)):
            self.assertEqual(rows[major]["evidenceUrls"], [
                f"https://github.com/{repo}/blob/{commit}/LICENSE",
                f"https://github.com/{repo}/blob/{commit}/NOTICE",
                f"https://github.com/{upstream}/blob/{upstream_commit}/LICENSE",
            ])
            api.assert_any_call(f"repos/{upstream}/contents/LICENSE?ref={upstream_commit}")
        api.assert_any_call(f"repos/{repo}/contents/NOTICE?ref={commit}")
        self.assertEqual(api.call_count, 3)

        with patch.object(verifier, "api", return_value={"type": "file", "path": "NOTICE", "size": 0}):
            with self.assertRaisesRegex(verifier.Denied, "version-specific license file missing"):
                verifier.verified_licenses(repo, commit, manifest, [14, 15], "BSD", previous)

    def test_exact_per_major_upstream_and_download_sha(self):
        root, release, manifest, contract, source = self.make()
        with (patch.object(verifier.hashlib, "sha256", wraps=hashlib.sha256) as sha256,
              patch.object(verifier, "read_package_info",
                           wraps=verifier.read_package_info) as read_info):
            assets, digests, run, packages = verifier.verify_payload(
                root, release, manifest, contract, source, [14, 15])
        self.assertEqual(run, 902)
        self.assertEqual(len(assets), 7)
        self.assertEqual(digests, {name: asset["digest"].removeprefix("sha256:")
                                   for name, asset in assets.items()})
        self.assertEqual(sha256.call_count, len(assets))
        self.assertEqual(read_info.call_count, 2)
        self.assertEqual([p.zip_path.name for p in packages],
                         ["pg_hint_plan-REL14_1_4_4-pg14-windows-x64.zip",
                          "pg_hint_plan-REL15_1_5_3-pg15-windows-x64.zip"])

    def test_orafce_nonstandard_upstream_ref(self):
        root, release, manifest, contract, source = self.make("orafce")
        _, digests, run, _ = verifier.verify_payload(
            root, release, manifest, contract, source, [14, 15])
        self.assertEqual(run, 902)
        self.assertIn("orafce-VERSION_4_16_13-pg14-windows-x64.zip", digests)

    def test_denies_tampered_asset_even_with_good_checksum(self):
        root, release, manifest, contract, source = self.make()
        release["assets"][0]["digest"] = "sha256:" + "0"*64
        with self.assertRaises(verifier.Denied):
            verifier.verify_payload(root, release, manifest, contract, source, [14, 15])

    def test_denies_incomplete_major_matrix(self):
        root, release, manifest, contract, source = self.make()
        with self.assertRaises(verifier.Denied):
            verifier.verify_payload(root, release, manifest, contract, source, [14])

    def test_denies_extra_untrusted_download_file(self):
        root, release, manifest, contract, source = self.make()
        (root / "injected.zip").write_bytes(b"x")
        with self.assertRaises(verifier.Denied):
            verifier.verify_payload(root, release, manifest, contract, source, [14, 15])

    def test_denies_corrupt_spdx_after_hashes_are_recalculated(self):
        root, release, manifest, contract, source = self.make()
        file = next(root.glob("*.spdx.json"))
        file.write_text('{"spdxVersion":"SPDX-9"}')
        names = sorted(p.name for p in root.iterdir() if p.name != "SHA256SUMS.txt")
        sums = {n: verifier.digest(root / n) for n in names}
        (root / "SHA256SUMS.txt").write_text(
            "".join(v + "  " + k + "\n" for k, v in sorted(sums.items())))
        for a in release["assets"]:
            a["digest"] = "sha256:" + verifier.digest(root / a["name"])
        with self.assertRaises(verifier.Denied):
            verifier.verify_payload(root, release, manifest, contract, source, [14, 15])

    def test_source_identity_always_exact(self):
        pkg = {"schemaVersion": 1, "buildMode": "release-attested",
               "package": {"name": "orafce", "platform": "windows", "architecture": "x64"},
               "upstream": {"repository": "orafce/orafce", "ref": "VERSION_4_16_13",
                            "version": "4.16.13", "commit": "a"*40},
               "source": {"packagingRepository": "pgextwin/orafce",
                          "packagingCommit": "c"*40},
               "postgresql": {"major": 15},
               "workflowRun": {"id": 902, "ref": "refs/heads/main",
                               "event": "workflow_dispatch"}}
        source = {"repository": "orafce/orafce", "ref": "VERSION_4_16_13",
                  "version": "4.16.13", "commit": "a"*40}
        self.assertEqual(verifier.check_source_package(pkg, "pgextwin/orafce",
                                                       "c"*40, 15, source), 902)
        for change in (
            lambda p: p["upstream"].update(commit="b"*40),
            lambda p: p["upstream"].update(ref="attacker"),
            lambda p: p["source"].update(packagingCommit="e"*40),
            lambda p: p["workflowRun"].update(event="push"),
            lambda p: p["workflowRun"].update(ref="refs/heads/release/unsafe"),
            lambda p: p.update(buildMode="candidate"),
        ):
            with self.subTest(change=change):
                altered = copy.deepcopy(pkg)
                change(altered)
                with self.assertRaises(verifier.Denied):
                    verifier.check_source_package(altered, "pgextwin/orafce",
                                                  "c"*40, 15, source)

    def test_manual_run_must_be_main_operator_and_success(self):
        run = {"head_sha": "c"*40, "head_branch": "main",
               "event": "workflow_dispatch",
               "path": ".github/workflows/promote.yml",
               "actor": {"login": "trusted-operator"},
               "status": "completed", "conclusion": "success"}
        with patch.object(verifier, "api", return_value=run):
            verifier.verify_main_run("pgextwin/orafce", 902, "c"*40)
        for key, wrong in (("head_sha", "a"*40), ("event", "push"),
                           ("conclusion", "failure"),
                           ("path", "pgextwin/orafce/.github/workflows/promote.yml"),
                           ("path", ".github/workflows/windows.yml"),
                           ("path", ".github/workflows/promote.yml@refs/heads/main")):
            bad = copy.deepcopy(run)
            bad[key] = wrong
            with patch.object(verifier, "api", return_value=bad):
                with self.assertRaises(verifier.Denied):
                    verifier.verify_main_run("pgextwin/orafce", 902, "c"*40)
        bad = copy.deepcopy(run)
        bad["actor"]["login"] = "github-actions[bot]"
        with patch.object(verifier, "api", return_value=bad):
            with self.assertRaises(verifier.Denied):
                verifier.verify_main_run("pgextwin/orafce", 902, "c"*40)

    def test_postgresql_eol_disables_new_release_major_not_history(self):
        manifest = {"postgresql": {"majors": [14, 15, 16, 17, 18]}}
        lifecycle = {"postgresql": [{"major": m, "eol": "2026-11-12" if m == 14
                                     else "2030-11-14"} for m in range(14, 19)]}
        self.assertEqual(verifier.required_majors(
            manifest, lifecycle, date(2026, 11, 12)), [14, 15, 16, 17, 18])
        self.assertEqual(verifier.required_majors(
            manifest, lifecycle, date(2026, 11, 13)), [15, 16, 17, 18])

    def test_release_major_matrix_uses_publication_day_not_sync_day(self):
        manifest = {"postgresql": {"majors": [14, 15, 16, 17, 18]}}
        lifecycle = {"postgresql": [
            {"major": m, "eol": "2026-11-12" if m == 14 else "2030-11-14"}
            for m in range(14, 19)
        ]}
        pre_eol_release = {"published_at": "2026-11-12T23:59:00Z"}
        post_eol_release = {"published_at": "2026-11-13T00:01:00Z"}
        self.assertEqual(
            verifier.required_majors(
                manifest, lifecycle, verifier.published_release_day(pre_eol_release)),
            [14, 15, 16, 17, 18])
        self.assertEqual(
            verifier.required_majors(
                manifest, lifecycle, verifier.published_release_day(post_eol_release)),
            [15, 16, 17, 18])
        # Even if the Catalog proposal happens days later, the signed
        # Release's actual PG14 payload remains valid historical evidence.
        self.assertEqual(
            verifier.published_release_day(pre_eol_release), date(2026, 11, 12))

    def test_release_publication_timestamp_must_have_timezone(self):
        for stamp in ("invalid", "2026-11-12T23:59:00"):
            with self.subTest(stamp=stamp):
                with self.assertRaises(verifier.Denied):
                    verifier.published_release_day({"published_at": stamp})

    def test_denies_replayed_or_unknown_tag_commit(self):
        with patch.object(verifier, "api", return_value={
            "object": {"type": "commit", "sha": "a"*40}
        }):
            with self.assertRaises(verifier.Denied):
                verifier.verify_release_tag("pgextwin/orafce", "v4.16.13-windows.2",
                                            "b"*40)


    def test_catalog_downgrade_and_same_timestamp_replay_denied(self):
        existing = {"latest": {"releaseTag": "v2.10.15-windows.1",
                               "publishedAt": "2026-10-12T12:00:00Z"}}
        release = {"tag_name": "v2.10.14-windows.1",
                   "published_at": "2026-10-11T12:00:00Z"}
        with self.assertRaises(verifier.Denied):
            verifier.deny_catalog_rollback(existing, release)
        release["published_at"] = "2026-10-12T12:00:00Z"
        with self.assertRaises(verifier.Denied):
            verifier.deny_catalog_rollback(existing, release)
        release["tag_name"] = "v2.10.15-windows.1"
        verifier.deny_catalog_rollback(existing, release)
        release["tag_name"] = "v2.10.16-windows.1"
        release["published_at"] = "2026-10-13T12:00:00Z"
        verifier.deny_catalog_rollback(existing, release)


def central_fixture(
    root,
    *,
    name="hypopg",
    version="1.4.7",
    ref="1.4.7",
    tag=None,
    majors=(15, 16),
    packaging="c" * 40,
    signer_sha="f" * 40,
    upstream_repo="HypoPG/hypopg",
    upstream_commit="a" * 40,
    run_id=47732009999,
    event="issue_comment",
    release_id=471799999,
    published_at="2026-12-08T02:49:29Z",
):
    tag = tag or f"{name}/v{version}-windows.1"
    repo = package_ledger.CENTRAL_REPOSITORY
    manifest = {
        "name": name,
        "upstream": {
            "repository": upstream_repo,
            "ref": ref,
            "version": version,
            "commit": upstream_commit,
        },
        "postgresql": {"majors": list(majors)},
        "tests": {"contract": "tests/test-contract.json", "smokeTest": "tests/smoke-test.ps1"},
        "license": {
            "verifyAgainstUpstream": True,
            "files": [{"repositoryPath": "licenses/LICENSE", "upstreamPath": "LICENSE"}],
        },
    }
    contract = {
        "contractVersion": 2,
        "extension": name,
        "runtimeRequirements": {
            "extensionCreation": "required",
            "preload": "none",
            "backgroundWorker": False,
            "clientExecutable": {"required": False, "packagePaths": []},
        },
        "coverage": {
            "createExtension": "covered",
            "backgroundWorker": "not-applicable",
            "clientExecutable": "not-applicable",
            "serverLogAssertions": "not-applicable",
            "upgrade": "not-covered",
        },
        "functionalScenarios": [
            {"id": "smoke", "description": "smoke", "evidence": ["sql-result"]},
        ],
    }
    zip_shas = []
    for m in majors:
        stem = f"{name}-{ref}-pg{m}-windows-x64"
        pkg = {
            "schemaVersion": 1,
            "buildMode": "release-attested",
            "package": {"name": name, "platform": "windows", "architecture": "x64"},
            "upstream": {
                "repository": upstream_repo,
                "ref": ref,
                "version": version,
                "commit": upstream_commit,
            },
            "source": {"packagingRepository": repo, "packagingCommit": packaging},
            "buildInfrastructure": {
                "repository": repo,
                "commit": signer_sha,
                "workflow": verifier.CENTRAL_SIGNER_WORKFLOW,
            },
            "postgresql": {"major": m},
            "workflowRun": {
                "id": run_id,
                "attempt": 1,
                "ref": "refs/heads/main",
                "event": event,
            },
        }
        zip_path = root / (stem + ".zip")
        with ZipFile(zip_path, "w") as zipped:
            zipped.writestr("PACKAGE-INFO.json", json.dumps(pkg))
        zip_shas.append(verifier.digest(zip_path))
        (root / (stem + ".spdx.json")).write_text(
            json.dumps({"spdxVersion": "SPDX-2.3", "name": stem}), encoding="utf-8"
        )
        (root / (stem + ".slsa.sigstore.json")).write_text(
            json.dumps({"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "kind": "slsa"}),
            encoding="utf-8",
        )
        (root / (stem + ".spdx.sigstore.json")).write_text(
            json.dumps({"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "kind": "spdx"}),
            encoding="utf-8",
        )
    names = sorted(p.name for p in root.iterdir())
    sums = {n: verifier.digest(root / n) for n in names}
    (root / "SHA256SUMS.txt").write_text(
        "".join(v + "  " + k + "\n" for k, v in sorted(sums.items())), encoding="utf-8"
    )
    download_base = f"https://github.com/{repo}/releases/download/{tag}/"
    assets = [
        {
            "id": idx,
            "name": f.name,
            "state": "uploaded",
            "size": f.stat().st_size,
            "digest": "sha256:" + verifier.digest(f),
            "browser_download_url": download_base + f.name,
        }
        for idx, f in enumerate(sorted(root.iterdir(), key=lambda p: p.name), 9000001)
    ]
    marker = {
        "extension": name,
        "k3AdmissionVerified": True,
        "od01Tag": tag,
        "pgMajor": max(majors),
        "protectedMainSha": packaging,
        "signingRunAttempt": 1,
        "signingRunId": run_id,
        "zipSha256": zip_shas,
    }
    body = (
        "Central release notes\n\n"
        + package_ledger.CENTRAL_PROVENANCE_PREFIX
        + json.dumps(marker, sort_keys=True, separators=(",", ":"))
        + "\n"
    )
    release = {
        "id": release_id,
        "tag_name": tag,
        "target_commitish": packaging,
        "draft": False,
        "prerelease": False,
        "published_at": published_at,
        "html_url": f"https://github.com/{repo}/releases/tag/{tag}",
        "author": {"login": verifier.CENTRAL_PUBLISHER_AUTHOR, "type": "Bot"},
        "body": body,
        "assets": assets,
    }
    signing_run = {
        "id": run_id,
        "run_attempt": 1,
        "head_sha": packaging,
        "head_branch": "main",
        "path": verifier.CENTRAL_CALLER_WORKFLOW,
        "event": event,
        "status": "completed",
        "conclusion": "success",
        "repository": {"full_name": repo},
        "referenced_workflows": [
            {
                "path": f"{verifier.CENTRAL_SIGNER}@{signer_sha}",
                "sha": signer_sha,
            }
        ],
    }
    return release, manifest, contract, packaging, signer_sha, signing_run


class CentralRouteVerifierTests(unittest.TestCase):
    def test_central_and_legacy_tag_route_resolution(self):
        for ext, tag in (
            ("hypopg", "hypopg/v1.4.6-windows.1"),
            ("pg_bigm", "pg_bigm/v1.2-20261118-windows.1"),
            ("odbc_fdw", "odbc_fdw/v0.5.2.3-windows.1"),
            ("pldebugger", "pldebugger/v1.11-windows.1"),
            ("pgaudit", "pgaudit/v19.0-windows.1"),
        ):
            with self.subTest(central=(ext, tag)):
                self.assertEqual(
                    verifier.resolve_release_route(ext, tag),
                    ("central", package_ledger.CENTRAL_REPOSITORY),
                )
        for ext, tag in (
            ("hypopg", "v1.4.6-windows.1"),
            ("pg_bigm", "v1.2-20261118-windows.1"),
            ("pldebugger", "v1.11-windows.2"),
        ):
            with self.subTest(legacy=(ext, tag)):
                self.assertEqual(
                    verifier.resolve_release_route(ext, tag),
                    ("legacy", f"pgextwin/{ext}"),
                )
        bad_cases = (
            ("hypopg", "orafce/v1.4.6-windows.1"),
            ("hypopg", "hypopg/sub/v1.4.6-windows.1"),
            ("hypopg", "../hypopg/v1.4.6-windows.1"),
            ("hypopg", "hypopg/../v1.4.6-windows.1"),
            ("hypopg", "hypopg/1.4.6-windows.1"),
            ("hypopg", "hypopg/v1.4.6-windows.0"),
            ("hypopg", "hypopg/v1.4.6"),
            ("hypopg", "pgextwin/hypopg/v1.4.6-windows.1"),
            ("hypopg", ""),
            ("hypopg", None),
            ("unregistered_ext", "unregistered_ext/v1.0.0-windows.1"),
        )
        for ext, tag in bad_cases:
            with self.subTest(rejected=(ext, tag)), self.assertRaises(verifier.Denied):
                verifier.resolve_release_route(ext, tag)

    def test_central_payload_verifies_zips_sboms_and_sigstore_bundles(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            release, manifest, contract, packaging, _, _ = central_fixture(root)
            asset_map, digests, run_id, packages = verifier.verify_payload(
                root, release, manifest, contract, packaging, [15, 16],
                expected_event="issue_comment", route="central",
            )
            self.assertEqual(run_id, 47732009999)
            self.assertEqual(len(asset_map), 9)
            self.assertEqual(len(digests), 9)
            self.assertEqual(len(packages), 2)
            for pkg in packages:
                self.assertIsNotNone(pkg.slsa_bundle_path)
                self.assertIsNotNone(pkg.spdx_bundle_path)
                self.assertEqual(verifier.digest(pkg.slsa_bundle_path), pkg.slsa_bundle_sha)
                self.assertEqual(verifier.digest(pkg.spdx_bundle_path), pkg.spdx_bundle_sha)

            # Legacy route must reject central asset set (no .vulnerabilities.json, has .sigstore.json).
            with self.assertRaises(verifier.Denied):
                verifier.verify_payload(
                    root, release, manifest, contract, packaging, [15, 16],
                    expected_event="issue_comment", route="legacy",
                )

            # Tampered Sigstore bundle digest must be denied.
            bad_release = copy.deepcopy(release)
            slsa_asset = next(a for a in bad_release["assets"] if a["name"].endswith(".slsa.sigstore.json"))
            slsa_asset["digest"] = "sha256:" + "0" * 64
            with self.assertRaises(verifier.Denied):
                verifier.verify_payload(
                    root, bad_release, manifest, contract, packaging, [15, 16],
                    expected_event="issue_comment", route="central",
                )

    def test_central_provenance_and_signing_run_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            release, _, _, packaging, signer_sha, signing_run = central_fixture(root)
            tag = release["tag_name"]
            marker = verifier.parse_central_provenance(
                release, extension="hypopg", tag=tag, source_commit=packaging, active=[15, 16],
            )
            self.assertEqual(marker["signingRunId"], signing_run["id"])

            with patch.object(verifier, "api", return_value=signing_run):
                live_run = verifier.verify_central_signing_run(marker["signingRunId"], packaging)
            verifier.verify_central_referenced_workflow(live_run, signer_sha)

            # Hostile provenance mutations must fail closed.
            def with_marker(fn):
                mut = copy.deepcopy(release)
                prefix = package_ledger.CENTRAL_PROVENANCE_PREFIX
                line = next(l for l in mut["body"].splitlines() if l.startswith(prefix))
                obj = json.loads(line[len(prefix):])
                fn(obj)
                mut["body"] = "Central\n" + prefix + json.dumps(obj, sort_keys=True) + "\n"
                return mut

            bad_releases = [
                {**copy.deepcopy(release), "body": "No provenance marker at all"},
                {**copy.deepcopy(release), "author": {"login": "attacker", "type": "User"}},
                {**copy.deepcopy(release), "author": {"login": verifier.CENTRAL_PUBLISHER_AUTHOR, "type": "User"}},
                {**copy.deepcopy(release), "body": release["body"] + package_ledger.LEGACY_PROVENANCE_PREFIX + "{}" + package_ledger.LEGACY_PROVENANCE_SUFFIX + "\n"},
                with_marker(lambda m: m.update(k3AdmissionVerified=False)),
                with_marker(lambda m: m.pop("k3AdmissionVerified")),
                with_marker(lambda m: m.update(protectedMainSha="0" * 40)),
                with_marker(lambda m: m.update(od01Tag="hypopg/v9.9.9-windows.1")),
                with_marker(lambda m: m.update(extension="orafce")),
                with_marker(lambda m: m.update(signingRunAttempt=2)),
                with_marker(lambda m: m.update(signingRunId=0)),
                with_marker(lambda m: m.update(pgMajor=14)),
                with_marker(lambda m: m.update(zipSha256=[])),
                with_marker(lambda m: m.update(zipSha256=["not-a-sha"])),
            ]
            for idx, bad_rel in enumerate(bad_releases):
                with self.subTest(bad_release=idx), self.assertRaises(verifier.Denied):
                    verifier.parse_central_provenance(
                        bad_rel, extension="hypopg", tag=tag, source_commit=packaging, active=[15, 16],
                    )

            # Hostile signing run mutations must fail closed.
            bad_runs = [
                lambda r: r.update(path=".github/workflows/promote.yml"),
                lambda r: r.update(event="push"),
                lambda r: r.update(event="workflow_dispatch"),
                lambda r: r.update(run_attempt=2),
                lambda r: r.update(head_sha="0" * 40),
                lambda r: r.update(head_branch="feature"),
                lambda r: r.update(conclusion="failure"),
                lambda r: r.update(status="in_progress"),
                lambda r: r.update(repository={"full_name": "pgextwin/hypopg"}),
            ]
            for idx, mutate in enumerate(bad_runs):
                bad = copy.deepcopy(signing_run)
                mutate(bad)
                with self.subTest(bad_run=idx), patch.object(verifier, "api", return_value=bad):
                    with self.assertRaises(verifier.Denied):
                        verifier.verify_central_signing_run(marker["signingRunId"], packaging)

            # Signer workflow mismatch in referenced_workflows must fail closed.
            for bad_refs in (
                [],
                [{"path": verifier.SIGNER, "sha": signer_sha}],
                [{"path": f"{verifier.CENTRAL_SIGNER}@{'0' * 40}", "sha": "0" * 40}],
                [{"path": f"{verifier.CENTRAL_SIGNER}@{signer_sha}", "sha": signer_sha, "ref": "0" * 40}],
            ):
                bad = {**copy.deepcopy(signing_run), "referenced_workflows": bad_refs}
                with self.subTest(bad_refs=bad_refs), self.assertRaises(verifier.Denied):
                    verifier.verify_central_referenced_workflow(bad, signer_sha)

    def test_central_attestation_verification_uses_central_signer_and_bundles(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            release, manifest, contract, packaging, signer_sha, _ = central_fixture(root, majors=(15,))
            _, _, _, packages = verifier.verify_payload(
                root, release, manifest, contract, packaging, [15],
                expected_event="issue_comment", route="central",
            )
            pkg = packages[0]

            def fake_gh(*args):
                self.assertEqual(args[:2], ("attestation", "verify"))
                self.assertEqual(args[2], str(pkg.zip_path))
                self.assertEqual(args[args.index("--repo") + 1], package_ledger.CENTRAL_REPOSITORY)
                self.assertEqual(args[args.index("--signer-workflow") + 1], verifier.CENTRAL_SIGNER)
                self.assertEqual(args[args.index("--signer-digest") + 1], signer_sha)
                self.assertEqual(args[args.index("--source-digest") + 1], packaging)
                self.assertEqual(args[args.index("--source-ref") + 1], "refs/heads/main")
                predicate = args[args.index("--predicate-type") + 1]
                expected_bundle = pkg.slsa_bundle_path if predicate == verifier.PROVENANCE else pkg.spdx_bundle_path
                self.assertEqual(args[args.index("--bundle") + 1], str(expected_bundle))
                return json.dumps([{
                    "verificationResult": {
                        "statement": {
                            "predicateType": predicate,
                            "subject": [{"name": pkg.zip_path.name, "digest": {"sha256": pkg.zip_sha}}],
                            "predicate": copy.deepcopy(pkg.spdx) if predicate == verifier.SPDX else {"buildDefinition": {}},
                        }
                    }
                }])

            with patch.object(verifier, "gh", side_effect=fake_gh) as mock_gh:
                got_sha = verifier.verify_release_attestations(
                    pkg, repo=package_ledger.CENTRAL_REPOSITORY, source_commit=packaging, route="central",
                )
            self.assertEqual(got_sha, signer_sha)
            self.assertEqual(mock_gh.call_count, 2)

            # Cross-route signer/repository confusion must fail closed pre-CLI.
            with patch.object(verifier, "gh") as mock_gh:
                with self.assertRaises(verifier.Denied):
                    verifier.verify_release_attestations(
                        pkg, repo="pgextwin/hypopg", source_commit=packaging, route="central",
                    )
                with self.assertRaises(verifier.Denied):
                    verifier.verify_release_attestations(
                        pkg, repo=package_ledger.CENTRAL_REPOSITORY, source_commit=packaging, route="legacy",
                    )
                with self.assertRaises(verifier.Denied):
                    verifier.verify_release_attestations(
                        pkg, repo="pgextwin/hypopg", source_commit=packaging, route="legacy",
                    )
                mock_gh.assert_not_called()

            # Mutating a Sigstore bundle during verification must be caught.
            def mutate_bundle(*args):
                out = fake_gh(*args)
                if args[args.index("--predicate-type") + 1] == verifier.PROVENANCE:
                    pkg.slsa_bundle_path.write_text('{"tampered": true}', encoding="utf-8")
                return out

            with patch.object(verifier, "gh", side_effect=mutate_bundle):
                with self.assertRaisesRegex(verifier.Denied, "Sigstore bundle bytes changed"):
                    verifier.verify_release_attestations(
                        pkg, repo=package_ledger.CENTRAL_REPOSITORY, source_commit=packaging, route="central",
                    )

    def test_generate_central_route_updates_ledger_and_preserves_history(self):
        repo_root = Path(__file__).resolve().parents[1]
        name = "hypopg"
        old_ledger = package_ledger.read_record(repo_root / "packages" / f"{name}.json")
        lifecycle = {
            "postgresql": [
                {"major": 14, "eol": "2026-11-12"},
                *[{"major": m, "eol": "2030-01-01"} for m in range(15, 20)],
            ]
        }

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "packages").mkdir()
            (ws / "identities").mkdir()
            (ws / "packages" / f"{name}.json").write_bytes(package_ledger.json_bytes(old_ledger))
            id_file = ws / "identities" / f"{name}.json"
            id_file.write_bytes((repo_root / "identities" / f"{name}.json").read_bytes())
            expected_blob = verified_release_record.identity_blob_sha(id_file)

            assets_dir = ws / "downloaded"
            assets_dir.mkdir()
            release, manifest, contract, packaging, signer_sha, signing_run = central_fixture(
                assets_dir, name=name, version="1.4.7", ref="1.4.7", majors=(15, 16, 17, 18, 19),
            )
            tag = release["tag_name"]

            def fake_api(path):
                if path == f"repos/pgextwin/build/releases/tags/{tag}":
                    return release
                if path == f"repos/pgextwin/build/git/ref/tags/{tag}":
                    return {"object": {"type": "commit", "sha": packaging}}
                if path == f"repos/pgextwin/build/compare/{packaging}...main":
                    return {"status": "identical"}
                if path == f"repos/pgextwin/build/contents/extensions/{name}/extension.json?ref={packaging}":
                    return {"encoding": "base64", "content": base64.b64encode(json.dumps(manifest).encode()).decode()}
                if path == f"repos/pgextwin/build/contents/extensions/{name}/tests/test-contract.json?ref={packaging}":
                    return {"encoding": "base64", "content": base64.b64encode(json.dumps(contract).encode()).decode()}
                if path == "repos/pgextwin/build/contents/metadata/postgresql.json?ref=main":
                    return {"encoding": "base64", "content": base64.b64encode(json.dumps(lifecycle).encode()).decode()}
                if path == f"repos/pgextwin/build/actions/runs/{signing_run['id']}":
                    return signing_run
                if path == f"repos/pgextwin/build/contents/extensions/{name}/licenses/LICENSE?ref={packaging}":
                    return {"type": "file", "path": f"extensions/{name}/licenses/LICENSE", "size": 1104}
                if path == "repos/pgextwin/build":
                    return {"id": package_ledger.CENTRAL_REPOSITORY_ID, "full_name": package_ledger.CENTRAL_REPOSITORY}
                if path == f"repos/pgextwin/{name}":
                    return {"id": old_ledger["repositoryId"], "full_name": f"pgextwin/{name}"}
                raise AssertionError("unexpected api path: " + path)

            def fake_gh(*args):
                if args[:2] == ("release", "download"):
                    self.assertEqual(args[2], tag)
                    self.assertEqual(args[args.index("--repo") + 1], package_ledger.CENTRAL_REPOSITORY)
                    dest = Path(args[args.index("--dir") + 1])
                    for src in assets_dir.iterdir():
                        (dest / src.name).write_bytes(src.read_bytes())
                    return ""
                if args[:2] == ("attestation", "verify"):
                    zip_path = Path(args[2])
                    predicate = args[args.index("--predicate-type") + 1]
                    spdx_doc = json.loads(
                        (zip_path.parent / (zip_path.stem + ".spdx.json")).read_text(encoding="utf-8")
                    )
                    return json.dumps([{
                        "verificationResult": {
                            "statement": {
                                "predicateType": predicate,
                                "subject": [{"name": zip_path.name, "digest": {"sha256": verifier.digest(zip_path)}}],
                                "predicate": spdx_doc if predicate == verifier.SPDX else {"buildDefinition": {}},
                            }
                        }
                    }])
                raise AssertionError("unexpected gh args: " + repr(args))

            with (patch.object(verifier, "api", side_effect=fake_api),
                  patch.object(verifier, "gh", side_effect=fake_gh),
                  patch.object(verifier, "admission_commit", return_value="d" * 40)):
                mapped, audit = verifier.generate(name, tag, ws / "packages" / f"{name}.json")

            self.assertEqual(audit["status"], "VERIFIED")
            self.assertEqual(audit["repository"], package_ledger.CENTRAL_REPOSITORY)
            self.assertEqual(audit["tag"], tag)
            self.assertEqual(audit["releaseProvenance"], "INDEPENDENT_CENTRAL_K3_SIGNED_PUBLISHER")
            self.assertEqual(audit["packagingCommit"], packaging)
            self.assertEqual(audit["promotionRunId"], signing_run["id"])
            self.assertEqual(audit["postgresqlMajors"], [15, 16, 17, 18, 19])
            self.assertEqual(audit["assetCount"], 21)
            self.assertEqual(audit["identityBlobSha"], expected_blob)
            self.assertTrue(audit["recordChanged"])

            self.assertEqual(mapped["repository"], f"pgextwin/{name}")
            self.assertEqual(mapped["repositoryId"], old_ledger["repositoryId"])
            self.assertEqual(mapped["latestReleaseId"], release["id"])
            self.assertEqual(
                mapped["capabilitiesSource"],
                {
                    "repository": package_ledger.CENTRAL_REPOSITORY,
                    "path": f"extensions/{name}/tests/test-contract.json",
                    "commit": packaging,
                },
            )
            current_row = package_ledger.current_release(mapped)
            self.assertEqual(current_row["releaseTag"], tag)
            self.assertEqual(current_row["repository"], package_ledger.CENTRAL_REPOSITORY)
            self.assertEqual(current_row["repositoryId"], package_ledger.CENTRAL_REPOSITORY_ID)
            self.assertEqual(package_ledger.classify_release_route(mapped, current_row), "H-02")
            for pkg_row in current_row["packages"]:
                self.assertEqual(pkg_row["evidence"]["vulnerabilityReport"], {"available": False})
                self.assertEqual(
                    pkg_row["license"]["evidenceUrls"],
                    [f"https://github.com/pgextwin/build/blob/{packaging}/extensions/{name}/licenses/LICENSE"],
                )
            package_ledger.validate_ledger_semantics(mapped, expected_name=name)
            package_ledger.assert_legacy_rows_preserved(old_ledger, mapped)
            demoted = next(r for r in mapped["releases"] if r["releaseTag"] == "hypopg/v1.4.6-windows.1")
            self.assertEqual(demoted["admission"], {"catalogCommit": "d" * 40})

            # Central provenance zipSha256 mismatch must fail closed.
            bad_rel = copy.deepcopy(release)
            prefix = package_ledger.CENTRAL_PROVENANCE_PREFIX
            line = next(l for l in bad_rel["body"].splitlines() if l.startswith(prefix))
            m_obj = json.loads(line[len(prefix):])
            m_obj["zipSha256"][0] = "0" * 64
            bad_rel["body"] = "Central\n" + prefix + json.dumps(m_obj, sort_keys=True) + "\n"
            release = bad_rel
            with (patch.object(verifier, "api", side_effect=fake_api),
                  patch.object(verifier, "gh", side_effect=fake_gh),
                  patch.object(verifier, "admission_commit", return_value="d" * 40)):
                with self.assertRaisesRegex(verifier.Denied, "zipSha256 disagrees"):
                    verifier.generate(name, tag, ws / "packages" / f"{name}.json")

    def test_legacy_route_rejects_central_provenance_marker_injection(self):
        repo_root = Path(__file__).resolve().parents[1]
        name = "pg_repack"
        commit = "c" * 40
        tag = "v1.5.4-windows.1"
        old_ledger = legacy_only_ledger(package_ledger.read_record(repo_root / "packages" / f"{name}.json"))
        manifest = {
            "name": name,
            "postgresql": {"majors": [15]},
            "upstream": {"repository": "reorg/pg_repack", "version": "1.5.4",
                         "ref": "ver_1.5.4", "commit": "d" * 40},
        }
        contract = {"extension": name, "contractVersion": 2}
        lifecycle = {"postgresql": [{"major": m, "eol": "2030-01-01"} for m in range(14, 20)]}
        central_body = (
            package_ledger.CENTRAL_PROVENANCE_PREFIX
            + json.dumps({
                "extension": name, "k3AdmissionVerified": True, "od01Tag": f"{name}/{tag}",
                "pgMajor": 15, "protectedMainSha": commit, "signingRunAttempt": 1,
                "signingRunId": 12345, "zipSha256": ["a" * 64],
            })
        )
        release = {
            "tag_name": tag, "draft": False, "prerelease": False,
            "published_at": "2026-11-25T12:00:00Z", "target_commitish": commit,
            "body": central_body,
        }
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "packages").mkdir()
            (ws / "identities").mkdir()
            (ws / "packages" / f"{name}.json").write_bytes(package_ledger.json_bytes(old_ledger))
            (ws / "identities" / f"{name}.json").write_bytes((repo_root / "identities" / f"{name}.json").read_bytes())
            with (patch.object(verifier, "api", side_effect=[
                      release, {"status": "ahead"},
                      {"encoding": "base64", "content": base64.b64encode(json.dumps(lifecycle).encode()).decode()},
                  ]),
                  patch.object(verifier, "verify_release_tag"),
                  patch.object(verifier, "pinned_json", side_effect=[manifest, contract])):
                with self.assertRaisesRegex(verifier.Denied, "central provenance marker is forbidden on legacy"):
                    verifier.generate(name, tag, ws / "packages" / f"{name}.json")


if __name__ == "__main__":
    unittest.main()
