"""PR-C3 (F21-10 / M-04) offline tests for Pages live fetch verification and central-row projection/delta.

Covers TC3-04, TC3-05, TC3-10, TC3-11, TC3-17 and mandatory negative cases NC3-10..NC3-17.
No network requests are made in this suite.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import build_pages, catalog_auto_delta, package_ledger, pages_live_fetch_verification

ROOT = Path(__file__).resolve().parents[1]
COMMIT_DEPLOY = "7918da59009f463d89ecea87c99c6f6e10468ad3"
COMMIT_OTHER = "1" * 40
CENTRAL_REPO = package_ledger.CENTRAL_REPOSITORY
CENTRAL_REPO_ID = package_ledger.CENTRAL_REPOSITORY_ID


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _build_matching_pages_fixture():
    """Build a fully consistent offline fixture from real pilot ledgers without network I/O."""
    raw_fixed = pages_live_fetch_verification.derive_fixed_asset_set(ROOT)
    fixed_assets = copy.deepcopy(raw_fixed)

    downloaded_bytes: dict[int, bytes] = {}
    api_assets: dict[int, dict] = {}
    for idx, item in enumerate(fixed_assets, start=1):
        payload = f"PK\x03\x04fixture-zip-{item['extension']}-pg{item['pgMajor']}-{idx}".encode("utf-8")
        digest = _sha256(payload)
        item["sha256"] = digest
        aid = item["assetId"]
        downloaded_bytes[aid] = payload
        api_assets[aid] = {
            "id": aid,
            "name": item["asset"],
            "size": len(payload),
            "digest": f"sha256:{digest}",
            "browser_download_url": item["downloadUrl"],
            "state": "uploaded",
        }

    links_html = "\n".join(
        f'<a class="download-link" href="{item["downloadUrl"]}">Download ZIP</a>'
        for item in fixed_assets
    )
    unrelated_link = (
        '<a class="download-link" '
        'href="https://github.com/pgextwin/orafce/releases/download/v4.17.0-windows.1/'
        'orafce-4.17.0-pg17-windows-x64.zip">Download ZIP</a>'
    )
    ja_html = f"<!doctype html><html lang='ja'><body>{links_html}\n{unrelated_link}</body></html>\n".encode("utf-8")
    en_html = f"<!doctype html><html lang='en'><body>{links_html}\n{unrelated_link}</body></html>\n".encode("utf-8")

    manifest = {
        "schemaVersion": 1,
        "catalogCommit": COMMIT_DEPLOY,
        "files": {
            "ja/index.html": {"bytes": len(ja_html), "sha256": _sha256(ja_html)},
            "en/index.html": {"bytes": len(en_html), "sha256": _sha256(en_html)},
        },
    }
    deploy_run = {
        "id": 46123903416,
        "head_sha": COMMIT_DEPLOY,
        "status": "completed",
        "conclusion": "success",
        "html_url": "https://github.com/pgextwin/catalog/actions/runs/46123903416",
    }
    return {
        "fixed_assets": fixed_assets,
        "manifest": manifest,
        "deploy_run": deploy_run,
        "ja_html": ja_html,
        "en_html": en_html,
        "api_assets": api_assets,
        "downloaded_bytes": downloaded_bytes,
    }


def _make_central_ledger_from_real(name: str = "pg_permissions", *, central_tag: str | None = None) -> tuple[dict, dict]:
    ledger = copy.deepcopy(package_ledger.read_record(ROOT / "packages" / f"{name}.json"))
    old_latest = package_ledger.current_release(ledger)
    old_latest["admission"] = {"catalogCommit": COMMIT_DEPLOY}

    tag = central_tag if central_tag is not None else f"{name}/v9.9-windows.1"
    new_release_id = 600000101
    new_packages = []
    for idx, old_pkg in enumerate(old_latest["packages"], start=1):
        major = old_pkg["pgMajor"]
        asset = f"{name}-9_9-pg{major}-windows-x64.zip"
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
                state["downloadUrl"] = f"https://github.com/{CENTRAL_REPO}/releases/download/{tag}/{ev_asset}"
                state["sha256"] = f"{idx + salt:064x}"
        pkg = {
            "pgMajor": major,
            "version": "9.9",
            "asset": asset,
            "assetId": 920000000 + idx,
            "sha256": f"{idx:064x}",
            "license": {
                "name": old_pkg["license"]["name"],
                "evidenceUrls": [
                    f"https://github.com/{CENTRAL_REPO}/blob/{COMMIT_DEPLOY}/extensions/{name}/licenses/LICENSE"
                ],
            },
            "evidence": evidence,
        }
        if "upstreamRef" in old_pkg:
            pkg["upstreamRef"] = "v9.9"
        new_packages.append(pkg)

    central_row = {
        "releaseTag": tag,
        "releaseId": new_release_id,
        "repository": CENTRAL_REPO,
        "repositoryId": CENTRAL_REPO_ID,
        "publishedAt": "2026-12-02T00:00:00Z",
        "checksumsAsset": "SHA256SUMS.txt",
        "packages": new_packages,
    }
    ledger["latestReleaseId"] = new_release_id
    ledger["releases"] = sorted([*ledger["releases"], central_row], key=lambda rel: rel["releaseTag"])
    return ledger, central_row


def _stage_synthetic_catalog_repo(tmp_root: Path) -> Path:
    tmp_root.mkdir(parents=True, exist_ok=True)
    for rel in ("index.json", "identities", "packages", "external", "site"):
        src = ROOT / rel
        dst = tmp_root / rel
        if src.is_dir():
            shutil.copytree(src, dst)
        else:
            shutil.copy2(src, dst)
    return tmp_root


class PagesLiveFetchVerificationTests(unittest.TestCase):
    def test_tc3_04_exact_match_fixture_passes_live_fetch_verification(self):
        fx = _build_matching_pages_fixture()
        result = pages_live_fetch_verification.verify_pages_live_fetch(**fx)
        self.assertTrue(result["verified"])
        self.assertEqual(result["status"], "PAGES_LIVE_FETCH_VERIFIED")
        self.assertEqual(result["schemaVersion"], 1)
        self.assertEqual(result["verificationId"], "X-10")
        self.assertEqual(result["fixedAssetCount"], 15)
        self.assertEqual(result["mismatches"], [])
        self.assertTrue(all(a["verified"] for a in result["assets"]))

    def test_tc3_05_real_26_ledgers_pass_projection_and_delta_checks(self):
        from scripts import identity_records

        inputs_cfg = json.loads((ROOT / "site" / "inputs.json").read_text(encoding="utf-8"))
        dist_records = build_pages.load_distributed_records(ROOT, inputs_cfg["catalogPaths"])
        self.assertEqual(len(dist_records), 52)

        index = json.loads((ROOT / "index.json").read_text(encoding="utf-8"))
        records = {
            name: package_ledger.read_record(ROOT / "packages" / f"{name}.json")
            for name in index["extensions"]
        }
        identities = {
            name: json.loads((ROOT / "identities" / f"{name}.json").read_text(encoding="utf-8"))
            for name in index["extensions"]
        }
        published = {}
        for name in sorted(catalog_auto_delta.INTAKE_ALLOWED):
            if name in records:
                cur = package_ledger.current_release(records[name])
                central_only = identity_records.is_central_only_identity(identities[name])
                expected_repo = package_ledger.resolve_release_source(
                    records[name], cur, central_only=central_only
                ).repository
                self.assertEqual(
                    catalog_auto_delta.release_source_repository(
                        name, records[name], identity=identities[name]
                    ),
                    expected_repo,
                )
                published[name] = [{
                    "id": cur["releaseId"],
                    "tag_name": cur["releaseTag"],
                    "draft": False,
                    "prerelease": False,
                    "published_at": cur["publishedAt"],
                }]
            else:
                published[name] = []
        result = catalog_auto_delta.discover(index, records, published, [], identities=identities)
        self.assertEqual(result, {"include": []})

    def test_tc3_10_build_pages_projects_central_row_with_slash_tag_urls(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo_root = _stage_synthetic_catalog_repo(Path(tmp) / "repo")
            central_ledger, central_row = _make_central_ledger_from_real("pg_permissions")
            (repo_root / "packages" / "pg_permissions.json").write_text(
                json.dumps(central_ledger, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            out_dir = Path(tmp) / "site-out"
            manifest = build_pages.build_site(
                repo_root / "site" / "inputs.json",
                out_dir,
                effective_date="2026-11-29",
            )
            self.assertEqual(manifest["counts"]["distributedExtensions"], 52)
            ja_html = (out_dir / "ja" / "index.html").read_text(encoding="utf-8")
            en_html = (out_dir / "en" / "index.html").read_text(encoding="utf-8")
            expected_url = (
                f"https://github.com/{CENTRAL_REPO}/releases/download/"
                f"{central_row['releaseTag']}/{central_row['packages'][0]['asset']}"
            )
            self.assertIn(expected_url, ja_html)
            self.assertIn(expected_url, en_html)

    def test_tc3_11_catalog_auto_delta_collects_central_repo_and_accepts_slash_tag(self):
        index = json.loads((ROOT / "index.json").read_text(encoding="utf-8"))
        records = {
            name: package_ledger.read_record(ROOT / "packages" / f"{name}.json")
            for name in index["extensions"]
        }
        identities = {
            name: json.loads((ROOT / "identities" / f"{name}.json").read_text(encoding="utf-8"))
            for name in index["extensions"]
        }
        central_ledger, central_row = _make_central_ledger_from_real("pg_permissions")
        records["pg_permissions"] = central_ledger

        self.assertEqual(
            catalog_auto_delta.release_source_repository("pg_permissions", central_ledger),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("pg_bigm", records["pg_bigm"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("pgaudit", records["pgaudit"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("pg_track_settings", records["pg_track_settings"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("pgtap", records["pgtap"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("pg_profile", records["pg_profile"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("hypopg", records["hypopg"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("pg_wait_sampling", records["pg_wait_sampling"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("pg_failover_slots", records["pg_failover_slots"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("wal2json", records["wal2json"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("set_user", records["set_user"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("pg_show_plans", records["pg_show_plans"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("pg_qualstats", records["pg_qualstats"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("odbc_fdw", records["odbc_fdw"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("pg_squeeze", records["pg_squeeze"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
                        catalog_auto_delta.release_source_repository("pg_partman", records["pg_partman"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("pg_variables", records["pg_variables"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("pg_store_plans", records["pg_store_plans"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("pg_cron", records["pg_cron"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("plpgsql_check", records["plpgsql_check"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("pg_ivm", records["pg_ivm"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("orafce", records["orafce"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("pg_stat_monitor", records["pg_stat_monitor"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("pldebugger", records["pldebugger"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("pg_hint_plan", records["pg_hint_plan"]),
            CENTRAL_REPO,
        )
        self.assertEqual(
            catalog_auto_delta.release_source_repository("pg_repack", records["pg_repack"]),
            CENTRAL_REPO,
        )

        published = {}
        for name in sorted(catalog_auto_delta.INTAKE_ALLOWED):
            if name == "pg_permissions":
                published[name] = [
                    {
                        "id": central_row["releaseId"],
                        "tag_name": central_row["releaseTag"],
                        "draft": False,
                        "prerelease": False,
                        "published_at": central_row["publishedAt"],
                    },
                    {
                        "id": central_row["releaseId"] + 1,
                        "tag_name": "pg_permissions/v9.10-windows.1",
                        "draft": False,
                        "prerelease": False,
                        "published_at": "2026-12-03T00:00:00Z",
                    },
                    {
                        "id": central_row["releaseId"] + 2,
                        "tag_name": "pg_bigm/v9.11-windows.1",
                        "draft": False,
                        "prerelease": False,
                        "published_at": "2026-12-04T00:00:00Z",
                    },
                ]
            elif name in records:
                cur = package_ledger.current_release(records[name])
                published[name] = [{
                    "id": cur["releaseId"],
                    "tag_name": cur["releaseTag"],
                    "draft": False,
                    "prerelease": False,
                    "published_at": cur["publishedAt"],
                }]
            else:
                published[name] = []

        discovered = catalog_auto_delta.discover(index, records, published, [], identities=identities)
        self.assertEqual(
            discovered,
            {"include": [{"extension": "pg_permissions", "release_tag": "pg_permissions/v9.10-windows.1"}]},
        )

        # Verify main() polls repos/pgextwin/build/releases?per_page=100 for central extensions.
        with tempfile.TemporaryDirectory() as tmp:
            repo_root = _stage_synthetic_catalog_repo(Path(tmp) / "repo")
            (repo_root / "packages" / "pg_permissions.json").write_text(
                json.dumps(central_ledger, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            out_file = Path(tmp) / "gh_out.txt"
            polled_paths: list[str] = []

            class FakeReader:
                def __init__(self, token):
                    pass

                def get(self, relative):
                    polled_paths.append(relative)
                    if relative == "repos/pgextwin/catalog/pulls?state=open&base=main&per_page=100":
                        return []
                    if relative == f"repos/{CENTRAL_REPO}/releases?per_page=100":
                        return published["pg_permissions"] + published["pgaudit"] + published["pg_track_settings"] + published["pgtap"] + published["pg_profile"] + published["hypopg"] + published["pg_wait_sampling"] + published["pg_failover_slots"] + published["wal2json"] + published["set_user"] + published["pg_show_plans"] + published["pg_qualstats"] + published["odbc_fdw"] + published["pg_squeeze"] + published["pg_partman"] + published["pg_variables"] + published["pg_store_plans"] + published["pg_cron"] + published["plpgsql_check"] + published["pg_ivm"] + published["orafce"] + published["pg_stat_monitor"] + published["pldebugger"] + published["pg_hint_plan"] + published["pg_repack"] + published["pg_textsearch"] + published["pgmq"] + published["system_stats"] + published["h3"] + published["duckdb_fdw"] + published["powa"] + published["index_advisor"] + published["rum"] + published["http"] + published["credcheck"] + published["roaringbitmap"] + published["pg_tle"] + published["pg_incremental"] + published["vector"] + published["timeseries"] + published["pg_dbms_metadata"] + published["pgfr_record"] + published["pgfr_analyze"] + published["pg_statviz"] + published["pgfaceting"] + published["pgbouncer_fdw"] + published["pgq"] + published["sslutils"] + published["timescaledb"] + published["anon"] + published["pglogical"]
                    ext_name = relative.split("/")[2]
                    return published[ext_name]

            env = {
                "GITHUB_REPOSITORY": "pgextwin/catalog",
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_EVENT_NAME": "schedule",
                "GH_TOKEN": "read-token",
                "GITHUB_OUTPUT": str(out_file),
            }
            with patch.dict(os.environ, env, clear=False), \
                 patch.object(catalog_auto_delta, "GithubReader", FakeReader), \
                 patch("sys.argv", ["catalog_auto_delta.py", "--catalog-root", str(repo_root)]):
                rc = catalog_auto_delta.main()
            self.assertEqual(rc, 0)
            self.assertIn(f"repos/{CENTRAL_REPO}/releases?per_page=100", polled_paths)
            self.assertNotIn("repos/pgextwin/pg_permissions/releases?per_page=100", polled_paths)
            self.assertIn("pg_permissions/v9.10-windows.1", out_file.read_text(encoding="utf-8"))

    def test_tc3_17_measurement_workflow_static_contract(self):
        wf_path = ROOT / ".github" / "workflows" / "pages-live-fetch-measurement.yml"
        self.assertTrue(wf_path.is_file(), "pages-live-fetch-measurement.yml must exist")
        text = wf_path.read_text(encoding="utf-8")

        self.assertIn("name: pages-live-fetch-verification-summary", text)
        self.assertIn("workflow_dispatch:", text)
        self.assertNotRegex(text, r"(?m)^\s*(push|pull_request|schedule|issue_comment):")
        self.assertIn("runs-on: ubuntu-latest", text)
        self.assertIn("contents: read", text)
        self.assertNotRegex(text, r"\bwrite\b")
        self.assertIn("github.repository == 'pgextwin/catalog' && github.ref == 'refs/heads/main'", text)
        self.assertIn("repos/pgextwin/catalog/branches/main", text)
        self.assertIn("site/tests/pages-smoke.mjs", text)
        self.assertIn("https://pgextwin.github.io/catalog/", text)
        self.assertIn("scripts/pages_live_fetch_verification.py", text)
        self.assertIn("pages-live-fetch-verification.json", text)
        self.assertIn("pages-request-trace.json", text)
        self.assertIn("pages-filter-results.json", text)

        uses_lines = re.findall(r"uses:\s*([^\s#]+)", text)
        self.assertTrue(uses_lines)
        for ref in uses_lines:
            self.assertRegex(ref, r"^[^@]+@[0-9a-f]{40}$", f"Action must be SHA-pinned: {ref}")

    def test_nc3_10_missing_link_in_one_locale_rejected(self):
        fx = _build_matching_pages_fixture()
        target_url = fx["fixed_assets"][0]["downloadUrl"].encode("utf-8")
        fx["ja_html"] = fx["ja_html"].replace(target_url, b"https://example.invalid/removed")
        fx["manifest"]["files"]["ja/index.html"] = {
            "bytes": len(fx["ja_html"]),
            "sha256": _sha256(fx["ja_html"]),
        }
        result = pages_live_fetch_verification.verify_pages_live_fetch(**fx)
        self.assertFalse(result["verified"])
        codes = {m["code"] for m in result["mismatches"]}
        self.assertIn("C3_PAGES_LINK_SET_MISMATCH", codes)

    def test_nc3_11_locale_link_sets_differ_rejected(self):
        fx = _build_matching_pages_fixture()
        extra_link = (
            b'<a href="https://github.com/pgextwin/pg_bigm/releases/download/'
            b'v1.2-20261118-windows.1/pg_bigm-v1.2-20261118-pg20-windows-x64.zip">extra</a>'
        )
        fx["en_html"] = fx["en_html"].replace(b"</body>", extra_link + b"</body>")
        fx["manifest"]["files"]["en/index.html"] = {
            "bytes": len(fx["en_html"]),
            "sha256": _sha256(fx["en_html"]),
        }
        result = pages_live_fetch_verification.verify_pages_live_fetch(**fx)
        self.assertFalse(result["verified"])
        codes = {m["code"] for m in result["mismatches"]}
        self.assertIn("C3_PAGES_LOCALE_LINK_MISMATCH", codes)
        self.assertIn("C3_PAGES_LINK_SET_MISMATCH", codes)

    def test_nc3_12_manifest_catalog_commit_vs_deploy_run_mismatch_rejected(self):
        fx = _build_matching_pages_fixture()
        fx["deploy_run"]["head_sha"] = COMMIT_OTHER
        result = pages_live_fetch_verification.verify_pages_live_fetch(**fx)
        self.assertFalse(result["verified"])
        codes = {m["code"] for m in result["mismatches"]}
        self.assertIn("C3_PAGES_DEPLOY_COMMIT_MISMATCH", codes)

    def test_nc3_13_html_sha256_or_size_vs_manifest_mismatch_rejected(self):
        fx = _build_matching_pages_fixture()
        fx["ja_html"] = fx["ja_html"] + b"<!-- tamper -->"
        result = pages_live_fetch_verification.verify_pages_live_fetch(**fx)
        self.assertFalse(result["verified"])
        codes = {m["code"] for m in result["mismatches"]}
        self.assertIn("C3_PAGES_HTML_MANIFEST_MISMATCH", codes)

    def test_nc3_14_downloaded_zip_sha256_mismatch_rejected(self):
        fx = _build_matching_pages_fixture()
        first_id = fx["fixed_assets"][0]["assetId"]
        orig = fx["downloaded_bytes"][first_id]
        # Same length, different byte content -> SHA-256 mismatch only
        fx["downloaded_bytes"][first_id] = b"X" * len(orig)
        result = pages_live_fetch_verification.verify_pages_live_fetch(**fx)
        self.assertFalse(result["verified"])
        codes = {m["code"] for m in result["mismatches"]}
        self.assertIn("C3_DOWNLOAD_SHA256_MISMATCH", codes)

    def test_nc3_15_downloaded_zip_size_mismatch_rejected(self):
        fx = _build_matching_pages_fixture()
        first_id = fx["fixed_assets"][0]["assetId"]
        fx["api_assets"][first_id]["size"] += 1
        result = pages_live_fetch_verification.verify_pages_live_fetch(**fx)
        self.assertFalse(result["verified"])
        codes = {m["code"] for m in result["mismatches"]}
        self.assertIn("C3_DOWNLOAD_SIZE_MISMATCH", codes)

    def test_nc3_16_ledger_sha256_vs_api_digest_mismatch_rejected(self):
        fx = _build_matching_pages_fixture()
        first_id = fx["fixed_assets"][0]["assetId"]
        fx["api_assets"][first_id]["digest"] = "sha256:" + ("0" * 64)
        result = pages_live_fetch_verification.verify_pages_live_fetch(**fx)
        self.assertFalse(result["verified"])
        codes = {m["code"] for m in result["mismatches"]}
        self.assertIn("C3_API_DIGEST_MISMATCH", codes)

    def test_nc3_17_central_repo_with_non_slash_tag_fails_closed_in_pages_and_delta(self):
        bad_ledger, bad_row = _make_central_ledger_from_real(
            "pg_permissions",
            central_tag="v9.9-windows.1",
        )

        # 1. build_pages.py must fail closed (no fallback to legacy route).
        with tempfile.TemporaryDirectory() as tmp:
            repo_root = _stage_synthetic_catalog_repo(Path(tmp) / "repo")
            (repo_root / "packages" / "pg_permissions.json").write_text(
                json.dumps(bad_ledger, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            inputs_cfg = json.loads((repo_root / "site" / "inputs.json").read_text(encoding="utf-8"))
            with self.assertRaises(package_ledger.LedgerTripleError) as ctx:
                build_pages.load_distributed_records(repo_root, inputs_cfg["catalogPaths"])
            self.assertEqual(ctx.exception.code, "V06_RELEASE_TAG_MISMATCH")

        # 2. catalog_auto_delta.py must fail closed (no fallback to legacy route).
        with self.assertRaises(catalog_auto_delta.Denied):
            catalog_auto_delta.release_source_repository("pg_permissions", bad_ledger)

        index = json.loads((ROOT / "index.json").read_text(encoding="utf-8"))
        records = {
            name: package_ledger.read_record(ROOT / "packages" / f"{name}.json")
            for name in index["extensions"]
        }
        records["pg_permissions"] = bad_ledger
        published = {
            name: [{
                "id": bad_row["releaseId"] if name == "pg_permissions" else 1,
                "tag_name": bad_row["releaseTag"] if name == "pg_permissions" else "v1.0-windows.1",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-12-02T00:00:00Z",
            }]
            for name in sorted(catalog_auto_delta.INTAKE_ALLOWED)
        }
        with self.assertRaises(catalog_auto_delta.Denied):
            catalog_auto_delta.discover(index, records, published, [])


if __name__ == "__main__":
    unittest.main()
