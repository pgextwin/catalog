import copy
import hashlib
import json
import urllib.parse
import importlib.util
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import package_ledger

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "scripts" / "validate_catalog.py"

spec = importlib.util.spec_from_file_location("validate_catalog", MODULE_PATH)
validate_catalog = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = validate_catalog
spec.loader.exec_module(validate_catalog)


def projected_record(name: str) -> dict:
    return package_ledger.website_record(
        package_ledger.read_record(ROOT / "packages" / f"{name}.json")
    )


class CatalogV2ValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = validate_catalog.load_json(
            ROOT / "schema" / "extension.schema.json"
        )
        cls.valid = projected_record("pg_cron")

    def errors_for(self, record):
        errors = validate_catalog.schema_errors(
            self.schema, record, "fixture"
        )
        errors.extend(
            validate_catalog.validate_record_semantics(record["name"], record)
        )
        return errors

    def assert_has_error(self, record, needle):
        errors = self.errors_for(record)
        self.assertTrue(
            any(needle in error for error in errors),
            f"expected error containing {needle!r}; got:\n" + "\n".join(errors),
        )


    def test_public_release_gateway_fallback_gets_anonymous_real_bytes(self):
        # All requests in this test are mocked; the PR's --verify-remote job
        # supplies the separate genuine networked byte-read acceptance.
        repository, tag = "pgextwin/hypopg", "v1.4.1-windows.1"
        data = b"1" * 64 + b"  example.zip\n"
        asset = {
            "name": "SHA256SUMS.txt",
            "id": 123456,
            "size": len(data),
            "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
            "browser_download_url":
                f"https://github.com/{repository}/releases/download/{tag}/SHA256SUMS.txt",
        }
        api_url = f"https://api.github.com/repos/{repository}/releases/assets/123456"
        calls = []

        def get(url, *, token=None, accept="application/vnd.github+json"):
            calls.append((url, token, accept))
            if url == asset["browser_download_url"]:
                raise RuntimeError("remote request failed after 3 attempts: HTTP Error 504: Gateway Time-out")
            self.assertEqual(url, api_url)
            return data, {"Content-Type": "application/octet-stream"}

        with patch.object(validate_catalog, "http_get", side_effect=get):
            parsed = validate_catalog.read_public_release_checksums(repository, tag, asset)
        self.assertEqual(parsed, {"example.zip": "1" * 64})
        self.assertEqual(calls, [
            (asset["browser_download_url"], None, "text/plain"),
            (api_url, None, "application/octet-stream"),
        ])

    def test_public_release_fallback_rejects_rest_json_even_if_metadata_hash_matches(self):
        repo, tag = "pgextwin/hypopg", "v1.4.1-windows.1"
        data = b'{"name":"SHA256SUMS.txt"}'
        asset = {
            "name": "SHA256SUMS.txt", "id": 123456, "size": len(data),
            "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
            "browser_download_url": f"https://github.com/{repo}/releases/download/{tag}/SHA256SUMS.txt",
        }
        with patch.object(validate_catalog, "http_get", side_effect=[
            RuntimeError("HTTP Error 504: Gateway Time-out"),
            (data, {"Content-Type": "application/json"}),
        ]) as mock_get:
            with self.assertRaisesRegex(ValueError, "JSON metadata"):
                validate_catalog.read_public_release_checksums(repo, tag, asset)
        self.assertEqual(mock_get.call_count, 2)

    def test_public_release_fallback_never_hides_404(self):
        repo, tag = "pgextwin/hypopg", "v1.4.1-windows.1"
        asset = {
            "name": "SHA256SUMS.txt", "id": 123456, "size": 77,
            "digest": None,
            "browser_download_url": f"https://github.com/{repo}/releases/download/{tag}/SHA256SUMS.txt",
        }
        with patch.object(validate_catalog, "http_get", side_effect=RuntimeError("HTTP Error 404: Not Found")) as mock_get:
            with self.assertRaisesRegex(RuntimeError, "HTTP Error 404"):
                validate_catalog.read_public_release_checksums(repo, tag, asset)
        mock_get.assert_called_once()

    def test_public_release_fallback_rejects_corrupt_primary_without_alternate(self):
        repo, tag = "pgextwin/hypopg", "v1.4.1-windows.1"
        data = b"1" * 64 + b"  example.zip\n"
        asset = {
            "name": "SHA256SUMS.txt", "id": 123456, "size": len(data),
            "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
            "browser_download_url": f"https://github.com/{repo}/releases/download/{tag}/SHA256SUMS.txt",
        }
        with patch.object(validate_catalog, "http_get", return_value=(b"2" * len(data), {})) as mock_get:
            with self.assertRaisesRegex(ValueError, "SHA256 differs"):
                validate_catalog.read_public_release_checksums(repo, tag, asset)
        mock_get.assert_called_once()

    def test_public_release_fallback_rejects_wrong_byte_length(self):
        repo, tag = "pgextwin/hypopg", "v1.4.1-windows.1"
        asset = {
            "name": "SHA256SUMS.txt", "id": 123456, "size": 99,
            "digest": None,
            "browser_download_url": f"https://github.com/{repo}/releases/download/{tag}/SHA256SUMS.txt",
        }
        with patch.object(validate_catalog, "http_get", side_effect=[
            RuntimeError("HTTP Error 503: Service Unavailable"),
            (b"short", {"Content-Type": "application/octet-stream"}),
        ]):
            with self.assertRaisesRegex(ValueError, "byte length differs"):
                validate_catalog.read_public_release_checksums(repo, tag, asset)

    def test_remote_check_uses_stored_authorized_tag_not_unverified_newest_tag(self):
        """Keep a verified older Catalog entry while a newer Publisher run is DENIED."""
        record = projected_record("hypopg")
        latest = record["latest"]
        tagged_url = (
            "https://api.github.com/repos/pgextwin/build/releases/tags/"
            + urllib.parse.quote(latest["releaseTag"], safe="")
        )
        ledger = json.loads(
            (Path(__file__).resolve().parents[1] / "packages" / "hypopg.json").read_text("utf-8")
        )
        central_rel = next(
            rel for rel in ledger["releases"] if rel["releaseTag"] == latest["releaseTag"]
        )
        packaging_commit = (
            central_rel["packages"][0]["license"]["evidenceUrls"][0]
            .split("/blob/")[1]
            .split("/")[0]
        )
        provenance_marker = "PGEXTWIN_CENTRAL_SIGNED_PROVENANCE_V1 " + json.dumps({
            "extension": "hypopg",
            "k3AdmissionVerified": True,
            "od01Tag": latest["releaseTag"],
            "protectedMainSha": packaging_commit,
            "zipSha256": [pkg["sha256"] for pkg in central_rel["packages"]],
        })
        response = {
            "tag_name": latest["releaseTag"],
            "target_commitish": packaging_commit,
            "body": provenance_marker,
            "draft": False,
            "prerelease": False,
            "published_at": latest["publishedAt"],
            "html_url": latest["releaseUrl"],
            "assets": [],
        }
        with patch.object(
            validate_catalog, "http_get",
            return_value=(json.dumps(response).encode("utf-8"), {}),
        ) as get:
            errors = validate_catalog.verify_release(record, "synthetic-read-token")
        get.assert_called_once_with(tagged_url, token="synthetic-read-token")
        # The deliberately incomplete fixture is still REJECTED on checksums.
        # This demonstrates pinned-tag lookup only; it is NOT publication proof.
        self.assertEqual(
            errors,
            ["release is missing checksums asset 'SHA256SUMS.txt'"],
        )

    def test_remote_tagged_release_rejects_identity_and_publication_attacks(self):
        record = projected_record("hypopg")
        tag = record["latest"]["releaseTag"]
        good = {
            "tag_name": tag,
            "draft": False,
            "prerelease": False,
            "published_at": record["latest"]["publishedAt"],
            "html_url": record["latest"]["releaseUrl"],
            "assets": [],
        }
        for mutate in (
            lambda r: r.update(tag_name=tag + "-forged"),
            lambda r: r.update(draft=True),
            lambda r: r.update(prerelease=True),
        ):
            with self.subTest(mutate=mutate):
                response = copy.deepcopy(good)
                mutate(response)
                with patch.object(
                    validate_catalog, "http_get",
                    return_value=(json.dumps(response).encode("utf-8"), {}),
                ):
                    errors = validate_catalog.verify_release(record, None)
                self.assertTrue(errors)
                self.assertNotIn("release is missing checksums asset", errors[0])
        unsafe = copy.deepcopy(record)
        unsafe["latest"]["releaseTag"] = "../latest"
        with patch.object(validate_catalog, "http_get") as get:
            self.assertEqual(
                validate_catalog.verify_release(unsafe, None),
                ["unsafe Catalog-pinned Release tag"],
            )
        get.assert_not_called()

    def test_step18_plpgsql_check_release_metadata(self):
        record = projected_record("plpgsql_check")
        self.assertEqual([], self.errors_for(record))
        self.assertTrue({"15", "16", "17", "18"}.issubset({major for major, metadata in record["postgresql"].items() if metadata["available"]}))
        if "14" in record["postgresql"]:
            self.assertNotEqual("v2.10.13-windows.1", record["latest"]["releaseTag"])
        if "19" in record["postgresql"]:
            self.assertTrue(record["postgresql"]["19"]["available"])
        self.assertEqual("optional", record["runtime"]["requirements"]["preload"])
        self.assertEqual("required", record["runtime"]["requirements"]["extensionCreation"])
        self.assertFalse(record["runtime"]["requirements"]["backgroundWorker"])
        self.assertEqual("not-covered", record["capabilities"]["coverage"]["upgrade"])
        self.assertEqual(["detect-invalid-record-field"], [s["id"] for s in record["capabilities"]["functionalScenarios"]])
        self.assertEqual(40, len(record["capabilitiesSource"]["commit"]))
        self.assertTrue(all(metadata["evidence"]["buildProvenanceAttestation"]["available"] and metadata["evidence"]["sbomAttestation"]["available"] for metadata in record["postgresql"].values() if metadata["available"]))


    def test_pg_partman_release_describes_optional_bundled_bgw(self):
        record = projected_record("pg_partman")
        self.assertEqual([], self.errors_for(record))
        self.assertIn("BGW DLL included", record["description"])
        self.assertNotIn("BGW excluded", record["description"])
        self.assertTrue(record["runtime"]["requirements"]["backgroundWorker"])
        self.assertEqual("optional", record["runtime"]["requirements"]["preload"])
        self.assertEqual("covered", record["capabilities"]["coverage"]["backgroundWorker"])

    def test_valid_v2_record(self):
        self.assertEqual([], self.errors_for(copy.deepcopy(self.valid)))

    def test_available_missing_sha256(self):
        record = copy.deepcopy(self.valid)
        del record["postgresql"]["18"]["sha256"]
        self.assert_has_error(record, "sha256")

    def test_download_url_mismatch(self):
        record = copy.deepcopy(self.valid)
        record["postgresql"]["18"]["downloadUrl"] = (
            "https://github.com/pgextwin/pg_cron/releases/download/"
            "wrong-tag/pg_cron-v1.6.8-pg18-windows-x64.zip"
        )
        self.assert_has_error(record, "downloadUrl must be")

    def test_invalid_sha256(self):
        record = copy.deepcopy(self.valid)
        record["postgresql"]["18"]["sha256"] = "not-a-sha"
        self.assert_has_error(record, "sha256")

    def test_invalid_capability_source_commit(self):
        record = copy.deepcopy(self.valid)
        record["capabilitiesSource"]["commit"] = "main"
        self.assert_has_error(record, "commit")

    def test_evidence_available_missing_asset(self):
        record = copy.deepcopy(self.valid)
        record["postgresql"]["18"]["evidence"]["sbom"] = {
            "available": True,
            "downloadUrl": (
                "https://github.com/pgextwin/pg_cron/releases/download/"
                "v1.6.8-windows.1/pg_cron-v1.6.8-pg18-windows-x64.spdx.json"
            ),
            "sha256": "0" * 64,
        }
        self.assert_has_error(record, "asset")

    def test_duplicate_functional_scenario(self):
        record = copy.deepcopy(self.valid)
        record["capabilities"]["functionalScenarios"].append(
            copy.deepcopy(record["capabilities"]["functionalScenarios"][0])
        )
        self.assert_has_error(record, "duplicate functional scenario")

    def test_forbidden_lifecycle_field(self):
        record = copy.deepcopy(self.valid)
        record["postgresql"]["18"]["eol"] = "2027-11-11"
        self.assert_has_error(record, "eol")

    def test_client_path_and_coverage_consistency(self):
        record = copy.deepcopy(self.valid)
        record["runtime"]["requirements"]["clientExecutable"] = {
            "required": True,
            "packagePaths": [],
        }
        record["capabilities"]["coverage"]["clientExecutable"] = "covered"
        self.assert_has_error(record, "client executable")

    def test_unavailable_evidence_cannot_have_artifact_fields(self):
        record = copy.deepcopy(self.valid)
        record["postgresql"]["18"]["evidence"]["vulnerabilityReport"] = {
            "available": False,
            "asset": "fictional.vulnerabilities.json",
        }
        self.assert_has_error(record, "unavailable evidence")


class CatalogIdentitiesConsistencyTests(unittest.TestCase):
    def _copy_catalog(self, dest: Path) -> Path:
        for directory in ("packages", "identities", "schema"):
            shutil.copytree(ROOT / directory, dest / directory)
        shutil.copy2(ROOT / "index.json", dest / "index.json")
        return dest

    def _mutate_json(self, path: Path, mutator) -> None:
        data = json.loads(path.read_text(encoding="utf-8"))
        mutator(data)
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    def test_full_catalog_validation_with_identities_passes(self):
        self.assertEqual([], validate_catalog.validate_identities(ROOT))
        errors, count = validate_catalog.validate_catalog(verify_remote=False)
        self.assertEqual([], errors)
        self.assertEqual(52, count)

    def test_fails_when_differing_description_override_is_dropped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_catalog(Path(tmp))
            self._mutate_json(
                root / "identities" / "pg_hint_plan.json",
                lambda doc: doc["research"].pop("descriptionOverride"),
            )
            errors = validate_catalog.validate_identities(root)
            self.assertTrue(any("descriptionOverride" in err for err in errors), errors)

    def test_fails_when_description_or_override_is_altered(self):
        cases = (
            ("pg_hint_plan.json", lambda doc: doc.update(description="Altered summary"), "description", True),
            (
                "pg_hint_plan.json",
                lambda doc: doc["research"].update(descriptionOverride=doc["description"]),
                "descriptionOverride",
                False,
            ),
            ("hypopg.json", lambda doc: doc.update(description="Altered hypopg summary"), "description", True),
        )
        for filename, mutate, needle, via_catalog in cases:
            with self.subTest(filename=filename, needle=needle), tempfile.TemporaryDirectory() as tmp:
                root = self._copy_catalog(Path(tmp))
                self._mutate_json(root / "identities" / filename, mutate)
                if via_catalog:
                    errors, _ = validate_catalog.validate_catalog(verify_remote=False, root=root)
                else:
                    errors = validate_catalog.validate_identities(root)
                self.assertTrue(any(needle in err for err in errors), errors)

    def test_fails_when_research_only_or_landscape_field_is_dropped_or_altered(self):
        from scripts import validate_landscape

        cases = (
            ("postgis.json", lambda doc: doc["research"].pop("notPlannedReason"), "not-planned reason"),
            ("pgroonga.json", lambda doc: doc["research"].pop("candidateRationale"), "candidate rationale"),
            ("hypopg.json", lambda doc: doc["research"].update(status="implemented"), "status"),
            ("oracle_fdw.json", lambda doc: doc["research"].update(externalSourceRegistry="../bad"), "externalSourceRegistry"),
            (
                "pgroonga.json",
                lambda doc: doc["research"].update(windowsBinarySources="bad"),
                "windowsBinarySources",
            ),
        )
        for filename, mutate, needle in cases:
            with self.subTest(filename=filename, needle=needle), tempfile.TemporaryDirectory() as tmp:
                root = self._copy_catalog(Path(tmp))
                self._mutate_json(root / "identities" / filename, mutate)
                errors = validate_catalog.validate_identities(root) + validate_landscape.validate_landscape(root)
                self.assertTrue(any(needle in err for err in errors), errors)

    def test_fails_if_research_only_is_promoted_to_distribution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_catalog(Path(tmp))
            self._mutate_json(
                root / "identities" / "postgis.json",
                lambda doc: doc.update(
                    intake={
                        "class": "distributed",
                        "distributionAllowed": True,
                        "registrationSource": "first-release-registry",
                        "expectedUpstreamRepository": "postgis/postgis",
                        "sealedUpstream": False,
                    },
                    distribution={
                        "repository": "pgextwin/postgis",
                        "license": "GPL-2.0-or-later",
                        "ledgerPath": "packages/postgis.json",
                    },
                ),
            )
            errors = validate_catalog.validate_identities(root)
            self.assertTrue(errors)

        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_catalog(Path(tmp))
            self._mutate_json(
                root / "index.json",
                lambda doc: doc["extensions"].append("pgroonga"),
            )
            errors = validate_catalog.validate_identities(root)
            self.assertTrue(any("extensions" in err for err in errors), errors)

    def test_fails_when_sealed_upstream_or_intake_invariant_is_mutated(self):
        cases = (
            ("pgtap.json", lambda doc: doc["intake"].update(sealedUpstream=False)),
            ("pgtap.json", lambda doc: doc["intake"].update(expectedUpstreamRepository="evil/pgtap")),
            ("pg_hint_plan.json", lambda doc: doc["intake"].update(registrationSource="first-release-registry")),
        )
        for filename, mutate in cases:
            with self.subTest(filename=filename), tempfile.TemporaryDirectory() as tmp:
                root = self._copy_catalog(Path(tmp))
                self._mutate_json(root / "identities" / filename, mutate)
                errors = validate_catalog.validate_identities(root)
                self.assertTrue(any("intake" in err for err in errors), errors)

    def test_fails_when_distributed_identity_field_differs_from_extension(self):
        cases = (
            ("hypopg.json", lambda doc: doc["distribution"].update(license="MIT"), "license"),
            ("hypopg.json", lambda doc: doc.update(displayName="hypopg"), "displayName"),
            ("hypopg.json", lambda doc: doc.update(upstreamRepository="evil/hypopg"), "upstreamRepository"),
        )
        for filename, mutate, needle in cases:
            with self.subTest(filename=filename, needle=needle), tempfile.TemporaryDirectory() as tmp:
                root = self._copy_catalog(Path(tmp))
                self._mutate_json(root / "identities" / filename, mutate)
                errors, _ = validate_catalog.validate_catalog(verify_remote=False, root=root)
                self.assertTrue(any(needle in err for err in errors), errors)

    def test_fails_on_missing_extra_stale_index_or_unmapped_extension_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_catalog(Path(tmp))
            (root / "identities" / "http.json").unlink()
            errors = validate_catalog.validate_identities(root)
            self.assertTrue(any("missing file" in err for err in errors), errors)

        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_catalog(Path(tmp))
            (root / "identities" / "rogue.json").write_text("{}", encoding="utf-8")
            errors = validate_catalog.validate_identities(root)
            self.assertTrue(any("unexpected file" in err for err in errors), errors)

        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_catalog(Path(tmp))
            self._mutate_json(
                root / "index.json",
                lambda doc: doc.update(identities=doc["identities"][:-1]),
            )
            errors = validate_catalog.validate_identities(root)
            self.assertTrue(any("index.json" in err for err in errors), errors)

        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_catalog(Path(tmp))
            self._mutate_json(
                root / "identities" / "hypopg.json",
                lambda doc: doc.update(unmappedField="unexpected"),
            )
            errors = validate_catalog.validate_identities(root)
            self.assertTrue(
                any("unmappedField" in err or "Additional properties" in err for err in errors),
                errors,
            )


class CatalogIdentitiesReaderTests(unittest.TestCase):
    def _copy_identities_only_catalog(self, dest: Path) -> Path:
        for directory in ("packages", "identities", "schema"):
            shutil.copytree(ROOT / directory, dest / directory)
        shutil.copy2(ROOT / "index.json", dest / "index.json")
        return dest

    def _mutate_json(self, path: Path, mutator) -> None:
        data = json.loads(path.read_text(encoding="utf-8"))
        mutator(data)
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    def test_validate_catalog_passes_without_legacy_extensions_or_landscape_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_identities_only_catalog(Path(tmp))
            errors, count = validate_catalog.validate_catalog(
                verify_remote=False,
                root=root,
            )
            self.assertEqual([], errors)
            self.assertEqual(52, count)

    def test_fails_when_identity_distribution_cross_check_differs_from_ledger(self):
        cases = (
            ("hypopg.json", lambda doc: doc["distribution"].update(license="MIT"), "distribution.license"),
            ("hypopg.json", lambda doc: doc["distribution"].update(repository="pgextwin/other"), "distribution.repository"),
            ("hypopg.json", lambda doc: doc["distribution"].update(ledgerPath="packages/other.json"), "distribution.ledgerPath"),
            ("hypopg.json", lambda doc: doc.update(description="Altered description"), "description"),
            ("hypopg.json", lambda doc: doc.update(displayName="hypopg"), "displayName"),
            ("hypopg.json", lambda doc: doc.update(upstreamRepository="evil/hypopg"), "upstreamRepository"),
        )
        for filename, mutate, needle in cases:
            with self.subTest(filename=filename, needle=needle), tempfile.TemporaryDirectory() as tmp:
                root = self._copy_identities_only_catalog(Path(tmp))
                self._mutate_json(root / "identities" / filename, mutate)
                errors, _ = validate_catalog.validate_catalog(
                    verify_remote=False,
                    root=root,
                )
                self.assertTrue(any(needle in err for err in errors), errors)

    def test_fails_on_missing_identity_orphan_distributed_or_research_only_in_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_identities_only_catalog(Path(tmp))
            (root / "identities" / "hypopg.json").unlink()
            errors, _ = validate_catalog.validate_catalog(
                verify_remote=False, root=root
            )
            self.assertTrue(any("missing identity file" in err for err in errors), errors)

        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_identities_only_catalog(Path(tmp))
            self._mutate_json(root / "index.json", lambda doc: doc["extensions"].remove("hypopg"))
            (root / "packages" / "hypopg.json").unlink()
            errors, _ = validate_catalog.validate_catalog(
                verify_remote=False, root=root
            )
            self.assertTrue(any("not listed in index.json" in err for err in errors), errors)

        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_identities_only_catalog(Path(tmp))
            shutil.copy2(root / "packages" / "hypopg.json", root / "packages" / "pgroonga.json")
            self._mutate_json(
                root / "index.json",
                lambda doc: doc.update(extensions=sorted([*doc["extensions"], "pgroonga"])),
            )
            errors, _ = validate_catalog.validate_catalog(
                verify_remote=False, root=root
            )
            self.assertTrue(any("intake.class" in err or "distributed" in err for err in errors), errors)


if __name__ == "__main__":
    unittest.main()
