import base64
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

from compile_feed import canonical, compile_feed, compute_approval_binding, InvalidRegistry, FEED
from pack_envelope import encode, ENVELOPE

HERE = pathlib.Path(__file__).resolve().parent
COMMIT = "a" * 40
CATALOG_ID, BUILD_ID = 101, 102
ZIP_SHA256 = "b" * 64


def route(provider, name, priority, slots, version):
    central = provider["origin"] == "central"
    evidence = [{"kind": key, "url": f"https://github.com/provider/evidence/{key}", "sha256": "c" * 64}
                for key in (("license", "provenance", "sbom") if central else
                            ("license", "upstream", "original-get"))]
    assets = []
    for pg in [None] if slots is None else slots:
        asset_name = name + ("-windows.zip" if pg is None else f"-v{version}-pg{pg}-windows-x64.zip")
        tag = f"{name}/v{version}-windows.1" if central else f"v{version}"
        repo = provider["githubRepository"]
        download_url = (f"https://github.com/{repo}/releases/download/{tag}/{asset_name}" if repo else
                        f"https://{provider['hosts'][0]}/windows/{version}/{asset_name}")
        assets.append({"pgMajor": pg, "architecture": "x64", "assetKind": "zip", "aliases": [],
                       "releaseTag": tag, "assetName": asset_name,
                       "downloadUrl": download_url, "sha256": ZIP_SHA256, "bytes": 100,
                       "zipProfile": "standard", "repositoryId": provider["githubRepositoryId"],
                       "releaseId": 13 if repo else None, "assetId": 50 + (pg or 0) if repo else None})
    data = {"providerId": provider["id"], "priority": priority, "pgMajors": slots,
            "release": {"version": version, "packagingRevision": 1, "license": "PostgreSQL",
                        "evidenceRefs": evidence, "assets": assets}}
    seal(data, provider, name)
    return data


def seal(route_doc, provider, name):
    route_doc["release"]["approval"] = {"status": "approved", "reviewedBy": "fixture-reviewer",
        "reviewedAt": "2026-12-21", "reviewDigest": compute_approval_binding(name, provider, route_doc)}


def fixture():
    build = {"id": "builder", "origin": "central", "sourceUrl": "https://github.com/pgextwin/build",
             "githubRepository": "pgextwin/build", "githubRepositoryId": BUILD_ID, "hosts": ["github.com"]}
    official = {"id": "upstream", "origin": "external", "sourceUrl": "https://repository.cybertec.at/windows/",
                "githubRepository": None, "githubRepositoryId": None, "hosts": ["repository.cybertec.at"]}
    standalone = {"id": "tools", "origin": "standalone", "sourceUrl": "https://github.com/example/tools",
                  "githubRepository": "example/tools", "githubRepositoryId": 103, "hosts": ["github.com"]}
    return {"schemaVersion": "pgextwin.registry/v1", "providers": [build, official, standalone],
            "supportedPgMajors": [15, 16, 17, 18, 19],
            "packages": [{"name": "route_example", "displayName": "Route Example", "summary": "Provider routes",
                          "category": "extensions", "routes": [
                              route(build, "route_example", 20, [15, 16, 17, 18], "2.1"),
                              route(official, "route_example", 10, [15, 16, 17, 18], "2.2"),
                              route(build, "route_example", 20, [19], "2.3")]},
                         {"name": "tool_example", "displayName": "Tool Example", "summary": "An independent tool",
                          "category": "tools",
                          "routes": [route(standalone, "tool_example", 10, None, "1.0")]}]}


def compile_sample(obj):
    return compile_feed(obj, catalog_commit=COMMIT, catalog_repository_id=CATALOG_ID, build_repository_id=BUILD_ID)


class Contracts(unittest.TestCase):
    def test_provider_rules_and_pg_specific_release(self):
        result = compile_sample(fixture())
        rows = {a["pgMajor"]: (a["origin"], a["version"]) for a in result["items"]}
        self.assertEqual(rows, {15: ("external", "2.2"), 16: ("external", "2.2"),
                                17: ("external", "2.2"), 18: ("external", "2.2"),
                                19: ("central", "2.3"), None: ("standalone", "1.0")})
        self.assertEqual(result["schemaVersion"], FEED)
        self.assertFalse(result["extensionSignatureVerified"])

    def test_content_order_deterministic(self):
        obj = fixture()
        baseline = canonical(compile_sample(obj))
        obj["providers"].reverse()
        obj["packages"].reverse()
        for pkg in obj["packages"]:
            pkg["routes"].reverse()
        self.assertEqual(canonical(compile_sample(obj)), baseline)

    def test_same_priority_rejected(self):
        obj = fixture()
        r = obj["packages"][0]["routes"][0]
        r["priority"] = 10
        seal(r, obj["providers"][0], "route_example")
        with self.assertRaisesRegex(InvalidRegistry, "ambiguous provider priority"):
            compile_sample(obj)

    def test_unapproved_primary_does_not_fall_back(self):
        obj = fixture()
        obj["packages"][0]["routes"][1]["release"]["approval"] = {
            "status": "pending", "reviewedBy": None, "reviewedAt": None, "reviewDigest": None}
        with self.assertRaisesRegex(InvalidRegistry, "preferred route is not approved"):
            compile_sample(obj)

    def test_review_binding_covers_each_asset(self):
        obj = fixture()
        obj["packages"][0]["routes"][1]["release"]["assets"][0]["sha256"] = "d" * 64
        with self.assertRaisesRegex(InvalidRegistry, "bound to different bytes"):
            compile_sample(obj)

    def test_review_binding_covers_provider_slot(self):
        obj = fixture()
        obj["providers"][1]["sourceUrl"] = "https://example.com/"
        with self.assertRaisesRegex(InvalidRegistry, "bound to different bytes"):
            compile_sample(obj)

    def test_malformed_evidence_denied_after_reseal(self):
        obj = fixture()
        r = obj["packages"][0]["routes"][2]
        r["release"]["evidenceRefs"].pop()
        seal(r, obj["providers"][0], "route_example")
        with self.assertRaisesRegex(InvalidRegistry, "required evidence"):
            compile_sample(obj)

    def test_unknown_registry_key_is_rejected(self):
        obj = fixture()
        obj["packages"][0]["unrecognizedRouteField"] = COMMIT
        with self.assertRaisesRegex(InvalidRegistry, "expected object fields"):
            compile_sample(obj)

    def test_release_github_numeric_pins_required(self):
        obj = fixture()
        r = obj["packages"][0]["routes"][2]
        r["release"]["assets"][0]["assetId"] = None
        seal(r, obj["providers"][0], "route_example")
        with self.assertRaisesRegex(InvalidRegistry, "all three IDs"):
            compile_sample(obj)

    def test_upstream_expiring_query_not_allowed(self):
        obj = fixture()
        r = obj["packages"][0]["routes"][1]
        r["release"]["assets"][0]["downloadUrl"] += "?download=1"
        seal(r, obj["providers"][1], "route_example")
        with self.assertRaisesRegex(InvalidRegistry, "fixed"):
            compile_sample(obj)

    def test_external_origin_cannot_claim_new_central_provider(self):
        obj = fixture()
        obj["providers"][0]["origin"] = "external"
        with self.assertRaisesRegex(InvalidRegistry, "not be presented as an external"):
            compile_sample(obj)

    def test_provider_host_scoped_against_approved_provider(self):
        obj = fixture()
        r = obj["packages"][0]["routes"][1]
        r["release"]["assets"][0]["downloadUrl"] = r["release"]["assets"][0]["downloadUrl"].replace(
            "repository.cybertec.at", "ftp.postgresql.org")
        seal(r, obj["providers"][1], "route_example")
        with self.assertRaisesRegex(InvalidRegistry, "not approved for this provider"):
            compile_sample(obj)

    def test_envelope_structural_binding_only(self):
        raw = canonical(compile_sample(fixture()))
        digest = hashlib.sha256(raw).hexdigest()
        statement = {"_type": "https://in-toto.io/Statement/v1",
                     "predicateType": "https://slsa.dev/provenance/v1",
                     "subject": [{"name": "catalog-latest.json", "digest": {"sha256": digest}}]}
        # Negative cryptographic fixture: structural wrapping does not attest anything.
        bundle = {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                  "verificationMaterial": {}, "dsseEnvelope": {
                      "payloadType": "application/vnd.in-toto+json", "signatures": [{"sig": "INVALID"}],
                      "payload": base64.b64encode(canonical(statement)).decode("ascii")}}
        wrapped = json.loads(encode(raw, canonical(bundle)))
        self.assertEqual(wrapped["schemaVersion"], ENVELOPE)
        self.assertEqual(base64.b64decode(wrapped["feedBytesBase64"]), raw)
        with self.assertRaisesRegex(InvalidRegistry, "exact feed bytes"):
            encode(raw + b" ", canonical(bundle))

    def test_standalone_msi_both_architectures(self):
        obj = fixture()
        r = obj["packages"][1]["routes"][0]
        base = r["release"]["assets"][0]
        variants = []
        for ix, arch in enumerate(("x64", "x86")):
            name = f"tool-{arch}.msi"
            variants.append({**base, "architecture": arch, "assetKind": "msi", "assetName": name,
                              "zipProfile": None, "bytes": 2048, "assetId": ix + 800,
                              "downloadUrl": base["downloadUrl"].rsplit("/", 1)[0] + "/" + name})
        r["release"]["assets"] = variants
        seal(r, obj["providers"][2], "tool_example")
        rows = [x for x in compile_sample(obj)["items"] if x["name"] == "tool_example"]
        self.assertEqual([(x["pgMajor"], x["architecture"], x["assetKind"], x["zipProfile"]) for x in rows],
                         [(None,"x64","msi",None), (None,"x86","msi",None)])
        variants[1]["architecture"] = "x64"
        seal(r, obj["providers"][2], "tool_example")
        with self.assertRaisesRegex(InvalidRegistry, "slot is invalid or duplicate"):
            compile_sample(obj)

    def test_msi_not_a_pg_extension(self):
        obj = fixture()
        r = obj["packages"][0]["routes"][2]
        a = r["release"]["assets"][0]
        a["assetKind"],a["zipProfile"] = "msi",None
        seal(r, obj["providers"][0], "route_example")
        with self.assertRaisesRegex(InvalidRegistry, "slot is invalid"):
            compile_sample(obj)

    def test_absolute_path_and_reserved_filename_rejected(self):
        for basename in ("C:/new/driver.msi","/new/driver.msi","../driver.msi","CON.msi"):
            obj = fixture()
            r = obj["packages"][1]["routes"][0]
            a = r["release"]["assets"][0]
            a.update({"assetKind":"msi","zipProfile":None,"bytes":2048,"assetName":basename})
            seal(r, obj["providers"][2], "tool_example")
            with self.assertRaisesRegex(InvalidRegistry, "invalid format"):
                compile_sample(obj)

    def test_msi_rejects_zip_profile_even_with_matching_name(self):
        obj = fixture()
        r = obj["packages"][1]["routes"][0]
        a = r["release"]["assets"][0]
        a.update({"assetKind":"msi","zipProfile":"standard","bytes":2048,"assetName":"driver.msi"})
        seal(r, obj["providers"][2], "tool_example")
        with self.assertRaisesRegex(InvalidRegistry, "invalid format"):
            compile_sample(obj)

    def test_signed_alias_metadata_is_exact_and_not_additional_assets(self):
        obj = fixture()
        pack = obj["packages"][0]
        pack["category"] = "spatial"
        r = pack["routes"][1]
        row = r["release"]["assets"][-1]
        row["aliases"] = [{"name": "component_b", "version": "2.3"},
                          {"name": "component_a", "version": "4.2"}]
        seal(r, obj["providers"][1], pack["name"])
        got = compile_sample(obj)
        picks = [x for x in got["items"] if x["pgMajor"] == 18]
        self.assertEqual(len(picks), 1)
        self.assertEqual(picks[0]["category"], "spatial")
        self.assertEqual(picks[0]["aliases"], list(reversed(row["aliases"])))
        self.assertTrue(all(x["category"] == "spatial" for x in got["items"] if x["name"] == pack["name"]))
        row["aliases"][0]["name"] = obj["packages"][1]["name"]
        seal(r, obj["providers"][1], pack["name"])
        with self.assertRaisesRegex(InvalidRegistry, "ambiguous canonical alias"):
            compile_sample(obj)

    def test_actual_compiler_entry_point_no_overwrites(self):
        with tempfile.TemporaryDirectory() as working:
            p = pathlib.Path(working)
            p.joinpath("registry.json").write_bytes(canonical(fixture()))
            cmd = [sys.executable, str(HERE / "compile_feed.py"), "--registry", str(p / "registry.json"),
                   "--catalog-commit", COMMIT, "--catalog-repository-id", str(CATALOG_ID),
                   "--build-repository-id", str(BUILD_ID), "--output", str(p / "candidate.json")]
            got = subprocess.run(cmd, cwd=p, capture_output=True)
            self.assertEqual(got.returncode, 0, got.stderr)
            self.assertIn(b"CANDIDATE_ONLY items=6", got.stdout)
            self.assertEqual(p.joinpath("candidate.json").read_bytes(), canonical(compile_sample(fixture())))
            denied = subprocess.run(cmd, cwd=p, capture_output=True)
            self.assertEqual(denied.returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
