"""Offline unit tests for build_install_grant / pack_grant_envelope."""
import base64
import hashlib
import io
import json
import sys
import unittest
from unittest.mock import patch
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_install_grant as g
import pack_grant_envelope as p


def make_zip(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
    return buf.getvalue()


class GrantTests(unittest.TestCase):
    def test_current_rosters(self):
        root = Path(__file__).resolve().parent
        registry = g.parse_json((root / "../../registry/current.json").read_bytes())
        commit = "a" * 40
        feed = g.compile_feed(registry, catalog_commit=commit, catalog_repository_id=g.CATALOG_ID,
                              build_repository_id=g.BUILD_ID)
        self.assertEqual(g.Counter(r["origin"] for r in feed["items"]),
                         {"central": 343, "external": 23, "standalone": 3})
        plans = sorted((r for r in feed["items"] if r["name"] == "pg_show_plans"), key=lambda r: r["pgMajor"])
        self.assertEqual([(r["pgMajor"], r["providerId"]) for r in plans],
                         [(pg, "cybertec") for pg in range(15, 19)] + [(19, "pgextwin-build")])
        for row in plans[:4]:
            self.assertNotIn("provenance", {e["kind"] for e in row["evidenceRefs"]})
            for key in ("downloadUrl", "sha256"):
                with self.assertRaises(ValueError):
                    g.external_pin({**row, key: "wrong"})

        # Exercise the real registry and observed receipts without fetching ZIPs or certificates.
        def proof(row, url):
            return next(e["sha256"] for e in row["evidenceRefs"] if e["url"] == url)

        real_sha = g.sha
        with patch.object(g, "sha", side_effect=lambda b: b if isinstance(b, str) else real_sha(b)), \
             patch.object(g, "provenance_kind", return_value="current-slsa"), \
             patch.object(g, "placement_files", return_value=[]):
            v1, v2 = g.build_grants(registry, (root / "production-evidence-46.json").read_bytes(),
                                    commit, 1, "2026-12-30T00:00:00Z", "2027-01-01T00:00:00Z",
                                    lambda row: b"", proof)
        for grant, version, count, fields, slsa in ((v1, 1, 343, 14, 297), (v2, 2, 351, 18, 301)):
            self.assertEqual(grant["schemaVersion"], f"pgextwin.install-grant/v{version}")
            self.assertEqual(grant["catalogDigest"], real_sha(g.canonical(feed)))
            self.assertEqual(len(grant["entries"]), count)
            self.assertTrue(all(len(e) == fields for e in grant["entries"]))
            kinds = g.Counter(e["provenance"]["kind"] for e in grant["entries"])
            self.assertEqual((kinds["current-slsa"], kinds["observed-production"],
                              kinds["external-original-pin"]), (slsa, 46, 4 if version == 2 else 0))
        self.assertEqual({e["pgMajor"] for e in v1["entries"] if e["name"] == "pg_show_plans"}, {19})
        self.assertEqual(len({g.slot_key(e) for e in v2["entries"]}), 351)
        routes = next(p["routes"] for p in registry["packages"] if p["name"] == "pg_show_plans")
        routes.append(routes[0])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            list(g.install_rows(registry))

    def test_install_path(self):
        self.assertTrue(g.install_path("lib/vector.dll"))
        self.assertTrue(g.install_path("share/extension/vector.control"))
        self.assertTrue(g.install_path("share/extension/vector--1.sql"))
        self.assertTrue(g.install_path("share/extension/anon/address.csv"))
        self.assertTrue(g.install_path("share/tsearch_data/jieba.dict.utf8"))
        self.assertTrue(g.install_path("share/contrib/pg_statsrepo.sql"))
        for bad in ("bin/tool.exe", "lib/vector.txt", "share/extension/x.ps1",
                    "share/extension/a/b.sql", "../lib/x.dll", "lib/aux.dll"):
            self.assertFalse(g.install_path(bad), bad)

    def test_placement_files(self):
        raw = make_zip({
            "lib/wal2json.dll": b"dll",
            "share/extension/anon/address.csv": b"a,b",
            "share/extension/empty--1.sql": b"",
            "PACKAGE-INFO.json": b"{}",
            "README.md": b"hi",
            "share/doc/pg_show_plans/readme.txt": b"doc",
        })
        asset = {"assetName": "x.zip", "bytes": len(raw),
                 "sha256": hashlib.sha256(raw).hexdigest()}
        files = g.placement_files(raw, asset)
        self.assertEqual([f["path"] for f in files], [
            "lib/wal2json.dll",
            "share/extension/anon/address.csv",
            "share/extension/empty--1.sql",
        ])

    def test_placement_rejects_unapproved_and_mismatch(self):
        for member in ("lib/tool.exe", "share/tool.exe", "share/documents/tool.exe"):
            raw = make_zip({member: b"x", "lib/test.dll": b"dll"})
            with self.assertRaisesRegex(ValueError, "unapproved file"):
                g.placement_files(raw, {"assetName": "x.zip", "bytes": len(raw), "sha256": g.sha(raw)})
        raw = make_zip({"lib/test.dll": b"dll"})
        asset = {"assetName": "x.zip", "bytes": len(raw),
                 "sha256": hashlib.sha256(raw).hexdigest()}
        with self.assertRaises(Exception):
            g.placement_files(raw, {**asset, "sha256": "0" * 64})

    def test_observed_pin(self):
        with self.assertRaises(Exception):
            g.observed_records(b"{}")
        raw = (Path(__file__).resolve().parent / "production-evidence-46.json").read_bytes()
        self.assertEqual(len(g.observed_records(raw)), 46)

    def test_provenance_kind(self):
        def bundle(der):
            return json.dumps({"verificationMaterial": {"certificate": {
                "rawBytes": base64.b64encode(der).decode()}}}).encode()
        tag = "odbc_fdw/v0.5.2.3-windows.2"
        legacy = bundle(
            b"https://github.com/pgextwin/build/.github/workflows/"
            b"central-extension-attested.yml@abc "
            b"repo:pgextwin@1/build@1405931353:ref:refs/heads/main")
        self.assertEqual(g.provenance_kind(legacy, tag), "legacy-slsa")
        current = bundle(
            b"https://github.com/pgextwin/build/.github/workflows/"
            b"build-extension.yml@refs/tags/" + tag.encode() +
            b" repo:pgextwin@1/build@1512723678:ref:refs/tags/" + tag.encode())
        self.assertEqual(g.provenance_kind(current, tag), "current-slsa")
        # Wrong tag, branch ref, and empty certificate all fail closed.
        with self.assertRaises(Exception):
            g.provenance_kind(current, "odbc_fdw/v0.5.2.3-windows.3")
        with self.assertRaises(Exception):
            g.provenance_kind(bundle(b"build-extension.yml@refs/heads/main"), tag)
        with self.assertRaises(Exception):
            g.provenance_kind(b"{}", tag)

    def test_pack_envelope_subject_binding(self):
        self.check_envelope("v1", 343, "install-grant.json")
        self.check_envelope("v2", 351, "install-grant-v2.json")

    def check_envelope(self, version, count, subject):
        grant = {"schemaVersion": "pgextwin.install-grant/" + version,
                 "catalogCommit": "a" * 40, "catalogDigest": "b" * 64,
                 "entries": [{}] * count}
        raw = (json.dumps(grant, sort_keys=True, separators=(",", ":")) + "\n").encode()
        statement = {"_type": "https://in-toto.io/Statement/v1",
                     "predicateType": "https://slsa.dev/provenance/v1",
                     "subject": [{"name": subject,
                                  "digest": {"sha256": hashlib.sha256(raw).hexdigest()}}]}
        bundle = {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                  "verificationMaterial": {},
                  "dsseEnvelope": {
                      "payloadType": "application/vnd.in-toto+json",
                      "payload": base64.b64encode(json.dumps(statement).encode()).decode(),
                      "signatures": [{"sig": "x"}]}}
        out = json.loads(p.encode(raw, json.dumps(bundle).encode()))
        self.assertEqual(out["schemaVersion"], "pgextwin.install-grant-envelope/" + version)
        self.assertEqual(base64.b64decode(out["grantBytesBase64"]), raw)
        bundle["dsseEnvelope"]["payload"] = base64.b64encode(
            json.dumps({**statement, "subject": []}).encode()).decode()
        with self.assertRaises(Exception):
            p.encode(raw, json.dumps(bundle).encode())


if __name__ == "__main__":
    unittest.main(verbosity=2)
