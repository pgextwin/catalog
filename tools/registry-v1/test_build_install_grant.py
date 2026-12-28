"""Offline unit tests for build_install_grant / pack_grant_envelope."""
import base64
import hashlib
import io
import json
import sys
import unittest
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
    def test_install_path(self):
        self.assertTrue(g.install_path("lib/vector.dll"))
        self.assertTrue(g.install_path("share/extension/vector.control"))
        self.assertTrue(g.install_path("share/extension/vector--1.sql"))
        self.assertTrue(g.install_path("share/extension/anon/address.csv"))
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
        raw = make_zip({"lib/tool.exe": b"x"})
        asset = {"assetName": "x.zip", "bytes": len(raw),
                 "sha256": hashlib.sha256(raw).hexdigest()}
        with self.assertRaises(Exception):
            g.placement_files(raw, asset)
        with self.assertRaises(Exception):
            g.placement_files(raw, {**asset, "sha256": "0" * 64})

    def test_statsinfo_exact_monitoring_set(self):
        members = {path: path.encode() for path in g.STATSINFO_PATHS}
        def placement(rows, name):
            raw = make_zip(rows)
            return g.placement_files(raw, {"assetName": "fixture.zip", "name": name,
                "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
        actual = placement({**members, "README.md": b"fixture"}, g.STATSINFO_NAME)
        self.assertEqual({f["path"]: f["sha256"] for f in actual},
                         {p: hashlib.sha256(b).hexdigest() for p,b in members.items()})
        for path in members:
            with self.subTest(path=path):
                self.assertFalse(g.install_path(path, "vector"))
                with self.assertRaises(Exception):
                    placement({path: members[path], "lib/vector.dll": b"dll"}, "vector")
                with self.assertRaises(Exception):
                    placement({p: b for p,b in members.items() if p != path}, g.STATSINFO_NAME)
        for extra in ("bin/extra.exe", "share/contrib/extra.sql", "lib/extra.dll", "share/extension/x.control"):
            with self.subTest(extra=extra), self.assertRaises(Exception):
                placement({**members, extra: b"fixture"}, g.STATSINFO_NAME)
        for extra in ("bin/PG_STATSINFO.EXE", "share/contrib/PG_STATSINFO.SQL", "lib/PG_STATSINFO.DLL"):
            self.assertFalse(g.install_path(extra, "vector"))
            self.assertFalse(g.install_path(extra, g.STATSINFO_NAME))

    def test_observed_pin(self):
        with self.assertRaises(Exception):
            g.observed_records(b"{}")
        raw = (Path(__file__).resolve().parent / "production-evidence-46.json").read_bytes()
        self.assertEqual(len(g.observed_records(raw)), 46)

    def test_pack_envelope_subject_binding(self):
        grant = {"schemaVersion": "pgextwin.install-grant/v1",
                 "catalogCommit": "a" * 40, "catalogDigest": "b" * 64,
                 "entries": [{}] * 296}
        raw = (json.dumps(grant, sort_keys=True, separators=(",", ":")) + "\n").encode()
        statement = {"_type": "https://in-toto.io/Statement/v1",
                     "predicateType": "https://slsa.dev/provenance/v1",
                     "subject": [{"name": "install-grant.json",
                                  "digest": {"sha256": hashlib.sha256(raw).hexdigest()}}]}
        bundle = {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                  "verificationMaterial": {},
                  "dsseEnvelope": {
                      "payloadType": "application/vnd.in-toto+json",
                      "payload": base64.b64encode(json.dumps(statement).encode()).decode(),
                      "signatures": [{"sig": "x"}]}}
        out = json.loads(p.encode(raw, json.dumps(bundle).encode()))
        self.assertEqual(out["schemaVersion"], "pgextwin.install-grant-envelope/v1")
        self.assertEqual(base64.b64decode(out["grantBytesBase64"]), raw)
        bundle["dsseEnvelope"]["payload"] = base64.b64encode(
            json.dumps({**statement, "subject": []}).encode()).decode()
        with self.assertRaises(Exception):
            p.encode(raw, json.dumps(bundle).encode())


if __name__ == "__main__":
    unittest.main(verbosity=2)
