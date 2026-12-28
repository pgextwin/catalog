"""Offline full-roster integration. TEST ONLY; never persists a real registry/feed.

The production compiler produces unsigned bytes. Only the pre-existing ephemeral
raw-key fixture verifier sees a test signature; this is not Sigstore or release
approval. No production verification or signing behavior is modified.
"""
import base64
import copy
import hashlib
import io
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/cli-fixture/signed-feed-connection"))
from test_signed_feed_connection import signature, connector
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from compile_feed import canonical, compile_feed, InvalidRegistry
from materialize_current_registry import materialize_current
from test_inventory_consistency import DATA, strict_json, verify_baseline, InventoryError

# Deliberately synthetic namespace; never the actual repository/asset IDs.
REVIEW = dict(build_repository_id=9000000000000000001,
              catalog_repository_id=9000000000000000002,
              catalog_commit="f"*40, reviewed_by="FIXTURE-ONLY-NOT-APPROVAL",
              reviewed_at="2026-01-01")
COMPILE = {k: REVIEW[k] for k in ("build_repository_id", "catalog_repository_id", "catalog_commit")}

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def make_fixture(baseline):
    packages, files = [], {}
    count = 0
    for i, manifest in enumerate(sorted(baseline["buildManifests"], key=lambda m: m["name"])):
        name = manifest["name"]
        tag = f"{name}/v0.0.0-windows.1"
        assets = []
        for pg in sorted(manifest["pgMajors"]):
            n = f"{name}-FIXTURE-ONLY-pg{pg}-windows-x64.zip"
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, "w") as z:
                z.writestr(zipfile.ZipInfo("FIXTURE-ONLY-NOT-A-RELEASE.txt"), f"SYNTHETIC {name}|{pg}".encode())
            raw = stream.getvalue()
            files[(name, pg)] = raw
            count += 1
            assets.append(dict(pgMajor=pg, architecture="x64", assetKind="zip", aliases=[],
                releaseTag=tag, assetName=n, downloadUrl=f"https://github.com/pgextwin/build/releases/download/{tag}/{n}",
                sha256=digest(raw), bytes=len(raw), zipProfile="standard",
                repositoryId=REVIEW["build_repository_id"], releaseId=9000000000100000000+i,
                assetId=9000000000200000000+count))
        packages.append(dict(name=name, displayName=name, summary="FIXTURE ONLY NOT APPROVED FOR RELEASE",
            category="extensions", routes=[dict(providerId="pgextwin-build", priority=10,
                pgMajors=sorted(manifest["pgMajors"]), release=dict(version="0.0.0", packagingRevision=1,
                    license="FIXTURE-ONLY", evidenceRefs=[dict(kind=k, url=f"https://fixture.invalid/{name}/{k}",
                    sha256=digest(f"FIXTURE ONLY {name} {k}".encode())) for k in ("license","provenance","sbom")],
                    assets=assets))]))
    return {"packages": packages}, files

def b64(raw):
    return base64.b64encode(raw).decode("ascii")

class FullRosterOffline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.baseline = strict_json(ROOT/DATA)
        cls.inventory = verify_baseline(cls.baseline)
        cls.central, cls.assets = make_fixture(cls.baseline)

    def compile_exact(self, central=None):
        raw = materialize_current(self.baseline, self.central if central is None else central, None, **REVIEW)
        return raw, canonical(compile_feed(json.loads(raw), **COMPILE))

    def ephemeral_envelope(self, payload):
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        pin = digest(public)
        sig = key.sign(signature.build_dsse_pae(signature.EXPECTED_PAYLOAD_TYPE,payload))
        return {"schemaVersion":signature.EXPECTED_SCHEMA_VERSION,"feedBytesBase64":b64(payload),
            "bundle":{"mediaType":signature.EXPECTED_BUNDLE_MEDIA_TYPE,"dsseEnvelope":{
                "payloadType":signature.EXPECTED_PAYLOAD_TYPE,"payload":b64(payload),
                "signatures":[{"keyid":pin,"sig":b64(sig)}]},
                "verificationMaterial":{"publicKey":{"rawBytes":b64(public)}}}},pin

    def verified(self, envelope, pin):
        return signature.verify_signed_feed_envelope_json(json.dumps(envelope),expected_public_key_sha256=pin)

    def test_complete_deterministic_unsigned_compile_and_fixture_verify(self):
        registry, payload = self.compile_exact()
        self.assertEqual((registry,payload),self.compile_exact())
        self.assertEqual(len(json.loads(registry)["packages"]),63)
        items = json.loads(payload)["items"]
        self.assertEqual(len(items),296)
        self.assertEqual({f"{x['name']}|{x['pgMajor']}" for x in items},self.inventory[1])
        self.assertTrue(all("FIXTURE-ONLY" in x["assetName"] and x["repositoryId"]==REVIEW["build_repository_id"] for x in items))
        self.assertEqual(len({x["assetId"] for x in items}),296)
        envelope,pin=self.ephemeral_envelope(payload)
        authenticated=self.verified(envelope,pin)
        self.assertEqual(authenticated,payload)
        with tempfile.TemporaryDirectory(prefix="registry-roster-FIXTURE-ONLY-") as tmp:
            p=Path(tmp)/"test-authenticated-feed.json"
            p.write_bytes(authenticated)
            results=connector.verify_real_feed(p)
            self.assertEqual((results["extensionCount"],results["packageCount"],results["determinedHashCount"],results["determinedUrlCount"]),(63,296,296,296))
            self.assertFalse(results["signatureVerified"])
            self.assertFalse(results["publicationAuthorized"])
            self.assertFalse(results["installAuthorized"])
            for item in items:
                name,pg=item["name"],item["pgMajor"]
                asset=Path(tmp)/item["assetName"]
                asset.write_bytes(self.assets[(name,pg)])
                self.assertTrue(connector.verify_real_feed(p,asset_path=asset,extension=name,pg_major=pg)["assetVerification"]["matched"])

    def test_missing_slot_rejected_without_approved_registry(self):
        bad=copy.deepcopy(self.central)
        route=bad["packages"][0]["routes"][0]
        route["pgMajors"].pop()
        route["release"]["assets"].pop()
        with self.assertRaises((InventoryError,InvalidRegistry)):
            self.compile_exact(bad)

    def test_missing_release_id_rejected(self):
        bad=copy.deepcopy(self.central)
        bad["packages"][0]["routes"][0]["release"]["assets"][0]["assetId"]=None
        with self.assertRaises(InvalidRegistry):
            self.compile_exact(bad)

    def test_tampered_feed_rejected(self):
        _,payload=self.compile_exact()
        envelope,pin=self.ephemeral_envelope(payload)
        changed=json.loads(payload)
        changed["items"].pop()
        altered=b64(canonical(changed))
        envelope["feedBytesBase64"]=altered
        envelope["bundle"]["dsseEnvelope"]["payload"]=altered
        with self.assertRaises(signature.InvalidSignatureError):
            self.verified(envelope,pin)

    def test_unsigned_feed_cannot_use_fixture_signature_verifier(self):
        _,payload=self.compile_exact()
        with self.assertRaises(signature.EnvelopeFormatError):
            self.verified(json.loads(payload),"0"*64)

    def test_same_length_sha_mismatch_rejected(self):
        _,payload=self.compile_exact()
        envelope,pin=self.ephemeral_envelope(payload)
        auth=self.verified(envelope,pin)
        item=json.loads(auth)["items"][0]
        name,pg=item["name"],item["pgMajor"]
        bad=bytearray(self.assets[(name,pg)])
        bad[-1]^=1
        with tempfile.TemporaryDirectory(prefix="registry-roster-FIXTURE-ONLY-") as tmp:
            p=Path(tmp)/"test-authenticated-feed.json";p.write_bytes(auth)
            asset=Path(tmp)/item["assetName"];asset.write_bytes(bad)
            with self.assertRaises(connector.RealFeedError) as ctx:
                connector.verify_real_feed(p,asset_path=asset,extension=name,pg_major=pg)
            self.assertEqual(ctx.exception.code,"ASSET_HASH_MISMATCH")

if __name__ == "__main__":
    unittest.main()
