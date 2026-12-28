#!/usr/bin/env python3
"""TEST ONLY: ephemeral DSSE proof connected to closed local feed download.

No production credentials, signing service, or network endpoints. The fixture
trust lifetime belongs to the test oracle, not to a new production feed gate.
The raw Ed25519 verifier is not a Sigstore/Fulcio/Rekor validator.
"""
import base64
import copy
import hashlib
import io
import json
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import feed_signature_verifier as signature
import real_feed_connector as connector

URL = "https://fixture.invalid/synthetic.zip"
ASSET = "synthetic.zip"
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def b64(data):
    return base64.b64encode(data).decode("ascii")


class FixtureExpired(ValueError):
    pass


class ClosedResponse(io.BytesIO):
    def __init__(self, payload):
        super().__init__(payload)
        self.headers = {"Content-Length": str(len(payload))}

    def geturl(self):
        return URL


class ClosedTransport:
    """No socket is opened; real downloader reads and promotes the response."""
    def __init__(self, data):
        self.data = data
        self.requests = []

    def open(self, request, timeout):
        if request.full_url != URL or request.get_method() != "GET" or timeout <= 0:
            raise AssertionError("Unexpected fixture transport request")
        self.requests.append(request.full_url)
        return ClosedResponse(self.data)


class TestSignedFeedConnection(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="signed-feed-test-only-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("FIXTURE-ONLY.txt", b"synthetic asset")
        self.asset = stream.getvalue()
        self.sha = hashlib.sha256(self.asset).hexdigest()
        self.feed = {
            "schemaVersion": "pgextwin.catalog.feed/v1",
            "repository": "pgextwin/catalog",
            "catalogCommit": "a" * 40,
            "supportedPgMajors": [15],
            "verificationLevel": "INTEGRITY_ONLY",
            "extensionSignatureVerified": False,
            "publicationAuthorized": False,
            "installAuthorized": False,
            "items": [{"name": "synthetic", "pgMajor": 15, "version": "1.0",
                       "releaseTag": "synthetic/v1.0-windows.1", "assetName": ASSET,
                       "downloadUrl": URL, "sha256": self.sha, "bytes": len(self.asset),
                       "origin": "central", "zipProfile": "standard"}],
        }
        self.key = Ed25519PrivateKey.generate()  # ephemeral, in memory only
        self.public = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.pin = hashlib.sha256(self.public).hexdigest()
        self.trusted_from = NOW - timedelta(minutes=1)
        self.trusted_until = NOW + timedelta(minutes=1)
        self.transport = ClosedTransport(self.asset)
        # Nothing can leave the test through the downloader's existing opener.
        opener = patch("candidate_feed_downloader.urllib.request.build_opener",
                       return_value=self.transport)
        self.addCleanup(opener.stop)
        opener.start()

    def make_envelope(self):
        payload = json.dumps(self.feed, sort_keys=True, separators=(",", ":")).encode()
        pae = signature.build_dsse_pae(signature.EXPECTED_PAYLOAD_TYPE, payload)
        sig = self.key.sign(pae)
        self.key.public_key().verify(sig, pae)  # independent library verification
        return {"schemaVersion": signature.EXPECTED_SCHEMA_VERSION,
                "feedBytesBase64": b64(payload),
                "bundle": {"mediaType": signature.EXPECTED_BUNDLE_MEDIA_TYPE,
                           "dsseEnvelope": {"payloadType": signature.EXPECTED_PAYLOAD_TYPE,
                                            "payload": b64(payload),
                                            "signatures": [{"keyid": self.pin, "sig": b64(sig)}]},
                           "verificationMaterial": {"publicKey": {"rawBytes": b64(self.public)}}}}

    def run_chain(self, envelope, now=NOW, pin=None):
        # The existing raw-key verifier has no expiry check. The test-only
        # independent ephemeral trust lifetime is evaluated at the injected clock.
        if not self.trusted_from <= now < self.trusted_until:
            raise FixtureExpired("ephemeral test trust expired or not yet valid")
        payload = signature.verify_signed_feed_envelope_json(
            json.dumps(envelope), expected_public_key_sha256=self.pin if pin is None else pin)
        # Only the exact authenticated bytes are supplied to the common loader.
        verified_path = self.root / "verified.json"
        verified_path.write_bytes(payload)
        listed = connector.list_real_feed(verified_path, extension="synthetic", pg_major=15)
        self.assertEqual(listed["feedSha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(listed["packageCount"], 1)
        self.assertEqual(listed["packages"][0]["sha256"], self.sha)
        downloaded = connector.download_from_real_feed(
            verified_path, extension="synthetic", pg_major=15, dest_dir=self.root / "download",
            allowed_hosts=frozenset({"fixture.invalid"}))
        received = Path(downloaded["destPath"])
        verified = connector.verify_real_feed(verified_path, asset_path=received,
                                              extension="synthetic", pg_major=15)
        self.assertTrue(verified["assetVerification"]["matched"])
        self.assertEqual(downloaded["actualSha256"], self.sha)
        self.assertEqual(received.read_bytes(), self.asset)
        self.assertFalse(verified["signatureVerified"])  # connector never claims authentication
        self.assertFalse(verified["installAuthorized"])
        self.assertFalse(verified["publicationAuthorized"])
        return received

    def assert_no_download(self):
        self.assertEqual(self.transport.requests, [])
        self.assertFalse((self.root / "download").exists())
        self.assertFalse((self.root / "verified.json").exists())

    def test_actual_ephemeral_signature_to_download_and_sha(self):
        result = self.run_chain(self.make_envelope())
        self.assertTrue(result.is_file())
        self.assertEqual(self.transport.requests, [URL])

    def test_tampered_signed_feed_even_if_both_payload_fields_replaced(self):
        envelope = self.make_envelope()
        changed = copy.deepcopy(self.feed)
        changed["items"][0]["sha256"] = "b" * 64
        payload = b64(json.dumps(changed).encode())
        envelope["feedBytesBase64"] = payload
        envelope["bundle"]["dsseEnvelope"]["payload"] = payload
        with self.assertRaises(signature.InvalidSignatureError):
            self.run_chain(envelope)
        self.assert_no_download()

    def test_tampered_asset_same_size_refused_and_removed(self):
        data = bytearray(self.asset)
        data[-1] ^= 1
        self.transport.data = bytes(data)
        with self.assertRaises(connector.RealFeedError) as ctx:
            self.run_chain(self.make_envelope())
        self.assertEqual(ctx.exception.code, "ASSET_HASH_MISMATCH")
        self.assertEqual(self.transport.requests, [URL])
        self.assertEqual(list((self.root / "download").iterdir()), [])

    def test_expired_fixture_trust_refused_before_download(self):
        with self.assertRaises(FixtureExpired):
            self.run_chain(self.make_envelope(), now=self.trusted_until)
        self.assert_no_download()

    def test_wrong_independently_pinned_ephemeral_key_refused(self):
        wrong = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        with self.assertRaises(signature.PublicKeyPinMismatchError):
            self.run_chain(self.make_envelope(), pin=hashlib.sha256(wrong).hexdigest())
        self.assert_no_download()


if __name__ == "__main__":
    unittest.main()
