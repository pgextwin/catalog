"""Verify-only DSSE + Ed25519 signed feed envelope verifier proof for pgextwin CLI 1.0.

Scope and security boundaries:
- Verify-only: this module performs signature verification only and intentionally
  contains no key generation or signing code.
- Test vector only: designed and verified with public RFC 8032 test vectors; it
  does not trust or embed any production keys or production signatures.
- Proof boundary: full Sigstore verification (Fulcio certificate chain
  validation, Rekor transparency log verification, and identity policy
  enforcement) belongs on the V1Feed.cs side. This proof isolates only the core
  DSSE v1 PAE + Ed25519 signature verification layer using the Python standard
  library.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from typing import Any

EXPECTED_SCHEMA_VERSION = "pgextwin.catalog.envelope/v1"
EXPECTED_BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
EXPECTED_PAYLOAD_TYPE = "application/vnd.pgextwin.catalog.feed.v1+json"

ED25519_PUBLIC_KEY_LENGTH = 32
ED25519_SIGNATURE_LENGTH = 64

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

# Ed25519 curve parameters (RFC 8032 Section 5.1).
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, -1, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_BASE_X = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_BASE_Y = (4 * pow(5, -1, _P)) % _P
_BASE_POINT = (_BASE_X, _BASE_Y, 1, (_BASE_X * _BASE_Y) % _P)
_NEUTRAL_POINT = (0, 1, 1, 0)

_ExtendedPoint = tuple[int, int, int, int]


class FeedSignatureVerificationError(Exception):
    """Base exception raised when signed feed envelope verification fails."""


class EnvelopeFormatError(FeedSignatureVerificationError):
    """Raised when the envelope structure, types, schema, or encoding is invalid."""


class PayloadTypeMismatchError(FeedSignatureVerificationError):
    """Raised when dsseEnvelope.payloadType does not match the expected value."""


class PayloadMismatchError(FeedSignatureVerificationError):
    """Raised when feedBytesBase64 and dsseEnvelope.payload bytes differ."""


class SignatureMissingError(FeedSignatureVerificationError):
    """Raised when dsseEnvelope.signatures is missing, empty, or not a singleton."""


class PublicKeyPinMismatchError(FeedSignatureVerificationError):
    """Raised when the envelope public key does not match the pinned SHA-256."""


class KeyIdMismatchError(FeedSignatureVerificationError):
    """Raised when signatures[0].keyid does not match the public key SHA-256."""


class InvalidSignatureError(FeedSignatureVerificationError):
    """Raised when Ed25519 signature verification over the DSSE PAE fails."""


def _point_add(p1: _ExtendedPoint, p2: _ExtendedPoint) -> _ExtendedPoint:
    """Complete twisted Edwards point addition (RFC 8032 Section 5.1.4)."""
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_double(p1: _ExtendedPoint) -> _ExtendedPoint:
    """Twisted Edwards point doubling (RFC 8032 Section 5.1.4)."""
    x1, y1, z1, _ = p1
    a = (x1 * x1) % _P
    b = (y1 * y1) % _P
    c = (2 * z1 * z1) % _P
    h = (a + b) % _P
    e = (h - ((x1 + y1) * (x1 + y1))) % _P
    g = (a - b) % _P
    f = (c + g) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalar_mult(scalar: int, point: _ExtendedPoint) -> _ExtendedPoint:
    """Multiply an Edwards curve point by a non-negative integer scalar."""
    result = _NEUTRAL_POINT
    addend = point
    while scalar > 0:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_double(addend)
        scalar >>= 1
    return result


def _points_equal(p1: _ExtendedPoint, p2: _ExtendedPoint) -> bool:
    """Check projective equality of two extended coordinates points."""
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % _P == 0) and ((y1 * z2 - y2 * z1) % _P == 0)


def _decode_point(encoded: bytes) -> _ExtendedPoint:
    """Decode a 32-byte canonical Ed25519 point (RFC 8032 Section 5.1.3)."""
    if len(encoded) != ED25519_PUBLIC_KEY_LENGTH:
        raise ValueError("Encoded point must be exactly 32 bytes")

    raw_int = int.from_bytes(encoded, "little")
    sign = raw_int >> 255
    y = raw_int & ((1 << 255) - 1)
    if y >= _P:
        raise ValueError("Non-canonical y coordinate")

    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    v3 = (v * v * v) % _P
    v7 = (v3 * v3 * v) % _P
    x = (u * v3 * pow((u * v7) % _P, (_P - 5) // 8, _P)) % _P

    vx2 = (v * x * x) % _P
    if vx2 == u:
        pass
    elif vx2 == (-u) % _P:
        x = (x * _I) % _P
    else:
        raise ValueError("Decoded y coordinate does not correspond to a curve point")

    if x == 0 and sign == 1:
        raise ValueError("Non-canonical sign bit for x == 0")

    if (x & 1) != sign:
        x = (_P - x) % _P

    return (x, y, 1, (x * y) % _P)


def verify_ed25519_signature(
    public_key: bytes, message: bytes, signature: bytes
) -> bool:
    """Verify an Ed25519 signature (RFC 8032 Section 5.1.7, verify-only)."""
    if (
        not isinstance(public_key, bytes)
        or not isinstance(message, bytes)
        or not isinstance(signature, bytes)
    ):
        return False

    if len(public_key) != ED25519_PUBLIC_KEY_LENGTH:
        return False
    if len(signature) != ED25519_SIGNATURE_LENGTH:
        return False

    r_bytes = signature[:32]
    s_bytes = signature[32:]
    s = int.from_bytes(s_bytes, "little")
    if s >= _L:
        return False

    try:
        r_point = _decode_point(r_bytes)
        a_point = _decode_point(public_key)
    except ValueError:
        return False

    h_digest = hashlib.sha512(r_bytes + public_key + message).digest()
    k = int.from_bytes(h_digest, "little") % _L

    lhs = _scalar_mult(s, _BASE_POINT)
    rhs = _point_add(r_point, _scalar_mult(k, a_point))
    return _points_equal(lhs, rhs)


def decode_canonical_base64(value: object, *, field_name: str) -> bytes:
    """Decode strict canonical standard Base64 (RFC 4648 Section 3.5)."""
    if not isinstance(value, str):
        raise EnvelopeFormatError(f"{field_name} must be a base64 string")
    if not value.isascii():
        raise EnvelopeFormatError(f"{field_name} must contain only ASCII characters")

    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise EnvelopeFormatError(f"{field_name} is not valid base64") from exc

    canonical = base64.b64encode(decoded).decode("ascii")
    if canonical != value:
        raise EnvelopeFormatError(f"{field_name} is not canonical base64")
    return decoded


def compute_public_key_sha256(public_key: bytes) -> str:
    """Return lowercase SHA-256 hex fingerprint of a raw 32-byte Ed25519 public key."""
    if not isinstance(public_key, bytes) or len(public_key) != ED25519_PUBLIC_KEY_LENGTH:
        raise EnvelopeFormatError("Public key must be exactly 32 raw bytes")
    return hashlib.sha256(public_key).hexdigest()


def build_dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Build DSSE v1 Pre-Auth-Encoding (PAE) bytes."""
    if not isinstance(payload_type, str) or not payload_type:
        raise EnvelopeFormatError("payloadType must be a non-empty string")
    if not isinstance(payload, bytes):
        raise EnvelopeFormatError("payload must be bytes")

    payload_type_bytes = payload_type.encode("utf-8")
    return b" ".join(
        (
            b"DSSEv1",
            str(len(payload_type_bytes)).encode("ascii"),
            payload_type_bytes,
            str(len(payload)).encode("ascii"),
            payload,
        )
    )


def _require_mapping(value: object, field_name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise EnvelopeFormatError(f"{field_name} must be a JSON object")
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise EnvelopeFormatError(f"Duplicate JSON object key: {key!r}")
        obj[key] = val
    return obj


def verify_signed_feed_envelope(
    envelope: Mapping[str, Any],
    *,
    expected_public_key_sha256: str,
    expected_payload_type: str = EXPECTED_PAYLOAD_TYPE,
) -> bytes:
    """Verify a signed pgextwin catalog feed envelope and return the feed bytes.

    Checks performed (all failures raise FeedSignatureVerificationError):
    1. Pinned public key SHA-256 parameter format check.
    2. schemaVersion == "pgextwin.catalog.envelope/v1".
    3. bundle.mediaType == "application/vnd.dev.sigstore.bundle.v0.3+json".
    4. Canonical Base64 decoding of feedBytesBase64 and dsseEnvelope.payload,
       non-empty feed bytes, and exact byte equality between both fields.
    5. dsseEnvelope.payloadType matches expected_payload_type.
    6. dsseEnvelope.signatures contains exactly one signature object.
    7. Canonical Base64 decoding of verificationMaterial.publicKey.rawBytes
       (32 bytes) and signatures[0].sig (64 bytes).
    8. Public key SHA-256 matches caller-pinned expected_public_key_sha256.
    9. signatures[0].keyid matches the public key SHA-256 hex digest.
    10. Ed25519 signature verifies over DSSE v1 PAE(payloadType, payload).
    """
    if (
        not isinstance(expected_public_key_sha256, str)
        or _SHA256_HEX_RE.fullmatch(expected_public_key_sha256) is None
    ):
        raise EnvelopeFormatError(
            "expected_public_key_sha256 must be a 64-character lowercase hex digest"
        )
    if not isinstance(expected_payload_type, str) or not expected_payload_type:
        raise EnvelopeFormatError("expected_payload_type must be a non-empty string")

    envelope_obj = _require_mapping(envelope, "envelope")

    schema_version = envelope_obj.get("schemaVersion")
    if schema_version != EXPECTED_SCHEMA_VERSION:
        raise EnvelopeFormatError(
            f"Unsupported schemaVersion: expected {EXPECTED_SCHEMA_VERSION!r}, "
            f"got {schema_version!r}"
        )

    feed_bytes = decode_canonical_base64(
        envelope_obj.get("feedBytesBase64"), field_name="feedBytesBase64"
    )
    if not feed_bytes:
        raise EnvelopeFormatError("feedBytesBase64 must not decode to empty bytes")

    bundle = _require_mapping(envelope_obj.get("bundle"), "bundle")
    media_type = bundle.get("mediaType")
    if media_type != EXPECTED_BUNDLE_MEDIA_TYPE:
        raise EnvelopeFormatError(
            f"Unsupported bundle.mediaType: expected {EXPECTED_BUNDLE_MEDIA_TYPE!r}, "
            f"got {media_type!r}"
        )

    dsse_envelope = _require_mapping(bundle.get("dsseEnvelope"), "bundle.dsseEnvelope")

    payload_type = dsse_envelope.get("payloadType")
    if not isinstance(payload_type, str) or payload_type != expected_payload_type:
        raise PayloadTypeMismatchError(
            f"Unexpected dsseEnvelope.payloadType: expected {expected_payload_type!r}, "
            f"got {payload_type!r}"
        )

    payload_bytes = decode_canonical_base64(
        dsse_envelope.get("payload"), field_name="bundle.dsseEnvelope.payload"
    )
    if not hmac.compare_digest(feed_bytes, payload_bytes):
        raise PayloadMismatchError(
            "feedBytesBase64 bytes do not match bundle.dsseEnvelope.payload bytes"
        )

    signatures = dsse_envelope.get("signatures")
    if not isinstance(signatures, list) or len(signatures) != 1:
        raise SignatureMissingError(
            "bundle.dsseEnvelope.signatures must be a list with exactly 1 entry"
        )

    signature_entry = _require_mapping(
        signatures[0], "bundle.dsseEnvelope.signatures[0]"
    )
    keyid = signature_entry.get("keyid")
    if not isinstance(keyid, str) or not keyid:
        raise EnvelopeFormatError(
            "bundle.dsseEnvelope.signatures[0].keyid must be a non-empty string"
        )

    signature_bytes = decode_canonical_base64(
        signature_entry.get("sig"), field_name="bundle.dsseEnvelope.signatures[0].sig"
    )
    if len(signature_bytes) != ED25519_SIGNATURE_LENGTH:
        raise EnvelopeFormatError(
            f"Ed25519 signature must be {ED25519_SIGNATURE_LENGTH} bytes, "
            f"got {len(signature_bytes)}"
        )

    verification_material = _require_mapping(
        bundle.get("verificationMaterial"), "bundle.verificationMaterial"
    )
    public_key_obj = _require_mapping(
        verification_material.get("publicKey"),
        "bundle.verificationMaterial.publicKey",
    )
    public_key_bytes = decode_canonical_base64(
        public_key_obj.get("rawBytes"),
        field_name="bundle.verificationMaterial.publicKey.rawBytes",
    )
    if len(public_key_bytes) != ED25519_PUBLIC_KEY_LENGTH:
        raise EnvelopeFormatError(
            f"Ed25519 public key must be {ED25519_PUBLIC_KEY_LENGTH} bytes, "
            f"got {len(public_key_bytes)}"
        )

    actual_public_key_sha256 = compute_public_key_sha256(public_key_bytes)
    if not hmac.compare_digest(actual_public_key_sha256, expected_public_key_sha256):
        raise PublicKeyPinMismatchError(
            "Envelope public key fingerprint does not match pinned SHA-256"
        )

    if not hmac.compare_digest(keyid, actual_public_key_sha256):
        raise KeyIdMismatchError(
            "Signature keyid does not match envelope public key SHA-256"
        )

    pae = build_dsse_pae(payload_type, payload_bytes)
    if not verify_ed25519_signature(public_key_bytes, pae, signature_bytes):
        raise InvalidSignatureError("Ed25519 signature verification over DSSE PAE failed")

    return feed_bytes


def verify_signed_feed_envelope_json(
    envelope_json: str | bytes,
    *,
    expected_public_key_sha256: str,
    expected_payload_type: str = EXPECTED_PAYLOAD_TYPE,
) -> bytes:
    """Parse JSON envelope text/bytes and verify it via verify_signed_feed_envelope."""
    if isinstance(envelope_json, bytes):
        try:
            text = envelope_json.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise EnvelopeFormatError("Envelope JSON must be valid UTF-8") from exc
    elif isinstance(envelope_json, str):
        text = envelope_json
    else:
        raise EnvelopeFormatError("envelope_json must be str or bytes")

    try:
        parsed = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
    except json.JSONDecodeError as exc:
        raise EnvelopeFormatError("Envelope is not valid JSON") from exc

    return verify_signed_feed_envelope(
        parsed,
        expected_public_key_sha256=expected_public_key_sha256,
        expected_payload_type=expected_payload_type,
    )
