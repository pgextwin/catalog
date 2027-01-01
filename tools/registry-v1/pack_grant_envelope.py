"""Package a pre-verified Sigstore bundle and exact install grant bytes.

Checks that the DSSE statement names/hash-binds the supplied grant bytes.
It does NOT validate the Sigstore proof; verify against the fixed catalog
grant workflow identity before calling it.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from compile_feed import canonical, demand, matches
from pack_envelope import parse_bytes, read_bytes

ENVELOPE = "pgextwin.install-grant-envelope/v1"
GRANT_SCHEMA = "pgextwin.install-grant/v1"
MAX_GRANT = 4 * 1024 * 1024
MAX_BUNDLE = 1024 * 1024


def encode(raw: bytes, bundle_bytes: bytes) -> bytes:
    demand(0 < len(raw) <= MAX_GRANT and 0 < len(bundle_bytes) <= MAX_BUNDLE,
           "invalid grant or bundle size")
    grant = parse_bytes(raw)
    v2 = grant.get("schemaVersion") == "pgextwin.install-grant/v2"
    demand((v2 or grant.get("schemaVersion") == GRANT_SCHEMA)
           and matches(grant.get("catalogCommit"), r"[0-9a-f]{40}")
           and matches(grant.get("catalogDigest"), r"[0-9a-f]{64}")
           and isinstance(grant.get("entries"), list) and len(grant["entries"]) == (356 if v2 else 348),
           "invalid fixed grant schema or roster")
    bundle = parse_bytes(bundle_bytes)
    demand(bundle.get("mediaType") in {"application/vnd.dev.sigstore.bundle+json;version=0.3",
                                       "application/vnd.dev.sigstore.bundle.v0.3+json"},
           "invalid Sigstore bundle mediaType")
    dsse = bundle.get("dsseEnvelope", {})
    demand(dsse.get("payloadType") == "application/vnd.in-toto+json"
           and isinstance(dsse.get("signatures"), list) and len(dsse["signatures"]) == 1
           and isinstance(bundle.get("verificationMaterial"), dict),
           "invalid DSSE envelope shape")
    statement = parse_bytes(base64.b64decode(dsse["payload"], validate=True))
    demand(statement.get("_type") == "https://in-toto.io/Statement/v1"
           and statement.get("predicateType") == "https://slsa.dev/provenance/v1",
           "invalid in-toto predicate")
    digest = hashlib.sha256(raw).hexdigest()
    demand(statement.get("subject") == [{"name": "install-grant-v2.json" if v2 else "install-grant.json",
                                          "digest": {"sha256": digest}}],
           "statement does not name and SHA-256 bind the exact grant bytes")
    return canonical({
        "schemaVersion": "pgextwin.install-grant-envelope/v2" if v2 else ENVELOPE,
        "grantBytesBase64": base64.b64encode(raw).decode("ascii"),
        "bundle": bundle,
    })


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--grant", type=Path, required=True)
    p.add_argument("--bundle", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    raw = encode(read_bytes(a.grant, MAX_GRANT), read_bytes(a.bundle, MAX_BUNDLE))
    with a.out.open("xb") as f:
        f.write(raw)
    print(f"INSTALL_GRANT_ENVELOPE bytes={len(raw)} sha256={hashlib.sha256(raw).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
