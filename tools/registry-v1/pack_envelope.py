"""Package a pre-verified Sigstore bundle and exact feed bytes for atomic delivery.

This command checks that the DSSE statement names/hash-binds the supplied bytes.
It does NOT validate the Sigstore proof or authorize publication. Run GitHub/Sigstore
verification against the independent fixed identity before calling it.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import sys
from pathlib import Path

from compile_feed import FEED, MAX_JSON_BYTES, canonical, demand, matches, unique_object

ENVELOPE = "pgextwin.catalog.envelope/v1"
MAX_BUNDLE = 1024 * 1024
MAX_ENVELOPE = 4 * 1024 * 1024


def read_bytes(path, maximum):
    with path.open("rb") as f:
        data = f.read(maximum + 1)
    demand(0 < len(data) <= maximum, "input exceeds the documented limit")
    return data


def parse_bytes(data):
    def constant(_):
        raise ValueError("nonfinite JSON number")
    return json.loads(data, object_pairs_hook=unique_object, parse_constant=constant)


def encode(raw: bytes, bundle_bytes: bytes):
    demand(0 < len(raw) <= MAX_JSON_BYTES and 0 < len(bundle_bytes) <= MAX_BUNDLE,
           "invalid feed or bundle size")
    feed = parse_bytes(raw)
    demand(feed.get("schemaVersion") == FEED and feed.get("repository") == "pgextwin/catalog" and
           matches(feed.get("catalogCommit"), r"[0-9a-f]{40}") and
           feed.get("releaseTag") == "catalog-feed-" + feed["catalogCommit"],
           "invalid fixed feed schema or commit")
    bundle = parse_bytes(bundle_bytes)
    demand(bundle.get("mediaType") in {"application/vnd.dev.sigstore.bundle+json;version=0.3",
                                      "application/vnd.dev.sigstore.bundle.v0.3+json"}, "invalid Sigstore bundle mediaType")
    dsse = bundle.get("dsseEnvelope", {})
    demand(dsse.get("payloadType") == "application/vnd.in-toto+json" and
           isinstance(dsse.get("signatures"), list) and len(dsse["signatures"]) == 1 and
           isinstance(bundle.get("verificationMaterial"), dict), "invalid DSSE envelope shape")
    statement = parse_bytes(base64.b64decode(dsse["payload"], validate=True))
    demand(statement.get("_type") == "https://in-toto.io/Statement/v1" and
           statement.get("predicateType") == "https://slsa.dev/provenance/v1", "invalid in-toto predicate")
    digest = hashlib.sha256(raw).hexdigest()
    demand(statement.get("subject") == [{"name": "catalog-latest.json", "digest": {"sha256": digest}}],
           "statement does not name and SHA-256 bind the exact feed bytes")
    result = canonical({
        "schemaVersion": ENVELOPE,
        "feedBytesBase64": base64.b64encode(raw).decode("ascii"),
        "bundle": bundle,
    })
    demand(len(result) <= MAX_ENVELOPE, "distribution envelope exceeds client size limit")
    return result


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--feed", type=Path, required=True)
    p.add_argument("--bundle", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    opts = p.parse_args(argv)
    try:
        wrapped = encode(read_bytes(opts.feed, MAX_JSON_BYTES), read_bytes(opts.bundle, MAX_BUNDLE))
        with opts.output.open("xb") as f:
            f.write(wrapped)
        print("BOUND_BYTES_ONLY independent_signature_verification_required=true")
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError, binascii.Error) as e:
        print(f"DENY {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
