"""Build the unsigned 347-slot install grant manifest; signing is a separate workflow step.

The manifest binds every central slot, its exact placement files and its
provenance class (legacy SLSA from the frozen legacy build identity, current
SLSA from the current build repository tag workflow, or the frozen
observed-production evidence exception) to the exact signed feed
commit/digest compiled from the same registry. This tool never signs and
never authorizes anything by itself.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import re
import sys
import urllib.request
import zipfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from compile_feed import canonical, compile_feed, demand, matches, unique_object

CATALOG_ID = 1512723737
BUILD_ID = 1512723678
GRANT_SCHEMA = "pgextwin.install-grant/v1"
OBSERVED_EVIDENCE_SHA256 = "b5edd8f553102e0f0bfa7171067e2d0ac356129a6a3bb24204068e0f6c2ce4dc"
EXPECTED_CENTRAL = 347
EXPECTED_PROVENANCE_BACKED = 301
EXPECTED_OBSERVED = 46
MAX_ASSET = 128 * 1024 * 1024
PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,119}")
DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])", re.I)


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def parse_json(raw: bytes):
    def constant(_):
        raise ValueError("nonfinite JSON number")
    return json.loads(raw, object_pairs_hook=unique_object, parse_constant=constant)


def safe_part(s: str) -> bool:
    return PART.fullmatch(s) is not None and not s.endswith(".") and DEVICE.fullmatch(s.split(".")[0]) is None


def install_path(p: str) -> bool:
    c = p.split("/")
    if len(p) > 220 or not all(safe_part(x) for x in c):
        return False
    return (len(c) == 2 and c[0] == "lib" and c[-1].endswith(".dll")) or (
        len(c) == 3 and c[:2] == ["share", "extension"] and c[-1].endswith((".sql", ".control"))) or (
        len(c) == 4 and c[:2] == ["share", "extension"] and c[-1].endswith(".csv")) or (
        # Text-search dictionary data (pg_jieba, zhparser) and contrib SQL
        # (pg_statsinfo) are placed by PostgreSQL under these directories.
        len(c) == 3 and c[:2] == ["share", "tsearch_data"]) or (
        len(c) == 3 and c[:2] == ["share", "contrib"] and c[-1].endswith(".sql"))


def placement_files(raw: bytes, asset: dict) -> list[dict]:
    demand(len(raw) == asset["bytes"] and sha(raw) == asset["sha256"],
           "ZIP differs from exact registry pin: " + asset["assetName"])
    files = {}
    seen = set()
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        demand(len(z.infolist()) <= 4096, "unexpected archive member count")
        for item in z.infolist():
            p = item.filename
            demand(len(p) <= 220 and p.casefold() not in seen and "\\" not in p and not p.startswith("/")
                   and all(x not in ("", ".", "..") for x in p.rstrip("/").split("/"))
                   and not (item.external_attr & 0x400)
                   and ((item.external_attr >> 16) & 0xF000) in (0, 0x8000, 0x4000),
                   "unsafe or colliding archive member: " + p)
            seen.add(p.casefold())
            if p.endswith("/"):
                continue
            if install_path(p):
                demand(item.file_size <= 96 * 1024 * 1024, "placement member too large: " + p)
                files[p] = sha(z.read(item))
            else:
                demand(not p.lower().startswith(("lib/", "share/")),
                       "unapproved file under install directory: " + p)
    demand(1 <= len(files) <= 768, "placement file count outside approved profile: " + asset["assetName"])
    return [{"path": p, "sha256": files[p]} for p in sorted(files)]


def fetch(url: str, limit: int) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "pgextwin-install-grant"})
    with urllib.request.urlopen(req, timeout=120) as r:
        demand(r.url.startswith("https://"), "unexpected redirect")
        raw = r.read(limit + 1)
    demand(0 < len(raw) <= limit, "public input exceeds bound")
    return raw


def observed_records(evidence_raw: bytes) -> dict:
    demand(sha(evidence_raw) == OBSERVED_EVIDENCE_SHA256,
           "observed-production evidence differs from the frozen pin")
    doc = parse_json(evidence_raw)
    demand(doc.get("schema") == "pgextwin.production-artifact-observation/v1"
           and len(doc.get("records", [])) == EXPECTED_OBSERVED,
           "unexpected observed-production evidence shape")
    records = {}
    for row in doc["records"]:
        slot = row["slot"]
        demand(slot not in records, "duplicate observed-production slot")
        records[slot] = row
    return records


def provenance_kind(bundle_raw: bytes, release_tag: str) -> str:
    """Classify a pinned SLSA bundle by its signing-certificate identity.

    The CLI independently verifies the exact identity; this classification
    only selects which pinned identity the grant asks it to verify, and any
    bundle matching neither (or both) fails closed here.
    """
    bundle = parse_json(bundle_raw)
    material = bundle.get("verificationMaterial") or {}
    certificate = material.get("certificate") or {}
    if not certificate:
        chain = (material.get("x509CertificateChain") or {}).get("certificates") or []
        certificate = chain[0] if chain else {}
    try:
        der = base64.b64decode(certificate["rawBytes"], validate=True)
    except Exception:
        raise ValueError("provenance bundle has no signing certificate") from None
    tag = release_tag.encode()
    legacy = (b"https://github.com/pgextwin/build/.github/workflows/"
              b"central-extension-attested.yml@" in der
              and b"build@1405931353:ref:refs/heads/main" in der)
    current = (b"https://github.com/pgextwin/build/.github/workflows/"
               b"build-extension.yml@refs/tags/" + tag in der
               and b"build@1512723678:ref:refs/tags/" + tag in der)
    demand(legacy != current,
           "provenance bundle identity is neither legacy nor current: " + release_tag)
    return "legacy-slsa" if legacy else "current-slsa"


def build_grant(registry: dict, evidence_raw: bytes, catalog_commit: str, sequence: int,
                not_before: str, not_after: str, zip_bytes, proof_bytes) -> dict:
    demand(matches(catalog_commit, r"[0-9a-f]{40}") and type(sequence) is int and sequence >= 1,
           "exact catalog commit and positive sequence required")
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    start = datetime.strptime(not_before, fmt).replace(tzinfo=timezone.utc)
    end = datetime.strptime(not_after, fmt).replace(tzinfo=timezone.utc)
    demand(start.strftime(fmt) == not_before and end.strftime(fmt) == not_after
           and start < end and end - start <= timedelta(days=30),
           "grant validity window outside approved profile")
    feed = compile_feed(registry, catalog_commit=catalog_commit,
                        catalog_repository_id=CATALOG_ID, build_repository_id=BUILD_ID)
    rows = [x for x in feed["items"] if x["origin"] == "central"]
    demand(len(rows) == EXPECTED_CENTRAL, "central roster is not exactly 347 slots")
    records = observed_records(evidence_raw)
    entries = []
    kinds = Counter()
    for row in sorted(rows, key=lambda x: (x["name"], x["pgMajor"])):
        slot = f"{row['name']}|{row['pgMajor']}"
        proof_url = row["downloadUrl"].removesuffix(".zip") + ".slsa.sigstore.json"
        pins = [e for e in row["evidenceRefs"]
                if e["kind"] == "provenance" and e["url"] == proof_url]
        if slot in records:
            demand(not pins, "observed slot unexpectedly has a distinct SLSA route: " + slot)
            receipt = records[slot].get("packageReceipt") or {}
            demand(receipt.get("finalPackageSha256") == row["sha256"]
                   and receipt.get("finalPackageBytes") == row["bytes"],
                   "published asset pin differs from observed production bytes: " + slot)
            provenance = {"kind": "observed-production"}
        else:
            demand(len(pins) == 1 and matches(pins[0]["sha256"], r"[0-9a-f]{64}"),
                   "provenance-backed slot lacks one exact published SLSA reference: " + slot)
            bundle_raw = proof_bytes(row, proof_url)
            demand(sha(bundle_raw) == pins[0]["sha256"],
                   "provenance bundle differs from registry pin: " + slot)
            provenance = {"kind": provenance_kind(bundle_raw, row["releaseTag"]),
                          "proofUrl": proof_url,
                          "proofSha256": pins[0]["sha256"]}
        kinds[provenance["kind"]] += 1
        entries.append({
            "name": row["name"], "version": row["version"],
            "packagingRevision": row["packagingRevision"], "pgMajor": row["pgMajor"],
            "architecture": row["architecture"], "assetName": row["assetName"],
            "assetSha256": row["sha256"], "bytes": row["bytes"],
            "repositoryId": row["repositoryId"], "releaseId": row["releaseId"],
            "assetId": row["assetId"], "releaseTag": row["releaseTag"],
            "provenance": provenance,
            "files": placement_files(zip_bytes(row), row),
        })
    demand(kinds["observed-production"] == EXPECTED_OBSERVED
           and kinds["legacy-slsa"] + kinds["current-slsa"] == EXPECTED_PROVENANCE_BACKED
           and sum(kinds.values()) == EXPECTED_CENTRAL,
           "evidence partition differs from 301 provenance-backed / 46 observed")
    demand(set(records) == {f"{e['name']}|{e['pgMajor']}" for e in entries
                            if e["provenance"]["kind"] == "observed-production"},
           "observed-production roster differs from frozen evidence")
    return {
        "schemaVersion": GRANT_SCHEMA,
        "catalogCommit": catalog_commit,
        "catalogDigest": sha(canonical(feed)),
        "sequence": sequence,
        "notBefore": not_before,
        "notAfter": not_after,
        "observedEvidenceSha256": OBSERVED_EVIDENCE_SHA256,
        "entries": entries,
    }


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--registry", type=Path, required=True)
    p.add_argument("--evidence", type=Path,
                   default=Path(__file__).resolve().parent / "production-evidence-46.json")
    p.add_argument("--catalog-commit", required=True)
    p.add_argument("--sequence", type=int, required=True)
    p.add_argument("--not-before", required=True)
    p.add_argument("--not-after", required=True)
    p.add_argument("--zip-cache", type=Path)
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    registry = parse_json(a.registry.read_bytes())
    evidence_raw = a.evidence.read_bytes()

    def zip_bytes(row):
        if a.zip_cache is not None:
            cached = a.zip_cache / row["assetName"]
            if cached.is_file():
                return cached.read_bytes()
        return fetch(row["downloadUrl"], MAX_ASSET)

    def proof_bytes(row, proof_url):
        return fetch(proof_url, 8 * 1024 * 1024)

    grant = build_grant(registry, evidence_raw, a.catalog_commit, a.sequence,
                        a.not_before, a.not_after, zip_bytes, proof_bytes)
    raw = canonical(grant)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    with a.out.open("xb") as f:
        f.write(raw)
    files = sum(len(e["files"]) for e in grant["entries"])
    print(f"INSTALL_GRANT entries={len(grant['entries'])} placementFiles={files} "
          f"bytes={len(raw)} sha256={sha(raw)} catalogDigest={grant['catalogDigest']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
