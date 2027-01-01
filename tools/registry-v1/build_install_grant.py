"""Build unsigned v1 and v2 install grants from the same catalog snapshot."""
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
EXTERNAL_INSTALL = {("pg_show_plans", "cybertec")}
EXPECTED_OBSERVED = 46
# Slots from the frozen observed-production evidence that have since moved to
# a current-SLSA release route (ip4r windows.2, PG15-19) leave the exception;
# the evidence file itself stays frozen because the CLI pins its SHA-256.
EXPECTED_GRANT_OBSERVED = 41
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
            elif not p.startswith("share/doc/"):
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


def slot_key(row):
    return row["name"], row["origin"], row["pgMajor"], row["architecture"]


def install_rows(registry):
    origins = {p["id"]: p["origin"] for p in registry["providers"]}
    seen = set()
    for package in registry["packages"]:
        name = package["name"]
        for route in package["routes"]:
            provider = route["providerId"]
            origin = origins[provider]
            release = route["release"]
            if release["approval"]["status"] != "approved" or not (
                    origin == "central" or origin == "external" and (name, provider) in EXTERNAL_INSTALL):
                continue
            for asset in release["assets"]:
                row = dict(asset, name=name, origin=origin, providerId=provider,
                           version=release["version"], packagingRevision=release["packagingRevision"],
                           evidenceRefs=release["evidenceRefs"])
                demand(slot_key(row) not in seen, "duplicate install grant slot")
                seen.add(slot_key(row))
                yield row


def external_pin(row):
    demand(any(ref["kind"] == "original-get" and ref["url"] == row["downloadUrl"]
               and ref["sha256"] == row["sha256"] for ref in row["evidenceRefs"]),
           "missing exact external original-get pin")
    return {"kind": "external-original-pin", "originalGetUrl": row["downloadUrl"],
            "originalGetSha256": row["sha256"]}


def build_grants(registry: dict, evidence_raw: bytes, catalog_commit: str, sequence: int,
                not_before: str, not_after: str, zip_bytes, proof_bytes) -> tuple[dict, dict]:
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
    selected = {slot_key(x) for x in feed["items"] if x["origin"] == "central"}
    records = observed_records(evidence_raw)
    entries = []
    v1_entries = []
    for row in sorted(install_rows(registry), key=slot_key):
        slot = f"{row['name']}|{row['pgMajor']}"
        proof_url = row["downloadUrl"].removesuffix(".zip") + ".slsa.sigstore.json"
        pins = [e for e in row["evidenceRefs"]
                if e["kind"] == "provenance" and e["url"] == proof_url]
        if row["origin"] == "external":
            provenance = external_pin(row)
        elif slot in records and not pins:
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
        entry = {
            "name": row["name"], "version": row["version"],
            "packagingRevision": row["packagingRevision"], "pgMajor": row["pgMajor"],
            "architecture": row["architecture"], "assetName": row["assetName"],
            "assetSha256": row["sha256"], "bytes": row["bytes"],
            "repositoryId": row["repositoryId"], "releaseId": row["releaseId"],
            "assetId": row["assetId"], "releaseTag": row["releaseTag"],
            "provenance": provenance,
            "files": placement_files(zip_bytes(row), row),
        }
        if slot_key(row) in selected:
            v1_entries.append(entry)
        entries.append({**entry, **{k: row[k] for k in ("origin", "providerId", "downloadUrl", "zipProfile")}})
    for roster, slsa, external in ((v1_entries, 307, 0), (entries, 311, 4)):
        kinds = Counter(e["provenance"]["kind"] for e in roster)
        demand(kinds["observed-production"] == EXPECTED_GRANT_OBSERVED
               and kinds["legacy-slsa"] + kinds["current-slsa"] == slsa
               and kinds["external-original-pin"] == external, "unexpected install evidence partition")
    observed_slots = {f"{e['name']}|{e['pgMajor']}" for e in entries
                      if e["provenance"]["kind"] == "observed-production"}
    current_slots = {f"{e['name']}|{e['pgMajor']}" for e in entries
                     if e["provenance"]["kind"] == "current-slsa"}
    demand(observed_slots <= set(records)
           and set(records) - observed_slots <= current_slots,
           "observed-production roster differs from frozen evidence")
    common = {
        "catalogCommit": catalog_commit,
        "catalogDigest": sha(canonical(feed)),
        "sequence": sequence,
        "notBefore": not_before,
        "notAfter": not_after,
        "observedEvidenceSha256": OBSERVED_EVIDENCE_SHA256,
    }
    return ({**common, "schemaVersion": GRANT_SCHEMA, "entries": v1_entries},
            {**common, "schemaVersion": "pgextwin.install-grant/v2", "entries": entries})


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
    p.add_argument("--out-v1", "--out", type=Path, required=True)
    p.add_argument("--out-v2", type=Path, required=True)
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

    grants = build_grants(registry, evidence_raw, a.catalog_commit, a.sequence,
                        a.not_before, a.not_after, zip_bytes, proof_bytes)
    for path, grant in zip((a.out_v1, a.out_v2), grants):
        raw = canonical(grant)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as f:
            f.write(raw)
        print(f"{grant['schemaVersion']} entries={len(grant['entries'])} sha256={sha(raw)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
