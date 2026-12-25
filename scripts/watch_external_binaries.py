#!/usr/bin/env python3
"""Scheduled read-only watcher for pinned external/standalone Windows binaries.

Complements scripts/watch_official_windows_builds.py (which monitors the 53
self-built extensions for newly appearing official Windows builds) and extends
scripts/external_new_stable_watch.py into a scheduled, multi-provider watcher
covering ALL pinned records in:
  - external/direct-get.json
  - external/standalone-get.json

Strictly read-only:
- Never opens PRs, modifies catalog files, authorizes downloads, mirrors, or signs.
- Separates high-frequency items (pg_trickle, psqlodbc) into a daily tier while
  keeping the full 26-record sweep + deep byte drift check on the weekly tier.
- Detects:
  - NEW_STABLE_RELEASE: newer stable upstream Windows binary release available
  - PG_COVERAGE_EXPANDED: existing external extension adds a new active PG major
  - SAME_VERSION_SHA_DRIFT: pinned URL or GitHub asset changed size/SHA-256/ID in place
  - PINNED_ASSET_MISSING: pinned URL or GitHub release/asset disappeared (HTTP 404/410)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import external_new_stable_watch as stable_watch  # noqa: E402
import watch_official_windows_builds as official_watch  # noqa: E402

DIRECT_GET_PATH = ROOT / "external" / "direct-get.json"
STANDALONE_GET_PATH = ROOT / "external" / "standalone-get.json"
SCHEMA_REPORT = "pgextwin-external-binary-watch-report/v1"
DESIGN_DOC_PATH = "docs/external-binary-watch-design.md"
USER_AGENT = "pgextwin-external-binary-watch/1"

ACTIVE_PG_MAJORS = ("15", "16", "17", "18", "19")
HIGH_FREQUENCY_ITEMS = frozenset({"pg_trickle", "psqlodbc"})
SMALL_HTTP_VERIFY_MAX_BYTES = 10 * 1024 * 1024  # 10 MiB: always safe for full SHA-256 rehash

GITHUB_ASSET_PATTERNS: dict[str, re.Pattern[str]] = {
    "oracle_fdw": re.compile(r"^oracle_fdw-[0-9]+(?:\.[0-9]+){1,2}-pg([0-9]+)-win64\.zip$"),
    "pg_trickle": re.compile(r"^pg_trickle-[0-9]+(?:\.[0-9]+){2}-pg([0-9]+)-windows-amd64\.zip$"),
    "pg_jis": re.compile(r"^pg_jis-v?[0-9]+(?:\.[0-9]+){2}-pg([0-9]+)-windows-x64\.zip$"),
    "pgbouncer": re.compile(r"^pgbouncer-[0-9]+(?:\.[0-9]+){2}-windows-x86_64\.zip$"),
    "psqlodbc": re.compile(r"^psqlodbc_(?:x64|x86)\.msi$"),
}


def infer_provider_kind(record: dict) -> str:
    """Classify a direct-get or standalone-get record by its canonical provider channel."""
    url = str(record.get("originalProviderUrl") or "")
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    if record.get("provider") == "osgeo" or host in ("download-cache.osgeo.org", "download.osgeo.org"):
        return "osgeo"
    if host == "repository.cybertec.at":
        return "cybertec"
    if host == "github.com":
        return "github-releases"
    raise ValueError(f"Unsupported external provider URL host: {url!r}")


def infer_github_repo(record: dict) -> str:
    source_repo = record.get("sourceRepo")
    if isinstance(source_repo, str) and "/" in source_repo:
        return source_repo
    url = str(record.get("originalProviderUrl") or "")
    parsed = urllib.parse.urlsplit(url)
    parts = [p for p in parsed.path.split("/") if p]
    if (parsed.hostname or "").lower() == "github.com" and len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    raise ValueError(f"Unable to determine GitHub repo for record: {record!r}")


def infer_github_release_tag(record: dict) -> str:
    tag = record.get("releaseTag")
    if isinstance(tag, str) and tag.strip():
        return tag.strip()
    url = str(record.get("originalProviderUrl") or "")
    parsed = urllib.parse.urlsplit(url)
    parts = [p for p in parsed.path.split("/") if p]
    # /<owner>/<repo>/releases/download/<tag>/<asset>
    if len(parts) >= 6 and parts[2] == "releases" and parts[3] == "download":
        return urllib.parse.unquote(parts[4])
    raise ValueError(f"Unable to determine GitHub releaseTag for record: {record!r}")


def item_tier(item: str) -> str:
    return "daily" if item in HIGH_FREQUENCY_ITEMS else "weekly"


def load_pinned_external_records(root: Path = ROOT, tier: str = "all") -> list[dict]:
    """Load normalized pinned records from direct-get.json and standalone-get.json."""
    if tier not in ("daily", "weekly", "all"):
        raise ValueError(f"Unsupported watch tier: {tier!r}")

    normalized: list[dict] = []
    sources = (
        ("direct-get", root / "external" / "direct-get.json", "pgextwin-external-direct-get/v1", "extension"),
        ("standalone-get", root / "external" / "standalone-get.json", "pgextwin-standalone-get/v1", "item"),
    )
    for ledger_name, path, expected_schema, id_field in sources:
        doc = json.loads(path.read_text(encoding="utf-8"))
        if doc.get("schemaVersion") != expected_schema:
            raise ValueError(f"Unexpected schemaVersion in {path}: {doc.get('schemaVersion')!r}")
        for rec in doc.get("records", []):
            if rec.get("latest") is not True:
                continue
            item = str(rec[id_field])
            rec_tier = item_tier(item)
            if tier != "all" and rec_tier != tier:
                continue
            provider_kind = infer_provider_kind(rec)
            entry = {
                "ledger": ledger_name,
                "item": item,
                "tier": rec_tier,
                "providerKind": provider_kind,
                "pgMajor": str(rec["pgMajor"]) if rec.get("pgMajor") is not None else None,
                "upstreamVersion": str(rec["upstreamVersion"]),
                "assetName": str(rec["assetName"]),
                "originalBytes": int(rec["originalBytes"]),
                "originalSha256": str(rec["originalSha256"]).lower(),
                "originalProviderUrl": str(rec["originalProviderUrl"]),
                "releaseTag": (
                    infer_github_release_tag(rec)
                    if provider_kind == "github-releases"
                    else str(rec.get("releaseTag") or rec["upstreamVersion"])
                ),
                "sourceRepo": infer_github_repo(rec) if provider_kind == "github-releases" else str(rec.get("sourceRepo") or ""),
                "releaseId": int(rec.get("releaseId") or 0),
                "assetId": int(rec.get("assetId") or 0),
            }
            normalized.append(entry)
    return normalized


def normalize_tag_version(tag: str) -> str:
    """Convert a stable provider release tag into a dotted version string."""
    key = stable_watch.tag_key(tag)
    if key is None:
        return ""
    if tag.startswith("REL-"):
        return tag[4:].replace("_", ".")
    if tag.startswith("pgbouncer_"):
        return tag[len("pgbouncer_"):].replace("_", ".")
    if tag.startswith("ORACLE_FDW_"):
        return tag[len("ORACLE_FDW_"):].replace("_", ".")
    return tag.lstrip("v")


def fetch_github_releases_all(repo: str, token: str | None = None, per_page: int = 20) -> list[dict]:
    url = f"https://api.github.com/repos/{repo}/releases?per_page={per_page}"
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": USER_AGENT,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    raw = official_watch.http_get_text(url, headers=headers)
    if not raw:
        return []
    data = json.loads(raw)
    if not isinstance(data, list):
        return []
    return [r for r in data if r.get("draft") is False and r.get("prerelease") is False]


def fetch_github_release_by_tag(repo: str, tag: str, token: str | None = None) -> dict | None:
    quoted = urllib.parse.quote(tag, safe="")
    url = f"https://api.github.com/repos/{repo}/releases/tags/{quoted}"
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": USER_AGENT,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    raw = official_watch.http_get_text(url, headers=headers)
    if not raw:
        return None
    data = json.loads(raw)
    return data if isinstance(data, dict) else None


def probe_http_asset(
    url: str,
    *,
    verify_bytes: bool = False,
    timeout: int = 30,
    retries: int = 3,
) -> dict:
    """Probe an HTTP(S) asset via HEAD and optionally stream-verify exact size & SHA-256."""
    headers = {"User-Agent": USER_AGENT}
    last_exc: Exception | None = None
    content_length: int | None = None
    status_code: int | None = None

    for attempt in range(retries):
        req = urllib.request.Request(url, headers=headers, method="HEAD")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status_code = getattr(resp, "status", 200)
                cl = resp.headers.get("Content-Length")
                if cl and cl.isdigit():
                    content_length = int(cl)
                break
        except urllib.error.HTTPError as exc:
            if exc.code in (404, 410):
                return {"exists": False, "status": exc.code, "bytes": None, "sha256": None}
            last_exc = exc
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
        if attempt + 1 < retries:
            time.sleep(1.5 * (attempt + 1))
    else:
        if last_exc is not None:
            raise last_exc

    should_stream = verify_bytes or (
        content_length is not None and content_length <= SMALL_HTTP_VERIFY_MAX_BYTES
    )
    if not should_stream:
        return {
            "exists": True,
            "status": status_code or 200,
            "bytes": content_length,
            "sha256": None,
        }

    # Stream exact bytes with strict Content-Length verification (reject truncated reads).
    for attempt in range(retries):
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=max(timeout, 90)) as resp:
                declared = resp.headers.get("Content-Length")
                declared_len = int(declared) if declared and declared.isdigit() else content_length
                h = hashlib.sha256()
                total = 0
                while True:
                    chunk = resp.read(256 * 1024)
                    if not chunk:
                        break
                    h.update(chunk)
                    total += len(chunk)
                if declared_len is not None and total != declared_len:
                    raise IOError(f"Truncated HTTP body: read {total} of {declared_len} bytes")
                return {
                    "exists": True,
                    "status": getattr(resp, "status", 200),
                    "bytes": total,
                    "sha256": h.hexdigest(),
                }
        except urllib.error.HTTPError as exc:
            if exc.code in (404, 410):
                return {"exists": False, "status": exc.code, "bytes": None, "sha256": None}
            last_exc = exc
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
        if attempt + 1 < retries:
            time.sleep(2.0 * (attempt + 1))
    raise RuntimeError(f"Failed to stream-verify {url}: {last_exc}")


def evaluate_github_item(
    item: str,
    records: list[dict],
    releases: list[dict],
    pinned_release_by_tag: dict[str, dict | None],
    *,
    http_prober=None,
    verify_bytes: bool = False,
) -> list[dict]:
    """Evaluate a GitHub-Releases-backed external/standalone item for updates & drift."""
    findings: list[dict] = []
    repo = records[0]["sourceRepo"]
    pattern = GITHUB_ASSET_PATTERNS.get(item)

    # 1. Same-version SHA/size/assetId drift & missing check for every pinned record
    for rec in records:
        tag = rec["releaseTag"]
        rel = pinned_release_by_tag.get(tag)
        if rel is None or rel.get("draft") is True or rel.get("prerelease") is True:
            findings.append(
                {
                    "item": item,
                    "ledger": rec["ledger"],
                    "tier": rec["tier"],
                    "providerKind": "github-releases",
                    "changeType": "PINNED_ASSET_MISSING",
                    "severity": "critical",
                    "pgMajor": rec["pgMajor"],
                    "pinnedVersion": rec["upstreamVersion"],
                    "assetName": rec["assetName"],
                    "source": f"{repo}@{tag}",
                    "detail": f"Pinned GitHub release tag {tag!r} missing or unpublished.",
                }
            )
            continue

        assets = rel.get("assets") or []
        by_name = {a.get("name"): a for a in assets}
        live = by_name.get(rec["assetName"])
        if live is None or live.get("state") not in (None, "uploaded"):
            findings.append(
                {
                    "item": item,
                    "ledger": rec["ledger"],
                    "tier": rec["tier"],
                    "providerKind": "github-releases",
                    "changeType": "PINNED_ASSET_MISSING",
                    "severity": "critical",
                    "pgMajor": rec["pgMajor"],
                    "pinnedVersion": rec["upstreamVersion"],
                    "assetName": rec["assetName"],
                    "source": f"{repo}@{tag}",
                    "detail": f"Pinned asset {rec['assetName']!r} missing from release {tag!r}.",
                }
            )
            continue

        drift_reasons: list[str] = []
        if rec["assetId"] > 0 and isinstance(live.get("id"), int) and live["id"] != rec["assetId"]:
            drift_reasons.append(f"assetId {rec['assetId']} -> {live['id']}")
        if isinstance(live.get("size"), int) and live["size"] != rec["originalBytes"]:
            drift_reasons.append(f"bytes {rec['originalBytes']} -> {live['size']}")
        live_digest = live.get("digest")
        expected_digest = "sha256:" + rec["originalSha256"]
        if isinstance(live_digest, str) and live_digest:
            if live_digest.lower() != expected_digest:
                drift_reasons.append(f"sha256 {rec['originalSha256'][:12]} -> {live_digest.removeprefix('sha256:')[:12]}")
        elif http_prober is not None and verify_bytes:
            probe = http_prober(rec["originalProviderUrl"], verify_bytes=True)
            if not probe.get("exists"):
                findings.append(
                    {
                        "item": item,
                        "ledger": rec["ledger"],
                        "tier": rec["tier"],
                        "providerKind": "github-releases",
                        "changeType": "PINNED_ASSET_MISSING",
                        "severity": "critical",
                        "pgMajor": rec["pgMajor"],
                        "pinnedVersion": rec["upstreamVersion"],
                        "assetName": rec["assetName"],
                        "source": rec["originalProviderUrl"],
                        "detail": "Pinned asset URL returned HTTP 404/410.",
                    }
                )
                continue
            if probe.get("bytes") is not None and probe["bytes"] != rec["originalBytes"]:
                drift_reasons.append(f"bytes {rec['originalBytes']} -> {probe['bytes']}")
            if probe.get("sha256") and probe["sha256"] != rec["originalSha256"]:
                drift_reasons.append(f"sha256 {rec['originalSha256'][:12]} -> {probe['sha256'][:12]}")

        if drift_reasons:
            findings.append(
                {
                    "item": item,
                    "ledger": rec["ledger"],
                    "tier": rec["tier"],
                    "providerKind": "github-releases",
                    "changeType": "SAME_VERSION_SHA_DRIFT",
                    "severity": "critical",
                    "pgMajor": rec["pgMajor"],
                    "pinnedVersion": rec["upstreamVersion"],
                    "assetName": rec["assetName"],
                    "source": f"{repo}@{tag}",
                    "detail": "; ".join(drift_reasons),
                }
            )

    # 2. New stable release & PG major coverage expansion check
    stable_candidates: list[tuple[tuple[int, ...], str, dict, list[dict]]] = []
    for rel in releases:
        if rel.get("draft") is True or rel.get("prerelease") is True:
            continue
        tag = str(rel.get("tag_name") or "")
        tkey = stable_watch.tag_key(tag)
        if tkey is None:
            continue
        assets = rel.get("assets") or []
        matched_assets = [
            a for a in assets
            if (
                pattern.fullmatch(a.get("name", ""))
                if pattern is not None
                else official_watch.is_windows_binary_asset(a.get("name", ""))
            )
            and a.get("state") in (None, "uploaded")
        ]
        if not matched_assets:
            continue
        stable_candidates.append((tkey, str(rel.get("published_at") or ""), rel, matched_assets))

    if not stable_candidates:
        return findings

    best_tkey, _, best_rel, best_assets = max(
        stable_candidates,
        key=lambda row: (row[0], row[1], int(row[2].get("id") or 0)),
    )
    best_tag = str(best_rel.get("tag_name") or "")
    best_ver = normalize_tag_version(best_tag) or best_tag
    pinned_max_ver = max(
        (r["upstreamVersion"] for r in records),
        key=official_watch.parse_version_tuple,
    )
    pinned_max_tkey = max(
        (stable_watch.tag_key(r["releaseTag"]) or (0, 0, 0, 0) for r in records),
    )

    pinned_pgs = {r["pgMajor"] for r in records if r["pgMajor"] is not None}
    detected_pgs = sorted(
        {
            pg
            for a in best_assets
            for pg in official_watch.extract_pg_majors_from_asset(a.get("name", ""))
            if pg in ACTIVE_PG_MAJORS
        },
        key=int,
    )
    expanded_pgs = sorted(set(detected_pgs) - pinned_pgs, key=int) if pinned_pgs else []

    if best_tkey > pinned_max_tkey and official_watch.parse_version_tuple(best_ver) > official_watch.parse_version_tuple(pinned_max_ver):
        findings.append(
            {
                "item": item,
                "ledger": records[0]["ledger"],
                "tier": records[0]["tier"],
                "providerKind": "github-releases",
                "changeType": "NEW_STABLE_RELEASE",
                "severity": "actionable",
                "pgMajor": ",".join(detected_pgs) if detected_pgs else None,
                "pinnedVersion": pinned_max_ver,
                "detectedVersion": best_ver,
                "detectedTag": best_tag,
                "assetNames": sorted(a["name"] for a in best_assets),
                "source": f"https://github.com/{repo}/releases/tag/{best_tag}",
                "detail": f"Stable Windows release {best_tag} ({best_ver}) > pinned {pinned_max_ver}.",
            }
        )
    if expanded_pgs:
        findings.append(
            {
                "item": item,
                "ledger": records[0]["ledger"],
                "tier": records[0]["tier"],
                "providerKind": "github-releases",
                "changeType": "PG_COVERAGE_EXPANDED",
                "severity": "actionable",
                "pgMajor": ",".join(expanded_pgs),
                "pinnedVersion": pinned_max_ver,
                "detectedVersion": best_ver,
                "detectedTag": best_tag,
                "newPgMajors": expanded_pgs,
                "source": f"https://github.com/{repo}/releases/tag/{best_tag}",
                "detail": f"New active PG major(s) detected: {', '.join(expanded_pgs)}.",
            }
        )
    return findings


def evaluate_cybertec_item(
    item: str,
    records: list[dict],
    dir_html_by_pg: dict[str, str],
    *,
    http_prober=None,
    verify_bytes: bool = False,
) -> list[dict]:
    """Evaluate a CYBERTEC official-directory extension for updates, expansion & SHA drift."""
    findings: list[dict] = []

    # 1. Same-version drift / missing check on every pinned URL
    if http_prober is not None:
        for rec in records:
            probe = http_prober(rec["originalProviderUrl"], verify_bytes=verify_bytes)
            if not probe.get("exists"):
                findings.append(
                    {
                        "item": item,
                        "ledger": rec["ledger"],
                        "tier": rec["tier"],
                        "providerKind": "cybertec",
                        "changeType": "PINNED_ASSET_MISSING",
                        "severity": "critical",
                        "pgMajor": rec["pgMajor"],
                        "pinnedVersion": rec["upstreamVersion"],
                        "assetName": rec["assetName"],
                        "source": rec["originalProviderUrl"],
                        "detail": f"Pinned CYBERTEC URL returned HTTP {probe.get('status')}.",
                    }
                )
                continue
            reasons: list[str] = []
            if probe.get("bytes") is not None and probe["bytes"] != rec["originalBytes"]:
                reasons.append(f"bytes {rec['originalBytes']} -> {probe['bytes']}")
            if probe.get("sha256") and probe["sha256"] != rec["originalSha256"]:
                reasons.append(f"sha256 {rec['originalSha256'][:12]} -> {probe['sha256'][:12]}")
            if reasons:
                findings.append(
                    {
                        "item": item,
                        "ledger": rec["ledger"],
                        "tier": rec["tier"],
                        "providerKind": "cybertec",
                        "changeType": "SAME_VERSION_SHA_DRIFT",
                        "severity": "critical",
                        "pgMajor": rec["pgMajor"],
                        "pinnedVersion": rec["upstreamVersion"],
                        "assetName": rec["assetName"],
                        "source": rec["originalProviderUrl"],
                        "detail": "; ".join(reasons),
                    }
                )

    # 2. Directory scan for newer version or expanded PG major coverage
    pinned_by_pg = {r["pgMajor"]: r for r in records if r["pgMajor"] is not None}
    pinned_max_ver = max(
        (r["upstreamVersion"] for r in records),
        key=official_watch.parse_version_tuple,
    )
    detected_by_pg: dict[str, dict] = {}
    for pg, html in sorted(dir_html_by_pg.items(), key=lambda kv: int(kv[0])):
        parsed = official_watch.parse_cybertec_directory(html, pg)
        rows = parsed.get(item)
        if not rows:
            continue
        best = max(rows, key=lambda r: (official_watch.parse_version_tuple(r["version"]), r["filename"]))
        detected_by_pg[pg] = best

    if not detected_by_pg:
        return findings

    best_ver = max(
        (row["version"] for row in detected_by_pg.values()),
        key=official_watch.parse_version_tuple,
    )
    if official_watch.parse_version_tuple(best_ver) > official_watch.parse_version_tuple(pinned_max_ver):
        findings.append(
            {
                "item": item,
                "ledger": records[0]["ledger"],
                "tier": records[0]["tier"],
                "providerKind": "cybertec",
                "changeType": "NEW_STABLE_RELEASE",
                "severity": "actionable",
                "pgMajor": ",".join(sorted(detected_by_pg, key=int)),
                "pinnedVersion": pinned_max_ver,
                "detectedVersion": best_ver,
                "assetNames": sorted(row["filename"] for row in detected_by_pg.values()),
                "source": f"{official_watch.CYBERTEC_BASE_URL}/",
                "detail": f"CYBERTEC directory serves {best_ver} > pinned {pinned_max_ver}.",
            }
        )
    expanded_pgs = sorted(set(detected_by_pg) - set(pinned_by_pg), key=int)
    if expanded_pgs:
        findings.append(
            {
                "item": item,
                "ledger": records[0]["ledger"],
                "tier": records[0]["tier"],
                "providerKind": "cybertec",
                "changeType": "PG_COVERAGE_EXPANDED",
                "severity": "actionable",
                "pgMajor": ",".join(expanded_pgs),
                "pinnedVersion": pinned_max_ver,
                "detectedVersion": best_ver,
                "newPgMajors": expanded_pgs,
                "source": f"{official_watch.CYBERTEC_BASE_URL}/",
                "detail": f"CYBERTEC directory added PG major(s): {', '.join(expanded_pgs)}.",
            }
        )
    return findings


def evaluate_osgeo_postgis(
    records: list[dict],
    dir_html_by_pg: dict[str, str],
    *,
    http_prober=None,
    verify_bytes: bool = False,
) -> list[dict]:
    """Evaluate OSGeo official PostGIS Windows bundles (ignoring Winnie buildbot)."""
    findings: list[dict] = []

    # 1. Same-version drift / missing check on every pinned OSGeo URL
    if http_prober is not None:
        for rec in records:
            probe = http_prober(rec["originalProviderUrl"], verify_bytes=verify_bytes)
            if not probe.get("exists"):
                findings.append(
                    {
                        "item": "postgis",
                        "ledger": rec["ledger"],
                        "tier": rec["tier"],
                        "providerKind": "osgeo",
                        "changeType": "PINNED_ASSET_MISSING",
                        "severity": "critical",
                        "pgMajor": rec["pgMajor"],
                        "pinnedVersion": rec["upstreamVersion"],
                        "assetName": rec["assetName"],
                        "source": rec["originalProviderUrl"],
                        "detail": f"Pinned OSGeo bundle URL returned HTTP {probe.get('status')}.",
                    }
                )
                continue
            reasons: list[str] = []
            if probe.get("bytes") is not None and probe["bytes"] != rec["originalBytes"]:
                reasons.append(f"bytes {rec['originalBytes']} -> {probe['bytes']}")
            if probe.get("sha256") and probe["sha256"] != rec["originalSha256"]:
                reasons.append(f"sha256 {rec['originalSha256'][:12]} -> {probe['sha256'][:12]}")
            if reasons:
                findings.append(
                    {
                        "item": "postgis",
                        "ledger": rec["ledger"],
                        "tier": rec["tier"],
                        "providerKind": "osgeo",
                        "changeType": "SAME_VERSION_SHA_DRIFT",
                        "severity": "critical",
                        "pgMajor": rec["pgMajor"],
                        "pinnedVersion": rec["upstreamVersion"],
                        "assetName": rec["assetName"],
                        "source": rec["originalProviderUrl"],
                        "detail": "; ".join(reasons),
                    }
                )

    # 2. Per-PG official OSGeo bundle version check
    pinned_by_pg = {r["pgMajor"]: r for r in records if r["pgMajor"] is not None}
    for pg, html in sorted(dir_html_by_pg.items(), key=lambda kv: int(kv[0])):
        rows = official_watch.parse_osgeo_directory(html, pg)
        if not rows:
            continue
        best = max(rows, key=lambda r: (official_watch.parse_version_tuple(r["version"]), r["filename"]))
        pinned = pinned_by_pg.get(pg)
        if pinned is None:
            findings.append(
                {
                    "item": "postgis",
                    "ledger": "direct-get",
                    "tier": "weekly",
                    "providerKind": "osgeo",
                    "changeType": "PG_COVERAGE_EXPANDED",
                    "severity": "actionable",
                    "pgMajor": pg,
                    "pinnedVersion": "",
                    "detectedVersion": best["version"],
                    "newPgMajors": [pg],
                    "assetNames": [best["filename"]],
                    "source": best["url"],
                    "detail": f"OSGeo published official PostGIS bundle {best['filename']} for new PG{pg}.",
                }
            )
            continue
        if official_watch.parse_version_tuple(best["version"]) > official_watch.parse_version_tuple(pinned["upstreamVersion"]):
            findings.append(
                {
                    "item": "postgis",
                    "ledger": pinned["ledger"],
                    "tier": pinned["tier"],
                    "providerKind": "osgeo",
                    "changeType": "NEW_STABLE_RELEASE",
                    "severity": "actionable",
                    "pgMajor": pg,
                    "pinnedVersion": pinned["upstreamVersion"],
                    "detectedVersion": best["version"],
                    "assetNames": [best["filename"]],
                    "source": best["url"],
                    "detail": f"OSGeo official PG{pg} bundle {best['version']} > pinned {pinned['upstreamVersion']}.",
                }
            )
    return findings


def build_report(
    *,
    tier: str,
    records: list[dict],
    findings: list[dict],
    errors: list[str],
    scanned_at: str,
    verify_bytes: bool,
) -> dict:
    findings_sorted = sorted(
        findings,
        key=lambda f: (
            0 if f.get("severity") == "critical" else 1,
            f["changeType"],
            f["item"],
            str(f.get("pgMajor") or ""),
            str(f.get("assetName") or ""),
        ),
    )
    fp_payload = [
        (
            f["item"],
            f["changeType"],
            f.get("pgMajor"),
            f.get("pinnedVersion"),
            f.get("detectedVersion") or f.get("assetName"),
            f.get("detail"),
        )
        for f in findings_sorted
    ]
    fingerprint = hashlib.sha256(
        json.dumps(fp_payload, sort_keys=True).encode("utf-8")
    ).hexdigest()[:16]

    drift_count = sum(f["changeType"] == "SAME_VERSION_SHA_DRIFT" for f in findings_sorted)
    missing_count = sum(f["changeType"] == "PINNED_ASSET_MISSING" for f in findings_sorted)
    new_stable_count = sum(f["changeType"] == "NEW_STABLE_RELEASE" for f in findings_sorted)
    pg_exp_count = sum(f["changeType"] == "PG_COVERAGE_EXPANDED" for f in findings_sorted)

    return {
        "schemaVersion": SCHEMA_REPORT,
        "readOnly": True,
        "downloadAuthorized": False,
        "publicationAuthorized": False,
        "autoPrAuthorized": False,
        "autoSwitchAuthorized": False,
        "tier": tier,
        "verifyBytes": verify_bytes,
        "scannedAt": scanned_at,
        "scannedRecordCount": len(records),
        "scannedItems": sorted({r["item"] for r in records}),
        "hasActionableChanges": bool(findings_sorted),
        "hasCriticalDrift": bool(drift_count or missing_count),
        "fingerprint": fingerprint,
        "actionableCount": len(findings_sorted),
        "driftCount": drift_count,
        "missingCount": missing_count,
        "newStableCount": new_stable_count,
        "pgExpansionCount": pg_exp_count,
        "findings": findings_sorted,
        "warnings": list(errors),
    }


def render_markdown_report(report: dict) -> str:
    lines = [
        f"## External Binary Watch (`tier={report['tier']}`, Read-Only)",
        "",
        f"- Scanned pinned records: **{report['scannedRecordCount']}** ({', '.join(f'`{i}`' for i in report['scannedItems'])})",
        f"- Deep byte verification (`--verify-bytes`): **{'enabled' if report['verifyBytes'] else 'fast metadata/HEAD'}**",
        f"- Critical drift / missing pins: **{report['driftCount']} SHA drift, {report['missingCount']} missing**",
        f"- Upstream updates: **{report['newStableCount']} new stable release(s), {report['pgExpansionCount']} PG coverage expansion(s)**",
        f"- Policy: strictly read-only detection (no auto-PR, no auto-merge, no signing, no catalog edits)",
        f"- Design doc: `{DESIGN_DOC_PATH}`",
        f"- Fingerprint: `{report['fingerprint']}`",
        "",
    ]
    if report["findings"]:
        lines.append("### Actionable Findings")
        lines.append("")
        lines.append("| Severity | Type | Item | Ledger | PG | Pinned | Detected / Asset | Detail |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for f in report["findings"]:
            pg = f.get("pgMajor") or "standalone"
            det = f.get("detectedVersion") or f.get("assetName") or "-"
            lines.append(
                f"| `{f['severity']}` | `{f['changeType']}` | `{f['item']}` | `{f['ledger']}` | {pg} | `{f.get('pinnedVersion') or '-'}` | `{det}` | {f['detail']} |"
            )
        lines.append("")
        lines.append("### Required Manual Intake Checklist (Before Candidate PR)")
        lines.append("")
        lines.append("1. Download exact upstream asset bytes from the canonical official URL (no buildbot/community substitutes).")
        lines.append("2. Measure exact `originalBytes` and `originalSha256` (cross-check upstream `SHA256SUMS.txt` / FTP mirror when available).")
        lines.append("3. Verify ZIP structure & `zipProfile` (`standard` or `large-bundle`) or MSI tables (`CustomAction` absence).")
        lines.append("4. Re-verify per-version license originals (commit-pinned URL + SHA-256) and diff bundled/statically-linked dependencies.")
        lines.append("5. Open a human-reviewed candidate draft PR against `pgextwin/catalog` (never auto-merge or auto-sign).")
    else:
        lines.append("No new stable external binary releases, PG expansions, or same-version SHA drifts detected.")

    if report["warnings"]:
        lines.append("")
        lines.append("### Non-Fatal Fetch Warnings")
        lines.append("")
        for err in report["warnings"]:
            lines.append(f"- {err}")
    lines.append("")
    return "\n".join(lines)


def run_live_scan(
    *,
    root: Path = ROOT,
    tier: str = "all",
    token: str | None = None,
    verify_bytes: bool = False,
) -> dict:
    records = load_pinned_external_records(root, tier=tier)
    errors: list[str] = []
    findings: list[dict] = []

    by_provider_item: dict[tuple[str, str], list[dict]] = {}
    for rec in records:
        by_provider_item.setdefault((rec["providerKind"], rec["item"]), []).append(rec)

    # Pre-fetch CYBERTEC / OSGeo directory listings once per scan if needed
    cybertec_html: dict[str, str] = {}
    if any(pk == "cybertec" for pk, _ in by_provider_item):
        for pg in ACTIVE_PG_MAJORS:
            try:
                html = official_watch.http_get_text(f"{official_watch.CYBERTEC_BASE_URL}/{pg}/extension/")
                if html:
                    cybertec_html[pg] = html
            except Exception as exc:  # noqa: BLE001
                errors.append(f"CYBERTEC PG{pg} listing: {exc}")

    osgeo_html: dict[str, str] = {}
    if any(pk == "osgeo" for pk, _ in by_provider_item):
        for pg in ACTIVE_PG_MAJORS:
            try:
                html = official_watch.http_get_text(f"{official_watch.OSGEO_BASE_URL}/pg{pg}/")
                if html:
                    osgeo_html[pg] = html
            except Exception as exc:  # noqa: BLE001
                errors.append(f"OSGeo PG{pg} listing: {exc}")

    for (provider_kind, item), group in sorted(by_provider_item.items()):
        if provider_kind == "github-releases":
            repo = group[0]["sourceRepo"]
            try:
                releases = fetch_github_releases_all(repo, token=token)
                pinned_by_tag: dict[str, dict | None] = {}
                for tag in sorted({r["releaseTag"] for r in group}):
                    match = next((r for r in releases if r.get("tag_name") == tag), None)
                    pinned_by_tag[tag] = match if match is not None else fetch_github_release_by_tag(repo, tag, token=token)
                findings.extend(
                    evaluate_github_item(
                        item,
                        group,
                        releases,
                        pinned_by_tag,
                        http_prober=probe_http_asset,
                        verify_bytes=verify_bytes,
                    )
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"GitHub Releases {item} ({repo}): {exc}")
        elif provider_kind == "cybertec":
            try:
                findings.extend(
                    evaluate_cybertec_item(
                        item,
                        group,
                        cybertec_html,
                        http_prober=probe_http_asset,
                        verify_bytes=verify_bytes,
                    )
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"CYBERTEC {item}: {exc}")
        elif provider_kind == "osgeo":
            try:
                findings.extend(
                    evaluate_osgeo_postgis(
                        group,
                        osgeo_html,
                        http_prober=probe_http_asset,
                        verify_bytes=verify_bytes,
                    )
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"OSGeo {item}: {exc}")

    scanned_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return build_report(
        tier=tier,
        records=records,
        findings=findings,
        errors=errors,
        scanned_at=scanned_at,
        verify_bytes=verify_bytes,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tier", choices=("daily", "weekly", "all"), default="all")
    parser.add_argument("--verify-bytes", action="store_true", help="Stream-verify exact SHA-256 on HTTP/OSGeo assets")
    parser.add_argument("--output-json", type=Path, default=None)
    parser.add_argument("--output-md", type=Path, default=None)
    args = parser.parse_args(argv)

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    report = run_live_scan(root=ROOT, tier=args.tier, token=token, verify_bytes=args.verify_bytes)
    md = render_markdown_report(report)
    if args.output_json:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.output_md:
        args.output_md.parent.mkdir(parents=True, exist_ok=True)
        args.output_md.write_text(md, encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
