#!/usr/bin/env python3
"""Read-only scheduled watcher for pinned external/standalone catalog records.

Monitors all pinned records in:
- external/direct-get.json
- external/standalone-get.json

Capabilities (strictly read-only; never opens PRs, never edits catalog, never
signs, never mirrors, and never authorizes downloads or publication):
1. Cadence tiering:
   - daily: high-frequency upstreams (pg_trickle, psqlodbc)
   - weekly: standard-cadence upstreams (oracle_fdw, pgbouncer, pg_crash,
     pg_show_plans, pg_jis, postgis)
   - all: both tiers combined
2. New stable release detection:
   - GitHub Releases (oracle_fdw, pg_trickle, pg_jis, pgbouncer, psqlodbc)
   - CYBERTEC official public directory (pg_crash, pg_show_plans)
   - OSGeo official PostGIS Windows bundle directory (postgis)
3. Same-version SHA-256 / byte-size / asset-identity drift detection:
   - GitHub Releases: compares pinned assetId, size, and GitHub API sha256 digest
     (and optionally streams the live URL when --verify-bytes is enabled)
   - Non-GitHub HTTPS (OSGeo / CYBERTEC): HEAD Content-Length check plus
     optional streaming SHA-256 verification (--hash-non-github) to detect
     in-place upstream re-rolls immediately.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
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
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import discover_osgeo_windows_bundles as osgeo_discover
import external_new_stable_watch as stable_watch

SCHEMA_REPORT = "pgextwin-external-pinned-watch-report/v1"
DIRECT_GET_PATH = ROOT / "external" / "direct-get.json"
STANDALONE_GET_PATH = ROOT / "external" / "standalone-get.json"
USER_AGENT = "pgextwin-external-pinned-watch/1"
MAX_GITHUB_RELEASES = 25
MAX_HTML_BYTES = 3_000_000

# High-frequency external upstreams checked on the daily schedule.
DAILY_TIER_ITEMS = frozenset({"pg_trickle", "psqlodbc"})

# Strict filename patterns for GitHub-hosted pinned items so non-Windows,
# source-only, or unsupported-architecture assets never trigger false alerts.
GITHUB_ASSET_PATTERNS: dict[str, re.Pattern[str]] = {
    "oracle_fdw": re.compile(r"^oracle_fdw-[0-9]+(?:\.[0-9]+){1,2}-pg([0-9]+)-win64\.zip$"),
    "pg_trickle": re.compile(r"^pg_trickle-[0-9]+(?:\.[0-9]+){2}-pg([0-9]+)-windows-amd64\.zip$"),
    "pg_jis": re.compile(r"^pg_jis-v[0-9]+(?:\.[0-9]+){2}-pg([0-9]+)-windows-x64\.zip$"),
    "pgbouncer": re.compile(r"^pgbouncer-[0-9]+(?:\.[0-9]+){1,3}-windows-x86_64\.zip$"),
    "psqlodbc": re.compile(r"^psqlodbc_(x64|x86)\.msi$"),
}

CYBERTEC_BASE_URL = "https://repository.cybertec.at/windows/public"
CYBERTEC_LINK_RE = re.compile(
    r'href="([A-Za-z0-9_.-]+)-([12][0-9])-public-([A-Za-z0-9_.-]+?)(?:-[0-9]+)?\.zip"',
    re.IGNORECASE,
)
GIT_SNAPSHOT_RE = re.compile(r"-g[0-9a-f]{7,}", re.IGNORECASE)
OSGEO_BASES = (
    "https://download-cache.osgeo.org/postgis/windows/",
    "https://ftp2.osuosl.org/pub/osgeo/download/postgis/windows/",
)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        raise ValueError(f"Unexpected redirect to {newurl}")


def tier_for_item(name: str) -> str:
    return "daily" if name in DAILY_TIER_ITEMS else "weekly"


def parse_version_tuple(version: str) -> tuple[int, ...]:
    nums = re.findall(r"[0-9]+", str(version or ""))
    if not nums:
        return (0, 0, 0, 0)
    vals = tuple(int(n) for n in nums[:4])
    return vals + (0,) * (4 - len(vals))


def extract_github_repo_and_tag(url: str) -> tuple[str | None, str | None]:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname != "github.com":
        return None, None
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) >= 6 and parts[2] == "releases" and parts[3] == "download":
        return f"{parts[0]}/{parts[1]}", urllib.parse.unquote(parts[4])
    return None, None


def classify_record(record: dict, *, kind: str) -> dict:
    """Normalize a direct-get or standalone-get record with provider & cadence metadata."""
    item = record["item"] if kind == "standalone" else record["extension"]
    url = record["originalProviderUrl"]
    host = urllib.parse.urlsplit(url).hostname or ""
    gh_repo, gh_tag = extract_github_repo_and_tag(url)
    if gh_repo is not None:
        provider_kind = "github"
        source_repo = record.get("sourceRepo") or gh_repo
        release_tag = record.get("releaseTag") or gh_tag
    elif record.get("provider") == "osgeo" or host in ("download-cache.osgeo.org", "download.osgeo.org", "ftp2.osuosl.org"):
        provider_kind = "osgeo"
        source_repo = record.get("sourceRepo") or "postgis/postgis"
        release_tag = record.get("releaseTag") or record["upstreamVersion"]
    elif host == "repository.cybertec.at":
        provider_kind = "cybertec"
        source_repo = record.get("sourceRepo") or f"cybertec-postgresql/{item}"
        release_tag = record.get("releaseTag") or record["upstreamVersion"]
    else:
        provider_kind = "https"
        source_repo = record.get("sourceRepo") or host
        release_tag = record.get("releaseTag") or record["upstreamVersion"]

    return {
        "kind": kind,
        "item": item,
        "tier": tier_for_item(item),
        "providerKind": provider_kind,
        "sourceRepo": source_repo,
        "pgMajor": record.get("pgMajor"),
        "upstreamVersion": record["upstreamVersion"],
        "releaseTag": release_tag,
        "assetName": record["assetName"],
        "assetId": int(record.get("assetId") or 0),
        "originalBytes": int(record["originalBytes"]),
        "originalSha256": record["originalSha256"].lower(),
        "originalProviderUrl": url,
    }


def load_pinned_records(root: Path = ROOT, tier: str = "all") -> list[dict]:
    if tier not in ("daily", "weekly", "all"):
        raise ValueError(f"Unsupported tier: {tier!r}")
    rows: list[dict] = []
    for path, kind in ((root / "external" / "direct-get.json", "external"),
                       (root / "external" / "standalone-get.json", "standalone")):
        if not path.is_file():
            continue
        doc = json.loads(path.read_text(encoding="utf-8"))
        for rec in doc.get("records", []):
            if rec.get("latest") is not True:
                continue
            norm = classify_record(rec, kind=kind)
            if tier == "all" or norm["tier"] == tier:
                rows.append(norm)
    return rows


def _read_bounded(resp, max_bytes: int) -> bytes:
    """Read an HTTP response body up to max_bytes and verify Content-Length when present."""
    cl_header = resp.headers.get("Content-Length")
    expected_len = int(cl_header) if cl_header and cl_header.isdigit() else None
    if expected_len is not None and expected_len > max_bytes:
        raise ValueError(f"Response Content-Length {expected_len} exceeds limit {max_bytes}")
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"Response body exceeded {max_bytes} bytes")
        chunks.append(chunk)
    if expected_len is not None and total != expected_len:
        raise http.client.IncompleteRead(b"".join(chunks), expected_len - total)
    return b"".join(chunks)


def _with_retry(fn, *, attempts: int = 3, delay: float = 0.5):
    last_exc: Exception | None = None
    for idx in range(attempts):
        try:
            return fn()
        except urllib.error.HTTPError as exc:
            if exc.code in (400, 401, 403, 404, 410, 422):
                raise
            last_exc = exc
        except (urllib.error.URLError, http.client.HTTPException, json.JSONDecodeError, OSError) as exc:
            last_exc = exc
        if idx + 1 < attempts:
            time.sleep(delay * (idx + 1))
    assert last_exc is not None
    raise last_exc


def fetch_github_releases(repo: str, *, token: str | None = None, per_page: int = MAX_GITHUB_RELEASES) -> list[dict]:
    url = f"https://api.github.com/repos/{repo}/releases?per_page={per_page}"
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": USER_AGENT,
        "Connection": "close",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    def _once():
        opener = urllib.request.build_opener(NoRedirect())
        with opener.open(urllib.request.Request(url, headers=headers), timeout=30) as resp:
            if resp.status != 200:
                raise ValueError(f"GitHub API HTTP {resp.status} for {repo}")
            raw = _read_bounded(resp, 5_000_000)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, list):
            raise ValueError(f"Unexpected GitHub Releases response for {repo}")
        return data

    return _with_retry(_once)


def fetch_github_release_by_tag(repo: str, tag: str, *, token: str | None = None) -> dict | None:
    quoted = urllib.parse.quote(tag, safe="")
    url = f"https://api.github.com/repos/{repo}/releases/tags/{quoted}"
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": USER_AGENT,
        "Connection": "close",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    def _once():
        opener = urllib.request.build_opener(NoRedirect())
        with opener.open(urllib.request.Request(url, headers=headers), timeout=30) as resp:
            if resp.status != 200:
                return None
            return json.loads(_read_bounded(resp, 5_000_000).decode("utf-8"))

    try:
        return _with_retry(_once)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def fetch_html(url: str, *, timeout: int = 25) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "text/html", "Connection": "close"},
    )

    def _once():
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return _read_bounded(resp, MAX_HTML_BYTES).decode("utf-8", errors="replace")

    return _with_retry(_once)


def probe_http_head(url: str, *, timeout: int = 25) -> dict:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Connection": "close"},
        method="HEAD",
    )

    def _once():
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            cl = resp.headers.get("Content-Length")
            return {
                "status": getattr(resp, "status", 200),
                "contentLength": int(cl) if cl and cl.isdigit() else None,
                "lastModified": resp.headers.get("Last-Modified"),
                "etag": resp.headers.get("ETag"),
            }

    return _with_retry(_once)


def stream_hash_url(url: str, *, timeout: int = 180, max_bytes: int = 512 * 1024 * 1024) -> tuple[int, str]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Connection": "close"})

    def _once():
        h = hashlib.sha256()
        total = 0
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            cl_header = resp.headers.get("Content-Length")
            expected_len = int(cl_header) if cl_header and cl_header.isdigit() else None
            if expected_len is not None and expected_len > max_bytes:
                raise ValueError(f"Stream Content-Length {expected_len} exceeds {max_bytes} for {url}")
            while True:
                chunk = resp.read(262144)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"Stream exceeded {max_bytes} bytes for {url}")
                h.update(chunk)
            if expected_len is not None and total != expected_len:
                raise http.client.IncompleteRead(b"", expected_len - total)
        return total, h.hexdigest()

    return _with_retry(_once)


def evaluate_github_group(
    item: str,
    repo: str,
    records: list[dict],
    releases: list[dict],
    *,
    pinned_tag_release: dict | None = None,
) -> list[dict]:
    """Check one GitHub-backed pinned item group for new stable releases and same-version drift."""
    findings: list[dict] = []
    pattern = GITHUB_ASSET_PATTERNS.get(item)

    # Map tag -> release object from fetched list + optional exact pinned tag lookup
    by_tag: dict[str, dict] = {}
    for rel in releases:
        if isinstance(rel, dict) and isinstance(rel.get("tag_name"), str):
            by_tag[rel["tag_name"]] = rel
    if pinned_tag_release and isinstance(pinned_tag_release.get("tag_name"), str):
        by_tag.setdefault(pinned_tag_release["tag_name"], pinned_tag_release)

    # 1. Same-version SHA-256 / byte-size / asset-ID drift check on every pinned record
    for rec in records:
        tag = rec["releaseTag"]
        rel = by_tag.get(tag)
        if rel is None or rel.get("draft") is True:
            findings.append({
                "changeType": "PINNED_ASSET_MISSING",
                "severity": "high",
                "item": item,
                "tier": rec["tier"],
                "providerKind": "github",
                "sourceRepo": repo,
                "pgMajor": rec["pgMajor"],
                "pinnedVersion": rec["upstreamVersion"],
                "pinnedTag": tag,
                "assetName": rec["assetName"],
                "reason": f"Pinned release tag {tag!r} not found in live GitHub Releases",
            })
            continue
        assets = {a.get("name"): a for a in rel.get("assets", []) if isinstance(a, dict)}
        live = assets.get(rec["assetName"])
        if live is None or live.get("state") != "uploaded":
            findings.append({
                "changeType": "PINNED_ASSET_MISSING",
                "severity": "high",
                "item": item,
                "tier": rec["tier"],
                "providerKind": "github",
                "sourceRepo": repo,
                "pgMajor": rec["pgMajor"],
                "pinnedVersion": rec["upstreamVersion"],
                "pinnedTag": tag,
                "assetName": rec["assetName"],
                "reason": f"Pinned asset {rec['assetName']!r} missing or not uploaded on {tag!r}",
            })
            continue

        drift_reasons: list[str] = []
        if rec["assetId"] > 0 and live.get("id") != rec["assetId"]:
            drift_reasons.append(f"assetId changed ({rec['assetId']} -> {live.get('id')})")
        if live.get("size") != rec["originalBytes"]:
            drift_reasons.append(f"bytes changed ({rec['originalBytes']} -> {live.get('size')})")
        live_digest = live.get("digest")
        expected_digest = f"sha256:{rec['originalSha256']}"
        if isinstance(live_digest, str) and live_digest != expected_digest:
            drift_reasons.append(f"sha256 changed ({rec['originalSha256']} -> {live_digest.removeprefix('sha256:')})")

        if drift_reasons:
            findings.append({
                "changeType": "SAME_VERSION_SHA_DRIFT",
                "severity": "high",
                "item": item,
                "tier": rec["tier"],
                "providerKind": "github",
                "sourceRepo": repo,
                "pgMajor": rec["pgMajor"],
                "pinnedVersion": rec["upstreamVersion"],
                "pinnedTag": tag,
                "assetName": rec["assetName"],
                "pinnedBytes": rec["originalBytes"],
                "liveBytes": live.get("size"),
                "pinnedSha256": rec["originalSha256"],
                "liveSha256": live_digest.removeprefix("sha256:") if isinstance(live_digest, str) else None,
                "reason": "; ".join(drift_reasons),
            })

    # 2. New stable release detection
    pinned_keys = [
        k for k in (stable_watch.tag_key(r["releaseTag"]) or parse_version_tuple(r["upstreamVersion"]) for r in records)
        if k is not None
    ]
    if not pinned_keys:
        return findings
    max_pinned = max(pinned_keys)
    pinned_majors = {r["pgMajor"] for r in records if r["pgMajor"] is not None}

    candidates = []
    for rel in releases:
        if not isinstance(rel, dict):
            continue
        if rel.get("draft") is not False or rel.get("prerelease") is not False:
            continue
        tag = rel.get("tag_name")
        key = stable_watch.tag_key(tag)
        if key is None or key <= max_pinned:
            continue
        matched_assets = []
        for a in rel.get("assets", []):
            name = a.get("name")
            if not isinstance(name, str) or a.get("state") != "uploaded":
                continue
            if pattern is not None:
                m = pattern.fullmatch(name)
                if not m:
                    continue
                if pinned_majors and m.lastindex and m.group(1).isdigit() and m.group(1) not in pinned_majors:
                    continue
            matched_assets.append({
                "name": name,
                "assetId": a.get("id"),
                "bytes": a.get("size"),
                "digest": a.get("digest"),
                "url": a.get("browser_download_url"),
            })
        if matched_assets:
            candidates.append((key, rel.get("published_at") or "", rel.get("id") or 0, rel, matched_assets))

    if candidates:
        _, _, _, best_rel, best_assets = max(candidates, key=lambda x: (x[0], x[1], x[2]))
        findings.append({
            "changeType": "NEW_STABLE_RELEASE",
            "severity": "info",
            "item": item,
            "tier": records[0]["tier"],
            "providerKind": "github",
            "sourceRepo": repo,
            "pgMajors": sorted(pinned_majors, key=int) if pinned_majors else [],
            "pinnedVersion": sorted({r["upstreamVersion"] for r in records})[-1],
            "pinnedTag": sorted({r["releaseTag"] for r in records})[-1],
            "detectedTag": best_rel["tag_name"],
            "detectedReleaseId": best_rel.get("id"),
            "publishedAt": best_rel.get("published_at"),
            "releaseUrl": best_rel.get("html_url") or f"https://github.com/{repo}/releases/tag/{best_rel['tag_name']}",
            "matchingAssets": sorted(best_assets, key=lambda a: a["name"]),
        })

    return findings


def evaluate_osgeo_records(
    records: list[dict],
    listings_by_major: dict[str, list[str]],
    *,
    live_checks: dict[str, dict] | None = None,
) -> list[dict]:
    """Check OSGeo PostGIS pinned records for new bundle ZIPs and same-version SHA drift."""
    findings: list[dict] = []
    live_checks = live_checks or {}

    for rec in records:
        pg = rec["pgMajor"]
        pinned_ver = rec["upstreamVersion"]
        pinned_key = parse_version_tuple(pinned_ver)

        # 1. Same-version drift check
        probe = live_checks.get(rec["originalProviderUrl"])
        if probe is not None:
            if probe.get("missing"):
                findings.append({
                    "changeType": "PINNED_ASSET_MISSING",
                    "severity": "high",
                    "item": rec["item"],
                    "tier": rec["tier"],
                    "providerKind": "osgeo",
                    "sourceRepo": rec["sourceRepo"],
                    "pgMajor": pg,
                    "pinnedVersion": pinned_ver,
                    "assetName": rec["assetName"],
                    "reason": f"Pinned OSGeo URL returned HTTP {probe.get('status') or 'error'}",
                })
            else:
                drift_reasons = []
                if probe.get("bytes") is not None and probe["bytes"] != rec["originalBytes"]:
                    drift_reasons.append(f"bytes changed ({rec['originalBytes']} -> {probe['bytes']})")
                if probe.get("sha256") is not None and probe["sha256"] != rec["originalSha256"]:
                    drift_reasons.append(f"sha256 changed ({rec['originalSha256']} -> {probe['sha256']})")
                if drift_reasons:
                    findings.append({
                        "changeType": "SAME_VERSION_SHA_DRIFT",
                        "severity": "high",
                        "item": rec["item"],
                        "tier": rec["tier"],
                        "providerKind": "osgeo",
                        "sourceRepo": rec["sourceRepo"],
                        "pgMajor": pg,
                        "pinnedVersion": pinned_ver,
                        "assetName": rec["assetName"],
                        "pinnedBytes": rec["originalBytes"],
                        "liveBytes": probe.get("bytes"),
                        "pinnedSha256": rec["originalSha256"],
                        "liveSha256": probe.get("sha256"),
                        "reason": "; ".join(drift_reasons),
                    })

        # 2. New stable Windows bundle ZIP check (only actual ZIPs, never .exe-only or source tags)
        entries = listings_by_major.get(pg, [])
        newer_zips = []
        for fn in entries:
            m = osgeo_discover.BUNDLE_ZIP.fullmatch(fn)
            if not m or m.group(1) != pg:
                continue
            ver = m.group(2)
            key = parse_version_tuple(ver)
            if key > pinned_key:
                newer_zips.append((key, ver, fn))
        if newer_zips:
            _, best_ver, best_fn = max(newer_zips)
            findings.append({
                "changeType": "NEW_STABLE_RELEASE",
                "severity": "info",
                "item": rec["item"],
                "tier": rec["tier"],
                "providerKind": "osgeo",
                "sourceRepo": rec["sourceRepo"],
                "pgMajor": pg,
                "pinnedVersion": pinned_ver,
                "detectedVersion": best_ver,
                "detectedAsset": best_fn,
                "releaseUrl": f"{OSGEO_BASES[0]}pg{pg}/{best_fn}",
            })

    return findings


def parse_cybertec_directory(html: str) -> list[tuple[str, str, str, str]]:
    """Return (extension, pg_major, normalized_version, filename) from CYBERTEC HTML index."""
    results = []
    seen = set()
    for m in CYBERTEC_LINK_RE.finditer(html):
        ext, pg, raw_ver = m.group(1).lower(), m.group(2), m.group(3)
        filename = m.group(0).split('"', 2)[1]
        if GIT_SNAPSHOT_RE.search(filename):
            continue
        ver = re.sub(r"^(?:v|REL_?)", "", raw_ver, flags=re.IGNORECASE).replace("_", ".")
        key = (ext, pg, filename)
        if key not in seen:
            seen.add(key)
            results.append((ext, pg, ver, filename))
    return results


def evaluate_cybertec_records(
    records: list[dict],
    listings_by_major: dict[str, list[tuple[str, str, str, str]]],
    *,
    live_checks: dict[str, dict] | None = None,
) -> list[dict]:
    """Check CYBERTEC pinned records for new stable ZIPs and same-version SHA drift."""
    findings: list[dict] = []
    live_checks = live_checks or {}

    for rec in records:
        item = rec["item"]
        pg = rec["pgMajor"]
        pinned_ver = rec["upstreamVersion"]
        pinned_key = parse_version_tuple(pinned_ver)

        probe = live_checks.get(rec["originalProviderUrl"])
        if probe is not None:
            if probe.get("missing"):
                findings.append({
                    "changeType": "PINNED_ASSET_MISSING",
                    "severity": "high",
                    "item": item,
                    "tier": rec["tier"],
                    "providerKind": "cybertec",
                    "sourceRepo": rec["sourceRepo"],
                    "pgMajor": pg,
                    "pinnedVersion": pinned_ver,
                    "assetName": rec["assetName"],
                    "reason": f"Pinned CYBERTEC URL returned HTTP {probe.get('status') or 'error'}",
                })
            else:
                drift_reasons = []
                if probe.get("bytes") is not None and probe["bytes"] != rec["originalBytes"]:
                    drift_reasons.append(f"bytes changed ({rec['originalBytes']} -> {probe['bytes']})")
                if probe.get("sha256") is not None and probe["sha256"] != rec["originalSha256"]:
                    drift_reasons.append(f"sha256 changed ({rec['originalSha256']} -> {probe['sha256']})")
                if drift_reasons:
                    findings.append({
                        "changeType": "SAME_VERSION_SHA_DRIFT",
                        "severity": "high",
                        "item": item,
                        "tier": rec["tier"],
                        "providerKind": "cybertec",
                        "sourceRepo": rec["sourceRepo"],
                        "pgMajor": pg,
                        "pinnedVersion": pinned_ver,
                        "assetName": rec["assetName"],
                        "pinnedBytes": rec["originalBytes"],
                        "liveBytes": probe.get("bytes"),
                        "pinnedSha256": rec["originalSha256"],
                        "liveSha256": probe.get("sha256"),
                        "reason": "; ".join(drift_reasons),
                    })

        newer = []
        for ext, major, ver, fn in listings_by_major.get(pg, []):
            if ext != item or major != pg:
                continue
            key = parse_version_tuple(ver)
            if key > pinned_key:
                newer.append((key, ver, fn))
        if newer:
            _, best_ver, best_fn = max(newer)
            findings.append({
                "changeType": "NEW_STABLE_RELEASE",
                "severity": "info",
                "item": item,
                "tier": rec["tier"],
                "providerKind": "cybertec",
                "sourceRepo": rec["sourceRepo"],
                "pgMajor": pg,
                "pinnedVersion": pinned_ver,
                "detectedVersion": best_ver,
                "detectedAsset": best_fn,
                "releaseUrl": f"{CYBERTEC_BASE_URL}/{pg}/extension/{best_fn}",
            })

    return findings


def build_report(
    *,
    tier: str,
    records: list[dict],
    findings: list[dict],
    warnings: list[str],
    scanned_at: str,
) -> dict:
    sorted_findings = sorted(
        findings,
        key=lambda f: (
            0 if f["severity"] == "high" else 1,
            f["item"],
            str(f.get("pgMajor") or ""),
            f["changeType"],
            str(f.get("detectedTag") or f.get("detectedVersion") or f.get("assetName") or ""),
        ),
    )
    fp_payload = [
        (
            f["changeType"],
            f["item"],
            f.get("pgMajor"),
            f.get("pinnedVersion"),
            f.get("detectedTag") or f.get("detectedVersion"),
            f.get("assetName") or f.get("detectedAsset"),
            f.get("liveSha256"),
        )
        for f in sorted_findings
    ]
    fingerprint = hashlib.sha256(
        json.dumps(fp_payload, sort_keys=True).encode("utf-8")
    ).hexdigest()[:16]

    drift_count = sum(f["changeType"] in ("SAME_VERSION_SHA_DRIFT", "PINNED_ASSET_MISSING") for f in sorted_findings)
    new_count = sum(f["changeType"] == "NEW_STABLE_RELEASE" for f in sorted_findings)

    return {
        "schemaVersion": SCHEMA_REPORT,
        "readOnly": True,
        "autoPrAuthorized": False,
        "autoMergeAuthorized": False,
        "downloadAuthorized": False,
        "publicationAuthorized": False,
        "tier": tier,
        "scannedAt": scanned_at,
        "scannedRecordCount": len(records),
        "scannedItems": sorted({r["item"] for r in records}),
        "hasActionableChanges": bool(sorted_findings),
        "actionableCount": len(sorted_findings),
        "driftCount": drift_count,
        "newReleaseCount": new_count,
        "fingerprint": fingerprint,
        "findings": sorted_findings,
        "warnings": list(warnings),
    }


def render_markdown(report: dict) -> str:
    lines = [
        f"## External Pinned Record Watch (`{report['tier']}` tier, Read-Only)",
        "",
        f"- Scanned pinned records: **{report['scannedRecordCount']}** ({', '.join(f'`{x}`' for x in report['scannedItems'])})",
        f"- Same-version SHA/integrity drift alerts: **{report['driftCount']}**",
        f"- New upstream stable releases detected: **{report['newReleaseCount']}**",
        "- Policy: read-only detection only (no auto-PR, no auto-merge, no signing, no publication)",
        f"- Fingerprint: `{report['fingerprint']}`",
        "",
    ]
    if report["findings"]:
        lines.append("### Findings")
        lines.append("")
        lines.append("| Severity | Type | Item | PG | Pinned | Detected / Detail | Reference |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for f in report["findings"]:
            pg = f.get("pgMajor") or (",".join(f.get("pgMajors", [])) if f.get("pgMajors") else "standalone")
            pinned = f.get("pinnedTag") or f.get("pinnedVersion") or "-"
            if f["changeType"] == "NEW_STABLE_RELEASE":
                detail = f"`{f.get('detectedTag') or f.get('detectedVersion')}`"
                ref = f.get("releaseUrl") or "-"
            else:
                detail = f.get("reason") or f.get("assetName") or "-"
                ref = f"`{f.get('assetName') or '-'}`"
            lines.append(
                f"| `{f['severity']}` | `{f['changeType']}` | `{f['item']}` | {pg} | `{pinned}` | {detail} | {ref} |"
            )
        lines.append("")
        lines.append("### Next Steps (Manual Candidate Intake)")
        lines.append("")
        lines.append(
            "1. For `SAME_VERSION_SHA_DRIFT` or `PINNED_ASSET_MISSING`: investigate immediately (re-download, "
            "compare bundled contents & license files, and refresh pins only after per-version verification).\n"
            "2. For `NEW_STABLE_RELEASE`: open a draft candidate PR with real download SHA-256/byte pins, "
            "`zipProfile` check, and per-version license/contents diff before any admission or signing."
        )
    else:
        lines.append("All monitored external/standalone pins match upstream and have no newer stable releases.")

    if report["warnings"]:
        lines.append("")
        lines.append("### Non-Fatal Fetch Warnings")
        lines.append("")
        for w in report["warnings"]:
            lines.append(f"- {w}")
    lines.append("")
    return "\n".join(lines)


def run_live_scan(
    *,
    root: Path = ROOT,
    tier: str = "all",
    token: str | None = None,
    hash_non_github: bool = False,
) -> dict:
    records = load_pinned_records(root=root, tier=tier)
    findings: list[dict] = []
    warnings: list[str] = []

    # 1. GitHub Releases items
    gh_groups: dict[tuple[str, str], list[dict]] = {}
    for rec in records:
        if rec["providerKind"] == "github":
            gh_groups.setdefault((rec["item"], rec["sourceRepo"]), []).append(rec)
    for (item, repo), group in sorted(gh_groups.items()):
        try:
            releases = fetch_github_releases(repo, token=token)
            known_tags = {r.get("tag_name") for r in releases if isinstance(r, dict)}
            pinned_rel = None
            for rec in group:
                if rec["releaseTag"] not in known_tags:
                    pinned_rel = fetch_github_release_by_tag(repo, rec["releaseTag"], token=token)
                    if pinned_rel:
                        break
            findings.extend(evaluate_github_group(item, repo, group, releases, pinned_tag_release=pinned_rel))
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"GitHub {item} ({repo}): {exc}")

    # 2. OSGeo PostGIS items
    osgeo_recs = [r for r in records if r["providerKind"] == "osgeo"]
    if osgeo_recs:
        listings: dict[str, list[str]] = {}
        live_checks: dict[str, dict] = {}
        for pg in sorted({r["pgMajor"] for r in osgeo_recs}, key=int):
            fetched = False
            last_err = None
            for base in OSGEO_BASES:
                try:
                    html = fetch_html(f"{base}pg{pg}/")
                    listings[pg] = osgeo_discover.parse_listing(html)
                    fetched = True
                    break
                except Exception as exc:  # noqa: BLE001
                    last_err = exc
            if not fetched:
                warnings.append(f"OSGeo listing pg{pg}: {last_err}")
        for rec in osgeo_recs:
            url = rec["originalProviderUrl"]
            try:
                head = probe_http_head(url)
                entry: dict = {"status": head["status"], "bytes": head["contentLength"], "sha256": None}
                if hash_non_github:
                    nbytes, sha = stream_hash_url(url)
                    entry["bytes"] = nbytes
                    entry["sha256"] = sha
                live_checks[url] = entry
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    live_checks[url] = {"missing": True, "status": 404}
                else:
                    warnings.append(f"OSGeo probe {rec['assetName']}: HTTP {exc.code}")
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"OSGeo probe {rec['assetName']}: {exc}")
        findings.extend(evaluate_osgeo_records(osgeo_recs, listings, live_checks=live_checks))

    # 3. CYBERTEC items
    cybertec_recs = [r for r in records if r["providerKind"] == "cybertec"]
    if cybertec_recs:
        c_listings: dict[str, list[tuple[str, str, str, str]]] = {}
        c_checks: dict[str, dict] = {}
        for pg in sorted({r["pgMajor"] for r in cybertec_recs}, key=int):
            try:
                html = fetch_html(f"{CYBERTEC_BASE_URL}/{pg}/extension/")
                c_listings[pg] = parse_cybertec_directory(html)
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"CYBERTEC listing pg{pg}: {exc}")
        for rec in cybertec_recs:
            url = rec["originalProviderUrl"]
            try:
                head = probe_http_head(url)
                entry = {"status": head["status"], "bytes": head["contentLength"], "sha256": None}
                if hash_non_github or (head["contentLength"] is not None and head["contentLength"] <= 5_000_000):
                    nbytes, sha = stream_hash_url(url)
                    entry["bytes"] = nbytes
                    entry["sha256"] = sha
                c_checks[url] = entry
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    c_checks[url] = {"missing": True, "status": 404}
                else:
                    warnings.append(f"CYBERTEC probe {rec['assetName']}: HTTP {exc.code}")
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"CYBERTEC probe {rec['assetName']}: {exc}")
        findings.extend(evaluate_cybertec_records(cybertec_recs, c_listings, live_checks=c_checks))

    scanned_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return build_report(tier=tier, records=records, findings=findings, warnings=warnings, scanned_at=scanned_at)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tier", choices=("daily", "weekly", "all"), default="all")
    parser.add_argument("--hash-non-github", action="store_true",
                        help="Stream-hash non-GitHub pinned URLs (OSGeo/CYBERTEC) to detect in-place same-version SHA-256 drift")
    parser.add_argument("--output-json", type=Path, default=None)
    parser.add_argument("--output-md", type=Path, default=None)
    args = parser.parse_args(argv)

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    report = run_live_scan(root=ROOT, tier=args.tier, token=token, hash_non_github=args.hash_non_github)
    md = render_markdown(report)
    if args.output_json:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.output_md:
        args.output_md.parent.mkdir(parents=True, exist_ok=True)
        args.output_md.write_text(md, encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
