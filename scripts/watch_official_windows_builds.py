#!/usr/bin/env python3
"""Weekly read-only watcher for official Windows builds of self-built extensions.

Strictly read-only metadata discovery:
- Scans upstream GitHub Releases (from identities/*.json upstreamRepository)
  for all self-built extensions in packages/*.json.
- Verifies .zip release assets contain actual Windows binaries (.dll/.exe/.msi/.pyd)
  so Linux-only archives (e.g. .deb wrapped in .zip) are not misclassified.
- Scans known official vendor directories (CYBERTEC Windows public repository,
  OSGeo PostGIS Windows directory).
- Never inspects community/third-party build repositories.
- Never opens PRs, switches catalog entries, or authorizes downloads.
- Emits actionable alerts ONLY when:
  - a new official Windows build is detected (NEW_OFFICIAL_BUILD),
  - an existing official Windows build expands its PostgreSQL major coverage
    compared to the recorded baseline and external/direct-get.json
    (PG_COVERAGE_EXPANDED), or
  - an existing official Windows build catches up to or exceeds the current
    self-built version after previously lagging behind it (VERSION_CAUGHT_UP).
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import struct
import sys
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGES_DIR = ROOT / "packages"
IDENTITIES_DIR = ROOT / "identities"
DIRECT_GET_PATH = ROOT / "external" / "direct-get.json"
BASELINE_PATH = ROOT / "external" / "official-windows-watch-baseline.json"
RUNBOOK_PATH = "docs/official-windows-migration-runbook.md"

SCHEMA_REPORT = "pgextwin-official-windows-watch-report/v1"
SCHEMA_BASELINE = "pgextwin-official-windows-watch-baseline/v1"
USER_AGENT = "Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
ACTIVE_PG_MAJORS = ("15", "16", "17", "18", "19")

CYBERTEC_BASE_URL = "https://repository.cybertec.at/windows/public"
OSGEO_BASE_URL = "https://download-cache.osgeo.org/postgis/windows"

WINDOWS_ARCHIVE_EXTS = (".zip", ".msi", ".exe", ".7z", ".dll")
WINDOWS_BINARY_INNER_EXTS = (".dll", ".exe", ".msi", ".pyd")
NON_WINDOWS_TOKENS = (
    "linux",
    "darwin",
    "macos",
    "osx",
    "freebsd",
    "openbsd",
    "netbsd",
    "solaris",
    "debian",
    "ubuntu",
    "rhel",
    "centos",
    "fedora",
    "alpine",
    "source",
    "src",
    "arm64-apple",
    "aarch64-unknown-linux",
    "x86_64-unknown-linux",
)
WINDOWS_TOKEN_RE = re.compile(
    r"(?:^|[^a-z0-9])(win(?:32|64)?|windows|msvc|mingw|x64|amd64|win-x64|windows-x64|windows-amd64)(?:[^a-z0-9]|$)",
    re.IGNORECASE,
)
EXPLICIT_WINDOWS_TOKEN_RE = re.compile(
    r"(?:^|[^a-z0-9])(win(?:32|64)?|windows|msvc|mingw|win-x64|windows-x64|windows-amd64)(?:[^a-z0-9]|$)",
    re.IGNORECASE,
)
SIGNATURE_EXTS = (".asc", ".sig", ".sigstore.json", ".pem", ".minisig")
PG_MAJOR_PATTERNS = (
    re.compile(r"(?:^|[^a-z0-9])pg[-_]?([12][0-9])(?:[^0-9]|$)", re.IGNORECASE),
    re.compile(r"(?:^|[^a-z0-9])postgresql[-_]?([12][0-9])(?:[^0-9]|$)", re.IGNORECASE),
)
CYBERTEC_LINK_RE = re.compile(
    r'href="([A-Za-z0-9_.-]+-([12][0-9])-public-([A-Za-z0-9_.-]+?)(?:-[0-9]+)?\.zip)"',
    re.IGNORECASE,
)
GIT_SNAPSHOT_RE = re.compile(r"-g[0-9a-f]{7,}", re.IGNORECASE)
OSGEO_LINK_RE = re.compile(
    r'href="(postgis-bundle-pg([12][0-9])-([0-9]+(?:\.[0-9]+)*)x64\.zip)"',
    re.IGNORECASE,
)


def parse_version_tuple(version: str) -> tuple[int, ...]:
    nums = re.findall(r"[0-9]+", str(version or ""))
    return tuple(int(n) for n in nums) if nums else (0,)


def normalize_cybertec_version(raw_tag: str) -> str:
    cleaned = re.sub(r"^(?:v|REL_?)", "", raw_tag, flags=re.IGNORECASE)
    cleaned = cleaned.replace("_", ".")
    return cleaned


def is_windows_binary_asset(asset_name: str) -> bool:
    low = asset_name.lower()
    if not any(low.endswith(ext) for ext in WINDOWS_ARCHIVE_EXTS):
        return False
    if any(low.endswith(ext) for ext in SIGNATURE_EXTS):
        return False
    if any(tok in low for tok in NON_WINDOWS_TOKENS):
        return False
    if "sha256" in low or "checksum" in low or "spdx" in low:
        return False
    return bool(WINDOWS_TOKEN_RE.search(low))


def has_explicit_windows_token(asset_name: str) -> bool:
    return bool(EXPLICIT_WINDOWS_TOKEN_RE.search(asset_name.lower()))


def is_windows_zip_contents(entries: list[str]) -> bool:
    """Return True iff the ZIP entry list contains at least one Windows binary."""
    for entry in entries:
        low = entry.strip().lower()
        if not low or low.endswith("/"):
            continue
        if any(low.endswith(ext) for ext in WINDOWS_BINARY_INNER_EXTS):
            return True
    return False


def parse_zip_central_directory_names(
    buf: bytes,
    buf_start: int = 0,
) -> tuple[list[str] | None, tuple[int, int] | None]:
    """Parse ZIP entry names from a buffer containing the End of Central Directory.

    Returns:
      (names, None) when the Central Directory was parsed from buf.
      (None, (cd_offset, cd_size)) when the EOCD was found but the Central Directory
          lies outside buf and needs a targeted byte-range fetch.
      (None, None) when EOCD is absent or ZIP64 fallback is needed.
    """
    eocd_pos = buf.rfind(b"PK\x05\x06")
    if eocd_pos < 0 or len(buf) - eocd_pos < 22:
        return None, None
    cd_size, cd_offset = struct.unpack_from("<II", buf, eocd_pos + 12)
    if cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF:
        return None, None
    if cd_offset >= buf_start and (cd_offset - buf_start) + cd_size <= len(buf):
        cd = buf[cd_offset - buf_start : cd_offset - buf_start + cd_size]
        return _parse_cd_entries(cd), None
    return None, (cd_offset, cd_size)


def _parse_cd_entries(cd: bytes) -> list[str]:
    names: list[str] = []
    pos = 0
    while pos + 46 <= len(cd):
        if cd[pos : pos + 4] != b"PK\x01\x02":
            break
        fname_len, extra_len, comment_len = struct.unpack_from("<HHH", cd, pos + 28)
        end = pos + 46 + fname_len
        if end > len(cd):
            break
        names.append(cd[pos + 46 : end].decode("utf-8", errors="replace"))
        pos = end + extra_len + comment_len
    return names


def fetch_zip_entry_names(
    url: str,
    size: int | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = 20,
    tail_bytes: int = 65536,
    max_full_bytes: int = 15_000_000,
) -> list[str] | None:
    """Inspect a remote ZIP's entry names using explicit HTTP Range requests."""
    base_headers = {"User-Agent": USER_AGENT}
    if headers:
        base_headers.update(headers)
    try:
        total_size = size if isinstance(size, int) and size > 0 else None
        if total_size is None:
            head_req = urllib.request.Request(url, headers=base_headers, method="HEAD")
            with urllib.request.urlopen(head_req, timeout=timeout) as resp:
                cl = resp.headers.get("Content-Length")
                if cl and cl.isdigit():
                    total_size = int(cl)

        if total_size and total_size > 0:
            start = max(0, total_size - tail_bytes)
            range_headers = dict(base_headers)
            range_headers["Range"] = f"bytes={start}-{total_size - 1}"
            req = urllib.request.Request(url, headers=range_headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = getattr(resp, "status", 200)
                buf = resp.read()
            buf_start = start if status == 206 else 0
            names, needed = parse_zip_central_directory_names(buf, buf_start=buf_start)
            if names is not None:
                return names
            if needed is not None:
                cd_offset, cd_size = needed
                if 0 < cd_size <= max_full_bytes:
                    cd_headers = dict(base_headers)
                    cd_headers["Range"] = f"bytes={cd_offset}-{cd_offset + cd_size - 1}"
                    cd_req = urllib.request.Request(url, headers=cd_headers)
                    with urllib.request.urlopen(cd_req, timeout=timeout) as cd_resp:
                        cd_buf = cd_resp.read()
                    parsed = _parse_cd_entries(cd_buf)
                    if parsed:
                        return parsed

        if total_size is None or total_size <= max_full_bytes:
            req = urllib.request.Request(url, headers=base_headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read(max_full_bytes + 1)
            if len(data) <= max_full_bytes:
                with zipfile.ZipFile(io.BytesIO(data)) as zf:
                    return zf.namelist()
    except Exception:  # noqa: BLE001
        return None
    return None


def extract_pg_majors_from_asset(asset_name: str) -> list[str]:
    found: set[str] = set()
    for pat in PG_MAJOR_PATTERNS:
        for match in pat.finditer(asset_name):
            major = match.group(1)
            if 10 <= int(major) <= 30:
                found.add(major)
    return sorted(found, key=int)


def select_latest_self_built_release(pkg: dict) -> dict:
    """Select the current release from packages/<ext>.json.

    Prefers the release matching top-level ``latestReleaseId`` instead of
    assuming ``releases[0]`` is newest. Falls back to the release with the
    highest package version, newest ``publishedAt``, and widest PG coverage.
    """
    releases = pkg.get("releases") or []
    if not releases:
        return {}
    latest_release_id = pkg.get("latestReleaseId")
    if latest_release_id is not None:
        for rel in releases:
            if rel.get("releaseId") == latest_release_id:
                return rel

    def _release_sort_key(rel: dict) -> tuple[tuple[int, ...], str, int]:
        pkgs = rel.get("packages") or []
        max_ver = max(
            (parse_version_tuple(p.get("version", "")) for p in pkgs),
            default=(0,),
        )
        return (max_ver, str(rel.get("publishedAt") or ""), len(pkgs))

    return max(releases, key=_release_sort_key)


def load_self_built_extensions(root: Path = ROOT) -> list[dict]:
    packages_dir = root / "packages"
    identities_dir = root / "identities"
    extensions: list[dict] = []
    for pkg_path in sorted(packages_dir.glob("*.json")):
        name = pkg_path.stem
        pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
        ident_path = identities_dir / f"{name}.json"
        ident = json.loads(ident_path.read_text(encoding="utf-8")) if ident_path.is_file() else {}
        upstream_repo = ident.get("upstreamRepository") or pkg.get("upstream", {}).get("repository") or ""
        latest_rel = select_latest_self_built_release(pkg)
        latest_pkgs = latest_rel.get("packages") or []
        self_pg_majors = sorted({str(p["pgMajor"]) for p in latest_pkgs if p.get("pgMajor")}, key=int)
        versions = [str(p["version"]) for p in latest_pkgs if p.get("version")]
        self_version = max(versions, key=parse_version_tuple) if versions else ""
        extensions.append(
            {
                "extension": name,
                "upstreamRepository": upstream_repo,
                "selfBuiltVersion": self_version,
                "selfBuiltPgMajors": self_pg_majors,
            }
        )
    return extensions


def load_direct_get_coverage(root: Path = ROOT) -> dict[str, dict]:
    path = root / "external" / "direct-get.json"
    if not path.is_file():
        return {}
    doc = json.loads(path.read_text(encoding="utf-8"))
    by_ext: dict[str, dict] = {}
    for rec in doc.get("records", []):
        if rec.get("latest") is not True:
            continue
        ext = rec["extension"]
        entry = by_ext.setdefault(
            ext,
            {"pgMajors": set(), "versions": set(), "sourceRepo": rec.get("sourceRepo", "")},
        )
        if rec.get("pgMajor"):
            entry["pgMajors"].add(str(rec["pgMajor"]))
        if rec.get("upstreamVersion"):
            entry["versions"].add(str(rec["upstreamVersion"]))
    return {
        ext: {
            "pgMajors": sorted(v["pgMajors"], key=int),
            "versions": sorted(v["versions"], key=parse_version_tuple),
            "sourceRepo": v["sourceRepo"],
        }
        for ext, v in by_ext.items()
    }


def http_get_text(
    url: str,
    headers: dict[str, str] | None = None,
    timeout: int = 20,
    retries: int = 2,
) -> str | None:
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    last_exc: Exception | None = None
    for attempt in range(retries):
        req = urllib.request.Request(url, headers=req_headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            if exc.code in (404, 410):
                return None
            last_exc = exc
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
        if attempt + 1 < retries:
            time.sleep(1.0)
    if last_exc is not None:
        raise last_exc
    return None


def fetch_github_releases(repo: str, token: str | None = None) -> list[dict]:
    url = f"https://api.github.com/repos/{repo}/releases?per_page=10"
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    raw = http_get_text(url, headers=headers)
    if not raw:
        return []
    data = json.loads(raw)
    if not isinstance(data, list):
        return []
    return [r for r in data if not r.get("draft") and not r.get("prerelease")]


def inspect_github_releases(
    repo: str,
    releases: list[dict],
    zip_inspector=None,
) -> dict | None:
    """Inspect stable GitHub releases for official Windows binary assets.

    When ``zip_inspector`` is provided, candidate ``.zip`` assets with a
    ``browser_download_url`` have their entry list inspected to confirm they
    contain Windows binaries (e.g. ``.dll``, ``.exe``, ``.msi``) rather than
    Linux packages (such as ``.deb``).
    """
    for rel in releases:
        assets = rel.get("assets") or []
        candidate_assets = [a for a in assets if is_windows_binary_asset(a.get("name", ""))]
        if not candidate_assets:
            continue

        win_assets: list[str] = []
        for asset in candidate_assets:
            name = asset.get("name", "")
            dl_url = asset.get("browser_download_url") or ""
            if name.lower().endswith(".zip") and zip_inspector is not None and dl_url:
                entries = zip_inspector(dl_url, asset.get("size"))
                if entries is not None:
                    if not is_windows_zip_contents(entries):
                        continue
                elif not has_explicit_windows_token(name):
                    # Ambiguous archive name (e.g. only amd64/x64) could not be verified.
                    continue
            win_assets.append(name)

        if not win_assets:
            continue

        sig_assets = [
            a["name"]
            for a in assets
            if any(a.get("name", "").lower().endswith(ext) for ext in SIGNATURE_EXTS)
        ]
        pg_majors: set[str] = set()
        for name in win_assets:
            pg_majors.update(extract_pg_majors_from_asset(name))
        return {
            "sourceKind": "github-releases",
            "sourceUrl": rel.get("html_url") or f"https://github.com/{repo}/releases",
            "repo": repo,
            "releaseTag": rel.get("tag_name") or "",
            "publishedAt": rel.get("published_at") or "",
            "pgMajors": sorted(pg_majors, key=int),
            "assetNames": sorted(win_assets),
            "signatureAssets": sorted(sig_assets),
        }
    return None


def parse_cybertec_directory(html: str, pg_major: str) -> dict[str, list[dict]]:
    """Parse CYBERTEC official Windows directory HTML for a PG major."""
    by_ext: dict[str, list[dict]] = {}
    for match in CYBERTEC_LINK_RE.finditer(html):
        filename, major, raw_tag = match.group(1), match.group(2), match.group(3)
        if major != pg_major or GIT_SNAPSHOT_RE.search(filename):
            continue
        ext_name = filename.split(f"-{pg_major}-public-")[0]
        version = normalize_cybertec_version(raw_tag)
        by_ext.setdefault(ext_name, []).append(
            {
                "filename": filename,
                "pgMajor": pg_major,
                "version": version,
                "url": f"{CYBERTEC_BASE_URL}/{pg_major}/extension/{filename}",
            }
        )
    return by_ext


def scan_cybertec_directory(
    target_extensions: set[str],
    pg_majors: tuple[str, ...] = ACTIVE_PG_MAJORS,
    fetcher=http_get_text,
) -> dict[str, dict]:
    """Scan CYBERTEC official Windows directory for CYBERTEC-authored extensions."""
    collected: dict[str, dict[str, list[dict]]] = {}
    for pg in pg_majors:
        url = f"{CYBERTEC_BASE_URL}/{pg}/extension/"
        html = fetcher(url)
        if not html:
            continue
        parsed = parse_cybertec_directory(html, pg)
        for ext, rows in parsed.items():
            if ext in target_extensions:
                collected.setdefault(ext, {})[pg] = rows

    results: dict[str, dict] = {}
    for ext, by_pg in sorted(collected.items()):
        pgs = sorted(by_pg.keys(), key=int)
        latest_assets: list[str] = []
        versions: set[str] = set()
        for pg in pgs:
            best = max(by_pg[pg], key=lambda r: (parse_version_tuple(r["version"]), r["filename"]))
            latest_assets.append(best["filename"])
            versions.add(best["version"])
        best_version = max(versions, key=parse_version_tuple) if versions else ""
        results[ext] = {
            "sourceKind": "official-directory:cybertec",
            "sourceUrl": f"{CYBERTEC_BASE_URL}/",
            "releaseTag": best_version,
            "pgMajors": pgs,
            "assetNames": sorted(latest_assets),
            "signatureAssets": [],
        }
    return results


def parse_osgeo_directory(html: str, pg_major: str) -> list[dict]:
    rows: list[dict] = []
    for match in OSGEO_LINK_RE.finditer(html):
        filename, major, version = match.group(1), match.group(2), match.group(3)
        if major != pg_major:
            continue
        rows.append(
            {
                "filename": filename,
                "pgMajor": pg_major,
                "version": version,
                "url": f"{OSGEO_BASE_URL}/pg{pg_major}/{filename}",
            }
        )
    return rows


def scan_osgeo_directory(
    pg_majors: tuple[str, ...] = ACTIVE_PG_MAJORS,
    fetcher=http_get_text,
) -> dict[str, dict]:
    by_pg: dict[str, list[dict]] = {}
    for pg in pg_majors:
        url = f"{OSGEO_BASE_URL}/pg{pg}/"
        html = fetcher(url)
        if not html:
            continue
        rows = parse_osgeo_directory(html, pg)
        if rows:
            by_pg[pg] = rows
    if not by_pg:
        return {}
    pgs = sorted(by_pg.keys(), key=int)
    latest_assets = []
    versions = set()
    for pg in pgs:
        best = max(by_pg[pg], key=lambda r: (parse_version_tuple(r["version"]), r["filename"]))
        latest_assets.append(best["filename"])
        versions.add(best["version"])
    return {
        "postgis": {
            "sourceKind": "official-directory:osgeo",
            "sourceUrl": f"{OSGEO_BASE_URL}/",
            "releaseTag": max(versions, key=parse_version_tuple),
            "pgMajors": pgs,
            "assetNames": sorted(latest_assets),
            "signatureAssets": [],
        }
    }


def extract_official_version(sources: list[dict]) -> str:
    """Return the highest version string among observed/baseline source entries."""
    tags = [
        str(s.get("releaseTag") or "").strip()
        for s in sources
        if parse_version_tuple(str(s.get("releaseTag") or "")) > (0,)
    ]
    if not tags:
        return ""
    return max(tags, key=parse_version_tuple)


def merge_observations(
    extensions: list[dict],
    gh_by_repo: dict[str, dict | None],
    cybertec_by_ext: dict[str, dict],
) -> dict[str, dict]:
    """Merge official Windows build observations per self-built extension."""
    observed: dict[str, dict] = {}
    for item in extensions:
        ext = item["extension"]
        repo = item["upstreamRepository"]
        sources: list[dict] = []
        gh_obs = gh_by_repo.get(repo.lower()) if repo else None
        if gh_obs:
            sources.append(gh_obs)
        cyb_obs = cybertec_by_ext.get(ext)
        if cyb_obs:
            sources.append(cyb_obs)
        if not sources:
            continue
        all_pgs = sorted({pg for s in sources for pg in s.get("pgMajors", [])}, key=int)
        observed[ext] = {
            "extension": ext,
            "upstreamRepository": repo,
            "selfBuiltVersion": item["selfBuiltVersion"],
            "selfBuiltPgMajors": item["selfBuiltPgMajors"],
            "officialVersion": extract_official_version(sources),
            "officialPgMajors": all_pgs,
            "sources": sources,
        }
    return observed


def evaluate_changes(
    observed: dict[str, dict],
    baseline: dict,
    direct_get_coverage: dict[str, dict],
) -> dict:
    """Compare live official observations against baseline and direct-get.json.

    Triggers ONLY on:
    - NEW_OFFICIAL_BUILD: extension not in baseline['knownOfficial']
    - PG_COVERAGE_EXPANDED: new PG major(s) detected beyond baseline['knownOfficial'][ext]['pgMajors']
      AND beyond what is already in external/direct-get.json.
    - VERSION_CAUGHT_UP: baseline official version was behind the current self-built version,
      live official version has caught up to or exceeded the self-built version, and that
      version is not already adopted in external/direct-get.json.
    - PG_COVERAGE_AND_VERSION_CAUGHT_UP: both PG coverage expansion and version catch-up
      occurred simultaneously.
    """
    known = baseline.get("knownOfficial", {})
    findings: list[dict] = []
    unchanged: list[str] = []

    for ext, obs in sorted(observed.items()):
        obs_pgs = set(obs.get("officialPgMajors", []))
        obs_ver = str(obs.get("officialVersion") or extract_official_version(obs.get("sources") or []))
        self_ver = str(obs.get("selfBuiltVersion") or "")
        direct_entry = direct_get_coverage.get(ext, {})
        adopted_pgs = set(direct_entry.get("pgMajors", []))
        adopted_vers = direct_entry.get("versions") or []
        adopted_max_ver = max(adopted_vers, key=parse_version_tuple) if adopted_vers else ""
        base_entry = known.get(ext)
        if base_entry is None:
            findings.append(
                {
                    "extension": ext,
                    "changeType": "NEW_OFFICIAL_BUILD",
                    "upstreamRepository": obs["upstreamRepository"],
                    "selfBuiltVersion": self_ver,
                    "selfBuiltPgMajors": obs["selfBuiltPgMajors"],
                    "detectedOfficialVersion": obs_ver,
                    "detectedPgMajors": sorted(obs_pgs, key=int),
                    "newPgMajors": sorted(obs_pgs - adopted_pgs, key=int),
                    "adoptedExternalPgMajors": sorted(adopted_pgs, key=int),
                    "versionCaughtUp": bool(
                        self_ver
                        and obs_ver
                        and parse_version_tuple(obs_ver) >= parse_version_tuple(self_ver)
                    ),
                    "sources": obs["sources"],
                }
            )
            continue

        base_pgs = set(base_entry.get("pgMajors", []))
        base_ver = str(
            base_entry.get("officialVersion")
            or extract_official_version(base_entry.get("sources") or [])
        )
        expanded = sorted(obs_pgs - base_pgs - adopted_pgs, key=int)

        self_tuple = parse_version_tuple(self_ver)
        base_tuple = parse_version_tuple(base_ver)
        obs_tuple = parse_version_tuple(obs_ver)
        adopted_tuple = parse_version_tuple(adopted_max_ver) if adopted_max_ver else (0,)
        caught_up = (
            self_tuple > (0,)
            and base_tuple > (0,)
            and obs_tuple > (0,)
            and base_tuple < self_tuple
            and obs_tuple >= self_tuple
            and adopted_tuple < obs_tuple
        )

        if expanded or caught_up:
            if expanded and caught_up:
                change_type = "PG_COVERAGE_AND_VERSION_CAUGHT_UP"
            elif expanded:
                change_type = "PG_COVERAGE_EXPANDED"
            else:
                change_type = "VERSION_CAUGHT_UP"
            findings.append(
                {
                    "extension": ext,
                    "changeType": change_type,
                    "upstreamRepository": obs["upstreamRepository"],
                    "selfBuiltVersion": self_ver,
                    "selfBuiltPgMajors": obs["selfBuiltPgMajors"],
                    "baselineOfficialVersion": base_ver,
                    "detectedOfficialVersion": obs_ver,
                    "baselinePgMajors": sorted(base_pgs, key=int),
                    "detectedPgMajors": sorted(obs_pgs, key=int),
                    "newPgMajors": expanded,
                    "adoptedExternalPgMajors": sorted(adopted_pgs, key=int),
                    "versionCaughtUp": caught_up,
                    "sources": obs["sources"],
                }
            )
        else:
            unchanged.append(ext)

    fingerprint_payload = [
        (
            f["extension"],
            f["changeType"],
            f["newPgMajors"],
            f.get("detectedOfficialVersion", ""),
            [s.get("releaseTag") for s in f["sources"]],
        )
        for f in findings
    ]
    fingerprint = hashlib.sha256(
        json.dumps(fingerprint_payload, sort_keys=True).encode("utf-8")
    ).hexdigest()[:16]

    return {
        "schemaVersion": SCHEMA_REPORT,
        "readOnly": True,
        "autoPrAuthorized": False,
        "autoSwitchAuthorized": False,
        "hasActionableChanges": bool(findings),
        "fingerprint": fingerprint,
        "actionableCount": len(findings),
        "unchangedKnownCount": len(unchanged),
        "findings": findings,
        "unchangedKnown": unchanged,
    }


def summarize_provider_result(
    *,
    targets_scanned: int,
    detected_count: int,
    errors: list[str],
    skipped: bool = False,
) -> dict:
    if skipped:
        status = "SKIPPED"
    elif errors and targets_scanned > 0 and len(errors) < targets_scanned:
        status = "PARTIAL"
    elif errors:
        status = "ERROR"
    else:
        status = "OK"
    return {
        "status": status,
        "targetsScanned": targets_scanned,
        "detectedCount": detected_count,
        "errorCount": len(errors),
        "errors": list(errors),
    }


def render_markdown_report(
    report: dict,
    scanned_count: int,
    errors: list[str],
    provider_results: dict[str, dict] | None = None,
) -> str:
    lines = [
        "## Official Windows Build Watch (Read-Only)",
        "",
        f"- Scanned self-built extensions: **{scanned_count}**",
        f"- Known official Windows builds (unchanged): **{report['unchangedKnownCount']}**",
        f"- Actionable findings (new official build, PG coverage expansion, or version catch-up): **{report['actionableCount']}**",
        f"- Policy: read-only detection only (no auto-PR, no auto-switch; community builds excluded)",
        f"- Runbook: `{RUNBOOK_PATH}`",
        f"- Fingerprint: `{report['fingerprint']}`",
        "",
    ]
    if report["findings"]:
        lines.append("### Actionable Findings")
        lines.append("")
        lines.append("| Extension | Change | Upstream | Self-Built | Official | Detected PG | New PG | Source |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for f in report["findings"]:
            det_pg = ", ".join(f["detectedPgMajors"]) or "(unspecified)"
            new_pg = ", ".join(f["newPgMajors"]) or "-"
            self_v = f.get("selfBuiltVersion") or "-"
            off_v = f.get("detectedOfficialVersion") or "-"
            src_summary = "; ".join(
                f"{s['sourceKind']} ({s.get('releaseTag') or 'dir'})" for s in f["sources"]
            )
            lines.append(
                f"| `{f['extension']}` | `{f['changeType']}` | `{f['upstreamRepository']}` | `{self_v}` | `{off_v}` | {det_pg} | {new_pg} | {src_summary} |"
            )
        lines.append("")
        lines.append("### Next Steps (Manual Gate Review)")
        lines.append("")
        lines.append(
            f"Review each candidate against the 5 adoption gates in `{RUNBOOK_PATH}` "
            "(official provenance, per-version license evidence, version/PG coverage, "
            "real ZIP SHA-256/size/structure, and upstream signature verification when available)."
        )
    else:
        lines.append(
            "No new official Windows builds, PostgreSQL major coverage expansions, or version catch-ups detected."
        )

    providers = provider_results if provider_results is not None else report.get("providerResults")
    if providers:
        lines.append("")
        lines.append("### Provider Scan Results")
        lines.append("")
        lines.append("| Provider | Status | Targets | Detected | Errors |")
        lines.append("| --- | --- | ---: | ---: | ---: |")
        for prov_name in sorted(providers):
            pr = providers[prov_name]
            lines.append(
                f"| `{prov_name}` | `{pr['status']}` | {pr['targetsScanned']} | {pr['detectedCount']} | {pr['errorCount']} |"
            )

    if errors:
        lines.append("")
        lines.append("### Non-Fatal Fetch Warnings")
        lines.append("")
        for err in errors:
            lines.append(f"- {err}")
    lines.append("")
    return "\n".join(lines)


def build_baseline_document(
    observed: dict[str, dict],
    scanned_at: str,
    existing_baseline: dict | None = None,
) -> dict:
    existing_known = (existing_baseline or {}).get("knownOfficial", {})
    known: dict[str, dict] = {}
    for ext, obs in sorted(observed.items()):
        entry: dict = {
            "upstreamRepository": obs["upstreamRepository"],
            "officialVersion": obs.get("officialVersion") or extract_official_version(obs.get("sources") or []),
            "pgMajors": obs["officialPgMajors"],
            "sources": [
                {
                    "sourceKind": s["sourceKind"],
                    "releaseTag": s.get("releaseTag", ""),
                    "pgMajors": s.get("pgMajors", []),
                }
                for s in obs["sources"]
            ],
        }
        prev = existing_known.get(ext, {})
        if prev.get("holdReason"):
            entry["holdReason"] = prev["holdReason"]
        known[ext] = entry
    return {
        "schemaVersion": SCHEMA_BASELINE,
        "readOnly": True,
        "updatedAt": scanned_at,
        "notes": (
            "Baseline of known official Windows builds for self-built extensions. "
            "Weekly watcher reports only new official detections, PG major coverage expansions, "
            "or official version catch-ups (>= self-built version). "
            "ZIP assets are inspected for Windows binaries (.dll/.exe/.msi/.pyd) to prevent Linux .deb false positives."
        ),
        "knownOfficial": known,
    }


def run_live_scan(
    root: Path = ROOT,
    token: str | None = None,
    include_osgeo: bool = True,
    provider_results_out: dict[str, dict] | None = None,
) -> tuple[list[dict], dict[str, dict], list[str]]:
    extensions = load_self_built_extensions(root)
    errors: list[str] = []

    # 1. Upstream GitHub Releases (deduplicated by repo)
    gh_by_repo: dict[str, dict | None] = {}
    gh_errors: list[str] = []
    unique_repos = sorted({e["upstreamRepository"] for e in extensions if e["upstreamRepository"]})
    for repo in unique_repos:
        try:
            releases = fetch_github_releases(repo, token=token)
            gh_by_repo[repo.lower()] = inspect_github_releases(
                repo,
                releases,
                zip_inspector=fetch_zip_entry_names,
            )
        except Exception as exc:  # noqa: BLE001
            msg = f"GitHub Releases {repo}: {exc}"
            gh_errors.append(msg)
            errors.append(msg)
            gh_by_repo[repo.lower()] = None

    # 2. Known official vendor directories: CYBERTEC
    cybertec_targets = {
        e["extension"]
        for e in extensions
        if e["upstreamRepository"].lower().startswith("cybertec-postgresql/")
    }
    cybertec_by_ext: dict[str, dict] = {}
    cybertec_errors: list[str] = []
    if cybertec_targets:
        try:
            cybertec_by_ext = scan_cybertec_directory(cybertec_targets)
        except Exception as exc:  # noqa: BLE001
            msg = f"CYBERTEC official directory: {exc}"
            cybertec_errors.append(msg)
            errors.append(msg)

    # 3. Known official vendor directories: OSGeo (read-only health/reference)
    osgeo_by_ext: dict[str, dict] = {}
    osgeo_errors: list[str] = []
    if include_osgeo:
        try:
            osgeo_by_ext = scan_osgeo_directory()
        except Exception as exc:  # noqa: BLE001
            msg = f"OSGeo official directory: {exc}"
            osgeo_errors.append(msg)
            errors.append(msg)

    if provider_results_out is not None:
        provider_results_out.clear()
        provider_results_out["github-releases"] = summarize_provider_result(
            targets_scanned=len(unique_repos),
            detected_count=sum(1 for v in gh_by_repo.values() if v is not None),
            errors=gh_errors,
            skipped=len(unique_repos) == 0,
        )
        provider_results_out["cybertec"] = summarize_provider_result(
            targets_scanned=len(cybertec_targets),
            detected_count=len(cybertec_by_ext),
            errors=cybertec_errors,
            skipped=len(cybertec_targets) == 0,
        )
        provider_results_out["osgeo"] = summarize_provider_result(
            targets_scanned=1 if include_osgeo else 0,
            detected_count=len(osgeo_by_ext),
            errors=osgeo_errors,
            skipped=not include_osgeo,
        )

    observed = merge_observations(extensions, gh_by_repo, cybertec_by_ext)
    return extensions, observed, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, default=BASELINE_PATH)
    parser.add_argument("--output-json", type=Path, default=None)
    parser.add_argument("--output-md", type=Path, default=None)
    parser.add_argument("--write-baseline", action="store_true")
    args = parser.parse_args(argv)

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    provider_results: dict[str, dict] = {}
    extensions, observed, errors = run_live_scan(
        ROOT, token=token, provider_results_out=provider_results
    )
    scanned_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if args.write_baseline:
        existing_baseline = (
            json.loads(args.baseline.read_text(encoding="utf-8"))
            if args.baseline.is_file()
            else None
        )
        baseline_doc = build_baseline_document(
            observed,
            scanned_at,
            existing_baseline=existing_baseline,
        )
        args.baseline.write_text(json.dumps(baseline_doc, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote baseline with {len(baseline_doc['knownOfficial'])} known official entries to {args.baseline}")
        if errors:
            print("Warnings:", errors, file=sys.stderr)
        return 0

    baseline = (
        json.loads(args.baseline.read_text(encoding="utf-8"))
        if args.baseline.is_file()
        else {"schemaVersion": SCHEMA_BASELINE, "knownOfficial": {}}
    )
    direct_get = load_direct_get_coverage(ROOT)
    report = evaluate_changes(observed, baseline, direct_get)
    report["scannedAt"] = scanned_at
    report["scannedSelfBuiltCount"] = len(extensions)
    report["providerResults"] = provider_results
    report["warnings"] = errors

    md = render_markdown_report(report, len(extensions), errors, provider_results=provider_results)
    if args.output_json:
        args.output_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.output_md:
        args.output_md.write_text(md, encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
