#!/usr/bin/env python3
"""Weekly read-only watcher for official Windows builds of self-built extensions.

Strictly read-only metadata discovery:
- Scans upstream GitHub Releases (from identities/*.json upstreamRepository)
  for all self-built extensions in packages/*.json.
- Scans known official vendor directories (CYBERTEC Windows public repository,
  OSGeo PostGIS Windows directory).
- Never inspects community/third-party build repositories.
- Never opens PRs, switches catalog entries, or authorizes downloads.
- Emits actionable alerts ONLY when a new official Windows build is detected
  or when an existing official Windows build expands its PostgreSQL major
  coverage compared to the recorded baseline and external/direct-get.json.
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
import urllib.request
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


def extract_pg_majors_from_asset(asset_name: str) -> list[str]:
    found: set[str] = set()
    for pat in PG_MAJOR_PATTERNS:
        for match in pat.finditer(asset_name):
            major = match.group(1)
            if 10 <= int(major) <= 30:
                found.add(major)
    return sorted(found, key=int)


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
        releases = pkg.get("releases") or []
        latest_rel = releases[0] if releases else {}
        latest_pkgs = latest_rel.get("packages") or []
        self_pg_majors = sorted({str(p["pgMajor"]) for p in latest_pkgs if p.get("pgMajor")}, key=int)
        self_version = latest_pkgs[0].get("version", "") if latest_pkgs else ""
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


def inspect_github_releases(repo: str, releases: list[dict]) -> dict | None:
    """Inspect stable GitHub releases for official Windows binary assets."""
    for rel in releases:
        assets = rel.get("assets") or []
        win_assets = [a["name"] for a in assets if is_windows_binary_asset(a.get("name", ""))]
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
    """
    known = baseline.get("knownOfficial", {})
    findings: list[dict] = []
    unchanged: list[str] = []

    for ext, obs in sorted(observed.items()):
        obs_pgs = set(obs.get("officialPgMajors", []))
        adopted_pgs = set(direct_get_coverage.get(ext, {}).get("pgMajors", []))
        base_entry = known.get(ext)
        if base_entry is None:
            findings.append(
                {
                    "extension": ext,
                    "changeType": "NEW_OFFICIAL_BUILD",
                    "upstreamRepository": obs["upstreamRepository"],
                    "selfBuiltVersion": obs["selfBuiltVersion"],
                    "selfBuiltPgMajors": obs["selfBuiltPgMajors"],
                    "detectedPgMajors": sorted(obs_pgs, key=int),
                    "newPgMajors": sorted(obs_pgs - adopted_pgs, key=int),
                    "adoptedExternalPgMajors": sorted(adopted_pgs, key=int),
                    "sources": obs["sources"],
                }
            )
            continue

        base_pgs = set(base_entry.get("pgMajors", []))
        expanded = sorted(obs_pgs - base_pgs - adopted_pgs, key=int)
        if expanded:
            findings.append(
                {
                    "extension": ext,
                    "changeType": "PG_COVERAGE_EXPANDED",
                    "upstreamRepository": obs["upstreamRepository"],
                    "selfBuiltVersion": obs["selfBuiltVersion"],
                    "selfBuiltPgMajors": obs["selfBuiltPgMajors"],
                    "baselinePgMajors": sorted(base_pgs, key=int),
                    "detectedPgMajors": sorted(obs_pgs, key=int),
                    "newPgMajors": expanded,
                    "adoptedExternalPgMajors": sorted(adopted_pgs, key=int),
                    "sources": obs["sources"],
                }
            )
        else:
            unchanged.append(ext)

    fingerprint_payload = [
        (f["extension"], f["changeType"], f["newPgMajors"], [s.get("releaseTag") for s in f["sources"]])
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


def render_markdown_report(report: dict, scanned_count: int, errors: list[str]) -> str:
    lines = [
        "## Official Windows Build Watch (Read-Only)",
        "",
        f"- Scanned self-built extensions: **{scanned_count}**",
        f"- Known official Windows builds (unchanged): **{report['unchangedKnownCount']}**",
        f"- Actionable findings (new official build or PG coverage expansion): **{report['actionableCount']}**",
        f"- Policy: read-only detection only (no auto-PR, no auto-switch; community builds excluded)",
        f"- Runbook: `{RUNBOOK_PATH}`",
        f"- Fingerprint: `{report['fingerprint']}`",
        "",
    ]
    if report["findings"]:
        lines.append("### Actionable Findings")
        lines.append("")
        lines.append("| Extension | Change | Upstream | Detected PG | New PG | Source |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for f in report["findings"]:
            det_pg = ", ".join(f["detectedPgMajors"]) or "(unspecified)"
            new_pg = ", ".join(f["newPgMajors"]) or "(unspecified)"
            src_summary = "; ".join(
                f"{s['sourceKind']} ({s.get('releaseTag') or 'dir'})" for s in f["sources"]
            )
            lines.append(
                f"| `{f['extension']}` | `{f['changeType']}` | `{f['upstreamRepository']}` | {det_pg} | {new_pg} | {src_summary} |"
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
        lines.append("No new official Windows builds or PostgreSQL major coverage expansions detected.")

    if errors:
        lines.append("")
        lines.append("### Non-Fatal Fetch Warnings")
        lines.append("")
        for err in errors:
            lines.append(f"- {err}")
    lines.append("")
    return "\n".join(lines)


def build_baseline_document(observed: dict[str, dict], scanned_at: str) -> dict:
    known: dict[str, dict] = {}
    for ext, obs in sorted(observed.items()):
        known[ext] = {
            "upstreamRepository": obs["upstreamRepository"],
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
    return {
        "schemaVersion": SCHEMA_BASELINE,
        "readOnly": True,
        "updatedAt": scanned_at,
        "notes": "Baseline of known official Windows builds for self-built extensions. Weekly watcher reports only new official detections or PG major coverage expansions.",
        "knownOfficial": known,
    }


def run_live_scan(
    root: Path = ROOT,
    token: str | None = None,
    include_osgeo: bool = True,
) -> tuple[list[dict], dict[str, dict], list[str]]:
    extensions = load_self_built_extensions(root)
    errors: list[str] = []

    # 1. Upstream GitHub Releases (deduplicated by repo)
    gh_by_repo: dict[str, dict | None] = {}
    unique_repos = sorted({e["upstreamRepository"] for e in extensions if e["upstreamRepository"]})
    for repo in unique_repos:
        try:
            releases = fetch_github_releases(repo, token=token)
            gh_by_repo[repo.lower()] = inspect_github_releases(repo, releases)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"GitHub Releases {repo}: {exc}")
            gh_by_repo[repo.lower()] = None

    # 2. Known official vendor directories: CYBERTEC
    cybertec_targets = {
        e["extension"]
        for e in extensions
        if e["upstreamRepository"].lower().startswith("cybertec-postgresql/")
    }
    cybertec_by_ext: dict[str, dict] = {}
    if cybertec_targets:
        try:
            cybertec_by_ext = scan_cybertec_directory(cybertec_targets)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"CYBERTEC official directory: {exc}")

    # 3. Known official vendor directories: OSGeo (read-only health/reference)
    if include_osgeo:
        try:
            scan_osgeo_directory()
        except Exception as exc:  # noqa: BLE001
            errors.append(f"OSGeo official directory: {exc}")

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
    extensions, observed, errors = run_live_scan(ROOT, token=token)
    scanned_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if args.write_baseline:
        baseline_doc = build_baseline_document(observed, scanned_at)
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
    report["warnings"] = errors

    md = render_markdown_report(report, len(extensions), errors)
    if args.output_json:
        args.output_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.output_md:
        args.output_md.write_text(md, encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
