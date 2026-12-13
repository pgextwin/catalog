#!/usr/bin/env python3
"""Live Pages fetch and fixed-asset 3-point integrity verification (F21-10 / X-10).

Derives the fixed pilot asset set directly from the repository package ledgers
(never hardcoding release tags, asset names, or SHA-256 digests), then verifies:
  1. Live Pages manifest.json catalogCommit matches the latest successful
     pages-deploy.yml Run head_sha.
  2. Live ja/index.html and en/index.html bytes match manifest.json files entries.
  3. Target extension download link sets extracted from ja/index.html and
     en/index.html match each other and exactly match the derived fixed asset set.
  4. GitHub API asset metadata (id, name, digest, size) matches ledger sha256.
  5. Live-downloaded ZIP bytes match both ledger sha256 / API digest and API size
     (3-point match).

All verification logic lives in pure functions for deterministic offline unit tests;
network I/O is isolated in the thin CLI wrapper.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

if __package__:
    from . import package_ledger
else:
    import package_ledger


SCHEMA_VERSION = 1
VERIFICATION_ID = "X-10"
STATUS_VERIFIED = "PAGES_LIVE_FETCH_VERIFIED"
STATUS_MISMATCH = "PAGES_LIVE_FETCH_MISMATCH"
DEFAULT_PILOT_EXTENSIONS = ("pg_permissions", "pg_bigm", "pgaudit")
DEFAULT_SITE_BASE_URL = "https://pgextwin.github.io/catalog/"
DEPLOY_WORKFLOW_FILE = "pages-deploy.yml"

_DOWNLOAD_URL_RE = re.compile(
    r"^https://github\.com/([^/]+/[^/]+)/releases/download/(.+)/([^/]+)$"
)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_positive_int(value: object) -> bool:
    return type(value) is int and value > 0


def _is_commit_sha(value: object) -> bool:
    return isinstance(value, str) and bool(package_ledger.COMMIT.fullmatch(value))


def derive_fixed_asset_set(
    repo_root: Path,
    extensions: tuple[str, ...] | list[str] = DEFAULT_PILOT_EXTENSIONS,
) -> list[dict]:
    """Derive the fixed Release/asset set from the latest ledger row of each target extension."""
    if not extensions:
        raise ValueError("extensions must be non-empty")
    pkg_dir = repo_root / package_ledger.DIRECTORY
    fixed: list[dict] = []
    for ext in extensions:
        ledger = package_ledger.read_record(pkg_dir / f"{ext}.json")
        package_ledger.validate_ledger_semantics(ledger, expected_name=ext)
        latest = package_ledger.current_release(ledger)
        src = package_ledger.resolve_release_source(ledger, latest)
        tag = latest["releaseTag"]
        for pkg in latest["packages"]:
            asset = pkg["asset"]
            fixed.append({
                "extension": ext,
                "repository": src.repository,
                "repositoryId": src.repository_id,
                "releaseId": latest["releaseId"],
                "releaseTag": tag,
                "publishedAt": latest["publishedAt"],
                "pgMajor": pkg["pgMajor"],
                "version": pkg["version"],
                "asset": asset,
                "assetId": pkg["assetId"],
                "sha256": pkg["sha256"],
                "downloadUrl": f"https://github.com/{src.repository}/releases/download/{tag}/{asset}",
            })
    return fixed


class _AnchorHrefCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "a":
            return
        for key, value in attrs:
            if key.lower() == "href" and isinstance(value, str):
                self.hrefs.append(value)


def extract_target_download_links(html_bytes: bytes, target_extensions: set[str] | frozenset[str]) -> set[str]:
    """Extract ZIP release download URLs belonging to target_extensions from an HTML document."""
    parser = _AnchorHrefCollector()
    parser.feed(html_bytes.decode("utf-8"))
    parser.close()

    matched: set[str] = set()
    prefixes = tuple(f"{ext}-" for ext in sorted(target_extensions))
    for href in parser.hrefs:
        m = _DOWNLOAD_URL_RE.fullmatch(href)
        if not m:
            continue
        asset_name = m.group(3)
        if asset_name.endswith(".zip") and asset_name.startswith(prefixes):
            matched.add(href)
    return matched


def verify_pages_live_fetch(
    *,
    fixed_assets: list[dict],
    manifest: dict,
    deploy_run: dict,
    ja_html: bytes,
    en_html: bytes,
    api_assets: dict[int, dict],
    downloaded_bytes: dict[int, bytes],
    site_base_url: str = DEFAULT_SITE_BASE_URL,
) -> dict:
    """Pure verification core for live Pages manifest, bilingual links, API metadata, and ZIP bytes."""
    mismatches: list[dict] = []

    def add_mismatch(code: str, detail: str, **extra: object) -> None:
        entry: dict[str, object] = {"code": code, "detail": detail}
        entry.update(extra)
        mismatches.append(entry)

    if not isinstance(fixed_assets, list) or not fixed_assets:
        add_mismatch("C3_FIXED_SET_EMPTY", "Derived fixed asset set is empty")
    if type(manifest) is not dict:
        add_mismatch("C3_MANIFEST_INVALID", "manifest.json must be a JSON object")
        manifest = {}
    if type(deploy_run) is not dict:
        add_mismatch("C3_PAGES_DEPLOY_COMMIT_MISMATCH", "deploy_run must be a JSON object")
        deploy_run = {}

    catalog_commit = manifest.get("catalogCommit")
    deploy_head_sha = deploy_run.get("head_sha")
    if (
        not _is_commit_sha(catalog_commit)
        or not _is_commit_sha(deploy_head_sha)
        or catalog_commit != deploy_head_sha
        or deploy_run.get("status") != "completed"
        or deploy_run.get("conclusion") != "success"
    ):
        add_mismatch(
            "C3_PAGES_DEPLOY_COMMIT_MISMATCH",
            f"manifest catalogCommit ({catalog_commit!r}) does not match successful deploy run "
            f"head_sha ({deploy_head_sha!r}, status={deploy_run.get('status')!r}, "
            f"conclusion={deploy_run.get('conclusion')!r})",
        )

    files = manifest.get("files") if isinstance(manifest.get("files"), dict) else {}
    ja_sha = sha256_hex(ja_html)
    en_sha = sha256_hex(en_html)
    for rel_path, raw_bytes, actual_sha in (
        ("ja/index.html", ja_html, ja_sha),
        ("en/index.html", en_html, en_sha),
    ):
        entry = files.get(rel_path)
        if (
            type(entry) is not dict
            or entry.get("sha256") != actual_sha
            or type(entry.get("bytes")) is not int
            or entry.get("bytes") != len(raw_bytes)
        ):
            add_mismatch(
                "C3_PAGES_HTML_MANIFEST_MISMATCH",
                f"{rel_path} bytes/sha256 do not match manifest.json files entry",
                path=rel_path,
                expected=entry,
                actual={"bytes": len(raw_bytes), "sha256": actual_sha},
            )

    target_extensions = {item["extension"] for item in fixed_assets if isinstance(item, dict) and "extension" in item}
    expected_urls = {item["downloadUrl"] for item in fixed_assets if isinstance(item, dict) and "downloadUrl" in item}

    ja_links = extract_target_download_links(ja_html, target_extensions)
    en_links = extract_target_download_links(en_html, target_extensions)

    if ja_links != en_links:
        add_mismatch(
            "C3_PAGES_LOCALE_LINK_MISMATCH",
            "ja/index.html and en/index.html target download link sets differ",
            jaOnly=sorted(ja_links - en_links),
            enOnly=sorted(en_links - ja_links),
        )
    if ja_links != expected_urls or en_links != expected_urls:
        add_mismatch(
            "C3_PAGES_LINK_SET_MISMATCH",
            "Bilingual target download links do not match derived fixed asset set",
            jaMissing=sorted(expected_urls - ja_links),
            jaExtra=sorted(ja_links - expected_urls),
            enMissing=sorted(expected_urls - en_links),
            enExtra=sorted(en_links - expected_urls),
        )

    asset_results: list[dict] = []
    for item in fixed_assets:
        aid = item["assetId"]
        expected_sha = item["sha256"]
        expected_name = item["asset"]
        api_meta = api_assets.get(aid) if isinstance(api_assets, dict) else None
        raw = downloaded_bytes.get(aid) if isinstance(downloaded_bytes, dict) else None

        api_digest_ok = False
        api_size = None
        api_digest = None
        if (
            type(api_meta) is dict
            and api_meta.get("id") == aid
            and api_meta.get("name") == expected_name
            and _is_positive_int(api_meta.get("size"))
            and api_meta.get("digest") == f"sha256:{expected_sha}"
        ):
            api_digest_ok = True
            api_size = api_meta["size"]
            api_digest = api_meta["digest"]
        else:
            api_size = api_meta.get("size") if isinstance(api_meta, dict) else None
            api_digest = api_meta.get("digest") if isinstance(api_meta, dict) else None
            add_mismatch(
                "C3_API_DIGEST_MISMATCH",
                f"GitHub API asset metadata disagrees with ledger for {expected_name} (assetId={aid})",
                extension=item["extension"],
                asset=expected_name,
                assetId=aid,
                expectedSha256=expected_sha,
                apiDigest=api_digest,
                apiSize=api_size,
            )

        downloaded_sha = None
        downloaded_size = None
        sha_ok = False
        size_ok = False
        if isinstance(raw, (bytes, bytearray)):
            raw_bytes = bytes(raw)
            downloaded_sha = sha256_hex(raw_bytes)
            downloaded_size = len(raw_bytes)
            sha_ok = (downloaded_sha == expected_sha) and (api_digest == f"sha256:{downloaded_sha}")
            if not sha_ok:
                add_mismatch(
                    "C3_DOWNLOAD_SHA256_MISMATCH",
                    f"Downloaded SHA-256 mismatch for {expected_name} (assetId={aid})",
                    extension=item["extension"],
                    asset=expected_name,
                    assetId=aid,
                    expectedSha256=expected_sha,
                    apiDigest=api_digest,
                    downloadedSha256=downloaded_sha,
                )
            size_ok = _is_positive_int(api_size) and downloaded_size == api_size
            if not size_ok:
                add_mismatch(
                    "C3_DOWNLOAD_SIZE_MISMATCH",
                    f"Downloaded byte size mismatch for {expected_name} (assetId={aid})",
                    extension=item["extension"],
                    asset=expected_name,
                    assetId=aid,
                    expectedSizeBytes=api_size,
                    downloadedSizeBytes=downloaded_size,
                )
        else:
            add_mismatch(
                "C3_DOWNLOAD_SHA256_MISMATCH",
                f"Missing downloaded bytes for {expected_name} (assetId={aid})",
                extension=item["extension"],
                asset=expected_name,
                assetId=aid,
            )

        asset_results.append({
            "extension": item["extension"],
            "repository": item["repository"],
            "releaseId": item["releaseId"],
            "releaseTag": item["releaseTag"],
            "pgMajor": item["pgMajor"],
            "asset": expected_name,
            "assetId": aid,
            "downloadUrl": item["downloadUrl"],
            "ledgerSha256": expected_sha,
            "apiDigest": api_digest,
            "apiSizeBytes": api_size,
            "downloadedSha256": downloaded_sha,
            "downloadedSizeBytes": downloaded_size,
            "verified": bool(api_digest_ok and sha_ok and size_ok),
        })

    verified = len(mismatches) == 0
    return {
        "schemaVersion": SCHEMA_VERSION,
        "verificationId": VERIFICATION_ID,
        "status": STATUS_VERIFIED if verified else STATUS_MISMATCH,
        "verified": verified,
        "siteBaseUrl": site_base_url,
        "pages": {
            "catalogCommit": catalog_commit,
            "deployRunId": deploy_run.get("id"),
            "deployRunHeadSha": deploy_head_sha,
            "deployRunHtmlUrl": deploy_run.get("html_url"),
            "jaIndexSha256": ja_sha,
            "jaIndexBytes": len(ja_html),
            "enIndexSha256": en_sha,
            "enIndexBytes": len(en_html),
            "jaMatchedLinks": sorted(ja_links),
            "enMatchedLinks": sorted(en_links),
        },
        "fixedAssetCount": len(fixed_assets),
        "assets": asset_results,
        "mismatches": mismatches,
    }


def _http_get_bytes(url: str, *, headers: dict[str, str] | None = None, timeout: int = 60) -> bytes:
    req_headers = {"User-Agent": "pgextwin-catalog-pages-live-fetch-verifier"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _github_api_json(path: str, *, token: str | None = None) -> dict:
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    raw = _http_get_bytes(f"https://api.github.com/{path}", headers=headers, timeout=30)
    return json.loads(raw.decode("utf-8"))


def run_live_verification(
    *,
    repo_root: Path,
    inputs_path: Path,
    extensions: tuple[str, ...] = DEFAULT_PILOT_EXTENSIONS,
    token: str | None = None,
) -> dict:
    inputs_cfg = json.loads(inputs_path.read_text(encoding="utf-8"))
    site_base_url = inputs_cfg["siteBaseUrl"]
    if not site_base_url.endswith("/"):
        site_base_url += "/"

    fixed_assets = derive_fixed_asset_set(repo_root, extensions=extensions)
    manifest_bytes = _http_get_bytes(urllib.parse.urljoin(site_base_url, "manifest.json"))
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    ja_html = _http_get_bytes(urllib.parse.urljoin(site_base_url, "ja/index.html"))
    en_html = _http_get_bytes(urllib.parse.urljoin(site_base_url, "en/index.html"))

    runs_payload = _github_api_json(
        f"repos/pgextwin/catalog/actions/workflows/{DEPLOY_WORKFLOW_FILE}/runs?branch=main&status=success&per_page=10",
        token=token,
    )
    runs = runs_payload.get("workflow_runs") or []
    if not runs:
        deploy_run: dict = {}
    else:
        deploy_run = runs[0]

    api_assets: dict[int, dict] = {}
    release_keys = sorted({(item["repository"], item["releaseId"]) for item in fixed_assets})
    for repo, release_id in release_keys:
        rel_obj = _github_api_json(f"repos/{repo}/releases/{release_id}", token=token)
        for asset in rel_obj.get("assets", []):
            if isinstance(asset, dict) and _is_positive_int(asset.get("id")):
                api_assets[asset["id"]] = asset

    downloaded_bytes: dict[int, bytes] = {}
    for item in fixed_assets:
        downloaded_bytes[item["assetId"]] = _http_get_bytes(item["downloadUrl"], timeout=120)

    return verify_pages_live_fetch(
        fixed_assets=fixed_assets,
        manifest=manifest,
        deploy_run=deploy_run,
        ja_html=ja_html,
        en_html=en_html,
        api_assets=api_assets,
        downloaded_bytes=downloaded_bytes,
        site_base_url=site_base_url,
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify live Pages manifest, bilingual links, and fixed asset downloads (X-10)."
    )
    parser.add_argument("--repo-root", type=Path, default=Path("."), help="Path to pgextwin/catalog root")
    parser.add_argument("--inputs", type=Path, default=Path("site/inputs.json"), help="Path to site/inputs.json")
    parser.add_argument("--output", type=Path, required=True, help="Output path for pages-live-fetch-verification.json")
    parser.add_argument(
        "--extensions",
        default=",".join(DEFAULT_PILOT_EXTENSIONS),
        help="Comma-separated pilot extension names",
    )
    args = parser.parse_args()

    extensions = tuple(part.strip() for part in args.extensions.split(",") if part.strip())
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    result = run_live_verification(
        repo_root=args.repo_root.resolve(),
        inputs_path=args.inputs.resolve(),
        extensions=extensions,
        token=token,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": result["status"],
        "verified": result["verified"],
        "catalogCommit": result["pages"]["catalogCommit"],
        "fixedAssetCount": result["fixedAssetCount"],
        "mismatchCount": len(result["mismatches"]),
    }, ensure_ascii=False))
    return 0 if result["verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
