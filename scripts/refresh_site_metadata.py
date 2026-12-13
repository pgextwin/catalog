#!/usr/bin/env python3
"""Collect and validate observed Website metadata (upstream dates & self-built ZIP sizes).

Single source of observed, non-ledger Website metadata:
  site/snapshots/catalog-metadata.json

Design rationale:
- Upstream release/commit dates and self-built ZIP byte sizes are observational
  Website metadata, NOT part of the Sigstore-attested CLI download-pin feed v4
  (catalog-latest.json) or the immutable package ledgers (packages/*.json).
- Keeping this snapshot under site/snapshots/ matches site/snapshots/postgresql.json
  and site/snapshots/cli-v0.8.0-release.json:
    * Zero impact on CLI v0.8.0 or feed v4 backwards compatibility.
    * Refreshing upstream dates updates GitHub Pages (pages-deploy.yml) without
      minting spurious Sigstore-signed catalog-feed Releases.
    * build_pages.py remains 100% offline, deterministic, and reproducible.
- Real values only: missing upstream releases (e.g. archived repos without tags)
  are stored explicitly as null rather than fabricated.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "site" / "snapshots" / "catalog-metadata.json"

REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
EXT_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
UTC_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
ASSET_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,159}$")

NON_RELEASE_TAG_RE = re.compile(
    r"(?:^|/)(?:debian|ubuntu|rpm|pgdg|pkg|packaging|nightly|snapshot|ci|test|tmp|gh-pages)(?:/|[-_.]|$)"
    r"|(?:^|[-_.])(?:alpha|beta|rc|pre|dev|preview|wip|nightly|snapshot)[0-9]*(?:[-_.]|$)",
    re.IGNORECASE,
)

GITHUB_GRAPHQL_URL = "https://api.github.com/graphql"
GITLAB_API_URL = "https://gitlab.com/api/v4"
GITLAB_UPSTREAM_REPOS = frozenset({"dalibo/postgresql_anonymizer"})
USER_AGENT = "pgextwin-catalog-site-metadata/1"
MAX_ASSET_BYTES = 2_147_483_648


def is_valid_calendar_date(value: object) -> bool:
    if not isinstance(value, str) or not DATE_RE.fullmatch(value):
        return False
    try:
        dt.date.fromisoformat(value)
        return True
    except ValueError:
        return False


def to_utc_calendar_date(iso_str: str | None) -> str | None:
    if not isinstance(iso_str, str) or not iso_str.strip():
        return None
    normalized = iso_str.strip().replace("Z", "+00:00")
    parsed = dt.datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc).date().isoformat()


def is_stable_release_tag(tag_name: str) -> bool:
    if not isinstance(tag_name, str) or not tag_name.strip():
        return False
    if not re.search(r"\d", tag_name):
        return False
    if NON_RELEASE_TAG_RE.search(tag_name):
        return False
    return True


def parse_upstream_repo_node(node: dict) -> dict:
    """Extract normalized upstream release/commit dates from a GitHub GraphQL repo node."""
    default_ref = node.get("defaultBranchRef") or {}
    commit_target = default_ref.get("target") or {}
    last_commit_date = to_utc_calendar_date(commit_target.get("committedDate"))

    latest_rel = node.get("latestRelease")
    rel_tag = latest_rel.get("tagName") if isinstance(latest_rel, dict) else None
    rel_date = to_utc_calendar_date(latest_rel.get("publishedAt")) if isinstance(latest_rel, dict) else None

    best_tag: str | None = None
    best_tag_date: str | None = None
    refs = (node.get("refs") or {}).get("nodes") or []
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        tname = ref.get("name")
        if not isinstance(tname, str) or not is_stable_release_tag(tname):
            continue
        target = ref.get("target") or {}
        raw_date = (
            (target.get("tagger") or {}).get("date")
            or (target.get("target") or {}).get("committedDate")
            or target.get("committedDate")
        )
        tdate = to_utc_calendar_date(raw_date)
        if tdate and (best_tag_date is None or tdate > best_tag_date):
            best_tag = tname
            best_tag_date = tdate

    chosen_tag = rel_tag if (rel_tag and rel_date) else None
    chosen_date = rel_date if (rel_tag and rel_date) else None
    chosen_kind: str | None = "release" if chosen_tag else None

    if best_tag and best_tag_date:
        if chosen_date is None or (best_tag != chosen_tag and best_tag_date > chosen_date):
            chosen_tag = best_tag
            chosen_date = best_tag_date
            chosen_kind = "tag"

    return {
        "latestReleaseTag": chosen_tag,
        "latestReleaseDate": chosen_date,
        "latestReleaseKind": chosen_kind,
        "lastCommitDate": last_commit_date,
        "archived": bool(node.get("isArchived")),
    }


def collect_catalog_targets(repo_root: Path) -> tuple[list[str], list[dict]]:
    """Collect all upstream GitHub repositories and current self-built releases from catalog."""
    upstream_repos: set[str] = set()

    identities_dir = repo_root / "identities"
    for path in sorted(identities_dir.glob("*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        repo = doc.get("upstreamRepository")
        if isinstance(repo, str) and REPO_RE.fullmatch(repo):
            upstream_repos.add(repo)

    decisions_path = repo_root / "site" / "data" / "landscape-decisions.json"
    if decisions_path.is_file():
        decisions = json.loads(decisions_path.read_text(encoding="utf-8"))
        for detail in (decisions.get("packageDetails") or {}).values():
            if not isinstance(detail, dict):
                continue
            repo = detail.get("upstreamRepository")
            if isinstance(repo, str) and REPO_RE.fullmatch(repo):
                upstream_repos.add(repo)

    for ext_rel in ("external/direct-get.json", "external/standalone-get.json"):
        ext_path = repo_root / ext_rel
        if not ext_path.is_file():
            continue
        doc = json.loads(ext_path.read_text(encoding="utf-8"))
        for row in doc.get("records", []):
            sr = row.get("sourceRepo")
            if isinstance(sr, str) and REPO_RE.fullmatch(sr):
                upstream_repos.add(sr)
            else:
                url = str(row.get("originalProviderUrl") or "")
                if url.startswith("https://github.com/"):
                    parts = url.split("/")
                    if len(parts) >= 5:
                        candidate = f"{parts[3]}/{parts[4]}"
                        if REPO_RE.fullmatch(candidate):
                            upstream_repos.add(candidate)

    index_doc = json.loads((repo_root / "index.json").read_text(encoding="utf-8"))
    self_built_targets: list[dict] = []
    for name in index_doc["extensions"]:
        pkg = json.loads((repo_root / "packages" / f"{name}.json").read_text(encoding="utf-8"))
        latest_id = pkg["latestReleaseId"]
        latest = next(r for r in pkg["releases"] if r["releaseId"] == latest_id)
        release_repo = latest.get("repository") or pkg["repository"]
        self_built_targets.append({
            "extension": name,
            "repository": release_repo,
            "releaseTag": latest["releaseTag"],
            "assets": [row["asset"] for row in latest["packages"]],
        })

    return sorted(upstream_repos), self_built_targets


def _resolve_github_token(explicit_token: str | None = None) -> str:
    if explicit_token:
        return explicit_token.strip()
    for env_key in ("GITHUB_TOKEN", "GH_TOKEN"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    try:
        out = subprocess.check_output(["gh", "auth", "token"], text=True, stderr=subprocess.DEVNULL).strip()
        if out:
            return out
    except Exception:
        pass
    raise RuntimeError("GitHub token required via GITHUB_TOKEN, GH_TOKEN, or `gh auth token`.")


def _graphql_request(query: str, token: str) -> dict:
    req = urllib.request.Request(
        GITHUB_GRAPHQL_URL,
        data=json.dumps({"query": query}).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    if payload.get("errors"):
        raise RuntimeError(f"GitHub GraphQL error: {payload['errors'][:3]}")
    return payload["data"]


def _gitlab_get_json(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_gitlab_upstream_repository(repo: str) -> dict:
    encoded = urllib.parse.quote(repo, safe="")
    proj = _gitlab_get_json(f"{GITLAB_API_URL}/projects/{encoded}")
    commits = _gitlab_get_json(f"{GITLAB_API_URL}/projects/{encoded}/repository/commits?per_page=1")
    releases = _gitlab_get_json(f"{GITLAB_API_URL}/projects/{encoded}/releases?per_page=10")
    tags = _gitlab_get_json(f"{GITLAB_API_URL}/projects/{encoded}/repository/tags?per_page=15")

    last_commit_date = (
        to_utc_calendar_date(commits[0].get("committed_date"))
        if isinstance(commits, list) and commits and isinstance(commits[0], dict)
        else None
    )
    latest_tag = None
    latest_date = None
    latest_kind = None
    if isinstance(releases, list):
        for rel in releases:
            if not isinstance(rel, dict):
                continue
            tag_name = rel.get("tag_name")
            rel_date = to_utc_calendar_date(rel.get("released_at"))
            if isinstance(tag_name, str) and is_stable_release_tag(tag_name) and rel_date:
                latest_tag, latest_date, latest_kind = tag_name, rel_date, "release"
                break
    if latest_tag is None and isinstance(tags, list):
        for t in tags:
            if not isinstance(t, dict):
                continue
            tag_name = t.get("name")
            t_date = to_utc_calendar_date((t.get("commit") or {}).get("committed_date"))
            if isinstance(tag_name, str) and is_stable_release_tag(tag_name) and t_date:
                latest_tag, latest_date, latest_kind = tag_name, t_date, "tag"
                break

    return {
        "latestReleaseTag": latest_tag,
        "latestReleaseDate": latest_date,
        "latestReleaseKind": latest_kind,
        "lastCommitDate": last_commit_date,
        "archived": bool(proj.get("archived") is True) if isinstance(proj, dict) else False,
    }


def fetch_upstream_repositories(repos: list[str], token: str, *, batch_size: int = 20) -> dict[str, dict]:
    out: dict[str, dict] = {}
    gh_repos = [r for r in repos if r not in GITLAB_UPSTREAM_REPOS]
    gl_repos = [r for r in repos if r in GITLAB_UPSTREAM_REPOS]
    for repo in gl_repos:
        out[repo] = fetch_gitlab_upstream_repository(repo)
    for start in range(0, len(gh_repos), batch_size):
        batch = gh_repos[start : start + batch_size]
        fragments: list[str] = []
        for idx, full in enumerate(batch):
            owner, name = full.split("/", 1)
            fragments.append(
                f"r{idx}: repository(owner: {json.dumps(owner)}, name: {json.dumps(name)}) {{\n"
                "  isArchived\n"
                "  defaultBranchRef { target { ... on Commit { committedDate } } }\n"
                "  latestRelease { tagName publishedAt }\n"
                "  refs(refPrefix: \"refs/tags/\", first: 15, orderBy: {field: TAG_COMMIT_DATE, direction: DESC}) {\n"
                "    nodes {\n"
                "      name\n"
                "      target {\n"
                "        ... on Tag { tagger { date } target { ... on Commit { committedDate } } }\n"
                "        ... on Commit { committedDate }\n"
                "      }\n"
                "    }\n"
                "  }\n"
                "}"
            )
        data = _graphql_request("query {\n" + "\n".join(fragments) + "\n}", token)
        for idx, full in enumerate(batch):
            node = data.get(f"r{idx}")
            if not isinstance(node, dict):
                raise RuntimeError(f"Repository not found via GitHub API: {full}")
            out[full] = parse_upstream_repo_node(node)
    return dict(sorted(out.items()))


def fetch_self_built_asset_sizes(targets: list[dict], token: str, *, batch_size: int = 25) -> dict[str, dict]:
    by_repo: dict[str, list[dict]] = {}
    for target in targets:
        by_repo.setdefault(target["repository"], []).append(target)

    out: dict[str, dict] = {}
    for full_repo, repo_targets in sorted(by_repo.items()):
        owner, repo_name = full_repo.split("/", 1)
        for start in range(0, len(repo_targets), batch_size):
            batch = repo_targets[start : start + batch_size]
            fragments = [
                f"r{idx}: release(tagName: {json.dumps(t['releaseTag'])}) "
                "{ tagName releaseAssets(first: 40) { nodes { name size } } }"
                for idx, t in enumerate(batch)
            ]
            query = (
                f"query {{ repository(owner: {json.dumps(owner)}, name: {json.dumps(repo_name)}) {{ "
                + " ".join(fragments)
                + " } }"
            )
            data = _graphql_request(query, token)
            repo_node = data.get("repository")
            if not isinstance(repo_node, dict):
                raise RuntimeError(f"Release repository not found: {full_repo}")
            for idx, t in enumerate(batch):
                rel_node = repo_node.get(f"r{idx}")
                if not isinstance(rel_node, dict):
                    raise RuntimeError(f"Release not found: {full_repo}@{t['releaseTag']}")
                live_assets = {
                    a["name"]: int(a["size"])
                    for a in (rel_node.get("releaseAssets") or {}).get("nodes") or []
                    if isinstance(a, dict) and isinstance(a.get("name"), str) and isinstance(a.get("size"), int)
                }
                assets_map: dict[str, int] = {}
                for asset_name in sorted(t["assets"]):
                    if asset_name not in live_assets:
                        raise RuntimeError(f"Missing release asset {asset_name} on {full_repo}@{t['releaseTag']}")
                    assets_map[asset_name] = live_assets[asset_name]
                out[t["extension"]] = {
                    "releaseTag": t["releaseTag"],
                    "assets": assets_map,
                }
    return dict(sorted(out.items()))


def build_metadata_snapshot(repo_root: Path, token: str, *, collected_at_utc: str | None = None) -> dict:
    repos, self_built_targets = collect_catalog_targets(repo_root)
    upstream_meta = fetch_upstream_repositories(repos, token)
    asset_sizes = fetch_self_built_asset_sizes(self_built_targets, token)
    ts = collected_at_utc or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc = {
        "schemaVersion": 1,
        "collectedAtUtc": ts,
        "upstreamRepositories": upstream_meta,
        "selfBuiltAssetSizes": asset_sizes,
    }
    errors = validate_catalog_metadata(doc, repo_root=repo_root, require_complete=True)
    if errors:
        raise ValueError("Generated catalog-metadata.json failed validation: " + "; ".join(errors))
    return doc


def validate_catalog_metadata(
    doc: object,
    *,
    repo_root: Path | None = None,
    require_complete: bool = False,
) -> list[str]:
    """Validate structure, types, dates, and optional catalog completeness of catalog-metadata.json."""
    errors: list[str] = []
    if type(doc) is not dict:
        return ["catalog-metadata.json root must be a JSON object"]
    expected_top = {"schemaVersion", "collectedAtUtc", "upstreamRepositories", "selfBuiltAssetSizes"}
    if set(doc) != expected_top:
        errors.append(f"Unexpected top-level keys: {sorted(set(doc) ^ expected_top)}")
        return errors
    if doc.get("schemaVersion") != 1 or type(doc.get("schemaVersion")) is not int:
        errors.append("schemaVersion must be integer 1")
    collected_at = doc.get("collectedAtUtc")
    if not isinstance(collected_at, str) or not UTC_TS_RE.fullmatch(collected_at):
        errors.append(f"collectedAtUtc must be YYYY-MM-DDTHH:MM:SSZ, got {collected_at!r}")
    else:
        try:
            parsed_ts = dt.datetime.fromisoformat(collected_at.replace("Z", "+00:00"))
            if parsed_ts > dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1):
                errors.append(f"collectedAtUtc is in the future: {collected_at}")
        except ValueError:
            errors.append(f"Invalid collectedAtUtc timestamp: {collected_at!r}")

    up_repos = doc.get("upstreamRepositories")
    if type(up_repos) is not dict or not up_repos:
        errors.append("upstreamRepositories must be a non-empty object")
    else:
        expected_repo_keys = {"latestReleaseTag", "latestReleaseDate", "latestReleaseKind", "lastCommitDate", "archived"}
        for repo, entry in up_repos.items():
            if not isinstance(repo, str) or not REPO_RE.fullmatch(repo):
                errors.append(f"Invalid upstream repository key: {repo!r}")
                continue
            if type(entry) is not dict or set(entry) != expected_repo_keys:
                errors.append(f"upstreamRepositories[{repo}]: invalid object keys")
                continue
            tag = entry["latestReleaseTag"]
            rel_date = entry["latestReleaseDate"]
            rel_kind = entry["latestReleaseKind"]
            if tag is None and rel_date is None and rel_kind is None:
                pass
            else:
                if not isinstance(tag, str) or not tag.strip():
                    errors.append(f"upstreamRepositories[{repo}].latestReleaseTag must be non-empty string or all-null")
                if not is_valid_calendar_date(rel_date):
                    errors.append(f"upstreamRepositories[{repo}].latestReleaseDate invalid: {rel_date!r}")
                if rel_kind not in ("release", "tag"):
                    errors.append(f"upstreamRepositories[{repo}].latestReleaseKind invalid: {rel_kind!r}")
            commit_date = entry["lastCommitDate"]
            if commit_date is not None and not is_valid_calendar_date(commit_date):
                errors.append(f"upstreamRepositories[{repo}].lastCommitDate invalid: {commit_date!r}")
            if type(entry["archived"]) is not bool:
                errors.append(f"upstreamRepositories[{repo}].archived must be boolean")

    sizes = doc.get("selfBuiltAssetSizes")
    if type(sizes) is not dict or not sizes:
        errors.append("selfBuiltAssetSizes must be a non-empty object")
    else:
        for ext_name, entry in sizes.items():
            if not isinstance(ext_name, str) or not EXT_NAME_RE.fullmatch(ext_name):
                errors.append(f"Invalid selfBuiltAssetSizes extension key: {ext_name!r}")
                continue
            if type(entry) is not dict or set(entry) != {"releaseTag", "assets"}:
                errors.append(f"selfBuiltAssetSizes[{ext_name}]: must have releaseTag and assets")
                continue
            if not isinstance(entry["releaseTag"], str) or not entry["releaseTag"].strip():
                errors.append(f"selfBuiltAssetSizes[{ext_name}].releaseTag must be non-empty string")
            assets = entry["assets"]
            if type(assets) is not dict or not assets:
                errors.append(f"selfBuiltAssetSizes[{ext_name}].assets must be a non-empty object")
                continue
            for asset_name, byte_size in assets.items():
                if not isinstance(asset_name, str) or not ASSET_NAME_RE.fullmatch(asset_name):
                    errors.append(f"selfBuiltAssetSizes[{ext_name}]: invalid asset name {asset_name!r}")
                if type(byte_size) is not int or not (1 <= byte_size <= MAX_ASSET_BYTES):
                    errors.append(f"selfBuiltAssetSizes[{ext_name}].{asset_name}: invalid byte size {byte_size!r}")

    if require_complete and repo_root is not None and not errors:
        expected_repos, self_built_targets = collect_catalog_targets(repo_root)
        missing_repos = sorted(set(expected_repos) - set(up_repos))
        if missing_repos:
            errors.append(f"Missing upstreamRepositories entries: {missing_repos}")
        for target in self_built_targets:
            ext_name = target["extension"]
            entry = sizes.get(ext_name)
            if not entry:
                errors.append(f"Missing selfBuiltAssetSizes entry for {ext_name}")
                continue
            if entry["releaseTag"] != target["releaseTag"]:
                errors.append(
                    f"selfBuiltAssetSizes[{ext_name}].releaseTag {entry['releaseTag']!r} != {target['releaseTag']!r}"
                )
            missing_assets = sorted(set(target["assets"]) - set(entry["assets"]))
            if missing_assets:
                errors.append(f"selfBuiltAssetSizes[{ext_name}] missing assets: {missing_assets}")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Refresh or validate site/snapshots/catalog-metadata.json.")
    parser.add_argument("--repo-root", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path, default=None)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true", help="Fetch live metadata via GitHub GraphQL and write snapshot")
    group.add_argument("--check", action="store_true", help="Validate existing snapshot offline")
    parser.add_argument(
        "--require-complete",
        action="store_true",
        help="With --check, also require 100%% coverage of all current catalog repos and latest release assets",
    )
    args = parser.parse_args()

    repo_root = args.repo_root.resolve()
    target_path = (args.output or (repo_root / "site" / "snapshots" / "catalog-metadata.json")).resolve()

    if args.write:
        token = _resolve_github_token()
        doc = build_metadata_snapshot(repo_root, token)
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(
            json.dumps(
                {
                    "status": "OK",
                    "output": str(target_path),
                    "collectedAtUtc": doc["collectedAtUtc"],
                    "upstreamRepositories": len(doc["upstreamRepositories"]),
                    "selfBuiltExtensions": len(doc["selfBuiltAssetSizes"]),
                    "selfBuiltAssets": sum(len(v["assets"]) for v in doc["selfBuiltAssetSizes"].values()),
                }
            )
        )
        return 0

    if target_path.is_symlink() or not target_path.is_file():
        print(f"ERROR: Missing or invalid snapshot file: {target_path}", file=sys.stderr)
        return 1
    doc = json.loads(target_path.read_text(encoding="utf-8"))
    errors = validate_catalog_metadata(doc, repo_root=repo_root, require_complete=args.require_complete)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(
        f"OK: {target_path.relative_to(repo_root)} valid "
        f"({len(doc['upstreamRepositories'])} upstream repos, {len(doc['selfBuiltAssetSizes'])} self-built extensions, "
        f"collected {doc['collectedAtUtc']})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
