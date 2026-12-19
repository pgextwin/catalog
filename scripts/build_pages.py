#!/usr/bin/env python3
"""Static bilingual Pages generator for pgextwin/catalog (Proposal C Phase C1)."""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import html
import json
import math
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

if __package__:
    from . import identity_records, package_ledger, refresh_site_metadata  # noqa: E402
else:
    import identity_records  # noqa: E402
    import package_ledger  # noqa: E402
    import refresh_site_metadata  # noqa: E402

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
EXT_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ENGLISH_MONTHS = (
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git_blob_sha256(text: str) -> str:
    data = text.encode("utf-8")
    header = f"blob {len(data)}\0".encode("ascii")
    return hashlib.sha256(header + data).hexdigest()


def read_json(path: Path) -> dict | list:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Missing or non-regular JSON file: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, data: object, *, compact: bool = False) -> bytes:
    if compact:
        text = json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n"
    else:
        text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    raw = text.encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return raw


def safe_https_url(url: str | None) -> str | None:
    if not isinstance(url, str) or not url.strip():
        return None
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return None
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        return None
    return url


GITLAB_UPSTREAM_REPOS = frozenset({"dalibo/postgresql_anonymizer"})


def github_repo_url(repo: str | None) -> str | None:
    if isinstance(repo, str) and REPO_RE.fullmatch(repo):
        return f"https://github.com/{repo}"
    return None


def upstream_repo_url(repo: str | None) -> str | None:
    if isinstance(repo, str) and REPO_RE.fullmatch(repo):
        if repo in GITLAB_UPSTREAM_REPOS:
            return f"https://gitlab.com/{repo}"
        return f"https://github.com/{repo}"
    return None


def capability_source_url(source: dict | None) -> str | None:
    if not isinstance(source, dict):
        return None
    commit = source.get("commit", "")
    path = source.get("path", "")
    repo_url = github_repo_url(source.get("repository"))
    if not repo_url or not COMMIT_RE.fullmatch(str(commit)):
        return None
    if not isinstance(path, str) or ".." in path or path.startswith("/"):
        return None
    encoded = "/".join(urllib.parse.quote(part, safe="") for part in path.split("/"))
    return f"{repo_url}/blob/{commit}/{encoded}"


def esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def is_valid_calendar_date(value: str | None) -> bool:
    if not isinstance(value, str) or not DATE_RE.fullmatch(value):
        return False
    try:
        dt.date.fromisoformat(value)
        return True
    except ValueError:
        return False


def format_calendar_date(value: str, lang: str) -> str:
    d = dt.date.fromisoformat(value)
    if lang == "ja":
        return f"{d.year}年{d.month}月{d.day}日"
    return f"{ENGLISH_MONTHS[d.month - 1]} {d.day}, {d.year}"


def next_calendar_date(value: str) -> str:
    return (dt.date.fromisoformat(value) + dt.timedelta(days=1)).isoformat()


def format_major_ranges(majors: list[int]) -> str:
    clean = sorted({m for m in majors if isinstance(m, int)})
    if not clean:
        return ""
    ranges: list[str] = []
    start = prev = clean[0]
    for cur in clean[1:]:
        if cur == prev + 1:
            prev = cur
            continue
        ranges.append(str(start) if start == prev else f"{start}–{prev}")
        start = prev = cur
    ranges.append(str(start) if start == prev else f"{start}–{prev}")
    return ", ".join(ranges)


def format_byte_size(num_bytes: int | None) -> str | None:
    if not isinstance(num_bytes, int) or isinstance(num_bytes, bool) or num_bytes <= 0:
        return None
    if num_bytes < 1_000:
        return f"{num_bytes} B"
    if num_bytes < 100_000:
        return f"{num_bytes / 1_000:.1f} KB"
    if num_bytes < 1_000_000:
        return f"{round(num_bytes / 1_000)} KB"
    return f"{num_bytes / 1_000_000:.1f} MB"


def format_byte_size_range(sizes: list[int]) -> str | None:
    clean = [s for s in sizes if isinstance(s, int) and not isinstance(s, bool) and s > 0]
    if not clean:
        return None
    lo = format_byte_size(min(clean))
    hi = format_byte_size(max(clean))
    if not lo or not hi:
        return None
    return lo if lo == hi else f"{lo}–{hi}"


def render_meta_dl(rows: list[tuple[str, str, bool]]) -> str:
    parts: list[str] = []
    for label, value, is_html in rows:
        rendered_val = value if is_html else esc(value)
        parts.append(f"<dt>{esc(label)}</dt><dd>{rendered_val}</dd>")
    return "".join(parts)


def derive_self_built_verification_key(record: dict) -> str:
    avail_infos = [
        info for info in (record.get("postgresql") or {}).values() if isinstance(info, dict) and info.get("available") is True
    ]
    if avail_infos and all(
        (info.get("evidence") or {}).get("buildProvenanceAttestation", {}).get("available") is True
        for info in avail_infos
    ):
        if all((info.get("evidence") or {}).get("sbom", {}).get("available") is True for info in avail_infos):
            return "sigstore-attested-sbom"
        return "sigstore-attested"
    return "checksum-verified"


def format_verification_label(strength_key: str, u: dict, *, verified_at: str | None = None) -> str:
    base = u["verificationStrengthLabels"].get(strength_key, strength_key)
    if isinstance(verified_at, str) and len(verified_at) >= 10 and is_valid_calendar_date(verified_at[:10]):
        base += format_template(u["verifiedAtSuffix"], date=verified_at[:10])
    return base


def build_upstream_meta_rows(
    upstream_repo: str | None,
    upstream_meta: dict | None,
    u: dict,
) -> list[tuple[str, str, bool]]:
    rows: list[tuple[str, str, bool]] = []
    if not upstream_repo:
        return rows
    up_url = upstream_repo_url(upstream_repo)
    archived = bool(isinstance(upstream_meta, dict) and upstream_meta.get("archived") is True)
    archived_html = (
        f' <span class="meta-badge meta-badge--archived">{esc(u["archivedBadge"])}</span>' if archived else ""
    )
    if up_url:
        repo_html = (
            f'<a class="inline-link" href="{esc(up_url)}" target="_blank" rel="noopener noreferrer">'
            f'{esc(upstream_repo)}</a>{archived_html}'
        )
        rows.append((u["upstreamRepositoryLabel"], repo_html, True))
    else:
        rows.append((u["upstreamRepositoryLabel"], f"{esc(upstream_repo)}{archived_html}", True))

    if isinstance(upstream_meta, dict):
        rel_tag = upstream_meta.get("latestReleaseTag")
        rel_date = upstream_meta.get("latestReleaseDate")
        if rel_tag and rel_date:
            rows.append((u["upstreamLatestReleaseLabel"], f"{rel_tag} ({rel_date} UTC)", False))
        else:
            rows.append((u["upstreamLatestReleaseLabel"], u["noUpstreamRelease"], False))
        commit_date = upstream_meta.get("lastCommitDate")
        if commit_date:
            rows.append((u["upstreamLastCommitLabel"], f"{commit_date} UTC", False))
    return rows


def render_summary_meta_line(parts: list[str], u: dict, *, archived: bool = False) -> str:
    clean = [p for p in parts if p]
    if not clean and not archived:
        return ""
    text_html = esc(" · ".join(clean)) if clean else ""
    archived_html = (
        f'<span class="meta-badge meta-badge--archived">{esc(u["archivedBadge"])}</span>' if archived else ""
    )
    return f'<span class="extension-meta-line">{text_html}{archived_html}</span>'


def external_provider_label(pkgs: list[dict], upstream_repo: str | None) -> str | None:
    for pkg in pkgs:
        if pkg.get("provider") == "osgeo":
            return "OSGeo"
        url = str(pkg.get("originalProviderUrl") or "")
        if url.startswith("https://repository.cybertec.at/"):
            return "CYBERTEC"
    repos = [p.get("sourceRepo") for p in pkgs if isinstance(p.get("sourceRepo"), str) and p.get("sourceRepo")]
    if repos:
        first_repo = repos[0]
        if not upstream_repo or first_repo.lower() != upstream_repo.lower():
            return first_repo
    return None


def load_extension_tags(
    repo_root: Path, inputs_cfg: dict, distributed_names: set[str] | None = None
) -> tuple[dict, str | None]:
    rel = inputs_cfg.get("extensionTagsPath")
    if not rel:
        return {"schemaVersion": 1, "tags": [], "extensions": {}}, None
    path = repo_root / rel
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Missing extension tags file: {path}")
    raw = path.read_bytes()
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict) or doc.get("schemaVersion") != 1:
        raise ValueError(f"Unsupported extension tags schemaVersion in {rel}")
    tags = doc.get("tags")
    if not isinstance(tags, list) or not tags:
        raise ValueError(f"Extension tags list must be non-empty in {rel}")
    tag_ids: set[str] = set()
    for tag in tags:
        if not isinstance(tag, dict) or not isinstance(tag.get("id"), str) or not re.fullmatch(r"[a-z0-9-]+", tag["id"]):
            raise ValueError(f"Invalid tag entry in {rel}: {tag!r}")
        if tag["id"] in tag_ids:
            raise ValueError(f"Duplicate tag id in {rel}: {tag['id']}")
        tag_ids.add(tag["id"])
        _require_bilingual(tag.get("label"), f"tag.{tag['id']}.label")
    ext_map = doc.get("extensions")
    if not isinstance(ext_map, dict):
        raise ValueError(f"Invalid extensions mapping in {rel}")
    for ext_name, ext_tags in ext_map.items():
        if not isinstance(ext_tags, list) or not ext_tags:
            raise ValueError(f"Extension {ext_name} must have at least one tag in {rel}")
        for tid in ext_tags:
            if tid not in tag_ids:
                raise ValueError(f"Unknown tag {tid!r} on extension {ext_name} in {rel}")
    if distributed_names is not None:
        missing = sorted(distributed_names - set(ext_map.keys()))
        if missing:
            raise ValueError(f"Missing extension tags in {rel} for: {', '.join(missing)}")
    return doc, sha256_hex(raw)


def load_catalog_metadata(repo_root: Path, inputs_cfg: dict) -> tuple[dict, str | None]:
    rel = inputs_cfg.get("catalogMetadataPath")
    if not rel:
        return {"collectedAtUtc": None, "upstreamRepositories": {}, "selfBuiltAssetSizes": {}}, None
    path = repo_root / rel
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Missing catalog metadata snapshot: {path}")
    raw = path.read_bytes()
    doc = json.loads(raw.decode("utf-8"))
    errors = refresh_site_metadata.validate_catalog_metadata(doc)
    if errors:
        raise ValueError(f"Invalid {rel}: " + "; ".join(errors))
    return doc, sha256_hex(raw)


def has_cjk(text: str) -> bool:
    return bool(re.search(r"[\u3040-\u30ff\u3400-\u9fff]", text))


def split_bilingual(value: str, lang: str) -> str | None:
    if " / " not in value or not has_cjk(value):
        return None
    parts = []
    for part in value.split(" — "):
        at = part.rfind(" / ")
        if at < 0:
            parts.append(part)
            continue
        tail = part[at + 3:]
        if not has_cjk(tail):
            parts.append(part)
        else:
            parts.append(tail if lang == "ja" else part[:at])
    return " — ".join(parts)


def render_localized_text(
    source_en: str,
    lang: str,
    ui: dict,
    *,
    stable_ja: str | None = None,
    explicit_ja: str | None = None,
    pending_badge: bool = True,
) -> tuple[str, str]:
    """Return (html_fragment, plain_text_for_search) according to stable-key translation rules."""
    bilingual = split_bilingual(source_en, lang)
    if bilingual is not None:
        return esc(bilingual), bilingual
    if lang == "en":
        return esc(source_en), source_en
    if explicit_ja:
        return esc(explicit_ja), explicit_ja
    if stable_ja:
        return esc(stable_ja), stable_ja
    if pending_badge:
        badge = esc(ui["translationPending"])
        frag = f'<span lang="en">{esc(source_en)}</span> <span class="translation-pending-badge">{badge}</span>'
        return frag, source_en
    return esc(source_en), source_en


def format_template(template: str, **kwargs: object) -> str:
    result = template
    for k, v in kwargs.items():
        result = result.replace("{" + k + "}", str(v))
    return result


def fetch_github_json(url: str) -> dict:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "pgextwin-catalog-pages-builder",
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def resolve_repo_root(inputs_path: Path) -> Path:
    for parent in [inputs_path.resolve().parent, *inputs_path.resolve().parents]:
        if (parent / "index.json").is_file() and (parent / "packages").is_dir():
            return parent
    return Path.cwd().resolve()


def git_head_commit(repo_root: Path) -> str | None:
    try:
        out = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo_root, stderr=subprocess.DEVNULL)
        sha = out.decode("utf-8").strip()
        return sha if COMMIT_RE.fullmatch(sha) else None
    except Exception:
        return None


def load_postgresql_lifecycle(repo_root: Path, pin: dict, fetch_live: bool) -> tuple[dict, str]:
    if fetch_live:
        repo = pin["repository"]
        path = pin["path"]
        commit = pin["commit"]
        if not REPO_RE.fullmatch(repo) or not COMMIT_RE.fullmatch(commit):
            raise ValueError("Invalid postgresql lifecycle pin")
        raw_url = f"https://raw.githubusercontent.com/{repo}/{commit}/{path}"
        with urllib.request.urlopen(urllib.request.Request(raw_url, headers={"User-Agent": "pgextwin-pages"}), timeout=20) as r:
            raw_bytes = r.read()
    else:
        snap = repo_root / pin["snapshotPath"]
        if snap.is_symlink() or not snap.is_file():
            raise ValueError(f"Missing postgresql snapshot: {snap}")
        raw_bytes = snap.read_bytes()
    actual_sha = sha256_hex(raw_bytes)
    expected_sha = pin.get("snapshotSha256")
    if expected_sha and actual_sha != expected_sha:
        raise ValueError(f"postgresql.json SHA-256 mismatch: expected {expected_sha}, got {actual_sha}")
    data = json.loads(raw_bytes.decode("utf-8"))
    if data.get("schemaVersion") != 1 or not isinstance(data.get("postgresql"), list):
        raise ValueError("Unsupported postgresql.json schema")
    by_major: dict[str, dict] = {}
    for entry in data["postgresql"]:
        major = entry.get("major")
        eol = entry.get("eol")
        if not isinstance(major, int) or not is_valid_calendar_date(eol):
            raise ValueError(f"Invalid postgresql lifecycle entry: {entry}")
        by_major[str(major)] = entry
    return by_major, actual_sha


def load_cli_release_metadata(repo_root: Path, cli_cfg: dict, fetch_live: bool) -> dict:
    repo = cli_cfg["repository"]
    tag = cli_cfg["tag"]
    if not REPO_RE.fullmatch(repo):
        raise ValueError("Invalid CLI repository")
    if fetch_live:
        release = fetch_github_json(f"https://api.github.com/repos/{repo}/releases/tags/{urllib.parse.quote(tag, safe='')}")
        tag_ref = fetch_github_json(f"https://api.github.com/repos/{repo}/git/ref/tags/{urllib.parse.quote(tag, safe='')}")
        obj = tag_ref["object"]
        tag_commit = obj["sha"]
        if obj["type"] == "tag":
            tag_commit = fetch_github_json(f"https://api.github.com/repos/{repo}/git/tags/{tag_commit}")["object"]["sha"]
        snapshot_sha = None
    else:
        snap = repo_root / cli_cfg["snapshotPath"]
        if snap.is_symlink() or not snap.is_file():
            raise ValueError(f"Missing CLI release snapshot: {snap}")
        snap_bytes = snap.read_bytes()
        snapshot_sha = sha256_hex(snap_bytes)
        expected_snap_sha = cli_cfg.get("snapshotSha256")
        if expected_snap_sha and snapshot_sha != expected_snap_sha:
            raise ValueError(f"CLI snapshot SHA-256 mismatch: expected {expected_snap_sha}, got {snapshot_sha}")
        release = json.loads(snap_bytes.decode("utf-8"))
        tag_commit = release.get("tagCommit") or release.get("target_commitish")

    if release.get("id") != cli_cfg["expectedReleaseId"]:
        raise ValueError(f"CLI release ID mismatch: {release.get('id')} != {cli_cfg['expectedReleaseId']}")
    if release.get("tag_name") != tag or release.get("draft") is not False:
        raise ValueError("CLI release tag mismatch or draft release")
    if tag_commit != cli_cfg["expectedTagCommit"]:
        raise ValueError(f"CLI tag commit mismatch: {tag_commit} != {cli_cfg['expectedTagCommit']}")

    assets_by_name = {a["name"]: a for a in release.get("assets", [])}
    exe_asset = assets_by_name.get("pgextwin.exe")
    sums_asset = assets_by_name.get("SHA256SUMS.txt")
    if not exe_asset or not sums_asset:
        raise ValueError("CLI release missing pgextwin.exe or SHA256SUMS.txt")

    def parse_digest(asset: dict) -> str:
        digest = str(asset.get("digest", ""))
        if not digest.startswith("sha256:") or not SHA256_RE.fullmatch(digest[7:]):
            raise ValueError(f"Invalid asset digest on {asset.get('name')}: {digest}")
        return digest[7:]

    exe_url = f"https://github.com/{repo}/releases/download/{tag}/pgextwin.exe"
    sums_url = f"https://github.com/{repo}/releases/download/{tag}/SHA256SUMS.txt"
    release_url = f"https://github.com/{repo}/releases/tag/{tag}"
    if exe_asset.get("browser_download_url") != exe_url or sums_asset.get("browser_download_url") != sums_url:
        raise ValueError("CLI asset URLs are not canonical")
    if release.get("html_url") != release_url:
        raise ValueError("CLI release URL is not canonical")

    exe_bytes = int(exe_asset["size"])
    exe_sha = parse_digest(exe_asset)
    sums_sha = parse_digest(sums_asset)
    version = tag.removeprefix("cli-v")
    published_at = release["published_at"]
    published_date = published_at[:10]
    if not is_valid_calendar_date(published_date):
        raise ValueError(f"Invalid CLI published_at: {published_at}")

    exe_size_mb = f"{math.floor(exe_bytes / 10_000) / 100:.2f} MB"
    return {
        "schemaVersion": 1,
        "repository": repo,
        "tag": tag,
        "version": version,
        "releaseId": release["id"],
        "tagCommit": tag_commit,
        "targetCommitish": release.get("target_commitish"),
        "publishedAt": published_at,
        "publishedDateUtc": published_date,
        "prerelease": bool(release.get("prerelease")),
        "draft": bool(release.get("draft")),
        "releaseUrl": release_url,
        "assets": {
            "exe": {
                "id": exe_asset["id"],
                "name": exe_asset["name"],
                "sizeBytes": exe_bytes,
                "sizeDisplayMb": exe_size_mb,
                "sha256": exe_sha,
                "downloadUrl": exe_url,
            },
            "checksums": {
                "id": sums_asset["id"],
                "name": sums_asset["name"],
                "sizeBytes": int(sums_asset["size"]),
                "sha256": sums_sha,
                "downloadUrl": sums_url,
            },
        },
        "source": {
            "configPath": "site/cli-release.json",
            "snapshotPath": cli_cfg.get("snapshotPath"),
            "snapshotSha256": snapshot_sha,
            "mode": "live-github-api" if fetch_live else "pinned-snapshot",
        },
    }


def project_landscape_v1(identity: dict) -> dict:
    """Reconstruct the legacy v1 landscape record shape from an identity."""
    name = identity["name"]
    research = identity["research"]
    out: dict = {
        "schemaVersion": 1,
        "name": name,
        "displayName": identity.get("displayName", name),
        "description": research.get("descriptionOverride", identity["description"]),
        "upstreamRepository": identity["upstreamRepository"],
    }
    if identity["intake"]["class"] == "distributed":
        out["status"] = "implemented"
        out["pgextwinCatalogName"] = name
    else:
        out["status"] = research["status"]
    for key, value in research.items():
        if key in ("status", "descriptionOverride"):
            continue
        out[key] = copy.deepcopy(value)
    return out


def project_distribution_from_identity(
    name: str,
    identity: dict,
    ledger_projected: dict,
    packages_dir: str,
    *,
    release_source: package_ledger.ReleaseSource | None = None,
) -> dict:
    """Verify identity metadata and merge its distribution fields onto the ledger projection."""
    if identity.get("schemaVersion") != 1 or identity.get("name") != name:
        raise ValueError(f"Invalid identity header for {name}")
    intake = identity.get("intake")
    if (
        not isinstance(intake, dict)
        or intake.get("class") != "distributed"
        or intake.get("distributionAllowed") is not True
        or intake.get("expectedUpstreamRepository") != identity.get("upstreamRepository")
    ):
        raise ValueError(f"Identity {name} is not an authorized distributed entry")
    dist = identity.get("distribution")
    if not isinstance(dist, dict):
        raise ValueError(f"Missing distribution metadata on identity {name}")
    if dist.get("ledgerPath") != f"{packages_dir}/{name}.json":
        raise ValueError(f"Identity ledgerPath mismatch for {name}")

    derived = copy.deepcopy(ledger_projected)
    derived["name"] = name
    derived["displayName"] = identity.get("displayName", name)
    derived["description"] = identity["description"]
    derived["upstream"]["repository"] = identity["upstreamRepository"]
    central_only = identity_records.is_central_only_identity(identity)
    expected_dist_repo = identity_records.expected_distribution_repository(name, identity)
    if dist.get("repository") != expected_dist_repo:
        raise ValueError(f"Identity distribution repository mismatch for {name}")
    if release_source is not None and release_source.route == "central":
        derived["repository"] = release_source.repository
    else:
        if central_only:
            raise ValueError(f"Central-only extension {name} must use central release source")
        derived["repository"] = dist["repository"]
    derived["license"] = dist["license"]
    if "externalSourceRegistry" in dist:
        derived["externalSourceRegistry"] = dist["externalSourceRegistry"]
    else:
        derived.pop("externalSourceRegistry", None)
    return derived


def _read_v3_index(repo_root: Path, catalog_paths: dict) -> dict:
    index = read_json(repo_root / catalog_paths["index"])
    if (
        type(index) is not dict
        or index.get("schemaVersion") != 3
        or index.get("identitiesDir") != catalog_paths["identitiesDir"]
        or index.get("packagesDir") != catalog_paths["packagesDir"]
        or not isinstance(index.get("extensions"), list)
        or not isinstance(index.get("identities"), list)
    ):
        raise ValueError("Invalid catalog v3 index.json")
    return index


def load_distributed_records(repo_root: Path, catalog_paths: dict) -> list[dict]:
    index = _read_v3_index(repo_root, catalog_paths)
    names = index["extensions"]
    if names != sorted(set(names)) or not all(isinstance(n, str) and EXT_NAME_RE.fullmatch(n) for n in names):
        raise ValueError("Catalog index extensions must be unique, sorted, and valid")

    records: list[dict] = []
    pkg_dir = repo_root / catalog_paths["packagesDir"]
    id_dir = repo_root / catalog_paths["identitiesDir"]
    for name in names:
        identity = read_json(id_dir / f"{name}.json")
        central_only = identity_records.is_central_only_identity(identity)
        expected_top_repo = identity_records.expected_distribution_repository(name, identity)
        ledger = package_ledger.read_record(pkg_dir / f"{name}.json")
        if (
            ledger.get("name") != name
            or ledger.get("repository") != expected_top_repo
            or (central_only and ledger.get("repositoryId") != package_ledger.CENTRAL_REPOSITORY_ID)
        ):
            raise ValueError(f"Package ledger identity mismatch for {name}")
        latest_row = package_ledger.current_release(ledger)
        release_source = package_ledger.resolve_release_source(
            ledger, latest_row, central_only=central_only
        )
        projected = package_ledger.website_record(ledger, central_only=central_only)
        identity_derived = project_distribution_from_identity(
            name,
            identity,
            projected,
            catalog_paths["packagesDir"],
            release_source=release_source,
        )
        if identity_derived != projected:
            raise ValueError(f"Ledger projection differs from identities/{name}.json")
        records.append(projected)
    records.sort(key=lambda r: r["displayName"].lower())
    # Match JS localeCompare-like case-insensitive / standard sort stability on displayName
    records.sort(key=lambda r: (r["displayName"].casefold(), r["displayName"]))
    return records


def load_landscape_registry(repo_root: Path, catalog_paths: dict) -> list[dict]:
    identities_index = _read_v3_index(repo_root, catalog_paths)

    entries = identities_index["identities"]
    dist_names = identities_index["extensions"]
    if not all(isinstance(n, str) and EXT_NAME_RE.fullmatch(n) for n in dist_names) or len(set(dist_names)) != len(dist_names):
        raise ValueError("Invalid distributed roster in identities index")
    if not all(isinstance(e, dict) and isinstance(e.get("name"), str) and EXT_NAME_RE.fullmatch(e["name"]) for e in entries):
        raise ValueError("Invalid identity entries in identities index")
    names = [e["name"] for e in entries]
    if len(set(names)) != len(names):
        raise ValueError("Duplicate identity names in identities index")

    dist_roster = set(dist_names)
    if {e["name"] for e in entries if e.get("intakeClass") == "distributed"} != dist_roster:
        raise ValueError("Identities index distributed roster mismatch")

    id_dir = repo_root / catalog_paths["identitiesDir"]
    records: list[dict] = []
    for entry in entries:
        name = entry["name"]
        expected_rel = f"{catalog_paths['identitiesDir']}/{name}.json"
        if entry.get("path") != expected_rel:
            raise ValueError(f"Identity path mismatch for {name}: {entry.get('path')!r}")
        identity = read_json(id_dir / f"{name}.json")
        if (
            type(identity) is not dict
            or identity.get("schemaVersion") != 1
            or identity.get("name") != name
            or not isinstance(identity.get("intake"), dict)
            or not isinstance(identity.get("research"), dict)
        ):
            raise ValueError(f"Invalid identity record for {name}")
        intake = identity["intake"]
        intake_class = intake.get("class")
        if (
            intake_class not in ("distributed", "research-only")
            or intake_class != entry.get("intakeClass")
            or (intake_class == "distributed") != (name in dist_roster)
            or intake.get("distributionAllowed") is not (intake_class == "distributed")
        ):
            raise ValueError(f"Identity intake mismatch for {name}")
        if intake_class == "research-only" and "status" not in identity["research"]:
            raise ValueError(f"Research-only identity missing status on {name}")

        rec = project_landscape_v1(identity)
        if rec.get("schemaVersion") != 1 or rec.get("name") != name:
            raise ValueError(f"Invalid landscape record for {name}")
        if rec.get("status") not in ("implemented", "candidate", "not-planned"):
            raise ValueError(f"Invalid landscape status on {name}: {rec.get('status')}")
        if not is_valid_calendar_date(rec.get("lastReviewed")):
            raise ValueError(f"Invalid lastReviewed on {name}")
        if rec.get("status") == "implemented" and rec.get("pgextwinCatalogName") != name:
            raise ValueError(f"Implemented landscape entry mismatch on {name}")
        for url in rec.get("evidenceUrls", []):
            if not safe_https_url(url):
                raise ValueError(f"Unsafe evidence URL on {name}: {url}")
        for src in rec.get("windowsBinarySources", []):
            if not safe_https_url(src.get("url")):
                raise ValueError(f"Unsafe source URL on {name}: {src.get('url')}")
        records.append(rec)
    return records


def sort_landscape_records(records: list[dict]) -> list[dict]:
    alphabetical = sorted(records, key=lambda r: (r["displayName"].casefold(), r["displayName"]))
    order_map = {"wave-2": 0, "reserve": 1, "research": 2}

    def cand_key(r: dict) -> tuple[int, int, str, str]:
        rm = r.get("roadmap") or {}
        dec = rm.get("decision")
        k = order_map.get(dec, 3)
        ord_val = rm.get("order", 0) if k == 0 else 0
        return (k, ord_val, r["displayName"].casefold(), r["displayName"])

    candidates = sorted([r for r in alphabetical if r.get("status") == "candidate"], key=cand_key)
    idx = 0
    result = []
    for r in alphabetical:
        if r.get("status") == "candidate":
            result.append(candidates[idx])
            idx += 1
        else:
            result.append(r)
    return result


def build_landscape_browse_records(
    landscape_records: list[dict],
    direct_records: list[dict],
    standalone_records: list[dict],
    decisions_cfg: dict,
) -> list[dict]:
    by_name: dict[str, dict] = {r["name"]: dict(r) for r in landscape_records}
    decisions = decisions_cfg["decisions"]
    package_details = decisions_cfg["packageDetails"]
    bundle_aliases: dict[str, list[dict]] = {}
    for b in decisions_cfg.get("bundleAliases", []):
        bundle_aliases.setdefault(b["sourceItem"], []).append(b)
    suppressed_sources = set(decisions_cfg.get("suppressWindowsBinarySources", []))

    for name, dec in decisions.items():
        if "displayName" in dec and name not in by_name:
            dn = dec["displayName"]
            en_dn = dn["en"] if isinstance(dn, dict) else dn
            bilingual_dn = f"{dn['en']} / {dn['ja']}" if isinstance(dn, dict) else dn
            by_name[name] = {
                "name": name,
                "displayName": bilingual_dn,
                "displayNameLocalized": dn,
                "windowsBinarySources": [],
            }
            if en_dn and not isinstance(dn, dict):
                by_name[name]["displayName"] = en_dn

    def ensure_pkg_record(name: str) -> dict:
        detail = package_details.get(name, {})
        if name not in by_name:
            dn = detail.get("displayName", name)
            desc = detail.get("description")
            rec: dict = {"name": name, "displayName": dn, "windowsBinarySources": []}
            if desc:
                rec["descriptionLocalized"] = desc
                rec["description"] = f"{desc['en']} / {desc['ja']}"
            if detail.get("upstreamRepository"):
                rec["upstreamRepository"] = detail["upstreamRepository"]
            if detail.get("providerKind"):
                rec["providerKind"] = detail["providerKind"]
            by_name[name] = rec
        else:
            if detail.get("upstreamRepository") and not by_name[name].get("upstreamRepository"):
                by_name[name]["upstreamRepository"] = detail["upstreamRepository"]
            if detail.get("providerKind") and not by_name[name].get("providerKind"):
                by_name[name]["providerKind"] = detail["providerKind"]
        return by_name[name]

    def add_pkg(name: str, route: str, pkg: dict) -> None:
        rec = ensure_pkg_record(name)
        pkgs = rec.setdefault("packages", {})
        pkgs.setdefault(route, []).append(pkg)

    for route, pkg_list in (("external-direct", direct_records), ("external-standalone", standalone_records)):
        for pkg in pkg_list:
            item_name = pkg.get("extension") or pkg.get("item")
            add_pkg(item_name, route, pkg)
            for alias in bundle_aliases.get(item_name, ()):
                version_field = alias.get("versionField")
                if version_field and not pkg.get(version_field):
                    continue
                add_pkg(alias["bundledItem"], route, pkg)

    for name, rec in by_name.items():
        dec = decisions.get(name)
        if dec and "reason" in dec:
            rec["reasonLocalized"] = dec["reason"]
        distributions: list[str] = []
        if rec.get("status") == "implemented":
            distributions.append("implemented")
        distributions.extend(rec.get("packages", {}).keys())

        if dec and dec.get("clearPackagesAndEvidence"):
            rec["distributions"] = [dec["type"]]
            rec.pop("packages", None)
            rec["evidenceUrls"] = []
            rec["windowsBinarySources"] = []
        else:
            if not distributions:
                fallback = (dec.get("type") if dec else None) or rec.get("status")
                if fallback:
                    distributions = [fallback]
            rec["distributions"] = distributions
            if name in suppressed_sources:
                rec["windowsBinarySources"] = []

    return sort_landscape_records(list(by_name.values()))



def upstream_short_alias(name: str, upstream_repo: str | None) -> str | None:
    """Return short upstream repo name only when it differs from extension name."""
    if not upstream_repo or "/" not in upstream_repo:
        return None
    repo_short = upstream_repo.rsplit("/", 1)[1].strip()
    if not repo_short or repo_short.lower() == name.lower():
        return None
    return repo_short


def render_upstream_alias_html(name: str, upstream_repo: str | None, u: dict) -> str:
    """Return an inline upstream-name badge only when upstream repo name differs from extension name."""
    repo_short = upstream_short_alias(name, upstream_repo)
    if not repo_short:
        return ""
    label = format_template(u["upstreamAliasTemplate"], upstream=repo_short)
    return f' <span class="extension-upstream-alias">{esc(label)}</span>'


def og_locales(lang: str) -> tuple[str, str]:
    return ("ja_JP", "en_US") if lang == "ja" else ("en_US", "ja_JP")


def render_json_ld(data: dict) -> str:
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    safe = raw.replace("</", "<\\/")
    return f'<script type="application/ld+json">{safe}</script>'


def strip_html_tags(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", text)).strip()


def truncate_meta_description(text: str, max_len: int = 160) -> str:
    clean = re.sub(r"\s+", " ", text).strip()
    if len(clean) <= max_len:
        return clean
    clipped = clean[: max_len - 1].rstrip()
    if " " in clipped and not has_cjk(clipped):
        clipped = clipped.rsplit(" ", 1)[0]
    return clipped.rstrip(".,;:、。") + "…"


def build_home_json_ld(
    lang: str,
    site_base_url: str,
    ui: dict,
    dist_records: list[dict],
) -> str:
    u = ui[lang]
    page_url = f"{site_base_url}{lang}/"
    items = []
    for idx, rec in enumerate(dist_records, 1):
        items.append({
            "@type": "ListItem",
            "position": idx,
            "name": rec["displayName"],
            "url": f"{site_base_url}{lang}/extensions/{rec['name']}/",
        })
    graph = [
        {
            "@type": "WebSite",
            "@id": f"{site_base_url}#website",
            "name": "pgextwin",
            "url": site_base_url,
            "inLanguage": ["en", "ja"],
        },
        {
            "@type": "CollectionPage",
            "@id": f"{page_url}#webpage",
            "url": page_url,
            "name": u["homeTitle"],
            "description": u["homeMetaDescription"],
            "inLanguage": lang,
            "isPartOf": {"@id": f"{site_base_url}#website"},
            "mainEntity": {
                "@type": "ItemList",
                "name": u["catalogHeading"],
                "numberOfItems": len(dist_records),
                "itemListElement": items,
            },
        },
    ]
    return render_json_ld({"@context": "https://schema.org", "@graph": graph})


def build_cli_json_ld(
    lang: str,
    site_base_url: str,
    cli_meta: dict,
    cli_content: dict,
) -> str:
    c = cli_content["cliPage"][lang]
    version = cli_meta["version"]
    page_url = f"{site_base_url}{lang}/cli.html"
    steps = [
        {
            "@type": "HowToStep",
            "position": idx,
            "name": step["title"],
            "text": strip_html_tags(step["bodyHtml"]),
        }
        for idx, step in enumerate(c["flowSteps"], 1)
    ]
    graph = [
        {
            "@type": "SoftwareApplication",
            "@id": f"{page_url}#software",
            "name": "pgextwin CLI",
            "applicationCategory": "DeveloperApplication",
            "operatingSystem": "Windows x64",
            "softwareVersion": version,
            "datePublished": cli_meta["publishedDateUtc"],
            "url": page_url,
            "downloadUrl": cli_meta["assets"]["exe"]["downloadUrl"],
            "description": format_template(c["metaDescription"], version=version),
            "offers": {
                "@type": "Offer",
                "price": "0",
                "priceCurrency": "USD",
            },
        },
        {
            "@type": "HowTo",
            "@id": f"{page_url}#howto",
            "name": c["flowHeading"],
            "description": c["lead"],
            "inLanguage": lang,
            "step": steps,
        },
    ]
    return render_json_ld({"@context": "https://schema.org", "@graph": graph})


def build_extension_json_ld(
    lang: str,
    site_base_url: str,
    record: dict,
    desc_plain: str,
    pg_range: str,
    u: dict,
) -> str:
    name = record["name"]
    display_name = record["displayName"]
    upstream_repo = record["upstream"]["repository"]
    alias = upstream_short_alias(name, upstream_repo)
    page_url = f"{site_base_url}{lang}/extensions/{name}/"
    home_url = f"{site_base_url}{lang}/"
    pub_raw = record["latest"].get("publishedAt")
    pub_date = pub_raw[:10] if isinstance(pub_raw, str) and len(pub_raw) >= 10 else None
    up = record["upstream"]
    per_pg_versions = up.get("perPostgresql") or {}

    app: dict[str, object] = {
        "@type": "SoftwareApplication",
        "@id": f"{page_url}#software",
        "name": display_name,
        "description": desc_plain,
        "applicationCategory": "DeveloperApplication",
        "operatingSystem": "Windows x64",
        "softwareRequirements": f"PostgreSQL {pg_range} (Windows x64)" if pg_range else "PostgreSQL (Windows x64)",
        "url": page_url,
        "offers": {
            "@type": "Offer",
            "price": "0",
            "priceCurrency": "USD",
        },
    }
    if alias:
        app["alternateName"] = alias
    if pub_date:
        app["datePublished"] = pub_date
    rel_url = safe_https_url(record["latest"].get("releaseUrl"))
    if rel_url:
        app["releaseNotes"] = rel_url
    downloads = {
        major: url for major, download in record["postgresql"].items()
        if download.get("available") is True
        and (url := safe_https_url(download.get("downloadUrl")))
    }
    if per_pg_versions:
        # The central Release is a bundle, not a single upstream version.
        parts = []
        for major in sorted(downloads, key=int):
            item = {
                "@type": "SoftwareApplication",
                "@id": f"{page_url}#software-pg-{major}",
                "name": f"{display_name} (PostgreSQL {major})",
                "operatingSystem": "Windows x64",
                "softwareRequirements": f"PostgreSQL {major} (Windows x64)",
                "downloadUrl": downloads[major],
            }
            version = per_pg_versions.get(major, {}).get("version")
            if version:
                item["softwareVersion"] = version
            parts.append(item)
        if parts:
            app["hasPart"] = parts
    else:
        if up.get("version"):
            app["softwareVersion"] = up["version"]
        if downloads:
            app["downloadUrl"] = sorted(set(downloads.values()))

    breadcrumb = {
        "@type": "BreadcrumbList",
        "@id": f"{page_url}#breadcrumb",
        "itemListElement": [
            {
                "@type": "ListItem",
                "position": 1,
                "name": u["navCatalogTab"],
                "item": home_url,
            },
            {
                "@type": "ListItem",
                "position": 2,
                "name": display_name,
                "item": page_url,
            },
        ],
    }
    return render_json_ld({"@context": "https://schema.org", "@graph": [breadcrumb, app]})


def is_external_cli_only(record: dict) -> bool:
    dists = record.get("distributions", [])
    has_ext = any(d in ("external-direct", "external-standalone") for d in dists)
    return has_ext and "implemented" not in dists and bool(record.get("packages"))


def external_provider_display_name(record: dict, all_ext_pkgs: list[dict], u: dict) -> str:
    upstream_repo = record.get("upstreamRepository")
    provider = external_provider_label(all_ext_pkgs, upstream_repo)
    if provider:
        return provider
    if upstream_repo:
        return upstream_repo
    return u["unknown"]


def build_external_package_json_ld(
    lang: str,
    site_base_url: str,
    record: dict,
    display_name: str,
    desc_plain: str,
    provider_name: str,
    pg_range: str,
    all_ext_pkgs: list[dict],
    bundle_alias: dict | None,
    u: dict,
) -> str:
    name = record["name"]
    page_url = f"{site_base_url}{lang}/packages/{name}/"
    home_url = f"{site_base_url}{lang}/"
    cli_url = f"{site_base_url}{lang}/cli.html"
    upstream_repo = record.get("upstreamRepository")
    alias = upstream_short_alias(name, upstream_repo)

    def _ver_sort_key(ver: str) -> tuple[tuple[int, int | str], ...]:
        parts = re.split(r"([0-9]+)", ver or "")
        return tuple((0, int(tok)) if tok.isdigit() else (1, tok) for tok in parts if tok)

    def _arch_rank(arch_val: str) -> int:
        return 0 if arch_val == "x64" else (1 if arch_val in ("x86", "win32") else 2)

    ver_field = bundle_alias.get("versionField") if bundle_alias else None
    normalized_pkgs: list[dict[str, object]] = []
    for pkg in all_ext_pkgs:
        asset_name = str(pkg.get("assetName") or "")
        arch_val = _asset_arch(asset_name) or "x64"
        pg_raw = pkg.get("pgMajor")
        pg_str = str(pg_raw) if pg_raw is not None else None
        ver_val = str(pkg.get(ver_field) or pkg.get("upstreamVersion") or "")
        dl_url = safe_https_url(pkg.get("originalProviderUrl"))
        normalized_pkgs.append({
            "pgMajor": pg_str,
            "pgInt": int(pg_str) if (pg_str and pg_str.isdigit()) else -1,
            "arch": arch_val,
            "version": ver_val,
            "downloadUrl": dl_url,
            "assetName": asset_name,
            "latest": pkg.get("latest") is True,
        })

    # Canonical deterministic order independent of input row order.
    normalized_pkgs.sort(
        key=lambda r: (
            int(r["pgInt"]),
            _arch_rank(str(r["arch"])),
            str(r["arch"]),
            _ver_sort_key(str(r["version"])),
            str(r["assetName"]),
        )
    )

    arches = sorted({str(r["arch"]) for r in normalized_pkgs}, key=lambda a: (_arch_rank(a), a))
    os_str = ", ".join(f"Windows {a}" for a in arches) if arches else "Windows x64"

    # Select canonical primary record (prefer latest, x64, highest version, highest PG major)
    # so top-level softwareVersion and downloadUrl always correspond to the same package.
    primary_candidates = [r for r in normalized_pkgs if r["latest"]] or normalized_pkgs
    primary = max(
        primary_candidates,
        key=lambda r: (
            -_arch_rank(str(r["arch"])),
            _ver_sort_key(str(r["version"])),
            int(r["pgInt"]),
            str(r["assetName"]),
        ),
    ) if primary_candidates else None

    software_ver = str(primary["version"]) if primary and primary["version"] else ""
    primary_dl_url = str(primary["downloadUrl"]) if primary and primary["downloadUrl"] else ""

    has_part: list[dict[str, object]] = []
    for r in normalized_pkgs:
        pg_str = r["pgMajor"]
        arch_val = str(r["arch"])
        ver_val = str(r["version"])
        dl_url = r["downloadUrl"]
        part_name = (
            f"{display_name} (PostgreSQL {pg_str}, Windows {arch_val})"
            if pg_str
            else f"{display_name} (Windows {arch_val})"
        )
        part: dict[str, object] = {
            "@type": "SoftwareApplication",
            "name": part_name,
            "applicationCategory": "DeveloperApplication",
            "operatingSystem": f"Windows {arch_val}",
            "softwareRequirements": (
                f"PostgreSQL {pg_str} (Windows {arch_val})"
                if pg_str
                else f"Windows {arch_val} (independent of PostgreSQL major version)"
            ),
        }
        if ver_val:
            part["softwareVersion"] = ver_val
        if dl_url:
            part["downloadUrl"] = dl_url
        has_part.append(part)

    app: dict[str, object] = {
        "@type": "SoftwareApplication",
        "@id": f"{page_url}#software",
        "name": display_name,
        "description": desc_plain or display_name,
        "applicationCategory": "DeveloperApplication",
        "operatingSystem": os_str,
        "softwareRequirements": (
            f"PostgreSQL {pg_range} ({os_str})"
            if pg_range
            else f"{os_str} (independent of PostgreSQL major version)"
        ),
        "url": page_url,
        "publisher": {"@type": "Organization", "name": provider_name},
        "offers": {
            "@type": "Offer",
            "price": "0",
            "priceCurrency": "USD",
        },
    }
    if software_ver:
        app["softwareVersion"] = software_ver
    if alias:
        app["alternateName"] = alias
    if primary_dl_url:
        app["downloadUrl"] = primary_dl_url
    if has_part:
        app["hasPart"] = has_part

    breadcrumb = {
        "@type": "BreadcrumbList",
        "@id": f"{page_url}#breadcrumb",
        "itemListElement": [
            {"@type": "ListItem", "position": 1, "name": u["navCatalogTab"], "item": home_url},
            {"@type": "ListItem", "position": 2, "name": u["navCliTab"], "item": cli_url},
            {"@type": "ListItem", "position": 3, "name": display_name, "item": page_url},
        ],
    }
    return render_json_ld({"@context": "https://schema.org", "@graph": [breadcrumb, app]})


def build_hub_json_ld(
    lang: str,
    site_base_url: str,
    page_url: str,
    page_title: str,
    meta_desc: str,
    breadcrumb_name: str,
    list_name: str,
    list_items: list[tuple[str, str]],
    u: dict,
) -> str:
    home_url = f"{site_base_url}{lang}/"
    breadcrumb = {
        "@type": "BreadcrumbList",
        "@id": f"{page_url}#breadcrumb",
        "itemListElement": [
            {"@type": "ListItem", "position": 1, "name": u["navCatalogTab"], "item": home_url},
            {"@type": "ListItem", "position": 2, "name": breadcrumb_name, "item": page_url},
        ],
    }
    collection = {
        "@type": "CollectionPage",
        "@id": f"{page_url}#webpage",
        "url": page_url,
        "name": page_title,
        "description": meta_desc,
        "inLanguage": lang,
        "isPartOf": {"@id": f"{site_base_url}#website"},
        "mainEntity": {
            "@type": "ItemList",
            "name": list_name,
            "numberOfItems": len(list_items),
            "itemListElement": [
                {"@type": "ListItem", "position": idx, "name": item_name, "url": item_url}
                for idx, (item_name, item_url) in enumerate(list_items, 1)
            ],
        },
    }
    return render_json_ld({"@context": "https://schema.org", "@graph": [breadcrumb, collection]})


def build_guide_json_ld(
    lang: str,
    site_base_url: str,
    guide_lang: dict,
    u: dict,
) -> str:
    home_url = f"{site_base_url}{lang}/"
    page_url = f"{site_base_url}{lang}/guide.html"
    breadcrumb = {
        "@type": "BreadcrumbList",
        "@id": f"{page_url}#breadcrumb",
        "itemListElement": [
            {"@type": "ListItem", "position": 1, "name": u["navCatalogTab"], "item": home_url},
            {"@type": "ListItem", "position": 2, "name": u["navGuideTab"], "item": page_url},
        ],
    }
    howto = {
        "@type": "HowTo",
        "@id": f"{page_url}#howto",
        "name": guide_lang["h1"],
        "description": guide_lang["lead"],
        "inLanguage": lang,
        "step": [
            {
                "@type": "HowToStep",
                "position": idx,
                "name": step["heading"],
                "text": " ".join(step["paragraphs"]),
            }
            for idx, step in enumerate(guide_lang["steps"], 1)
        ],
    }
    faq = {
        "@type": "FAQPage",
        "@id": f"{page_url}#faq",
        "inLanguage": lang,
        "mainEntity": [
            {
                "@type": "Question",
                "name": item["question"],
                "acceptedAnswer": {
                    "@type": "Answer",
                    "text": item["answer"],
                },
            }
            for item in guide_lang["faqs"]
        ],
    }
    return render_json_ld({"@context": "https://schema.org", "@graph": [breadcrumb, howto, faq]})


def render_sitemap_xml(
    site_base_url: str,
    dist_records: list[dict],
    *,
    external_package_records: list[dict] | None = None,
    available_majors: list[int] | None = None,
    active_tag_ids: list[str] | None = None,
    has_guide: bool = False,
) -> bytes:
    # A deployment or a binary's release date does not establish when the
    # document last changed. Omit lastmod until we have per-page evidence.
    def url_block(en_loc: str, ja_loc: str, loc: str) -> str:
        return (
            "  <url>\n"
            f"    <loc>{esc(loc)}</loc>\n"
            f'    <xhtml:link rel="alternate" hreflang="en" href="{esc(en_loc)}"/>\n'
            f'    <xhtml:link rel="alternate" hreflang="ja" href="{esc(ja_loc)}"/>\n'
            f'    <xhtml:link rel="alternate" hreflang="x-default" href="{esc(en_loc)}"/>\n'
            "  </url>\n"
        )

    blocks: list[str] = []
    en_home = f"{site_base_url}en/"
    ja_home = f"{site_base_url}ja/"
    blocks.append(url_block(en_home, ja_home, en_home))
    blocks.append(url_block(en_home, ja_home, ja_home))

    en_cli = f"{site_base_url}en/cli.html"
    ja_cli = f"{site_base_url}ja/cli.html"
    blocks.append(url_block(en_cli, ja_cli, en_cli))
    blocks.append(url_block(en_cli, ja_cli, ja_cli))

    if has_guide:
        en_guide = f"{site_base_url}en/guide.html"
        ja_guide = f"{site_base_url}ja/guide.html"
        blocks.append(url_block(en_guide, ja_guide, en_guide))
        blocks.append(url_block(en_guide, ja_guide, ja_guide))

    for rec in dist_records:
        name = rec["name"]
        en_ext = f"{site_base_url}en/extensions/{name}/"
        ja_ext = f"{site_base_url}ja/extensions/{name}/"
        blocks.append(url_block(en_ext, ja_ext, en_ext))
        blocks.append(url_block(en_ext, ja_ext, ja_ext))

    for rec in external_package_records or []:
        name = rec["name"]
        en_pkg = f"{site_base_url}en/packages/{name}/"
        ja_pkg = f"{site_base_url}ja/packages/{name}/"
        blocks.append(url_block(en_pkg, ja_pkg, en_pkg))
        blocks.append(url_block(en_pkg, ja_pkg, ja_pkg))

    for major in sorted(available_majors or [], reverse=True):
        en_pg = f"{site_base_url}en/pg/{major}/"
        ja_pg = f"{site_base_url}ja/pg/{major}/"
        blocks.append(url_block(en_pg, ja_pg, en_pg))
        blocks.append(url_block(en_pg, ja_pg, ja_pg))

    for tid in active_tag_ids or []:
        en_tag = f"{site_base_url}en/tags/{tid}/"
        ja_tag = f"{site_base_url}ja/tags/{tid}/"
        blocks.append(url_block(en_tag, ja_tag, en_tag))
        blocks.append(url_block(en_tag, ja_tag, ja_tag))

    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"\n'
        '        xmlns:xhtml="http://www.w3.org/1999/xhtml">\n'
        + "".join(blocks)
        + "</urlset>\n"
    )
    return xml.encode("utf-8")


def render_robots_txt(site_base_url: str) -> bytes:
    return f"User-agent: *\nAllow: /\n\nSitemap: {site_base_url}sitemap.xml\n".encode("utf-8")


def _prepare_distribution_parts(
    record: dict,
    lang: str,
    ui: dict,
    descriptions_i18n: dict,
    scenarios_i18n: dict,
    pg_lifecycle: dict[str, dict],
    effective_date: str,
    *,
    catalog_metadata: dict | None = None,
    external_direct_majors_by_ext: dict[str, list[int]] | None = None,
    tags_cfg: dict | None = None,
    sub_heading_tag: str = "h4",
    evidence_heading_tag: str = "h5",
    compact_pg_list: bool = False,
) -> dict:
    u = ui[lang]
    name = record["name"]
    display_name = record["displayName"]
    upstream_repo = record["upstream"]["repository"]
    desc_entry = descriptions_i18n.get(f"{name}.distribution")
    stable_desc_ja = (
        desc_entry["ja"]
        if desc_entry and desc_entry.get("sourceEn") == record["description"]
        else None
    )
    desc_html, desc_plain = render_localized_text(
        record["description"], lang, u, stable_ja=stable_desc_ja, pending_badge=True
    )

    majors_desc = [
        int(m) for m, info in record["postgresql"].items() if info.get("available") is True
    ]
    majors_desc.sort(reverse=True)
    majors_asc = sorted(majors_desc)
    latest_major = majors_desc[0] if majors_desc else None

    upstream_meta = (catalog_metadata or {}).get("upstreamRepositories", {}).get(upstream_repo)
    is_archived = bool(isinstance(upstream_meta, dict) and upstream_meta.get("archived") is True)
    size_entry = (catalog_metadata or {}).get("selfBuiltAssetSizes", {}).get(name)
    asset_sizes_map: dict[str, int] = (
        size_entry.get("assets", {})
        if isinstance(size_entry, dict) and size_entry.get("releaseTag") == record["latest"]["releaseTag"]
        else {}
    )
    observed_sizes: list[int] = []

    # Purpose tags for this extension
    tag_defs_by_id = {t["id"]: t for t in (tags_cfg or {}).get("tags", [])}
    ext_tag_ids = [tid for tid in (tags_cfg or {}).get("extensions", {}).get(name, []) if tid in tag_defs_by_id]
    tag_labels_for_search: list[str] = []
    card_tag_buttons: list[str] = []
    for tid in ext_tag_ids:
        tdef = tag_defs_by_id[tid]
        tag_labels_for_search.extend([tdef["label"]["en"], tdef["label"]["ja"]])
        card_tag_buttons.append(
            f'<button type="button" class="card-tag-pill" data-tag-pick="{esc(tid)}">{esc(tdef["label"][lang])}</button>'
        )

    # Binary table rows (descending)
    table_rows: list[str] = []
    up = record["upstream"]
    for m in majors_desc:
        info = record["postgresql"][str(m)]
        lc = pg_lifecycle.get(str(m))
        eol = lc["eol"] if lc else ""
        if is_valid_calendar_date(eol):
            status = "maintained" if effective_date <= eol else "historical"
        else:
            status = "unknown"
        badge_text = u["maintained"] if status == "maintained" else (u["eolHistorical"] if status == "historical" else u["lifecycleUnknown"])

        dl_url = safe_https_url(info.get("downloadUrl"))
        zip_cell = (
            f'<a class="download-link download-link--compact" href="{esc(dl_url)}">{esc(u["downloadZip"])}</a>'
            if dl_url
            else f'<span class="link-unavailable">{esc(u["directDownloadUnavailable"])}</span>'
        )
        asset_bytes = asset_sizes_map.get(info["asset"])
        size_str = format_byte_size(asset_bytes)
        if isinstance(asset_bytes, int) and asset_bytes > 0:
            observed_sizes.append(asset_bytes)
        size_html = f'<span class="asset-size">({esc(size_str)})</span>' if size_str else ""
        zip_cell += f'<code class="asset-name">{esc(info["asset"])}</code>{size_html}'

        ev = info.get("evidence", {})
        supp_links: list[str] = []
        copy_aria = format_template(u["copySha256Aria"], displayName=display_name, major=m)
        supp_links.append(
            f'<button class="copy-button copy-button--inline" type="button" aria-label="{esc(copy_aria)}" '
            f'data-sha256="{esc(info["sha256"])}">{esc(u["copySha256"])}</button>'
        )
        sbom_url = safe_https_url(ev.get("sbom", {}).get("downloadUrl")) if ev.get("sbom", {}).get("available") else None
        vuln_url = safe_https_url(ev.get("vulnerabilityReport", {}).get("downloadUrl")) if ev.get("vulnerabilityReport", {}).get("available") else None
        if sbom_url:
            supp_links.append(f'<a class="inline-link" href="{esc(sbom_url)}">{esc(u["spdxSbomLink"])}</a>')
        if vuln_url:
            supp_links.append(f'<a class="inline-link" href="{esc(vuln_url)}">{esc(u["grypeReportLink"])}</a>')
        if not sbom_url and not vuln_url:
            supp_links.append(f'<span class="muted-note">{esc(u["notPublishedForRelease"])}</span>')

        table_rows.append(
            f'<tr data-pg="{m}">'
            f'<th scope="row"><span class="pg-cell-num">PG {m}</span>'
            f'<span class="lifecycle-badge lifecycle-badge--{status}" data-pg-badge="{m}" data-eol="{esc(eol)}">{esc(badge_text)}</span></th>'
            f'<td>{zip_cell}</td>'
            f'<td><div class="supporting-links">{"".join(supp_links)}</div></td></tr>'
        )

    # Overview dl.meta
    if up.get("version"):
        up_ver_label = up["version"]
    elif up.get("perPostgresql"):
        up_ver_label = u["perPostgresqlMajor"]
    else:
        up_ver_label = u["unknown"]
    pub_raw = record["latest"]["publishedAt"]
    pub_date = pub_raw[:10] if isinstance(pub_raw, str) and len(pub_raw) >= 10 else u["unknown"]

    ext_direct_majors = (external_direct_majors_by_ext or {}).get(name) or []
    if ext_direct_majors:
        origin_label = format_template(
            u["originSelfBuiltHybrid"],
            selfMajors=format_major_ranges(majors_asc),
            extMajors=format_major_ranges(ext_direct_majors),
        )
        origin_short = u["originShortHybrid"]
    else:
        origin_label = u["originSelfBuilt"]
        origin_short = u["originShortSelfBuilt"]

    ver_key = derive_self_built_verification_key(record)
    ver_label = format_verification_label(ver_key, u)
    ver_short = u["verificationShortLabels"].get(ver_key, ver_key)
    size_range_str = format_byte_size_range(observed_sizes)

    meta_rows: list[tuple[str, str, bool]] = [
        (u["originLabel"], origin_label, False),
        (u["verificationLabel"], ver_label, False),
        (u["upstreamVersion"], up_ver_label, False),
        (u["pgextwinRelease"], record["latest"]["releaseTag"], False),
        (u["pgextwinPublishedLabel"], f"{pub_date} UTC", False),
    ]
    meta_rows.extend(build_upstream_meta_rows(upstream_repo, upstream_meta, u))
    meta_rows.append((u["architecture"], f'Windows {record["architecture"]}', False))
    meta_rows.append((u["license"], record["license"], False))
    if size_range_str:
        meta_rows.append((u["packageSizeLabel"], size_range_str, False))
    meta_html = render_meta_dl(meta_rows)

    # Quick facts strip inside detail dialog
    dialog_fact_pills: list[str] = [
        f'<span class="fact-pill">{esc(origin_short)}</span>',
        f'<span class="fact-pill">{esc(ver_short)}</span>',
        f'<span class="fact-pill">{esc(record["license"])}</span>',
    ]
    if size_range_str:
        dialog_fact_pills.append(f'<span class="fact-pill">{esc(size_range_str)}</span>')
    if is_archived:
        dialog_fact_pills.append(f'<span class="meta-badge meta-badge--archived">{esc(u["archivedBadge"])}</span>')

    # Runtime section
    req = record["runtime"]["requirements"]
    preload_val = req.get("preload", "unknown")
    if preload_val == "none":
        preload_chip = f'<span class="req-pill req-pill--none">{esc(u["preloadBadgeNone"])}</span>'
    elif preload_val in ("shared", "session", "either"):
        preload_chip = f'<span class="req-pill req-pill--req">{esc(u["preloadBadgeRequired"])}</span>'
    elif preload_val == "optional":
        preload_chip = f'<span class="req-pill req-pill--opt">{esc(u["preloadBadgeOptional"])}</span>'
    else:
        preload_chip = ""

    ce = req["clientExecutable"]
    ce_paths = [p for p in ce.get("packagePaths", []) if isinstance(p, str) and p.strip()]
    if ce.get("required") is True:
        ce_label = u["clientExeRequired"] + (f' — {", ".join(ce_paths)}' if ce_paths else "")
    else:
        ce_label = u["clientExeNotRequired"]
    runtime_items = [
        u["extensionCreationLabels"].get(req["extensionCreation"], u["extensionCreationLabels"]["unknown"]),
        u["preloadLabels"].get(preload_val, u["preloadLabels"]["unknown"]),
        u["bgwUsed"] if req.get("backgroundWorker") is True else u["bgwNotUsed"],
        ce_label,
    ]
    runtime_lis = "".join(f'<li class="runtime-item">{esc(x)}</li>' for x in runtime_items)
    runtime_html = (
        f'<section class="runtime-section"><{sub_heading_tag}>{esc(u["runtime"])}</{sub_heading_tag}>'
        f'<ul class="runtime-list">{runtime_lis}</ul>'
        f"</section>"
    )

    # CLI quick command inside details
    cli_pg = latest_major if latest_major is not None else 18
    cli_cmd = format_cli_download_command(name, "pgextwin", cli_pg)
    cli_cmd_html = (
        f'<section class="detail-cli-box">'
        f'<{sub_heading_tag}>{esc(u["cliCommandHeading"])}</{sub_heading_tag}>'
        f'<div class="code-with-copy">'
        f'<pre><code data-cli-cmd-ext="{esc(name)}">{esc(cli_cmd)}</code></pre>'
        f'<button class="copy-cmd-btn" type="button" data-copy-text="{esc(cli_cmd)}" data-cli-copy-ext="{esc(name)}">{esc(u["copyCommand"])}</button>'
        f'</div></section>'
    )

    # PostgreSQL binaries list (ascending)
    pg_items: list[str] = []
    for m in majors_asc:
        info = record["postgresql"][str(m)]
        lc = pg_lifecycle.get(str(m))
        eol = lc["eol"] if lc else ""
        if is_valid_calendar_date(eol):
            status = "maintained" if effective_date <= eol else "historical"
        else:
            status = "unknown"
        if status == "maintained":
            badge_text = u["maintained"]
            detail_text = format_template(u["binaryDetailMaintained"], eol=eol)
        elif status == "historical":
            badge_text = u["eolHistorical"]
            detail_text = format_template(u["binaryDetailHistorical"], major=m, eol=eol)
        else:
            badge_text = u["lifecycleUnknown"]
            detail_text = u["binaryDetailUnknown"]

        per_pg_ver = (up.get("perPostgresql") or {}).get(str(m), {}).get("version")
        up_major_html = (
            f'<p class="pg-version-upstream">{esc(format_template(u["upstreamVersionForMajor"], major=m, version=per_pg_ver))}</p>'
            if per_pg_ver
            else ""
        )
        dl_url = safe_https_url(info.get("downloadUrl"))
        pg_size_str = format_byte_size(asset_sizes_map.get(info["asset"]))
        pg_size_html = f'<span class="asset-size">({esc(pg_size_str)})</span>' if pg_size_str else ""
        if compact_pg_list:
            dl_row_html = ""
            checksum_html = (
                f'<div class="checksum-block">'
                f'<span class="checksum-label">{esc(u["zipSha256"])}</span>'
                f'<code class="checksum">{esc(info["sha256"])}</code>'
                f"</div>"
            )
        else:
            dl_row = (
                f'<a class="download-link" href="{esc(dl_url)}">{esc(u["downloadZip"])}</a>{pg_size_html}'
                if dl_url
                else f'<span class="link-unavailable">{esc(u["directDownloadUnavailable"])}</span>'
            )
            dl_row_html = f'<div class="download-row">{dl_row}</div>'
            copy_aria = format_template(u["copySha256Aria"], displayName=display_name, major=m)
            checksum_html = (
                f'<div class="checksum-block">'
                f'<span class="checksum-label">{esc(u["zipSha256"])}</span>'
                f'<code class="checksum">{esc(info["sha256"])}</code>'
                f'<button class="copy-button" type="button" aria-label="{esc(copy_aria)}" data-sha256="{esc(info["sha256"])}">{esc(u["copySha256"])}</button>'
                f"</div>"
            )

        ev = info.get("evidence", {})
        bpa = ev.get("buildProvenanceAttestation", {}).get("available") is True
        sbom_ok = ev.get("sbom", {}).get("available") is True and safe_https_url(ev.get("sbom", {}).get("downloadUrl"))
        sa_ok = ev.get("sbomAttestation", {}).get("available") is True
        vuln_ok = ev.get("vulnerabilityReport", {}).get("available") is True and safe_https_url(ev.get("vulnerabilityReport", {}).get("downloadUrl"))
        if not (bpa or sbom_ok or sa_ok or vuln_ok):
            ev_body = f'<p class="evidence-note">{esc(u["historicalEvidenceNote"])}</p>'
        elif compact_pg_list:
            bpa_state = u["available"] if bpa else u["notPublishedForRelease"]
            sa_state = u["available"] if sa_ok else u["notPublishedForRelease"]
            ev_summary = (
                f'{format_template(u["buildProvenanceLabel"], state=bpa_state)} · '
                f'{format_template(u["sbomAttestationLabel"], state=sa_state)}'
            )
            ev_body = f'<p class="evidence-note">{esc(ev_summary)}</p>'
        else:
            bpa_state = u["available"] if bpa else u["notPublishedForRelease"]
            sa_state = u["available"] if sa_ok else u["notPublishedForRelease"]
            ev_lis = [
                f'<li>{esc(format_template(u["buildProvenanceLabel"], state=bpa_state))}</li>',
                (
                    f'<li>{esc(u["spdxSbomPrefix"])}<a class="inline-link" href="{esc(sbom_ok)}">{esc(u["downloadSpdxJson"])}</a></li>'
                    if sbom_ok
                    else f'<li>{esc(u["spdxSbomUnavailable"])}</li>'
                ),
                f'<li>{esc(format_template(u["sbomAttestationLabel"], state=sa_state))}</li>',
                (
                    f'<li>{esc(u["vulnerabilityReportPrefix"])}<a class="inline-link" href="{esc(vuln_ok)}">{esc(u["downloadGrypeReport"])}</a></li>'
                    if vuln_ok
                    else f'<li>{esc(u["vulnerabilityReportUnavailable"])}</li>'
                ),
            ]
            ev_body = f'<ul class="evidence-list">{"".join(ev_lis)}</ul>'

        pg_items.append(
            f'<li data-pg="{m}"><details class="pg-version" data-pg="{m}" data-eol="{esc(eol)}">'
            f'<summary class="pg-version-summary">'
            f'<span class="pg-version-title"><strong>PostgreSQL {m}</strong></span>'
            f'<span class="lifecycle-badge lifecycle-badge--{status}">{esc(badge_text)}</span>'
            f'</summary>'
            f'<div class="pg-version-body">'
            f'<p class="pg-version-detail">{esc(detail_text)}</p>'
            f'{up_major_html}'
            f'{dl_row_html}'
            f'{checksum_html}'
            f'<section class="evidence"><{evidence_heading_tag}>{esc(u["supplyChainEvidence"])}</{evidence_heading_tag}>{ev_body}</section>'
            f'</div></details></li>'
        )

    # Capabilities / Test Contract
    cap = record["capabilities"]
    scenario_items: list[str] = []
    for sc in cap["functionalScenarios"]:
        sc_id = sc["id"]
        sc_src = sc["description"]
        blob_hash = git_blob_sha256(sc_src)
        stable_key = f"{name}:{sc_id}:{blob_hash}"
        sc_entry = scenarios_i18n.get(stable_key)
        sc_ja = sc_entry["ja"] if sc_entry and sc_entry.get("sourceEn") == sc_src else None
        sc_html, _ = render_localized_text(sc_src, lang, u, stable_ja=sc_ja, pending_badge=True)

        pg_majors = sc.get("postgresqlMajors") or []
        majors_attr = ",".join(str(x) for x in pg_majors)
        scope_html = ""
        if pg_majors:
            ranges = format_major_ranges(pg_majors)
            scope_text = format_template(u["scenarioScopeTemplate"], ranges=ranges)
            scope_html = f'<span class="scope-badge">{esc(scope_text)}</span>'
        scenario_items.append(
            f'<li class="scenario-item" data-pg-majors="{esc(majors_attr)}">'
            f'<span>{sc_html}</span>{scope_html}<code class="scenario-id">{esc(sc_id)}</code></li>'
        )
    scenario_items.append(f'<li class="scenario-item scenario-empty" hidden>{esc(u["noScenarioForMajor"])}</li>')

    cov = cap["coverage"]
    cov_rows = []
    for cov_key, cov_label in u["coverageFields"].items():
        cov_status = cov.get(cov_key, "unknown")
        cov_text = u["coverageStatuses"].get(cov_status, u["coverageStatuses"]["unknown"])
        cov_rows.append(
            f'<dt>{esc(cov_label)}</dt>'
            f'<dd class="coverage-status coverage-status--{esc(cov_status)}">{esc(cov_text)}</dd>'
        )

    cap_src = record["capabilitiesSource"]
    cap_src_label = f'{cap_src["repository"]}/{cap_src["path"]} @ {cap_src["commit"]}'
    cap_src_href = capability_source_url(cap_src)
    cap_src_link = (
        f'<a class="inline-link" href="{esc(cap_src_href)}">{esc(cap_src_label)}</a>'
        if cap_src_href
        else esc(cap_src_label)
    )

    actions_links: list[str] = []
    rel_url = safe_https_url(record["latest"].get("releaseUrl"))
    repo_url = github_repo_url(record["repository"])
    up_url = upstream_repo_url(upstream_repo)
    if rel_url:
        actions_links.append(f'<a class="inline-link" href="{esc(rel_url)}">{esc(u["releasePage"])}</a>')
    if repo_url:
        actions_links.append(f'<a class="inline-link" href="{esc(repo_url)}">{esc(u["repository"])}</a>')
    if up_url:
        actions_links.append(f'<a class="inline-link" href="{esc(up_url)}">{esc(u["upstream"])}</a>')
    actions_aria = format_template(u["projectLinksAria"], displayName=display_name)

    # Compact card face
    pg_range_raw = format_major_ranges(majors_asc) if majors_asc else ""
    pg_range_label = f"PG {pg_range_raw}" if pg_range_raw else ""
    archived_pill = f'<span class="meta-badge meta-badge--archived">{esc(u["archivedBadge"])}</span>' if is_archived else ""
    alias_html = render_upstream_alias_html(name, upstream_repo, u)
    pg_mini_badges = "".join(f'<span class="summary-pg" data-pg="{m}">PG {m}</span>' for m in majors_desc)
    repo_short = upstream_repo.rsplit("/", 1)[-1] if "/" in upstream_repo else upstream_repo
    search_parts = [name, display_name, record["description"], desc_plain, upstream_repo, repo_short, record["license"], *tag_labels_for_search]
    search_text = "\n".join(dict.fromkeys(p for p in search_parts if p))

    return {
        "u": u,
        "name": name,
        "display_name": display_name,
        "desc_html": desc_html,
        "desc_plain": desc_plain,
        "ext_tag_ids": ext_tag_ids,
        "majors_desc": majors_desc,
        "majors_asc": majors_asc,
        "card_tag_buttons": card_tag_buttons,
        "pg_range_raw": pg_range_raw,
        "pg_range_label": pg_range_label,
        "archived_pill": archived_pill,
        "alias_html": alias_html,
        "pg_mini_badges": pg_mini_badges,
        "preload_chip": preload_chip,
        "dialog_fact_pills": dialog_fact_pills,
        "table_rows": table_rows,
        "cli_cmd_html": cli_cmd_html,
        "pg_items": pg_items,
        "meta_html": meta_html,
        "runtime_html": runtime_html,
        "actions_aria": actions_aria,
        "actions_links": actions_links,
        "scenario_items": scenario_items,
        "cov_rows": cov_rows,
        "cap_src_link": cap_src_link,
        "search_text": search_text,
    }


def render_distribution_card(
    record: dict,
    lang: str,
    ui: dict,
    descriptions_i18n: dict,
    scenarios_i18n: dict,
    pg_lifecycle: dict[str, dict],
    effective_date: str,
    *,
    catalog_metadata: dict | None = None,
    external_direct_majors_by_ext: dict[str, list[int]] | None = None,
    tags_cfg: dict | None = None,
) -> tuple[str, str]:
    p = _prepare_distribution_parts(
        record,
        lang,
        ui,
        descriptions_i18n,
        scenarios_i18n,
        pg_lifecycle,
        effective_date,
        catalog_metadata=catalog_metadata,
        external_direct_majors_by_ext=external_direct_majors_by_ext,
        tags_cfg=tags_cfg,
        sub_heading_tag="h4",
        evidence_heading_tag="h5",
        compact_pg_list=True,
    )
    u = p["u"]
    name = p["name"]
    display_name = p["display_name"]
    permalink_aria = format_template(u["extensionPageLinkAria"], displayName=display_name)

    card_html = (
        f'<article class="extension-card" data-extension="{esc(name)}" data-display-name="{esc(display_name)}" '
        f'data-tags="{esc(",".join(p["ext_tag_ids"]))}" data-pg-range="{esc(p["pg_range_label"])}">'
        f'<div class="card-face">'
        f'<div class="card-head">'
        f'<h3 class="extension-title">{esc(display_name)}{p["alias_html"]}</h3>'
        f'{p["archived_pill"]}'
        f'</div>'
        f'<p class="extension-description">{p["desc_html"]}</p>'
        + (f'<div class="card-tags">{"".join(p["card_tag_buttons"])}</div>' if p["card_tag_buttons"] else "")
        + f'<div class="card-quick-meta">'
        f'<span class="card-pg-range" title="{esc(p["pg_range_label"])}">{esc(p["pg_range_label"])}</span>'
        f'<span class="card-license">{esc(record["license"])}</span>'
        f'{p["preload_chip"]}'
        f'</div>'
        f'<div class="card-footer">'
        f'<span class="card-quick-dl" data-quick-dl></span>'
        f'<div class="card-footer-actions">'
        f'<a class="inline-link card-permalink" href="./extensions/{esc(name)}/" aria-label="{esc(permalink_aria)}">{esc(u["extensionPageLink"])}</a>'
        f'<button type="button" class="btn-card-open" data-open-extension="{esc(name)}">{esc(u["openDetails"])}</button>'
        f'</div>'
        f'</div>'
        f'</div>'
        f'<details class="extension-collapse" id="extension-{esc(name)}">'
        f'<summary class="extension-summary">'
        f'<span class="extension-summary-badges">{p["pg_mini_badges"]}</span>'
        f'<span class="summary-affordance">{esc(u["viewDownloads"])}</span>'
        f'</summary>'
        f'<div class="extension-details-body" data-dialog-title="{esc(display_name)}">'
        f'<div class="detail-lead">'
        f'<p class="detail-desc">{p["desc_html"]}</p>'
        f'<div class="dialog-fact-pills">{"".join(p["dialog_fact_pills"])}</div>'
        f'</div>'
        f'<div class="detail-panel" data-panel="downloads">'
        f'<section class="binary-section"><h4>{esc(u["originalWindowsBinaries"])}</h4>'
        f'<p class="binary-intro">{esc(u["binaryIntro"])}</p>'
        f'<div class="binary-table-scroll"><table class="binary-table">'
        f'<thead><tr><th scope="col">{esc(u["colPostgresql"])}</th>'
        f'<th scope="col">{esc(u["colOriginalZip"])}</th>'
        f'<th scope="col">{esc(u["colSupportingArtifacts"])}</th></tr></thead>'
        f'<tbody>{"".join(p["table_rows"])}</tbody></table></div>'
        f'<p class="binary-hint">{esc(u["binaryHint"])}</p></section>'
        f'{p["cli_cmd_html"]}'
        f'<h4 class="pg-heading">{esc(u["postgresqlBinaries"])}</h4>'
        f'<ul class="pg-list">{"".join(p["pg_items"])}</ul>'
        f'</div>'
        f'<div class="detail-panel" data-panel="metadata">'
        f'<h4 class="visually-hidden">{esc(u["overview"])}</h4>'
        f'<dl class="meta">{p["meta_html"]}</dl>'
        f'{p["runtime_html"]}'
        f'<nav class="card-actions" aria-label="{esc(p["actions_aria"])}">{"".join(p["actions_links"])}</nav>'
        f'</div>'
        f'<div class="detail-panel" data-panel="ci">'
        f'<div class="capabilities-body">'
        f'<h5>{esc(u["testedCapabilities"])}</h5>'
        f'<ul class="scenario-list">{"".join(p["scenario_items"])}</ul>'
        f'<h5>{esc(u["ciCoverage"])}</h5>'
        f'<dl class="coverage-list">{"".join(p["cov_rows"])}</dl>'
        f'<p class="capability-source">{esc(u["capabilitySourcePrefix"])}{p["cap_src_link"]}</p>'
        f'</div></div>'
        f'</div></details></article>'
    )
    return card_html, p["search_text"]


def render_extension_page(
    *,
    record: dict,
    lang: str,
    template_text: str,
    site_base_url: str,
    effective_date: str,
    ui: dict,
    cli_meta: dict,
    cli_content: dict,
    descriptions_i18n: dict,
    scenarios_i18n: dict,
    pg_lifecycle: dict[str, dict],
    dist_records: list[dict],
    catalog_metadata: dict | None = None,
    external_direct_majors_by_ext: dict[str, list[int]] | None = None,
    direct_records: list[dict] | None = None,
    tags_cfg: dict | None = None,
) -> str:
    p = _prepare_distribution_parts(
        record,
        lang,
        ui,
        descriptions_i18n,
        scenarios_i18n,
        pg_lifecycle,
        effective_date,
        catalog_metadata=catalog_metadata,
        external_direct_majors_by_ext=external_direct_majors_by_ext,
        tags_cfg=tags_cfg,
        sub_heading_tag="h3",
        evidence_heading_tag="h4",
    )
    u = p["u"]
    name = p["name"]
    display_name = p["display_name"]
    other_lang = "ja" if lang == "en" else "en"
    lang_nav = (
        f'<a href="../../../{lang}/extensions/{esc(name)}/" lang="{lang}" aria-current="page">{esc(u["languageName"])}</a>'
        f'<a href="../../../{other_lang}/extensions/{esc(name)}/" lang="{other_lang}">{esc(u["otherLanguageName"])}</a>'
    )
    alias = upstream_short_alias(name, record["upstream"]["repository"])
    if alias:
        name_with_upstream = f"{display_name}（上流: {alias}）" if lang == "ja" else f"{display_name} ({alias})"
    else:
        name_with_upstream = display_name
    pg_range = p["pg_range_raw"] or "15–19"
    page_title = format_template(
        u["extensionPageTitleTemplate"],
        nameWithUpstream=name_with_upstream,
        pgRange=pg_range,
    )
    meta_template = u["extensionPageMetaTemplate"]
    max_len = 155 if lang == "en" else 130
    meta_fields = {"nameWithUpstream": name_with_upstream, "pgRange": pg_range}
    fixed = format_template(meta_template, description="", **meta_fields)
    # Prefer the first complete sentence; reserve room for compatibility facts.
    description = re.sub(r"\s+", " ", p["desc_plain"]).strip()
    first_sentence = re.split(r"(?<=[。！？])|(?<=[.!?])\s+", description, maxsplit=1)[0]
    purpose = truncate_meta_description(first_sentence, max(2, max_len - len(fixed)))
    meta_desc = truncate_meta_description(
        format_template(meta_template, description=purpose, **meta_fields), max_len,
    )
    canonical_url = f"{site_base_url}{lang}/extensions/{name}/"
    en_url = f"{site_base_url}en/extensions/{name}/"
    ja_url = f"{site_base_url}ja/extensions/{name}/"
    og_loc, og_alt = og_locales(lang)

    facts_parts: list[str] = []
    if p["pg_range_label"]:
        facts_parts.append(f'<span class="card-pg-range">{esc(p["pg_range_label"])}</span>')
    facts_parts.extend(p["dialog_fact_pills"])
    if p["preload_chip"]:
        facts_parts.append(p["preload_chip"])

    # Related extensions sharing at least one purpose tag (deterministic order)
    my_tags = set(p["ext_tag_ids"])
    ext_tags_map = (tags_cfg or {}).get("extensions", {})
    related_cards: list[str] = []
    if my_tags:
        for other in dist_records:
            oname = other["name"]
            if oname == name:
                continue
            otags = set(ext_tags_map.get(oname, []))
            if not (my_tags & otags):
                continue
            odesc_entry = descriptions_i18n.get(f"{oname}.distribution")
            ostable_ja = (
                odesc_entry["ja"]
                if odesc_entry and odesc_entry.get("sourceEn") == other["description"]
                else None
            )
            _, odesc_plain = render_localized_text(
                other["description"], lang, u, stable_ja=ostable_ja, pending_badge=False
            )
            oalias = upstream_short_alias(oname, other["upstream"]["repository"])
            otitle = other["displayName"] + (f" ({oalias})" if oalias else "")
            related_cards.append(
                f'<a class="related-ext-card" href="../{esc(oname)}/">'
                f'<span class="related-ext-name">{esc(otitle)}</span>'
                f'<span class="related-ext-desc">{esc(truncate_meta_description(odesc_plain, 95))}</span>'
                f'</a>'
            )
            if len(related_cards) >= 6:
                break

    related_section_html = ""
    if related_cards:
        related_section_html = (
            f'<section class="ext-page-section" aria-labelledby="related-heading">'
            f'<h2 id="related-heading">{esc(u["relatedExtensionsHeading"])}</h2>'
            f'<div class="related-extensions-grid">{"".join(related_cards)}</div>'
            f'</section>'
        )

    # PG major & purpose tag hub links for internal linking
    tag_defs_by_id = {t["id"]: t for t in (tags_cfg or {}).get("tags", [])}
    hub_links: list[str] = []
    for m in p["majors_desc"]:
        hub_links.append(f'<a class="hub-pill-link" href="../../pg/{m}/">PostgreSQL {m}</a>')
    for tid in p["ext_tag_ids"]:
        if tid in tag_defs_by_id:
            hub_links.append(
                f'<a class="hub-pill-link" href="../../tags/{esc(tid)}/">{esc(tag_defs_by_id[tid]["label"][lang])}</a>'
            )
    hub_pills_html = (
        f'<div class="ext-hub-pills"><span class="ext-hub-pills-label">{esc(u["extensionHubBrowseLabel"])}</span>'
        + "".join(hub_links)
        + "</div>"
        if hub_links
        else ""
    )

    # Hybrid external official CLI note (e.g. pg_show_plans on CYBERTEC PG 15-18)
    hybrid_external_html = ""
    ext_majors = (external_direct_majors_by_ext or {}).get(name) or []
    if ext_majors:
        ext_rows = [r for r in (direct_records or []) if r.get("extension") == name]
        ext_provider = external_provider_label(ext_rows, record["upstream"]["repository"]) or record["upstream"]["repository"]
        hybrid_body = format_template(
            u["hybridExternalBody"],
            selfMajors=format_major_ranges(p["majors_asc"]),
            provider=ext_provider,
            extMajors=format_major_ranges(ext_majors),
        )
        hybrid_cmd = format_cli_download_command(name, "external", ext_majors[-1])
        hybrid_external_html = (
            f'<div class="hybrid-external-box" role="note">'
            f'<h3>{esc(u["hybridExternalHeading"])}</h3>'
            f'<p>{esc(hybrid_body)}</p>'
            f'<div class="code-with-copy">'
            f'<pre><code>{esc(hybrid_cmd)}</code></pre>'
            f'<button class="copy-cmd-btn" type="button" data-copy-text="{esc(hybrid_cmd)}">{esc(u["copyCommand"])}</button>'
            f'</div></div>'
        )

    version = cli_meta["version"]
    return render_template(
        template_text,
        {
            "lang": lang,
            "effectiveDate": effective_date,
            "metaDescription": esc(meta_desc),
            "pageTitle": esc(page_title),
            "canonicalUrl": esc(canonical_url),
            "enUrl": esc(en_url),
            "jaUrl": esc(ja_url),
            "siteBaseUrl": esc(site_base_url),
            "ogLocale": og_loc,
            "ogLocaleAlternate": og_alt,
            "ogImageAlt": esc(u["ogImageAlt"]),
            "jsonLdHtml": build_extension_json_ld(lang, site_base_url, record, p["desc_plain"], pg_range, u),
            "skipToDownloads": esc(u["skipToDownloads"]),
            "heroEyebrow": esc(u["heroEyebrow"]),
            "navMainAria": esc(u["navMainAria"]),
            "navCatalogTab": esc(u["navCatalogTab"]),
            "navCliTab": esc(u["navCliTab"]),
            "navGuideTab": esc(u["navGuideTab"]),
            "cliVersion": esc(version),
            "navLanguageLabel": esc(u["navLanguageLabel"]),
            "languageNavHtml": lang_nav,
            "themeToggleLabel": esc(u["themeToggleLabel"]),
            "breadcrumbAria": esc(u["breadcrumbAria"]),
            "displayName": esc(display_name),
            "h1Html": f'{esc(display_name)}{p["alias_html"]}',
            "descHtml": p["desc_html"],
            "factsHtml": "".join(facts_parts),
            "jumpNavAria": esc(u["jumpNavAria"]),
            "jumpBrowseDownloads": esc(u["jumpBrowseDownloads"]),
            "tabMetadata": esc(u["tabMetadata"]),
            "tabCi": esc(u["tabCi"]),
            "jumpCliLabel": esc(format_template(u["jumpCliLabel"], version=version)),
            "originalWindowsBinaries": esc(u["originalWindowsBinaries"]),
            "binaryIntro": esc(u["binaryIntro"]),
            "colPostgresql": esc(u["colPostgresql"]),
            "colOriginalZip": esc(u["colOriginalZip"]),
            "colSupportingArtifacts": esc(u["colSupportingArtifacts"]),
            "tableRowsHtml": "".join(p["table_rows"]),
            "binaryHint": esc(u["binaryHint"]),
            "cliCmdHtml": p["cli_cmd_html"],
            "hybridExternalHtml": hybrid_external_html,
            "postgresqlBinaries": esc(u["postgresqlBinaries"]),
            "pgItemsHtml": "".join(p["pg_items"]),
            "extensionGuideHint": esc(u["extensionGuideHint"]),
            "extensionGuideLink": esc(u["extensionGuideLink"]),
            "metaHtml": p["meta_html"],
            "runtimeHtml": p["runtime_html"],
            "hubPillsHtml": hub_pills_html,
            "actionsAria": esc(p["actions_aria"]),
            "actionsLinksHtml": "".join(p["actions_links"]),
            "ciVerifiesSummary": esc(u["ciVerifiesSummary"]),
            "testedCapabilities": esc(u["testedCapabilities"]),
            "scenarioItemsHtml": "".join(p["scenario_items"]),
            "ciCoverage": esc(u["ciCoverage"]),
            "covRowsHtml": "".join(p["cov_rows"]),
            "capabilitySourcePrefix": esc(u["capabilitySourcePrefix"]),
            "capSrcLinkHtml": p["cap_src_link"],
            "relatedSectionHtml": related_section_html,
            "backToCatalog": esc(cli_content["cliPage"][lang]["backToCatalog"]),
            "footerGithub": esc(u["footerGithub"]),
            "footerBuild": esc(u["footerBuild"]),
            "footerCatalog": esc(u["footerCatalog"]),
            "footerCli": esc(u["footerCli"]),
            "footerGuide": esc(u["footerGuide"]),
            "releaseLimitationsTitle": esc(u["releaseLimitationsTitle"]),
            "releaseLimitationsBody": esc(u["releaseLimitationsBody"]),
        },
    )


def landscape_roadmap_text(record: dict, u: dict) -> str:
    rm = record.get("roadmap")
    if not rm:
        return u["roadmapLabels"]["pending"]
    dec = rm.get("decision")
    if dec == "wave-2":
        tpl = u["roadmapLabels"]["wave2Implemented"] if record.get("status") == "implemented" else u["roadmapLabels"]["wave2"]
        return format_template(tpl, order=rm["order"])
    if dec == "reserve":
        return u["roadmapLabels"]["reserve"]
    if dec == "research":
        return u["roadmapLabels"]["research"]
    return u["roadmapLabels"]["pending"]


def format_cli_download_command(name: str, source: str, pg: int | None = None) -> str:
    if source not in ("pgextwin", "external", "all"):
        raise ValueError(f"Unsupported CLI source: {source}")
    cmd = f".\\pgextwin.exe download {name} --source {source}"
    if pg is not None:
        cmd += f" --pg {pg}"
    return cmd


def build_landscape_cli_command(record: dict, dist_latest_major: dict[str, int] | None = None) -> str | None:
    name = record["name"]
    distributions = record.get("distributions", [])
    pkgs_by_route = record.get("packages") or {}
    if "external-direct" in distributions and pkgs_by_route.get("external-direct"):
        majors = sorted({int(p["pgMajor"]) for p in pkgs_by_route["external-direct"] if p.get("pgMajor")})
        pg = majors[-1] if majors else 18
        return format_cli_download_command(name, "external", pg)
    if "external-standalone" in distributions:
        return format_cli_download_command(name, "external")
    if "implemented" in distributions:
        pg = (dist_latest_major or {}).get(name, 19)
        return format_cli_download_command(name, "pgextwin", pg)
    return None


def render_landscape_card(
    record: dict,
    lang: str,
    ui: dict,
    descriptions_i18n: dict,
    landscape_i18n: dict,
    decisions_cfg: dict,
    *,
    catalog_metadata: dict | None = None,
    dist_latest_major: dict[str, int] | None = None,
) -> tuple[str, str]:
    u = ui[lang]
    name = record["name"]
    search_terms: list[str] = [name]

    dn_loc = record.get("displayNameLocalized")
    if isinstance(dn_loc, dict):
        display_name = dn_loc[lang]
        search_terms.extend([dn_loc["en"], dn_loc["ja"], record["displayName"]])
    else:
        display_name = record["displayName"]
        search_terms.append(display_name)

    desc_html = ""
    if record.get("descriptionLocalized"):
        dloc = record["descriptionLocalized"]
        desc_text = dloc[lang]
        desc_html = esc(desc_text)
        search_terms.extend([dloc["en"], dloc["ja"]])
    elif record.get("description"):
        src_desc = record["description"]
        desc_entry = descriptions_i18n.get(f"{name}.landscape")
        stable_ja = desc_entry["ja"] if desc_entry and desc_entry.get("sourceEn") == src_desc else None
        desc_html, desc_plain = render_localized_text(
            src_desc, lang, u, stable_ja=stable_ja, pending_badge=True
        )
        search_terms.extend([src_desc, desc_plain])

    distributions = record.get("distributions", [])
    summary_badges = [
        f'<span class="landscape-status-label landscape-status-label--{esc(route)}">{esc(u["distributionLabels"][route])}</span>'
        for route in distributions
    ]
    if not distributions:
        summary_badges.append(f'<span class="landscape-status-label">{esc(u["cliStatusUnavailable"])}</span>')
    roadmap_label_text = landscape_roadmap_text(record, u)
    if record.get("roadmap"):
        summary_badges.append(f'<span class="summary-roadmap">{esc(roadmap_label_text)}</span>')

    all_ext_pkgs: list[dict] = [
        pkg for pkgs in (record.get("packages") or {}).values() for pkg in pkgs
    ]
    ext_majors = sorted({int(p["pgMajor"]) for p in all_ext_pkgs if p.get("pgMajor")})
    ext_has_standalone = any(p.get("pgMajor") is None for p in all_ext_pkgs)
    pg_pill_html = ""
    if all_ext_pkgs and "implemented" not in distributions:
        if ext_majors:
            pg_pill_html = f'<span class="card-pg-range">PG {esc(format_major_ranges(ext_majors))}</span>'
        elif ext_has_standalone:
            pg_pill_html = f'<span class="card-pg-range">{esc(u["pgIndependentBadge"])}</span>'

    upstream_repo = record.get("upstreamRepository")
    upstream_meta = (
        (catalog_metadata or {}).get("upstreamRepositories", {}).get(upstream_repo)
        if upstream_repo
        else None
    )
    is_archived = bool(isinstance(upstream_meta, dict) and upstream_meta.get("archived") is True)
    archived_pill = f'<span class="meta-badge meta-badge--archived">{esc(u["archivedBadge"])}</span>' if is_archived else ""

    upstream_alias_html = render_upstream_alias_html(name, upstream_repo, u)
    detail_parts: list[str] = [f"<h3>{esc(display_name)}{upstream_alias_html}</h3>"]
    if desc_html:
        detail_parts.append(f"<p>{desc_html}</p>")

    cli_cmd = build_landscape_cli_command(record, dist_latest_major)
    if cli_cmd:
        detail_parts.append(
            f'<div class="detail-cli-box"><h4>{esc(u["cliCommandForItem"])}</h4>'
            f'<div class="code-with-copy">'
            f'<pre><code>{esc(cli_cmd)}</code></pre>'
            f'<button class="copy-cmd-btn" type="button" data-copy-text="{esc(cli_cmd)}">{esc(u["copyCommand"])}</button>'
            f'</div></div>'
        )

    candidate = "candidate" in distributions
    meta_rows: list[tuple[str, str, bool]] = []

    if all_ext_pkgs:
        provider_kind = record.get("providerKind") or "official"
        provider_name = external_provider_label(all_ext_pkgs, upstream_repo)
        if provider_kind == "community":
            origin_text = format_template(u["originCommunityExternal"], provider=provider_name or u["unknown"])
        elif provider_name:
            origin_text = format_template(u["originOfficialExternalWithProvider"], provider=provider_name)
        else:
            origin_text = u["originOfficialExternal"]

        uv_strengths = list(dict.fromkeys(
            (p.get("upstreamVerification") or {}).get("strength") or "https-pin-only"
            for p in all_ext_pkgs
        ))
        uv_dates = sorted({
            str((p.get("upstreamVerification") or {}).get("verifiedAt"))[:10]
            for p in all_ext_pkgs
            if isinstance((p.get("upstreamVerification") or {}).get("verifiedAt"), str)
            and len(str((p.get("upstreamVerification") or {}).get("verifiedAt"))) >= 10
        })
        ver_date = uv_dates[-1] if uv_dates else None
        ver_label = ", ".join(
            format_verification_label(s, u, verified_at=ver_date) for s in uv_strengths
        )

        ext_licenses = list(dict.fromkeys(
            p["license"] for p in all_ext_pkgs if isinstance(p.get("license"), str) and p["license"].strip()
        ))
        license_label = ", ".join(ext_licenses)
        ext_sizes = [p["originalBytes"] for p in all_ext_pkgs if isinstance(p.get("originalBytes"), int)]
        size_range_str = format_byte_size_range(ext_sizes)

        if "implemented" not in distributions:
            meta_rows.append((u["originLabel"], origin_text, False))
            meta_rows.append((u["verificationLabel"], ver_label, False))
            if ext_majors:
                meta_rows.append((u["supportedPgLabel"], f"PG {format_major_ranges(ext_majors)}", False))
            elif ext_has_standalone:
                meta_rows.append((u["supportedPgLabel"], u["independentOfPgMajor"], False))
            if license_label:
                meta_rows.append((u["license"], license_label, False))
            if size_range_str:
                meta_rows.append((u["packageSizeLabel"], size_range_str, False))

    if upstream_repo:
        meta_rows.extend(build_upstream_meta_rows(upstream_repo, upstream_meta, u))
        search_terms.append(upstream_repo)
    if record.get("lastReviewed"):
        meta_rows.append((u["lastReviewed"], format_template(u["recheckBeforeUse"], date=record["lastReviewed"]), False))

    if candidate and record.get("status") == "candidate":
        detail_parts.append(f'<p class="landscape-roadmap-label">{esc(roadmap_label_text)}</p>')
        meta_rows.append((u["formalRoadmap"], roadmap_label_text, False))
        if record.get("roadmap"):
            meta_rows.append((u["decisionDate"], record["roadmap"]["decisionDate"], False))
        meta_rows.extend([
            (u["stableVersion"], record["currentStableVersion"], False),
            (u["license"], record["license"], False),
            (u["windowsBuildEffort"], u["candidateValues"].get(record["estimatedWindowsEffort"], record["estimatedWindowsEffort"]), False),
            (u["pg18Label"], u["candidateValues"].get(record["pg18Support"], record["pg18Support"]), False),
            (u["pg19ReadinessLabel"], u["candidateValues"].get(record["pg19Readiness"], record["pg19Readiness"]), False),
            (u["upstreamWindowsLabel"], u["candidateValues"].get(record["windowsUpstreamSupport"], record["windowsUpstreamSupport"]), False),
            (u["existingSourceLabel"], u["candidateValues"].get(record["knownWindowsBinaryAvailability"], record["knownWindowsBinaryAvailability"]), False),
        ])

    if "implemented" in distributions and record.get("roadmap"):
        meta_rows.append((u["historicalRoadmap"], roadmap_label_text, False))
        meta_rows.append((u["selectionDate"], record["roadmap"]["decisionDate"], False))

    if meta_rows:
        detail_parts.append('<dl class="meta">' + render_meta_dl(meta_rows) + "</dl>")

    if "implemented" in distributions:
        if record.get("roadmap"):
            rm_src = record["roadmap"]["rationale"]
            rm_key = f"{name}.roadmap.rationale:{git_blob_sha256(rm_src)}"
            rm_ja = (landscape_i18n.get(rm_key) or {}).get("ja")
            rm_html, rm_plain = render_localized_text(rm_src, lang, u, stable_ja=rm_ja, pending_badge=True)
            search_terms.extend([rm_src, rm_plain])
            detail_parts.append(f'<p class="landscape-roadmap-label">{esc(roadmap_label_text)}</p>')
            detail_parts.append(f'<p class="landscape-muted">{esc(u["originalSelectionRationale"])}{rm_html}</p>')
        detail_parts.append(f'<p>{esc(u["publishedInCatalogNote"])}</p>')
        cat_target = record.get("pgextwinCatalogName") or name
        detail_parts.append(
            f'<p><a class="download-link download-link--compact" href="./?extension={esc(cat_target)}">'
            f'{esc(u["cliOpenInCatalog"])}</a></p>'
        )

    if record.get("reasonLocalized"):
        rloc = record["reasonLocalized"]
        reason_text = rloc[lang]
        search_terms.extend([rloc["en"], rloc["ja"]])
        detail_parts.append(f'<h4>{esc(u["distributionDecision"])}</h4><p>{esc(reason_text)}</p>')

    bundle_notes = {b["bundledItem"]: b for b in decisions_cfg.get("bundleAliases", [])}
    for route, packages in (record.get("packages") or {}).items():
        pkg_sec = [f'<h4>{esc(u["distributionLabels"][route])}</h4>']
        if name in bundle_notes:
            pkg_sec.append(f'<p>{esc(bundle_notes[name]["note"][lang])}</p>')
        pkg_lis: list[str] = []
        sorted_pkgs = sorted(packages, key=lambda p: int(p["pgMajor"]) if p.get("pgMajor") else 0)
        for pkg in sorted_pkgs:
            target = f'PostgreSQL {pkg["pgMajor"]}' if pkg.get("pgMajor") else u["independentOfPgMajor"]
            ver_prefix = bundle_notes[name]["versionPrefix"] if name in bundle_notes else ""
            ver_str = f'{ver_prefix}{pkg["upstreamVersion"]}'
            entry_html = f'{esc(ver_str)} · {esc(target)} · <code>{esc(pkg["assetName"])}</code>'
            pkg_size_str = format_byte_size(pkg.get("originalBytes"))
            if pkg_size_str:
                entry_html += f' <span class="asset-size">({esc(pkg_size_str)})</span>'
            if pkg.get("pgroutingVersion"):
                entry_html += f' · pgRouting {esc(pkg["pgroutingVersion"])}'
            if pkg.get("pgSphereVersion"):
                entry_html += f' · pgSphere {esc(pkg["pgSphereVersion"])}'
            if pkg.get("sourceRepo"):
                entry_html += f' · {esc(pkg["sourceRepo"])}'
                search_terms.append(pkg["sourceRepo"])
            pkg_lis.append(f"<li>{entry_html}</li>")
        pkg_sec.append(f'<ul class="landscape-packages">{"".join(pkg_lis)}</ul>')
        detail_parts.append(f'<section>{"".join(pkg_sec)}</section>')

    if candidate and record.get("status") == "candidate":
        if not record.get("reasonLocalized"):
            cand_src = record["candidateRationale"]
            cand_key = f"{name}.candidateRationale:{git_blob_sha256(cand_src)}"
            cand_ja = (landscape_i18n.get(cand_key) or {}).get("ja")
            cand_html, cand_plain = render_localized_text(cand_src, lang, u, stable_ja=cand_ja, pending_badge=True)
            search_terms.extend([cand_src, cand_plain])
            detail_parts.append(f'<h4>{esc(u["whyConsiderIt"])}</h4><p>{cand_html}</p>')
        detail_parts.append(f'<h4>{esc(u["selectionRationale"])}</h4>')
        if record.get("roadmap"):
            rm_src = record["roadmap"]["rationale"]
            rm_key = f"{name}.roadmap.rationale:{git_blob_sha256(rm_src)}"
            rm_ja = (landscape_i18n.get(rm_key) or {}).get("ja")
            rm_html, rm_plain = render_localized_text(rm_src, lang, u, stable_ja=rm_ja, pending_badge=True)
            search_terms.extend([rm_src, rm_plain])
            detail_parts.append(f"<p>{rm_html}</p>")
        else:
            detail_parts.append(f'<p>{esc(u["formalDecisionPending"])}</p>')
        if not record.get("windowsBinarySources"):
            detail_parts.append(f'<p class="landscape-muted">{esc(u["noWindowsBinaryIdentified"])}</p>')

    if "not-planned" in distributions and not record.get("reasonLocalized"):
        np_src = record["notPlannedReason"]
        np_ja_explicit = record.get("notPlannedReasonJa")
        np_key = f"{name}.notPlannedReason:{git_blob_sha256(np_src)}"
        np_ja_stable = (landscape_i18n.get(np_key) or {}).get("ja")
        np_html, np_plain = render_localized_text(
            np_src, lang, u, stable_ja=np_ja_stable, explicit_ja=np_ja_explicit, pending_badge=True
        )
        search_terms.extend([np_src, np_plain])
        detail_parts.append(f'<h4>{esc(u["whyNotPlanned"])}</h4><p>{np_html}</p>')

    sources = record.get("windowsBinarySources") or []
    if sources:
        src_lis: list[str] = []
        for s in sources:
            search_terms.append(s["provider"])
            label_str = " — ".join([
                u["sourceTypes"][s["type"]],
                u["sourceAccess"][s["availability"]],
                u["sourceTarget"][s["postgresqlDistribution"]],
                u["sourceCompatibility"][s["compatibility"]],
            ])
            note_src = s["notes"]
            note_key = f"{name}.source:{git_blob_sha256(note_src)}"
            note_ja = (landscape_i18n.get(note_key) or {}).get("ja")
            note_html, note_plain = render_localized_text(note_src, lang, u, stable_ja=note_ja, pending_badge=True)
            search_terms.extend([note_src, note_plain])
            src_href = safe_https_url(s.get("url"))
            action_html = (
                f'<a class="inline-link" href="{esc(src_href)}" target="_blank" rel="noopener noreferrer">{esc(u["openProviderPage"])}</a>'
                if src_href
                else f'<span>{esc(u["acquisitionUrlUnavailable"])}</span>'
            )
            src_lis.append(
                f'<li class="landscape-source">'
                f'<p class="source-provider">{esc(s["provider"])}</p>'
                f'<p>{esc(label_str)}</p>'
                f'<p>{note_html}</p>'
                f'<p>{action_html}</p></li>'
            )
        detail_parts.append(f'<h4>{esc(u["externalBinarySources"])}</h4><ul class="landscape-sources">{"".join(src_lis)}</ul>')

    ev_urls = [u_str for u_str in (record.get("evidenceUrls") or []) if safe_https_url(u_str)]
    if ev_urls:
        ev_lis = "".join(
            f'<li><a href="{esc(url)}" target="_blank" rel="noopener noreferrer">{esc(format_template(u["sourceItemLabel"], index=i))}</a></li>'
            for i, url in enumerate(ev_urls, 1)
        )
        detail_parts.append(f'<details class="evidence-details"><summary>{esc(u["researchEvidence"])}</summary><ul>{ev_lis}</ul></details>')

    pkg_permalink_html = ""
    if is_external_cli_only(record):
        pkg_aria = format_template(u["externalPageLinkAria"], displayName=display_name)
        pkg_permalink_html = (
            f'<a class="inline-link card-permalink" href="./packages/{esc(name)}/" aria-label="{esc(pkg_aria)}">'
            f'{esc(u["externalPageLink"])}</a>'
        )
    elif "implemented" in distributions:
        cat_target = record.get("pgextwinCatalogName") or name
        ext_aria = format_template(u["extensionPageLinkAria"], displayName=display_name)
        pkg_permalink_html = (
            f'<a class="inline-link card-permalink" href="./extensions/{esc(cat_target)}/" aria-label="{esc(ext_aria)}">'
            f'{esc(u["extensionPageLink"])}</a>'
        )

    card_html = (
        f'<article class="extension-card landscape-card" data-landscape="{esc(name)}" data-display-name="{esc(display_name)}">'
        f'<div class="card-face">'
        f'<div class="card-head">'
        f'<h3 class="extension-title">{esc(display_name)}{upstream_alias_html}</h3>'
        f'{archived_pill}'
        f'</div>'
        + (f'<p class="extension-description">{desc_html}</p>' if desc_html else "")
        + f'<div class="extension-summary-badges">{"".join(summary_badges)}{pg_pill_html}</div>'
        f'<div class="card-footer">'
        + (
            f'<button type="button" class="copy-cmd-btn copy-cmd-btn--subtle" data-copy-text="{esc(cli_cmd)}">{esc(u["cliCommandForItem"])}</button>'
            if cli_cmd
            else '<span></span>'
        )
        + f'<div class="card-footer-actions">{pkg_permalink_html}'
        f'<button type="button" class="btn-card-open" data-open-landscape="{esc(name)}">{esc(u["viewDetails"])}</button>'
        f'</div>'
        f'</div>'
        f'</div>'
        f'<details class="landscape-collapse" id="landscape-{esc(name)}">'
        f'<summary class="landscape-summary"><span class="summary-affordance">{esc(u["viewDetails"])}</span></summary>'
        f'<div class="landscape-detail-body" data-dialog-title="{esc(display_name)}">{"".join(detail_parts)}</div>'
        f'</details></article>'
    )
    search_text = "\n".join(dict.fromkeys(p for p in search_terms if p))
    return card_html, search_text


def render_external_package_page(
    *,
    record: dict,
    lang: str,
    template_text: str,
    site_base_url: str,
    effective_date: str,
    ui: dict,
    cli_meta: dict,
    cli_content: dict,
    descriptions_i18n: dict,
    decisions_cfg: dict,
    pg_lifecycle: dict[str, dict],
    external_records: list[dict],
    available_majors: list[int],
    catalog_metadata: dict | None = None,
) -> str:
    u = ui[lang]
    name = record["name"]
    dn_loc = record.get("displayNameLocalized")
    display_name = dn_loc[lang] if isinstance(dn_loc, dict) else record["displayName"]
    upstream_repo = record.get("upstreamRepository")
    upstream_meta = (
        (catalog_metadata or {}).get("upstreamRepositories", {}).get(upstream_repo)
        if upstream_repo
        else None
    )
    alias_html = render_upstream_alias_html(name, upstream_repo, u)

    desc_html = ""
    desc_plain = ""
    if record.get("descriptionLocalized"):
        desc_plain = record["descriptionLocalized"][lang]
        desc_html = esc(desc_plain)
    elif record.get("description"):
        src_desc = record["description"]
        desc_entry = descriptions_i18n.get(f"{name}.landscape")
        stable_ja = desc_entry["ja"] if desc_entry and desc_entry.get("sourceEn") == src_desc else None
        desc_html, desc_plain = render_localized_text(
            src_desc, lang, u, stable_ja=stable_ja, pending_badge=False
        )

    all_ext_pkgs: list[dict] = [
        pkg for pkgs in (record.get("packages") or {}).values() for pkg in pkgs
    ]
    ext_majors_asc = sorted({int(p["pgMajor"]) for p in all_ext_pkgs if p.get("pgMajor")})
    ext_majors_desc = sorted(ext_majors_asc, reverse=True)
    ext_has_standalone = any(p.get("pgMajor") is None for p in all_ext_pkgs)
    pg_range_raw = format_major_ranges(ext_majors_asc) if ext_majors_asc else ""

    provider_name = external_provider_display_name(record, all_ext_pkgs, u)
    provider_kind = record.get("providerKind") or "official"
    if provider_kind == "community":
        origin_text = format_template(u["originCommunityExternal"], provider=provider_name)
    elif provider_name and provider_name != upstream_repo:
        origin_text = format_template(u["originOfficialExternalWithProvider"], provider=provider_name)
    else:
        origin_text = u["originOfficialExternal"]

    uv_strengths = list(dict.fromkeys(
        (p.get("upstreamVerification") or {}).get("strength") or "https-pin-only"
        for p in all_ext_pkgs
    ))
    uv_dates = sorted({
        str((p.get("upstreamVerification") or {}).get("verifiedAt"))[:10]
        for p in all_ext_pkgs
        if isinstance((p.get("upstreamVerification") or {}).get("verifiedAt"), str)
        and len(str((p.get("upstreamVerification") or {}).get("verifiedAt"))) >= 10
    })
    ver_date = uv_dates[-1] if uv_dates else None
    ver_label = ", ".join(format_verification_label(s, u, verified_at=ver_date) for s in uv_strengths)
    ver_short = ", ".join(u["verificationShortLabels"].get(s, s) for s in uv_strengths)

    ext_licenses = list(dict.fromkeys(
        p["license"] for p in all_ext_pkgs if isinstance(p.get("license"), str) and p["license"].strip()
    ))
    license_label = ", ".join(ext_licenses)
    ext_sizes = [p["originalBytes"] for p in all_ext_pkgs if isinstance(p.get("originalBytes"), int)]
    size_range_str = format_byte_size_range(ext_sizes)

    bundle_aliases = decisions_cfg.get("bundleAliases", [])
    bundle_by_item = {b["bundledItem"]: b for b in bundle_aliases}
    bundle_alias = bundle_by_item.get(name)

    # Facts strip
    facts_parts: list[str] = []
    if pg_range_raw:
        facts_parts.append(f'<span class="card-pg-range">PG {esc(pg_range_raw)}</span>')
    elif ext_has_standalone:
        facts_parts.append(f'<span class="card-pg-range">{esc(u["pgIndependentBadge"])}</span>')
    facts_parts.append(f'<span class="fact-pill">{esc(origin_text)}</span>')
    facts_parts.append(f'<span class="fact-pill">{esc(ver_short)}</span>')
    if license_label:
        facts_parts.append(f'<span class="fact-pill">{esc(license_label)}</span>')
    if size_range_str:
        facts_parts.append(f'<span class="fact-pill">{esc(size_range_str)}</span>')

    # Bundle note & cross-links for OSGeo PostGIS / pgRouting / pgSphere
    bundle_note_parts: list[str] = []
    if bundle_alias:
        bundle_note_parts.append(f'<p>{esc(bundle_alias["note"][lang])}</p>')
    bundle_group_names = [b["sourceItem"] for b in bundle_aliases] + [b["bundledItem"] for b in bundle_aliases]
    if name in bundle_group_names:
        ext_by_name = {r["name"]: r for r in external_records}
        siblings = [
            n for n in dict.fromkeys(bundle_group_names)
            if n != name and n in ext_by_name
        ]
        if siblings:
            sib_links = " · ".join(
                f'<a class="inline-link" href="../{esc(s)}/">{esc(ext_by_name[s]["displayName"])}</a>'
                for s in siblings
            )
            bundle_note_parts.append(f'<p>{esc(u["externalBundleSiblingsLabel"])} {sib_links}</p>')

    # Provider original downloads table
    sorted_pkgs = sorted(
        all_ext_pkgs,
        key=lambda p: (-int(p["pgMajor"]) if p.get("pgMajor") else 0, str(p.get("assetName") or "")),
    )
    table_rows: list[str] = []
    for pkg in sorted_pkgs:
        pg_major = pkg.get("pgMajor")
        if pg_major:
            lc = pg_lifecycle.get(str(pg_major))
            eol = lc["eol"] if lc else ""
            if is_valid_calendar_date(eol):
                status = "maintained" if effective_date <= eol else "historical"
            else:
                status = "unknown"
            badge_text = (
                u["maintained"] if status == "maintained"
                else (u["eolHistorical"] if status == "historical" else u["lifecycleUnknown"])
            )
            target_html = (
                f'<span class="pg-cell-num">PG {esc(pg_major)}</span>'
                f'<span class="lifecycle-badge lifecycle-badge--{status}">{esc(badge_text)}</span>'
            )
        else:
            arch = _asset_arch(pkg.get("assetName", ""))
            arch_label = f" ({arch})" if arch else ""
            target_html = f'<span class="pg-cell-num">{esc(u["independentOfPgMajor"])}{esc(arch_label)}</span>'

        prov_url = safe_https_url(pkg.get("originalProviderUrl"))
        dl_link = (
            f'<a class="download-link download-link--compact" href="{esc(prov_url)}" target="_blank" rel="noopener noreferrer">{esc(u["externalDownloadOriginal"])}</a>'
            if prov_url
            else f'<span class="link-unavailable">{esc(u["directDownloadUnavailable"])}</span>'
        )
        size_str = format_byte_size(pkg.get("originalBytes"))
        size_html = f' <span class="asset-size">({esc(size_str)})</span>' if size_str else ""
        ver_bits: list[str] = []
        if bundle_alias:
            vf = bundle_alias.get("versionField")
            if vf and pkg.get(vf):
                ver_bits.append(f'{display_name} {pkg[vf]}')
            ver_bits.append(f'{bundle_alias.get("versionPrefix", "")}{pkg["upstreamVersion"]}')
        else:
            ver_bits.append(f'v{pkg["upstreamVersion"]}')
            if pkg.get("pgroutingVersion"):
                ver_bits.append(f'pgRouting {pkg["pgroutingVersion"]}')
            if pkg.get("pgSphereVersion"):
                ver_bits.append(f'pgSphere {pkg["pgSphereVersion"]}')
        file_cell = (
            f'{dl_link}<code class="asset-name">{esc(pkg["assetName"])}</code>{size_html}'
            f'<div class="hub-table-meta"><span class="muted-note">{esc(" · ".join(ver_bits))}</span></div>'
        )

        sha_val = str(pkg.get("originalSha256") or "")
        pkg_uv = pkg.get("upstreamVerification") or {}
        pkg_ver_str = format_verification_label(
            pkg_uv.get("strength") or "https-pin-only",
            u,
            verified_at=pkg_uv.get("verifiedAt"),
        )
        sha_cell = (
            f'<div class="provider-sha-cell">'
            f'<code>{esc(sha_val)}</code>'
            f'<div><button class="copy-button copy-button--inline" type="button" data-sha256="{esc(sha_val)}">{esc(u["copySha256"])}</button> '
            f'<span class="muted-note">{esc(pkg_ver_str)}</span></div>'
            f'</div>'
        )
        table_rows.append(f'<tr><th scope="row">{target_html}</th><td>{file_cell}</td><td>{sha_cell}</td></tr>')

    # Metadata dl
    meta_rows: list[tuple[str, str, bool]] = [
        (u["originLabel"], origin_text, False),
        (u["verificationLabel"], ver_label, False),
        (
            u["supportedPgLabel"],
            f"PG {pg_range_raw}" if pg_range_raw else u["independentOfPgMajor"],
            False,
        ),
    ]
    if license_label:
        meta_rows.append((u["license"], license_label, False))
    if size_range_str:
        meta_rows.append((u["packageSizeLabel"], size_range_str, False))
    if upstream_repo:
        meta_rows.extend(build_upstream_meta_rows(upstream_repo, upstream_meta, u))

    # Deduplicated license evidence links
    seen_ev_urls: set[str] = set()
    ev_items: list[str] = []
    for pkg in all_ext_pkgs:
        for ev in pkg.get("licenseEvidence") or []:
            ev_url = safe_https_url(ev.get("url"))
            if not ev_url or ev_url in seen_ev_urls:
                continue
            seen_ev_urls.add(ev_url)
            ev_file = ev.get("file") or ev_url
            ev_items.append(
                f'<li><a class="inline-link" href="{esc(ev_url)}" target="_blank" rel="noopener noreferrer">{esc(ev_file)}</a></li>'
            )
    license_evidence_html = (
        f'<div class="provider-license-box">'
        f'<h3>{esc(u["externalLicenseEvidenceHeading"])}</h3>'
        f'<p class="binary-intro">{esc(u["externalLicenseEvidenceIntro"])}</p>'
        f'<ul class="provider-license-list">{"".join(ev_items)}</ul>'
        f'</div>'
        if ev_items
        else ""
    )

    # PG hub links for matching PostgreSQL versions
    avail_major_set = set(available_majors)
    pg_hub_links = [
        f'<a class="hub-pill-link" href="../../pg/{m}/">PostgreSQL {m}</a>'
        for m in ext_majors_desc
        if m in avail_major_set
    ]
    pg_hub_links_html = (
        f'<div class="ext-hub-pills"><span class="ext-hub-pills-label">{esc(u["extensionHubBrowseLabel"])}</span>'
        + "".join(pg_hub_links)
        + "</div>"
        if pg_hub_links
        else ""
    )

    # Related external packages
    related_cards: list[str] = []
    for other in external_records:
        oname = other["name"]
        if oname == name:
            continue
        odn_loc = other.get("displayNameLocalized")
        odn = odn_loc[lang] if isinstance(odn_loc, dict) else other["displayName"]
        if other.get("descriptionLocalized"):
            odesc = other["descriptionLocalized"][lang]
        elif other.get("description"):
            odesc_entry = descriptions_i18n.get(f"{oname}.landscape")
            ostable_ja = (
                odesc_entry["ja"]
                if odesc_entry and odesc_entry.get("sourceEn") == other["description"]
                else None
            )
            _, odesc = render_localized_text(
                other["description"], lang, u, stable_ja=ostable_ja, pending_badge=False
            )
        else:
            odesc = ""
        opkgs = [p for plist in (other.get("packages") or {}).values() for p in plist]
        omajors = sorted({int(p["pgMajor"]) for p in opkgs if p.get("pgMajor")})
        opg_badge = f"PG {format_major_ranges(omajors)}" if omajors else u["pgIndependentBadge"]
        related_cards.append(
            f'<a class="related-ext-card" href="../{esc(oname)}/">'
            f'<span class="related-ext-name">{esc(odn)} <span class="muted-note">({esc(opg_badge)})</span></span>'
            f'<span class="related-ext-desc">{esc(truncate_meta_description(odesc, 95))}</span>'
            f'</a>'
        )
    related_section_html = (
        f'<section class="ext-page-section" aria-labelledby="related-heading">'
        f'<h2 id="related-heading">{esc(u["externalRelatedHeading"])}</h2>'
        f'<div class="related-extensions-grid">{"".join(related_cards)}</div>'
        f'</section>'
        if related_cards
        else ""
    )

    other_lang = "ja" if lang == "en" else "en"
    lang_nav = (
        f'<a href="../../../{lang}/packages/{esc(name)}/" lang="{lang}" aria-current="page">{esc(u["languageName"])}</a>'
        f'<a href="../../../{other_lang}/packages/{esc(name)}/" lang="{other_lang}">{esc(u["otherLanguageName"])}</a>'
    )
    if pg_range_raw:
        page_title = format_template(
            u["externalPageTitlePgTemplate"], displayName=display_name, pgRange=pg_range_raw
        )
        meta_raw = format_template(
            u["externalPageMetaPgTemplate"],
            displayName=display_name,
            pgRange=pg_range_raw,
            provider=provider_name,
            description=desc_plain,
        )
    else:
        page_title = format_template(
            u["externalPageTitleStandaloneTemplate"], displayName=display_name
        )
        meta_raw = format_template(
            u["externalPageMetaStandaloneTemplate"],
            displayName=display_name,
            provider=provider_name,
            description=desc_plain,
        )
    meta_desc = truncate_meta_description(meta_raw, max_len=158 if lang == "en" else 135)

    canonical_url = f"{site_base_url}{lang}/packages/{name}/"
    en_url = f"{site_base_url}en/packages/{name}/"
    ja_url = f"{site_base_url}ja/packages/{name}/"
    og_loc, og_alt = og_locales(lang)
    version = cli_meta["version"]
    cli_cmd = build_landscape_cli_command(record) or format_cli_download_command(name, "external")

    return render_template(
        template_text,
        {
            "lang": lang,
            "effectiveDate": effective_date,
            "metaDescription": esc(meta_desc),
            "pageTitle": esc(page_title),
            "canonicalUrl": esc(canonical_url),
            "enUrl": esc(en_url),
            "jaUrl": esc(ja_url),
            "siteBaseUrl": esc(site_base_url),
            "ogLocale": og_loc,
            "ogLocaleAlternate": og_alt,
            "ogImageAlt": esc(u["ogImageAlt"]),
            "jsonLdHtml": build_external_package_json_ld(
                lang,
                site_base_url,
                record,
                display_name,
                desc_plain,
                provider_name,
                pg_range_raw,
                all_ext_pkgs,
                bundle_alias,
                u,
            ),
            "skipToDownloads": esc(u["skipToDownloads"]),
            "heroEyebrow": esc(u["heroEyebrow"]),
            "navMainAria": esc(u["navMainAria"]),
            "navCatalogTab": esc(u["navCatalogTab"]),
            "navCliTab": esc(u["navCliTab"]),
            "navGuideTab": esc(u["navGuideTab"]),
            "cliVersion": esc(version),
            "navLanguageLabel": esc(u["navLanguageLabel"]),
            "languageNavHtml": lang_nav,
            "themeToggleLabel": esc(u["themeToggleLabel"]),
            "breadcrumbAria": esc(u["breadcrumbAria"]),
            "displayName": esc(display_name),
            "h1Html": f"{esc(display_name)}{alias_html}",
            "descBlockHtml": f'<p class="lead">{desc_html}</p>' if desc_html else "",
            "factsHtml": "".join(facts_parts),
            "jumpNavAria": esc(u["jumpNavAria"]),
            "cliCommandHeading": esc(u["cliCommandHeading"]),
            "externalProviderDownloadsHeading": esc(u["externalProviderDownloadsHeading"]),
            "tabMetadata": esc(u["tabMetadata"]),
            "jumpCliLabel": esc(format_template(u["jumpCliLabel"], version=version)),
            "externalNoticeHeading": esc(u["externalNoticeHeading"]),
            "externalNoticeBody": esc(format_template(u["externalNoticeBody"], provider=provider_name)),
            "bundleNoteHtml": "".join(bundle_note_parts),
            "cliCommand": esc(cli_cmd),
            "copyCommand": esc(u["copyCommand"]),
            "externalCliGetLabel": esc(format_template(u["externalCliGetLabel"], version=version)),
            "externalProviderDownloadsIntro": esc(u["externalProviderDownloadsIntro"]),
            "externalColTarget": esc(u["externalColTarget"]),
            "externalColFile": esc(u["externalColFile"]),
            "externalColVerification": esc(u["externalColVerification"]),
            "tableRowsHtml": "".join(table_rows),
            "metaHtml": render_meta_dl(meta_rows),
            "licenseEvidenceHtml": license_evidence_html,
            "pgHubLinksHtml": pg_hub_links_html,
            "relatedSectionHtml": related_section_html,
            "backToCatalog": esc(cli_content["cliPage"][lang]["backToCatalog"]),
            "footerGithub": esc(u["footerGithub"]),
            "footerBuild": esc(u["footerBuild"]),
            "footerCatalog": esc(u["footerCatalog"]),
            "footerCli": esc(u["footerCli"]),
            "footerGuide": esc(u["footerGuide"]),
            "releaseLimitationsTitle": esc(u["releaseLimitationsTitle"]),
            "releaseLimitationsBody": esc(u["releaseLimitationsBody"]),
        },
    )


def render_pg_hub_page(
    *,
    major: int,
    lang: str,
    template_text: str,
    site_base_url: str,
    effective_date: str,
    available_majors: list[int],
    pg_lifecycle: dict[str, dict],
    ui: dict,
    cli_meta: dict,
    dist_records: list[dict],
    external_records: list[dict],
    descriptions_i18n: dict,
    tags_cfg: dict,
    catalog_metadata: dict | None = None,
) -> str:
    u = ui[lang]
    major_str = str(major)
    matching_dist = [
        rec for rec in dist_records if rec["postgresql"].get(major_str, {}).get("available") is True
    ]
    matching_ext = [
        rec for rec in external_records
        if any(
            str(p.get("pgMajor")) == major_str
            for pkgs in (rec.get("packages") or {}).values()
            for p in pkgs
        )
    ]

    lc = pg_lifecycle.get(major_str)
    eol = lc["eol"] if lc else ""
    if is_valid_calendar_date(eol):
        status = "maintained" if effective_date <= eol else "historical"
        lc_badge_text = u["maintained"] if status == "maintained" else u["eolHistorical"]
        lc_detail = (
            format_template(u["binaryDetailMaintained"], eol=eol)
            if status == "maintained"
            else format_template(u["binaryDetailHistorical"], major=major, eol=eol)
        )
    else:
        status = "unknown"
        lc_badge_text = u["lifecycleUnknown"]
        lc_detail = u["binaryDetailUnknown"]

    facts_parts = [
        f'<span class="lifecycle-badge lifecycle-badge--{status}">{esc(lc_badge_text)}</span>',
        f'<span class="fact-pill">{esc(lc_detail)}</span>',
        f'<span class="fact-pill">Windows x64</span>',
    ]

    # Switcher across available PG majors
    majors_desc = sorted(available_majors, reverse=True)
    switcher_links = []
    for m in majors_desc:
        cnt = sum(1 for r in dist_records if r["postgresql"].get(str(m), {}).get("available") is True)
        cur = ' aria-current="page"' if m == major else ""
        switcher_links.append(
            f'<a class="hub-pill-link" href="../{m}/"{cur}>PostgreSQL {m} <span class="chip-count">{cnt}</span></a>'
        )
    switcher_section_html = (
        f'<section class="ext-page-section" aria-labelledby="pg-switcher-heading">'
        f'<h2 id="pg-switcher-heading">{esc(u["pgHubOtherVersionsLabel"])}</h2>'
        f'<nav class="hub-switcher" aria-label="{esc(u["pgHubOtherVersionsLabel"])}">{"".join(switcher_links)}</nav>'
        f'</section>'
    )

    # Bulk CLI box
    bulk_cmd = f".\\pgextwin.exe download-all --pg {major}"
    bulk_cli_section_html = (
        f'<section class="ext-page-section" aria-labelledby="pg-bulk-cli-heading">'
        f'<h2 id="pg-bulk-cli-heading">{esc(format_template(u["pgHubBulkCliHeading"], major=major))}</h2>'
        f'<div class="code-with-copy">'
        f'<pre><code>{esc(bulk_cmd)}</code></pre>'
        f'<button class="copy-cmd-btn" type="button" data-copy-text="{esc(bulk_cmd)}">{esc(u["copyCommand"])}</button>'
        f'</div></section>'
    )

    # Self-built extensions table
    tag_defs_by_id = {t["id"]: t for t in tags_cfg.get("tags", [])}
    ext_tags_map = tags_cfg.get("extensions", {})
    rows_html: list[str] = []
    json_ld_items: list[tuple[str, str]] = []
    for rec in matching_dist:
        name = rec["name"]
        display_name = rec["displayName"]
        alias_html = render_upstream_alias_html(name, rec["upstream"]["repository"], u)
        desc_entry = descriptions_i18n.get(f"{name}.distribution")
        stable_ja = desc_entry["ja"] if desc_entry and desc_entry.get("sourceEn") == rec["description"] else None
        _, desc_plain = render_localized_text(rec["description"], lang, u, stable_ja=stable_ja, pending_badge=False)

        up = rec["upstream"]
        ver_str = (
            (up.get("perPostgresql") or {}).get(major_str, {}).get("version")
            or up.get("version")
            or rec["latest"]["releaseTag"]
        )
        preload_val = rec["runtime"]["requirements"].get("preload", "unknown")
        if preload_val == "none":
            preload_chip = f'<span class="req-pill req-pill--none">{esc(u["preloadBadgeNone"])}</span>'
        elif preload_val in ("shared", "session", "either"):
            preload_chip = f'<span class="req-pill req-pill--req">{esc(u["preloadBadgeRequired"])}</span>'
        elif preload_val == "optional":
            preload_chip = f'<span class="req-pill req-pill--opt">{esc(u["preloadBadgeOptional"])}</span>'
        else:
            preload_chip = ""

        tag_links = [
            f'<a class="hub-pill-link" href="../../tags/{esc(tid)}/">{esc(tag_defs_by_id[tid]["label"][lang])}</a>'
            for tid in ext_tags_map.get(name, [])
            if tid in tag_defs_by_id
        ]

        info = rec["postgresql"][major_str]
        dl_url = safe_https_url(info.get("downloadUrl"))
        size_entry = (catalog_metadata or {}).get("selfBuiltAssetSizes", {}).get(name)
        asset_bytes = (
            size_entry.get("assets", {}).get(info["asset"])
            if isinstance(size_entry, dict) and size_entry.get("releaseTag") == rec["latest"]["releaseTag"]
            else None
        )
        size_str = format_byte_size(asset_bytes)
        size_html = f' <span class="asset-size">({esc(size_str)})</span>' if size_str else ""
        dl_html = (
            f'<a class="download-link download-link--compact" href="{esc(dl_url)}">{esc(u["downloadZip"])}</a>{size_html}'
            if dl_url
            else f'<span class="link-unavailable">{esc(u["directDownloadUnavailable"])}</span>'
        )
        rows_html.append(
            f'<tr>'
            f'<th scope="row">'
            f'<a class="inline-link" href="../../extensions/{esc(name)}/"><strong>{esc(display_name)}</strong></a>{alias_html}'
            f'<p class="hub-ext-desc">{esc(truncate_meta_description(desc_plain, 110))}</p>'
            f'</th>'
            f'<td><code>{esc(ver_str)}</code><div class="hub-table-meta">{preload_chip}{"".join(tag_links)}</div></td>'
            f'<td>{dl_html}<code class="asset-name">{esc(info["asset"])}</code></td>'
            f'</tr>'
        )
        json_ld_items.append((display_name, f"{site_base_url}{lang}/extensions/{name}/"))

    main_content_html = (
        f'<section class="ext-page-section" aria-labelledby="hub-main-heading">'
        f'<h2 id="hub-main-heading">{esc(format_template(u["pgHubSelfBuiltHeading"], major=major, count=len(matching_dist)))}</h2>'
        f'<div class="binary-table-scroll"><table class="binary-table">'
        f'<thead><tr>'
        f'<th scope="col">{esc(u["pgHubColExtension"])}</th>'
        f'<th scope="col">{esc(u["pgHubColVersion"])}</th>'
        f'<th scope="col">{esc(u["pgHubColDownload"])}</th>'
        f'</tr></thead><tbody>{"".join(rows_html)}</tbody></table></div></section>'
    )

    # External official CLI packages for this PG major
    secondary_content_html = ""
    if matching_ext:
        ext_cards: list[str] = []
        for rec in matching_ext:
            ename = rec["name"]
            dn_loc = rec.get("displayNameLocalized")
            edn = dn_loc[lang] if isinstance(dn_loc, dict) else rec["displayName"]
            all_pkgs = [p for plist in (rec.get("packages") or {}).values() for p in plist]
            prov = external_provider_display_name(rec, all_pkgs, u)
            cmd = format_cli_download_command(ename, "external", major)
            ext_cards.append(
                f'<a class="related-ext-card" href="../../packages/{esc(ename)}/">'
                f'<span class="related-ext-name">{esc(edn)} <span class="muted-note">({esc(prov)})</span></span>'
                f'<span class="related-ext-desc"><code>{esc(cmd)}</code></span>'
                f'</a>'
            )
            json_ld_items.append((edn, f"{site_base_url}{lang}/packages/{ename}/"))
        secondary_content_html = (
            f'<section class="ext-page-section" aria-labelledby="pg-ext-heading">'
            f'<h2 id="pg-ext-heading">{esc(format_template(u["pgHubExternalHeading"], major=major, count=len(matching_ext)))}</h2>'
            f'<p class="binary-intro">{esc(format_template(u["pgHubExternalIntro"], major=major))}</p>'
            f'<div class="related-extensions-grid">{"".join(ext_cards)}</div>'
            f'</section>'
        )

    other_lang = "ja" if lang == "en" else "en"
    lang_nav = (
        f'<a href="../../../{lang}/pg/{major}/" lang="{lang}" aria-current="page">{esc(u["languageName"])}</a>'
        f'<a href="../../../{other_lang}/pg/{major}/" lang="{other_lang}">{esc(u["otherLanguageName"])}</a>'
    )
    sample_names = ", ".join(r["displayName"] for r in matching_dist[:4])
    ext_suffix = (
        format_template(u["pgHubMetaExternalSuffix"], externalCount=len(matching_ext))
        if matching_ext
        else ""
    )
    page_title = format_template(u["pgHubTitleTemplate"], major=major, extCount=len(matching_dist))
    meta_desc = truncate_meta_description(
        format_template(
            u["pgHubMetaTemplate"],
            major=major,
            extCount=len(matching_dist),
            sampleNames=sample_names,
            extSuffix=ext_suffix,
        ),
        max_len=158 if lang == "en" else 135,
    )
    canonical_url = f"{site_base_url}{lang}/pg/{major}/"
    en_url = f"{site_base_url}en/pg/{major}/"
    ja_url = f"{site_base_url}ja/pg/{major}/"
    og_loc, og_alt = og_locales(lang)
    version = cli_meta["version"]
    h1_text = format_template(u["pgHubHeadingTemplate"], major=major)

    return render_template(
        template_text,
        {
            "lang": lang,
            "effectiveDate": effective_date,
            "metaDescription": esc(meta_desc),
            "pageTitle": esc(page_title),
            "canonicalUrl": esc(canonical_url),
            "enUrl": esc(en_url),
            "jaUrl": esc(ja_url),
            "siteBaseUrl": esc(site_base_url),
            "ogLocale": og_loc,
            "ogLocaleAlternate": og_alt,
            "ogImageAlt": esc(u["ogImageAlt"]),
            "jsonLdHtml": build_hub_json_ld(
                lang,
                site_base_url,
                canonical_url,
                page_title,
                meta_desc,
                f"PostgreSQL {major}",
                h1_text,
                json_ld_items,
                u,
            ),
            "skipToDownloads": esc(u["skipToDownloads"]),
            "heroEyebrow": esc(u["heroEyebrow"]),
            "navMainAria": esc(u["navMainAria"]),
            "navCatalogTab": esc(u["navCatalogTab"]),
            "navCliTab": esc(u["navCliTab"]),
            "navGuideTab": esc(u["navGuideTab"]),
            "cliVersion": esc(version),
            "navLanguageLabel": esc(u["navLanguageLabel"]),
            "languageNavHtml": lang_nav,
            "themeToggleLabel": esc(u["themeToggleLabel"]),
            "breadcrumbAria": esc(u["breadcrumbAria"]),
            "breadcrumbCurrent": esc(f"PostgreSQL {major}"),
            "h1Text": esc(h1_text),
            "leadText": esc(format_template(u["pgHubLeadTemplate"], major=major, extCount=len(matching_dist))),
            "factsHtml": "".join(facts_parts),
            "jumpNavAria": esc(u["jumpNavAria"]),
            "interactiveCatalogHref": f"../../?pg={major}",
            "interactiveCatalogLabel": esc(format_template(u["pgHubFilterInCatalog"], major=major)),
            "jumpCliLabel": esc(format_template(u["jumpCliLabel"], version=version)),
            "switcherSectionHtml": switcher_section_html,
            "bulkCliSectionHtml": bulk_cli_section_html,
            "mainContentHtml": main_content_html,
            "secondaryContentHtml": secondary_content_html,
            "hubBackToCatalog": esc(u["hubBackToCatalog"]),
            "footerGithub": esc(u["footerGithub"]),
            "footerBuild": esc(u["footerBuild"]),
            "footerCatalog": esc(u["footerCatalog"]),
            "footerCli": esc(u["footerCli"]),
            "footerGuide": esc(u["footerGuide"]),
            "releaseLimitationsTitle": esc(u["releaseLimitationsTitle"]),
            "releaseLimitationsBody": esc(u["releaseLimitationsBody"]),
        },
    )


def render_tag_hub_page(
    *,
    tag_def: dict,
    lang: str,
    template_text: str,
    site_base_url: str,
    effective_date: str,
    ui: dict,
    cli_meta: dict,
    dist_records: list[dict],
    descriptions_i18n: dict,
    tags_cfg: dict,
    tag_counts: dict[str, int],
) -> str:
    u = ui[lang]
    tid = tag_def["id"]
    tag_label = tag_def["label"][lang]
    ext_tags_map = tags_cfg.get("extensions", {})
    matching_dist = [rec for rec in dist_records if tid in ext_tags_map.get(rec["name"], [])]

    facts_parts = [
        f'<span class="fact-pill">{esc(format_template(u["catalogCountTemplate"], count=len(matching_dist), noun=u["extensionSingular"] if len(matching_dist) == 1 else u["extensionPlural"]).strip(" ()（）"))}</span>',
        f'<span class="fact-pill">Windows x64</span>',
    ]

    # Switcher across all non-empty tags
    switcher_links = []
    for other_tag in tags_cfg.get("tags", []):
        oid = other_tag["id"]
        cnt = tag_counts.get(oid, 0)
        if cnt <= 0:
            continue
        cur = ' aria-current="page"' if oid == tid else ""
        switcher_links.append(
            f'<a class="hub-pill-link" href="../{esc(oid)}/"{cur}>{esc(other_tag["label"][lang])} <span class="chip-count">{cnt}</span></a>'
        )
    switcher_section_html = (
        f'<section class="ext-page-section" aria-labelledby="tag-switcher-heading">'
        f'<h2 id="tag-switcher-heading">{esc(u["tagHubOtherTagsLabel"])}</h2>'
        f'<nav class="hub-switcher" aria-label="{esc(u["tagHubOtherTagsLabel"])}">{"".join(switcher_links)}</nav>'
        f'</section>'
    )

    rows_html: list[str] = []
    json_ld_items: list[tuple[str, str]] = []
    for rec in matching_dist:
        name = rec["name"]
        display_name = rec["displayName"]
        alias_html = render_upstream_alias_html(name, rec["upstream"]["repository"], u)
        desc_entry = descriptions_i18n.get(f"{name}.distribution")
        stable_ja = desc_entry["ja"] if desc_entry and desc_entry.get("sourceEn") == rec["description"] else None
        _, desc_plain = render_localized_text(rec["description"], lang, u, stable_ja=stable_ja, pending_badge=False)

        majors_desc = sorted(
            [int(m) for m, info in rec["postgresql"].items() if info.get("available") is True],
            reverse=True,
        )
        pg_links = [f'<a class="hub-pill-link" href="../../pg/{m}/">PG {m}</a>' for m in majors_desc]
        preload_val = rec["runtime"]["requirements"].get("preload", "unknown")
        if preload_val == "none":
            preload_chip = f'<span class="req-pill req-pill--none">{esc(u["preloadBadgeNone"])}</span>'
        elif preload_val in ("shared", "session", "either"):
            preload_chip = f'<span class="req-pill req-pill--req">{esc(u["preloadBadgeRequired"])}</span>'
        elif preload_val == "optional":
            preload_chip = f'<span class="req-pill req-pill--opt">{esc(u["preloadBadgeOptional"])}</span>'
        else:
            preload_chip = ""

        rows_html.append(
            f'<tr>'
            f'<th scope="row">'
            f'<a class="inline-link" href="../../extensions/{esc(name)}/"><strong>{esc(display_name)}</strong></a>{alias_html}'
            f'<p class="hub-ext-desc">{esc(truncate_meta_description(desc_plain, 120))}</p>'
            f'</th>'
            f'<td><div class="hub-table-meta">{"".join(pg_links)}</div>'
            f'<div class="hub-table-meta">{preload_chip}<span class="card-license">{esc(rec["license"])}</span></div></td>'
            f'<td><a class="download-link download-link--compact" href="../../extensions/{esc(name)}/">{esc(u["extensionPageLink"])}</a>'
            f'<code class="asset-name">{esc(rec["latest"]["releaseTag"])}</code></td>'
            f'</tr>'
        )
        json_ld_items.append((display_name, f"{site_base_url}{lang}/extensions/{name}/"))

    main_content_html = (
        f'<section class="ext-page-section" aria-labelledby="hub-main-heading">'
        f'<h2 id="hub-main-heading">{esc(format_template(u["tagHubListHeading"], tagLabel=tag_label, count=len(matching_dist)))}</h2>'
        f'<div class="binary-table-scroll"><table class="binary-table">'
        f'<thead><tr>'
        f'<th scope="col">{esc(u["pgHubColExtension"])}</th>'
        f'<th scope="col">{esc(u["pgHubColVersion"])}</th>'
        f'<th scope="col">{esc(u["pgHubColDownload"])}</th>'
        f'</tr></thead><tbody>{"".join(rows_html)}</tbody></table></div></section>'
    )

    other_lang = "ja" if lang == "en" else "en"
    lang_nav = (
        f'<a href="../../../{lang}/tags/{esc(tid)}/" lang="{lang}" aria-current="page">{esc(u["languageName"])}</a>'
        f'<a href="../../../{other_lang}/tags/{esc(tid)}/" lang="{other_lang}">{esc(u["otherLanguageName"])}</a>'
    )
    sample_names = ", ".join(r["displayName"] for r in matching_dist[:5])
    page_title = format_template(u["tagHubTitleTemplate"], tagLabel=tag_label, count=len(matching_dist))
    meta_desc = truncate_meta_description(
        format_template(
            u["tagHubMetaTemplate"],
            tagLabel=tag_label,
            count=len(matching_dist),
            sampleNames=sample_names,
        ),
        max_len=158 if lang == "en" else 135,
    )
    canonical_url = f"{site_base_url}{lang}/tags/{tid}/"
    en_url = f"{site_base_url}en/tags/{tid}/"
    ja_url = f"{site_base_url}ja/tags/{tid}/"
    og_loc, og_alt = og_locales(lang)
    version = cli_meta["version"]
    h1_text = format_template(u["tagHubHeadingTemplate"], tagLabel=tag_label)

    return render_template(
        template_text,
        {
            "lang": lang,
            "effectiveDate": effective_date,
            "metaDescription": esc(meta_desc),
            "pageTitle": esc(page_title),
            "canonicalUrl": esc(canonical_url),
            "enUrl": esc(en_url),
            "jaUrl": esc(ja_url),
            "siteBaseUrl": esc(site_base_url),
            "ogLocale": og_loc,
            "ogLocaleAlternate": og_alt,
            "ogImageAlt": esc(u["ogImageAlt"]),
            "jsonLdHtml": build_hub_json_ld(
                lang,
                site_base_url,
                canonical_url,
                page_title,
                meta_desc,
                tag_label,
                h1_text,
                json_ld_items,
                u,
            ),
            "skipToDownloads": esc(u["skipToDownloads"]),
            "heroEyebrow": esc(u["heroEyebrow"]),
            "navMainAria": esc(u["navMainAria"]),
            "navCatalogTab": esc(u["navCatalogTab"]),
            "navCliTab": esc(u["navCliTab"]),
            "navGuideTab": esc(u["navGuideTab"]),
            "cliVersion": esc(version),
            "navLanguageLabel": esc(u["navLanguageLabel"]),
            "languageNavHtml": lang_nav,
            "themeToggleLabel": esc(u["themeToggleLabel"]),
            "breadcrumbAria": esc(u["breadcrumbAria"]),
            "breadcrumbCurrent": esc(tag_label),
            "h1Text": esc(h1_text),
            "leadText": esc(format_template(u["tagHubLeadTemplate"], tagLabel=tag_label, count=len(matching_dist))),
            "factsHtml": "".join(facts_parts),
            "jumpNavAria": esc(u["jumpNavAria"]),
            "interactiveCatalogHref": f"../../?tag={esc(tid)}",
            "interactiveCatalogLabel": esc(format_template(u["tagHubFilterInCatalog"], tagLabel=tag_label)),
            "jumpCliLabel": esc(format_template(u["jumpCliLabel"], version=version)),
            "switcherSectionHtml": switcher_section_html,
            "bulkCliSectionHtml": "",
            "mainContentHtml": main_content_html,
            "secondaryContentHtml": "",
            "hubBackToCatalog": esc(u["hubBackToCatalog"]),
            "footerGithub": esc(u["footerGithub"]),
            "footerBuild": esc(u["footerBuild"]),
            "footerCatalog": esc(u["footerCatalog"]),
            "footerCli": esc(u["footerCli"]),
            "footerGuide": esc(u["footerGuide"]),
            "releaseLimitationsTitle": esc(u["releaseLimitationsTitle"]),
            "releaseLimitationsBody": esc(u["releaseLimitationsBody"]),
        },
    )


def render_hub_directory_section(
    *,
    lang: str,
    ui: dict,
    available_majors: list[int],
    dist_records: list[dict],
    tags_cfg: dict | None,
    tag_counts: dict[str, int] | None,
    external_records: list[dict] | None,
) -> str:
    u = ui[lang]
    pg_links = []
    for m in sorted(available_majors, reverse=True):
        cnt = sum(1 for r in dist_records if r["postgresql"].get(str(m), {}).get("available") is True)
        if cnt <= 0:
            continue
        pg_links.append(f'<a class="hub-pill-link" href="./pg/{m}/">PostgreSQL {m} <span class="chip-count">{cnt}</span></a>')

    tag_links = []
    for t in (tags_cfg or {}).get("tags", []):
        cnt = (tag_counts or {}).get(t["id"], 0)
        if cnt <= 0:
            continue
        tag_links.append(
            f'<a class="hub-pill-link" href="./tags/{esc(t["id"])}/">{esc(t["label"][lang])} <span class="chip-count">{cnt}</span></a>'
        )

    ext_links = []
    for rec in external_records or []:
        dn_loc = rec.get("displayNameLocalized")
        dn = dn_loc[lang] if isinstance(dn_loc, dict) else rec["displayName"]
        ext_links.append(f'<a class="hub-pill-link" href="./packages/{esc(rec["name"])}/">{esc(dn)}</a>')

    groups: list[str] = []
    if pg_links:
        groups.append(
            f'<div class="hub-directory-group"><h3>{esc(u["hubDirectoryPgLabel"])}</h3>'
            f'<div class="hub-directory-pills">{"".join(pg_links)}</div></div>'
        )
    if tag_links:
        groups.append(
            f'<div class="hub-directory-group"><h3>{esc(u["hubDirectoryTagsLabel"])}</h3>'
            f'<div class="hub-directory-pills">{"".join(tag_links)}</div></div>'
        )
    if ext_links:
        groups.append(
            f'<div class="hub-directory-group"><h3>{esc(u["hubDirectoryExternalLabel"])}</h3>'
            f'<div class="hub-directory-pills">{"".join(ext_links)}</div></div>'
        )
    if not groups:
        return ""
    return (
        f'<section class="hub-directory" aria-labelledby="hub-directory-heading">'
        f'<p class="eyebrow">{esc(u["hubDirectoryEyebrow"])}</p>'
        f'<h2 id="hub-directory-heading">{esc(u["hubDirectoryHeading"])}</h2>'
        f'<div class="hub-directory-groups">{"".join(groups)}</div>'
        f'</section>'
    )


def render_guide_page(
    *,
    lang: str,
    template_text: str,
    site_base_url: str,
    effective_date: str,
    ui: dict,
    cli_meta: dict,
    guide_content: dict,
    dist_records: list[dict],
) -> str:
    u = ui[lang]
    g = guide_content[lang]
    other_lang = "ja" if lang == "en" else "en"
    lang_nav = (
        f'<a href="../{lang}/guide.html" lang="{lang}" aria-current="page">{esc(u["languageName"])}</a>'
        f'<a href="../{other_lang}/guide.html" lang="{other_lang}">{esc(u["otherLanguageName"])}</a>'
    )
    toc_links_html = "\n          ".join(
        f'<a href="#{esc(item["id"])}">{esc(item["label"])}</a>' for item in g["toc"]
    )

    steps_parts: list[str] = []
    for step in g["steps"]:
        p_html = "".join(f"<p>{esc(para)}</p>" for para in step["paragraphs"])
        bullets = step.get("bullets") or []
        b_html = "<ul>" + "".join(f"<li>{b}</li>" for b in bullets) + "</ul>" if bullets else ""
        cmds_html = ""
        for cmd in step.get("commands") or []:
            cmds_html += (
                f'<div class="guide-cmd-block">'
                f'<div class="guide-cmd-label">{esc(cmd["label"])}</div>'
                f'<div class="code-with-copy">'
                f'<pre><code>{esc(cmd["command"])}</code></pre>'
                f'<button class="copy-cmd-btn" type="button" data-copy-text="{esc(cmd["command"])}">{esc(u["copyCommand"])}</button>'
                f'</div></div>'
            )
        steps_parts.append(
            f'<article class="guide-step" id="{esc(step["id"])}">'
            f'<h3>{esc(step["heading"])}</h3>{p_html}{b_html}{cmds_html}</article>'
        )

    no_preload = [r for r in dist_records if r["runtime"]["requirements"].get("preload") == "none"]
    preload_req = [r for r in dist_records if r["runtime"]["requirements"].get("preload") in ("shared", "session", "either")]
    preload_opt = [r for r in dist_records if r["runtime"]["requirements"].get("preload") == "optional"]
    client_exe = [r for r in dist_records if r["runtime"]["requirements"].get("clientExecutable", {}).get("required") is True]

    rc = g["runtimeCards"]
    runtime_cards: list[str] = []
    for title_tpl, desc_txt, items in (
        (rc["noPreloadTitle"], rc["noPreloadDesc"], no_preload),
        (rc["preloadRequiredTitle"], rc["preloadRequiredDesc"], preload_req),
        (rc["preloadOptionalTitle"], rc["preloadOptionalDesc"], preload_opt),
        (rc["clientExeTitle"], rc["clientExeDesc"], client_exe),
    ):
        if not items:
            continue
        links = "".join(
            f'<a class="hub-pill-link" href="./extensions/{esc(r["name"])}/">{esc(r["displayName"])}</a>'
            for r in items
        )
        runtime_cards.append(
            f'<div class="guide-runtime-card">'
            f'<h3>{esc(format_template(title_tpl, count=len(items)))}</h3>'
            f'<p>{esc(desc_txt)}</p>'
            f'<div class="guide-ext-links">{links}</div>'
            f'</div>'
        )

    faqs_html = "\n        ".join(
        f'<details class="faq-item" open>'
        f'<summary><h3>{esc(item["question"])}</h3></summary>'
        f'<div class="faq-item-body"><p>{esc(item["answer"])}</p></div>'
        f'</details>'
        for item in g["faqs"]
    )

    og_loc, og_alt = og_locales(lang)
    version = cli_meta["version"]
    return render_template(
        template_text,
        {
            "lang": lang,
            "effectiveDate": effective_date,
            "metaDescription": esc(g["metaDescription"]),
            "pageTitle": esc(g["pageTitle"]),
            "siteBaseUrl": esc(site_base_url),
            "ogLocale": og_loc,
            "ogLocaleAlternate": og_alt,
            "ogImageAlt": esc(u["ogImageAlt"]),
            "jsonLdHtml": build_guide_json_ld(lang, site_base_url, g, u),
            "skipLink": esc(g["skipLink"]),
            "heroEyebrow": esc(u["heroEyebrow"]),
            "navMainAria": esc(u["navMainAria"]),
            "navCatalogTab": esc(u["navCatalogTab"]),
            "navCliTab": esc(u["navCliTab"]),
            "navGuideTab": esc(u["navGuideTab"]),
            "cliVersion": esc(version),
            "navLanguageLabel": esc(u["navLanguageLabel"]),
            "languageNavHtml": lang_nav,
            "themeToggleLabel": esc(u["themeToggleLabel"]),
            "breadcrumbAria": esc(u["breadcrumbAria"]),
            "h1": esc(g["h1"]),
            "lead": esc(g["lead"]),
            "tocAriaLabel": esc(g["tocAriaLabel"]),
            "tocLinksHtml": toc_links_html,
            "noticeTitle": esc(g["noticeTitle"]),
            "noticeBody": esc(g["noticeBody"]),
            "stepsHeading": esc(g["stepsHeading"]),
            "stepsHtml": "\n        ".join(steps_parts),
            "runtimeSummaryHeading": esc(g["runtimeSummaryHeading"]),
            "runtimeSummaryIntro": esc(format_template(g["runtimeSummaryIntro"], total=len(dist_records))),
            "runtimeSummaryHtml": "\n        ".join(runtime_cards),
            "troubleshootingHeading": esc(g["troubleshootingHeading"]),
            "troubleshootingIntro": esc(g["troubleshootingIntro"]),
            "faqsHtml": faqs_html,
            "backToCatalog": esc(g["backToCatalog"]),
            "openCliGuide": esc(g["openCliGuide"]),
            "footerGithub": esc(u["footerGithub"]),
            "footerBuild": esc(u["footerBuild"]),
            "footerCatalog": esc(u["footerCatalog"]),
            "footerCli": esc(u["footerCli"]),
            "footerGuide": esc(u["footerGuide"]),
            "releaseLimitationsTitle": esc(u["releaseLimitationsTitle"]),
            "releaseLimitationsBody": esc(u["releaseLimitationsBody"]),
        },
    )


_ARCH_TOKENS = ("x86_64", "arm64", "amd64", "win64", "win32", "x64", "x86")


def _asset_arch(asset_name: str) -> str:
    lowered = asset_name.lower()
    for token in _ARCH_TOKENS:
        if token in lowered:
            return token
    return ""


def render_cli_included_items(direct_records: list[dict], standalone_records: list[dict], lang: str, hybrid_names: set[str] | None = None) -> str:
    items_html: list[str] = []

    # Standalone records sharing category+item+version would render identical
    # label lines; count them so each can be told apart by architecture.
    standalone_groups: dict[tuple[str, str, str], int] = {}
    for rec in standalone_records:
        key = (rec["category"], rec["item"], rec["upstreamVersion"])
        standalone_groups[key] = standalone_groups.get(key, 0) + 1

    # Group direct-get records preserving first-seen extension order
    grouped: dict[str, list[dict]] = {}
    for rec in direct_records:
        grouped.setdefault(rec["extension"], []).append(rec)

    for ext, rows in grouped.items():
        majors = sorted({int(r["pgMajor"]) for r in rows if r.get("pgMajor")})
        range_str = format_major_ranges(majors)
        if ext == "postgis" and (any(r.get("pgroutingVersion") for r in rows) or any(r.get("pgSphereVersion") for r in rows)):
            has_pgr = any(r.get("pgroutingVersion") for r in rows)
            has_pgs = any(r.get("pgSphereVersion") for r in rows)
            parts = ["PostGIS"] + (["pgRouting"] if has_pgr else []) + (["pgSphere"] if has_pgs else [])
            if lang == "ja":
                items_html.append(f"<li>{'／'.join(parts)}バンドル：PostgreSQL {esc(range_str.replace('–', '～'))}</li>")
            else:
                items_html.append(f"<li>{'/'.join(parts)} bundles: PostgreSQL {esc(range_str)}</li>")
        else:
            versions = sorted({r["upstreamVersion"] for r in rows})
            ver = versions[0] if len(versions) == 1 else ", ".join(versions)
            is_hybrid = bool(hybrid_names and ext in hybrid_names)
            if lang == "ja":
                suffix = "（外部公式版／PG19はpgextwin版）" if is_hybrid else ""
                items_html.append(f"<li>{esc(ext)} {esc(ver)}：PostgreSQL {esc(range_str.replace('–', '～'))}{suffix}</li>")
            else:
                suffix = " (official external; PG19 in pgextwin)" if is_hybrid else ""
                items_html.append(f"<li>{esc(ext)} {esc(ver)}: PostgreSQL {esc(range_str)}{suffix}</li>")

    for rec in standalone_records:
        cat = rec["category"]
        item = rec["item"]
        ver = rec["upstreamVersion"]
        arch_suffix = ""
        if standalone_groups[(cat, item, ver)] > 1:
            arch = _asset_arch(rec.get("assetName", ""))
            if arch:
                arch_suffix = f"（{esc(arch)}）" if lang == "ja" else f" ({esc(arch)})"
        if cat == "spatial" and item == "postgis":
            pg_ver = rec.get("pgroutingVersion", "")
            major = rec.get("pgMajor", "")
            if lang == "ja":
                items_html.append(
                    f"<li>空間拡張：PostGISバンドル {esc(ver)}（pgRouting {esc(pg_ver)}入り、インストーラー形式）：PostgreSQL {esc(major)}</li>"
                )
            else:
                items_html.append(
                    f"<li>Spatial: PostGIS bundle {esc(ver)} with pgRouting {esc(pg_ver)} (installer): PostgreSQL {esc(major)}</li>"
                )
        elif cat == "tools":
            label = "ツール" if lang == "ja" else "Tools"
            sep = "：" if lang == "ja" else ": "
            disp = "PgBouncer" if item == "pgbouncer" else item
            items_html.append(f"<li>{esc(label)}{sep}{esc(disp)} {esc(ver)}{arch_suffix}</li>")
        elif cat == "drivers":
            label = "ドライバ" if lang == "ja" else "Drivers"
            sep = "：" if lang == "ja" else ": "
            disp = "psqlODBC" if item == "psqlodbc" else item
            short_ver = ver[:-5] if ver.endswith(".0000") else ver
            items_html.append(f"<li>{esc(label)}{sep}{esc(disp)} {esc(short_ver)}{arch_suffix}</li>")

    return "".join(items_html)



def _require_bilingual(obj: object, label: str) -> dict[str, str]:
    if not isinstance(obj, dict):
        raise ValueError(f"Expected bilingual mapping for {label}")
    out: dict[str, str] = {}
    for lang in ("en", "ja"):
        val = obj.get(lang)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"Missing non-empty {lang!r} text for {label}")
        out[lang] = val
    return out


def validate_not_included_config(cfg: object) -> dict:
    if not isinstance(cfg, dict) or cfg.get("schemaVersion") != 1:
        raise ValueError("Unsupported not-included.json schemaVersion")
    _require_bilingual(cfg.get("sectionHeading"), "not-included.sectionHeading")
    _require_bilingual(cfg.get("sectionIntro"), "not-included.sectionIntro")
    tiers = cfg.get("tiers")
    if not isinstance(tiers, list) or not tiers:
        raise ValueError("not-included.json tiers must be a non-empty list")
    tier_ids: list[str] = []
    seen_item_ids: set[str] = set()
    for tier in tiers:
        if not isinstance(tier, dict) or not isinstance(tier.get("id"), str) or not tier["id"].strip():
            raise ValueError("Invalid tier entry in not-included.json")
        tid = tier["id"]
        tier_ids.append(tid)
        _require_bilingual(tier.get("heading"), f"tier.{tid}.heading")
        _require_bilingual(tier.get("intro"), f"tier.{tid}.intro")
        items = tier.get("items")
        if not isinstance(items, list) or not items:
            raise ValueError(f"Tier {tid} must have a non-empty items list")
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"].strip():
                raise ValueError(f"Invalid item entry in tier {tid}")
            iid = item["id"]
            if iid in seen_item_ids:
                raise ValueError(f"Duplicate not-included item id: {iid}")
            seen_item_ids.add(iid)
            _require_bilingual(item.get("displayName"), f"item.{iid}.displayName")
            if not safe_https_url(item.get("officialUrl")):
                raise ValueError(f"Unsafe or missing officialUrl on not-included item {iid}: {item.get('officialUrl')!r}")
            _require_bilingual(item.get("officialLabel"), f"item.{iid}.officialLabel")
            _require_bilingual(item.get("reason"), f"item.{iid}.reason")
    required_tiers = {"cli-unsupported", "official-not-adopted-self-built"}
    if not required_tiers.issubset(set(tier_ids)):
        raise ValueError(f"not-included.json must contain tiers {sorted(required_tiers)}")
    return cfg


def render_not_included_section(
    not_included_cfg: dict,
    lang: str,
    ui: dict,
    distributed_names: set[str] | None = None,
) -> str:
    u = ui[lang]
    parts: list[str] = [
        f'<div class="not-included-header">',
        f'<div><p class="eyebrow">{esc(u["notIncludedEyebrow"])}</p>',
        f'<h2 id="not-included-heading">{esc(not_included_cfg["sectionHeading"][lang])}</h2>',
        f'<p class="not-included-intro">{esc(not_included_cfg["sectionIntro"][lang])}</p></div>',
        f'</div>',
        f'<div class="not-included-tiers">',
    ]
    for tier in not_included_cfg["tiers"]:
        tid = tier["id"]
        rows: list[str] = []
        item_names: list[str] = []
        for item in tier["items"]:
            iid = item["id"]
            item_names.append(item["displayName"][lang])
            name_cell = esc(item["displayName"][lang])
            if tid == "official-not-adopted-self-built" and distributed_names and iid in distributed_names:
                name_cell += (
                    f'<br><a class="inline-link not-included-item-link" '
                    f'href="#extension-{esc(iid)}" data-catalog-target="{esc(iid)}">'
                    f'{esc(u["notIncludedSelfBuiltLink"])}</a>'
                )
            url_cell = (
                f'<a class="inline-link" href="{esc(item["officialUrl"])}" '
                f'target="_blank" rel="noopener noreferrer">{esc(item["officialLabel"][lang])}</a>'
            )
            reason_cell = esc(item["reason"][lang])
            rows.append(
                f'<tr data-not-included-id="{esc(iid)}">'
                f'<th scope="row">{name_cell}</th>'
                f'<td>{url_cell}</td>'
                f'<td>{reason_cell}</td>'
                f'</tr>'
            )
        count_badge = format_template(u["notIncludedSummaryCount"], count=len(tier["items"]))
        preview_list = ", ".join(item_names)
        parts.append(
            f'<details class="not-included-tier" data-not-included-tier="{esc(tid)}">'
            f'<summary class="not-included-tier-summary">'
            f'<div class="not-included-tier-title">'
            f'<h3 id="not-included-{esc(tid)}">{esc(tier["heading"][lang])}</h3>'
            f'<span class="not-included-count">{esc(count_badge)}</span>'
            f'</div>'
            f'<p class="not-included-preview">{esc(preview_list)}</p>'
            f'</summary>'
            f'<div class="not-included-tier-body">'
            f'<p>{esc(tier["intro"][lang])}</p>'
            f'<div class="binary-table-scroll"><table class="binary-table not-included-table">'
            f'<thead><tr>'
            f'<th scope="col">{esc(u["notIncludedColItem"])}</th>'
            f'<th scope="col">{esc(u["notIncludedColOfficial"])}</th>'
            f'<th scope="col">{esc(u["notIncludedColReason"])}</th>'
            f'</tr></thead>'
            f'<tbody>{"".join(rows)}</tbody>'
            f'</table></div></div></details>'
        )
    parts.append("</div>")
    return "\n      ".join(parts)


def render_template(template_text: str, mapping: dict[str, str]) -> str:
    rendered = template_text
    for key, value in mapping.items():
        rendered = rendered.replace("{{" + key + "}}", value)
    leftover = re.findall(r"\{\{[A-Za-z0-9_]+\}\}", rendered)
    if leftover:
        raise ValueError(f"Unreplaced template placeholders: {leftover}")
    return rendered


def render_home_page(
    *,
    lang: str,
    template_text: str,
    site_base_url: str,
    filters_filename: str,
    effective_date: str,
    available_majors: list[int],
    pg_lifecycle: dict[str, dict],
    ui: dict,
    cli_meta: dict,
    cli_content: dict,
    extensions_html: str,
    ext_count: int,
    not_included_section_html: str,
    hub_directory_section_html: str = "",
    dist_records: list[dict] | None = None,
    tags_cfg: dict | None = None,
    tag_counts: dict[str, int] | None = None,
    metadata_collected_date: str | None = None,
) -> str:
    u = ui[lang]
    other_lang = "ja" if lang == "en" else "en"
    lang_nav = (
        f'<a href="../{lang}/" lang="{lang}" aria-current="page">{esc(u["languageName"])}</a>'
        f'<a href="../{other_lang}/" lang="{other_lang}">{esc(u["otherLanguageName"])}</a>'
    )
    quickstart_html = "\n          ".join(f"<li>{step}</li>" for step in u["quickstartSteps"])
    noun = u["extensionSingular"] if ext_count == 1 else u["extensionPlural"]
    catalog_count_text = format_template(u["catalogCountTemplate"], count=ext_count, noun=noun)
    majors_desc = sorted(available_majors, reverse=True)
    pg_pills_html = "\n              ".join(
        f'<button type="button" class="pill-btn" data-pg-value="{m}">PG {m}</button>'
        for m in majors_desc
    )
    pg_options_html = "\n              ".join(
        f'<option value="{m}">{esc(format_template(u["pgVersionOption"], major=m))}</option>'
        for m in majors_desc
    )
    tag_chips_html = "\n          ".join(
        f'<button type="button" class="tag-chip" data-tag="{esc(t["id"])}" aria-pressed="false">'
        f'{esc(t["label"][lang])} <span class="chip-count">{(tag_counts or {}).get(t["id"], 0)}</span></button>'
        for t in (tags_cfg or {}).get("tags", [])
    )
    sort_options_html = "\n                ".join(
        f'<option value="{esc(k)}">{esc(v)}</option>'
        for k, v in u["sortOptions"].items()
    )
    req_filter_options_html = "\n                ".join(
        f'<option value="{esc(k)}">{esc(v)}</option>'
        for k, v in u["reqFilterOptions"].items()
    )

    catalog_status_text = format_template(u["catalogStatusTemplate"], count=ext_count, date=effective_date)
    results_count_text = format_template(u["resultsCountTemplate"], shown=ext_count, total=ext_count)

    # Compact CLI teaser
    teaser = cli_content["homeTeaser"][lang]
    release_badge_segment = "" if cli_meta["prerelease"] else f' · {u["stableBadge"]}'
    version = cli_meta["version"]
    exe_size_mb = cli_meta["assets"]["exe"]["sizeDisplayMb"]
    exe_url = cli_meta["assets"]["exe"]["downloadUrl"]
    teaser_cmds = "".join(
        f'<div class="cli-teaser-cmd"><strong>{esc(cmd["title"])}</strong>'
        f'<div class="code-with-copy"><pre><code>{esc(cmd["command"])}</code></pre>'
        f'<button class="copy-cmd-btn" type="button" data-copy-text="{esc(cmd["command"])}">{esc(u["copyCommand"])}</button></div></div>'
        for cmd in teaser["commands"]
    )
    cli_home_teaser_html = (
        f'<div class="cli-teaser-head">'
        f'<div><p class="eyebrow">{esc(format_template(teaser["eyebrow"], version=version, releaseBadgeSegment=release_badge_segment))}</p>'
        f'<h2 id="cli-home-heading">{esc(teaser["heading"])}</h2>'
        f'<p class="cli-teaser-lead">{esc(u["cliTeaserCompactLead"])}</p></div>'
        f'<div class="cli-teaser-actions">'
        f'<a class="download-link" href="{esc(exe_url)}">{esc(format_template(teaser["downloadLabel"], version=version, exeSizeMb=exe_size_mb))}</a>'
        f'<a class="btn-secondary" href="./cli.html">{esc(u["cliTeaserOpenGuide"])} →</a>'
        f'</div></div>\n'
        f'      <div class="cli-command-list">\n        {teaser_cmds}\n      </div>\n'
        f'      <p class="cli-teaser-note">{teaser["descriptionHtml"]}</p>'
    )

    # Lifecycle notice for PG14
    pg14 = pg_lifecycle.get("14")
    if pg14 and is_valid_calendar_date(pg14.get("eol")):
        eol14 = pg14["eol"]
        nxt14 = next_calendar_date(eol14)
        eol_fmt = format_calendar_date(eol14, lang)
        nxt_fmt = format_calendar_date(nxt14, lang)
        tpl = u["lifecycleNoticeMaintained"] if effective_date <= eol14 else u["lifecycleNoticeHistorical"]
        notice_text = format_template(tpl, major=14, eolFormatted=eol_fmt, nextFormatted=nxt_fmt)
    else:
        notice_text = u["lifecycleNoticeUnknown"]
    p_attr = ' lang="ja"' if lang == "ja" else ""
    lifecycle_notice_html = f"<p{p_attr}>{esc(notice_text)}</p>"

    og_loc, og_alt = og_locales(lang)
    home_json_ld = build_home_json_ld(lang, site_base_url, ui, dist_records or [])

    return render_template(
        template_text,
        {
            "lang": lang,
            "filtersFilename": filters_filename,
            "effectiveDate": effective_date,
            "metaDescription": esc(u["homeMetaDescription"]),
            "title": esc(u["homeTitle"]),
            "siteBaseUrl": esc(site_base_url),
            "ogLocale": og_loc,
            "ogLocaleAlternate": og_alt,
            "ogImageAlt": esc(u["ogImageAlt"]),
            "jsonLdHtml": home_json_ld,
            "skipToDownloads": esc(u["skipToDownloads"]),
            "navMainAria": esc(u["navMainAria"]),
            "navCatalogTab": esc(u["navCatalogTab"]),
            "navCliTab": esc(u["navCliTab"]),
            "navGuideTab": esc(u["navGuideTab"]),
            "cliVersion": esc(version),
            "navLanguageLabel": esc(u["navLanguageLabel"]),
            "languageNavHtml": lang_nav,
            "themeToggleLabel": esc(u["themeToggleLabel"]),
            "heroEyebrow": esc(u["heroEyebrow"]),
            "heroHeading": esc(u["heroHeading"]),
            "heroLead": esc(u["heroLead"]),
            "jumpNavAria": esc(u["jumpNavAria"]),
            "jumpBrowseDownloads": esc(u["jumpBrowseDownloads"]),
            "jumpCliLabel": esc(format_template(u["jumpCliLabel"], version=version)),
            "jumpNotIncluded": esc(u["jumpNotIncluded"]),
            "jumpAbout": esc(u["jumpAbout"]),
            "quickstartHeading": esc(u["quickstartHeading"]),
            "quickstartStepsHtml": quickstart_html,
            "catalogHeading": esc(u["catalogHeading"]),
            "catalogCountText": esc(catalog_count_text),
            "catalogHintBody": esc(u["catalogHintBody"]),
            "metadataCollectedNoteHtml": (
                f'<p class="metadata-note">{esc(format_template(u["metadataCollectedNote"], date=metadata_collected_date))}</p>'
                if metadata_collected_date
                else ""
            ),
            "filtersAria": esc(u["filtersAria"]),
            "searchLabel": esc(u["searchLabel"]),
            "searchPlaceholder": esc(u["searchPlaceholder"]),
            "clearSearchAria": esc(u["clearSearchAria"]),
            "pgPillsAria": esc(u["pgPillsAria"]),
            "allPgShort": esc(u["allPgShort"]),
            "pgPillsHtml": pg_pills_html,
            "pgFilterLabel": esc(u["pgFilterLabel"]),
            "allPgVersions": esc(u["allPgVersions"]),
            "pgFilterOptionsHtml": pg_options_html,
            "tagFilterAria": esc(u["tagFilterAria"]),
            "allTagsLabel": esc(u["allTagsLabel"]),
            "extCount": str(ext_count),
            "tagChipsHtml": tag_chips_html,
            "sortLabel": esc(u["sortLabel"]),
            "sortOptionsHtml": sort_options_html,
            "reqFilterLabel": esc(u["reqFilterLabel"]),
            "reqFilterOptionsHtml": req_filter_options_html,
            "resetFilters": esc(u["resetFilters"]),
            "viewModeAria": esc(u["viewModeAria"]),
            "viewGrid": esc(u["viewGrid"]),
            "viewList": esc(u["viewList"]),
            "externalMatchBannerTitle": esc(u["externalMatchBannerTitle"]),
            "externalMatchBannerLink": esc(u["externalMatchBannerLink"]),
            "catalogStatusText": esc(catalog_status_text),
            "resultsCountText": esc(results_count_text),
            "catalogEmptyFiltered": esc(u["catalogEmptyFiltered"]),
            "extensionsHtml": extensions_html,
            "cliHomeTeaserHtml": cli_home_teaser_html,
            "hubDirectorySectionHtml": hub_directory_section_html,
            "notIncludedSectionHtml": not_included_section_html,
            "lifecycleEyebrow": esc(u["lifecycleEyebrow"]),
            "lifecycleHeading": esc(u["lifecycleHeading"]),
            "lifecycleBodyHtml": u["lifecycleBodyHtml"],
            "lifecycleNoticeHtml": lifecycle_notice_html,
            "integrityEyebrow": esc(u["integrityEyebrow"]),
            "integrityHeading": esc(u["integrityHeading"]),
            "integrityBody": esc(u["integrityBody"]),
            "copyCommand": esc(u["copyCommand"]),
            "aboutEyebrow": esc(u["aboutEyebrow"]),
            "aboutHeading": esc(u["aboutHeading"]),
            "aboutBody": esc(u["aboutBody"]),
            "footerGithub": esc(u["footerGithub"]),
            "footerBuild": esc(u["footerBuild"]),
            "footerCatalog": esc(u["footerCatalog"]),
            "footerCli": esc(u["footerCli"]),
            "footerGuide": esc(u["footerGuide"]),
            "releaseLimitationsTitle": esc(u["releaseLimitationsTitle"]),
            "releaseLimitationsBody": esc(u["releaseLimitationsBody"]),
            "detailDialogDefaultTitle": esc(u["detailDialogDefaultTitle"]),
            "prevExtension": esc(u["prevExtension"]),
            "nextExtension": esc(u["nextExtension"]),
            "closeDialogAria": esc(u["closeDialogAria"]),
            "tabDownloads": esc(u["tabDownloads"]),
            "tabMetadata": esc(u["tabMetadata"]),
            "tabCi": esc(u["tabCi"]),
        },
    )


def render_cli_page(
    *,
    lang: str,
    template_text: str,
    site_base_url: str,
    filters_filename: str,
    effective_date: str,
    ui: dict,
    cli_cfg: dict,
    cli_meta: dict,
    cli_content: dict,
    pg_lifecycle: dict[str, dict],
    direct_records: list[dict],
    standalone_records: list[dict],
    landscape_grid_html: str,
    landscape_count: int,
    hybrid_names: set[str] | None = None,
    metadata_collected_date: str | None = None,
) -> str:
    u = ui[lang]
    c = cli_content["cliPage"][lang]
    other_lang = "ja" if lang == "en" else "en"
    lang_nav = (
        f'<a href="../{lang}/cli.html" lang="{lang}" aria-current="page">{esc(u["languageName"])}</a>\n      '
        f'<a href="../{other_lang}/cli.html" lang="{other_lang}">{esc(u["otherLanguageName"])}</a>'
    )
    version = cli_meta["version"]
    release_badge_segment = "" if cli_meta["prerelease"] else f' · {u["stableBadge"]}'
    pub_formatted = format_calendar_date(cli_meta["publishedDateUtc"], lang)
    exe = cli_meta["assets"]["exe"]
    exe_bytes_fmt = f'{exe["sizeBytes"]:,}'
    exe_size_mb = exe["sizeDisplayMb"]
    pg14_eol_fmt = format_calendar_date(pg_lifecycle["14"]["eol"], lang)

    cmd_groups_html = []
    for grp in c["commandGroups"]:
        cmds = "\n".join(esc(line) for line in grp["commands"])
        part = f'<div class="cli-cmd-group"><h3>{esc(grp["heading"])}</h3>\n      <pre class="cli-usage"><code>{cmds}</code></pre>'
        if grp.get("noteHtml"):
            part += f'\n      <p>{grp["noteHtml"]}</p>'
        part += "</div>"
        cmd_groups_html.append(part)

    examples_html = "\n        ".join(
        f'<div><h4>{esc(ex["title"])}</h4>'
        f'<div class="code-with-copy"><pre><code>{esc(ex["command"])}</code></pre>'
        f'<button class="copy-cmd-btn" type="button" data-copy-text="{esc(ex["command"])}">{esc(u["copyCommand"])}</button></div></div>'
        for ex in c["examples"]
    )
    included_items_html = render_cli_included_items(direct_records, standalone_records, lang, hybrid_names=hybrid_names)
    flow_steps_html = "\n          ".join(
        f'<li><h3>{esc(step["title"])}</h3><p>{step["bodyHtml"]}</p></li>'
        for step in c["flowSteps"]
    )
    verify_blocks_html = "\n      ".join(
        f'<div class="cli-verify-block"><p>{blk["descriptionHtml"]}</p>\n'
        f'      <div class="code-with-copy"><pre class="cli-usage"><code>{esc(blk["command"])}</code></pre>'
        f'<button class="copy-cmd-btn" type="button" data-copy-text="{esc(blk["command"])}">{esc(u["copyCommand"])}</button></div></div>'
        for blk in c["verifyBlocks"]
    )
    release_notes_tpl = cli_cfg["releaseNotesSummary"][lang]
    release_notes_html = format_template(
        release_notes_tpl,
        version=esc(version),
        publishedDate=esc(pub_formatted),
        exeBytesFormatted=esc(exe_bytes_fmt),
        exeSizeMb=esc(exe_size_mb),
    )

    # Landscape filters
    dl_opts = "".join(
        f'<option value="{k}">{esc(u["distributionLabels"][k])}</option>'
        for k in ("implemented", "external-direct", "external-standalone")
    )
    unavail_opts = "".join(
        f'<option value="{k}">{esc(u["distributionLabels"][k])}</option>'
        for k in ("candidate", "license-excluded", "not-planned")
    )
    landscape_filter_groups = (
        f'<optgroup label="{esc(u["landscapeGroupDownloadable"])}">{dl_opts}</optgroup>\n                '
        f'<optgroup label="{esc(u["landscapeGroupUnavailable"])}">{unavail_opts}</optgroup>'
    )
    landscape_source_opts = "\n                ".join(
        f'<option value="{k}">{esc(v)}</option>' for k, v in u["landscapeSourceTypes"].items()
    )
    landscape_status_text = format_template(u["landscapeStatusTemplate"], count=landscape_count)
    landscape_count_text = format_template(u["landscapeCountTemplate"], shown=landscape_count, total=landscape_count)

    og_loc, og_alt = og_locales(lang)
    cli_json_ld = build_cli_json_ld(lang, site_base_url, cli_meta, cli_content)

    return render_template(
        template_text,
        {
            "lang": lang,
            "filtersFilename": filters_filename,
            "effectiveDate": effective_date,
            "metaDescription": esc(format_template(c["metaDescription"], version=version)),
            "pageTitle": esc(format_template(c["pageTitle"], version=version)),
            "siteBaseUrl": esc(site_base_url),
            "ogLocale": og_loc,
            "ogLocaleAlternate": og_alt,
            "ogImageAlt": esc(u["ogImageAlt"]),
            "jsonLdHtml": cli_json_ld,
            "skipLink": esc(c["skipLink"]),
            "navMainAria": esc(u["navMainAria"]),
            "navCatalogTab": esc(u["navCatalogTab"]),
            "navCliTab": esc(u["navCliTab"]),
            "navGuideTab": esc(u["navGuideTab"]),
            "cliVersion": esc(version),
            "navLanguageLabel": esc(u["navLanguageLabel"]),
            "languageNavHtml": lang_nav,
            "themeToggleLabel": esc(u["themeToggleLabel"]),
            "eyebrow": esc(c["eyebrow"]),
            "h1": esc(format_template(c["h1"], version=version)),
            "lead": esc(c["lead"]),
            "heroDescriptionHtml": c["heroDescriptionHtml"],
            "navAriaLabel": esc(c["navAriaLabel"]),
            "navDownload": esc(c["nav"]["download"]),
            "navLandscape": esc(u["jumpLandscape"]),
            "navCommands": esc(c["nav"]["commands"]),
            "navChecksum": esc(c["nav"]["checksum"]),
            "navCatalog": esc(c["nav"]["catalog"]),
            "downloadEyebrow": esc(format_template(c["downloadEyebrow"], releaseBadgeSegment=release_badge_segment, publishedDate=pub_formatted)),
            "downloadHeading": esc(c["downloadHeading"]),
            "exeUrl": esc(exe["downloadUrl"]),
            "downloadExeLabel": esc(format_template(c["downloadExeLabel"], exeSizeMb=exe_size_mb)),
            "releaseUrl": esc(cli_meta["releaseUrl"]),
            "releaseLinkLabel": esc(format_template(c["releaseLinkLabel"], version=version)),
            "checksumsUrl": esc(cli_meta["assets"]["checksums"]["downloadUrl"]),
            "checksumsLinkLabel": esc(c["checksumsLinkLabel"]),
            "exeSizeLabel": esc(format_template(c["exeSizeLabel"], exeBytesFormatted=exe_bytes_fmt)),
            "exeShaLabel": esc(c["exeShaLabel"]),
            "exeSha256": esc(exe["sha256"]),
            "afterDownloadText": esc(c["afterDownloadText"]),
            "copyCommand": esc(u["copyCommand"]),
            "cliLandscapeEyebrow": esc(u["cliLandscapeEyebrow"]),
            "landscapeHeading": esc(u["landscapeHeading"]),
            "landscapeCount": str(landscape_count),
            "landscapeIntro": esc(u["landscapeIntro"]),
            "landscapeDisclaimer": esc(u["landscapeDisclaimer"]),
            "metadataCollectedNoteHtml": (
                f'<p class="metadata-note">{esc(format_template(u["metadataCollectedNote"], date=metadata_collected_date))}</p>'
                if metadata_collected_date
                else ""
            ),
            "landscapeFiltersAria": esc(u["landscapeFiltersAria"]),
            "landscapeSearchLabel": esc(u["landscapeSearchLabel"]),
            "landscapeSearchPlaceholder": esc(u["landscapeSearchPlaceholder"]),
            "landscapeQuickAll": esc(u["landscapeQuickAll"]),
            "landscapeQuickDownloadable": esc(u["landscapeQuickDownloadable"]),
            "landscapeQuickExternal": esc(u["landscapeQuickExternal"]),
            "landscapeQuickUnavailable": esc(u["landscapeQuickUnavailable"]),
            "landscapeFilterLabel": esc(u["landscapeFilterLabel"]),
            "landscapeFilterAll": esc(u["landscapeFilterAll"]),
            "landscapeFilterGroupsHtml": landscape_filter_groups,
            "landscapeSourceFilterLabel": esc(u["landscapeSourceFilterLabel"]),
            "landscapeSourceAll": esc(u["landscapeSourceAll"]),
            "landscapeSourceOptionsHtml": landscape_source_opts,
            "resetFilters": esc(u["resetFilters"]),
            "landscapeStatusText": esc(landscape_status_text),
            "landscapeCountText": esc(landscape_count_text),
            "landscapeEmptyFiltered": esc(u["landscapeEmptyFiltered"]),
            "landscapeGridHtml": landscape_grid_html,
            "commandsHeading": esc(c["commandsHeading"]),
            "commandsIntroHtml": c["commandsIntroHtml"],
            "commandGroupsHtml": "\n        ".join(cmd_groups_html),
            "examplesHeading": esc(c["examplesHeading"]),
            "examplesHtml": examples_html,
            "includedHeading": esc(c["includedHeading"]),
            "includedItemsHtml": included_items_html,
            "includedFooter": esc(c["includedFooter"]),
            "flowEyebrow": esc(c["flowEyebrow"]),
            "flowHeading": esc(c["flowHeading"]),
            "flowStepsHtml": flow_steps_html,
            "checksumHeading": esc(c["checksumHeading"]),
            "checksumText": esc(c["checksumText"]),
            "verifyHeading": esc(c["verifyHeading"]),
            "verifyBlocksHtml": verify_blocks_html,
            "cautionHeading": esc(c["cautionHeading"]),
            "cautionBody": esc(format_template(c["cautionBody"], pg14EolDate=pg14_eol_fmt)),
            "releaseNotesHeading": esc(c["releaseNotesHeading"]),
            "releaseNotesTitle": esc(format_template(c["releaseNotesTitle"], version=version)),
            "releaseNotesBodyHtml": release_notes_html,
            "backToCatalog": esc(c["backToCatalog"]),
            "footerGithub": esc(u["footerGithub"]),
            "footerBuild": esc(u["footerBuild"]),
            "footerCatalog": esc(u["footerCatalog"]),
            "footerGuide": esc(u["footerGuide"]),
            "detailDialogDefaultTitle": esc(u["detailDialogDefaultTitle"]),
            "prevExtension": esc(u["prevExtension"]),
            "nextExtension": esc(u["nextExtension"]),
            "closeDialogAria": esc(u["closeDialogAria"]),
        },
    )


def build_site(
    inputs_path: Path,
    output_dir: Path,
    *,
    effective_date: str | None = None,
    cli_metadata_path: Path | None = None,
    fetch_live: bool = False,
) -> dict:
    repo_root = resolve_repo_root(inputs_path)
    inputs_raw = inputs_path.read_bytes()
    inputs_sha = sha256_hex(inputs_raw)
    inputs_cfg = json.loads(inputs_raw.decode("utf-8"))
    if inputs_cfg.get("schemaVersion") != 1:
        raise ValueError("Unsupported inputs.json schemaVersion")

    eff_date = effective_date or inputs_cfg.get("effectiveDate") or dt.datetime.now(dt.timezone.utc).date().isoformat()
    if not is_valid_calendar_date(eff_date):
        raise ValueError(f"Invalid effectiveDate: {eff_date}")

    site_base_url = inputs_cfg["siteBaseUrl"]
    if not safe_https_url(site_base_url):
        raise ValueError(f"Unsafe siteBaseUrl: {site_base_url}")
    if not site_base_url.endswith("/"):
        site_base_url += "/"

    pg_lifecycle, pg_snap_sha = load_postgresql_lifecycle(repo_root, inputs_cfg["postgresqlLifecycle"], fetch_live)
    cli_cfg = read_json(repo_root / inputs_cfg["cliReleasePath"])
    cli_meta = load_cli_release_metadata(repo_root, cli_cfg, fetch_live)
    catalog_metadata, catalog_metadata_sha = load_catalog_metadata(repo_root, inputs_cfg)
    metadata_collected_at = catalog_metadata.get("collectedAtUtc")
    metadata_collected_date = (
        metadata_collected_at[:10]
        if isinstance(metadata_collected_at, str) and len(metadata_collected_at) >= 10
        else None
    )

    dist_records = load_distributed_records(repo_root, inputs_cfg["catalogPaths"])
    dist_names = {r["name"] for r in dist_records}
    tags_cfg, tags_sha = load_extension_tags(repo_root, inputs_cfg, distributed_names=dist_names)
    landscape_registry = load_landscape_registry(repo_root, inputs_cfg["catalogPaths"])
    direct_records = read_json(repo_root / inputs_cfg["catalogPaths"]["externalDirectGet"])["records"]
    standalone_records = read_json(repo_root / inputs_cfg["catalogPaths"]["externalStandaloneGet"])["records"]

    external_direct_majors_by_ext: dict[str, list[int]] = {}
    for row in direct_records:
        ext_name = row.get("extension")
        pg_major = row.get("pgMajor")
        if isinstance(ext_name, str) and isinstance(pg_major, str) and pg_major.isdigit():
            external_direct_majors_by_ext.setdefault(ext_name, []).append(int(pg_major))
    for ext_name in external_direct_majors_by_ext:
        external_direct_majors_by_ext[ext_name] = sorted(set(external_direct_majors_by_ext[ext_name]))

    decisions_cfg = read_json(repo_root / inputs_cfg["landscapeDecisionsPath"])
    cli_content = read_json(repo_root / inputs_cfg["cliContentPath"])
    guide_content_rel = inputs_cfg.get("guideContentPath")
    guide_content = (
        read_json(repo_root / guide_content_rel)
        if guide_content_rel and (repo_root / guide_content_rel).is_file()
        else None
    )
    not_included_cfg = validate_not_included_config(read_json(repo_root / inputs_cfg["notIncludedPath"]))

    i18n_dir = repo_root / inputs_cfg["translationsDir"]
    ui = read_json(i18n_dir / "ui.json")
    descriptions_i18n = read_json(i18n_dir / "descriptions.json")
    scenarios_i18n = read_json(i18n_dir / "scenarios.json")
    landscape_i18n = read_json(i18n_dir / "landscape.json")

    browse_records = build_landscape_browse_records(
        landscape_registry, direct_records, standalone_records, decisions_cfg
    )

    available_majors = sorted({
        int(m)
        for rec in dist_records
        for m, info in rec["postgresql"].items()
        if info.get("available") is True
    })

    # Precompute tag counts and latest major per distributed extension
    tag_counts: dict[str, int] = {t["id"]: 0 for t in tags_cfg.get("tags", [])}
    dist_latest_major: dict[str, int] = {}
    for rec in dist_records:
        majors = sorted(int(m) for m, info in rec["postgresql"].items() if info.get("available") is True)
        if majors:
            dist_latest_major[rec["name"]] = majors[-1]
        for tid in tags_cfg.get("extensions", {}).get(rec["name"], []):
            if tid in tag_counts:
                tag_counts[tid] += 1

    # Render extension and landscape cards for both languages and construct filter index
    rendered_ext_cards: dict[str, list[str]] = {"en": [], "ja": []}
    ext_filter_entries: list[dict] = []
    for rec in dist_records:
        name = rec["name"]
        majors = sorted(int(m) for m, info in rec["postgresql"].items() if info.get("available") is True)
        en_html, en_search = render_distribution_card(
            rec,
            "en",
            ui,
            descriptions_i18n,
            scenarios_i18n,
            pg_lifecycle,
            eff_date,
            catalog_metadata=catalog_metadata,
            external_direct_majors_by_ext=external_direct_majors_by_ext,
            tags_cfg=tags_cfg,
        )
        ja_html, ja_search = render_distribution_card(
            rec,
            "ja",
            ui,
            descriptions_i18n,
            scenarios_i18n,
            pg_lifecycle,
            eff_date,
            catalog_metadata=catalog_metadata,
            external_direct_majors_by_ext=external_direct_majors_by_ext,
            tags_cfg=tags_cfg,
        )
        rendered_ext_cards["en"].append(en_html)
        rendered_ext_cards["ja"].append(ja_html)

        upstream_meta = (catalog_metadata or {}).get("upstreamRepositories", {}).get(rec["upstream"]["repository"]) or {}
        size_entry = (catalog_metadata or {}).get("selfBuiltAssetSizes", {}).get(name)
        asset_sizes_map: dict[str, int] = (
            size_entry.get("assets", {})
            if isinstance(size_entry, dict) and size_entry.get("releaseTag") == rec["latest"]["releaseTag"]
            else {}
        )
        downloads_by_major: dict[str, dict] = {}
        size_vals: list[int] = []
        for m in majors:
            info = rec["postgresql"][str(m)]
            url = safe_https_url(info.get("downloadUrl"))
            sz = asset_sizes_map.get(info["asset"])
            if isinstance(sz, int) and sz > 0:
                size_vals.append(sz)
            if url:
                downloads_by_major[str(m)] = {
                    "url": url,
                    "asset": info["asset"],
                    "size": format_byte_size(sz),
                }
        pub_raw = rec["latest"].get("publishedAt")
        pub_date = pub_raw[:10] if isinstance(pub_raw, str) and len(pub_raw) >= 10 else None
        ext_filter_entries.append({
            "name": name,
            "displayName": rec["displayName"],
            "availableMajors": majors,
            "tags": list(tags_cfg.get("extensions", {}).get(name, [])),
            "license": rec["license"],
            "preload": rec["runtime"]["requirements"].get("preload", "unknown"),
            "archived": bool(upstream_meta.get("archived") is True),
            "upstreamReleaseDate": upstream_meta.get("latestReleaseDate"),
            "upstreamCommitDate": upstream_meta.get("lastCommitDate"),
            "publishedDate": pub_date,
            "minSizeBytes": min(size_vals) if size_vals else None,
            "maxSizeBytes": max(size_vals) if size_vals else None,
            "hasExternalOfficial": bool(external_direct_majors_by_ext.get(name)),
            "downloadsByMajor": downloads_by_major,
            "searchText": {"en": en_search, "ja": ja_search},
        })

    rendered_land_cards: dict[str, list[str]] = {"en": [], "ja": []}
    land_filter_entries: list[dict] = []
    for rec in browse_records:
        en_html, en_search = render_landscape_card(
            rec,
            "en",
            ui,
            descriptions_i18n,
            landscape_i18n,
            decisions_cfg,
            catalog_metadata=catalog_metadata,
            dist_latest_major=dist_latest_major,
        )
        ja_html, ja_search = render_landscape_card(
            rec,
            "ja",
            ui,
            descriptions_i18n,
            landscape_i18n,
            decisions_cfg,
            catalog_metadata=catalog_metadata,
            dist_latest_major=dist_latest_major,
        )
        rendered_land_cards["en"].append(en_html)
        rendered_land_cards["ja"].append(ja_html)
        source_types = sorted({s["type"] for s in rec.get("windowsBinarySources", []) if s.get("type")})
        dn_loc = rec.get("displayNameLocalized")
        dn_en = dn_loc["en"] if isinstance(dn_loc, dict) else rec["displayName"]
        dn_ja = dn_loc["ja"] if isinstance(dn_loc, dict) else rec["displayName"]
        land_filter_entries.append({
            "name": rec["name"],
            "displayName": {"en": dn_en, "ja": dn_ja},
            "distributions": rec.get("distributions", []),
            "sourceTypes": source_types,
            "searchText": {"en": en_search, "ja": ja_search},
        })

    catalog_commit = git_head_commit(repo_root)
    filters_payload = {
        "schemaVersion": 1,
        "generatedUtcDate": eff_date,
        "catalogCommit": catalog_commit,
        "availableMajors": available_majors,
        "postgresqlLifecycle": {m: entry["eol"] for m, entry in sorted(pg_lifecycle.items(), key=lambda kv: int(kv[0]))},
        "tags": [
            {"id": t["id"], "label": t["label"], "count": tag_counts.get(t["id"], 0)}
            for t in tags_cfg.get("tags", [])
        ],
        "extensions": ext_filter_entries,
        "landscape": land_filter_entries,
    }
    filters_bytes = (json.dumps(filters_payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
    filters_hash = sha256_hex(filters_bytes)[:12]
    filters_filename = f"filters.{filters_hash}.json"

    tpl_dir = repo_root / inputs_cfg["templatesDir"]
    assets_dir = repo_root / inputs_cfg["assetsDir"]
    redirect_tpl = (tpl_dir / "redirect.html").read_text(encoding="utf-8")
    home_tpl = (tpl_dir / "home.html").read_text(encoding="utf-8")
    cli_tpl = (tpl_dir / "cli.html").read_text(encoding="utf-8")
    extension_tpl = (tpl_dir / "extension.html").read_text(encoding="utf-8")
    package_tpl = (tpl_dir / "package.html").read_text(encoding="utf-8")
    hub_tpl = (tpl_dir / "hub.html").read_text(encoding="utf-8")
    guide_tpl = (tpl_dir / "guide.html").read_text(encoding="utf-8") if guide_content else None

    external_package_records = [rec for rec in browse_records if is_external_cli_only(rec)]
    active_tags = [t for t in tags_cfg.get("tags", []) if tag_counts.get(t["id"], 0) > 0]
    active_tag_ids = [t["id"] for t in active_tags]

    # Stage everything in a temporary directory first so failures leave existing output untouched
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".build-pages-", dir=str(output_dir.parent)))
    try:
        written_files: dict[str, dict] = {}

        def record_file(rel_path: str, raw: bytes) -> None:
            dest = stage / rel_path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
            written_files[rel_path] = {"bytes": len(raw), "sha256": sha256_hex(raw)}

        record_file(filters_filename, filters_bytes)
        record_file("styles.css", (assets_dir / "styles.css").read_bytes())
        record_file("site.js", (assets_dir / "site.js").read_bytes())
        record_file("favicon.svg", (assets_dir / "favicon.svg").read_bytes())
        record_file("og-card.png", (assets_dir / "og-card.png").read_bytes())
        record_file("index.html", render_template(redirect_tpl, {"siteBaseUrl": esc(site_base_url)}).encode("utf-8"))

        for lang in ("en", "ja"):
            not_included_html = render_not_included_section(
                not_included_cfg, lang, ui, distributed_names=dist_names
            )
            hub_dir_html = render_hub_directory_section(
                lang=lang,
                ui=ui,
                available_majors=available_majors,
                dist_records=dist_records,
                tags_cfg=tags_cfg,
                tag_counts=tag_counts,
                external_records=external_package_records,
            )
            home_html = render_home_page(
                lang=lang,
                template_text=home_tpl,
                site_base_url=site_base_url,
                filters_filename=filters_filename,
                effective_date=eff_date,
                available_majors=available_majors,
                pg_lifecycle=pg_lifecycle,
                ui=ui,
                cli_meta=cli_meta,
                cli_content=cli_content,
                extensions_html="\n        ".join(rendered_ext_cards[lang]),
                ext_count=len(dist_records),
                not_included_section_html=not_included_html,
                hub_directory_section_html=hub_dir_html,
                dist_records=dist_records,
                tags_cfg=tags_cfg,
                tag_counts=tag_counts,
                metadata_collected_date=metadata_collected_date,
            )
            record_file(f"{lang}/index.html", home_html.encode("utf-8"))

            cli_html = render_cli_page(
                lang=lang,
                template_text=cli_tpl,
                site_base_url=site_base_url,
                filters_filename=filters_filename,
                effective_date=eff_date,
                ui=ui,
                cli_cfg=cli_cfg,
                cli_meta=cli_meta,
                cli_content=cli_content,
                pg_lifecycle=pg_lifecycle,
                direct_records=direct_records,
                standalone_records=standalone_records,
                landscape_grid_html="\n        ".join(rendered_land_cards[lang]),
                landscape_count=len(browse_records),
                hybrid_names=dist_names,
                metadata_collected_date=metadata_collected_date,
            )
            record_file(f"{lang}/cli.html", cli_html.encode("utf-8"))

            if guide_content and guide_tpl:
                guide_html = render_guide_page(
                    lang=lang,
                    template_text=guide_tpl,
                    site_base_url=site_base_url,
                    effective_date=eff_date,
                    ui=ui,
                    cli_meta=cli_meta,
                    guide_content=guide_content,
                    dist_records=dist_records,
                )
                record_file(f"{lang}/guide.html", guide_html.encode("utf-8"))

            for rec in dist_records:
                ext_page_html = render_extension_page(
                    record=rec,
                    lang=lang,
                    template_text=extension_tpl,
                    site_base_url=site_base_url,
                    effective_date=eff_date,
                    ui=ui,
                    cli_meta=cli_meta,
                    cli_content=cli_content,
                    descriptions_i18n=descriptions_i18n,
                    scenarios_i18n=scenarios_i18n,
                    pg_lifecycle=pg_lifecycle,
                    dist_records=dist_records,
                    catalog_metadata=catalog_metadata,
                    external_direct_majors_by_ext=external_direct_majors_by_ext,
                    direct_records=direct_records,
                    tags_cfg=tags_cfg,
                )
                record_file(f"{lang}/extensions/{rec['name']}/index.html", ext_page_html.encode("utf-8"))

            for rec in external_package_records:
                pkg_page_html = render_external_package_page(
                    record=rec,
                    lang=lang,
                    template_text=package_tpl,
                    site_base_url=site_base_url,
                    effective_date=eff_date,
                    ui=ui,
                    cli_meta=cli_meta,
                    cli_content=cli_content,
                    descriptions_i18n=descriptions_i18n,
                    decisions_cfg=decisions_cfg,
                    pg_lifecycle=pg_lifecycle,
                    external_records=external_package_records,
                    available_majors=available_majors,
                    catalog_metadata=catalog_metadata,
                )
                record_file(f"{lang}/packages/{rec['name']}/index.html", pkg_page_html.encode("utf-8"))

            for major in sorted(available_majors, reverse=True):
                pg_hub_html = render_pg_hub_page(
                    major=major,
                    lang=lang,
                    template_text=hub_tpl,
                    site_base_url=site_base_url,
                    effective_date=eff_date,
                    available_majors=available_majors,
                    pg_lifecycle=pg_lifecycle,
                    ui=ui,
                    cli_meta=cli_meta,
                    dist_records=dist_records,
                    external_records=external_package_records,
                    descriptions_i18n=descriptions_i18n,
                    tags_cfg=tags_cfg,
                    catalog_metadata=catalog_metadata,
                )
                record_file(f"{lang}/pg/{major}/index.html", pg_hub_html.encode("utf-8"))

            for tag_def in active_tags:
                tag_hub_html = render_tag_hub_page(
                    tag_def=tag_def,
                    lang=lang,
                    template_text=hub_tpl,
                    site_base_url=site_base_url,
                    effective_date=eff_date,
                    ui=ui,
                    cli_meta=cli_meta,
                    dist_records=dist_records,
                    descriptions_i18n=descriptions_i18n,
                    tags_cfg=tags_cfg,
                    tag_counts=tag_counts,
                )
                record_file(f"{lang}/tags/{tag_def['id']}/index.html", tag_hub_html.encode("utf-8"))

        record_file(
            "sitemap.xml",
            render_sitemap_xml(
                site_base_url,
                dist_records,
                external_package_records=external_package_records,
                available_majors=available_majors,
                active_tag_ids=active_tag_ids,
                has_guide=bool(guide_content and guide_tpl),
            ),
        )
        record_file("robots.txt", render_robots_txt(site_base_url))

        cli_meta_bytes = (json.dumps(cli_meta, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        record_file("cli-release-metadata.json", cli_meta_bytes)

        manifest = {
            "schemaVersion": 1,
            "catalogCommit": catalog_commit,
            "inputsSha256": inputs_sha,
            "effectiveDateUtc": eff_date,
            "postgresqlLifecyclePin": {
                **inputs_cfg["postgresqlLifecycle"],
                "verifiedSnapshotSha256": pg_snap_sha,
            },
            "cliRelease": {
                "tag": cli_meta["tag"],
                "releaseId": cli_meta["releaseId"],
                "tagCommit": cli_meta["tagCommit"],
                "exeSha256": cli_meta["assets"]["exe"]["sha256"],
                "exeSizeBytes": cli_meta["assets"]["exe"]["sizeBytes"],
            },
            **(
                {
                    "catalogMetadata": {
                        "path": inputs_cfg["catalogMetadataPath"],
                        "sha256": catalog_metadata_sha,
                        "collectedAtUtc": metadata_collected_at,
                        "upstreamRepositoryCount": len(catalog_metadata.get("upstreamRepositories", {})),
                        "selfBuiltExtensionCount": len(catalog_metadata.get("selfBuiltAssetSizes", {})),
                    }
                }
                if inputs_cfg.get("catalogMetadataPath")
                else {}
            ),
            **(
                {
                    "extensionTags": {
                        "path": inputs_cfg["extensionTagsPath"],
                        "sha256": tags_sha,
                        "tagCount": len(tags_cfg.get("tags", [])),
                        "taggedExtensionCount": len(tags_cfg.get("extensions", {})),
                    }
                }
                if inputs_cfg.get("extensionTagsPath")
                else {}
            ),
            "counts": {
                "distributedExtensions": len(dist_records),
                "extensionPages": len(dist_records) * 2,
                "externalPackagePages": len(external_package_records) * 2,
                "pgHubPages": len(available_majors) * 2,
                "tagHubPages": len(active_tags) * 2,
                "guidePages": 2 if (guide_content and guide_tpl) else 0,
                "landscapeRegistry": len(landscape_registry),
                "landscapeDisplayed": len(browse_records),
                "externalDirectRecords": len(direct_records),
                "externalStandaloneRecords": len(standalone_records),
                "notIncludedCliUnsupported": len(
                    next(t["items"] for t in not_included_cfg["tiers"] if t["id"] == "cli-unsupported")
                ),
                "notIncludedOfficialNotAdopted": len(
                    next(t["items"] for t in not_included_cfg["tiers"] if t["id"] == "official-not-adopted-self-built")
                ),
            },
            "filtersFile": filters_filename,
            "files": dict(sorted(written_files.items())),
        }
        write_json(stage / "manifest.json", manifest)

        if output_dir.exists():
            shutil.rmtree(output_dir)
        shutil.move(str(stage), str(output_dir))
    except Exception:
        shutil.rmtree(stage, ignore_errors=True)
        raise

    if cli_metadata_path is not None:
        write_json(cli_metadata_path, cli_meta)

    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Build static bilingual pgextwin Pages from Catalog inputs.")
    parser.add_argument("--inputs", required=True, type=Path, help="Path to site/inputs.json")
    parser.add_argument("--output", required=True, type=Path, help="Output directory for generated site")
    parser.add_argument("--date", default=None, help="Override effective UTC calendar date (YYYY-MM-DD)")
    parser.add_argument("--cli-metadata", default=None, type=Path, help="Optional extra path to write cli-release-metadata.json")
    parser.add_argument("--fetch-live", action="store_true", help="Fetch pinned GitHub API / raw inputs live instead of bundled snapshots")
    args = parser.parse_args()

    manifest = build_site(
        args.inputs,
        args.output,
        effective_date=args.date,
        cli_metadata_path=args.cli_metadata,
        fetch_live=args.fetch_live,
    )
    print(json.dumps({
        "status": "OK",
        "output": str(args.output),
        "catalogCommit": manifest["catalogCommit"],
        "effectiveDateUtc": manifest["effectiveDateUtc"],
        "filtersFile": manifest["filtersFile"],
        "counts": manifest["counts"],
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
