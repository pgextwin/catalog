#!/usr/bin/env python3
"""Exact approved Catalog -> unified signed public feed (v4) builder.

The publication workflow runs this projection on the exact protected-main
commit from a completed-success Validate workflow. The unified v4 wire format
covers central, legacy, external, and standalone packages with partial-cohort
support, ZIP profile metadata, and explicit upstream verification metadata.
Consumed by pgextwin CLI v0.8.0+.
"""
import argparse
import base64
import hashlib
import json
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path

EXTENSION = re.compile(r"[a-z][a-z0-9_]*\Z")
SHA40 = re.compile(r"[0-9a-f]{40}\Z")
UTC_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
LIMIT = 2_000_000
if __package__:
    from . import identity_records, package_ledger as ledger
    from .release_inventory import ASSET, license_for, match_zip, release_assets, version_for
else:
    import identity_records
    import package_ledger as ledger
    from release_inventory import ASSET, license_for, match_zip, release_assets, version_for


SCHEMA = "pgextwin-signed-catalog-feed/v4"
OPTIONAL_MAJOR = "optionalPostgresqlMajor"
ORIGINS = ("central", "legacy", "external", "standalone")
ZIP_PROFILES = ("standard", "large-bundle")
UPSTREAM_VERIFICATION_STRENGTHS = (
    "sigstore-attested",
    "detached-signature",
    "checksum-verified",
    "https-pin-only",
)
UPSTREAM_VERIFICATION_METHODS = (
    "pgextwin-central-ci",
    "pgextwin-legacy-ci",
    "upstream-sigstore",
    "upstream-pgp",
    "upstream-sha256",
    "intake-byte-hash-pin",
)
CENTRAL_UPSTREAM_VERIFICATION = {
    "strength": "sigstore-attested",
    "method": "pgextwin-central-ci",
}
LEGACY_UPSTREAM_VERIFICATION = {
    "strength": "checksum-verified",
    "method": "pgextwin-legacy-ci",
}
DEFAULT_EXTERNAL_UPSTREAM_VERIFICATION = {
    "strength": "https-pin-only",
    "method": "intake-byte-hash-pin",
}
# Membership is the exact protected Catalog index used by authenticated,
# successful main CI and the pinned signer. Retirement may shrink that index;
# nonempty/resource/identifier checks do not prescribe historical membership.
MAX_FLEET = 128
MAX_MAJOR = 32


strict_object = ledger.strict_object


def validate_https_url(url, *, label="url", expected_asset=None):
    if not isinstance(url, str) or not url or len(url) > 1024:
        raise ValueError(f"{label}: invalid HTTPS URL")
    if any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise ValueError(f"{label}: URL contains whitespace or control characters")
    parsed = urllib.parse.urlsplit(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise ValueError(f"{label}: URL must be a clean https:// URL without userinfo or fragment")
    segments = [seg for seg in parsed.path.split("/") if seg]
    if not segments or any(seg in (".", "..") for seg in segments):
        raise ValueError(f"{label}: URL path must not be empty or contain traversal segments")
    if expected_asset is not None and urllib.parse.unquote(segments[-1]) != expected_asset:
        raise ValueError(f"{label}: URL filename does not match asset {expected_asset!r}")
    return url


def normalize_upstream_verification(raw, *, default):
    if raw is None:
        return dict(default)
    if type(raw) is not dict:
        raise ValueError("upstreamVerification must be an object")
    allowed = {"strength", "method", "verifiedAt", "notes"}
    if not {"strength", "method"}.issubset(raw) or not set(raw).issubset(allowed):
        raise ValueError("upstreamVerification has missing or unsupported fields")
    strength = raw["strength"]
    method = raw["method"]
    if strength not in UPSTREAM_VERIFICATION_STRENGTHS:
        raise ValueError(f"Unsupported upstreamVerification.strength: {strength!r}")
    if method not in UPSTREAM_VERIFICATION_METHODS:
        raise ValueError(f"Unsupported upstreamVerification.method: {method!r}")
    result = {"strength": strength, "method": method}
    if "verifiedAt" in raw:
        verified_at = raw["verifiedAt"]
        if not isinstance(verified_at, str) or not UTC_TIMESTAMP.fullmatch(verified_at):
            raise ValueError("upstreamVerification.verifiedAt must be an ISO-8601 UTC timestamp")
        result["verifiedAt"] = verified_at
    if "notes" in raw:
        notes = raw["notes"]
        if not isinstance(notes, str) or not notes.strip() or len(notes) > 300:
            raise ValueError("upstreamVerification.notes must be a non-empty string (<= 300 chars)")
        result["notes"] = notes
    return result


def normalize_zip_profile(raw, *, asset):
    is_zip = asset.lower().endswith(".zip")
    if raw is None:
        return "standard" if is_zip else None
    if raw not in ZIP_PROFILES:
        raise ValueError(f"Unsupported zipProfile: {raw!r}")
    return raw


def normalize_external_license(name, evidence_rows, *, label="license"):
    if not isinstance(name, str) or not name.strip() or len(name) > 200:
        raise ValueError(f"{label}: missing or invalid license name")
    if not isinstance(evidence_rows, list) or not evidence_rows or len(evidence_rows) > 32:
        raise ValueError(f"{label}: licenseEvidence must be a non-empty list")
    evidence = []
    evidence_urls = []
    seen_urls = set()
    for index, row in enumerate(evidence_rows):
        if type(row) is not dict or set(row) != {"url", "file", "sha256"}:
            raise ValueError(f"{label}.licenseEvidence[{index}]: must have url, file, and sha256")
        url = validate_https_url(row["url"], label=f"{label}.licenseEvidence[{index}].url")
        file_name = row["file"]
        digest = row["sha256"]
        if not isinstance(file_name, str) or not file_name.strip() or len(file_name) > 260:
            raise ValueError(f"{label}.licenseEvidence[{index}].file: invalid filename")
        if not isinstance(digest, str) or not ledger.SHA64.fullmatch(digest):
            raise ValueError(f"{label}.licenseEvidence[{index}].sha256: must be 64 lowercase hex")
        evidence.append({"url": url, "file": file_name, "sha256": digest})
        if url not in seen_urls:
            seen_urls.add(url)
            evidence_urls.append(url)
    return {
        "name": name,
        "evidenceUrls": evidence_urls,
        "evidence": evidence,
    }


def build_external_entries(records, commit, allowed_window, *, origin, first_major=15):
    """Build unified v4 entries from validated external or standalone records."""
    if origin not in ("external", "standalone"):
        raise ValueError(f"Unsupported external origin: {origin!r}")
    if not isinstance(records, list):
        raise ValueError(f"{origin}: records must be a list")

    grouped = {}
    seen_urls = set()
    seen_keys = set()
    for index, row in enumerate(records):
        if type(row) is not dict:
            raise ValueError(f"{origin}[{index}]: record must be an object")
        name_field = "item" if origin == "standalone" else "extension"
        name = row.get(name_field) or row.get("extension")
        if not isinstance(name, str) or len(name) > 64 or not EXTENSION.fullmatch(name):
            raise ValueError(f"{origin}[{index}]: invalid identifier {name!r}")

        major = row.get("pgMajor")
        if origin == "standalone":
            if major is not None:
                raise ValueError(f"{name}: standalone record must have pgMajor=null")
        else:
            if not isinstance(major, str) or not ledger.MAJOR.fullmatch(major):
                raise ValueError(f"{name}: invalid external pgMajor {major!r}")
            if major not in allowed_window:
                if 14 <= int(major) < first_major:
                    continue
                raise ValueError(f"{name}: unexpected external pgMajor {major!r}")

        version = row.get("upstreamVersion")
        if not isinstance(version, str) or not version.strip() or len(version) > 128:
            raise ValueError(f"{name}: invalid upstreamVersion")
        asset = row.get("assetName")
        if not isinstance(asset, str) or not ASSET.fullmatch(asset):
            raise ValueError(f"{name}: invalid assetName {asset!r}")
        url = validate_https_url(
            row.get("originalProviderUrl"),
            label=f"{name}.originalProviderUrl",
            expected_asset=asset,
        )
        if url in seen_urls:
            raise ValueError(f"{name}: duplicate originalProviderUrl {url}")
        seen_urls.add(url)

        digest = row.get("originalSha256")
        if not isinstance(digest, str) or not ledger.SHA64.fullmatch(digest):
            raise ValueError(f"{name}: invalid originalSha256")
        size = row.get("originalBytes")
        if type(size) is not int or size <= 0 or size > 2_147_483_648:
            raise ValueError(f"{name}: invalid originalBytes")

        pkg_key = (name, major, version, asset)
        if pkg_key in seen_keys:
            raise ValueError(f"{name}: duplicate external package {pkg_key}")
        seen_keys.add(pkg_key)

        zip_profile = normalize_zip_profile(row.get("zipProfile"), asset=asset)
        upstream_verification = normalize_upstream_verification(
            row.get("upstreamVerification"),
            default=DEFAULT_EXTERNAL_UPSTREAM_VERIFICATION,
        )
        license_obj = normalize_external_license(
            row.get("license"),
            row.get("licenseEvidence"),
            label=name,
        )

        pkg = {
            "origin": origin,
            "pgMajor": major,
            "version": version,
            "asset": asset,
            "downloadUrl": url,
            "sha256": digest,
            "bytes": size,
            "license": license_obj,
            "upstreamVerification": upstream_verification,
            "isLatest": bool(row.get("latest") is True),
        }
        if zip_profile is not None:
            pkg["zipProfile"] = zip_profile
        if "assetId" in row and row["assetId"] is not None:
            asset_id = row["assetId"]
            if type(asset_id) is not int or asset_id < 0:
                raise ValueError(f"{name}: invalid assetId")
            if asset_id > 0:
                pkg["assetId"] = asset_id
        aliases = []
        for alias_field, alias_ext in (("pgroutingVersion", "pgrouting"), ("pgSphereVersion", "pg_sphere")):
            if alias_field in row and row[alias_field] is not None:
                alias_ver = row[alias_field]
                if not isinstance(alias_ver, str) or not alias_ver.strip() or len(alias_ver) > 128:
                    raise ValueError(f"{name}: invalid {alias_field}")
                aliases.append({"extension": alias_ext, "version": alias_ver})
        if aliases:
            pkg["aliases"] = aliases

        if row.get("provider") == "osgeo" and row.get("latest") is True:
            release_tag = "osgeo-current"
        else:
            release_tag = row.get("releaseTag") or f"{origin}-{version}"
        if not isinstance(release_tag, str) or not release_tag.strip() or len(release_tag) > 225:
            raise ValueError(f"{name}: invalid releaseTag")

        entry = grouped.setdefault(
            name,
            {
                "extension": name,
                "origin": origin,
                "category": row.get("category") if origin == "standalone" else None,
                "repositoryId": row.get("repositoryId") if isinstance(row.get("repositoryId"), int) and row.get("repositoryId") > 0 else None,
                "latestReleaseTag": None,
                "releases": {},
            },
        )
        if row.get("latest") is True or entry["latestReleaseTag"] is None:
            entry["latestReleaseTag"] = release_tag

        rel = entry["releases"].setdefault(
            release_tag,
            {
                "origin": origin,
                "releaseTag": release_tag,
                "admission": {"catalogCommit": commit},
                "packages": [],
            },
        )
        if "sourceRepo" in row and row["sourceRepo"]:
            rel["repository"] = row["sourceRepo"]
        if "repositoryId" in row and row["repositoryId"] is not None:
            if type(row["repositoryId"]) is not int or row["repositoryId"] < 0:
                raise ValueError(f"{name}: invalid repositoryId")
            if row["repositoryId"] > 0:
                rel["repositoryId"] = row["repositoryId"]
        if "releaseId" in row and row["releaseId"] is not None:
            if type(row["releaseId"]) is not int or row["releaseId"] < 0:
                raise ValueError(f"{name}: invalid releaseId")
            if row["releaseId"] > 0:
                rel["releaseId"] = row["releaseId"]
        rel["packages"].append(pkg)

    result = []
    for name in sorted(grouped):
        raw_entry = grouped[name]
        releases = []
        for tag in sorted(raw_entry["releases"]):
            rel = raw_entry["releases"][tag]
            rel["packages"].sort(
                key=lambda p: (
                    int(p["pgMajor"]) if p["pgMajor"] is not None else -1,
                    p["asset"],
                )
            )
            releases.append(rel)
        out = {
            "extension": name,
            "origin": raw_entry["origin"],
            "latestReleaseTag": raw_entry["latestReleaseTag"],
            "releases": releases,
        }
        if raw_entry["category"]:
            out["category"] = raw_entry["category"]
        if raw_entry["repositoryId"] is not None:
            out["repositoryId"] = raw_entry["repositoryId"]
        result.append(out)
    return result


def merge_external_entries(extensions, external_entries):
    """Merge external/standalone entries into extensions, supporting hybrid per-major entries."""
    by_name = {entry["extension"]: entry for entry in extensions}
    for ext in external_entries:
        name = ext["extension"]
        if name not in by_name:
            by_name[name] = ext
            continue
        existing = by_name[name]
        existing_tags = {rel["releaseTag"] for rel in existing["releases"]}
        existing_keys = {
            (p["pgMajor"], p["version"], p["asset"])
            for rel in existing["releases"]
            for p in rel["packages"]
        }
        for rel in ext["releases"]:
            if rel["releaseTag"] in existing_tags:
                raise ValueError(f"{name}: duplicate releaseTag {rel['releaseTag']!r} in hybrid merge")
            for pkg in rel["packages"]:
                key = (pkg["pgMajor"], pkg["version"], pkg["asset"])
                if key in existing_keys:
                    raise ValueError(f"{name}: duplicate (pgMajor, version, asset) {key!r} in hybrid merge")
                existing_keys.add(key)
            existing_tags.add(rel["releaseTag"])
            existing["releases"].append(rel)
        existing["releases"].sort(key=lambda r: r["releaseTag"])
    return [by_name[name] for name in sorted(by_name)]


def source_bytes(root, relative):
    full = root / relative
    if full.is_symlink() or not full.is_file() or full.stat().st_size > LIMIT:
        raise ValueError("Missing, linked, or oversized source: " + relative)
    data = full.read_bytes()
    strict_object(data.decode("utf-8"))
    return data


def get_repo_json(repo, route, token=None):
    if not re.fullmatch(r"pgextwin/[a-z][a-z0-9_]*", repo):
        raise ValueError("Unexpected repository")
    if route and not re.fullmatch(
        r"/releases/tags/(?:[A-Za-z0-9][A-Za-z0-9._-]*|[a-z][a-z0-9_]*%2F[A-Za-z0-9][A-Za-z0-9._-]*)",
        route,
    ):
        raise ValueError("Unexpected Release route")
    return get_api_json("https://api.github.com/repos/" + repo + route, token)


def get_api_json(url, token):
    request = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": "pgextwin-trusted-feed-generator/1",
        **({"Authorization": "Bearer " + token} if token else {}),
    })
    with urllib.request.urlopen(request, timeout=20) as response:
        if response.url != url or response.status != 200:
            raise ValueError("Unexpected Github API redirect/status")
        data = response.read(LIMIT + 1)
    if not data or len(data) > LIMIT:
        raise ValueError("Invalid GitHub metadata size")
    return strict_object(data.decode("utf-8"))


def get_catalog_record(commit, name, token, protected_commits):
    if not SHA40.fullmatch(commit) or not EXTENSION.fullmatch(name):
        raise ValueError("Invalid historical Catalog lookup")
    if commit not in protected_commits():
        raise ValueError("Historical Catalog admission is outside protected main")
    path = f"extensions/{name}.json"
    file = get_api_json(f"https://api.github.com/repos/pgextwin/catalog/contents/{path}?ref={commit}", token)
    if file.get("type") != "file" or file.get("path") != path or file.get("encoding") != "base64":
        raise ValueError("Invalid historical Catalog contents response")
    content = base64.b64decode("".join(file["content"].splitlines()), validate=True)
    return strict_object(content.decode("utf-8"))


def verify_history_admission(name, snapshot, load_admission):
    tag = snapshot["releaseTag"]
    commit = snapshot["admission"]["catalogCommit"]
    if (not isinstance(commit, str) or not SHA40.fullmatch(commit) or
        not isinstance(tag, str) or not ASSET.fullmatch(tag)):
        raise ValueError(f"{name}: invalid Catalog Release admission")
    if load_admission is None:
        raise ValueError(f"{name}: historical Catalog admission loader required")
    try:
        record = load_admission(commit, name)
    except Exception as exc:
        raise ValueError(f"{name}: unable to load Catalog admission {commit}: {exc}") from exc

    try:
        if (record["name"] != name or record["repository"] != "pgextwin/" + name or
            record["latest"]["releaseTag"] != tag):
            raise ValueError(f"{name}: Catalog admission does not match historical Release {tag}")
        licenses = None
        if "releaseInventory" in record:
            current = record["releaseInventory"]["current"]
            if current["releaseTag"] != tag or not isinstance(current["licensesByMajor"], dict):
                raise ValueError(f"{name}: invalid Catalog admission license inventory for {tag}")
            licenses = current["licensesByMajor"]
        for row in snapshot["packages"]:
            major = row["pgMajor"]
            pg = record["postgresql"].get(major, {})
            if (pg.get("available") is not True or pg.get("asset") != row["asset"] or
                pg.get("sha256") != row["sha256"] or
                version_for(record["upstream"], major) != row["version"]):
                raise ValueError(f"{name}: Catalog admission ZIP or version mismatch for {tag} PG{major}")
            if licenses is not None and license_for(licenses.get(major)) != license_for(row.get("license")):
                raise ValueError(f"{name}: Catalog admission license evidence mismatch for {tag} PG{major}")
    except (AttributeError, KeyError, TypeError) as exc:
        raise ValueError(f"{name}: malformed historical Catalog admission for {tag}") from exc


def declared_majors(root, *, first_supported=15):
    """Fail-closed PG cohort configured in the protected, signed-feed source commit."""
    raw = source_bytes(root, "config/cli-feed-majors.json")
    matrix = strict_object(raw.decode("utf-8"))
    if type(matrix) is not dict or set(matrix) - {OPTIONAL_MAJOR} != {"schemaVersion", "postgresqlMajors"} or (
        type(matrix["schemaVersion"]) is not int or matrix["schemaVersion"] != 1
    ):
        raise ValueError("Unknown signed-feed PG support policy")
    values = matrix["postgresqlMajors"]
    if (type(values) is not list or not 1 <= len(values) <= 12 or
        any(type(item) is not str or not re.fullmatch(r"[1-9][0-9]*", item)
            for item in values) or
        any(not first_supported <= int(item) <= MAX_MAJOR for item in values) or
        [int(item) for item in values] !=
            list(range(int(values[0]), int(values[0]) + len(values)))):
        raise ValueError("Unsafe or noncontiguous protected PostgreSQL cohort")
    optional = matrix.get(OPTIONAL_MAJOR)
    if OPTIONAL_MAJOR in matrix and (
        len(values) == 12 or int(values[-1]) == MAX_MAJOR or
        optional != str(int(values[-1]) + 1)
    ):
        raise ValueError("Unsafe optional PostgreSQL major")
    return tuple(values), optional


def catalog_names(root, directory):
    index = strict_object(source_bytes(root, "index.json").decode("utf-8"))
    schema_version = index.get("schemaVersion")
    if type(schema_version) is not int or schema_version not in (2, 3):
        raise ValueError("Catalog extension inventory incomplete")
    names = index.get("extensions")
    if (
        not isinstance(names, list)
        or not 1 <= len(names) <= MAX_FLEET
        or any(not isinstance(n, str) or len(n) > 64 or not EXTENSION.fullmatch(n) for n in names)
        or names != sorted(names)
        or len(names) != len(set(names))
    ):
        raise ValueError("Catalog extension inventory incomplete")
    if schema_version == 3:
        if (
            set(index) != {"schemaVersion", "identitiesDir", "packagesDir", "extensions", "identities"}
            or index.get("identitiesDir") != "identities"
            or index.get("packagesDir") != ledger.DIRECTORY
            or directory != ledger.DIRECTORY
        ):
            raise ValueError("Catalog extension inventory incomplete")
        identities = index.get("identities")
        if not isinstance(identities, list) or not identities:
            raise ValueError("Catalog extension inventory incomplete")
        seen = set()
        distributed = []
        for entry in identities:
            if (
                type(entry) is not dict
                or not {"name", "path", "intakeClass"}.issubset(entry)
                or not set(entry).issubset({"name", "path", "intakeClass", "ledgerPath"})
            ):
                raise ValueError("Catalog extension inventory incomplete")
            name = entry["name"]
            intake_class = entry["intakeClass"]
            if (
                not isinstance(name, str)
                or len(name) > 64
                or not EXTENSION.fullmatch(name)
                or name in seen
                or entry["path"] != f"identities/{name}.json"
                or intake_class not in ("distributed", "research-only")
            ):
                raise ValueError("Catalog extension inventory incomplete")
            seen.add(name)
            if intake_class == "distributed":
                if entry.get("ledgerPath") != f"{ledger.DIRECTORY}/{name}.json":
                    raise ValueError("Catalog extension inventory incomplete")
                distributed.append(name)
            elif "ledgerPath" in entry:
                raise ValueError("Catalog extension inventory incomplete")
        if [entry["name"] for entry in identities] != sorted(seen) or distributed != names:
            raise ValueError("Catalog extension inventory incomplete")
    if sorted(p.stem for p in (root / directory).glob("*.json")) != names:
        raise ValueError("Catalog extension inventory incomplete")
    return names


def verify_ledger_admission(
    name, repository_id, release, load_admission, *, repository=None, central_only=False
):
    expected_repo = repository if repository is not None else release.get("repository", "pgextwin/" + name)
    is_central = expected_repo == ledger.CENTRAL_REPOSITORY
    expected_top_repo = ledger.CENTRAL_REPOSITORY if central_only else "pgextwin/" + name
    commit = release["admission"]["catalogCommit"]
    admitted = load_admission(commit, name)
    if admitted.get("schemaVersion") == 1:
        ledger.validate_ledger_semantics(admitted, expected_name=name, central_only=central_only)
        original = ledger.current_release(admitted)
        original_src = ledger.resolve_release_source(admitted, original, central_only=central_only)
        recorded = {row["pgMajor"]: row for row in original["packages"]}
        if (admitted["name"] != name or admitted["repository"] != expected_top_repo or
                original_src.repository != expected_repo or
                original_src.repository_id != repository_id or
                original["releaseId"] != release["releaseId"] or
                original["releaseTag"] != release["releaseTag"] or
                any(recorded.get(row["pgMajor"]) != row for row in release["packages"])):
            raise ValueError(f"{name}: historical package differs from protected Catalog admission")
    else:
        if is_central:
            raise ledger.LedgerTripleError(
                "C1_CROSS_ROUTE_FALLBACK_FORBIDDEN",
                f"{name}: central release row must not fall back to legacy v2 Catalog admission",
            )
        verify_history_admission(name, release, load_admission)
        ledger.verify_legacy_inventory(name, release, load_admission)


def _read_central_only_flag(root: Path, name: str, *, require_identity: bool) -> bool:
    if not require_identity:
        return False
    identity = ledger.read_record(root / identity_records.IDENTITIES_DIR_NAME / (name + ".json"))
    intake = identity.get("intake") if type(identity) is dict else None
    dist = identity.get("distribution") if type(identity) is dict else None
    if (
        type(identity) is not dict
        or identity.get("schemaVersion") != 1
        or identity.get("name") != name
        or type(intake) is not dict
        or intake.get("class") != "distributed"
        or intake.get("distributionAllowed") is not True
        or type(dist) is not dict
        or ("centralOnly" in dist and type(dist["centralOnly"]) is not bool)
    ):
        raise ValueError("Unsafe Catalog identity metadata")
    central_only = identity_records.is_central_only_identity(identity)
    expected_dist_repo = identity_records.expected_distribution_repository(name, identity)
    if (
        dist.get("repository") != expected_dist_repo
        or (central_only and intake.get("registrationSource") != "first-release-registry")
    ):
        raise ValueError("Unsafe Catalog identity distribution repository")
    return central_only


def build_feed(
    root,
    commit,
    load=None,
    *,
    load_admission=None,
    excluded_partial_cohort=None,
    external_records=None,
    standalone_records=None,
):
    """Build unified v4 feed from the protected ledger and optional external/standalone records."""
    if load is not None:
        return build_legacy_feed(root, commit, load, load_admission=load_admission)

    root = Path(root)
    if not SHA40.fullmatch(commit):
        raise ValueError("Full protected Catalog commit required")
    majors, configured_optional = declared_majors(root)
    names = catalog_names(root, ledger.DIRECTORY)
    index_doc = strict_object(source_bytes(root, "index.json").decode("utf-8"))
    require_identities = index_doc.get("schemaVersion") == 3
    records = [ledger.read_record(root / ledger.DIRECTORY / (name + ".json")) for name in names]
    load_admission = load_admission or ledger.git_admissions(root)
    latest = [ledger.current_release(record) for record in records]
    allowed_window = set(majors) | ({configured_optional} if configured_optional else set())
    extensions = []
    for name, record, current in zip(names, records, latest, strict=True):
        central_only = _read_central_only_flag(root, name, require_identity=require_identities)
        ledger.validate_ledger_semantics(record, expected_name=name, central_only=central_only)
        repository_id = record["repositoryId"]
        expected_top_repo = ledger.CENTRAL_REPOSITORY if central_only else "pgextwin/" + name
        if (record["schemaVersion"] != 1 or record["name"] != name or
                record["repository"] != expected_top_repo or record["architecture"] != "x64" or
                type(repository_id) is not int or repository_id <= 0 or
                (central_only and repository_id != ledger.CENTRAL_REPOSITORY_ID)):
            raise ValueError("Unsafe Catalog ledger identity")
        signed = []
        tags, release_ids, asset_ids, versions = set(), set(), set(), set()
        latest_origin = None
        for release in sorted(record["releases"], key=lambda row: row["releaseTag"]):
            src = ledger.resolve_release_source(record, release, central_only=central_only)
            release_origin = "central" if src.route == "central" else "legacy"
            upstream_verification = (
                dict(CENTRAL_UPSTREAM_VERIFICATION)
                if release_origin == "central"
                else dict(LEGACY_UPSTREAM_VERIFICATION)
            )
            tag, release_id = release["releaseTag"], release["releaseId"]
            if (tag in tags or type(release_id) is not int or
                    release_id <= 0 or release_id in release_ids or not release["packages"]):
                raise ValueError(f"{name}: invalid or duplicate Catalog Release identity")
            tags.add(tag)
            release_ids.add(release_id)
            current_release = release is current
            if current_release:
                latest_origin = release_origin
            if not current_release:
                verify_ledger_admission(
                    name,
                    src.repository_id,
                    release,
                    load_admission,
                    repository=src.repository,
                    central_only=central_only,
                )

            packages = []
            release_majors = set()
            for row in sorted(release["packages"], key=lambda row: int(row["pgMajor"])):
                major, version, asset, asset_id, digest, license_info = (
                    row[field] for field in ledger.ZIP_FIELDS)
                if (not ledger.MAJOR.fullmatch(major) or not isinstance(version, str) or
                        not version.strip() or (major, version) in versions or major in release_majors or
                        not ASSET.fullmatch(asset) or not asset.startswith(name + "-") or
                        not asset.endswith(f"-pg{major}-windows-x64.zip") or not ledger.SHA64.fullmatch(digest) or
                        type(asset_id) is not int or asset_id <= 0 or asset_id in asset_ids):
                    raise ValueError(f"{name}: invalid or duplicate Catalog package for {tag} PG{major}")
                license_for(license_info)
                release_majors.add(major)
                versions.add((major, version))
                asset_ids.add(asset_id)
                if major in allowed_window:
                    download_url = f"https://github.com/{src.repository}/releases/download/{tag}/{asset}"
                    pkg_entry = {field: row[field] for field in ledger.ZIP_FIELDS}
                    pkg_entry.update({
                        "origin": release_origin,
                        "downloadUrl": download_url,
                        "zipProfile": "standard",
                        "upstreamVerification": dict(upstream_verification),
                        "isLatest": current_release,
                    })
                    packages.append(pkg_entry)
            if current_release:
                if any(major not in allowed_window and not 14 <= int(major) < int(majors[0])
                       for major in release_majors):
                    raise ValueError(f"{name}: incomplete or unexpected latest signed-feed cohort")
                if not (release_majors & allowed_window):
                    raise ValueError(f"{name}: incomplete or unexpected latest signed-feed cohort")
            if packages:
                admission = {"catalogCommit": commit} if current_release else release["admission"]
                signed.append({
                    "origin": release_origin,
                    "releaseTag": tag,
                    "releaseId": release_id,
                    "repository": src.repository,
                    "repositoryId": src.repository_id,
                    "admission": admission,
                    "packages": packages,
                })
        extensions.append({
            "extension": name,
            "origin": latest_origin,
            "repositoryId": repository_id,
            "latestReleaseTag": current["releaseTag"],
            "releases": signed,
        })

    if external_records is None:
        ext_path = root / "external/direct-get.json"
        if ext_path.is_file() and not ext_path.is_symlink():
            ext_doc = strict_object(source_bytes(root, "external/direct-get.json").decode("utf-8"))
            if ext_doc.get("schemaVersion") != "pgextwin-external-direct-get/v1":
                raise ValueError("Invalid external/direct-get.json schemaVersion")
            external_records = ext_doc.get("records")
        else:
            external_records = []

    if standalone_records is None:
        st_path = root / "external/standalone-get.json"
        if st_path.is_file() and not st_path.is_symlink():
            st_doc = strict_object(source_bytes(root, "external/standalone-get.json").decode("utf-8"))
            if st_doc.get("schemaVersion") != "pgextwin-standalone-get/v1":
                raise ValueError("Invalid external/standalone-get.json schemaVersion")
            standalone_records = st_doc.get("records")
        else:
            standalone_records = []

    if external_records:
        ext_entries = build_external_entries(
            external_records,
            commit,
            allowed_window,
            origin="external",
            first_major=int(majors[0]),
        )
        extensions = merge_external_entries(extensions, ext_entries)

    if standalone_records:
        standalone_entries = build_external_entries(
            standalone_records,
            commit,
            allowed_window,
            origin="standalone",
            first_major=int(majors[0]),
        )
        extensions = merge_external_entries(extensions, standalone_entries)

    if not extensions:
        raise ValueError("Signed Catalog feed contains no extensions")
    if len(extensions) > MAX_FLEET:
        raise ValueError(f"Signed Catalog feed exceeds max fleet capacity ({MAX_FLEET})")

    optional = (
        configured_optional
        if configured_optional
        and any(
            row["pgMajor"] == configured_optional
            for entry in extensions
            for rel in entry["releases"]
            for row in rel["packages"]
            if row.get("isLatest", rel["releaseTag"] == entry["latestReleaseTag"])
        )
        else None
    )
    if configured_optional and optional is None:
        for entry in extensions:
            entry["releases"] = [
                {**rel, "packages": [p for p in rel["packages"] if p["pgMajor"] != configured_optional]}
                for rel in entry["releases"]
            ]
            entry["releases"] = [rel for rel in entry["releases"] if rel["packages"]]

    if excluded_partial_cohort is not None:
        excluded_partial_cohort.clear()

    return feed_document(commit, majors, optional, extensions)


def build_legacy_feed(root, commit, load, *, load_admission=None):
    """Replay v2 Catalog snapshots with explicit Release and admission loaders."""
    root = Path(root)
    if not SHA40.fullmatch(commit):
        raise ValueError("Full protected Catalog commit required")
    majors, optional = declared_majors(root, first_supported=14)
    names = catalog_names(root, "extensions")
    records = [strict_object(source_bytes(root, f"extensions/{name}.json").decode("utf-8"))
               for name in names]
    supported = majors
    if optional and any(r["postgresql"].get(optional, {}).get("available") is True for r in records):
        supported += (optional,)
    extensions = []
    for name, data in zip(names, records, strict=True):
        repo = "pgextwin/" + name
        latest_tag = data["latest"]["releaseTag"]
        if (data["name"] != name or data["repository"] != repo or
            data["schemaVersion"] != 2 or data["architecture"] != "x64"):
            raise ValueError("Unsafe Catalog record identity")
        pg_matrix = data["postgresql"]
        # The protected cohort admits required majors and the optional latest subset.
        if (not set(majors).issubset(pg_matrix) or
            any(not re.fullmatch(r"[1-9][0-9]*", major) or
                (major not in majors and major != optional and not 14 <= int(major) < int(majors[0]))
                for major in pg_matrix)):
            raise ValueError("Catalog major set differs from protected PG cohort")
        inventory = data.get("releaseInventory", {})
        current = inventory.get("current", {})
        if current.get("releaseTag") != latest_tag:
            raise ValueError(f"{name}: missing or mismatched latest license evidence")
        latest_packages = []
        for major in supported:
            pg = pg_matrix.get(major, {})
            if major == optional and pg.get("available") is not True:
                continue
            if pg.get("available") is not True:
                raise ValueError("Incomplete signed-feed cohort availability")
            latest_packages.append({
                "pgMajor": major, "version": version_for(data["upstream"], major),
                "asset": pg["asset"], "sha256": pg["sha256"], "downloadUrl": pg["downloadUrl"],
                "license": current["licensesByMajor"].get(major),
            })

        releases = {latest_tag: {"admission": {"catalogCommit": commit}, "packages": latest_packages}}
        tags = {latest_tag}
        for snapshot in inventory["history"]:
            verify_history_admission(name, snapshot, load_admission)
            tag = snapshot["releaseTag"]
            if tag in tags:
                raise ValueError("Duplicate Catalog Release tag")
            tags.add(tag)
            packages = [row for row in snapshot["packages"] if row["pgMajor"] in supported]
            if packages:
                releases[tag] = {**snapshot, "packages": packages}

        repo_data = load(repo, "")
        repository_id = repo_data.get("id")
        if repo_data.get("full_name") != repo or type(repository_id) is not int or repository_id <= 0:
            raise ValueError("Public repository identity mismatch")
        signed = []
        keys = set()
        for tag, candidate in sorted(releases.items()):
            admission = candidate["admission"]["catalogCommit"]
            if not isinstance(tag, str) or not ASSET.fullmatch(tag) or not SHA40.fullmatch(admission):
                raise ValueError("Invalid Catalog Release admission")
            release_id, assets = release_assets(repo, tag, load(repo, "/releases/tags/" + tag))
            if tag != latest_tag and (type(candidate["releaseId"]) is not int or
                                      candidate["releaseId"] != release_id):
                raise ValueError("Catalog history does not match public Release ID")
            packages = []
            release_majors = set()
            for pg in sorted(candidate["packages"], key=lambda row: int(row["pgMajor"])):
                major, version = pg["pgMajor"], pg["version"]
                if (not isinstance(version, str) or not version.strip()
                    or (major, version) in keys or major in release_majors):
                    raise ValueError("Missing or duplicate Catalog package version")
                keys.add((major, version))
                release_majors.add(major)
                license_info = license_for(pg.get("license"))
                if tag != latest_tag and "assetId" not in pg:
                    raise ValueError("Missing Catalog historical ZIP asset ID")
                asset_id = match_zip(repo, tag, major, pg, assets)
                download_url = f"https://github.com/{repo}/releases/download/{tag}/{pg['asset']}"
                packages.append({
                    "origin": "legacy",
                    "pgMajor": major,
                    "version": version,
                    "asset": pg["asset"],
                    "assetId": asset_id,
                    "downloadUrl": download_url,
                    "sha256": pg["sha256"],
                    "zipProfile": "standard",
                    "license": license_info,
                    "upstreamVerification": dict(LEGACY_UPSTREAM_VERIFICATION),
                    "isLatest": tag == latest_tag,
                })
            signed.append({
                "origin": "legacy",
                "releaseTag": tag,
                "releaseId": release_id,
                "repository": repo,
                "repositoryId": repository_id,
                "admission": {"catalogCommit": admission},
                "packages": packages,
            })
        extensions.append({
            "extension": name,
            "origin": "legacy",
            "repositoryId": repository_id,
            "latestReleaseTag": latest_tag,
            "releases": signed,
        })

    return feed_document(commit, majors, optional if optional in supported else None, extensions)


def feed_document(commit, majors, optional, extensions):
    feed = {
        "schemaVersion": SCHEMA,
        "repository": "pgextwin/catalog",
        "catalogCommit": commit,
        "postgresqlMajors": list(majors),
        "extensions": extensions,
        "verificationLevel": "CATALOG_FEED_SIGNED_CLAIM_ONLY",
        "extensionSignatureVerified": False,
        "publicationAuthorized": False,
        "installAuthorized": False,
    }
    if optional is not None:
        feed[OPTIONAL_MAJOR] = optional
    return feed


def canonical(feed):
    return (json.dumps(feed, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":")) + "\n").encode("utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--catalog", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output", required=True)
    opts = parser.parse_args()
    path = Path(opts.output)
    if path.exists() or path.is_symlink():
        raise ValueError("Refuse to overwrite feed output")
    feed = build_feed(opts.catalog, opts.commit)
    data = canonical(feed)
    if len(data) > 2 * 1024 * 1024:
        raise ValueError("Signed Catalog feed exceeds 2MiB reader cap")
    with path.open("xb") as output:
        output.write(data)
    count = sum(len(r["packages"]) for e in feed["extensions"] for r in e["releases"])
    print(f"CATALOG_FEED_READY={count} HASH={hashlib.sha256(data).hexdigest()} "
          f"ASSET={path.name} SIGNED=false PUBLISH=DENY")


if __name__ == "__main__":
    main()
