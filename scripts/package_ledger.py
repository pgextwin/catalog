"""Package ledger and the materialized Catalog v2 consumer view."""

import argparse
from dataclasses import dataclass
import json
import re
import subprocess
import sys
from functools import cache
from pathlib import Path

if __package__:
    from . import identity_records
    from .release_inventory import (
        ASSET,
        CENTRAL_REPOSITORY,
        CENTRAL_REPOSITORY_ID,
        CENTRAL_TAG,
        LEGACY_TAG,
        SHA64,
        license_for,
        match_zip,
        release_assets,
        validate_release_tag,
        version_for,
    )
else:
    import identity_records
    from release_inventory import (
        ASSET,
        CENTRAL_REPOSITORY,
        CENTRAL_REPOSITORY_ID,
        CENTRAL_TAG,
        LEGACY_TAG,
        SHA64,
        license_for,
        match_zip,
        release_assets,
        validate_release_tag,
        version_for,
    )


DIRECTORY = "packages"
NAME = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
MAJOR = re.compile(r"[1-9][0-9]?\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
LIMIT = 2_000_000
ZIP_FIELDS = ("pgMajor", "version", "asset", "assetId", "sha256", "license")

CENTRAL_PROVENANCE_PREFIX = "PGEXTWIN_CENTRAL_SIGNED_PROVENANCE_V1 "
LEGACY_PROVENANCE_PREFIX = "<!-- PGEXTWIN_AUTOMATIC_SIGNED_PROVENANCE_V1="
LEGACY_PROVENANCE_SUFFIX = " -->"
ALLOWED_ROUTES = ("legacy", "central")


class LedgerTripleError(ValueError):
    """Deterministic fail-closed error for ledger source/commit/tag triple checks."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(f"[{code}] {message}")


@dataclass(frozen=True)
class ReleaseSource:
    route: str
    repository: str
    repository_id: int
    inferred_from_top_level: bool


def strict_object(text):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key: " + key)
            result[key] = value
        return result

    return json.loads(text, object_pairs_hook=unique)


def json_bytes(data):
    return (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def read_record(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > LIMIT:
        raise ValueError(f"Missing, linked, or oversized file: {path}")
    return strict_object(path.read_text(encoding="utf-8"))


def _require_schema_v1(ledger):
    if type(ledger) is not dict:
        raise LedgerTripleError("H07_TRIPLE_CONTRADICTION", "Ledger record must be a JSON object")
    version = ledger.get("schemaVersion")
    if type(version) is not int or version != 1:
        raise LedgerTripleError(
            "H08_UNSUPPORTED_SCHEMA_VERSION",
            f"Unsupported package ledger schemaVersion: {version!r}",
        )


def resolve_release_source(ledger, release, *, central_only: bool = False) -> ReleaseSource:
    """Resolve and validate the row-level distribution source for a ledger release."""
    _require_schema_v1(ledger)
    name = ledger.get("name")
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise LedgerTripleError("H07_TRIPLE_CONTRADICTION", "Invalid ledger extension name")
    top_repo = ledger.get("repository")
    top_repo_id = ledger.get("repositoryId")
    expected_top_repo = CENTRAL_REPOSITORY if central_only else f"pgextwin/{name}"
    if central_only:
        if top_repo != CENTRAL_REPOSITORY or type(top_repo_id) is not int or top_repo_id != CENTRAL_REPOSITORY_ID:
            raise LedgerTripleError(
                "V04_REPOSITORY_MISMATCH",
                f"Central-only top-level ledger repository must be '{CENTRAL_REPOSITORY}' with repositoryId {CENTRAL_REPOSITORY_ID}",
            )
    elif top_repo != expected_top_repo or type(top_repo_id) is not int or top_repo_id <= 0:
        raise LedgerTripleError(
            "V04_REPOSITORY_MISMATCH",
            f"Top-level ledger repository must be '{expected_top_repo}' with positive repositoryId",
        )
    if type(release) is not dict:
        raise LedgerTripleError("H07_TRIPLE_CONTRADICTION", "Ledger release row must be an object")

    has_repo = "repository" in release
    has_repo_id = "repositoryId" in release
    if has_repo != has_repo_id:
        raise LedgerTripleError(
            "V04_REPOSITORY_MISMATCH",
            "Release row must specify both repository and repositoryId or neither",
        )

    tag = release.get("releaseTag")
    if not isinstance(tag, str) or not tag:
        raise LedgerTripleError("V06_RELEASE_TAG_MISMATCH", "Release row is missing releaseTag")

    if not has_repo:
        if central_only:
            raise LedgerTripleError(
                "V04_REPOSITORY_MISMATCH",
                f"Central-only extension '{name}' release row must explicitly specify central repository and repositoryId",
            )
        if "/" in tag or not ASSET.fullmatch(tag):
            raise LedgerTripleError(
                "V06_RELEASE_TAG_MISMATCH",
                f"Legacy release row cannot use slash or unsafe tag '{tag}'",
            )
        return ReleaseSource(
            route="legacy",
            repository=top_repo,
            repository_id=top_repo_id,
            inferred_from_top_level=True,
        )

    row_repo = release["repository"]
    row_repo_id = release["repositoryId"]
    if not isinstance(row_repo, str) or type(row_repo_id) is not int or row_repo_id <= 0:
        raise LedgerTripleError(
            "V04_REPOSITORY_MISMATCH",
            "Release row repository must be a string and repositoryId must be a positive integer",
        )

    if row_repo == CENTRAL_REPOSITORY:
        if row_repo_id != CENTRAL_REPOSITORY_ID:
            raise LedgerTripleError(
                "V04_REPOSITORY_MISMATCH",
                f"Central repository '{CENTRAL_REPOSITORY}' requires repositoryId {CENTRAL_REPOSITORY_ID}, "
                f"got {row_repo_id}",
            )
        match = CENTRAL_TAG.fullmatch(tag)
        if not match or match.group(1) != name:
            raise LedgerTripleError(
                "V06_RELEASE_TAG_MISMATCH",
                f"Central releaseTag '{tag}' must match OD-01 '{name}/v...-windows.<n>'",
            )
        return ReleaseSource(
            route="central",
            repository=CENTRAL_REPOSITORY,
            repository_id=CENTRAL_REPOSITORY_ID,
            inferred_from_top_level=False,
        )

    if not central_only and row_repo == expected_top_repo:
        if row_repo_id != top_repo_id:
            raise LedgerTripleError(
                "V04_REPOSITORY_MISMATCH",
                "Explicit legacy release row repositoryId differs from top-level repositoryId",
            )
        if "/" in tag or not ASSET.fullmatch(tag):
            raise LedgerTripleError(
                "V06_RELEASE_TAG_MISMATCH",
                f"Legacy release row cannot use slash or unsafe tag '{tag}'",
            )
        return ReleaseSource(
            route="legacy",
            repository=expected_top_repo,
            repository_id=top_repo_id,
            inferred_from_top_level=False,
        )

    raise LedgerTripleError(
        "V04_REPOSITORY_MISMATCH",
        f"Release row repository '{row_repo}' is not allowed for extension '{name}'",
    )


def current_release(ledger):
    _require_schema_v1(ledger)
    release_id = ledger.get("latestReleaseId")
    releases = ledger.get("releases")
    if type(release_id) is not int or not isinstance(releases, list):
        raise ValueError("Ledger latestReleaseId must identify exactly one Release")
    matches = [release for release in releases if isinstance(release, dict) and release.get("releaseId") == release_id]
    if len(matches) != 1:
        raise ValueError("Ledger latestReleaseId must identify exactly one Release")
    if "admission" in matches[0] or "legacyInventoryCommit" in matches[0]:
        raise ValueError("Latest Release must use the projected Catalog source as its admission")
    return matches[0]


def select_release(ledger, *, release_id=None, release_tag=None):
    """Select a single ledger row strictly by releaseId and/or releaseTag."""
    _require_schema_v1(ledger)
    if release_id is None and release_tag is None:
        return current_release(ledger)
    releases = ledger.get("releases")
    if not isinstance(releases, list):
        raise LedgerTripleError("H07_TRIPLE_CONTRADICTION", "Ledger releases must be a list")

    id_match = None
    if release_id is not None:
        if type(release_id) is not int or release_id <= 0:
            raise LedgerTripleError("V06_RELEASE_TAG_MISMATCH", f"Invalid releaseId: {release_id!r}")
        matches = [r for r in releases if isinstance(r, dict) and r.get("releaseId") == release_id]
        if len(matches) != 1:
            raise LedgerTripleError(
                "V06_RELEASE_TAG_MISMATCH",
                f"releaseId {release_id} did not uniquely match a ledger row",
            )
        id_match = matches[0]

    tag_match = None
    if release_tag is not None:
        if not isinstance(release_tag, str) or not release_tag:
            raise LedgerTripleError("V06_RELEASE_TAG_MISMATCH", f"Invalid releaseTag: {release_tag!r}")
        matches = [r for r in releases if isinstance(r, dict) and r.get("releaseTag") == release_tag]
        if len(matches) != 1:
            raise LedgerTripleError(
                "V06_RELEASE_TAG_MISMATCH",
                f"releaseTag {release_tag!r} did not uniquely match a ledger row",
            )
        tag_match = matches[0]

    if id_match is not None and tag_match is not None and id_match is not tag_match:
        raise LedgerTripleError(
            "V06_RELEASE_TAG_MISMATCH",
            "releaseId and releaseTag refer to different ledger rows",
        )
    return id_match if id_match is not None else tag_match


def extract_provenance_marker(
    release_body,
    *,
    route: str,
    expected_repository: str | None = None,
    expected_tag: str | None = None,
    expected_extension: str | None = None,
):
    """Parse route-specific provenance marker and reject cross-route marker injection."""
    if route not in ALLOWED_ROUTES:
        raise LedgerTripleError("H07_TRIPLE_CONTRADICTION", f"Unknown route: {route!r}")
    if release_body is None:
        return None
    if type(release_body) is not str or len(release_body) >= LIMIT:
        raise LedgerTripleError("V05_PACKAGING_COMMIT_MISMATCH", "Release body must be a bounded string")

    lines = release_body.splitlines()
    central_lines = [line for line in lines if line.startswith(CENTRAL_PROVENANCE_PREFIX)]
    legacy_lines = [line for line in lines if line.startswith(LEGACY_PROVENANCE_PREFIX)]

    if route == "central":
        if legacy_lines:
            raise LedgerTripleError(
                "C1_CROSS_ROUTE_FALLBACK_FORBIDDEN",
                "Legacy automatic provenance marker is forbidden on central release route",
            )
        if not central_lines:
            return None
        if len(central_lines) != 1:
            raise LedgerTripleError("V05_PACKAGING_COMMIT_MISMATCH", "Duplicate central provenance marker")
        payload_text = central_lines[0][len(CENTRAL_PROVENANCE_PREFIX):]
        try:
            obj = strict_object(payload_text)
        except (ValueError, TypeError) as exc:
            raise LedgerTripleError("V05_PACKAGING_COMMIT_MISMATCH", f"Malformed central marker: {exc}") from exc
        if type(obj) is not dict:
            raise LedgerTripleError("V05_PACKAGING_COMMIT_MISMATCH", "Central provenance marker must be an object")
        if obj.get("k3AdmissionVerified") is not True:
            raise LedgerTripleError("V05_PACKAGING_COMMIT_MISMATCH", "Central marker lacks k3AdmissionVerified=true")
        sha = obj.get("protectedMainSha")
        if not isinstance(sha, str) or not COMMIT.fullmatch(sha):
            raise LedgerTripleError("V05_PACKAGING_COMMIT_MISMATCH", "Central marker protectedMainSha is invalid")
        if expected_extension is not None and obj.get("extension") != expected_extension:
            raise LedgerTripleError(
                "V06_RELEASE_TAG_MISMATCH",
                f"Central marker extension {obj.get('extension')!r} != {expected_extension!r}",
            )
        if expected_tag is not None and obj.get("od01Tag") != expected_tag:
            raise LedgerTripleError(
                "V06_RELEASE_TAG_MISMATCH",
                f"Central marker od01Tag {obj.get('od01Tag')!r} != {expected_tag!r}",
            )
        return {"route": "central", "packagingCommit": sha, "marker": obj}

    if central_lines:
        raise LedgerTripleError(
            "C1_CROSS_ROUTE_FALLBACK_FORBIDDEN",
            "Central provenance marker is forbidden on legacy release route",
        )
    if not legacy_lines:
        return None
    if len(legacy_lines) != 1 or not legacy_lines[0].endswith(LEGACY_PROVENANCE_SUFFIX):
        raise LedgerTripleError("V05_PACKAGING_COMMIT_MISMATCH", "Malformed or duplicate legacy provenance marker")
    payload_text = legacy_lines[0][len(LEGACY_PROVENANCE_PREFIX):-len(LEGACY_PROVENANCE_SUFFIX)]
    try:
        obj = strict_object(payload_text)
    except (ValueError, TypeError) as exc:
        raise LedgerTripleError("V05_PACKAGING_COMMIT_MISMATCH", f"Malformed legacy marker: {exc}") from exc
    if type(obj) is not dict:
        raise LedgerTripleError("V05_PACKAGING_COMMIT_MISMATCH", "Legacy provenance marker must be an object")
    sha = obj.get("packagingCommit")
    if not isinstance(sha, str) or not COMMIT.fullmatch(sha):
        raise LedgerTripleError("V05_PACKAGING_COMMIT_MISMATCH", "Legacy marker packagingCommit is invalid")
    if expected_repository is not None and obj.get("repository") != expected_repository:
        raise LedgerTripleError(
            "V04_REPOSITORY_MISMATCH",
            f"Legacy marker repository {obj.get('repository')!r} != {expected_repository!r}",
        )
    if expected_tag is not None and obj.get("releaseTag") != expected_tag:
        raise LedgerTripleError(
            "V06_RELEASE_TAG_MISMATCH",
            f"Legacy marker releaseTag {obj.get('releaseTag')!r} != {expected_tag!r}",
        )
    return {"route": "legacy", "packagingCommit": sha, "marker": obj}


def verify_packaging_commit_binding(
    *,
    route: str,
    repository: str,
    repository_id: int,
    extension: str,
    release_tag: str,
    release_obj: dict,
    manifest_package: dict | None = None,
    expected_packaging_commit: str | None = None,
    require_marker: bool = False,
    require_target_commitish: bool = True,
):
    """Verify packaging commit SHA agreement across target_commitish, marker, and manifest."""
    if route not in ALLOWED_ROUTES:
        raise LedgerTripleError("H07_TRIPLE_CONTRADICTION", f"Unknown route: {route!r}")
    if type(release_obj) is not dict:
        raise LedgerTripleError("H07_TRIPLE_CONTRADICTION", "Release payload must be an object")

    observed = set()

    target_commitish = release_obj.get("target_commitish")
    if target_commitish is not None:
        if not isinstance(target_commitish, str) or not COMMIT.fullmatch(target_commitish):
            raise LedgerTripleError(
                "V05_PACKAGING_COMMIT_MISMATCH",
                f"Release target_commitish must be a 40-char lowercase hex SHA, got {target_commitish!r}",
            )
        observed.add(target_commitish)
    elif require_target_commitish:
        raise LedgerTripleError("V05_PACKAGING_COMMIT_MISMATCH", "Release target_commitish is missing")

    parsed_marker = extract_provenance_marker(
        release_obj.get("body"),
        route=route,
        expected_repository=repository,
        expected_tag=release_tag,
        expected_extension=extension,
    )
    if parsed_marker is not None:
        observed.add(parsed_marker["packagingCommit"])
    elif require_marker:
        raise LedgerTripleError(
            "V05_PACKAGING_COMMIT_MISMATCH",
            f"Missing required {route} provenance marker in Release body",
        )

    if manifest_package is not None:
        if type(manifest_package) is not dict:
            raise LedgerTripleError("V05_PACKAGING_COMMIT_MISMATCH", "Manifest package must be an object")
        source_repo = manifest_package.get("sourceRepository")
        if (
            type(source_repo) is not dict
            or source_repo.get("name") != repository
            or type(source_repo.get("id")) is not int
            or source_repo.get("id") != repository_id
        ):
            raise LedgerTripleError(
                "V04_REPOSITORY_MISMATCH",
                "Manifest sourceRepository disagrees with resolved ledger release source",
            )
        if manifest_package.get("releaseTag") != release_tag:
            raise LedgerTripleError(
                "V06_RELEASE_TAG_MISMATCH",
                "Manifest releaseTag disagrees with ledger releaseTag",
            )
        manifest_sha = manifest_package.get("packagingCommitSha")
        if not isinstance(manifest_sha, str) or not COMMIT.fullmatch(manifest_sha):
            raise LedgerTripleError(
                "V05_PACKAGING_COMMIT_MISMATCH",
                "Manifest packagingCommitSha is missing or invalid",
            )
        observed.add(manifest_sha)

    if expected_packaging_commit is not None:
        if not isinstance(expected_packaging_commit, str) or not COMMIT.fullmatch(expected_packaging_commit):
            raise LedgerTripleError(
                "V05_PACKAGING_COMMIT_MISMATCH",
                "Expected packaging commit must be a 40-char lowercase hex SHA",
            )
        observed.add(expected_packaging_commit)

    if len(observed) > 1:
        raise LedgerTripleError(
            "V05_PACKAGING_COMMIT_MISMATCH",
            f"Packaging commit SHA mismatch across binding paths: {sorted(observed)}",
        )
    if (
        require_target_commitish
        or require_marker
        or manifest_package is not None
        or expected_packaging_commit is not None
    ) and len(observed) != 1:
        raise LedgerTripleError(
            "V05_PACKAGING_COMMIT_MISMATCH",
            "Unable to establish a single verified packaging commit SHA",
        )
    return next(iter(observed)) if observed else None


def verify_release_triple(
    ledger: dict,
    release_obj: dict,
    *,
    release_id: int | None = None,
    release_tag: str | None = None,
    observed_repository: str | None = None,
    observed_repository_id: int | None = None,
    manifest_package: dict | None = None,
    expected_packaging_commit: str | None = None,
    require_marker: bool | None = None,
    require_target_commitish: bool = True,
    central_only: bool = False,
):
    """Verify (repository, packagingCommit, releaseTag) triple without cross-route fallback."""
    row = select_release(ledger, release_id=release_id, release_tag=release_tag)
    src = resolve_release_source(ledger, row, central_only=central_only)
    name = ledger["name"]
    tag = row["releaseTag"]

    if observed_repository is not None and observed_repository != src.repository:
        if src.route == "central" and observed_repository == f"pgextwin/{name}":
            raise LedgerTripleError(
                "C1_CROSS_ROUTE_FALLBACK_FORBIDDEN",
                f"Central row for '{name}' must not fall back to legacy repository '{observed_repository}'",
            )
        raise LedgerTripleError(
            "V04_REPOSITORY_MISMATCH",
            f"Observed repository '{observed_repository}' != ledger source '{src.repository}'",
        )
    if observed_repository_id is not None and (
        type(observed_repository_id) is not int or observed_repository_id != src.repository_id
    ):
        raise LedgerTripleError(
            "V04_REPOSITORY_MISMATCH",
            f"Observed repositoryId {observed_repository_id!r} != ledger source {src.repository_id}",
        )

    if type(release_obj) is not dict:
        raise LedgerTripleError("H07_TRIPLE_CONTRADICTION", "Release payload must be an object")

    actual_tag = release_obj.get("tag_name")
    if actual_tag != tag:
        if src.route == "central" and actual_tag == tag.split("/", 1)[1]:
            raise LedgerTripleError(
                "C1_CROSS_ROUTE_FALLBACK_FORBIDDEN",
                f"Central row tag '{tag}' must not fall back to unprefixed tag '{actual_tag}'",
            )
        raise LedgerTripleError(
            "V06_RELEASE_TAG_MISMATCH",
            f"Release tag_name {actual_tag!r} != ledger releaseTag {tag!r}",
        )

    if "id" in release_obj:
        actual_id = release_obj.get("id")
        if type(actual_id) is not int or actual_id != row["releaseId"]:
            raise LedgerTripleError(
                "V06_RELEASE_TAG_MISMATCH",
                f"Release id {actual_id!r} != ledger releaseId {row['releaseId']}",
            )

    html_url = release_obj.get("html_url")
    expected_html_url = f"https://github.com/{src.repository}/releases/tag/{tag}"
    if html_url is not None and html_url != expected_html_url:
        if src.route == "central" and isinstance(html_url, str) and html_url.startswith(
            f"https://github.com/pgextwin/{name}/releases/tag/"
        ):
            raise LedgerTripleError(
                "C1_CROSS_ROUTE_FALLBACK_FORBIDDEN",
                "Central release html_url must not point to legacy extension repository",
            )
        raise LedgerTripleError(
            "V04_REPOSITORY_MISMATCH",
            f"Release html_url {html_url!r} != {expected_html_url!r}",
        )

    effective_require_marker = (src.route == "central") if require_marker is None else require_marker
    packaging_commit = verify_packaging_commit_binding(
        route=src.route,
        repository=src.repository,
        repository_id=src.repository_id,
        extension=name,
        release_tag=tag,
        release_obj=release_obj,
        manifest_package=manifest_package,
        expected_packaging_commit=expected_packaging_commit,
        require_marker=effective_require_marker,
        require_target_commitish=require_target_commitish,
    )
    return {
        "route": src.route,
        "repository": src.repository,
        "repositoryId": src.repository_id,
        "releaseId": row["releaseId"],
        "releaseTag": tag,
        "packagingCommit": packaging_commit,
    }


def validate_ledger_semantics(ledger, *, expected_name=None, central_only: bool = False):
    """Validate all ledger rows (latest + history) under unified PR-C1 semantics."""
    _require_schema_v1(ledger)
    name = ledger.get("name")
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise LedgerTripleError("H07_TRIPLE_CONTRADICTION", "Invalid ledger extension name")
    if expected_name is not None and name != expected_name:
        raise LedgerTripleError(
            "H07_TRIPLE_CONTRADICTION",
            f"Ledger name '{name}' does not match expected extension '{expected_name}'",
        )
    expected_repo = CENTRAL_REPOSITORY if central_only else f"pgextwin/{name}"
    if ledger.get("repository") != expected_repo:
        raise LedgerTripleError(
            "V04_REPOSITORY_MISMATCH",
            f"Top-level ledger repository must be '{expected_repo}'",
        )
    repo_id = ledger.get("repositoryId")
    if type(repo_id) is not int or repo_id <= 0 or (central_only and repo_id != CENTRAL_REPOSITORY_ID):
        raise LedgerTripleError("V04_REPOSITORY_MISMATCH", "Top-level repositoryId must be a positive integer")

    releases = ledger.get("releases")
    if not isinstance(releases, list) or not releases:
        raise LedgerTripleError("H07_TRIPLE_CONTRADICTION", "Ledger releases must be a non-empty list")

    try:
        current_release(ledger)
    except ValueError as exc:
        if isinstance(exc, LedgerTripleError):
            raise
        raise LedgerTripleError("H07_TRIPLE_CONTRADICTION", str(exc)) from exc

    seen_tags = set()
    seen_release_ids = set()
    seen_asset_ids = set()
    seen_versions = set()
    resolved = []
    for rel in releases:
        src = resolve_release_source(ledger, rel, central_only=central_only)
        tag = rel["releaseTag"]
        rel_id = rel.get("releaseId")
        if type(rel_id) is not int or rel_id <= 0:
            raise LedgerTripleError("H07_TRIPLE_CONTRADICTION", f"Invalid releaseId on {tag!r}")
        if tag in seen_tags or rel_id in seen_release_ids:
            raise LedgerTripleError("H07_TRIPLE_CONTRADICTION", f"Duplicate releaseTag or releaseId: {tag}")
        seen_tags.add(tag)
        seen_release_ids.add(rel_id)

        packages = rel.get("packages")
        if not isinstance(packages, list) or not packages:
            raise LedgerTripleError("H07_TRIPLE_CONTRADICTION", f"Release {tag} must contain packages")

        release_majors = set()
        for pkg in packages:
            if type(pkg) is not dict:
                raise LedgerTripleError("H07_TRIPLE_CONTRADICTION", f"Invalid package row in {tag}")
            major = pkg.get("pgMajor")
            version = pkg.get("version")
            asset = pkg.get("asset")
            asset_id = pkg.get("assetId")
            digest = pkg.get("sha256")
            if (
                not isinstance(major, str)
                or not MAJOR.fullmatch(major)
                or not isinstance(version, str)
                or not version.strip()
                or major in release_majors
                or (major, version) in seen_versions
                or not isinstance(asset, str)
                or not ASSET.fullmatch(asset)
                or not asset.startswith(name + "-")
                or not asset.endswith(f"-pg{major}-windows-x64.zip")
                or not isinstance(digest, str)
                or not SHA64.fullmatch(digest)
                or type(asset_id) is not int
                or asset_id <= 0
                or asset_id in seen_asset_ids
            ):
                raise LedgerTripleError(
                    "H07_TRIPLE_CONTRADICTION",
                    f"{name}: invalid or duplicate package row in {tag} PG{major}",
                )
            license_for(pkg.get("license"))
            release_majors.add(major)
            seen_versions.add((major, version))
            seen_asset_ids.add(asset_id)
        resolved.append(src)
    return resolved


def assert_legacy_rows_preserved(before_ledger: dict, after_ledger: dict, *, central_only: bool = False):
    """Ensure existing legacy rows are never mutated when new rows are appended."""
    validate_ledger_semantics(before_ledger, central_only=central_only)
    validate_ledger_semantics(after_ledger, expected_name=before_ledger["name"], central_only=central_only)

    before_latest_id = before_ledger["latestReleaseId"]
    after_by_id = {rel["releaseId"]: rel for rel in after_ledger["releases"]}

    for old_rel in before_ledger["releases"]:
        old_src = resolve_release_source(before_ledger, old_rel, central_only=central_only)
        if old_src.route != "legacy":
            continue
        rid = old_rel["releaseId"]
        if rid not in after_by_id:
            continue
        new_rel = after_by_id[rid]
        if ("repository" in new_rel) != ("repository" in old_rel) or (
            "repositoryId" in new_rel
        ) != ("repositoryId" in old_rel):
            raise LedgerTripleError(
                "C1_LEGACY_ROW_MUTATION_FORBIDDEN",
                f"Legacy release row {rid} must not gain or lose repository fields",
            )
        if rid == before_latest_id:
            # Demoting previous latest row into history may only attach admission.catalogCommit
            # and optionally drop superseded (pgMajor, version) entries without mutating kept rows.
            allowed_extra = {"admission"}
            if set(new_rel) - set(old_rel) - allowed_extra or set(old_rel) - set(new_rel):
                raise LedgerTripleError(
                    "C1_LEGACY_ROW_MUTATION_FORBIDDEN",
                    f"Demoted legacy release row {rid} changed unexpected fields",
                )
            for key in old_rel:
                if key == "packages":
                    continue
                if new_rel.get(key) != old_rel[key]:
                    raise LedgerTripleError(
                        "C1_LEGACY_ROW_MUTATION_FORBIDDEN",
                        f"Demoted legacy release row {rid} mutated field '{key}'",
                    )
            old_pkgs = {(p["pgMajor"], p["version"]): p for p in old_rel["packages"]}
            for pkg in new_rel["packages"]:
                k = (pkg["pgMajor"], pkg["version"])
                if k not in old_pkgs or json_bytes(pkg) != json_bytes(old_pkgs[k]):
                    raise LedgerTripleError(
                        "C1_LEGACY_ROW_MUTATION_FORBIDDEN",
                        f"Demoted legacy release row {rid} mutated package {k}",
                    )
        else:
            if json_bytes(new_rel) != json_bytes(old_rel):
                # Allow only pure subsetting of superseded packages if all other fields are identical
                if set(new_rel) != set(old_rel):
                    raise LedgerTripleError(
                        "C1_LEGACY_ROW_MUTATION_FORBIDDEN",
                        f"Historical legacy release row {rid} changed fields",
                    )
                for key in old_rel:
                    if key == "packages":
                        continue
                    if new_rel[key] != old_rel[key]:
                        raise LedgerTripleError(
                            "C1_LEGACY_ROW_MUTATION_FORBIDDEN",
                            f"Historical legacy release row {rid} mutated field '{key}'",
                        )
                old_pkgs = {(p["pgMajor"], p["version"]): p for p in old_rel["packages"]}
                if len(new_rel["packages"]) > len(old_rel["packages"]):
                    raise LedgerTripleError(
                        "C1_LEGACY_ROW_MUTATION_FORBIDDEN",
                        f"Historical legacy release row {rid} gained unexpected packages",
                    )
                for pkg in new_rel["packages"]:
                    k = (pkg["pgMajor"], pkg["version"])
                    if k not in old_pkgs or json_bytes(pkg) != json_bytes(old_pkgs[k]):
                        raise LedgerTripleError(
                            "C1_LEGACY_ROW_MUTATION_FORBIDDEN",
                            f"Historical legacy release row {rid} mutated package {k}",
                        )


def pin_release(
    record,
    release,
    licenses,
    *,
    repository_id=None,
    expected_packaging_commit=None,
    require_marker=False,
):
    """Attach IDs from the Release whose public ZIP metadata has been verified."""
    latest = record["latest"]
    name = record["name"]
    repo, tag = record["repository"], latest["releaseTag"]
    release_id, assets = release_assets(repo, tag, release, extension=name)
    if (release.get("prerelease") is not False or release["published_at"] != latest["publishedAt"]
            or release.get("html_url") != latest["releaseUrl"]):
        raise ValueError("Catalog-public Release identity mismatch")

    is_central = repo == CENTRAL_REPOSITORY
    if is_central:
        effective_repo_id = CENTRAL_REPOSITORY_ID if repository_id is None else repository_id
        if type(effective_repo_id) is not int or effective_repo_id != CENTRAL_REPOSITORY_ID:
            raise LedgerTripleError(
                "V04_REPOSITORY_MISMATCH",
                f"Central pin_release requires repositoryId {CENTRAL_REPOSITORY_ID}",
            )
        verify_packaging_commit_binding(
            route="central",
            repository=CENTRAL_REPOSITORY,
            repository_id=CENTRAL_REPOSITORY_ID,
            extension=name,
            release_tag=tag,
            release_obj=release,
            expected_packaging_commit=expected_packaging_commit,
            require_marker=require_marker,
            require_target_commitish=(
                expected_packaging_commit is not None
                or require_marker
                or "target_commitish" in release
            ),
        )
    elif expected_packaging_commit is not None or require_marker:
        verify_packaging_commit_binding(
            route="legacy",
            repository=repo,
            repository_id=repository_id if type(repository_id) is int and repository_id > 0 else 1,
            extension=name,
            release_tag=tag,
            release_obj=release,
            expected_packaging_commit=expected_packaging_commit,
            require_marker=require_marker,
            require_target_commitish=True,
        )

    packages = []
    for major, row in sorted(record["postgresql"].items(), key=lambda item: int(item[0])):
        if row["available"] is False:
            continue
        package = {
            "pgMajor": major,
            "version": version_for(record["upstream"], major),
            "asset": row["asset"],
            "assetId": match_zip(repo, tag, major, row, assets, extension=name),
            "sha256": row["sha256"],
            "license": license_for(licenses.get(major)),
        }
        ref = record["upstream"].get("perPostgresql", {}).get(major, {}).get("ref")
        if ref is not None:
            package["upstreamRef"] = ref
        package["evidence"] = row["evidence"]
        packages.append(package)

    pinned = {
        "releaseTag": tag,
        "releaseId": release_id,
        "publishedAt": latest["publishedAt"],
        "checksumsAsset": latest["checksumsAsset"],
        "packages": packages,
    }
    if is_central:
        pinned = {
            "releaseTag": tag,
            "releaseId": release_id,
            "repository": CENTRAL_REPOSITORY,
            "repositoryId": CENTRAL_REPOSITORY_ID,
            "publishedAt": latest["publishedAt"],
            "checksumsAsset": latest["checksumsAsset"],
            "packages": packages,
        }
    return pinned


def ledger_record(record, repository_id, latest, history, *, central_only: bool = False):
    metadata = {key: value for key, value in record.items() if key not in
                ("schemaVersion", "upstream", "latest", "postgresql", "releaseInventory")}
    if central_only:
        if type(repository_id) is not int or repository_id != CENTRAL_REPOSITORY_ID:
            raise LedgerTripleError(
                "V04_REPOSITORY_MISMATCH",
                f"Central-only ledger requires repositoryId {CENTRAL_REPOSITORY_ID}, got {repository_id!r}",
            )
        metadata["repository"] = CENTRAL_REPOSITORY
    elif latest.get("repository") == CENTRAL_REPOSITORY:
        metadata["repository"] = f"pgextwin/{record['name']}"
    upstream = {"repository": record["upstream"]["repository"]}
    packages = {row["pgMajor"] for row in latest["packages"]}
    if "perPostgresql" in record["upstream"]:
        upstream["versionScheme"] = "perPostgresql"
        unpublished = {major: info for major, info in record["upstream"]["perPostgresql"].items()
                       if major not in packages}
        if unpublished:
            upstream["unpublishedByMajor"] = unpublished
    return {
        "schemaVersion": 1, **metadata, "upstream": upstream, "repositoryId": repository_id,
        "latestReleaseId": latest["releaseId"],
        "unavailableMajors": sorted((major for major, row in record["postgresql"].items()
                                     if row["available"] is False), key=int),
        "releases": sorted([latest, *history], key=lambda release: release["releaseTag"]),
    }


def website_record(ledger, *, central_only: bool = False):
    """Keep the public extensions/<name>.json Catalog v2 contract."""
    latest = current_release(ledger)
    src = resolve_release_source(ledger, latest, central_only=central_only)
    tag, repo = latest["releaseTag"], src.repository
    upstream = {"repository": ledger["upstream"]["repository"]}
    packages = latest["packages"]
    if ledger["upstream"].get("versionScheme") == "perPostgresql":
        versions = dict(ledger["upstream"].get("unpublishedByMajor", {}))
        for row in packages:
            version = {"version": row["version"]}
            if "upstreamRef" in row:
                version["ref"] = row["upstreamRef"]
            versions[row["pgMajor"]] = version
        upstream["perPostgresql"] = dict(sorted(versions.items(), key=lambda item: int(item[0])))
    else:
        versions = {row["version"] for row in packages}
        if len(versions) != 1:
            raise ValueError("Shared upstream version differs between latest packages")
        upstream["version"] = versions.pop()
    matrix = {major: {"available": False} for major in ledger["unavailableMajors"]}
    for row in packages:
        major, asset = row["pgMajor"], row["asset"]
        if major in matrix:
            raise ValueError("Conflicting Catalog package availability")
        matrix[major] = {
            "available": True, "asset": asset,
            "downloadUrl": f"https://github.com/{repo}/releases/download/{tag}/{asset}",
            "sha256": row["sha256"], "evidence": row["evidence"],
        }
    return {
        "schemaVersion": 2,
        "name": ledger["name"], "displayName": ledger["displayName"],
        "description": ledger["description"], "upstream": upstream,
        "repository": repo, "license": ledger["license"], "architecture": ledger["architecture"],
        "latest": {
            "releaseTag": tag, "publishedAt": latest["publishedAt"],
            "releaseUrl": f"https://github.com/{repo}/releases/tag/{tag}",
            "checksumsAsset": latest["checksumsAsset"],
        },
        "postgresql": dict(sorted(matrix.items(), key=lambda item: int(item[0]))),
        "runtime": ledger["runtime"], "capabilities": ledger["capabilities"],
        "capabilitiesSource": ledger["capabilitiesSource"],
        **({"externalSourceRegistry": ledger["externalSourceRegistry"]}
           if "externalSourceRegistry" in ledger else {}),
    }


def superseded_releases(ledger, latest, previous_admission):
    """Keep only distinct older versions, with their original ZIP and license pins."""
    current = current_release(ledger)
    if ((latest["releaseTag"] == current["releaseTag"]) !=
            (latest["releaseId"] == current["releaseId"])):
        raise ValueError("Previously admitted Release tag or ID changed")
    versions = {(row["pgMajor"], row["version"]) for row in latest["packages"]}
    history = []
    for release in ledger["releases"]:
        if release["releaseId"] == latest["releaseId"]:
            continue
        packages = [row for row in release["packages"] if (row["pgMajor"], row["version"]) not in versions]
        if not packages:
            continue
        retired = {**release, "packages": packages}
        if release["releaseId"] == current["releaseId"]:
            retired["admission"] = {"catalogCommit": previous_admission()}
        history.append(retired)
    return history


def git_admissions(root):
    """Read Catalog admissions only from regular blobs on protected main's first parent."""
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=root)

    commits = set(git("rev-list", "--first-parent", "refs/remotes/origin/main").decode().splitlines())

    @cache
    def load(commit, name):
        if not COMMIT.fullmatch(commit) or not NAME.fullmatch(name) or commit not in commits:
            raise ValueError("Historical Catalog admission is outside protected main")
        # An admission from the ledger era must use the canonical record.
        directory = DIRECTORY if git("ls-tree", commit, "--", DIRECTORY) else "extensions"
        path = f"{directory}/{name}.json"
        entry = git("ls-tree", commit, "--", path)
        if not entry.startswith(b"100644 blob "):
            raise ValueError(f"Historical Catalog record is not a regular file: {path}")
        blob = entry.split()[2].decode()
        if int(git("cat-file", "-s", blob)) > LIMIT:
            raise ValueError(f"Oversized historical Catalog record: {path}")
        return strict_object(git("cat-file", "blob", blob).decode("utf-8"))

    return load


def verify_legacy_inventory(name, snapshot, load_admission):
    """Verify migrated asset IDs and license evidence against protected v2 history."""
    commit = snapshot["legacyInventoryCommit"]
    record = load_admission(commit, name)
    if record["name"] != name or record["repository"] != f"pgextwin/{name}":
        raise ValueError(f"{name}: legacy inventory admission identity mismatch")
    for release in record["releaseInventory"]["history"]:
        if (release["releaseTag"] == snapshot["releaseTag"] and
                release["releaseId"] == snapshot["releaseId"] and
                release["admission"] == snapshot["admission"]):
            rows = {tuple(row[key] for key in ZIP_FIELDS[:-1]): row["license"] for row in release["packages"]}
            if all(rows.get(tuple(row[key] for key in ZIP_FIELDS[:-1])) ==
                   license_for(row["license"]) for row in snapshot["packages"]):
                return
    raise ValueError(f"{name}: historical license evidence is outside its protected admission")



CENTRAL_MANIFEST_STAGE_COMPLETE = "COMPLETE_T0_T3"
CENTRAL_MANIFEST_STAGE_AWAITING_RECEIPT = "RELEASE_PUBLISHED_AWAITING_CLI_RECEIPT"
CLI_RECEIPT_SOURCE = "SIGSTORE_SIGNED_CATALOG_FEED_ORIGINAL_ZIPS"
CLI_RECEIPT_VERIFICATION_LEVEL = "INTEGRITY_ONLY"
CLI_RECEIPT_FALSE_FLAGS = (
    "signatureVerified",
    "provenanceVerified",
    "publicationAuthorized",
    "distributionAuthorized",
    "installAuthorized",
)
DISTRIBUTED_RELEASE_ROUTES = frozenset({"H-01", "H-02", "H-03"})


def _is_positive_int(value) -> bool:
    return type(value) is int and value > 0


def _is_unpublished_candidate(release: dict, catalog_state: dict | None) -> bool:
    """Return True when a release row represents an unpublished candidate (H-04)."""
    if release.get("draft") is True or release.get("prerelease") is True:
        return True
    status = release.get("status")
    if isinstance(status, str) and status.lower() in {"candidate", "unpublished", "draft", "pending"}:
        return True

    rel_id = release.get("releaseId")
    tag = release.get("releaseTag")
    published_at = release.get("publishedAt")

    if rel_id is None or (type(rel_id) is int and rel_id <= 0):
        return True
    if "publishedAt" in release and (not isinstance(published_at, str) or not published_at.strip()):
        return True
    if (
        "publishedAt" not in release
        and "admission" not in release
        and "legacyInventoryCommit" not in release
    ):
        return True

    if isinstance(catalog_state, dict):
        if catalog_state.get("release_exists") is False or catalog_state.get("releaseExists") is False:
            return True
        published_ids = catalog_state.get("published_release_ids")
        if published_ids is None:
            published_ids = catalog_state.get("publishedReleaseIds")
        if published_ids is not None and rel_id not in published_ids:
            return True
        published_tags = catalog_state.get("published_release_tags")
        if published_tags is None:
            published_tags = catalog_state.get("publishedReleaseTags")
        if published_tags is not None and tag not in published_tags:
            return True
        published_releases = catalog_state.get("published_releases")
        if published_releases is None:
            published_releases = catalog_state.get("publishedReleases")
        if isinstance(published_releases, dict):
            key = tag if tag in published_releases else rel_id
            if key not in published_releases:
                return True
            meta = published_releases[key]
            if not isinstance(meta, dict) or meta.get("draft") is True or meta.get("prerelease") is True:
                return True
    return False


def classify_release_route(
    ledger,
    release,
    *,
    has_central_rows: bool | None = None,
    catalog_state: dict | None = None,
    central_only: bool = False,
) -> str:
    """Classify a package ledger release row into its single H-01..H-08 verification route.

    Decision table (evaluated strictly top-down):
      1. schemaVersion != 1 -> "H-08"
      2. Release row does not resolve to a published Release -> "H-04" (rejected in distributed ledgers, V-08)
      3. Missing or contradictory triple fields -> "H-07" (mapped to existing fail-closed rejection)
      4. Row-level repository == "pgextwin/build" (id 1405931353) with OD-01 slash tag -> "H-02"
         (If repository == "pgextwin/build" with id 1405931353 but non-slash / non-OD-01 tag,
         fail closed with C2_ROUTE_UNCLASSIFIED.)
      5. Legacy row (no slash tag, legacy repository) with has_central_rows=True -> "H-03"
      6. Legacy row (no slash tag, legacy repository) with has_central_rows=False -> "H-01"
      7. H-05 note: Records legitimately published from an individual repository during migration
         have the exact same ledger shape as H-01 and cannot be distinguished from the ledger
         alone. This classifier returns "H-01"; verifying that no new legacy publications occurred
         after LEGACY_HOLD (OD-03) is audited in F2-2/F2-3.

    H-06 (external Direct GET) is not a package ledger record and is outside this classifier.
    H-09 / H-10 represent verification failures on already-classified central/legacy routes and
    must never trigger cross-route fallback.
    Unclassified shapes raise LedgerTripleError("C2_ROUTE_UNCLASSIFIED", ...).
    """
    if type(ledger) is not dict:
        return "H-07"

    version = ledger.get("schemaVersion")
    if type(version) is not int or version != 1:
        return "H-08"

    if type(release) is not dict:
        return "H-07"

    if _is_unpublished_candidate(release, catalog_state):
        return "H-04"

    name = ledger.get("name")
    top_repo = ledger.get("repository")
    top_repo_id = ledger.get("repositoryId")
    if central_only:
        top_repo_ok = (
            top_repo == CENTRAL_REPOSITORY
            and type(top_repo_id) is int
            and top_repo_id == CENTRAL_REPOSITORY_ID
        )
    else:
        top_repo_ok = (
            top_repo == f"pgextwin/{name}"
            and _is_positive_int(top_repo_id)
        )
    if (
        not isinstance(name, str)
        or not NAME.fullmatch(name)
        or not top_repo_ok
    ):
        return "H-07"

    tag = release.get("releaseTag")
    rel_id = release.get("releaseId")
    packages = release.get("packages")
    if (
        not isinstance(tag, str)
        or not tag
        or not _is_positive_int(rel_id)
        or not isinstance(packages, list)
        or not packages
    ):
        return "H-07"

    has_repo = "repository" in release
    has_repo_id = "repositoryId" in release
    if has_repo != has_repo_id:
        return "H-07"

    if has_central_rows is None:
        if isinstance(catalog_state, dict) and "has_central_rows" in catalog_state:
            has_central_rows = bool(catalog_state["has_central_rows"])
        elif isinstance(catalog_state, dict) and "hasCentralRows" in catalog_state:
            has_central_rows = bool(catalog_state["hasCentralRows"])
        else:
            releases_list = ledger.get("releases")
            has_central_rows = isinstance(releases_list, list) and any(
                isinstance(row, dict) and row.get("repository") == CENTRAL_REPOSITORY
                for row in releases_list
            )

    if has_repo:
        row_repo = release["repository"]
        row_repo_id = release["repositoryId"]
        if not isinstance(row_repo, str) or not _is_positive_int(row_repo_id):
            return "H-07"

        if row_repo == CENTRAL_REPOSITORY:
            if row_repo_id != CENTRAL_REPOSITORY_ID:
                return "H-07"
            match = CENTRAL_TAG.fullmatch(tag)
            if not match or match.group(1) != name:
                raise LedgerTripleError(
                    "C2_ROUTE_UNCLASSIFIED",
                    f"Central release row repository '{CENTRAL_REPOSITORY}' requires OD-01 slash tag "
                    f"for '{name}', got {tag!r}",
                )
            return "H-02"

        if not central_only and row_repo == top_repo:
            if row_repo_id != top_repo_id:
                return "H-07"
            if "/" in tag or not ASSET.fullmatch(tag):
                raise LedgerTripleError(
                    "C2_ROUTE_UNCLASSIFIED",
                    f"Legacy release row repository '{row_repo}' cannot use slash or unsafe tag {tag!r}",
                )
            return "H-03" if has_central_rows else "H-01"

        if central_only and row_repo == f"pgextwin/{name}":
            return "H-07"

        raise LedgerTripleError(
            "C2_ROUTE_UNCLASSIFIED",
            f"Unclassified release row repository {row_repo!r} for extension '{name}'",
        )

    if central_only:
        return "H-07"

    if "/" in tag or not ASSET.fullmatch(tag):
        raise LedgerTripleError(
            "C2_ROUTE_UNCLASSIFIED",
            f"Legacy release row without explicit repository cannot use slash or unsafe tag {tag!r}",
        )
    return "H-03" if has_central_rows else "H-01"


def _verify_receipt_invariants(obj: dict, *, label: str) -> None:
    if obj.get("source") != CLI_RECEIPT_SOURCE:
        raise LedgerTripleError(
            "C2_RECEIPT_INVARIANT_VIOLATION",
            f"{label}: source must be '{CLI_RECEIPT_SOURCE}', got {obj.get('source')!r}",
        )
    if obj.get("verificationLevel") != CLI_RECEIPT_VERIFICATION_LEVEL:
        raise LedgerTripleError(
            "C2_RECEIPT_INVARIANT_VIOLATION",
            f"{label}: verificationLevel must be '{CLI_RECEIPT_VERIFICATION_LEVEL}', "
            f"got {obj.get('verificationLevel')!r}",
        )
    for flag in CLI_RECEIPT_FALSE_FLAGS:
        if obj.get(flag) is not False:
            raise LedgerTripleError(
                "C2_RECEIPT_INVARIANT_VIOLATION",
                f"{label}: flag '{flag}' must be false, got {obj.get(flag)!r}",
            )


def _verify_handoff_chain(entry: dict) -> None:
    handoffs = entry.get("handoffs")
    if type(handoffs) is not dict:
        raise LedgerTripleError("C2_HANDOFF_CHAIN_MISMATCH", "Manifest entry is missing handoffs object")
    expected_ext = entry["extension"]
    expected_major = entry["pgMajor"]
    expected_file = entry["fileName"]
    expected_sha = entry["sha256"]
    expected_size = entry["size"]
    expected_sbom = (
        expected_file.removesuffix(".zip") + ".spdx.json"
        if isinstance(expected_file, str) and expected_file.endswith(".zip") and len(expected_file) > 4
        else None
    )

    prev_stage = None
    prev_sha = None
    for stage in ("T0", "T1", "T2"):
        rec = handoffs.get(stage)
        if type(rec) is not dict:
            raise LedgerTripleError(
                "C2_HANDOFF_CHAIN_MISMATCH",
                f"Manifest entry for {expected_file} is missing handoff stage {stage}",
            )
        common_ok = (
            rec.get("stage") == stage
            and rec.get("extension") == expected_ext
            and type(rec.get("pgMajor")) is int
            and rec.get("pgMajor") == expected_major
            and rec.get("previousStage") == prev_stage
            and rec.get("previousSha256") == prev_sha
        )
        same_zip_ok = (
            rec.get("fileName") == expected_file
            and rec.get("sha256") == expected_sha
            and type(rec.get("size")) is int
            and rec.get("size") == expected_size
        )
        sbom_t2_ok = (
            stage == "T2"
            and expected_sbom is not None
            and rec.get("fileName") == expected_sbom
            and isinstance(rec.get("sha256"), str)
            and bool(SHA64.fullmatch(rec["sha256"]))
            and _is_positive_int(rec.get("size"))
        )
        if not common_ok or not (same_zip_ok or sbom_t2_ok):
            raise LedgerTripleError(
                "C2_HANDOFF_CHAIN_MISMATCH",
                f"Manifest handoff chain broken at {stage} for {expected_file}",
            )
        prev_stage = stage
        prev_sha = rec["sha256"]


def verify_central_receipt_binding(
    ledger: dict,
    release: dict,
    manifest: dict,
    receipt: dict,
    *,
    catalog_commit: str,
    release_obj: dict | None = None,
    receipt_ledger: dict | None = None,
    receipt_release: dict | None = None,
    receipt_catalog_commit: str | None = None,
    central_only: bool = False,
) -> None:
    """Independently verify central T0-T3 manifest, ledger triple, and CLI DOWNLOAD-INFO.json binding.

    Per-artifact commit-binding semantics:
      (a) ``manifest`` is verified against ``(ledger, release)`` at ``catalog_commit``
          (every entry's ``cliReceipt.catalogCommit`` must equal ``catalog_commit``).
      (b) ``receipt`` is verified against ``(receipt_ledger, receipt_release)`` at
          ``receipt_catalog_commit`` (defaulting to ``(ledger, release)`` at ``catalog_commit``
          when neither ``receipt_catalog_commit`` nor ``receipt_ledger`` is supplied).
      (c) ``manifest`` and ``receipt`` are NOT required to share the same catalog commit,
          provided each artifact matches the ledger at its own declared commit and both
          describe the exact same published central release assets.

    Fail-closed on any discrepancy using LedgerTripleError with C2_-prefixed codes.
    Never falls back to the legacy route on central verification failure (H-09 / V-07).
    """
    if type(ledger) is not dict or type(release) is not dict:
        raise LedgerTripleError("C2_INVALID_INPUT", "Ledger and release must be JSON objects")
    if type(manifest) is not dict or type(receipt) is not dict:
        raise LedgerTripleError("C2_INVALID_INPUT", "Manifest and receipt must be JSON objects")
    if not isinstance(catalog_commit, str) or not COMMIT.fullmatch(catalog_commit):
        raise LedgerTripleError(
            "C2_CATALOG_COMMIT_MISMATCH",
            f"catalog_commit must be a 40-char lowercase hex SHA, got {catalog_commit!r}",
        )
    if receipt_release is not None and receipt_ledger is None:
        raise LedgerTripleError(
            "C2_INVALID_INPUT",
            "receipt_release requires receipt_ledger",
        )
    if receipt_ledger is not None and receipt_catalog_commit is None:
        raise LedgerTripleError(
            "C2_INVALID_INPUT",
            "receipt_ledger requires receipt_catalog_commit",
        )
    if receipt_catalog_commit is not None:
        if not isinstance(receipt_catalog_commit, str) or not COMMIT.fullmatch(receipt_catalog_commit):
            raise LedgerTripleError(
                "C2_CATALOG_COMMIT_MISMATCH",
                f"receipt_catalog_commit must be a 40-char lowercase hex SHA, got {receipt_catalog_commit!r}",
            )
        if receipt_catalog_commit != catalog_commit and receipt_ledger is None:
            raise LedgerTripleError(
                "C2_INVALID_INPUT",
                "receipt_catalog_commit differs from catalog_commit and requires receipt_ledger",
            )
        eff_receipt_commit = receipt_catalog_commit
    else:
        eff_receipt_commit = catalog_commit

    route = classify_release_route(ledger, release, central_only=central_only)
    if route != "H-02":
        raise LedgerTripleError(
            "C2_CENTRAL_ROUTE_REQUIRED",
            f"Central receipt binding requires route H-02, got {route}",
        )

    name = ledger["name"]
    tag = release["releaseTag"]

    if receipt_ledger is not None:
        if type(receipt_ledger) is not dict:
            raise LedgerTripleError("C2_INVALID_INPUT", "receipt_ledger must be a JSON object")
        if receipt_release is not None:
            if type(receipt_release) is not dict:
                raise LedgerTripleError("C2_INVALID_INPUT", "receipt_release must be a JSON object")
            eff_receipt_release = receipt_release
            receipt_releases = receipt_ledger.get("releases")
            if not isinstance(receipt_releases, list) or eff_receipt_release not in receipt_releases:
                raise LedgerTripleError(
                    "C2_INVALID_INPUT",
                    "receipt_release must belong to receipt_ledger.releases",
                )
        else:
            try:
                eff_receipt_release = current_release(receipt_ledger)
            except ValueError as exc:
                if isinstance(exc, LedgerTripleError):
                    raise
                raise LedgerTripleError("C2_INVALID_INPUT", f"Invalid receipt_ledger: {exc}") from exc
        receipt_route = classify_release_route(receipt_ledger, eff_receipt_release, central_only=central_only)
        if receipt_route != "H-02":
            raise LedgerTripleError(
                "C2_CENTRAL_ROUTE_REQUIRED",
                f"Central receipt binding requires receipt ledger route H-02, got {receipt_route}",
            )
        if receipt_ledger.get("name") != name:
            raise LedgerTripleError(
                "C2_RECEIPT_BINDING_MISMATCH",
                f"receipt_ledger extension {receipt_ledger.get('name')!r} != ledger extension {name!r}",
            )
    else:
        eff_receipt_release = release

    receipt_ledger_packages = eff_receipt_release.get("packages")
    if not isinstance(receipt_ledger_packages, list) or not receipt_ledger_packages:
        raise LedgerTripleError(
            "C2_RECEIPT_BINDING_MISMATCH",
            "Receipt ledger release has no packages",
        )
    receipt_ledger_by_major = {}
    for r_pkg in receipt_ledger_packages:
        if type(r_pkg) is not dict:
            raise LedgerTripleError("C2_RECEIPT_BINDING_MISMATCH", "Invalid receipt ledger package row")
        r_pkg_major = r_pkg.get("pgMajor")
        if not isinstance(r_pkg_major, str) or not MAJOR.fullmatch(r_pkg_major):
            raise LedgerTripleError(
                "C2_RECEIPT_BINDING_MISMATCH",
                f"Invalid pgMajor in receipt ledger package row: {r_pkg_major!r}",
            )
        if r_pkg_major in receipt_ledger_by_major:
            raise LedgerTripleError(
                "C2_RECEIPT_BINDING_MISMATCH",
                f"Duplicate receipt ledger package pgMajor {r_pkg_major!r}",
            )
        receipt_ledger_by_major[r_pkg_major] = r_pkg

    if manifest.get("schemaVersion") != 1 or type(manifest.get("schemaVersion")) is not int:
        raise LedgerTripleError(
            "C2_MANIFEST_SCHEMA_UNSUPPORTED",
            f"Unsupported central manifest schemaVersion: {manifest.get('schemaVersion')!r}",
        )
    if manifest.get("extension") != name:
        raise LedgerTripleError(
            "C2_MANIFEST_IDENTITY_MISMATCH",
            f"Manifest extension {manifest.get('extension')!r} != ledger extension {name!r}",
        )
    if manifest.get("od01Tag") != tag:
        raise LedgerTripleError(
            "C2_MANIFEST_IDENTITY_MISMATCH",
            f"Manifest od01Tag {manifest.get('od01Tag')!r} != ledger releaseTag {tag!r}",
        )

    protected_main_sha = manifest.get("protectedMainSha")
    if not isinstance(protected_main_sha, str) or not COMMIT.fullmatch(protected_main_sha):
        raise LedgerTripleError(
            "C2_H09_PROVENANCE_MISMATCH",
            f"Manifest protectedMainSha is invalid: {protected_main_sha!r}",
        )

    if release_obj is not None:
        try:
            verify_release_triple(
                ledger,
                release_obj,
                release_id=release["releaseId"],
                release_tag=tag,
                observed_repository=CENTRAL_REPOSITORY,
                observed_repository_id=CENTRAL_REPOSITORY_ID,
                expected_packaging_commit=protected_main_sha,
                require_marker=True,
                require_target_commitish=True,
                central_only=central_only,
            )
        except LedgerTripleError as exc:
            raise LedgerTripleError(
                "C2_H09_PROVENANCE_MISMATCH",
                f"Central release triple/provenance failed (H-09, no legacy fallback): {exc}",
            ) from exc

    stage_status = manifest.get("stageStatus")
    if stage_status == CENTRAL_MANIFEST_STAGE_AWAITING_RECEIPT:
        raise LedgerTripleError(
            "C2_MANIFEST_AWAITING_CLI_RECEIPT",
            "Central manifest stageStatus is RELEASE_PUBLISHED_AWAITING_CLI_RECEIPT (binding incomplete)",
        )
    if stage_status != CENTRAL_MANIFEST_STAGE_COMPLETE:
        raise LedgerTripleError(
            "C2_MANIFEST_STAGE_INVALID",
            f"Central manifest stageStatus must be '{CENTRAL_MANIFEST_STAGE_COMPLETE}', got {stage_status!r}",
        )

    entries = manifest.get("entries")
    expected_count = manifest.get("expectedTargetCount")
    if (
        not isinstance(entries, list)
        or not entries
        or not _is_positive_int(expected_count)
        or len(entries) != expected_count
    ):
        raise LedgerTripleError(
            "C2_MANIFEST_TARGET_SET_MISMATCH",
            "Manifest entries must be non-empty and match expectedTargetCount",
        )

    ledger_packages = release.get("packages")
    if not isinstance(ledger_packages, list) or not ledger_packages:
        raise LedgerTripleError("C2_MANIFEST_TARGET_SET_MISMATCH", "Ledger release has no packages")
    ledger_by_key = {}
    for pkg in ledger_packages:
        if type(pkg) is not dict:
            raise LedgerTripleError("C2_MANIFEST_TARGET_SET_MISMATCH", "Invalid ledger package row")
        key = (name, str(pkg.get("pgMajor")), pkg.get("asset"))
        if key in ledger_by_key:
            raise LedgerTripleError("C2_MANIFEST_TARGET_SET_MISMATCH", f"Duplicate ledger package key {key}")
        ledger_by_key[key] = pkg

    manifest_by_key = {}
    for entry in entries:
        if type(entry) is not dict:
            raise LedgerTripleError("C2_MANIFEST_TARGET_SET_MISMATCH", "Manifest entry must be an object")
        e_ext = entry.get("extension")
        e_major = entry.get("pgMajor")
        e_file = entry.get("fileName")
        if (
            e_ext != name
            or not _is_positive_int(e_major)
            or not isinstance(e_file, str)
            or not e_file
        ):
            raise LedgerTripleError(
                "C2_MANIFEST_TARGET_SET_MISMATCH",
                f"Invalid manifest entry target identity: ({e_ext!r}, {e_major!r}, {e_file!r})",
            )
        key = (e_ext, str(e_major), e_file)
        if key in manifest_by_key:
            raise LedgerTripleError(
                "C2_MANIFEST_TARGET_SET_MISMATCH",
                f"Duplicate manifest entry target: {key}",
            )
        manifest_by_key[key] = entry

    if set(manifest_by_key) != set(ledger_by_key):
        missing = sorted(set(ledger_by_key) - set(manifest_by_key))
        extra = sorted(set(manifest_by_key) - set(ledger_by_key))
        raise LedgerTripleError(
            "C2_MANIFEST_TARGET_SET_MISMATCH",
            f"Manifest entries differ from ledger release packages (missing={missing}, extra={extra})",
        )

    _verify_receipt_invariants(receipt, label="DOWNLOAD-INFO.json")
    receipt_packages = receipt.get("packages")
    zip_count = receipt.get("zipCount")
    if (
        not isinstance(receipt_packages, list)
        or not receipt_packages
        or not _is_positive_int(zip_count)
        or zip_count != len(receipt_packages)
    ):
        raise LedgerTripleError(
            "C2_RECEIPT_COUNT_MISMATCH",
            f"Receipt zipCount ({zip_count!r}) does not match packages length",
        )

    receipt_for_ext = {}
    for row in receipt_packages:
        if type(row) is not dict:
            raise LedgerTripleError("C2_RECEIPT_BINDING_MISMATCH", "Receipt package row must be an object")
        if row.get("extension") != name:
            continue
        r_major = row.get("pgMajor")
        if isinstance(r_major, int) and not isinstance(r_major, bool):
            r_major_str = str(r_major)
        elif isinstance(r_major, str) and MAJOR.fullmatch(r_major):
            r_major_str = r_major
        else:
            raise LedgerTripleError(
                "C2_RECEIPT_BINDING_MISMATCH",
                f"Invalid pgMajor in receipt row for '{name}': {r_major!r}",
            )
        r_key = (name, r_major_str)
        if r_key in receipt_for_ext:
            raise LedgerTripleError(
                "C2_RECEIPT_BINDING_MISMATCH",
                f"Duplicate receipt row for {r_key}",
            )
        receipt_for_ext[r_key] = row

    if len(receipt_for_ext) != len(entries):
        raise LedgerTripleError(
            "C2_RECEIPT_COUNT_MISMATCH",
            f"Receipt rows for '{name}' ({len(receipt_for_ext)}) != manifest entries ({len(entries)})",
        )
    if set(receipt_for_ext) != {(name, m) for m in receipt_ledger_by_major}:
        raise LedgerTripleError(
            "C2_RECEIPT_BINDING_MISMATCH",
            f"Receipt rows for '{name}' disagree with receipt ledger packages at {eff_receipt_commit}",
        )

    for key, entry in manifest_by_key.items():
        pkg = ledger_by_key[key]
        e_sha = entry.get("sha256")
        e_size = entry.get("size")
        if not isinstance(e_sha, str) or not SHA64.fullmatch(e_sha) or not _is_positive_int(e_size):
            raise LedgerTripleError(
                "C2_MANIFEST_ASSET_MISMATCH",
                f"Invalid sha256 or size on manifest entry {key}",
            )
        if e_sha != pkg.get("sha256"):
            raise LedgerTripleError(
                "C2_MANIFEST_ASSET_MISMATCH",
                f"Manifest entry sha256 != ledger sha256 for {key}",
            )

        rel_meta = entry.get("release")
        if (
            type(rel_meta) is not dict
            or rel_meta.get("tag") != tag
            or rel_meta.get("releaseId") != release["releaseId"]
            or rel_meta.get("assetId") != pkg["assetId"]
            or rel_meta.get("assetName") != entry["fileName"]
            or rel_meta.get("assetSha256") != e_sha
            or type(rel_meta.get("assetSize")) is not int
            or rel_meta.get("assetSize") != e_size
        ):
            raise LedgerTripleError(
                "C2_MANIFEST_ASSET_MISMATCH",
                f"Manifest release metadata disagrees with entry/ledger for {key}",
            )

        _verify_handoff_chain(entry)

        cli_rcpt = entry.get("cliReceipt")
        if type(cli_rcpt) is not dict:
            raise LedgerTripleError(
                "C2_RECEIPT_BINDING_MISMATCH",
                f"Manifest entry {key} has null or non-object cliReceipt",
            )
        _verify_receipt_invariants(cli_rcpt, label=f"manifest.entries[{entry['fileName']}].cliReceipt")
        if cli_rcpt.get("catalogCommit") != catalog_commit:
            raise LedgerTripleError(
                "C2_CATALOG_COMMIT_MISMATCH",
                f"Manifest cliReceipt.catalogCommit {cli_rcpt.get('catalogCommit')!r} != {catalog_commit!r}",
            )
        if (
            cli_rcpt.get("sha256") != e_sha
            or type(cli_rcpt.get("bytes")) is not int
            or cli_rcpt.get("bytes") != e_size
        ):
            raise LedgerTripleError(
                "C2_RECEIPT_BINDING_MISMATCH",
                f"Manifest cliReceipt sha256/bytes disagree with manifest entry for {key}",
            )
        rel_path = cli_rcpt.get("relativePath")
        if not isinstance(rel_path, str) or not rel_path or rel_path.split("/")[-1] != entry["fileName"]:
            raise LedgerTripleError(
                "C2_RECEIPT_BINDING_MISMATCH",
                f"Manifest cliReceipt relativePath {rel_path!r} does not match {entry['fileName']!r}",
            )

        r_row = receipt_for_ext.get((name, key[1]))
        if r_row is None:
            raise LedgerTripleError(
                "C2_RECEIPT_BINDING_MISMATCH",
                f"Missing receipt row in DOWNLOAD-INFO.json for {key}",
            )
        if (
            r_row.get("sha256") != cli_rcpt["sha256"]
            or type(r_row.get("bytes")) is not int
            or r_row.get("bytes") != cli_rcpt["bytes"]
            or r_row.get("relativePath") != rel_path
        ):
            raise LedgerTripleError(
                "C2_RECEIPT_BINDING_MISMATCH",
                f"DOWNLOAD-INFO.json row disagrees with manifest cliReceipt for {key}",
            )
        if receipt_catalog_commit is not None:
            if r_row.get("catalogCommit") != eff_receipt_commit:
                raise LedgerTripleError(
                    "C2_CATALOG_COMMIT_MISMATCH",
                    f"Receipt row catalogCommit {r_row.get('catalogCommit')!r} != {eff_receipt_commit!r}",
                )
        elif "catalogCommit" in r_row and r_row["catalogCommit"] != eff_receipt_commit:
            raise LedgerTripleError(
                "C2_CATALOG_COMMIT_MISMATCH",
                f"Receipt row catalogCommit {r_row['catalogCommit']!r} != {eff_receipt_commit!r}",
            )
        r_pkg = receipt_ledger_by_major[key[1]]
        r_rel_path = r_row.get("relativePath")
        if (
            eff_receipt_release["releaseTag"] != tag
            or eff_receipt_release["releaseId"] != release["releaseId"]
            or r_pkg.get("assetId") != pkg["assetId"]
            or r_row.get("sha256") != r_pkg.get("sha256")
            or not isinstance(r_rel_path, str)
            or r_rel_path.split("/")[-1] != r_pkg.get("asset")
        ):
            raise LedgerTripleError(
                "C2_RECEIPT_BINDING_MISMATCH",
                f"DOWNLOAD-INFO.json row disagrees with receipt ledger at {eff_receipt_commit} for {key}",
            )
        if "releaseTag" in r_row and r_row["releaseTag"] != eff_receipt_release["releaseTag"]:
            raise LedgerTripleError(
                "C2_RECEIPT_BINDING_MISMATCH",
                f"Receipt row releaseTag {r_row['releaseTag']!r} != {eff_receipt_release['releaseTag']!r}",
            )
        if "releaseId" in r_row and r_row["releaseId"] != eff_receipt_release["releaseId"]:
            raise LedgerTripleError(
                "C2_RECEIPT_BINDING_MISMATCH",
                f"Receipt row releaseId {r_row['releaseId']!r} != {eff_receipt_release['releaseId']!r}",
            )
        if "assetId" in r_row and r_row["assetId"] != r_pkg["assetId"]:
            raise LedgerTripleError(
                "C2_RECEIPT_BINDING_MISMATCH",
                f"Receipt row assetId {r_row['assetId']!r} != {r_pkg['assetId']!r}",
            )

def main():
    parser = argparse.ArgumentParser(
        description="Validate a package ledger and print its projected Catalog v2 view to stdout."
    )
    parser.add_argument("extension")
    args = parser.parse_args()
    name = args.extension
    if not NAME.fullmatch(name):
        parser.error("Invalid extension name")
    filename = name + ".json"
    ledger = read_record(Path(DIRECTORY) / filename)
    identity_path = Path(identity_records.IDENTITIES_DIR_NAME) / filename
    central_only = False
    if identity_path.is_file() and not identity_path.is_symlink():
        central_only = identity_records.is_central_only_identity(read_record(identity_path))
    try:
        validate_ledger_semantics(ledger, expected_name=name, central_only=central_only)
    except ValueError as exc:
        parser.error(str(exc))
    sys.stdout.buffer.write(json_bytes(website_record(ledger, central_only=central_only)))


if __name__ == "__main__":
    main()
