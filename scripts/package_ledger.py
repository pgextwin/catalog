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


def resolve_release_source(ledger, release) -> ReleaseSource:
    """Resolve and validate the row-level distribution source for a ledger release."""
    _require_schema_v1(ledger)
    name = ledger.get("name")
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise LedgerTripleError("H07_TRIPLE_CONTRADICTION", "Invalid ledger extension name")
    top_repo = ledger.get("repository")
    top_repo_id = ledger.get("repositoryId")
    expected_top_repo = f"pgextwin/{name}"
    if top_repo != expected_top_repo or type(top_repo_id) is not int or top_repo_id <= 0:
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

    if row_repo == expected_top_repo:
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
):
    """Verify (repository, packagingCommit, releaseTag) triple without cross-route fallback."""
    row = select_release(ledger, release_id=release_id, release_tag=release_tag)
    src = resolve_release_source(ledger, row)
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


def validate_ledger_semantics(ledger, *, expected_name=None):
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
    if ledger.get("repository") != f"pgextwin/{name}":
        raise LedgerTripleError(
            "V04_REPOSITORY_MISMATCH",
            f"Top-level ledger repository must be 'pgextwin/{name}'",
        )
    repo_id = ledger.get("repositoryId")
    if type(repo_id) is not int or repo_id <= 0:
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
        src = resolve_release_source(ledger, rel)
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


def assert_legacy_rows_preserved(before_ledger: dict, after_ledger: dict):
    """Ensure existing legacy rows are never mutated when new rows are appended."""
    validate_ledger_semantics(before_ledger)
    validate_ledger_semantics(after_ledger, expected_name=before_ledger["name"])

    before_latest_id = before_ledger["latestReleaseId"]
    after_by_id = {rel["releaseId"]: rel for rel in after_ledger["releases"]}

    for old_rel in before_ledger["releases"]:
        old_src = resolve_release_source(before_ledger, old_rel)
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


def ledger_record(record, repository_id, latest, history):
    metadata = {key: value for key, value in record.items() if key not in
                ("schemaVersion", "upstream", "latest", "postgresql", "releaseInventory")}
    if latest.get("repository") == CENTRAL_REPOSITORY:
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


def website_record(ledger):
    """Keep the public extensions/<name>.json Catalog v2 contract."""
    latest = current_release(ledger)
    src = resolve_release_source(ledger, latest)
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
    try:
        validate_ledger_semantics(ledger, expected_name=name)
    except ValueError as exc:
        parser.error(str(exc))
    sys.stdout.buffer.write(json_bytes(website_record(ledger)))


if __name__ == "__main__":
    main()
