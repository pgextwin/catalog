#!/usr/bin/env python3
"""Authoritative route selection and freeze-record handling for legacy Catalog releases (F21-10).

Pure-function core for:
  1. Selecting a single legacy ledger row strictly by releaseId XOR releaseTag.
  2. Classifying the authoritative route ("marker" vs "manual") by reusing
     package_ledger.extract_provenance_marker (never re-implementing marker parsing).
  3. Building and validating X-10 legacy freeze records (schemaVersion 1).

PR-C3 implements and verifies the procedure only; live freezing (frozen=true)
and posting to the migration tracking Issue occur in F2-2.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

if __package__:
    from . import package_ledger
else:
    import package_ledger


FREEZE_RECORD_SCHEMA_VERSION = 1
FREEZE_RECORD_TYPE = "legacy-release-freeze-record"
VERIFIED_ONCE_STATUS = "VERIFIED_ONCE"
NOT_VERIFIED_STATUS = "NOT_VERIFIED"
ALLOWED_AUTHORITATIVE_ROUTES = frozenset({"marker", "manual"})
MANUAL_AUTHORIZATION_MODE = "manual-operator"
MANUAL_APPROVAL_PROVENANCE = "MANUAL_OPERATOR_RELEASE_NO_AUTOMATIC_MARKER"

_MARKER_AUTH_OPTIONAL_FIELDS = (
    "sourceRunId",
    "sourceRunAttempt",
    "sourceWorkflow",
    "publisherRepository",
    "publisherRunId",
    "publisherRunAttempt",
    "publisherMainSha",
    "publisherWorkflow",
    "publisherAppId",
    "requestCommentId",
    "sourceSigningCommentId",
    "sourceKind",
)


class LegacyFreezeError(package_ledger.LedgerTripleError):
    """Deterministic fail-closed error for legacy release selection and freeze records."""


def _is_positive_int(value: object) -> bool:
    return type(value) is int and value > 0


def _is_nonempty_str(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_commit_sha(value: object) -> bool:
    return isinstance(value, str) and bool(package_ledger.COMMIT.fullmatch(value))


def _is_sha256(value: object) -> bool:
    return isinstance(value, str) and bool(package_ledger.SHA64.fullmatch(value))


def _require_legacy_source(ledger: dict, row: dict) -> package_ledger.ReleaseSource:
    src = package_ledger.resolve_release_source(ledger, row)
    if src.route != "legacy":
        raise LegacyFreezeError(
            "C3_NON_LEGACY_ROW",
            f"Legacy freeze procedure only accepts legacy rows, got route '{src.route}' "
            f"for repository '{src.repository}'",
        )
    return src


def _unwrap_marker_payload(marker: object) -> dict:
    if type(marker) is not dict:
        raise LegacyFreezeError(
            "C3_FREEZE_RECORD_INVALID",
            "Marker payload must be a JSON object when route is 'marker'",
        )
    if "marker" in marker and type(marker["marker"]) is dict and marker.get("route") == "legacy":
        payload = marker["marker"]
        top_commit = marker.get("packagingCommit")
        if top_commit is not None and payload.get("packagingCommit") != top_commit:
            raise LegacyFreezeError(
                "C3_MARKER_COMMIT_MISMATCH",
                "Wrapper packagingCommit disagrees with legacy marker payload",
            )
        return payload
    return marker


def select_legacy_release(
    ledger: dict,
    *,
    release_id: int | None = None,
    release_tag: str | None = None,
) -> dict:
    """Select a single legacy ledger row using strictly one selector (release_id XOR release_tag)."""
    package_ledger._require_schema_v1(ledger)

    if (release_id is None) == (release_tag is None):
        raise LegacyFreezeError(
            "C3_INVALID_SELECTOR",
            "Specify exactly one of release_id or release_tag (not both and not neither)",
        )

    releases = ledger.get("releases")
    if not isinstance(releases, list) or not releases:
        raise LegacyFreezeError("C3_RELEASE_NOT_FOUND", "Ledger releases must be a non-empty list")

    if release_id is not None:
        if not _is_positive_int(release_id):
            raise LegacyFreezeError("C3_INVALID_SELECTOR", f"release_id must be a positive int, got {release_id!r}")
        matches = [row for row in releases if isinstance(row, dict) and row.get("releaseId") == release_id]
        selector_desc = f"releaseId={release_id}"
    else:
        if not _is_nonempty_str(release_tag):
            raise LegacyFreezeError("C3_INVALID_SELECTOR", f"release_tag must be a non-empty string, got {release_tag!r}")
        matches = [row for row in releases if isinstance(row, dict) and row.get("releaseTag") == release_tag]
        selector_desc = f"releaseTag={release_tag!r}"

    if not matches:
        raise LegacyFreezeError("C3_RELEASE_NOT_FOUND", f"No ledger row matches {selector_desc}")
    if len(matches) > 1:
        raise LegacyFreezeError("C3_AMBIGUOUS_RELEASE_SELECTOR", f"Multiple ledger rows match {selector_desc}")

    row = matches[0]
    _require_legacy_source(ledger, row)
    return row


def classify_authoritative_route(
    ledger: dict,
    row: dict,
    release_body: str | None,
    *,
    target_commitish: str | None = None,
) -> str:
    """Classify the authoritative route for a legacy release ('marker' or 'manual').

    Delegates marker parsing and cross-route rejection strictly to
    package_ledger.extract_provenance_marker (single source of truth).
    """
    src = _require_legacy_source(ledger, row)
    parsed = package_ledger.extract_provenance_marker(
        release_body,
        route="legacy",
        expected_repository=src.repository,
        expected_tag=row["releaseTag"],
        expected_extension=ledger["name"],
    )
    if parsed is None:
        return "manual"

    if target_commitish is not None:
        if not _is_commit_sha(target_commitish):
            raise LegacyFreezeError(
                "C3_MARKER_COMMIT_MISMATCH",
                f"Release target_commitish must be a 40-char lowercase hex SHA, got {target_commitish!r}",
            )
        if parsed["packagingCommit"] != target_commitish:
            raise LegacyFreezeError(
                "C3_MARKER_COMMIT_MISMATCH",
                f"Legacy marker packagingCommit {parsed['packagingCommit']} != "
                f"Release target_commitish {target_commitish}",
            )
    return "marker"


def _build_fixed_zip_inputs(row: dict, release_meta: dict) -> list[dict]:
    packages = row.get("packages")
    if not isinstance(packages, list) or not packages:
        raise LegacyFreezeError("C3_FIXED_INPUT_MISMATCH", "Ledger row must contain non-empty packages")

    assets = release_meta.get("assets")
    if not isinstance(assets, list) or not assets:
        raise LegacyFreezeError("C3_FIXED_INPUT_MISMATCH", "Release metadata must contain non-empty assets")

    assets_by_id: dict[int, dict] = {}
    assets_by_name: dict[str, dict] = {}
    for asset in assets:
        if type(asset) is not dict:
            raise LegacyFreezeError("C3_FIXED_INPUT_MISMATCH", "Release metadata asset must be an object")
        aid = asset.get("id")
        aname = asset.get("name")
        if not _is_positive_int(aid) or not _is_nonempty_str(aname):
            raise LegacyFreezeError("C3_FIXED_INPUT_MISMATCH", "Release asset missing valid id or name")
        if aid in assets_by_id or aname in assets_by_name:
            raise LegacyFreezeError("C3_FIXED_INPUT_MISMATCH", f"Duplicate Release asset id/name: {aname}")
        assets_by_id[aid] = asset
        assets_by_name[aname] = asset

    zips: list[dict] = []
    for pkg in packages:
        if type(pkg) is not dict:
            raise LegacyFreezeError("C3_FIXED_INPUT_MISMATCH", "Ledger package row must be an object")
        aid = pkg.get("assetId")
        aname = pkg.get("asset")
        sha = pkg.get("sha256")
        if not _is_positive_int(aid) or not _is_nonempty_str(aname) or not _is_sha256(sha):
            raise LegacyFreezeError("C3_FIXED_INPUT_MISMATCH", f"Invalid ledger package identity: {pkg!r}")
        by_id = assets_by_id.get(aid)
        by_name = assets_by_name.get(aname)
        if by_id is None or by_name is None or by_id is not by_name:
            raise LegacyFreezeError(
                "C3_FIXED_INPUT_MISMATCH",
                f"Release metadata lacks matching asset for assetId={aid}, asset={aname!r}",
            )
        size = by_id.get("size")
        if not _is_positive_int(size):
            raise LegacyFreezeError(
                "C3_FIXED_INPUT_MISMATCH",
                f"Release asset {aname!r} missing positive integer size",
            )
        api_digest = by_id.get("digest")
        if api_digest is not None and api_digest != f"sha256:{sha}":
            raise LegacyFreezeError(
                "C3_FIXED_INPUT_MISMATCH",
                f"Release asset {aname!r} API digest {api_digest!r} != ledger sha256:{sha}",
            )
        zips.append({
            "pgMajor": pkg["pgMajor"],
            "version": pkg["version"],
            "asset": aname,
            "assetId": aid,
            "sha256": sha,
            "sizeBytes": size,
        })
    return zips


def _validate_verification_object(verification: object, *, frozen: bool) -> None:
    if type(verification) is not dict:
        raise LegacyFreezeError(
            "C3_FROZEN_WITHOUT_VERIFICATION" if frozen else "C3_FREEZE_RECORD_INVALID",
            "verification must be a JSON object",
        )
    status = verification.get("status")
    if status not in (VERIFIED_ONCE_STATUS, NOT_VERIFIED_STATUS):
        raise LegacyFreezeError(
            "C3_FROZEN_WITHOUT_VERIFICATION" if frozen else "C3_FREEZE_RECORD_INVALID",
            f"Unsupported verification status: {status!r}",
        )
    if "historicalAdmissionCommit" in verification and verification["historicalAdmissionCommit"] is not None:
        if not _is_commit_sha(verification["historicalAdmissionCommit"]):
            raise LegacyFreezeError(
                "C3_FREEZE_RECORD_INVALID",
                "verification.historicalAdmissionCommit must be a 40-char lowercase hex SHA or null",
            )
    if frozen:
        entrypoint = verification.get("verifierEntrypoint")
        target_run = verification.get("targetRunRef")
        has_run_ref = _is_nonempty_str(target_run) or (type(target_run) is dict and bool(target_run))
        if status != VERIFIED_ONCE_STATUS or not _is_nonempty_str(entrypoint) or not has_run_ref:
            raise LegacyFreezeError(
                "C3_FROZEN_WITHOUT_VERIFICATION",
                "frozen=true requires verification.status == 'VERIFIED_ONCE' with verifierEntrypoint and targetRunRef",
            )


def build_freeze_record(
    ledger: dict,
    row: dict,
    release_meta: dict,
    *,
    route: str,
    marker: dict | None,
    verification: dict | None = None,
    frozen: bool = False,
) -> dict:
    """Build and self-validate an X-10 legacy release freeze record (schemaVersion 1)."""
    src = _require_legacy_source(ledger, row)

    if route not in ALLOWED_AUTHORITATIVE_ROUTES:
        raise LegacyFreezeError("C3_FREEZE_RECORD_INVALID", f"Invalid authoritative route: {route!r}")
    if type(release_meta) is not dict:
        raise LegacyFreezeError("C3_RELEASE_METADATA_MISMATCH", "release_meta must be a JSON object")
    if type(frozen) is not bool:
        raise LegacyFreezeError("C3_FREEZE_RECORD_INVALID", "frozen must be a boolean")

    if release_meta.get("id") != row.get("releaseId"):
        raise LegacyFreezeError(
            "C3_RELEASE_METADATA_MISMATCH",
            f"release_meta.id {release_meta.get('id')!r} != ledger releaseId {row.get('releaseId')!r}",
        )
    if release_meta.get("tag_name") != row.get("releaseTag"):
        raise LegacyFreezeError(
            "C3_RELEASE_METADATA_MISMATCH",
            f"release_meta.tag_name {release_meta.get('tag_name')!r} != ledger releaseTag {row.get('releaseTag')!r}",
        )
    if release_meta.get("draft") is True or release_meta.get("prerelease") is True:
        raise LegacyFreezeError(
            "C3_RELEASE_METADATA_MISMATCH",
            "Draft or prerelease cannot be frozen as an authoritative legacy release",
        )

    target_commitish = release_meta.get("target_commitish")
    if not _is_commit_sha(target_commitish):
        raise LegacyFreezeError(
            "C3_RELEASE_METADATA_MISMATCH",
            f"release_meta.target_commitish must be a 40-char lowercase hex SHA, got {target_commitish!r}",
        )

    if "body" in release_meta:
        detected_route = classify_authoritative_route(
            ledger,
            row,
            release_meta.get("body"),
            target_commitish=target_commitish,
        )
        if detected_route != route:
            raise LegacyFreezeError(
                "C3_FREEZE_RECORD_INVALID",
                f"Declared route '{route}' disagrees with Release body route '{detected_route}'",
            )

    if route == "marker":
        payload = _unwrap_marker_payload(marker)
        marker_commit = payload.get("packagingCommit")
        if not _is_commit_sha(marker_commit) or marker_commit != target_commitish:
            raise LegacyFreezeError(
                "C3_MARKER_COMMIT_MISMATCH",
                f"Legacy marker packagingCommit {marker_commit!r} != target_commitish {target_commitish!r}",
            )
        if payload.get("repository") is not None and payload.get("repository") != src.repository:
            raise LegacyFreezeError(
                "C3_FREEZE_RECORD_INVALID",
                f"Legacy marker repository {payload.get('repository')!r} != {src.repository!r}",
            )
        if payload.get("releaseTag") is not None and payload.get("releaseTag") != row["releaseTag"]:
            raise LegacyFreezeError(
                "C3_FREEZE_RECORD_INVALID",
                f"Legacy marker releaseTag {payload.get('releaseTag')!r} != {row['releaseTag']!r}",
            )
        auth_mode = payload.get("authorizationMode")
        approval = payload.get("approvalProvenance")
        if not _is_nonempty_str(auth_mode) or not _is_nonempty_str(approval):
            raise LegacyFreezeError(
                "C3_FREEZE_RECORD_INVALID",
                "Legacy marker must provide non-empty authorizationMode and approvalProvenance",
            )
        at_the_time_auth: dict[str, object] = {
            "route": "marker",
            "authorizationMode": auth_mode,
            "approvalProvenance": approval,
            "packagingCommit": marker_commit,
        }
        for field in _MARKER_AUTH_OPTIONAL_FIELDS:
            if field in payload and payload[field] is not None:
                at_the_time_auth[field] = payload[field]
    else:
        if marker is not None:
            raise LegacyFreezeError(
                "C3_FREEZE_RECORD_INVALID",
                "Manual authoritative route must not include a provenance marker",
            )
        at_the_time_auth = {
            "route": "manual",
            "authorizationMode": MANUAL_AUTHORIZATION_MODE,
            "approvalProvenance": MANUAL_APPROVAL_PROVENANCE,
            "targetCommitish": target_commitish,
        }

    zips = _build_fixed_zip_inputs(row, release_meta)

    if verification is None:
        admission = row.get("admission")
        hist_commit = admission.get("catalogCommit") if isinstance(admission, dict) else None
        verification_obj: dict[str, object] = {
            "status": NOT_VERIFIED_STATUS,
            "verifierEntrypoint": None,
            "targetRunRef": None,
            "historicalAdmissionCommit": hist_commit,
        }
    else:
        verification_obj = copy.deepcopy(verification)

    record = {
        "schemaVersion": FREEZE_RECORD_SCHEMA_VERSION,
        "recordType": FREEZE_RECORD_TYPE,
        "extension": ledger["name"],
        "repository": src.repository,
        "repositoryId": src.repository_id,
        "releaseId": row["releaseId"],
        "releaseTag": row["releaseTag"],
        "publishedAt": row["publishedAt"],
        "targetCommitish": target_commitish,
        "authoritativeRoute": route,
        "fixedInputs": {
            "checksumsAsset": row["checksumsAsset"],
            "zips": zips,
        },
        "atTheTimeAuthorization": at_the_time_auth,
        "verification": verification_obj,
        "frozen": frozen,
    }
    validate_freeze_record(record, ledger)
    return record


def validate_freeze_record(record: dict, ledger: dict) -> None:
    """Validate an X-10 legacy release freeze record against its package ledger (fail-closed)."""
    package_ledger._require_schema_v1(ledger)
    if type(record) is not dict:
        raise LegacyFreezeError("C3_FREEZE_RECORD_INVALID", "Freeze record must be a JSON object")

    if type(record.get("schemaVersion")) is not int or record["schemaVersion"] != FREEZE_RECORD_SCHEMA_VERSION:
        raise LegacyFreezeError(
            "C3_FREEZE_RECORD_INVALID",
            f"Unsupported freeze record schemaVersion: {record.get('schemaVersion')!r}",
        )
    if record.get("recordType") != FREEZE_RECORD_TYPE:
        raise LegacyFreezeError(
            "C3_FREEZE_RECORD_INVALID",
            f"Unexpected freeze recordType: {record.get('recordType')!r}",
        )
    if record.get("extension") != ledger.get("name"):
        raise LegacyFreezeError(
            "C3_FREEZE_RECORD_INVALID",
            f"Freeze record extension {record.get('extension')!r} != ledger name {ledger.get('name')!r}",
        )

    row_by_id = select_legacy_release(ledger, release_id=record.get("releaseId"))
    row_by_tag = select_legacy_release(ledger, release_tag=record.get("releaseTag"))
    if row_by_id is not row_by_tag:
        raise LegacyFreezeError(
            "C3_AMBIGUOUS_RELEASE_SELECTOR",
            "Freeze record releaseId and releaseTag refer to different ledger rows",
        )
    row = row_by_id
    src = _require_legacy_source(ledger, row)

    if record.get("repository") != src.repository or record.get("repositoryId") != src.repository_id:
        raise LegacyFreezeError(
            "C3_FREEZE_RECORD_INVALID",
            f"Freeze record repository ({record.get('repository')!r}, {record.get('repositoryId')!r}) "
            f"!= ledger source ({src.repository!r}, {src.repository_id!r})",
        )
    if record.get("publishedAt") != row.get("publishedAt"):
        raise LegacyFreezeError(
            "C3_FREEZE_RECORD_INVALID",
            f"Freeze record publishedAt {record.get('publishedAt')!r} != ledger {row.get('publishedAt')!r}",
        )

    target_commitish = record.get("targetCommitish")
    if not _is_commit_sha(target_commitish):
        raise LegacyFreezeError(
            "C3_FREEZE_RECORD_INVALID",
            f"Freeze record targetCommitish must be a 40-char lowercase hex SHA, got {target_commitish!r}",
        )

    route = record.get("authoritativeRoute")
    if route not in ALLOWED_AUTHORITATIVE_ROUTES:
        raise LegacyFreezeError("C3_FREEZE_RECORD_INVALID", f"Invalid authoritativeRoute: {route!r}")

    auth = record.get("atTheTimeAuthorization")
    if type(auth) is not dict or auth.get("route") != route:
        raise LegacyFreezeError(
            "C3_FREEZE_RECORD_INVALID",
            "atTheTimeAuthorization must be an object matching authoritativeRoute",
        )
    if not _is_nonempty_str(auth.get("authorizationMode")) or not _is_nonempty_str(auth.get("approvalProvenance")):
        raise LegacyFreezeError(
            "C3_FREEZE_RECORD_INVALID",
            "atTheTimeAuthorization must contain non-empty authorizationMode and approvalProvenance",
        )
    if route == "marker":
        if auth.get("packagingCommit") != target_commitish:
            raise LegacyFreezeError(
                "C3_MARKER_COMMIT_MISMATCH",
                f"atTheTimeAuthorization.packagingCommit {auth.get('packagingCommit')!r} != {target_commitish!r}",
            )
    else:
        if (
            auth.get("authorizationMode") != MANUAL_AUTHORIZATION_MODE
            or auth.get("approvalProvenance") != MANUAL_APPROVAL_PROVENANCE
            or auth.get("targetCommitish") != target_commitish
        ):
            raise LegacyFreezeError(
                "C3_FREEZE_RECORD_INVALID",
                "Manual atTheTimeAuthorization fields do not match fixed manual contract",
            )

    fixed_inputs = record.get("fixedInputs")
    if type(fixed_inputs) is not dict:
        raise LegacyFreezeError("C3_FIXED_INPUT_MISMATCH", "fixedInputs must be a JSON object")
    if fixed_inputs.get("checksumsAsset") != row.get("checksumsAsset"):
        raise LegacyFreezeError(
            "C3_FIXED_INPUT_MISMATCH",
            f"fixedInputs.checksumsAsset {fixed_inputs.get('checksumsAsset')!r} != {row.get('checksumsAsset')!r}",
        )

    zips = fixed_inputs.get("zips")
    packages = row.get("packages")
    if not isinstance(zips, list) or not zips or not isinstance(packages, list) or not packages:
        raise LegacyFreezeError("C3_FIXED_INPUT_MISMATCH", "fixedInputs.zips and ledger packages must be non-empty")

    expected_by_key: dict[tuple[str, str, str, int, str], dict] = {}
    for pkg in packages:
        key = (pkg["pgMajor"], pkg["version"], pkg["asset"], pkg["assetId"], pkg["sha256"])
        expected_by_key[key] = pkg

    observed_keys: set[tuple[str, str, str, int, str]] = set()
    for item in zips:
        if type(item) is not dict:
            raise LegacyFreezeError("C3_FIXED_INPUT_MISMATCH", "fixedInputs.zips entry must be an object")
        if not _is_positive_int(item.get("sizeBytes")):
            raise LegacyFreezeError("C3_FIXED_INPUT_MISMATCH", f"Invalid sizeBytes on zip entry: {item!r}")
        key = (
            item.get("pgMajor"),
            item.get("version"),
            item.get("asset"),
            item.get("assetId"),
            item.get("sha256"),
        )
        if key in observed_keys:
            raise LegacyFreezeError("C3_FIXED_INPUT_MISMATCH", f"Duplicate zip entry in fixedInputs: {key!r}")
        observed_keys.add(key)

    if observed_keys != set(expected_by_key):
        raise LegacyFreezeError(
            "C3_FIXED_INPUT_MISMATCH",
            "fixedInputs.zips does not exactly match ledger row packages",
        )

    frozen = record.get("frozen")
    if type(frozen) is not bool:
        raise LegacyFreezeError("C3_FREEZE_RECORD_INVALID", "frozen must be a boolean")
    _validate_verification_object(record.get("verification"), frozen=frozen)
