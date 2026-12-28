#!/usr/bin/env python3
"""Common real-feed connector for pgextwin CLI list / verify / download paths.

Reads real pgextwin feed/catalog/registry schemas directly without fabricating
missing or undetermined values (absent fields stay ``None`` / JSON ``null``):
  - ``pgextwin-signed-catalog-feed/v4`` (pgextwin/catalog unified feed v4)
  - ``pgextwin.catalog.feed/v1`` (pgextwin/catalog-clean-candidate feed-v1)
  - ``pgextwin.registry-preparation/v1`` (staging registry materialization)
  - ``pgextwin.signed-feed-candidate/v1`` (staging unsigned candidate feed)

Verification scope is strictly non-signature integrity (file existence, schema
structure, safety flags, byte size bounds, HTTPS URL format, and SHA-256 digest
matching). Cryptographic signature verification is intentionally out of scope.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
from contextlib import redirect_stderr
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from candidate_feed_consumer import CandidateConsumerError, sha256_file
from candidate_feed_downloader import (
    DEFAULT_MAX_ASSET_BYTES,
    DEFAULT_TIMEOUT_SECONDS,
    CandidateDownloadError,
    fetch_candidate_file,
)

SUPPORTED_REAL_SCHEMAS: frozenset[str] = frozenset(
    {
        "pgextwin-signed-catalog-feed/v4",
        "pgextwin.catalog.feed/v1",
        "pgextwin.registry-preparation/v1",
        "pgextwin.signed-feed-candidate/v1",
    }
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_HTTPS_RE = re.compile(r"^https://[^\s]+$")

EXIT_OK = 0
EXIT_USAGE_ERROR = 2
EXIT_NOT_FOUND = 3
EXIT_VERIFICATION_ERROR = 4
EXIT_DOWNLOAD_ERROR = 5


class RealFeedError(CandidateConsumerError):
    """Base error for real-feed connector operations."""

    def __init__(self, message: str, *, code: str, exit_code: int) -> None:
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code


@dataclass(frozen=True)
class RealFeedPackage:
    """Normalized package record; fields absent in the source feed remain None."""

    extension: str
    pgMajor: int | None
    version: str | None
    releaseTag: str | None
    assetName: str | None
    downloadUrl: str | None
    sha256: str | None
    bytes: int | None
    origin: str | None
    zipProfile: str | None
    license: str | None
    repository: str | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RealFeedDocument:
    """Normalized representation of a real pgextwin feed document."""

    schemaVersion: str
    sourcePath: str
    feedSha256: str
    feedBytes: int
    repository: str | None
    catalogCommit: str | None
    supportedPgMajors: list[int]
    verificationLevel: str | None
    extensionSignatureVerified: bool | None
    publicationAuthorized: bool | None
    installAuthorized: bool | None
    packages: list[RealFeedPackage]


def _validate_optional_sha256(value: Any, *, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        raise RealFeedError(
            f"invalid sha256 format in {field_name}",
            code="INVALID_FEED_HASH",
            exit_code=EXIT_VERIFICATION_ERROR,
        )
    return value


def _validate_optional_https_url(value: Any, *, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _HTTPS_RE.match(value):
        raise RealFeedError(
            f"invalid https downloadUrl in {field_name}",
            code="INVALID_FEED_URL",
            exit_code=EXIT_VERIFICATION_ERROR,
        )
    return value


def _validate_optional_bytes(value: Any, *, field_name: str) -> int | None:
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise RealFeedError(
            f"invalid byte size in {field_name}",
            code="INVALID_FEED_SIZE",
            exit_code=EXIT_VERIFICATION_ERROR,
        )
    return value


def _parse_pg_major(raw: Any, *, field_name: str) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool):
        raise RealFeedError(
            f"invalid pgMajor in {field_name}",
            code="INVALID_FEED_SCHEMA",
            exit_code=EXIT_VERIFICATION_ERROR,
        )
    if isinstance(raw, int):
        major = raw
    elif isinstance(raw, str) and raw.isdigit():
        major = int(raw)
    else:
        raise RealFeedError(
            f"invalid pgMajor in {field_name}: {raw!r}",
            code="INVALID_FEED_SCHEMA",
            exit_code=EXIT_VERIFICATION_ERROR,
        )
    if major < 14 or major > 32:
        raise RealFeedError(
            f"out-of-range pgMajor in {field_name}: {major}",
            code="INVALID_FEED_SCHEMA",
            exit_code=EXIT_VERIFICATION_ERROR,
        )
    return major


def _check_safety_flags(data: dict[str, Any], *, require_all: bool) -> tuple[bool | None, bool | None, bool | None]:
    ext_sig = data.get("extensionSignatureVerified")
    pub_auth = data.get("publicationAuthorized")
    inst_auth = data.get("installAuthorized")
    if require_all:
        if ext_sig is not False or pub_auth is not False or inst_auth is not False:
            raise RealFeedError(
                "feed safety flags must be explicitly false (extensionSignatureVerified, publicationAuthorized, installAuthorized)",
                code="UNSAFE_FEED_FLAGS",
                exit_code=EXIT_VERIFICATION_ERROR,
            )
    else:
        if pub_auth is True or inst_auth is True:
            raise RealFeedError(
                "feed unexpectedly claims publicationAuthorized or installAuthorized",
                code="UNSAFE_FEED_FLAGS",
                exit_code=EXIT_VERIFICATION_ERROR,
            )
    return ext_sig, pub_auth, inst_auth


def _parse_catalog_feed_v4(data: dict[str, Any], *, feed_path: Path, feed_sha: str, feed_bytes: int) -> RealFeedDocument:
    repo = data.get("repository")
    commit = data.get("catalogCommit")
    if not isinstance(repo, str) or not repo:
        raise RealFeedError("missing repository in catalog-feed-v4", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)
    if not isinstance(commit, str) or not _COMMIT_RE.match(commit):
        raise RealFeedError("invalid catalogCommit in catalog-feed-v4", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)

    ext_sig, pub_auth, inst_auth = _check_safety_flags(data, require_all=True)

    raw_majors = data.get("postgresqlMajors")
    if not isinstance(raw_majors, list) or not raw_majors:
        raise RealFeedError("missing postgresqlMajors in catalog-feed-v4", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)
    majors = [_parse_pg_major(m, field_name="postgresqlMajors") for m in raw_majors]
    opt_major = _parse_pg_major(data.get("optionalPostgresqlMajor"), field_name="optionalPostgresqlMajor")
    supported_majors = sorted({m for m in majors if m is not None} | ({opt_major} if opt_major is not None else set()))

    extensions = data.get("extensions")
    if not isinstance(extensions, list) or not extensions:
        raise RealFeedError("missing extensions list in catalog-feed-v4", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)

    packages: list[RealFeedPackage] = []
    for ext_entry in extensions:
        if not isinstance(ext_entry, dict) or not isinstance(ext_entry.get("extension"), str):
            raise RealFeedError("malformed extension entry in catalog-feed-v4", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)
        ext_name = ext_entry["extension"]
        releases = ext_entry.get("releases")
        if not isinstance(releases, list):
            raise RealFeedError(f"missing releases for {ext_name}", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)
        for rel in releases:
            if not isinstance(rel, dict):
                raise RealFeedError(f"malformed release entry for {ext_name}", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)
            rel_tag = rel.get("releaseTag")
            rel_repo = rel.get("repository")
            rel_origin = rel.get("origin") or ext_entry.get("origin")
            rel_pkgs = rel.get("packages")
            if not isinstance(rel_pkgs, list):
                raise RealFeedError(f"missing packages list for {ext_name}", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)
            for pkg in rel_pkgs:
                if not isinstance(pkg, dict):
                    raise RealFeedError(f"malformed package entry for {ext_name}", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)
                lic_obj = pkg.get("license")
                lic_name = lic_obj.get("name") if isinstance(lic_obj, dict) else (lic_obj if isinstance(lic_obj, str) else None)
                packages.append(
                    RealFeedPackage(
                        extension=ext_name,
                        pgMajor=_parse_pg_major(pkg.get("pgMajor"), field_name=f"{ext_name}.pgMajor"),
                        version=pkg.get("version") if isinstance(pkg.get("version"), str) else None,
                        releaseTag=rel_tag if isinstance(rel_tag, str) else None,
                        assetName=pkg.get("asset") if isinstance(pkg.get("asset"), str) else None,
                        downloadUrl=_validate_optional_https_url(pkg.get("downloadUrl"), field_name=f"{ext_name}.downloadUrl"),
                        sha256=_validate_optional_sha256(pkg.get("sha256"), field_name=f"{ext_name}.sha256"),
                        bytes=_validate_optional_bytes(pkg.get("bytes"), field_name=f"{ext_name}.bytes"),
                        origin=pkg.get("origin") if isinstance(pkg.get("origin"), str) else (rel_origin if isinstance(rel_origin, str) else None),
                        zipProfile=pkg.get("zipProfile") if isinstance(pkg.get("zipProfile"), str) else None,
                        license=lic_name,
                        repository=rel_repo if isinstance(rel_repo, str) else None,
                    )
                )

    return RealFeedDocument(
        schemaVersion="pgextwin-signed-catalog-feed/v4",
        sourcePath=str(feed_path),
        feedSha256=feed_sha,
        feedBytes=feed_bytes,
        repository=repo,
        catalogCommit=commit,
        supportedPgMajors=supported_majors,
        verificationLevel=data.get("verificationLevel") if isinstance(data.get("verificationLevel"), str) else None,
        extensionSignatureVerified=ext_sig,
        publicationAuthorized=pub_auth,
        installAuthorized=inst_auth,
        packages=packages,
    )


def _parse_catalog_feed_v1(data: dict[str, Any], *, feed_path: Path, feed_sha: str, feed_bytes: int) -> RealFeedDocument:
    repo = data.get("repository")
    commit = data.get("catalogCommit")
    if repo != "pgextwin/catalog":
        raise RealFeedError("unexpected repository in feed-v1", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)
    if not isinstance(commit, str) or not _COMMIT_RE.match(commit):
        raise RealFeedError("invalid catalogCommit in feed-v1", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)

    ext_sig, pub_auth, inst_auth = _check_safety_flags(data, require_all=True)

    raw_majors = data.get("supportedPgMajors")
    if not isinstance(raw_majors, list) or not raw_majors:
        raise RealFeedError("missing supportedPgMajors in feed-v1", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)
    supported_majors = sorted({m for m in (_parse_pg_major(x, field_name="supportedPgMajors") for x in raw_majors) if m is not None})

    items = data.get("items")
    if not isinstance(items, list):
        raise RealFeedError("missing items list in feed-v1", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)

    packages: list[RealFeedPackage] = []
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise RealFeedError("malformed item in feed-v1", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)
        name = item["name"]
        packages.append(
            RealFeedPackage(
                extension=name,
                pgMajor=_parse_pg_major(item.get("pgMajor"), field_name=f"{name}.pgMajor"),
                version=item.get("version") if isinstance(item.get("version"), str) else None,
                releaseTag=item.get("releaseTag") if isinstance(item.get("releaseTag"), str) else None,
                assetName=item.get("assetName") if isinstance(item.get("assetName"), str) else None,
                downloadUrl=_validate_optional_https_url(item.get("downloadUrl"), field_name=f"{name}.downloadUrl"),
                sha256=_validate_optional_sha256(item.get("sha256"), field_name=f"{name}.sha256"),
                bytes=_validate_optional_bytes(item.get("bytes"), field_name=f"{name}.bytes"),
                origin=item.get("origin") if isinstance(item.get("origin"), str) else None,
                zipProfile=item.get("zipProfile") if isinstance(item.get("zipProfile"), str) else None,
                license=item.get("license") if isinstance(item.get("license"), str) else None,
                repository=item.get("githubRepository") if isinstance(item.get("githubRepository"), str) else None,
            )
        )

    return RealFeedDocument(
        schemaVersion="pgextwin.catalog.feed/v1",
        sourcePath=str(feed_path),
        feedSha256=feed_sha,
        feedBytes=feed_bytes,
        repository=repo,
        catalogCommit=commit,
        supportedPgMajors=supported_majors,
        verificationLevel=data.get("verificationLevel") if isinstance(data.get("verificationLevel"), str) else None,
        extensionSignatureVerified=ext_sig,
        publicationAuthorized=pub_auth,
        installAuthorized=inst_auth,
        packages=packages,
    )


def _parse_registry_preparation_v1(data: dict[str, Any], *, feed_path: Path, feed_sha: str, feed_bytes: int) -> RealFeedDocument:
    ext_sig, pub_auth, inst_auth = _check_safety_flags(data, require_all=False)
    raw_packages = data.get("packages")
    if not isinstance(raw_packages, list) or not raw_packages:
        raise RealFeedError("missing packages in registry-preparation/v1", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)

    majors_seen: set[int] = set()
    packages: list[RealFeedPackage] = []
    for pkg in raw_packages:
        if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
            raise RealFeedError("malformed package in registry-preparation/v1", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)
        name = pkg["name"]
        slots = pkg.get("slots")
        if not isinstance(slots, list):
            raise RealFeedError(f"missing slots for {name}", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)
        for slot in slots:
            if not isinstance(slot, dict):
                raise RealFeedError(f"malformed slot for {name}", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)
            major = _parse_pg_major(slot.get("pgMajor"), field_name=f"{name}.pgMajor")
            if major is not None:
                majors_seen.add(major)
            ra = slot.get("releaseAsset")
            if ra is not None and not isinstance(ra, dict):
                raise RealFeedError(f"malformed releaseAsset for {name}", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)
            packages.append(
                RealFeedPackage(
                    extension=name,
                    pgMajor=major,
                    version=ra.get("version") if isinstance(ra, dict) and isinstance(ra.get("version"), str) else None,
                    releaseTag=ra.get("releaseTag") if isinstance(ra, dict) and isinstance(ra.get("releaseTag"), str) else None,
                    assetName=ra.get("assetName") if isinstance(ra, dict) and isinstance(ra.get("assetName"), str) else None,
                    downloadUrl=_validate_optional_https_url(ra.get("downloadUrl") if isinstance(ra, dict) else None, field_name=f"{name}.downloadUrl"),
                    sha256=_validate_optional_sha256(ra.get("sha256") if isinstance(ra, dict) else None, field_name=f"{name}.sha256"),
                    bytes=_validate_optional_bytes(ra.get("bytes") if isinstance(ra, dict) else None, field_name=f"{name}.bytes"),
                    origin="central",
                    zipProfile=None,
                    license=None,
                    repository=None,
                )
            )

    source = data.get("source")
    build_head = source.get("buildHead") if isinstance(source, dict) and isinstance(source.get("buildHead"), str) else None
    return RealFeedDocument(
        schemaVersion="pgextwin.registry-preparation/v1",
        sourcePath=str(feed_path),
        feedSha256=feed_sha,
        feedBytes=feed_bytes,
        repository="pgextwin/pgextwin-build-staging",
        catalogCommit=build_head,
        supportedPgMajors=sorted(majors_seen),
        verificationLevel=data.get("status") if isinstance(data.get("status"), str) else None,
        extensionSignatureVerified=ext_sig,
        publicationAuthorized=pub_auth,
        installAuthorized=inst_auth,
        packages=packages,
    )


def _parse_signed_feed_candidate_v1(data: dict[str, Any], *, feed_path: Path, feed_sha: str, feed_bytes: int) -> RealFeedDocument:
    ext_sig, pub_auth, inst_auth = _check_safety_flags(data, require_all=True)
    raw_majors = data.get("supportedPgMajors")
    if not isinstance(raw_majors, list) or not raw_majors:
        raise RealFeedError("missing supportedPgMajors in signed-feed-candidate/v1", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)
    supported_majors = sorted({m for m in (_parse_pg_major(x, field_name="supportedPgMajors") for x in raw_majors) if m is not None})

    entries = data.get("entries")
    if not isinstance(entries, list) or not entries:
        raise RealFeedError("missing entries in signed-feed-candidate/v1", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)

    packages: list[RealFeedPackage] = []
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            raise RealFeedError("malformed entry in signed-feed-candidate/v1", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)
        name = entry["name"]
        entry_majors = entry.get("pgMajors")
        if not isinstance(entry_majors, list) or not entry_majors:
            raise RealFeedError(f"missing pgMajors for {name}", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)
        rel_tag = entry.get("officialReleaseTag")
        asset_url = _validate_optional_https_url(entry.get("officialAssetUrl"), field_name=f"{name}.officialAssetUrl")
        asset_sha = _validate_optional_sha256(entry.get("officialAssetSha256"), field_name=f"{name}.officialAssetSha256")
        for raw_m in entry_majors:
            major = _parse_pg_major(raw_m, field_name=f"{name}.pgMajors")
            packages.append(
                RealFeedPackage(
                    extension=name,
                    pgMajor=major,
                    version=None,
                    releaseTag=rel_tag if isinstance(rel_tag, str) else None,
                    assetName=None,
                    downloadUrl=asset_url,
                    sha256=asset_sha,
                    bytes=None,
                    origin="central",
                    zipProfile=None,
                    license=None,
                    repository=data.get("catalogRepository") if isinstance(data.get("catalogRepository"), str) else None,
                )
            )

    evidence = data.get("candidateBuildEvidence")
    src_head = evidence.get("sourceHead") if isinstance(evidence, dict) and isinstance(evidence.get("sourceHead"), str) else None
    return RealFeedDocument(
        schemaVersion="pgextwin.signed-feed-candidate/v1",
        sourcePath=str(feed_path),
        feedSha256=feed_sha,
        feedBytes=feed_bytes,
        repository=data.get("catalogRepository") if isinstance(data.get("catalogRepository"), str) else None,
        catalogCommit=src_head,
        supportedPgMajors=supported_majors,
        verificationLevel=data.get("verificationLevel") if isinstance(data.get("verificationLevel"), str) else None,
        extensionSignatureVerified=ext_sig,
        publicationAuthorized=pub_auth,
        installAuthorized=inst_auth,
        packages=packages,
    )


def load_real_feed(feed_path: Path) -> RealFeedDocument:
    """Load and structurally validate a real pgextwin feed document."""
    if not feed_path.is_file():
        raise RealFeedError(
            f"feed file not found: {feed_path}",
            code="FEED_NOT_FOUND",
            exit_code=EXIT_NOT_FOUND,
        )
    raw_bytes = feed_path.read_bytes()
    feed_sha = hashlib.sha256(raw_bytes).hexdigest()
    feed_bytes = len(raw_bytes)
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RealFeedError(
            f"failed to parse feed JSON: {exc}",
            code="INVALID_FEED_JSON",
            exit_code=EXIT_VERIFICATION_ERROR,
        ) from exc

    if not isinstance(data, dict):
        raise RealFeedError("feed root must be a JSON object", code="INVALID_FEED_SCHEMA", exit_code=EXIT_VERIFICATION_ERROR)

    schema = data.get("schemaVersion")
    if schema not in SUPPORTED_REAL_SCHEMAS:
        raise RealFeedError(
            f"unsupported schemaVersion: {schema!r}",
            code="UNSUPPORTED_FEED_SCHEMA",
            exit_code=EXIT_VERIFICATION_ERROR,
        )

    if schema == "pgextwin-signed-catalog-feed/v4":
        return _parse_catalog_feed_v4(data, feed_path=feed_path, feed_sha=feed_sha, feed_bytes=feed_bytes)
    if schema == "pgextwin.catalog.feed/v1":
        return _parse_catalog_feed_v1(data, feed_path=feed_path, feed_sha=feed_sha, feed_bytes=feed_bytes)
    if schema == "pgextwin.registry-preparation/v1":
        return _parse_registry_preparation_v1(data, feed_path=feed_path, feed_sha=feed_sha, feed_bytes=feed_bytes)
    return _parse_signed_feed_candidate_v1(data, feed_path=feed_path, feed_sha=feed_sha, feed_bytes=feed_bytes)


def _select_package(doc: RealFeedDocument, *, extension: str, pg_major: int) -> RealFeedPackage:
    matches = [p for p in doc.packages if p.extension == extension and p.pgMajor == pg_major]
    if not matches:
        raise RealFeedError(
            f"package not found in real feed: extension={extension!r}, pgMajor={pg_major}",
            code="PACKAGE_NOT_FOUND",
            exit_code=EXIT_NOT_FOUND,
        )
    return matches[0]


def list_real_feed(
    feed_path: Path,
    *,
    extension: str | None = None,
    pg_major: int | None = None,
) -> dict[str, Any]:
    """List packages from a real feed via the shared loader."""
    doc = load_real_feed(feed_path)
    selected = [
        p
        for p in doc.packages
        if (extension is None or p.extension == extension)
        and (pg_major is None or p.pgMajor == pg_major)
    ]
    selected.sort(key=lambda p: (p.extension, p.pgMajor or 0, p.releaseTag or ""))
    unique_exts = sorted({p.extension for p in selected})
    return {
        "ok": True,
        "schemaVersion": doc.schemaVersion,
        "repository": doc.repository,
        "catalogCommit": doc.catalogCommit,
        "feedSha256": doc.feedSha256,
        "feedBytes": doc.feedBytes,
        "verificationMode": "non_signature_integrity_only",
        "signatureVerified": False,
        "extensionCount": len(unique_exts),
        "packageCount": len(selected),
        "packages": [p.to_dict() for p in selected],
    }


def verify_real_feed(
    feed_path: Path,
    *,
    asset_path: Path | None = None,
    extension: str | None = None,
    pg_major: int | None = None,
) -> dict[str, Any]:
    """Verify real-feed non-signature integrity and optionally an asset file against it."""
    doc = load_real_feed(feed_path)
    unique_exts = sorted({p.extension for p in doc.packages})
    determined_hashes = sum(1 for p in doc.packages if p.sha256 is not None)
    determined_urls = sum(1 for p in doc.packages if p.downloadUrl is not None)

    result: dict[str, Any] = {
        "ok": True,
        "schemaVersion": doc.schemaVersion,
        "repository": doc.repository,
        "catalogCommit": doc.catalogCommit,
        "feedSha256": doc.feedSha256,
        "feedBytes": doc.feedBytes,
        "supportedPgMajors": doc.supportedPgMajors,
        "verificationMode": "non_signature_integrity_only",
        "signatureVerified": False,
        "extensionSignatureVerified": doc.extensionSignatureVerified,
        "publicationAuthorized": doc.publicationAuthorized,
        "installAuthorized": doc.installAuthorized,
        "extensionCount": len(unique_exts),
        "packageCount": len(doc.packages),
        "determinedHashCount": determined_hashes,
        "determinedUrlCount": determined_urls,
        "assetVerification": None,
    }

    if asset_path is not None:
        if not extension or pg_major is None:
            raise RealFeedError(
                "asset verification requires both extension and pg_major",
                code="USAGE_ERROR",
                exit_code=EXIT_USAGE_ERROR,
            )
        pkg = _select_package(doc, extension=extension, pg_major=pg_major)
        if not asset_path.is_file():
            raise RealFeedError(
                f"asset file not found: {asset_path}",
                code="ASSET_NOT_FOUND",
                exit_code=EXIT_NOT_FOUND,
            )
        if pkg.sha256 is None:
            raise RealFeedError(
                f"asset sha256 is undetermined (null) in feed for {extension} PG{pg_major}",
                code="UNDETERMINED_ASSET_HASH",
                exit_code=EXIT_VERIFICATION_ERROR,
            )
        actual_bytes = asset_path.stat().st_size
        if pkg.bytes is not None and actual_bytes != pkg.bytes:
            raise RealFeedError(
                f"asset byte size mismatch: expected {pkg.bytes}, got {actual_bytes}",
                code="ASSET_SIZE_MISMATCH",
                exit_code=EXIT_VERIFICATION_ERROR,
            )
        actual_sha = sha256_file(asset_path)
        if actual_sha != pkg.sha256:
            raise RealFeedError(
                f"asset sha256 mismatch: expected {pkg.sha256}, got {actual_sha}",
                code="ASSET_HASH_MISMATCH",
                exit_code=EXIT_VERIFICATION_ERROR,
            )
        result["assetVerification"] = {
            "extension": extension,
            "pgMajor": pg_major,
            "assetPath": str(asset_path),
            "expectedSha256": pkg.sha256,
            "actualSha256": actual_sha,
            "expectedBytes": pkg.bytes,
            "actualBytes": actual_bytes,
            "matched": True,
        }

    return result


def download_from_real_feed(
    feed_path: Path,
    *,
    extension: str,
    pg_major: int,
    dest_dir: Path,
    url_override: str | None = None,
    allowed_hosts: frozenset[str] | None = None,
    allow_loopback_http: bool = False,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int = DEFAULT_MAX_ASSET_BYTES,
) -> dict[str, Any]:
    """Download an extension asset resolved from a real feed and verify size/SHA-256."""
    doc = load_real_feed(feed_path)
    pkg = _select_package(doc, extension=extension, pg_major=pg_major)

    if pkg.downloadUrl is None or pkg.sha256 is None:
        raise RealFeedError(
            f"release asset downloadUrl/sha256 is undetermined (null) in feed for {extension} PG{pg_major}",
            code="UNDETERMINED_RELEASE_ASSET",
            exit_code=EXIT_DOWNLOAD_ERROR,
        )

    effective_url = url_override if url_override is not None else pkg.downloadUrl
    filename = pkg.assetName or f"{extension}-pg{pg_major}-windows-x64.zip"
    if "/" in filename or "\\" in filename or ".." in filename:
        raise RealFeedError(
            f"unsafe assetName in feed: {filename!r}",
            code="UNSAFE_ASSET_NAME",
            exit_code=EXIT_VERIFICATION_ERROR,
        )

    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_path = dest_dir / filename

    try:
        fetch_meta = fetch_candidate_file(
            effective_url,
            dest_path,
            allowed_hosts=allowed_hosts,
            max_bytes=max_bytes,
            timeout_seconds=timeout_seconds,
            allow_loopback_http=allow_loopback_http,
        )
    except CandidateDownloadError as exc:
        raise RealFeedError(str(exc), code="DOWNLOAD_FAILED", exit_code=EXIT_DOWNLOAD_ERROR) from exc

    actual_bytes = dest_path.stat().st_size
    actual_sha = sha256_file(dest_path)

    if pkg.bytes is not None and actual_bytes != pkg.bytes:
        dest_path.unlink(missing_ok=True)
        raise RealFeedError(
            f"downloaded asset byte size mismatch: expected {pkg.bytes}, got {actual_bytes}",
            code="ASSET_SIZE_MISMATCH",
            exit_code=EXIT_VERIFICATION_ERROR,
        )
    if actual_sha != pkg.sha256:
        dest_path.unlink(missing_ok=True)
        raise RealFeedError(
            f"downloaded asset sha256 mismatch: expected {pkg.sha256}, got {actual_sha}",
            code="ASSET_HASH_MISMATCH",
            exit_code=EXIT_VERIFICATION_ERROR,
        )

    return {
        "ok": True,
        "schemaVersion": doc.schemaVersion,
        "verificationMode": "non_signature_integrity_only",
        "signatureVerified": False,
        "extension": extension,
        "pgMajor": pg_major,
        "releaseTag": pkg.releaseTag,
        "assetName": filename,
        "feedDownloadUrl": pkg.downloadUrl,
        "fetchedUrl": fetch_meta["url"],
        "destPath": str(dest_path),
        "expectedBytes": pkg.bytes,
        "actualBytes": actual_bytes,
        "expectedSha256": pkg.sha256,
        "actualSha256": actual_sha,
    }


class _NonExitingParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise RealFeedError(message, code="USAGE_ERROR", exit_code=EXIT_USAGE_ERROR)


def _build_parser() -> _NonExitingParser:
    parser = _NonExitingParser(prog="pgextwin-real-feed", add_help=True)
    parser.add_argument("--json", action="store_true", dest="json_output")
    sub = parser.add_subparsers(dest="command")

    p_list = sub.add_parser("list")
    p_list.add_argument("--feed", required=True)
    p_list.add_argument("--extension", default=None)
    p_list.add_argument("--pg-major", type=int, default=None)
    p_list.add_argument("--json", action="store_true", dest="json_output")

    p_verify = sub.add_parser("verify")
    p_verify.add_argument("--feed", required=True)
    p_verify.add_argument("--asset", default=None)
    p_verify.add_argument("--extension", default=None)
    p_verify.add_argument("--pg-major", type=int, default=None)
    p_verify.add_argument("--json", action="store_true", dest="json_output")

    p_dl = sub.add_parser("download")
    p_dl.add_argument("--feed", required=True)
    p_dl.add_argument("--extension", required=True)
    p_dl.add_argument("--pg-major", type=int, required=True)
    p_dl.add_argument("--dest-dir", required=True)
    p_dl.add_argument("--url-override", default=None)
    p_dl.add_argument("--allow-loopback-http", action="store_true")
    p_dl.add_argument("--json", action="store_true", dest="json_output")

    return parser


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    wants_json = "--json" in args_list
    parser = _build_parser()

    try:
        with redirect_stderr(io.StringIO()):
            args = parser.parse_args(args_list)
        if not args.command:
            raise RealFeedError("missing subcommand (list, verify, download)", code="USAGE_ERROR", exit_code=EXIT_USAGE_ERROR)

        if args.command == "list":
            payload = list_real_feed(
                Path(args.feed),
                extension=args.extension,
                pg_major=args.pg_major,
            )
        elif args.command == "verify":
            payload = verify_real_feed(
                Path(args.feed),
                asset_path=Path(args.asset) if args.asset else None,
                extension=args.extension,
                pg_major=args.pg_major,
            )
        elif args.command == "download":
            payload = download_from_real_feed(
                Path(args.feed),
                extension=args.extension,
                pg_major=args.pg_major,
                dest_dir=Path(args.dest_dir),
                url_override=args.url_override,
                allow_loopback_http=args.allow_loopback_http,
            )
        else:
            raise RealFeedError(f"unknown command: {args.command}", code="USAGE_ERROR", exit_code=EXIT_USAGE_ERROR)

        if wants_json:
            print(json.dumps({"ok": True, "exitCode": EXIT_OK, "command": args.command, "result": payload, "error": None}, sort_keys=True))
        else:
            print(json.dumps(payload, indent=2, sort_keys=True))
        return EXIT_OK
    except RealFeedError as exc:
        print(f"real-feed error [{exc.code}]: {exc}", file=sys.stderr)
        if wants_json:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "exitCode": exc.exit_code,
                        "command": args_list[0] if args_list and not args_list[0].startswith("-") else None,
                        "result": None,
                        "error": {"code": exc.code, "message": str(exc)},
                    },
                    sort_keys=True,
                )
            )
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
