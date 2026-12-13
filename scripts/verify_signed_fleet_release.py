#!/usr/bin/env python3
"""Read-only, fail-closed public signed Release verifier for approved Catalog identities.

This is NOT a publisher or a Catalog merger. The verified Catalog record is
returned only after all download hashes, ZIP identities, manifest pins,
attestations, and manual main-Promotion provenance independently pass.
Historical release/* publishers are deliberately not accepted as a new input.
"""
from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
from datetime import date, datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from zipfile import ZipFile, BadZipFile

if __package__:
    from . import automatic_publisher_provenance as automatic_provenance
else:
    import automatic_publisher_provenance as automatic_provenance

if __package__:
    from . import identity_records, package_ledger
    from .release_inventory import license_for, license_pins
    from .verified_release_record import (
        CENTRAL_SUFFIXES, INTAKE_ALLOWED, FIRST_RELEASE_SOURCES, Denied, SUFFIXES,
        candidate_from_identity_and_ledger, identity_blob_sha, majors,
        map_verified_release, read_identity, require, source_map,
        seed_verified_first_release,
    )
else:
    import identity_records
    import package_ledger
    from release_inventory import license_for, license_pins
    from verified_release_record import (
        CENTRAL_SUFFIXES, INTAKE_ALLOWED, FIRST_RELEASE_SOURCES, Denied, SUFFIXES,
        candidate_from_identity_and_ledger, identity_blob_sha, majors,
        map_verified_release, read_identity, require, source_map,
        seed_verified_first_release,
    )

SIGNER = "pgextwin/build/.github/workflows/build-extension-attested.yml"
CENTRAL_SIGNER_WORKFLOW = ".github/workflows/central-extension-attested.yml"
CENTRAL_SIGNER = f"{package_ledger.CENTRAL_REPOSITORY}/{CENTRAL_SIGNER_WORKFLOW}"
CENTRAL_CALLER_WORKFLOW = ".github/workflows/central-signed-main.yml"
CENTRAL_AUTHENTIC_EVENTS = ("issue_comment", "schedule")
CENTRAL_PUBLISHER_AUTHOR = "pgextwin-publisher[bot]"
LEGACY_TAG_RE = re.compile(r"v[A-Za-z0-9._-]+-windows\.[1-9][0-9]*")
# Registry entries also require their pre-registered immutable signer commit.
# The original Wave 3 pin stays the default for registry entries.
FIRST_RELEASE_SIGNER_SHA = "5756b3c5136a8bf4db710016cfe97555f0a71c6d"
FIRST_RELEASE_SIGNER_PINS = {
    "odbc_fdw": "9252e51c911dc45bd7442bb1f64ef0a7eda55fb3",
    "pg_failover_slots": "89b2b8d49d1c09827307ce5d5c77beee3fa8641b",
    "pg_partman": "4558c82c28b0814e60f35c6e5e5f8ee1025a5754",
    "pg_permissions": "4558c82c28b0814e60f35c6e5e5f8ee1025a5754",
    "pg_profile": "c8b8a3cfad9734872ae9ceb8e305135a5d13e4a1",
    "pg_show_plans": "9be737c9126bb0b91b3a412ab97aa1b61fe88503",
    "pg_squeeze": "cb95fa6489df29853292dc3709ac13f00c1de9d0",
    "pg_track_settings": "3e235c7a403bf32a86b1013db6c302ab23e445df",
    "pg_wait_sampling": "e49f2fade7fd2951249a2dce1ddff69a808ce7ca",
    "pgtap": "4558c82c28b0814e60f35c6e5e5f8ee1025a5754",
    "pldebugger": "4558c82c28b0814e60f35c6e5e5f8ee1025a5754",
}
PROVENANCE = "https://slsa.dev/provenance/v1"
SPDX = "https://spdx.dev/Document/v2.3"
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
SUM_LINE = re.compile(r"^([0-9a-f]{64})  (?:\./)?([A-Za-z0-9_.-]+)$")


@dataclass(frozen=True)
class DownloadedPackage:
    zip_path: Path
    zip_sha: str
    info: dict
    spdx_path: Path
    spdx_sha: str
    spdx: dict
    slsa_bundle_path: Path | None = None
    slsa_bundle_sha: str | None = None
    spdx_bundle_path: Path | None = None
    spdx_bundle_sha: str | None = None


def resolve_release_route(extension, tag):
    """Classify (extension, tag) strictly into ('legacy', pgextwin/<ext>) or ('central', pgextwin/build)."""
    require(isinstance(extension, str) and extension in INTAKE_ALLOWED,
            "extension not on exact Catalog verification allowlist")
    require(isinstance(tag, str), "invalid formal Release tag")
    if LEGACY_TAG_RE.fullmatch(tag):
        return "legacy", "pgextwin/" + extension
    match = package_ledger.CENTRAL_TAG.fullmatch(tag)
    if match and match.group(1) == extension:
        return "central", package_ledger.CENTRAL_REPOSITORY
    raise Denied("invalid formal Release tag")


def gh(*args):
    process = subprocess.run(("gh",) + args, text=True, capture_output=True)
    require(process.returncode == 0,
            "GitHub verification failed: " + " ".join(args[:3]) +
            " " + process.stderr[:200])
    return process.stdout


def api(path):
    return json.loads(gh("api", path))


def pinned_json(repo, commit, path):
    require(bool(HEX40.fullmatch(commit)), "invalid immutable source SHA")
    data = api("repos/" + repo + "/contents/" + path + "?ref=" + commit)
    require(data.get("encoding") == "base64" and isinstance(data.get("content"), str),
            "immutable source file unavailable")
    return json.loads(base64.b64decode(data["content"]).decode("utf-8"))


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1048576), b""):
            h.update(block)
    return h.hexdigest()


def required_majors(manifest, lifecycle, today):
    configured = set(majors(manifest))
    rows = lifecycle.get("postgresql")
    require(isinstance(rows, list) and len(rows) >= 5, "missing PG lifecycle")
    eols = {}
    for row in rows:
        m = row.get("major")
        require(type(m) is int and m not in eols
                and isinstance(row.get("eol"), str), "ambiguous PG lifecycle")
        eols[m] = date.fromisoformat(row["eol"])
    active = sorted(m for m in configured if m in eols and eols[m] >= today)
    require(bool(active), "no maintained PostgreSQL target")
    return active


def published_release_day(release):
    """Use immutable Release publication time, not the later Catalog sync date.

    A pre-EOL PG14 Release can still be synchronized after PG14 becomes
    historical; its already-published signed PG14 asset is not an extra file.
    """
    raw = release.get("published_at")
    require(isinstance(raw, str), "missing Release publication timestamp")
    try:
        published = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise Denied("invalid Release publication timestamp") from exc
    require(published.tzinfo is not None,
            "Release publication timestamp missing timezone")
    return published.date()


def check_source_package(pkg, repo, source_commit, major, source, *,
                         expected_event="workflow_dispatch", extension=None):
    require(expected_event in ("workflow_dispatch", "push", "issue_comment", "schedule"),
            "untrusted formal Release source event")
    """Fail closed on exact per-PG upstream and packaging/run identities."""
    require(type(pkg) is dict and pkg.get("schemaVersion") == 1
            and pkg.get("buildMode") == "release-attested", "unsigned build mode")
    expected_name = extension if extension is not None else repo.split("/")[-1]
    package = pkg.get("package", {})
    require(package.get("name") == expected_name
            and package.get("platform") == "windows"
            and package.get("architecture") == "x64", "wrong package identity")
    upstream = pkg.get("upstream", {})
    require(upstream.get("repository") == source["repository"]
            and upstream.get("ref") == source["ref"]
            and upstream.get("version") == source["version"]
            and upstream.get("commit") == source["commit"],
            "upstream/ref/version/full-SHA mismatch for PG" + str(major))
    packaging = pkg.get("source", {})
    require(packaging.get("packagingRepository") == repo
            and packaging.get("packagingCommit") == source_commit,
            "wrong packaging repository/main SHA")
    require(pkg.get("postgresql", {}).get("major") == major,
            "wrong PostgreSQL major in PACKAGE-INFO")
    run = pkg.get("workflowRun", {})
    require(type(run.get("id")) is int and run["id"] > 0
            and run.get("ref") == "refs/heads/main"
            and run.get("event") == expected_event
            and (expected_event not in ("push", "issue_comment", "schedule") or
                 (type(run.get("attempt")) is int and run["attempt"] == 1)),
            "signed package not from authenticated expected original main event")
    return run["id"]


def parse_central_provenance(release, *, extension, tag, source_commit, active):
    """Validate the central Release author and PGEXTWIN_CENTRAL_SIGNED_PROVENANCE_V1 marker."""
    author = release.get("author")
    require(type(author) is dict
            and author.get("login") == CENTRAL_PUBLISHER_AUTHOR
            and author.get("type") == "Bot",
            "central Release not authored by dedicated Publisher App")
    try:
        parsed = package_ledger.extract_provenance_marker(
            release.get("body"),
            route="central",
            expected_repository=package_ledger.CENTRAL_REPOSITORY,
            expected_tag=tag,
            expected_extension=extension,
        )
    except package_ledger.LedgerTripleError as exc:
        raise Denied(str(exc)) from exc
    require(parsed is not None, "missing required central provenance marker in Release body")
    require(parsed["packagingCommit"] == source_commit,
            "central provenance protectedMainSha disagrees with Release target_commitish")
    marker = parsed["marker"]
    signing_run_id = marker.get("signingRunId")
    signing_attempt = marker.get("signingRunAttempt")
    pg_major = marker.get("pgMajor")
    zip_shas = marker.get("zipSha256")
    require(type(signing_run_id) is int and signing_run_id > 0
            and type(signing_attempt) is int and signing_attempt == 1
            and type(pg_major) is int and pg_major in active
            and isinstance(zip_shas, list) and bool(zip_shas)
            and all(isinstance(item, str) and HEX64.fullmatch(item) for item in zip_shas)
            and len(set(zip_shas)) == len(zip_shas),
            "invalid central provenance marker run/major/zipSha256 metadata")
    return marker


def verify_central_signing_run(run_id, source_commit):
    """Verify the live pgextwin/build central-signed-main.yml signing Run."""
    require(type(run_id) is int and run_id > 0, "invalid central signing Run ID")
    run = api(f"repos/{package_ledger.CENTRAL_REPOSITORY}/actions/runs/{run_id}")
    require(type(run) is dict
            and type(run.get("id")) is int and run["id"] == run_id
            and type(run.get("run_attempt")) is int and run["run_attempt"] == 1
            and run.get("head_sha") == source_commit
            and run.get("head_branch") == "main"
            and run.get("path") in (
                CENTRAL_CALLER_WORKFLOW,
                f"{CENTRAL_CALLER_WORKFLOW}@refs/heads/main",
            )
            and run.get("event") in CENTRAL_AUTHENTIC_EVENTS
            and (run.get("repository") or {}).get("full_name") == package_ledger.CENTRAL_REPOSITORY
            and run.get("status") == "completed"
            and run.get("conclusion") == "success",
            "central signing Run did not succeed on protected main")
    return run


def verify_central_referenced_workflow(run, signer_sha):
    """Bind the verified central Signer SHA to the live signing Run's referenced reusable workflow."""
    entries = run.get("referenced_workflows")
    require(isinstance(entries, list) and len(entries) == 1 and isinstance(entries[0], dict),
            "central signing Run missing exact referenced Signer workflow")
    entry = entries[0]
    require(entry.get("path") in (CENTRAL_SIGNER, f"{CENTRAL_SIGNER}@{signer_sha}")
            and entry.get("sha") == signer_sha
            and ("ref" not in entry or entry["ref"] == signer_sha),
            "central signing Run referenced workflow disagrees with verified Signer SHA")


def verify_main_run(repo, run_id, source_commit):
    run = api("repos/" + repo + "/actions/runs/" + str(run_id))
    # GitHub REST Actions runs return ".github/workflows/promote.yml" as
    # `path` (not "owner/repo/.github/workflows/promote.yml"). Accept the
    # exact repository-relative workflow, never an arbitrary suffixed path.
    wf = run.get("path")
    operator = (run.get("actor") or {}).get("login", "")
    require(run.get("head_sha") == source_commit
            and run.get("head_branch") == "main"
            and run.get("event") == "workflow_dispatch"
            and wf == ".github/workflows/promote.yml",
            "untrusted formal Promotion workflow/SHA/event")
    require(isinstance(operator, str) and operator and not operator.endswith("[bot]"),
            "no identified human operator for PUBLISH")
    # A previous Draft lookup bug produced one historically failed run.
    # Do not silently generalize that exception to new Releases.
    require(run.get("status") == "completed" and run.get("conclusion") == "success",
            "formal Promotion did not finish successfully")


def verify_release_tag(repo, tag, source_commit):
    ref = api("repos/" + repo + "/git/ref/tags/" + tag)
    obj = ref.get("object") or {}
    for _ in range(3):
        typ, sha = obj.get("type"), obj.get("sha")
        require(isinstance(sha, str) and bool(HEX40.fullmatch(sha)),
                "invalid Git tag SHA")
        if typ == "commit":
            require(sha == source_commit, "tag does not resolve to packaging SHA")
            return
        require(typ == "tag", "unsupported Git tag object")
        obj = api("repos/" + repo + "/git/tags/" + sha).get("object") or {}
    raise Denied("too many tag-object indirections")


def verify_payload(folder, release, manifest, contract, source_commit, active, *,
                   expected_event="workflow_dispatch", route="legacy"):
    """Validate downloaded bytes and read metadata for the signature checks."""
    require(route in ("legacy", "central"), "unrecognized Release route")
    require(expected_event in ("workflow_dispatch", "push", "issue_comment", "schedule"),
            "unrecognized formal signed source event")
    name = manifest["name"]
    repo = package_ledger.CENTRAL_REPOSITORY if route == "central" else "pgextwin/" + name
    files = {p.name: p for p in folder.iterdir() if p.is_file()}
    assets = release.get("assets")
    require(isinstance(assets, list) and len(assets) == len({a.get("name") for a in assets}),
            "duplicate/missing public Release assets")
    asset_map = {a["name"]: a for a in assets}
    require(set(files) == set(asset_map) and "SHA256SUMS.txt" in files,
            "downloaded assets do not match published Release")
    checksums = files["SHA256SUMS.txt"].read_bytes()
    checksum_asset = asset_map["SHA256SUMS.txt"]
    require(type(checksum_asset.get("size")) is int
            and 0 < len(checksums) == checksum_asset["size"] <= 1024 * 1024,
            "invalid published checksums asset size")
    checksum_sha = hashlib.sha256(checksums).hexdigest()
    verify_asset_digest(checksum_asset, checksum_sha)
    sums = {}
    for line in checksums.decode("utf-8-sig").splitlines():
        match = SUM_LINE.fullmatch(line)
        require(match is not None and match.group(2) not in sums,
                "malformed/duplicate checksum")
        sums[match.group(2)] = match.group(1)
    require(set(sums) == set(files) - {"SHA256SUMS.txt"},
            "partial or extra SHA256SUMS entry")
    src = source_map(manifest)
    stems = {major: f"{name}-{src[major]['ref']}-pg{major}-windows-x64"
             for major in active}
    suffixes = CENTRAL_SUFFIXES if route == "central" else SUFFIXES
    expected = {"SHA256SUMS.txt"} | {stem + suf for stem in stems.values() for suf in suffixes}
    require(set(files) == expected,
            "missing/extra PG-major Release assets")

    digests = {"SHA256SUMS.txt": checksum_sha}
    packages = []
    run_id = None
    for major, stem in stems.items():
        source = dict(src[major], repository=INTAKE_ALLOWED[name])
        zip_path = files[stem + ".zip"]
        zip_sha = digest(zip_path)
        verify_asset_digest(asset_map[zip_path.name], zip_sha, sums)
        digests[zip_path.name] = zip_sha
        with ZipFile(zip_path) as zf:
            pkg = read_package_info(zf)
            # Optional pg_partman BGW must never be asserted without an actual DLL.
            if name == "pg_partman":
                bgw = contract["runtimeRequirements"].get("backgroundWorker")
                dll = "lib/pg_partman_bgw.dll"
                if bgw:
                    require(zf.namelist().count(dll) == 1
                            and zf.getinfo(dll).file_size >= 10000
                            and pkg.get("toolchain", {}).get("compiler") == "MSVC",
                            "optional BGW not proven by an actual MSVC DLL")
                else:
                    require(dll not in zf.namelist(), "unexpected BGW DLL in SQL-only package")
        ident = check_source_package(pkg, repo, source_commit, major, source,
                                     expected_event=expected_event, extension=name)
        run_id = run_id or ident
        require(run_id == ident, "mixed build workflow run IDs")
        spdx_path = files[stem + ".spdx.json"]
        spdx, spdx_sha = read_verified_report(spdx_path, asset_map, sums,
                                              object_pairs_hook=unique_json_keys)
        digests[spdx_path.name] = spdx_sha
        if route == "central":
            require(type(spdx) is dict and spdx.get("spdxVersion") == "SPDX-2.3",
                    "invalid SPDX report")
            slsa_bundle_path = files[stem + ".slsa.sigstore.json"]
            slsa_bundle, slsa_bundle_sha = read_verified_report(slsa_bundle_path, asset_map, sums)
            spdx_bundle_path = files[stem + ".spdx.sigstore.json"]
            spdx_bundle, spdx_bundle_sha = read_verified_report(spdx_bundle_path, asset_map, sums)
            require(type(slsa_bundle) is dict and type(spdx_bundle) is dict,
                    "invalid Sigstore bundle asset")
            digests[slsa_bundle_path.name] = slsa_bundle_sha
            digests[spdx_bundle_path.name] = spdx_bundle_sha
            packages.append(DownloadedPackage(
                zip_path, zip_sha, pkg, spdx_path, spdx_sha, spdx,
                slsa_bundle_path=slsa_bundle_path, slsa_bundle_sha=slsa_bundle_sha,
                spdx_bundle_path=spdx_bundle_path, spdx_bundle_sha=spdx_bundle_sha,
            ))
        else:
            grype_path = files[stem + ".vulnerabilities.json"]
            grype, grype_sha = read_verified_report(grype_path, asset_map, sums)
            require(type(spdx) is dict and spdx.get("spdxVersion") == "SPDX-2.3"
                    and type(grype) is dict and isinstance(grype.get("matches"), list),
                    "invalid SPDX or Grype report")
            digests[grype_path.name] = grype_sha
            packages.append(DownloadedPackage(zip_path, zip_sha, pkg, spdx_path, spdx_sha, spdx))
    return asset_map, digests, run_id, packages


def verify_asset_digest(asset, sha, sums=None):
    name = asset["name"]
    require(asset.get("state") == "uploaded" and asset.get("digest") == "sha256:" + sha,
            "GitHub digest or downloaded bytes changed: " + name)
    if sums is not None:
        require(sha == sums[name], "checksum file differs: " + name)


def read_verified_report(path, assets, sums, *, object_pairs_hook=None):
    raw = path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    verify_asset_digest(assets[path.name], sha, sums)
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=object_pairs_hook), sha


def read_package_info(archive):
    require(archive.namelist().count("PACKAGE-INFO.json") == 1,
            "missing or duplicate immutable package metadata")
    return json.loads(archive.read("PACKAGE-INFO.json").decode("utf-8-sig"),
                      object_pairs_hook=unique_json_keys)


def unique_json_keys(pairs):
    """Reject conflicting/duplicated keys inside a signed predicate."""
    item = {}
    for key, value in pairs:
        require(key not in item, "duplicate key in attestation verification")
        item[key] = value
    return item


def validate_verified_attestation(raw, *, predicate, zip_name, zip_sha,
                                        expected_spdx=None):
    """Consume ONLY JSON from a successful real gh attestation verify call.

    This parser alone proves no cryptography: verification of Signer, source,
    predicate and GitHub trust roots is performed by the strict CLI call.
    Exactly one verified claim must bind the public ZIP digest; the signed
    SPDX predicate must be the downloaded, SHA-checked public SPDX document.
    """
    require(predicate in (PROVENANCE, SPDX)
            and isinstance(zip_name, str) and zip_name.endswith(".zip")
            and isinstance(zip_sha, str) and HEX64.fullmatch(zip_sha),
            "unknown signed Release predicate or ZIP")
    try:
        claims = json.loads(raw, object_pairs_hook=unique_json_keys)
    except (TypeError, ValueError) as exc:
        raise Denied("malformed or duplicate-key signed Release verification") from exc
    require(type(claims) is list and len(claims) == 1
            and type(claims[0]) is dict, "missing/ambiguous signed Release claim")
    verified = claims[0].get("verificationResult")
    require(type(verified) is dict
            and type(verified.get("statement")) is dict,
            "missing GitHub-verified signed statement")
    statement = verified["statement"]
    subjects = statement.get("subject")
    require(statement.get("predicateType") == predicate
            and type(subjects) is list and len(subjects) == 1
            and type(subjects[0]) is dict
            and subjects[0].get("name") == zip_name
            and subjects[0].get("digest") == {"sha256": zip_sha},
            "signed statement does not bind exact public ZIP bytes")
    if predicate == SPDX:
        require(type(expected_spdx) is dict
                and expected_spdx.get("spdxVersion") == "SPDX-2.3"
                and statement.get("predicate") == expected_spdx,
                "public SPDX differs from verified signed SPDX predicate")
    else:
        require(type(statement.get("predicate")) is dict,
                "signed SLSA provenance predicate missing")


def signer_sha_from_package(info, repo, *, route="legacy"):
    """Claimed signer commit from the immutable, SHA256-verified public ZIP.

    Not an independent signer approval. Cryptographic identity is verified by
    the pinned GitHub CLI --signer-workflow / --signer-digest combination.
    """
    require(route in ("legacy", "central"), "unrecognized Release route")
    expected_workflow = (
        CENTRAL_SIGNER_WORKFLOW if route == "central"
        else ".github/workflows/build-extension-attested.yml"
    )
    build = info.get("buildInfrastructure") if type(info) is dict else None
    require(type(build) is dict
            and build.get("repository") == "pgextwin/build"
            and build.get("workflow") == expected_workflow
            and type(build.get("commit")) is str
            and HEX40.fullmatch(build["commit"]),
            "Release signer SHA or workflow identity not pinned in ZIP")
    if route == "legacy":
        extension = repo.split("/")[-1]
        if extension in FIRST_RELEASE_SOURCES:
            require(build["commit"] == FIRST_RELEASE_SIGNER_PINS.get(extension, FIRST_RELEASE_SIGNER_SHA),
                    "first Release signer not at pre-registered immutable SHA")
    return build["commit"]


def verify_release_attestations(package, *, repo, source_commit, route="legacy"):
    """Verify that two signer-pinned claims match the downloaded public bytes.

    Catalog-only read and verification; no PUBLISH or Release write. Historical
    builder commit SHAs are derived per verified ZIP, never globally repinned.
    """
    require(route in ("legacy", "central"), "unrecognized Release route")
    if route == "central":
        require(isinstance(source_commit, str) and HEX40.fullmatch(source_commit)
                and repo == package_ledger.CENTRAL_REPOSITORY,
                "untrusted signed Release signer/source identity")
        require(package.slsa_bundle_path is not None and package.spdx_bundle_path is not None
                and isinstance(package.slsa_bundle_sha, str) and HEX64.fullmatch(package.slsa_bundle_sha)
                and isinstance(package.spdx_bundle_sha, str) and HEX64.fullmatch(package.spdx_bundle_sha),
                "missing central Sigstore bundle assets")
        signer_workflow = CENTRAL_SIGNER
        bundles = {
            PROVENANCE: (package.slsa_bundle_path, package.slsa_bundle_sha),
            SPDX: (package.spdx_bundle_path, package.spdx_bundle_sha),
        }
    else:
        require(isinstance(source_commit, str) and HEX40.fullmatch(source_commit)
                and repo in {"pgextwin/" + n for n in INTAKE_ALLOWED},
                "untrusted signed Release signer/source identity")
        signer_workflow = SIGNER
        bundles = None
    signer_sha = signer_sha_from_package(package.info, repo, route=route)
    for predicate in (PROVENANCE, SPDX):
        # gh performs the cryptographic verification. Each pinned flag is a
        # trust constraint; do not accept the JSON result without zero exit.
        extra = ("--bundle", str(bundles[predicate][0])) if bundles is not None else ()
        verified = gh(
            "attestation", "verify", str(package.zip_path), "--repo", repo,
            "--signer-workflow", signer_workflow, "--signer-digest", signer_sha,
            "--source-digest", source_commit, "--source-ref", "refs/heads/main",
            *extra, "--predicate-type", predicate, "--format", "json")
        validate_verified_attestation(
            verified, predicate=predicate, zip_name=package.zip_path.name,
            zip_sha=package.zip_sha, expected_spdx=package.spdx if predicate == SPDX
            else None)
    # Each verified statement binds the originally downloaded ZIP digest.
    # Recheck both local files once after the external verification boundary.
    require(digest(package.zip_path) == package.zip_sha
            and digest(package.spdx_path) == package.spdx_sha,
            "public ZIP/SPDX bytes changed during signature verification")
    if bundles is not None:
        require(all(digest(path) == expected_sha for path, expected_sha in bundles.values()),
                "public Sigstore bundle bytes changed during signature verification")
    return signer_sha


def deny_catalog_rollback(existing, release):
    """A valid old signature is not permission to replace newer public Catalog state."""
    current = (existing.get("latest") or {})
    old = current.get("publishedAt")
    if not old:
        return
    new = release.get("published_at")
    require(isinstance(new, str), "release lacks publication timestamp")
    try:
        old_date = datetime.fromisoformat(old.replace("Z", "+00:00"))
        new_date = datetime.fromisoformat(new.replace("Z", "+00:00"))
        require(old_date.tzinfo is not None and new_date.tzinfo is not None,
                "Catalog publication timestamp missing timezone")
    except (AttributeError, ValueError) as exc:
        raise Denied("invalid published timestamp in release/Catalog") from exc
    require(new_date >= old_date, "refuse to downgrade Catalog to an older Release")
    require(new_date != old_date or current.get("releaseTag") == release.get("tag_name"),
            "different Release tag shares same publication timestamp")


def verified_licenses(repo, source_commit, manifest, active, license_name, previous_licenses, *,
                      extension=None):
    """Resolve manifest evidence and re-pin every established license file for the major."""
    config = manifest.get("license", {})
    sources = source_map(manifest)
    upstream = manifest["upstream"]["repository"]
    is_central = repo == package_ledger.CENTRAL_REPOSITORY
    if is_central:
        ext_name = extension if extension is not None else manifest.get("name")
        require(isinstance(ext_name, str) and ext_name in INTAKE_ALLOWED,
                "invalid extension identity for central license evidence")
    licenses = {}
    files_to_verify = set()
    for pg_major in active:
        major = str(pg_major)
        if "perPostgresql" in config:
            files = config["perPostgresql"][major]
        else:
            files = config.get("files", [{"repositoryPath": "LICENSE"}])
        pins = []
        for file in files:
            rel_path = file["repositoryPath"]
            if is_central:
                require(isinstance(rel_path, str) and bool(rel_path)
                        and not rel_path.startswith("/") and "\\" not in rel_path
                        and not any(part in ("", ".", "..") for part in rel_path.split("/")),
                        f"unsafe central license path for PG{major}")
                repo_path = f"extensions/{ext_name}/{rel_path}"
            else:
                repo_path = rel_path
            pins.append((repo, source_commit, repo_path))
        # The signed build checks manifest paths when upstream comparison is enabled.
        if config.get("verifyAgainstUpstream", True) is not True:
            files_to_verify.update(pins)
        previous = previous_licenses.get(major)
        if previous is not None:
            for origin, _, path in license_pins(previous):
                if origin.lower() == repo:
                    pin = (repo, source_commit, path)
                elif origin.lower() == upstream.lower():
                    pin = (upstream, sources[pg_major]["commit"], path)
                else:
                    raise Denied(f"no verified new license source for PG{major}: {origin}/{path}")
                pins.append(pin)
                files_to_verify.add(pin)
        licenses[major] = license_for({
            "name": previous["name"] if previous is not None else license_name,
            "evidenceUrls": [f"https://github.com/{origin}/blob/{commit}/{path}"
                             for origin, commit, path in dict.fromkeys(pins)],
        })
    for origin, commit, path in sorted(files_to_verify):
        file = api(f"repos/{origin}/contents/{path}?ref={commit}")
        require(file.get("type") == "file" and file.get("path") == path and file.get("size", 0) > 0,
                f"version-specific license file missing: {origin}/{path}")
    return licenses


def admission_commit(path):
    # Use the same protected first-parent record commit during proposal and
    # independent re-verification, even when unrelated changes advance main.
    catalog_root = Path(__file__).resolve().parents[1]
    commit = subprocess.check_output(
        ["git", "log", "-1", "--first-parent", "--format=%H", "HEAD", "--", path],
        cwd=catalog_root, text=True).strip()
    require(HEX40.fullmatch(commit), "previous Catalog admission missing")
    return commit


def generate(extension, tag, record, *, identity_path=None):
    ledger_path = Path(record)
    route, repo = resolve_release_route(extension, tag)
    extension_repo = "pgextwin/" + extension
    require(not ledger_path.is_symlink()
            and ledger_path.name == extension + ".json"
            and ledger_path.parent.name == package_ledger.DIRECTORY,
            "Catalog destination ledger identity mismatch")
    identity_file = (
        Path(identity_path)
        if identity_path is not None
        else ledger_path.parent.parent / "identities" / ledger_path.name
    )
    require(identity_file.name == extension + ".json"
            and identity_file.parent.name == "identities",
            "Catalog identity path mismatch")
    id_blob_sha = identity_blob_sha(identity_file)
    if id_blob_sha is not None:
        identity_doc = read_identity(identity_file, expected_name=extension)
        require(
            identity_doc["intake"]["class"] == "distributed"
            and identity_doc["intake"]["distributionAllowed"] is True,
            "Catalog identity is not approved for distribution",
        )
    else:
        identity_doc = None
    central_only = identity_records.is_central_only_identity(identity_doc)
    if central_only:
        require(route == "central", "central-only extension requires central release route")
    release = api("repos/" + repo + "/releases/tags/" + tag)
    require(release.get("tag_name") == tag and release.get("draft") is False
            and release.get("prerelease") is False and release.get("published_at"),
            "not an existing publicly published stable Release")
    source_commit = release.get("target_commitish")
    require(isinstance(source_commit, str) and HEX40.fullmatch(source_commit),
            "Release target not an exact immutable packaging SHA")
    verify_release_tag(repo, tag, source_commit)
    ancestor = api("repos/" + repo + "/compare/" + source_commit + "...main")
    require(ancestor.get("status") in ("identical", "ahead"),
            "Release packaging commit is not trusted main ancestry")
    manifest_path = (
        f"extensions/{extension}/extension.json"
        if route == "central" else "config/extension.json"
    )
    contract_path = (
        f"extensions/{extension}/tests/test-contract.json"
        if route == "central" else "config/test-contract.json"
    )
    manifest = pinned_json(repo, source_commit, manifest_path)
    if route == "central":
        require((manifest.get("tests") or {}).get("contract") == "tests/test-contract.json",
                "central extension manifest missing canonical test-contract path")
    contract = pinned_json(repo, source_commit, contract_path)
    lifecycle_raw = api("repos/pgextwin/build/contents/metadata/postgresql.json?ref=main")
    require(lifecycle_raw.get("encoding") == "base64", "PG lifecycle unavailable")
    lifecycle = json.loads(base64.b64decode(lifecycle_raw["content"]).decode("utf-8"))
    active = required_majors(manifest, lifecycle, published_release_day(release))
    require(manifest.get("name") == extension
            and contract.get("extension") == extension
            and contract.get("contractVersion") == 2, "wrong immutable source/contract")
    # The existing manual operator Release route remains unchanged. An
    # App Release must carry a strict public *locator* and independently
    # prove the completed source and distinct central Publisher Run;
    # a marker by itself never verifies signing or authorizes Catalog.
    body = release.get("body")
    auto_marker = None
    central_marker = None
    central_run = None
    if route == "central":
        central_marker = parse_central_provenance(
            release, extension=extension, tag=tag, source_commit=source_commit, active=active,
        )
        central_run = verify_central_signing_run(central_marker["signingRunId"], source_commit)
        original_event = central_run["event"]
    else:
        require(not (isinstance(body, str) and package_ledger.CENTRAL_PROVENANCE_PREFIX in body),
                "central provenance marker is forbidden on legacy release route")
        auto_marker = (automatic_provenance.parse(body)
                       if isinstance(body, str) and
                       automatic_provenance.PREFIX in body else None)
        original_event = ("issue_comment"
                          if auto_marker is not None and
                             auto_marker["authorizationMode"] == "owner-signed-main-issue-comment"
                          else "push" if auto_marker is not None
                          else "workflow_dispatch")
    with tempfile.TemporaryDirectory() as tmp:
        gh("release", "download", tag, "--repo", repo, "--dir", tmp)
        folder = Path(tmp)
        assets, digests, run_id, packages = verify_payload(
            folder, release, manifest, contract, source_commit, active,
            expected_event=original_event, route=route)
        if route == "central":
            require(run_id == central_marker["signingRunId"],
                    "central ZIP workflowRun.id disagrees with provenance signingRunId")
            require(len(central_marker["zipSha256"]) == len(packages)
                    and set(central_marker["zipSha256"]) == {p.zip_sha for p in packages},
                    "central provenance zipSha256 disagrees with verified public ZIPs")
        elif auto_marker is None:
            verify_main_run(repo, run_id, source_commit)
        else:
            automatic_provenance.verify(
                release=release, repository=repo, tag=tag, sha=source_commit,
                source_run_id=run_id, marker=auto_marker, api=api)
        signer_sha = None
        for package in packages:
            actual_sha = verify_release_attestations(
                package, repo=repo, source_commit=source_commit, route=route)
            if signer_sha is None:
                signer_sha = actual_sha
            require(signer_sha == actual_sha,
                    "mixed immutable Signer workflow SHAs across PG-major assets")
        if route == "central":
            require(signer_sha is not None, "missing verified central Signer SHA")
            verify_central_referenced_workflow(central_run, signer_sha)
    # Seed only registered identities with an independently verified first
    # public signed Release.
    previous_ledger = None
    require(not ledger_path.exists() or ledger_path.is_file(),
            "invalid Catalog package ledger path")
    if ledger_path.is_file():
        require(identity_doc is not None, "Catalog identity missing for existing package ledger")
        previous_ledger = package_ledger.read_record(ledger_path)
        original = candidate_from_identity_and_ledger(identity_doc, previous_ledger)
    else:
        original = seed_verified_first_release(manifest, contract, identity=identity_doc)
    current = package_ledger.current_release(previous_ledger) if previous_ledger else {}
    previous_licenses = {row["pgMajor"]: row["license"] for row in current.get("packages", [])}
    deny_catalog_rollback(original, release)
    licenses = {}
    if current.get("releaseTag") == tag:
        prefix = f"https://github.com/{repo}/blob/{source_commit}/"
        licenses = {
            major: license_info for major, license_info in previous_licenses.items()
            if any(url.startswith(prefix) for url in license_info["evidenceUrls"])
        }
    unrecorded = [major for major in active if str(major) not in licenses]
    if unrecorded:
        licenses.update(verified_licenses(repo, source_commit, manifest, unrecorded,
                                          original["license"], previous_licenses,
                                          extension=extension))
    if route == "central":
        central_identity = api("repos/" + repo)
        require(central_identity.get("full_name") == package_ledger.CENTRAL_REPOSITORY
                and central_identity.get("id") == package_ledger.CENTRAL_REPOSITORY_ID,
                "central repository identity mismatch")
    if central_only:
        repository_id = package_ledger.CENTRAL_REPOSITORY_ID
    else:
        repo_identity = api("repos/" + extension_repo)
        repository_id = repo_identity.get("id")
        require(repo_identity.get("full_name") == extension_repo and type(repository_id) is int and repository_id > 0,
                "public repository identity mismatch")
    mapped = map_verified_release(
        original, release, manifest, contract, assets, digests, source_commit, active,
        licenses_by_major=licenses, repository_id=repository_id, previous_ledger=previous_ledger,
        previous_admission=lambda: admission_commit(f"{package_ledger.DIRECTORY}/{extension}.json"),
        identity=identity_doc)
    require(identity_blob_sha(identity_file) == id_blob_sha,
            "Catalog identity changed during signed Release verification")
    return mapped, {"status": "VERIFIED", "repository": repo, "tag": tag,
                    "releaseProvenance": (
                        "INDEPENDENT_CENTRAL_K3_SIGNED_PUBLISHER"
                        if route == "central"
                        else "INDEPENDENT_OWNER_MAIN_SIGNED_PUBLISHER"
                         if auto_marker is not None and auto_marker["authorizationMode"] == "owner-signed-main-issue-comment"
                         else "INDEPENDENT_OWNER_COMMENT_SIGNED"
                         if auto_marker is not None and auto_marker["authorizationMode"] == "owner-issue-comment"
                         else "INDEPENDENT_OWNER_DISPATCH_SIGNED"
                        if auto_marker is not None and auto_marker["authorizationMode"] == "owner-dispatch"
                        else "INDEPENDENT_AUTOMATIC_SIGNED_SCHEDULE"
                        if auto_marker is not None else "VERIFIED_MANUAL_DISPATCH"),
                    "packagingCommit": source_commit, "promotionRunId": run_id,
                    "postgresqlMajors": active, "assetCount": len(assets),
                    "identityBlobSha": id_blob_sha,
                    "recordChanged": mapped != previous_ledger}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--extension", required=True)
    parser.add_argument("--release-tag", required=True)
    parser.add_argument("--record-output")
    args = parser.parse_args()
    try:
        ledger_path = Path(package_ledger.DIRECTORY) / (args.extension + ".json")
        identity_path = Path("identities") / (args.extension + ".json")
        mapped, audit = generate(args.extension, args.release_tag, ledger_path,
                                 identity_path=identity_path)
        if args.record_output:
            output = Path(args.record_output)
            require(output == ledger_path, "record output must be the exact Catalog package ledger path")
            if audit["recordChanged"]:
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_bytes(package_ledger.json_bytes(mapped))
        output_file = os.environ.get("GITHUB_OUTPUT")
        if output_file:
            with open(output_file, "a", encoding="utf-8") as output:
                output.write("changed=" + str(audit["recordChanged"]).lower() + "\n")
                blob_sha = audit["identityBlobSha"] if audit["identityBlobSha"] is not None else "MISSING"
                output.write("identity_blob_sha=" + blob_sha + "\n")
        print(json.dumps(audit, sort_keys=True))
        return 0
    except (Denied, OSError, ValueError, TypeError, KeyError, IndexError,
            BadZipFile, subprocess.SubprocessError) as exc:
        print("FLEET CATALOG EVIDENCE DENIED: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
