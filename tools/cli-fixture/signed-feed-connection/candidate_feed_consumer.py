#!/usr/bin/env python3
"""Offline consumer-side CLI & library for PR #1578 unsigned candidate feed artifacts.

Subcommands:
  - verify   : Verify unsigned candidate feed schema, hash integrity, candidate CLI SHA-256 pin,
               and strict nullness of all official Release fields (never claims real signature verification).
  - list     : List verified candidate feed extensions and supported PG majors (with optional filters).
  - install  : Place a local candidate payload into a scoped temp/candidate target directory with
               atomic backup journal and automatic rollback on failure.
  - rollback : Explicitly restore a target directory to its exact pre-install state from journal.

No network access, no real signing/signature verification claims, no system directory writes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import uuid
from pathlib import Path
from typing import Any

PACK_DIR = Path(__file__).resolve().parent
DEFAULT_FEED = PACK_DIR / "fixtures" / "candidate-unsigned-feed.json"
DEFAULT_ASSETS = PACK_DIR / "fixtures" / "candidate-feed-assets.json"
EXPECTED_CANDIDATE_CLI_SHA256 = (
    "ff25d23ee9c50babd55fe0d0e7708d4ae5368eaf77bb98711e65914764dd0863"
)

STATE_DIR_NAME = ".pgextwin-candidate-state"
RECEIPT_FILENAME = "candidate-install-receipt.json"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
SLUG_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")

FORBIDDEN_TARGET_PREFIXES = (
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/boot",
    "/proc",
    "/sys",
    "/dev",
)


class CandidateConsumerError(ValueError):
    """Structured error raised on candidate verification, placement, or rollback failure."""

    def __init__(self, message: str, *, rolled_back: bool = False, tx_id: str | None = None) -> None:
        super().__init__(message)
        self.rolled_back = rolled_back
        self.tx_id = tx_id


def canonical_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _validate_safe_target_dir(target_dir: Path) -> Path:
    resolved = target_dir.resolve()
    posix = resolved.as_posix()
    if posix == "/" or any(posix == p or posix.startswith(p + "/") for p in FORBIDDEN_TARGET_PREFIXES):
        raise CandidateConsumerError(f"Refusing unsafe target directory: {resolved}")
    if ".." in target_dir.parts:
        raise CandidateConsumerError(f"Path traversal not allowed in target directory: {target_dir}")
    return resolved


def verify_candidate_feed(
    feed_path: Path,
    assets_path: Path,
    expected_cli_sha256: str = EXPECTED_CANDIDATE_CLI_SHA256,
) -> dict[str, Any]:
    """Verify unsigned candidate feed & asset manifest; raise CandidateConsumerError on any violation."""
    if not feed_path.is_file():
        raise CandidateConsumerError(f"Candidate feed file not found: {feed_path}")
    if not assets_path.is_file():
        raise CandidateConsumerError(f"Candidate assets manifest not found: {assets_path}")

    feed_bytes = feed_path.read_bytes()
    assets_bytes = assets_path.read_bytes()
    try:
        feed = json.loads(feed_bytes.decode("utf-8"))
        assets = json.loads(assets_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CandidateConsumerError(f"Invalid JSON in candidate artifacts: {exc}") from exc

    # 1. Required top-level keys & strict candidate-only flags
    required_top = {
        "schemaVersion",
        "isCandidateOnly",
        "isOfficialRelease",
        "signed",
        "verificationLevel",
        "extensionSignatureVerified",
        "publicationAuthorized",
        "installAuthorized",
        "catalogRepository",
        "catalogRepositoryId",
        "buildRepositoryId",
        "supportedPgMajors",
        "candidateBuildEvidence",
        "officialReleaseFields",
        "extensionCount",
        "slotCount",
        "entries",
        "integrity",
    }
    if not isinstance(feed, dict) or set(feed.keys()) != required_top:
        raise CandidateConsumerError("Candidate feed top-level schema mismatch")

    const_checks = {
        "schemaVersion": "pgextwin.signed-feed-candidate/v1",
        "isCandidateOnly": True,
        "isOfficialRelease": False,
        "signed": False,
        "verificationLevel": "UNSIGNED_CANDIDATE_PRE_SIGN_ONLY",
        "extensionSignatureVerified": False,
        "publicationAuthorized": False,
        "installAuthorized": False,
        "catalogRepository": "pgextwin/catalog",
        "catalogRepositoryId": 1512723737,
        "buildRepositoryId": 1512723678,
    }
    for k, expected in const_checks.items():
        if feed.get(k) != expected or type(feed.get(k)) is not type(expected):
            raise CandidateConsumerError(f"Candidate feed field {k!r} must be {expected!r}")

    # 2. Strict nullness of official Release fields (reject fabricated official values)
    official_fields = feed["officialReleaseFields"]
    req_official = {
        "releaseTag",
        "cliDownloadUrl",
        "officialCliExeSha256",
        "sigstoreBundle",
        "signedEnvelopeSha256",
    }
    if not isinstance(official_fields, dict) or set(official_fields.keys()) != req_official:
        raise CandidateConsumerError("officialReleaseFields schema mismatch")
    for k in sorted(req_official):
        if official_fields[k] is not None:
            raise CandidateConsumerError(
                f"Rejected non-null official field officialReleaseFields.{k}: must remain null in unsigned candidate"
            )

    # 3. Candidate CLI SHA-256 evidence & pin verification
    ev = feed["candidateBuildEvidence"]
    if not isinstance(ev, dict) or not SHA1_RE.fullmatch(str(ev.get("sourceHead", ""))):
        raise CandidateConsumerError("Invalid candidateBuildEvidence.sourceHead")
    feed_cli_sha = ev.get("candidateCliExeSha256")
    integ = feed["integrity"]
    if not isinstance(integ, dict) or integ.get("algorithm") != "sha256":
        raise CandidateConsumerError("Invalid integrity block")
    if feed_cli_sha != expected_cli_sha256 or integ.get("candidateCliExeSha256") != expected_cli_sha256:
        raise CandidateConsumerError(
            f"Candidate CLI SHA-256 mismatch: feed={feed_cli_sha!r}, expected={expected_cli_sha256!r}"
        )

    # 4. Entries validation + strict nullness of per-entry official fields
    entries = feed["entries"]
    if not isinstance(entries, list) or len(entries) != feed["extensionCount"]:
        raise CandidateConsumerError("entries length does not match extensionCount")
    seen_names: set[str] = set()
    slot_sum = 0
    for entry in entries:
        if not isinstance(entry, dict):
            raise CandidateConsumerError("Entry must be an object")
        name = entry.get("name")
        if not SLUG_RE.fullmatch(str(name)):
            raise CandidateConsumerError(f"Invalid extension slug: {name!r}")
        if name in seen_names:
            raise CandidateConsumerError(f"Duplicate extension in candidate feed: {name!r}")
        seen_names.add(name)
        majors = entry.get("pgMajors")
        if not isinstance(majors, list) or len(majors) != entry.get("slotCount"):
            raise CandidateConsumerError(f"slotCount mismatch for {name!r}")
        slot_sum += len(majors)
        for null_k in ("officialReleaseTag", "officialAssetUrl", "officialAssetSha256"):
            if entry.get(null_k) is not None:
                raise CandidateConsumerError(
                    f"Rejected non-null official field entry[{name}].{null_k}: must remain null"
                )
    if slot_sum != feed["slotCount"]:
        raise CandidateConsumerError(f"Slot count sum mismatch: {slot_sum} != {feed['slotCount']}")

    # 5. Canonical payload SHA-256 tamper check
    payload_no_integ = {k: v for k, v in feed.items() if k != "integrity"}
    recomputed_payload_sha = sha256_bytes(canonical_bytes(payload_no_integ))
    if integ.get("canonicalPayloadSha256") != recomputed_payload_sha:
        raise CandidateConsumerError(
            "Feed tamper detected: canonicalPayloadSha256 does not match payload bytes"
        )

    # 6. Asset manifest cross-check
    if not isinstance(assets, dict) or assets.get("schemaVersion") != "pgextwin.signed-feed-candidate-assets/v1":
        raise CandidateConsumerError("Invalid candidate-feed-assets.json schemaVersion")
    if assets.get("isCandidateOnly") is not True or assets.get("isOfficialRelease") is not False or assets.get("signed") is not False:
        raise CandidateConsumerError("Asset manifest must be unsigned candidate-only")
    asset_cli_sha = assets.get("candidateCliExePin", {}).get("sha256")
    if asset_cli_sha != expected_cli_sha256:
        raise CandidateConsumerError("Asset manifest candidateCliExePin.sha256 mismatch")
    unresolved = assets.get("officialReleaseUnresolved", {})
    for k in sorted(req_official):
        if k not in unresolved or unresolved[k] is not None:
            raise CandidateConsumerError(f"Asset manifest officialReleaseUnresolved.{k} must be null")

    gen_assets = assets.get("generatedAssets", [])
    if not isinstance(gen_assets, list) or len(gen_assets) != 1:
        raise CandidateConsumerError("Asset manifest generatedAssets must have exactly 1 feed entry")
    asset_entry = gen_assets[0]
    actual_feed_sha = sha256_bytes(feed_bytes)
    if asset_entry.get("sha256") != actual_feed_sha:
        raise CandidateConsumerError(
            f"Feed file hash tamper detected: actual={actual_feed_sha}, manifest={asset_entry.get('sha256')}"
        )
    if asset_entry.get("bytes") != len(feed_bytes):
        raise CandidateConsumerError("Feed file byte length mismatch against asset manifest")
    if asset_entry.get("canonicalPayloadSha256") != recomputed_payload_sha:
        raise CandidateConsumerError("Asset manifest canonicalPayloadSha256 mismatch")

    return {
        "ok": True,
        "schemaVersion": feed["schemaVersion"],
        "isCandidateOnly": True,
        "isOfficialRelease": False,
        "signed": False,
        "signatureVerificationStatus": "NOT_APPLICABLE_UNSIGNED_CANDIDATE",
        "extensionCount": feed["extensionCount"],
        "slotCount": feed["slotCount"],
        "candidateCliExeSha256": feed_cli_sha,
        "feedFileSha256": actual_feed_sha,
        "canonicalPayloadSha256": recomputed_payload_sha,
        "feed": feed,
    }


def list_candidate_entries(
    feed_path: Path,
    assets_path: Path,
    *,
    pg_major: int | None = None,
    extension: str | None = None,
    expected_cli_sha256: str = EXPECTED_CANDIDATE_CLI_SHA256,
) -> dict[str, Any]:
    """Verify candidate feed first, then list matching extensions and PG majors."""
    verified = verify_candidate_feed(feed_path, assets_path, expected_cli_sha256)
    entries = verified["feed"]["entries"]

    filtered = []
    matched_slots = 0
    for entry in entries:
        if extension is not None and entry["name"] != extension:
            continue
        majors = entry["pgMajors"]
        if pg_major is not None:
            if pg_major not in majors:
                continue
            majors = [pg_major]
        filtered.append(
            {
                "name": entry["name"],
                "pgMajors": majors,
                "slotCount": len(majors),
                "officialReleaseTag": None,
                "officialAssetUrl": None,
                "officialAssetSha256": None,
            }
        )
        matched_slots += len(majors)

    return {
        "ok": True,
        "isCandidateOnly": True,
        "signed": False,
        "signatureVerificationStatus": verified["signatureVerificationStatus"],
        "totalFeedExtensions": verified["extensionCount"],
        "totalFeedSlots": verified["slotCount"],
        "matchedExtensions": len(filtered),
        "matchedSlots": matched_slots,
        "items": filtered,
    }


def _restore_from_journal(target_dir: Path, journal_path: Path) -> dict[str, Any]:
    journal = json.loads(journal_path.read_text(encoding="utf-8"))
    tx_dir = journal_path.parent
    backup_root = tx_dir / "backup"

    restored_files: list[str] = []
    removed_files: list[str] = []

    for rec in reversed(journal.get("touchedFiles", [])):
        rel = rec["relativePath"]
        dest = (target_dir / rel).resolve()
        if not dest.is_relative_to(target_dir):
            raise CandidateConsumerError(f"Journal path escapes target_dir: {rel}")

        if rec["existedBefore"]:
            backup_file = backup_root / rel
            if not backup_file.is_file():
                raise CandidateConsumerError(f"Missing backup file for rollback: {rel}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(backup_file, dest)
            if sha256_file(dest) != rec["preSha256"]:
                raise CandidateConsumerError(f"Rollback integrity mismatch for restored file: {rel}")
            restored_files.append(rel)
        else:
            if dest.exists():
                dest.unlink()
            removed_files.append(rel)

    # Clean up empty directories created during install (bottom-up)
    for rel_dir in sorted(journal.get("createdDirs", []), key=lambda s: len(Path(s).parts), reverse=True):
        d = (target_dir / rel_dir).resolve()
        if d.is_relative_to(target_dir) and d.is_dir():
            try:
                d.rmdir()
            except OSError:
                pass

    journal["status"] = "rolled_back"
    journal_path.write_bytes(canonical_bytes(journal))

    return {
        "ok": True,
        "txId": journal["txId"],
        "status": "rolled_back",
        "restoredFiles": sorted(restored_files),
        "removedFiles": sorted(removed_files),
    }


def install_local_candidate(
    feed_path: Path,
    assets_path: Path,
    *,
    extension: str,
    pg_major: int,
    payload_path: Path,
    payload_sha256: str,
    target_dir: Path,
    expected_cli_sha256: str = EXPECTED_CANDIDATE_CLI_SHA256,
    fail_after_write: bool = False,
) -> dict[str, Any]:
    """Place a local candidate payload into target_dir with atomic journal & automatic rollback on failure."""
    verified = verify_candidate_feed(feed_path, assets_path, expected_cli_sha256)
    safe_target = _validate_safe_target_dir(target_dir)

    # Confirm (extension, pg_major) is declared in the verified 296-slot candidate feed
    entry_map = {e["name"]: e for e in verified["feed"]["entries"]}
    if extension not in entry_map:
        raise CandidateConsumerError(f"Extension {extension!r} not found in candidate feed")
    if pg_major not in entry_map[extension]["pgMajors"]:
        raise CandidateConsumerError(
            f"PG major {pg_major} not supported for {extension!r} in candidate feed "
            f"(supported: {entry_map[extension]['pgMajors']})"
        )

    # Verify local candidate payload file & SHA-256 before touching target_dir
    if not payload_path.is_file():
        raise CandidateConsumerError(f"Local candidate payload file not found: {payload_path}")
    if not SHA256_RE.fullmatch(payload_sha256):
        raise CandidateConsumerError("Invalid payload_sha256 format (expected 64-char lowercase hex)")
    actual_payload_sha = sha256_file(payload_path)
    if actual_payload_sha != payload_sha256:
        raise CandidateConsumerError(
            f"Local payload SHA-256 mismatch: actual={actual_payload_sha}, expected={payload_sha256}"
        )

    safe_target.mkdir(parents=True, exist_ok=True)
    tx_id = f"tx-{uuid.uuid4().hex[:12]}"
    tx_dir = safe_target / STATE_DIR_NAME / tx_id
    backup_root = tx_dir / "backup"
    tx_dir.mkdir(parents=True, exist_ok=False)

    rel_install_dir = Path(f"pg{pg_major}") / extension
    rel_payload = rel_install_dir / payload_path.name
    rel_receipt = rel_install_dir / RECEIPT_FILENAME

    # Record which parent dirs did not exist yet
    created_dirs: list[str] = []
    for candidate_rel in (Path(f"pg{pg_major}"), rel_install_dir):
        if not (safe_target / candidate_rel).exists():
            created_dirs.append(candidate_rel.as_posix())

    touched_files: list[dict[str, Any]] = []
    for rel in (rel_payload, rel_receipt):
        dest = safe_target / rel
        existed = dest.is_file()
        pre_sha = None
        if existed:
            pre_sha = sha256_file(dest)
            b_dest = backup_root / rel
            b_dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(dest, b_dest)
        touched_files.append(
            {
                "relativePath": rel.as_posix(),
                "existedBefore": existed,
                "preSha256": pre_sha,
            }
        )

    journal = {
        "schemaVersion": "pgextwin.candidate-install-journal/v1",
        "txId": tx_id,
        "status": "in_progress",
        "isCandidateOnly": True,
        "signed": False,
        "extension": extension,
        "pgMajor": pg_major,
        "createdDirs": created_dirs,
        "touchedFiles": touched_files,
    }
    journal_path = tx_dir / "journal.json"
    journal_path.write_bytes(canonical_bytes(journal))

    try:
        dest_dir = safe_target / rel_install_dir
        dest_dir.mkdir(parents=True, exist_ok=True)

        # Atomic-style temp copy then replace for payload
        dest_payload = safe_target / rel_payload
        tmp_payload = dest_dir / f".{payload_path.name}.tmp.{tx_id}"
        shutil.copy2(payload_path, tmp_payload)
        os.replace(tmp_payload, dest_payload)

        if fail_after_write:
            raise RuntimeError("Injected post-write placement failure for rollback verification")

        # Post-write hash verification
        if sha256_file(dest_payload) != payload_sha256:
            raise RuntimeError("Post-write SHA-256 verification failed")

        receipt = {
            "schemaVersion": "pgextwin.candidate-install-receipt/v1",
            "txId": tx_id,
            "isCandidateOnly": True,
            "isOfficialRelease": False,
            "signed": False,
            "signatureVerificationStatus": "NOT_APPLICABLE_UNSIGNED_CANDIDATE",
            "extension": extension,
            "pgMajor": pg_major,
            "payloadFilename": payload_path.name,
            "payloadSha256": actual_payload_sha,
            "feedFileSha256": verified["feedFileSha256"],
            "candidateCliExeSha256": verified["candidateCliExeSha256"],
            "officialReleaseTag": None,
            "officialAssetUrl": None,
            "officialAssetSha256": None,
        }
        dest_receipt = safe_target / rel_receipt
        dest_receipt.write_bytes(canonical_bytes(receipt))

        journal["status"] = "committed"
        journal_path.write_bytes(canonical_bytes(journal))

        return {
            "ok": True,
            "txId": tx_id,
            "status": "committed",
            "isCandidateOnly": True,
            "signed": False,
            "extension": extension,
            "pgMajor": pg_major,
            "placedPayload": rel_payload.as_posix(),
            "placedReceipt": rel_receipt.as_posix(),
            "payloadSha256": actual_payload_sha,
        }
    except Exception as exc:
        _restore_from_journal(safe_target, journal_path)
        raise CandidateConsumerError(
            f"Candidate install failed and was automatically rolled back: {exc}",
            rolled_back=True,
            tx_id=tx_id,
        ) from exc


def rollback_candidate_install(target_dir: Path, tx_id: str) -> dict[str, Any]:
    """Explicitly roll back a committed candidate install transaction to exact pre-install state."""
    safe_target = _validate_safe_target_dir(target_dir)
    if not re.fullmatch(r"tx-[0-9a-f]{12}", tx_id):
        raise CandidateConsumerError(f"Invalid txId format: {tx_id!r}")
    journal_path = safe_target / STATE_DIR_NAME / tx_id / "journal.json"
    if not journal_path.is_file():
        raise CandidateConsumerError(f"Transaction journal not found for {tx_id}")
    return _restore_from_journal(safe_target, journal_path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline consumer CLI for PR #1578 unsigned candidate feed artifacts."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser("verify", help="Verify unsigned candidate feed and asset manifest.")
    p_verify.add_argument("--feed", type=Path, default=DEFAULT_FEED)
    p_verify.add_argument("--assets", type=Path, default=DEFAULT_ASSETS)
    p_verify.add_argument("--expected-cli-sha256", default=EXPECTED_CANDIDATE_CLI_SHA256)

    p_list = sub.add_parser("list", help="List extensions/PG majors from verified candidate feed.")
    p_list.add_argument("--feed", type=Path, default=DEFAULT_FEED)
    p_list.add_argument("--assets", type=Path, default=DEFAULT_ASSETS)
    p_list.add_argument("--pg-major", type=int, default=None)
    p_list.add_argument("--extension", default=None)
    p_list.add_argument("--expected-cli-sha256", default=EXPECTED_CANDIDATE_CLI_SHA256)

    p_install = sub.add_parser("install", help="Place local candidate payload into scoped target dir.")
    p_install.add_argument("--feed", type=Path, default=DEFAULT_FEED)
    p_install.add_argument("--assets", type=Path, default=DEFAULT_ASSETS)
    p_install.add_argument("--extension", required=True)
    p_install.add_argument("--pg-major", type=int, required=True)
    p_install.add_argument("--payload", type=Path, required=True)
    p_install.add_argument("--payload-sha256", required=True)
    p_install.add_argument("--target-dir", type=Path, required=True)
    p_install.add_argument("--expected-cli-sha256", default=EXPECTED_CANDIDATE_CLI_SHA256)
    p_install.add_argument("--fail-after-write", action="store_true")

    p_rollback = sub.add_parser("rollback", help="Explicitly roll back a candidate install transaction.")
    p_rollback.add_argument("--target-dir", type=Path, required=True)
    p_rollback.add_argument("--tx-id", required=True)

    args = parser.parse_args(argv)
    try:
        if args.command == "verify":
            res = verify_candidate_feed(args.feed, args.assets, args.expected_cli_sha256)
            out = {k: v for k, v in res.items() if k != "feed"}
        elif args.command == "list":
            out = list_candidate_entries(
                args.feed,
                args.assets,
                pg_major=args.pg_major,
                extension=args.extension,
                expected_cli_sha256=args.expected_cli_sha256,
            )
        elif args.command == "install":
            out = install_local_candidate(
                args.feed,
                args.assets,
                extension=args.extension,
                pg_major=args.pg_major,
                payload_path=args.payload,
                payload_sha256=args.payload_sha256,
                target_dir=args.target_dir,
                expected_cli_sha256=args.expected_cli_sha256,
                fail_after_write=args.fail_after_write,
            )
        elif args.command == "rollback":
            out = rollback_candidate_install(args.target_dir, args.tx_id)
        else:
            raise CandidateConsumerError(f"Unknown command: {args.command}")
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    except CandidateConsumerError as exc:
        err = {"ok": False, "error": str(exc), "rolledBack": exc.rolled_back, "txId": exc.tx_id}
        print(json.dumps(err, ensure_ascii=False, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
