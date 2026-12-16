#!/usr/bin/env python3
"""Canary 4-way status classifier and publication-diff manifest target generator (P1-3).

Explicitly distinguishes canary outcomes into:
  - EXECUTED_PASS: live fetch actually executed and passed
  - REUSED: unchanged feed metadata reused prior verified publication (not live-fetched)
  - OUT_OF_SCOPE: trigger had no eligible feed publication target
  - UNVERIFIED: live fetch was skipped, cancelled, failed, or missing (never PASS)

Also computes central manifest update targets directly from the diff between
published catalog package ledgers (`packages/*.json`) and the central manifest
inventory (`central-zip-t0-t3-manifest.json`).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

STATUS_EXECUTED_PASS = "EXECUTED_PASS"
STATUS_REUSED = "REUSED"
STATUS_OUT_OF_SCOPE = "OUT_OF_SCOPE"
STATUS_UNVERIFIED = "UNVERIFIED"

VALID_STATUSES = frozenset({
    STATUS_EXECUTED_PASS,
    STATUS_REUSED,
    STATUS_OUT_OF_SCOPE,
    STATUS_UNVERIFIED,
})

CENTRAL_REPOSITORY = "pgextwin/build"


def classify_canary_result(
    *,
    publication_ready: bool,
    publication_reason: str,
    anonymous_result: str,
    authenticated_result: str,
) -> dict[str, Any]:
    """Classify a canary workflow run into one of 4 explicit statuses.

    Rules:
      - `skipped` live-fetch jobs are NEVER classified as live-fetch PASS.
      - `EXECUTED_PASS` requires `publication_ready=True` AND both `anonymous`
        and `latest-real-70` (`authenticated`) to have `result == "success"`.
      - When `publication_ready=False`:
          * `publication_reason == "reused"` -> `REUSED` (liveFetchVerified=False)
          * `publication_reason == "out_of_scope"` -> `OUT_OF_SCOPE` (liveFetchVerified=False)
          * anything else -> `UNVERIFIED` (liveFetchVerified=False)
      - When `publication_ready=True` and either live-fetch job is not `"success"`
        (including `"skipped"`, `"failure"`, `"cancelled"`, or empty) -> `UNVERIFIED`
        with `liveFetchVerified=False` and `shouldFail=True`.
    """
    reason = (publication_reason or "").strip().lower()
    anon = (anonymous_result or "").strip().lower()
    auth = (authenticated_result or "").strip().lower()

    if not publication_ready:
        if reason == "reused":
            return {
                "status": STATUS_REUSED,
                "liveFetchVerified": False,
                "shouldFail": False,
                "reason": "Feed metadata unchanged; reused prior verified publication without live fetch.",
                "jobs": {"anonymous": anon or "skipped", "authenticated": auth or "skipped"},
            }
        if reason == "out_of_scope":
            return {
                "status": STATUS_OUT_OF_SCOPE,
                "liveFetchVerified": False,
                "shouldFail": False,
                "reason": "Upstream feed workflow had no metadata publication change (out of scope).",
                "jobs": {"anonymous": anon or "skipped", "authenticated": auth or "skipped"},
            }
        return {
            "status": STATUS_UNVERIFIED,
            "liveFetchVerified": False,
            "shouldFail": False,
            "reason": f"Publication gate did not ready live fetch (reason={reason or 'unknown'}).",
            "jobs": {"anonymous": anon or "skipped", "authenticated": auth or "skipped"},
        }

    if anon == "success" and auth == "success":
        return {
            "status": STATUS_EXECUTED_PASS,
            "liveFetchVerified": True,
            "shouldFail": False,
            "reason": "Both anonymous and authenticated Windows live-fetch canary jobs executed and passed.",
            "jobs": {"anonymous": anon, "authenticated": auth},
        }

    return {
        "status": STATUS_UNVERIFIED,
        "liveFetchVerified": False,
        "shouldFail": True,
        "reason": (
            f"Publication was ready, but live-fetch canary did not complete with success "
            f"(anonymous={anon or 'missing'}, authenticated={auth or 'missing'}). "
            "Skipped/incomplete jobs are never treated as live-fetch PASS."
        ),
        "jobs": {"anonymous": anon or "missing", "authenticated": auth or "missing"},
    }


def _latest_release_from_ledger(doc: dict[str, Any]) -> dict[str, Any]:
    releases = doc.get("releases")
    if not isinstance(releases, list) or not releases:
        raise ValueError(f"{doc.get('name', '?')}: ledger has no releases")
    latest_id = doc.get("latestReleaseId")
    if latest_id is not None:
        for rel in releases:
            if rel.get("releaseId") == latest_id:
                return rel
    return releases[-1]


def compute_manifest_update_targets(
    packages_dir: Path,
    central_manifests: list[dict[str, Any]],
) -> dict[str, Any]:
    """Derive central manifest update targets from the diff between published
    `packages/*.json` central releases and `central-zip-t0-t3-manifest.json`.
    """
    manifest_by_ext: dict[str, dict[str, Any]] = {}
    for entry in central_manifests:
        ext = entry.get("extension")
        if not isinstance(ext, str) or not ext:
            raise ValueError("Invalid central manifest entry: missing extension")
        if ext in manifest_by_ext:
            raise ValueError(f"Duplicate central manifest entry for {ext}")
        manifest_by_ext[ext] = entry

    targets: list[dict[str, Any]] = []
    up_to_date: list[str] = []
    central_extensions: set[str] = set()

    for path in sorted(packages_dir.glob("*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        ext = doc["name"]
        latest = _latest_release_from_ledger(doc)
        repo = latest.get("repository", doc.get("repository"))
        if repo != CENTRAL_REPOSITORY:
            continue
        central_extensions.add(ext)
        published_tag = latest["releaseTag"]
        published_release_id = latest.get("releaseId")
        published_majors = sorted(
            (str(p["pgMajor"]) for p in latest.get("packages", [])),
            key=int,
        )
        manifest_entry = manifest_by_ext.get(ext)
        if manifest_entry is None:
            targets.append({
                "extension": ext,
                "action": "CREATE_MANIFEST",
                "reason": "missing_manifest",
                "manifestTag": None,
                "publishedTag": published_tag,
                "publishedReleaseId": published_release_id,
                "pgMajors": published_majors,
            })
        elif manifest_entry.get("od01Tag") != published_tag:
            targets.append({
                "extension": ext,
                "action": "UPDATE_MANIFEST",
                "reason": "tag_mismatch",
                "manifestTag": manifest_entry.get("od01Tag"),
                "publishedTag": published_tag,
                "publishedReleaseId": published_release_id,
                "pgMajors": published_majors,
            })
        elif manifest_entry.get("stageStatus") != "COMPLETE_T0_T3":
            targets.append({
                "extension": ext,
                "action": "UPDATE_MANIFEST",
                "reason": "incomplete_stage_status",
                "manifestTag": manifest_entry.get("od01Tag"),
                "publishedTag": published_tag,
                "publishedReleaseId": published_release_id,
                "pgMajors": published_majors,
            })
        else:
            up_to_date.append(ext)

    stale_manifests = sorted(set(manifest_by_ext) - central_extensions)
    return {
        "schemaVersion": "pgextwin-manifest-diff-targets/v1",
        "centralExtensionCount": len(central_extensions),
        "upToDateCount": len(up_to_date),
        "updateTargetCount": len(targets),
        "updateTargets": targets,
        "staleManifestExtensions": stale_manifests,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Canary 4-way status classifier and manifest diff target generator.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_cls = sub.add_parser("classify", help="Classify canary run status")
    p_cls.add_argument("--publication-ready", required=True, choices=["true", "false"])
    p_cls.add_argument("--publication-reason", default="")
    p_cls.add_argument("--anonymous-result", default="")
    p_cls.add_argument("--authenticated-result", default="")
    p_cls.add_argument("--output-json", type=Path, default=None)

    p_diff = sub.add_parser("manifest-diff", help="Compute manifest update targets from publication diff")
    p_diff.add_argument("--packages-dir", type=Path, required=True)
    p_diff.add_argument("--central-manifest", type=Path, required=True)
    p_diff.add_argument("--output-json", type=Path, default=None)

    args = parser.parse_args(argv)
    if args.cmd == "classify":
        result = classify_canary_result(
            publication_ready=(args.publication_ready == "true"),
            publication_reason=args.publication_reason,
            anonymous_result=args.anonymous_result,
            authenticated_result=args.authenticated_result,
        )
        if args.output_json is not None:
            args.output_json.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(
            f"CANARY_RESULT_STATUS={result['status']} "
            f"LIVE_FETCH_VERIFIED={'true' if result['liveFetchVerified'] else 'false'} "
            f"ANONYMOUS={result['jobs']['anonymous']} "
            f"AUTHENTICATED={result['jobs']['authenticated']}"
        )
        return 1 if result["shouldFail"] else 0

    raw_manifests = json.loads(args.central_manifest.read_text(encoding="utf-8"))
    if not isinstance(raw_manifests, list):
        raise ValueError("Central manifest JSON must be an array")
    diff_report = compute_manifest_update_targets(args.packages_dir, raw_manifests)
    text = json.dumps(diff_report, indent=2) + "\n"
    if args.output_json is not None:
        args.output_json.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
