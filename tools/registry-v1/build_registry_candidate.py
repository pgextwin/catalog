"""Build a deterministic pgextwin.registry/v1 JSON candidate from verified inventories.

This tool never invents GitHub Release IDs, Asset IDs, SHA-256 digests, or approval
evidence. Every central, external, or standalone asset must supply its real verified
metadata; missing or malformed fields fail closed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from compile_feed import (
    REGISTRY,
    canonical,
    compile_feed,
    compute_approval_binding,
    demand,
    strict_read,
)

DEFAULT_BUILD_REPO_ID = 1512723678
DEFAULT_CATALOG_REPO_ID = 1512723737


def build_registry(
    *,
    central_inventory: dict,
    external_inventory: dict | None,
    build_repository_id: int,
    supported_pg_majors: list[int],
    reviewed_by: str,
    reviewed_at: str,
    approval_status: str = "approved",
) -> dict:
    demand(approval_status in {"approved", "pending", "denied"}, "invalid approval status")
    providers: dict[str, dict] = {
        "pgextwin-build": {
            "id": "pgextwin-build",
            "origin": "central",
            "sourceUrl": "https://github.com/pgextwin/build",
            "githubRepository": "pgextwin/build",
            "githubRepositoryId": build_repository_id,
            "hosts": ["github.com"],
        }
    }
    packages_by_name: dict[str, dict] = {}

    if external_inventory is not None:
        for prov in external_inventory.get("providers", []):
            pid = prov["id"]
            demand(pid != "pgextwin-build" and pid not in providers, f"duplicate provider: {pid}")
            providers[pid] = prov

    def add_route(pkg_meta: dict, route_raw: dict) -> None:
        name = pkg_meta["name"]
        if name not in packages_by_name:
            packages_by_name[name] = {
                "name": name,
                "displayName": pkg_meta["displayName"],
                "summary": pkg_meta["summary"],
                "category": pkg_meta["category"],
                "routes": [],
            }
        provider = providers[route_raw["providerId"]]
        rel = dict(route_raw["release"])
        route = {
            "providerId": route_raw["providerId"],
            "priority": route_raw["priority"],
            "pgMajors": route_raw["pgMajors"],
            "release": {
                "version": rel["version"],
                "packagingRevision": rel["packagingRevision"],
                "license": rel["license"],
                "evidenceRefs": rel["evidenceRefs"],
                "assets": rel["assets"],
                "approval": {
                    "status": approval_status,
                    "reviewedBy": None,
                    "reviewedAt": None,
                    "reviewDigest": None,
                },
            },
        }
        if approval_status == "approved":
            digest = compute_approval_binding(name, provider, route)
            route["release"]["approval"] = {
                "status": "approved",
                "reviewedBy": reviewed_by,
                "reviewedAt": reviewed_at,
                "reviewDigest": digest,
            }
        packages_by_name[name]["routes"].append(route)

    for pkg in central_inventory.get("packages", []):
        for route in pkg["routes"]:
            demand(route["providerId"] == "pgextwin-build", f"{pkg['name']}: expected central provider")
            add_route(pkg, route)

    if external_inventory is not None:
        for pkg in external_inventory.get("packages", []):
            for route in pkg["routes"]:
                demand(route["providerId"] != "pgextwin-build", f"{pkg['name']}: external cannot use central provider")
                add_route(pkg, route)

    return {
        "schemaVersion": REGISTRY,
        "supportedPgMajors": sorted(supported_pg_majors),
        "providers": [providers[k] for k in sorted(providers)],
        "packages": [packages_by_name[k] for k in sorted(packages_by_name)],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--central-inventory", type=Path, required=True)
    parser.add_argument("--external-inventory", type=Path, default=None)
    parser.add_argument("--build-repository-id", type=int, default=DEFAULT_BUILD_REPO_ID)
    parser.add_argument("--catalog-repository-id", type=int, default=DEFAULT_CATALOG_REPO_ID)
    parser.add_argument("--supported-pg-majors", default="15,16,17,18,19")
    parser.add_argument("--reviewed-by", required=True)
    parser.add_argument("--reviewed-at", required=True)
    parser.add_argument("--approval-status", choices=["approved", "pending", "denied"], default="approved")
    parser.add_argument("--verify-compile-commit", default="0" * 40,
                        help="40-hex commit used to dry-run compile_feed.py validation before writing output")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        majors = [int(x.strip()) for x in args.supported_pg_majors.split(",") if x.strip()]
        central = strict_read(args.central_inventory)
        external = strict_read(args.external_inventory) if args.external_inventory else None
        reg = build_registry(
            central_inventory=central,
            external_inventory=external,
            build_repository_id=args.build_repository_id,
            supported_pg_majors=majors,
            reviewed_by=args.reviewed_by,
            reviewed_at=args.reviewed_at,
            approval_status=args.approval_status,
        )
        if args.approval_status == "approved":
            feed = compile_feed(
                reg,
                catalog_commit=args.verify_compile_commit,
                catalog_repository_id=args.catalog_repository_id,
                build_repository_id=args.build_repository_id,
            )
            item_count = len(feed["items"])
        else:
            item_count = sum(
                len(r["release"]["assets"]) for p in reg["packages"] for r in p["routes"]
            )
        raw = canonical(reg)
        with args.output.open("xb") as f:
            f.write(raw)
        print(
            f"REGISTRY_CANDIDATE_OK packages={len(reg['packages'])} items={item_count} "
            f"status={args.approval_status} sha256={hashlib.sha256(raw).hexdigest()}"
        )
        return 0
    except (ValueError, OSError, TypeError, KeyError) as exc:
        print(f"DENY {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
