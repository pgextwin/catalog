#!/usr/bin/env python3
"""Fail-closed discovery for the existing independently signed Catalog proposer.

This only emits candidate extension/tag pairs for the already deployed
sync-verified-release.yml verifier. A drift record is NEVER verification of
signed assets, an automatic Release permission or a PR merge authorization.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
from urllib.request import Request, build_opener, HTTPRedirectHandler

if __package__:
    from . import identity_records, package_ledger
    from .verified_release_record import (
        DISTRIBUTED_IDENTITIES,
        Denied as RecordDenied,
        FIRST_RELEASE,
        FIRST_RELEASE_SOURCES,
        INTAKE_ALLOWED,
        read_identity,
    )
else:
    import identity_records
    import package_ledger
    from verified_release_record import (
        DISTRIBUTED_IDENTITIES,
        Denied as RecordDenied,
        FIRST_RELEASE,
        FIRST_RELEASE_SOURCES,
        INTAKE_ALLOWED,
        read_identity,
    )

TAG = re.compile(r"^v[A-Za-z0-9][A-Za-z0-9._-]{0,110}-windows\.[1-9][0-9]*$")
DATE = re.compile(r"^20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")


class Denied(ValueError):
    pass


def require(value, reason):
    if not value:
        raise Denied(reason)


def _is_central_tag(name: str, tag: object) -> bool:
    if type(tag) is not str:
        return False
    match = package_ledger.CENTRAL_TAG.fullmatch(tag)
    return bool(match and match.group(1) == name)


def _resolve_current_route(name: str, record: dict, current: dict, *, central_only: bool = False) -> str:
    """Resolve current ledger row route ('central' or 'legacy'); fail-closed on contradictions."""
    has_repo = "repository" in current
    has_repo_id = "repositoryId" in current
    require(
        has_repo == has_repo_id,
        "missing repository or repositoryId on current Catalog Release row: " + name,
    )
    tag = current.get("releaseTag")
    if not has_repo:
        require(
            not central_only,
            "central-only Catalog Release row must explicitly declare central repository: " + name,
        )
        require(
            type(tag) is str and TAG.fullmatch(tag),
            "missing or malformed current Catalog Release identity",
        )
        return "legacy"

    row_repo = current["repository"]
    row_repo_id = current["repositoryId"]
    if row_repo == package_ledger.CENTRAL_REPOSITORY:
        require(
            type(row_repo_id) is int and row_repo_id == package_ledger.CENTRAL_REPOSITORY_ID,
            "invalid central repositoryId on current Catalog Release row: " + name,
        )
        require(
            _is_central_tag(name, tag),
            "central Catalog Release row must use OD-01 slash tag: " + name,
        )
        return "central"

    if not central_only and row_repo == "pgextwin/" + name:
        top_repo_id = record.get("repositoryId")
        require(
            type(row_repo_id) is int
            and row_repo_id > 0
            and (top_repo_id is None or row_repo_id == top_repo_id),
            "invalid legacy repositoryId on current Catalog Release row: " + name,
        )
        require(
            type(tag) is str and TAG.fullmatch(tag),
            "missing or malformed current Catalog Release identity",
        )
        return "legacy"

    raise Denied("unsupported repository on current Catalog Release row: " + name)


def release_source_repository(name: str, record: dict | None, *, identity: dict | None = None) -> str:
    """Return the GitHub repository to collect public Releases from for an extension."""
    effective_identity = identity if identity is not None else DISTRIBUTED_IDENTITIES.get(name)
    central_only = identity_records.is_central_only_identity(effective_identity)
    if record is None:
        return package_ledger.CENTRAL_REPOSITORY if central_only else "pgextwin/" + name
    expected_repo = identity_records.expected_distribution_repository(name, effective_identity)
    require(
        type(record) is dict
        and record.get("name") == name
        and type(record.get("schemaVersion")) is int
        and record["schemaVersion"] == 1
        and record.get("repository") == expected_repo
        and (not central_only or record.get("repositoryId") == package_ledger.CENTRAL_REPOSITORY_ID),
        "invalid current Catalog record: " + name,
    )
    try:
        current = package_ledger.current_release(record)
    except (ValueError, KeyError, TypeError) as exc:
        raise Denied("invalid current Catalog package ledger: " + name) from exc
    route = _resolve_current_route(name, record, current, central_only=central_only)
    return package_ledger.CENTRAL_REPOSITORY if route == "central" else "pgextwin/" + name


def _validate_v3_index(index):
    require(
        type(index) is dict
        and set(index) == {"schemaVersion", "identitiesDir", "packagesDir", "extensions", "identities"}
        and type(index.get("schemaVersion")) is int and index["schemaVersion"] == 3
        and index.get("identitiesDir") == "identities"
        and index.get("packagesDir") == package_ledger.DIRECTORY
        and isinstance(index.get("extensions"), list)
        and all(type(n) is str for n in index["extensions"])
        and len(index["extensions"]) == len(set(index["extensions"]))
        and isinstance(index.get("identities"), list),
        "invalid or duplicate Catalog distribution roster",
    )
    seen = set()
    dist_entries = set()
    for entry in index["identities"]:
        require(
            type(entry) is dict
            and {"name", "path", "intakeClass"}.issubset(entry)
            and set(entry).issubset({"name", "path", "intakeClass", "ledgerPath"})
            and type(entry.get("name")) is str
            and entry["name"] not in seen
            and entry.get("path") == f"identities/{entry['name']}.json"
            and entry.get("intakeClass") in ("distributed", "research-only"),
            "invalid Catalog v3 identity roster entry",
        )
        name = entry["name"]
        seen.add(name)
        if entry["intakeClass"] == "distributed":
            require(
                entry.get("ledgerPath") == f"{package_ledger.DIRECTORY}/{name}.json",
                "invalid Catalog v3 distributed ledgerPath",
            )
            dist_entries.add(name)
        else:
            require("ledgerPath" not in entry, "research-only entry must not carry ledgerPath")
    require(dist_entries == set(index["extensions"]),
            "Catalog v3 extensions roster disagrees with identities list")


def discover(index, records, published, open_prs, *, manual=None, identities=None):
    """Pure discovery; ALL returned rows still need full signed verification."""
    _validate_v3_index(index)
    indexed = set(index["extensions"])
    authorized = set(INTAKE_ALLOWED)
    first_release = set(FIRST_RELEASE) & set(FIRST_RELEASE_SOURCES)
    require(bool(indexed) and indexed.issubset(authorized)
            and (authorized - indexed).issubset(first_release)
            and set(FIRST_RELEASE).issubset(set(FIRST_RELEASE_SOURCES)),
            "missing established Catalog record or unapproved first-Release identity")
    require(type(open_prs) is list and len(open_prs) < 100, "incomplete PR inventory")
    existing = set()
    for pr in open_prs:
        require(type(pr) is dict and isinstance(pr.get("headRef"), str)
                and isinstance(pr.get("state"), str), "malformed open PR record")
        if pr["state"] == "open":
            existing.add(pr["headRef"])
    if manual is not None:
        require(type(manual) is tuple and len(manual) == 2, "invalid manual request")
        name, tag = manual
        require(name in INTAKE_ALLOWED and type(tag) is str,
                "manual target outside signed Catalog verifier allowlist")
        manual_ident = (
            identities[name]
            if type(identities) is dict and name in identities
            else DISTRIBUTED_IDENTITIES.get(name)
        )
        manual_central_only = identity_records.is_central_only_identity(manual_ident)
        if not manual_central_only and TAG.fullmatch(tag):
            return {"include": [{"extension": name, "release_tag": tag}]}
        is_central_manual = (
            _is_central_tag(name, tag)
            and (
                manual_central_only
                or (
                    type(records) is dict
                    and name in records
                    and release_source_repository(name, records[name], identity=manual_ident)
                    == package_ledger.CENTRAL_REPOSITORY
                )
            )
        )
        require(is_central_manual, "manual target outside signed Catalog verifier allowlist")
        return {"include": [{"extension": name, "release_tag": tag}]}
    require(type(records) is dict and set(records) == indexed,
            "missing or unexpected existing Catalog records")
    if identities is not None:
        require(type(identities) is dict and set(identities) == indexed,
                "missing or unexpected existing Catalog identities")
    require(type(published) is dict and set(published) == set(INTAKE_ALLOWED),
            "incomplete per-repository public Release inventory")
    result = []
    for name in sorted(INTAKE_ALLOWED):
        is_initial = name not in indexed
        ident_for_name = (
            identities[name]
            if identities is not None and name in identities
            else DISTRIBUTED_IDENTITIES.get(name)
        )
        central_only = identity_records.is_central_only_identity(ident_for_name)
        is_central = central_only
        if not is_initial:
            if identities is not None:
                ident = identities[name]
                intake = ident.get("intake") if type(ident) is dict else None
                dist = ident.get("distribution") if type(ident) is dict else None
                expected_repo = identity_records.expected_distribution_repository(name, ident)
                require(
                    type(ident) is dict and type(ident.get("schemaVersion")) is int
                    and ident["schemaVersion"] == 1 and ident.get("name") == name
                    and type(intake) is dict and intake.get("class") == "distributed"
                    and intake.get("distributionAllowed") is True
                    and intake.get("expectedUpstreamRepository") == ident.get("upstreamRepository") == INTAKE_ALLOWED[name]
                    and type(dist) is dict and dist.get("repository") == expected_repo
                    and dist.get("ledgerPath") == f"{package_ledger.DIRECTORY}/{name}.json",
                    "invalid current Catalog identity: " + name,
                )
            else:
                expected_repo = identity_records.expected_distribution_repository(name, ident_for_name)
            record = records[name]
            require(type(record) is dict and record.get("name") == name
                    and type(record.get("schemaVersion")) is int
                    and record["schemaVersion"] == 1
                    and record.get("repository") == expected_repo
                    and (not central_only or record.get("repositoryId") == package_ledger.CENTRAL_REPOSITORY_ID),
                    "invalid current Catalog record: " + name)
            try:
                current = package_ledger.current_release(record)
            except (ValueError, KeyError, TypeError) as exc:
                raise Denied("invalid current Catalog package ledger: " + name) from exc
            require(type(current) is dict, "missing or malformed current Catalog Release identity")
            route = _resolve_current_route(name, record, current, central_only=central_only)
            is_central = route == "central"
            require(type(current.get("publishedAt")) is str
                    and DATE.fullmatch(current["publishedAt"]),
                    "missing or malformed current Catalog Release identity")
        collection = published[name]
        require(type(collection) is list and len(collection) < 100
                and (bool(collection) or is_initial),
                "empty/paginated existing public Release inventory: " + name)
        public = []
        ids = set()
        for r in collection:
            require(type(r) is dict and type(r.get("id")) is int
                    and r["id"] > 0 and r["id"] not in ids
                    and type(r.get("draft")) is bool
                    and type(r.get("prerelease")) is bool
                    and type(r.get("tag_name")) is str,
                    "invalid Release record: " + name)
            ids.add(r["id"])
            tag_ok = _is_central_tag(name, r["tag_name"]) if is_central else bool(TAG.fullmatch(r["tag_name"]))
            if r["draft"] or r["prerelease"] or not tag_ok:
                continue
            require(type(r.get("published_at")) is str and DATE.fullmatch(r["published_at"]),
                    "invalid stable public Release timestamp")
            public.append(r)
        if is_initial and not public:
            # An explicitly registered future extension need not already have
            # a Release. Never fabricate a tag or a blank Catalog record.
            continue
        require(public, "no eligible public stable Releases: " + name)
        latest = max(public, key=lambda r: (r["published_at"], r["id"]))
        tag = latest["tag_name"]
        if not is_initial:
            if tag == current["releaseTag"]:
                continue
            require(latest["published_at"] > current["publishedAt"],
                    "would downgrade or replace newer Catalog record: " + name)
        if "auto-catalog/" + name + "-" + tag in existing:
            continue
        result.append({"extension": name, "release_tag": tag})
    return {"include": result}


class RejectRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


class GithubReader:
    def __init__(self, token):
        require(type(token) is str and bool(token), "GitHub read token required")
        self.token = token
        self.open = build_opener(RejectRedirect()).open

    def get(self, relative):
        require(type(relative) is str and (
            relative == "repos/pgextwin/catalog/pulls?state=open&base=main&per_page=100"
            or re.fullmatch(r"repos/pgextwin/[a-z][a-z0-9_]*/releases\?per_page=100", relative)
        ), "non-allowlisted GitHub GET path")
        request = Request("https://api.github.com/" + relative, headers={
            "Authorization": "Bearer " + self.token,
            "Accept": "application/vnd.github+json",
            "User-Agent": "pgextwin-catalog-signed-reconcile"
        }, method="GET")
        with self.open(request, timeout=25) as response:
            require(response.status == 200
                    and not re.search(r'\brel\s*=\s*"?next"?', response.headers.get("Link", ""), re.I),
                    "incomplete/paginated GitHub Release or PR inventory")
            body = response.read(2 * 1024 * 1024 + 1)
            require(len(body) <= 2 * 1024 * 1024, "GitHub response too large")
        return json.loads(body.decode("utf-8"))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--catalog-root", default=".")
    parser.add_argument("--manual-extension")
    parser.add_argument("--manual-tag")
    args = parser.parse_args()
    try:
        require(os.environ.get("GITHUB_REPOSITORY") == "pgextwin/catalog"
                and os.environ.get("GITHUB_REF") == "refs/heads/main",
                "Catalog reconciler only from protected main")
        event = os.environ.get("GITHUB_EVENT_NAME")
        require(event in ("schedule", "workflow_dispatch", "issue_comment"), "unsupported event")
        root = Path(args.catalog_root)
        index = json.loads((root / "index.json").read_text("utf-8"))
        _validate_v3_index(index)
        records = {name: json.loads((root / package_ledger.DIRECTORY / (name + ".json")).read_text("utf-8"))
                   for name in index["extensions"]}
        identities = {name: read_identity(root / "identities" / (name + ".json"), expected_name=name)
                      for name in index["extensions"]}
        api = GithubReader(os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"))
        prs = api.get("repos/pgextwin/catalog/pulls?state=open&base=main&per_page=100")
        pr_rows = [{"state": r["state"], "headRef": r["head"]["ref"]} for r in prs]
        manual = None
        if event in ("workflow_dispatch","issue_comment"):
            require(args.manual_extension is not None and args.manual_tag is not None,
                    "manual trigger requires explicit extension and tag")
            manual = (args.manual_extension, args.manual_tag)
        else:
            require(args.manual_extension is None and args.manual_tag is None,
                    "scheduled trigger must not accept user-provided tag")
        if manual:
            releases = {}
        else:
            central_cache = None
            releases = {}
            for name in sorted(INTAKE_ALLOWED):
                target_repo = release_source_repository(
                    name, records.get(name), identity=identities.get(name)
                )
                if target_repo == package_ledger.CENTRAL_REPOSITORY:
                    if central_cache is None:
                        central_cache = api.get(
                            f"repos/{package_ledger.CENTRAL_REPOSITORY}/releases?per_page=100"
                        )
                    releases[name] = central_cache
                else:
                    releases[name] = api.get("repos/pgextwin/" + name + "/releases?per_page=100")
        matrix = discover(index, records, releases, pr_rows, manual=manual, identities=identities)
        output = json.dumps(matrix, separators=(",", ":"), sort_keys=True)
        enabled = "true" if matrix["include"] else "false"
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
                out.write("targets=" + output + "\n")
                out.write("has_changes=" + enabled + "\n")
        print("Catalog signed revalidation candidates:", len(matrix["include"]))
        for row in matrix["include"]:
            print(row["extension"], row["release_tag"], "INDEPENDENT_SIGNED_VERIFICATION_REQUIRED")
        return 0
    except (Denied, RecordDenied, KeyError, TypeError, ValueError, OSError) as error:
        print("CATALOG DELTA DISCOVERY DENIED:", str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
