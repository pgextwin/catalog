"""Compile a reviewed v1 registry into a deterministic, *unsigned* feed candidate."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

REGISTRY = "pgextwin.registry/v1"
FEED = "pgextwin.catalog.feed/v1"
ORIGINS = {"central", "external", "standalone"}
CATEGORIES = {"extensions", "spatial", "tools", "drivers"}
KINDS = {"license", "upstream", "original-get", "provenance", "sbom"}
PROFILES = {"standard": 64 * 1024**2, "large-bundle": 128 * 1024**2}
ARCHITECTURES = {"x64", "x86"}
MSI_SIZE_LIMIT = 64 * 1024**2
ASSET_HOSTS = {"github.com", "download-cache.osgeo.org", "repository.cybertec.at",
               "packages.groonga.org", "ftp.postgresql.org"}
SLUG = r"[a-z][a-z0-9_-]{0,63}"
REPO = r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"
SHA = r"[0-9a-f]{64}"
TIME = r"\d{4}-\d{2}-\d{2}"
RELEASE_TAG = r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,127})?"
ASSET = r"[A-Za-z0-9][A-Za-z0-9._-]{0,154}\.(?:zip|msi)"
DEVICES = {"CON", "PRN", "AUX", "NUL"} | {f"{a}{i}" for a in ("COM", "LPT") for i in range(10)}
MAX_ROWS = 4096
MAX_JSON_BYTES = 2 * 1024 * 1024


class InvalidRegistry(ValueError):
    pass


def demand(condition: bool, message: str) -> None:
    if not condition:
        raise InvalidRegistry(message)


def unique_object(pairs):
    out = {}
    for key, val in pairs:
        demand(key not in out, f"duplicate JSON property: {key}")
        out[key] = val
    return out


def strict_read(path: Path):
    with path.open("rb") as f:
        raw = f.read(8 * MAX_JSON_BYTES + 1)
    demand(len(raw) <= 8 * MAX_JSON_BYTES, "registry exceeds size limit")

    def invalid_constant(_):
        raise InvalidRegistry("nonfinite JSON number")

    return json.loads(raw, object_pairs_hook=unique_object, parse_constant=invalid_constant)


def strict(obj, required: str) -> None:
    fields = set(required.split())
    demand(isinstance(obj, dict) and set(obj) == fields, f"expected object fields: {sorted(fields)}")


def matches(value, pattern: str) -> bool:
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def clock_day(value):
    demand(matches(value, TIME), "invalid review date")
    date.fromisoformat(value)


def integer(value, low=1, high=2**63-1):
    return type(value) is int and low <= value <= high


def txt(value, length):
    return isinstance(value, str) and 1 <= len(value) <= length and bool(value.strip()) and not any(
        ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in value)


def major(value):
    return integer(value, 15, 32)


def safe_slug(value):
    return matches(value, SLUG) and value.upper() not in DEVICES


def url(value, hosts=None, *, asset_name=None):
    demand(txt(value, 2048) and value.isascii() and
           not any(x in value for x in ("\\", " ", "#")), "invalid HTTPS URL")
    p = urlsplit(value)
    demand(p.scheme == "https" and p.hostname is not None and
           p.netloc == p.hostname and ".." not in p.path.split("/") and
           "." not in p.path.split("/") and p.path.startswith("/"), "unsafe HTTPS URL")
    if hosts is not None:
        demand(p.hostname in hosts, "download host is not approved for this provider")
    if asset_name is not None:
        demand(len(value) <= 1024 and not p.query and "%" not in p.path and
               p.path.split("/")[-1] == asset_name, "asset URL must be fixed and end in the exact asset name")
    return p


def canonical(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                       allow_nan=False) + "\n").encode("utf-8")


def compute_approval_binding(package_name, provider, route):
    """Return the exact evidence-stream identity for a review; does not grant approval."""
    return hashlib.sha256(canonical({
        "package": package_name, "provider": provider,
        "pgMajors": route["pgMajors"], "priority": route["priority"],
        "release": {k: v for k, v in route["release"].items() if k != "approval"}
    })).hexdigest()


def compile_feed(registry, *, catalog_commit, catalog_repository_id, build_repository_id):
    demand(matches(catalog_commit, r"[0-9a-f]{40}") and integer(catalog_repository_id) and
           integer(build_repository_id) and catalog_repository_id != build_repository_id,
           "two distinct positive repository IDs and exact commit are required")
    strict(registry, "schemaVersion supportedPgMajors providers packages")
    demand(registry["schemaVersion"] == REGISTRY, "unsupported registry schema")
    cohort = registry["supportedPgMajors"]
    demand(isinstance(cohort, list) and 1 <= len(cohort) <= 12 and
           all(major(pg) for pg in cohort) and cohort == list(range(cohort[0], cohort[-1] + 1)),
           "supportedPostgreSQL majors must be contiguous, ordered, unique")
    providers = {}
    demand(isinstance(registry["providers"], list) and 1 <= len(registry["providers"]) <= MAX_ROWS, "missing providers")
    for p in registry["providers"]:
        strict(p, "id origin sourceUrl githubRepository githubRepositoryId hosts")
        demand(safe_slug(p["id"]) and p["id"] not in providers, "duplicate or invalid provider ID")
        demand(p["origin"] in ORIGINS, "invalid origin")
        url(p["sourceUrl"])
        hosts = p["hosts"]
        demand(isinstance(hosts, list) and bool(hosts) and all(matches(h, r"[a-z0-9.-]+\.[a-z]+") for h in hosts)
               and len(hosts) <= 16 and len(set(hosts)) == len(hosts) and set(hosts) <= ASSET_HOSTS, "provider requires distinct hostnames")
        gh_repo, gh_id = p["githubRepository"], p["githubRepositoryId"]
        demand((gh_repo is None and gh_id is None and "github.com" not in hosts) or
               (matches(gh_repo, REPO) and integer(gh_id) and hosts == ["github.com"]),
               "GitHub Release providers require pinned repository path and numeric ID")
        if p["origin"] == "central":
            demand(gh_repo == "pgextwin/build" and gh_id == build_repository_id,
                   "central provider must be the fixed build repository")
        else:
            demand(gh_repo != "pgextwin/build" and gh_id != build_repository_id,
                   "the build repository must not be presented as an external provider")
        providers[p["id"]] = p

    package_names, rows = set(), []
    demand(isinstance(registry["packages"], list) and 1 <= len(registry["packages"]) <= MAX_ROWS, "missing packages")
    for pkg in registry["packages"]:
        strict(pkg, "name displayName summary category routes")
        name = pkg["name"]
        demand(safe_slug(name) and name not in package_names, "invalid or duplicate package name")
        package_names.add(name)
        demand(txt(pkg["displayName"], 256) and txt(pkg["summary"], 1024) and
               pkg["category"] in CATEGORIES, f"{name}: invalid display metadata")
        demand(isinstance(pkg["routes"], list) and 1 <= len(pkg["routes"]) <= 32, f"{name}: missing routes")
        slots = {}
        for route in pkg["routes"]:
            strict(route, "providerId priority pgMajors release")
            demand(isinstance(route["providerId"], str) and route["providerId"] in providers and
                   integer(route["priority"], 0, 2**31-1), f"{name}: unregistered provider or invalid priority")
            provider = providers[route["providerId"]]
            origin = provider["origin"]
            majors = route["pgMajors"]
            if origin == "standalone":
                demand(majors is None, f"{name}: standalone requires null pgMajors")
                majors = [None]
            else:
                demand(isinstance(majors, list) and bool(majors) and
                       all(major(pg) and pg in cohort for pg in majors) and
                       majors == sorted(set(majors)), f"{name}: canonical pgMajors required")
            rel = route["release"]
            strict(rel, "version packagingRevision license evidenceRefs approval assets")
            demand(txt(rel["version"], 128) and integer(rel["packagingRevision"], 1, 2**31-1) and
                   txt(rel["license"], 256), f"{name}: invalid release metadata")
            refs = rel["evidenceRefs"]
            demand(isinstance(refs, list) and len(refs) <= 128, f"{name}: invalid evidence set")
            ref_keys = set()
            for ref in refs:
                strict(ref, "kind url sha256")
                demand(ref["kind"] in KINDS and matches(ref["sha256"], SHA), f"{name}: invalid evidence")
                url(ref["url"])
                ref_key = (ref["kind"], ref["url"])
                demand(ref_key not in ref_keys, f"{name}: duplicate evidence")
                ref_keys.add(ref_key)
            approval = rel["approval"]
            strict(approval, "status reviewedBy reviewedAt reviewDigest")
            status = approval["status"]
            demand(status in {"approved", "pending", "denied"}, f"{name}: invalid review status")
            if status == "approved":
                needed = {"license", "provenance", "sbom"} if origin == "central" else {
                    "license", "upstream", "original-get"}
                demand(needed <= {x["kind"] for x in refs} and txt(approval["reviewedBy"], 128) and
                       approval["reviewDigest"] == compute_approval_binding(name, provider, route),
                       f"{name}: approval missing required evidence or bound to different bytes/scope")
                clock_day(approval["reviewedAt"])
            else:
                demand(all(approval[k] is None for k in ("reviewedBy", "reviewedAt", "reviewDigest")),
                       f"{name}: nonapproved route must not present an approval binding")

            assets = rel["assets"]
            demand(isinstance(assets, list) and
                   (1 <= len(assets) <= len(ARCHITECTURES) if origin == "standalone" else len(assets) == len(majors)),
                   f"{name}: one asset per PG/architecture slot required")
            seen_slots = set()
            for a in assets:
                axes = {"parity", "sourcePatch", "parityReasons"}
                has_axes = isinstance(a, dict) and bool(axes & set(a))
                strict(a, "pgMajor architecture assetKind aliases releaseTag assetName downloadUrl sha256 bytes zipProfile repositoryId releaseId assetId" +
                       (" parity sourcePatch parityReasons" if has_axes else ""))
                if has_axes:
                    demand(a["parity"] in ("upstream", "noted", "custom-port", "limited") and
                           a["sourcePatch"] in ("none", "build_compat", "runtime_patch", "custom_port") and
                           isinstance(a["parityReasons"], list) and len(a["parityReasons"]) <= 8 and
                           all(isinstance(x, str) and x in ("os_behavior", "edition_scope", "build_option", "package_scope",
                               "external_dependency", "runtime_patch_unverified", "custom_port", "feature_limited") for x in a["parityReasons"]) and
                           len(set(a["parityReasons"])) == len(a["parityReasons"]) and
                           (a["parity"] == "upstream") == (len(a["parityReasons"]) == 0),
                           f"{name}: invalid explicit signed compatibility axes")
                pg, arch, kind = a["pgMajor"], a["architecture"], a["assetKind"]
                demand((pg is None or major(pg)) and pg in majors and arch in ARCHITECTURES and
                       (pg, arch) not in seen_slots and (origin == "standalone" or (arch == "x64" and kind == "zip")),
                       f"{name}: asset PG/architecture slot is invalid or duplicate")
                seen_slots.add((pg, arch))
                placement = f"{name}/{pg}/{arch}"
                demand(matches(a["assetName"], ASSET) and a["assetName"].endswith("." + kind) and
                       a["assetName"].split(".")[0].upper() not in DEVICES and
                       matches(a["releaseTag"], RELEASE_TAG) and matches(a["sha256"], SHA) and
                       ((kind == "zip" and a["zipProfile"] in PROFILES and integer(a["bytes"], 4, PROFILES[a["zipProfile"]])) or
                        (kind == "msi" and a["zipProfile"] is None and integer(a["bytes"], 3 * 512, MSI_SIZE_LIMIT))),
                       f"{placement}: invalid format, profile, or asset pin")
                alias_names = set()
                demand(isinstance(a["aliases"], list) and len(a["aliases"]) <= 16, f"{placement}: invalid alias set")
                for alias in a["aliases"]:
                    strict(alias, "name version")
                    demand(safe_slug(alias["name"]) and alias["name"] not in alias_names and
                           txt(alias["version"], 128), f"{placement}: unsafe or duplicate alias")
                    alias_names.add(alias["name"])
                repo = provider["githubRepository"]
                url(a["downloadUrl"], provider["hosts"], asset_name=a["assetName"])
                if repo is not None:
                    demand(a["repositoryId"] == provider["githubRepositoryId"] and
                           integer(a["releaseId"]) and integer(a["assetId"]) and
                           a["downloadUrl"] == f"https://github.com/{repo}/releases/download/{a['releaseTag']}/{a['assetName']}",
                           f"{name}: GitHub Release URL and all three IDs must match")
                else:
                    demand(all(a[k] is None for k in ("repositoryId", "releaseId", "assetId")), f"{name}: invalid non-GitHub IDs")
                if origin == "central":
                    demand(a["assetName"].startswith(name + "-") and
                           a["assetName"].endswith(f"-pg{pg}-windows-x64.zip") and
                           re.fullmatch(re.escape(name) +
                               r"/v[0-9]+(?:\.[0-9]+){1,3}(?:-[0-9]{8})?-windows\." +
                               str(rel["packagingRevision"]), a["releaseTag"]) is not None,
                           f"{name}: invalid central ZIP filename or packaging tag")
                row = {**a, "name": name, "displayName": pkg["displayName"], "summary": pkg["summary"],
                       "category": pkg["category"], "origin": origin, "version": rel["version"],
                       "packagingRevision": rel["packagingRevision"], "license": rel["license"],
                       "providerId": provider["id"], "githubRepository": repo,
                       "aliases": sorted(a["aliases"], key=lambda x: x["name"]),
                       "evidenceRefs": sorted(refs, key=lambda r: (r["kind"], r["url"]))}
                slots.setdefault((pg, arch), []).append((route["priority"], status, row))
        for slot, pool in slots.items():
            pool.sort(key=lambda x: x[0])
            demand(len({x[0] for x in pool}) == len(pool), f"{name} PG{slot}: ambiguous provider priority")
            _, status, row = pool[0]
            demand(status == "approved", f"{name} PG{slot}: preferred route is not approved; no fallback")
            rows.append(row)

    owners = {}
    for row in rows:
        for alias in row["aliases"]:
            demand(alias["name"] not in package_names and
                   owners.setdefault(alias["name"], row["name"]) == row["name"], "ambiguous canonical alias")
    demand(1 <= len(rows) <= MAX_ROWS, "invalid selected roster size")
    rows.sort(key=lambda a: (a["name"], a["origin"], a["pgMajor"] is None, a["pgMajor"] or 0, a["architecture"], a["assetName"]))
    out = {
        "schemaVersion": FEED, "catalogCommit": catalog_commit, "repository": "pgextwin/catalog",
        "catalogRepositoryId": catalog_repository_id, "buildRepositoryId": build_repository_id,
        "releaseTag": "catalog-feed-" + catalog_commit,
        "supportedPgMajors": cohort, "verificationLevel": "CATALOG_FEED_SIGNED_CLAIM_ONLY",
        "extensionSignatureVerified": False, "publicationAuthorized": False, "installAuthorized": False,
        "items": rows,
    }
    demand(len(canonical(out)) <= MAX_JSON_BYTES, "feed exceeds the client size limit")
    return out


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--registry", type=Path, required=True)
    p.add_argument("--catalog-commit", required=True)
    p.add_argument("--catalog-repository-id", type=int, required=True)
    p.add_argument("--build-repository-id", type=int, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args(argv)
    try:
        result = compile_feed(strict_read(args.registry), catalog_commit=args.catalog_commit,
                              catalog_repository_id=args.catalog_repository_id,
                              build_repository_id=args.build_repository_id)
        data = canonical(result)
        with args.output.open("xb") as f:
            f.write(data)
        print(f"CANDIDATE_ONLY items={len(result['items'])} sha256={hashlib.sha256(data).hexdigest()}")
        return 0
    except (ValueError, OSError, TypeError, KeyError) as exc:
        print(f"DENY {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
