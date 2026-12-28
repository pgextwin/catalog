"""Generate central/external registry inventories from reviewed metadata plus real assets.

Inputs
------
* ``--root``: this catalog.  ``tools/registry-v1/inventory-review-baseline.json``
  fixes the central roster (63 extensions / 296 slots); ``registry/current.pending.json``
  and ``production-evidence-46.json`` are cross-checked only and never supply a
  Release asset.
* ``--legacy-catalog``: the old catalog clone.  ``packages/*.json``,
  ``identities/*.json``, ``index.json``, ``external/direct-get.json`` (23
  selections) and ``external/standalone-get.json`` (3 selections) supply the
  metadata recorded in the report's per-package provenance map.
* ``--asset-manifest``: genuine post-Release assets, schema
  ``pgextwin.release-asset-manifest/v1``::

      {"schema": "pgextwin.release-asset-manifest/v1", "assets": [
        {"package": "anon", "pgMajor": 15, "architecture": "x64",
         "releaseTag": "anon/v3.4.0-windows.1",          # alias: "tag"
         "assetName": "anon-3.4.0-pg15-windows-x64.zip",
         "downloadUrl": "https://github.com/pgextwin/build/releases/download/...",
         "bytes": 123, "sha256": "<64 hex>", "repositoryId": 1512723678,
         "releaseId": 1, "assetId": 2}]}

  ``package`` also accepts ``extension``/``item``; ``downloadUrl`` also accepts
  ``url``.  Entries for ``<zip>.spdx.json`` become the slot's ``sbom``
  evidenceRef; other non-ZIP/MSI entries (sidecars, checksums, the CLI) are
  counted as extras, never selected.  External/standalone entries are optional
  supplements: they must match the old pin exactly and may fill the GitHub IDs
  the old standalone records lack.
* ``--supply-manifest``: everything no existing source records, schema
  ``pgextwin.registry-supply/v1``::

      {"schema": "pgextwin.registry-supply/v1",
       "defaults": {"category": "extensions",
                    "priorities": {"central": 10, "external": 20, "standalone": 10}},
       "providers": [<provider objects as in compile_feed.py>],
       "packages": {"<name>": {
         "displayName": ..., "summary": ..., "category": ..., "license": ...,
         "version": ..., "versionsByPgMajor": {"15": ...},
         "packagingRevision": ..., "zipProfile": ...,
         "priorities": {"central": 10, "external": 20},
         "providerIds": {"external": "<provider id>"},
         "evidenceRefs": [{"kind": ..., "url": ..., "sha256": ...}],
         "evidenceRefsByOrigin": {"central": [...], "external": [...]},
         "evidenceRefsBySlot": {"15": [...]},
         "aliases": [{"name": ..., "version": ...}],
         "aliasesBySlot": {"15": [...]},
         "parityBySlot": {"15": {"parity": ..., "sourcePatch": ...,
                                  "parityReasons": [...]}}}}}

Field provenance (also emitted per package in the report): displayName from
old ``packages/<name>.json`` else ``identities/<name>.json`` else supply else
the package name itself; summary verbatim from old package ``description``
else identity ``description`` else supply (never rewritten); category from
standalone record else supply/defaults; central version/packagingRevision
from the asset-manifest release tag, with per-PG versions only from supply
``versionsByPgMajor`` (old heterogeneous versions such as pgaudit are listed
as candidates, not silently reused); external/standalone version and license
from the old get records; central license from the old package (per-slot
license when unanimous) else identity ``research.license`` else supply;
evidenceRefs as described in ``_evidence``; parity only from supply (omitted
axes stay omitted, matching compile_feed.py); aliases from supply, plus
PostGIS ``pgrouting``/``pg_sphere`` from the direct-get version fields;
zipProfile from the old get records, else derived from central byte size
against compile_feed PROFILES, else supply.  Anything unresolved is listed
in the report and no inventory is written (fail closed).

Modes: ``genuine`` requires the asset manifest; ``dry-run`` accepts an
assumed asset/supply manifest (or none) for pre-Release validation and marks
the report ``genuine: false``.  This tool never approves, signs or publishes;
feed it to materialize_current_registry.py / build_registry_candidate.py.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

from build_registry_candidate import DEFAULT_BUILD_REPO_ID, DEFAULT_CATALOG_REPO_ID, build_registry
from compile_feed import PROFILES, canonical, compile_feed
from test_inventory_consistency import DATA, strict_json, verify_baseline, verify_registry

ASSET_SCHEMA = "pgextwin.release-asset-manifest/v1"
SUPPLY_SCHEMA = "pgextwin.registry-supply/v1"
REPORT_SCHEMA = "pgextwin.registry-inventory-report/v1"
EXPECTED_EXTERNAL = 23
EXPECTED_STANDALONE = 3
CENTRAL_TAG = re.compile(
    r"^(?P<name>[a-z][a-z0-9_-]*)/v(?P<version>[0-9]+(?:\.[0-9]+){1,3}"
    r"(?:-[0-9]{8})?)-windows\.(?P<revision>[0-9]+)$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
REQUIRED_EVIDENCE = {"central": {"license", "provenance", "sbom"},
                     "external": {"license", "upstream", "original-get"},
                     "standalone": {"license", "upstream", "original-get"}}


class InventoryGenerationError(ValueError):
    pass


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _positive(value) -> bool:
    return type(value) is int and value > 0


class _Collector:
    def __init__(self):
        self.unresolved = []
        self.warnings = []

    def miss(self, package, field, reason, slot=None, candidate=None):
        row = {"package": package, "field": field, "reason": reason}
        if slot is not None:
            row["slot"] = slot
        if candidate is not None:
            row["candidateFromLegacy"] = candidate
        self.unresolved.append(row)


def _load_legacy(legacy: Path, collector: _Collector):
    packages = {}
    for path in sorted((legacy / "packages").glob("*.json")):
        doc = strict_json(path)
        if doc.get("name") != path.stem:
            collector.miss(path.stem, "legacyPackage", "packages file name/name mismatch")
        packages[path.stem] = doc
    identities = {}
    for path in sorted((legacy / "identities").glob("*.json")):
        identities[path.stem] = strict_json(path)
    index = strict_json(legacy / "index.json")
    direct = strict_json(legacy / "external/direct-get.json")
    standalone = strict_json(legacy / "external/standalone-get.json")
    if direct.get("schemaVersion") != "pgextwin-external-direct-get/v1":
        collector.miss(None, "directGet", "unexpected direct-get schema")
    if standalone.get("schemaVersion") != "pgextwin-standalone-get/v1":
        collector.miss(None, "standaloneGet", "unexpected standalone-get schema")
    for label, doc, expected in (("direct", direct, EXPECTED_EXTERNAL),
                                 ("standalone", standalone, EXPECTED_STANDALONE)):
        records = doc.get("records", [])
        if len(records) != expected or any(r.get("latest") is not True for r in records):
            collector.miss(None, label + "Selections",
                           f"expected {expected} latest selections, found {len(records)}")
    return packages, identities, index, direct.get("records", []), standalone.get("records", [])


def _latest_release(package_doc):
    matches = [r for r in package_doc.get("releases", [])
               if r.get("releaseId") == package_doc.get("latestReleaseId")]
    return matches[0] if len(matches) == 1 else None


_ASSET_KEYS = {"package", "extension", "item", "name", "pgMajor", "architecture",
               "releaseTag", "tag", "assetName", "downloadUrl", "url", "bytes",
               "sha256", "repositoryId", "releaseId", "assetId", "evidenceRefs", "parity",
               "sourcePatch", "parityReasons"}


def _normalize_asset(raw, collector):
    if not isinstance(raw, dict) or not set(raw) <= _ASSET_KEYS:
        collector.miss(None, "assetManifest", f"unexpected asset entry keys: {sorted(raw) if isinstance(raw, dict) else type(raw).__name__}")
        return None
    asset_name = raw.get("assetName") or (raw.get("name") if isinstance(raw.get("name"), str)
                                          and raw["name"].endswith((".zip", ".msi", ".spdx.json")) else None)
    package = raw.get("package") or raw.get("extension") or raw.get("item") or (
        raw.get("name") if raw.get("name") != asset_name else None)
    return {
        "package": package,
        "pgMajor": raw.get("pgMajor"),
        "architecture": raw.get("architecture"),
        "releaseTag": raw.get("releaseTag") or raw.get("tag"),
        "assetName": asset_name,
        "downloadUrl": raw.get("downloadUrl") or raw.get("url"),
        "bytes": raw.get("bytes"),
        "sha256": raw.get("sha256"),
        "repositoryId": raw.get("repositoryId"),
        "releaseId": raw.get("releaseId"),
        "assetId": raw.get("assetId"),
        "evidenceRefs": raw.get("evidenceRefs"),
        "parityAxes": ({k: raw[k] for k in ("parity", "sourcePatch", "parityReasons")}
                       if "parity" in raw else None),
    }


def _parse_asset_manifest(doc, collector):
    """Return (selected, sbom_by_zip_name, extras); selected keyed (package, pg, arch)."""
    if doc is None:
        return {}, {}, []
    if not isinstance(doc, dict) or doc.get("schema") != ASSET_SCHEMA \
            or not isinstance(doc.get("assets"), list):
        collector.miss(None, "assetManifest", f"expected schema {ASSET_SCHEMA} with assets list")
        return {}, {}, []
    selected, sbom, extras, asset_ids = {}, {}, [], set()
    for raw in doc["assets"]:
        entry = _normalize_asset(raw, collector)
        if entry is None or not isinstance(entry["assetName"], str):
            collector.miss(entry and entry["package"], "assetName", "asset entry lacks assetName")
            continue
        name = entry["assetName"]
        if name.endswith(".spdx.json"):
            zip_name = name[: -len(".spdx.json")] + ".zip"
            if zip_name in sbom:
                collector.miss(entry["package"], "sbom", f"duplicate SBOM asset for {zip_name}")
            sbom[zip_name] = entry
            continue
        if not name.endswith((".zip", ".msi")) or entry["package"] is None:
            extras.append(name)
            continue
        pg = entry["pgMajor"]
        if isinstance(pg, str) and pg.isdigit():
            pg = entry["pgMajor"] = int(pg)
        arch = entry["architecture"]
        if arch is None:
            arch = entry["architecture"] = _arch_from_name(name)
        key = (entry["package"], pg, arch)
        if key in selected:
            collector.miss(entry["package"], "asset", "duplicate asset-manifest slot", slot=_slot(key))
        if _positive(entry["assetId"]):
            if entry["assetId"] in asset_ids:
                collector.miss(entry["package"], "assetId", "duplicate assetId", slot=_slot(key))
            asset_ids.add(entry["assetId"])
        selected[key] = entry
    return selected, sbom, extras


def _slot(key):
    package, pg, arch = key
    return f"{package}|{pg}|{arch}"


def _arch_from_name(asset_name):
    if "x86_64" in asset_name or "_x64" in asset_name or "-x64" in asset_name \
            or "win64" in asset_name or "amd64" in asset_name or "x64" in asset_name:
        return "x64"
    if "_x86" in asset_name or "-x86" in asset_name:
        return "x86"
    return None


def _supply_package(supply, name):
    return (supply.get("packages") or {}).get(name) or {}


def _evidence(collector, package, origin, slot_pg, supply_pkg, legacy_refs, sbom_ref):
    """Merge evidenceRefs; legacy_refs are (kind, url, sha256, source) tuples."""
    refs, sources = {}, set()

    def add(kind, url, sha, source):
        if not (isinstance(url, str) and isinstance(sha, str) and SHA256.match(sha)):
            collector.miss(package, "evidenceRefs", f"{source} ref lacks url/sha256",
                           slot=f"{package}|{slot_pg}")
            return
        key = (kind, url)
        if key in refs and refs[key]["sha256"] != sha:
            collector.miss(package, "evidenceRefs", f"conflicting sha256 for {kind} {url}",
                           slot=f"{package}|{slot_pg}")
            return
        refs[key] = {"kind": kind, "url": url, "sha256": sha}
        sources.add(source)

    for kind, url, sha, source in legacy_refs:
        add(kind, url, sha, source)
    supplied = []
    supplied += supply_pkg.get("evidenceRefs") or []
    supplied += (supply_pkg.get("evidenceRefsByOrigin") or {}).get(origin) or []
    if slot_pg is not None:
        supplied += (supply_pkg.get("evidenceRefsBySlot") or {}).get(str(slot_pg)) or []
    for ref in supplied:
        if isinstance(ref, dict):
            add(ref.get("kind"), ref.get("url"), ref.get("sha256"), "supply-manifest")
    if sbom_ref is not None and not any(k == "sbom" for k, _ in refs):
        add("sbom", sbom_ref["downloadUrl"], sbom_ref["sha256"], "asset-manifest .spdx.json")
    # Required-kind check happens on the grouped route's union of refs.
    return [refs[k] for k in sorted(refs)], "+".join(sorted(sources)) or "none"


def _provider_for_external(record, origin, supply, collector):
    """Derive a provider from the old get record; supply providers override by id."""
    url = record["originalProviderUrl"]
    host = urlsplit(url).hostname
    repo = record.get("sourceRepo")
    repo_id = record.get("repositoryId") or None
    if host == "github.com":
        parts = urlsplit(url).path.strip("/").split("/")
        repo = repo or "/".join(parts[:2])
        provider_id = re.sub(r"[^a-z0-9_-]+", "-", repo.lower()).strip("-")
        provider = {"id": provider_id, "origin": origin,
                    "sourceUrl": f"https://github.com/{repo}",
                    "githubRepository": repo, "githubRepositoryId": repo_id,
                    "hosts": ["github.com"]}
    elif host == "repository.cybertec.at":
        provider = {"id": "cybertec", "origin": origin,
                    "sourceUrl": "https://repository.cybertec.at/windows/public/",
                    "githubRepository": None, "githubRepositoryId": None,
                    "hosts": ["repository.cybertec.at"]}
    elif host == "download-cache.osgeo.org":
        provider = {"id": "osgeo-postgis", "origin": origin,
                    "sourceUrl": "https://download-cache.osgeo.org/postgis/windows/",
                    "githubRepository": None, "githubRepositoryId": None,
                    "hosts": ["download-cache.osgeo.org"]}
    else:
        collector.miss(record.get("extension") or record.get("item"), "provider",
                       f"no provider derivation for host {host}")
        return None
    for supplied in supply.get("providers") or []:
        if supplied.get("id") == provider["id"]:
            return supplied, "supply-manifest provider"
    return provider, "derived from legacy get record URL/sourceRepo/repositoryId"


def _package_meta(name, origins, legacy_packages, identities, supply, standalone_category,
                  collector):
    supply_pkg = _supply_package(supply, name)
    legacy_pkg = legacy_packages.get(name) or {}
    identity = identities.get(name) or {}
    provenance = {}
    if supply_pkg.get("displayName"):
        display, provenance["displayName"] = supply_pkg["displayName"], "supply-manifest"
    elif legacy_pkg.get("displayName"):
        display = legacy_pkg["displayName"]
        provenance["displayName"] = f"legacy packages/{name}.json displayName"
    elif identity.get("displayName"):
        display = identity["displayName"]
        provenance["displayName"] = f"legacy identities/{name}.json displayName"
    else:
        display, provenance["displayName"] = name, "package name (no displayName recorded)"
    if supply_pkg.get("summary"):
        summary, provenance["summary"] = supply_pkg["summary"], "supply-manifest"
    elif legacy_pkg.get("description"):
        summary = legacy_pkg["description"]
        provenance["summary"] = f"legacy packages/{name}.json description (verbatim)"
    elif identity.get("description"):
        summary = identity["description"]
        provenance["summary"] = f"legacy identities/{name}.json description (verbatim)"
    else:
        summary = None
        provenance["summary"] = "unresolved"
        collector.miss(name, "summary", "no legacy description and no supply summary")
    if summary is not None and len(summary) > 1024:
        collector.miss(name, "summary", "summary exceeds registry 1024-char limit; not truncated")
    defaults = supply.get("defaults") or {}
    if standalone_category:
        category = standalone_category
        provenance["category"] = "legacy external/standalone-get.json category"
    elif supply_pkg.get("category"):
        category, provenance["category"] = supply_pkg["category"], "supply-manifest"
    elif defaults.get("category"):
        category, provenance["category"] = defaults["category"], "supply-manifest defaults.category"
    else:
        category, provenance["category"] = None, "unresolved"
        collector.miss(name, "category", "no legacy category and no supply category/default")
    meta = {"name": name, "displayName": display, "summary": summary, "category": category}
    return meta, provenance


def _priority(name, origin, origins, supply, collector):
    supply_pkg = _supply_package(supply, name)
    for source, table in (("supply-manifest priorities", supply_pkg.get("priorities")),
                          ("supply-manifest defaults.priorities",
                           (supply.get("defaults") or {}).get("priorities"))):
        if table and type(table.get(origin)) is int:
            return table[origin], source
    if len(origins) == 1:
        return 10, "structural default 10 (single-origin package)"
    collector.miss(name, "priority",
                   f"package has origins {sorted(origins)}; supply priorities required")
    return None, "unresolved"


def _aliases(name, pg, record, supply_pkg):
    aliases, source = [], "none recorded"
    if record and record.get("pgroutingVersion") and record.get("pgSphereVersion"):
        aliases = [{"name": "pgrouting", "version": record["pgroutingVersion"]},
                   {"name": "pg_sphere", "version": record["pgSphereVersion"]}]
        source = "legacy direct-get pgroutingVersion/pgSphereVersion"
    supplied = (supply_pkg.get("aliases") or []) + \
        ((supply_pkg.get("aliasesBySlot") or {}).get(str(pg)) or [])
    if supplied:
        aliases, source = supplied, "supply-manifest"
    return sorted({a["name"]: a for a in aliases}.values(), key=lambda a: a["name"]), source


def _parity(name, pg, supply_pkg, asset_entry, collector):
    axes = ((supply_pkg.get("parityBySlot") or {}).get(str(pg))
            or (asset_entry or {}).get("parityAxes"))
    if axes is None:
        return None
    if not isinstance(axes, dict) or set(axes) != {"parity", "sourcePatch", "parityReasons"}:
        collector.miss(name, "parity", "parity axes must be exactly parity/sourcePatch/parityReasons",
                       slot=f"{name}|{pg}")
        return None
    return axes


def generate(*, root: Path, legacy: Path, asset_manifest=None, supply=None,
             build_repository_id=DEFAULT_BUILD_REPO_ID, mode="dry-run",
             reviewed_by=None, reviewed_at=None, catalog_commit=None,
             catalog_repository_id=DEFAULT_CATALOG_REPO_ID):
    supply = supply or {}
    if supply and supply.get("schema") != SUPPLY_SCHEMA:
        raise InventoryGenerationError(f"supply manifest schema must be {SUPPLY_SCHEMA}")
    collector = _Collector()
    baseline = strict_json(root / DATA)
    names, central_slots, notice, non_included = verify_baseline(baseline)
    manifests = {row["name"]: row for row in baseline["buildManifests"]}
    legacy_packages, identities, index, direct, standalone = _load_legacy(legacy, collector)
    selected, sbom_by_zip, extras = _parse_asset_manifest(asset_manifest, collector)

    external_names = {r["extension"] for r in direct}
    standalone_names = {r["item"] for r in standalone}
    universe = sorted(names | external_names | standalone_names)
    origins = {name: ({"central"} if name in names else set())
               | ({"external"} if name in external_names else set())
               | ({"standalone"} if name in standalone_names else set())
               for name in universe}
    standalone_category = {r["item"]: r.get("category") for r in standalone}
    meta, provenance = {}, {}
    for name in universe:
        meta[name], provenance[name] = _package_meta(
            name, origins[name], legacy_packages, identities, supply,
            standalone_category.get(name), collector)
        provenance[name]["origins"] = "+".join(sorted(origins[name]))

    providers, slots = {}, []
    parity_supplied = 0
    _priority_cache = {}

    def priority_for(name, origin):
        if (name, origin) not in _priority_cache:
            _priority_cache[(name, origin)] = _priority(
                name, origin, origins[name], supply, collector)
        return _priority_cache[(name, origin)]

    def register_provider(provider, package):
        existing = providers.get(provider["id"])
        if existing is not None and existing != provider:
            # A standalone provider first seen without its GitHub ID may gain it
            # from a later supplement; anything else is a conflict.
            merged = dict(existing)
            for key, value in provider.items():
                if merged.get(key) is None and value is not None:
                    merged[key] = value
                elif value is not None and merged.get(key) != value:
                    collector.miss(package, "provider",
                                   f"conflicting definitions for provider {provider['id']}")
            providers[provider["id"]] = merged
            return merged
        providers[provider["id"]] = provider
        return provider

    # --- central slots -----------------------------------------------------
    for name in sorted(names):
        supply_pkg = _supply_package(supply, name)
        legacy_pkg = legacy_packages.get(name) or {}
        release = _latest_release(legacy_pkg) if legacy_pkg else None
        legacy_versions = {}
        legacy_license = None
        if release:
            legacy_versions = {int(p["pgMajor"]): p["version"] for p in release["packages"]}
            slot_licenses = {p["license"]["name"] for p in release["packages"]}
            if len(slot_licenses) == 1:
                legacy_license = slot_licenses.pop()
        if supply_pkg.get("license"):
            license_, license_source = supply_pkg["license"], "supply-manifest"
        elif legacy_license:
            license_ = legacy_license
            license_source = f"legacy packages/{name}.json latest-release per-slot license (unanimous)"
        elif legacy_pkg.get("license"):
            license_, license_source = legacy_pkg["license"], f"legacy packages/{name}.json license"
        elif (identities.get(name) or {}).get("research", {}).get("license"):
            license_ = identities[name]["research"]["license"]
            license_source = f"legacy identities/{name}.json research.license"
        else:
            license_, license_source = None, "unresolved"
            collector.miss(name, "license", "no legacy license and no supply license")
        provenance[name]["centralLicense"] = license_source
        priority, priority_source = priority_for(name, "central")
        provenance[name]["centralPriority"] = priority_source
        heterogeneous = len(set(legacy_versions.values())) > 1
        for pg in sorted(manifests[name]["pgMajors"]):
            key = (name, pg, "x64")
            entry = selected.pop(key, None)
            if entry is None:
                collector.miss(name, "releaseAsset",
                               "no asset-manifest entry for central slot", slot=_slot(key),
                               candidate=legacy_versions.get(pg))
                continue
            tag_match = CENTRAL_TAG.match(entry["releaseTag"] or "")
            if not tag_match or tag_match.group("name") != name:
                collector.miss(name, "releaseTag", "central tag must be name/v<version>-windows.<rev>",
                               slot=_slot(key))
                continue
            tag_version = tag_match.group("version")
            revision = int(tag_match.group("revision"))
            if supply_pkg.get("packagingRevision") not in (None, revision):
                collector.miss(name, "packagingRevision",
                               "supply packagingRevision conflicts with genuine tag", slot=_slot(key))
            per_pg = (supply_pkg.get("versionsByPgMajor") or {}).get(str(pg))
            if per_pg:
                version, version_source = per_pg, "supply-manifest versionsByPgMajor"
            elif heterogeneous:
                version, version_source = None, "unresolved"
                collector.miss(name, "version",
                               "legacy per-PG versions differ; supply versionsByPgMajor required",
                               slot=_slot(key), candidate=legacy_versions.get(pg))
            elif supply_pkg.get("version") and supply_pkg["version"] != tag_version:
                version, version_source = None, "unresolved"
                collector.miss(name, "version", "supply version conflicts with genuine tag version",
                               slot=_slot(key), candidate=tag_version)
            else:
                version, version_source = tag_version, "asset-manifest releaseTag"
            provenance[name]["centralVersion"] = version_source
            provenance[name]["centralPackagingRevision"] = "asset-manifest releaseTag -windows.<rev>"
            expected_url = (f"https://github.com/pgextwin/build/releases/download/"
                            f"{entry['releaseTag']}/{entry['assetName']}")
            if entry["repositoryId"] != build_repository_id or entry["downloadUrl"] != expected_url \
                    or not _positive(entry["releaseId"]) or not _positive(entry["assetId"]) \
                    or not _positive(entry["bytes"]) or not SHA256.match(entry["sha256"] or "") \
                    or not entry["assetName"].startswith(name + "-") \
                    or not entry["assetName"].endswith(f"-pg{pg}-windows-x64.zip"):
                collector.miss(name, "releaseAsset",
                               "central asset identity/URL/bytes/sha256 does not match build repository",
                               slot=_slot(key))
                continue
            if supply_pkg.get("zipProfile"):
                zip_profile, zip_source = supply_pkg["zipProfile"], "supply-manifest"
            elif entry["bytes"] <= PROFILES["standard"]:
                zip_profile, zip_source = "standard", "derived from asset bytes vs compile_feed PROFILES"
            elif entry["bytes"] <= PROFILES["large-bundle"]:
                zip_profile, zip_source = "large-bundle", "derived from asset bytes vs compile_feed PROFILES"
            else:
                zip_profile, zip_source = None, "unresolved"
                collector.miss(name, "zipProfile", "asset exceeds large-bundle profile", slot=_slot(key))
            provenance[name]["centralZipProfile"] = zip_source
            aliases, alias_source = _aliases(name, pg, None, supply_pkg)
            provenance[name]["aliases"] = alias_source
            axes = _parity(name, pg, supply_pkg, entry, collector)
            parity_supplied += axes is not None
            refs, ref_source = _evidence(
                collector, name, "central", pg, supply_pkg, [],
                sbom_by_zip.get(entry["assetName"]))
            provenance[name]["centralEvidenceRefs"] = (
                ref_source + "; legacy license URLs lack sha256 and legacy SBOM is the old "
                "release, so neither is reused")
            asset = {"pgMajor": pg, "architecture": "x64", "assetKind": "zip",
                     "aliases": aliases, "releaseTag": entry["releaseTag"],
                     "assetName": entry["assetName"], "downloadUrl": entry["downloadUrl"],
                     "sha256": entry["sha256"], "bytes": entry["bytes"],
                     "zipProfile": zip_profile, "repositoryId": entry["repositoryId"],
                     "releaseId": entry["releaseId"], "assetId": entry["assetId"]}
            if axes:
                asset.update(axes)
            slots.append({"package": name, "origin": "central", "providerId": "pgextwin-build",
                          "priority": priority, "version": version, "packagingRevision": revision,
                          "license": license_, "evidenceRefs": refs, "asset": asset})

    # --- external / standalone selections ---------------------------------
    def add_get_record(record, origin):
        nonlocal parity_supplied
        name = record["extension"] if origin == "external" else record["item"]
        supply_pkg = _supply_package(supply, name)
        pg = int(record["pgMajor"]) if record.get("pgMajor") is not None else None
        arch = _arch_from_name(record["assetName"]) or ("x64" if origin == "external" else None)
        if arch is None:
            collector.miss(name, "architecture", "cannot derive architecture from assetName",
                           slot=f"{name}|{pg}")
            return
        provenance[name][origin + "Architecture"] = (
            "derived from legacy assetName" if _arch_from_name(record["assetName"])
            else "external PG route x64")
        derived = _provider_for_external(record, origin, supply, collector)
        if derived is None:
            return
        provider, provider_source = derived
        override_id = (supply_pkg.get("providerIds") or {}).get(origin)
        if override_id:
            match = [p for p in supply.get("providers") or [] if p.get("id") == override_id]
            if not match:
                collector.miss(name, "provider", f"supply provider {override_id} not defined")
                return
            provider, provider_source = match[0], "supply-manifest providerIds"
        # Optional genuine supplement: must match the old pin, may fill IDs.
        key = (name, pg, arch)
        supplement = selected.pop(key, None)
        repo_id = record.get("repositoryId") or None
        release_id = record.get("releaseId") or None
        asset_id = record.get("assetId") or None
        tag = record.get("releaseTag")
        if tag is None:
            parts = urlsplit(record["originalProviderUrl"]).path.strip("/").split("/")
            tag = parts[parts.index("download") + 1] if "download" in parts else None
            provenance[name][origin + "ReleaseTag"] = "derived from legacy originalProviderUrl"
        else:
            provenance[name][origin + "ReleaseTag"] = "legacy get record releaseTag"
        if supplement is not None:
            mismatched = [field for field, genuine, pinned in (
                ("assetName", supplement["assetName"], record["assetName"]),
                ("downloadUrl", supplement["downloadUrl"], record["originalProviderUrl"]),
                ("bytes", supplement["bytes"], record["originalBytes"]),
                ("sha256", supplement["sha256"], record["originalSha256"]),
                ("releaseTag", supplement["releaseTag"], tag))
                if genuine is not None and genuine != pinned]
            if mismatched:
                collector.miss(name, "releaseAsset",
                               f"asset-manifest supplement differs from legacy pin: {mismatched}",
                               slot=_slot(key))
                return
            repo_id = repo_id or supplement["repositoryId"]
            release_id = release_id or supplement["releaseId"]
            asset_id = asset_id or supplement["assetId"]
            provenance[name][origin + "AssetIds"] = "asset-manifest supplement (pin-matched)"
        else:
            provenance[name][origin + "AssetIds"] = "legacy get record repositoryId/releaseId/assetId"
        if provider.get("githubRepository") is not None:
            if provider.get("githubRepositoryId") is None and repo_id is not None:
                provider = {**provider, "githubRepositoryId": repo_id}
            if not (_positive(repo_id) and _positive(release_id) and _positive(asset_id)):
                collector.miss(name, "releaseAsset",
                               "GitHub provider route lacks repositoryId/releaseId/assetId "
                               "(supply via asset-manifest supplement)", slot=_slot(key))
            expected_url = (f"https://github.com/{provider['githubRepository']}/releases/download/"
                            f"{tag}/{record['assetName']}")
            if record["originalProviderUrl"] != expected_url:
                collector.miss(name, "downloadUrl",
                               "legacy URL does not match provider repository/tag/assetName",
                               slot=_slot(key))
        else:
            repo_id = release_id = asset_id = None
            provenance[name][origin + "AssetIds"] = "null (non-GitHub provider; legacy 0 converted)"
        provider = register_provider(provider, name)
        provenance[name][origin + "Provider"] = provider_source
        priority, priority_source = priority_for(name, origin)
        provenance[name][origin + "Priority"] = priority_source
        revision = supply_pkg.get("packagingRevision") or 1
        provenance[name][origin + "PackagingRevision"] = (
            "supply-manifest" if supply_pkg.get("packagingRevision")
            else "structural default 1 for original-get routes")
        provenance[name][origin + "Version"] = "legacy get record upstreamVersion"
        provenance[name][origin + "License"] = "legacy get record license"
        kind = "msi" if record["assetName"].endswith(".msi") else "zip"
        if kind == "msi":
            zip_profile, zip_source = None, "null for MSI"
        elif record.get("zipProfile"):
            zip_profile, zip_source = record["zipProfile"], "legacy get record zipProfile"
        elif supply_pkg.get("zipProfile"):
            zip_profile, zip_source = supply_pkg["zipProfile"], "supply-manifest"
        else:
            zip_profile, zip_source = None, "unresolved"
            collector.miss(name, "zipProfile", "no legacy/supply zipProfile", slot=_slot(key))
        provenance[name][origin + "ZipProfile"] = zip_source
        aliases, alias_source = _aliases(name, pg, record, supply_pkg)
        provenance[name]["aliases"] = alias_source
        axes = _parity(name, pg, supply_pkg, supplement, collector)
        parity_supplied += axes is not None
        legacy_refs = [("license", e.get("url"), e.get("sha256"),
                        "legacy get record licenseEvidence")
                       for e in record.get("licenseEvidence") or []]
        legacy_refs.append(("original-get", record["originalProviderUrl"],
                            record["originalSha256"], "legacy get record original pin"))
        refs, ref_source = _evidence(collector, name, origin, pg, supply_pkg, legacy_refs, None)
        provenance[name][origin + "EvidenceRefs"] = ref_source
        asset = {"pgMajor": pg, "architecture": arch, "assetKind": kind,
                 "aliases": aliases, "releaseTag": tag, "assetName": record["assetName"],
                 "downloadUrl": record["originalProviderUrl"], "sha256": record["originalSha256"],
                 "bytes": record["originalBytes"], "zipProfile": zip_profile,
                 "repositoryId": repo_id, "releaseId": release_id, "assetId": asset_id}
        if axes:
            asset.update(axes)
        slots.append({"package": name, "origin": origin, "providerId": provider["id"],
                      "priority": priority, "version": record["upstreamVersion"],
                      "packagingRevision": revision, "license": record["license"],
                      "evidenceRefs": refs, "asset": asset})

    for record in direct:
        add_get_record(record, "external")
    for record in standalone:
        add_get_record(record, "standalone")

    for key, entry in sorted(selected.items(), key=lambda kv: str(kv[0])):
        collector.miss(entry["package"], "releaseAsset",
                       "asset-manifest entry matches no central/external/standalone slot",
                       slot=_slot(key))
    if extras:
        collector.warnings.append(
            f"{len(extras)} non-selected asset-manifest entries ignored: {sorted(extras)}")
    collector.warnings.append(
        f"parity axes supplied for {parity_supplied}/{len(slots)} slots; omitted axes stay "
        "omitted (compile_feed.py optional axes), provenance is supply/asset-manifest only")

    # --- group slots into routes -------------------------------------------
    def group_routes(origin_filter):
        groups = {}
        for slot in slots:
            if slot["origin"] not in origin_filter:
                continue
            key = (slot["package"], slot["providerId"], slot["priority"], slot["version"],
                   slot["packagingRevision"], slot["license"])
            groups.setdefault(key, []).append(slot)
        packages = {}
        for (name, provider_id, priority, version, revision, license_), members in \
                sorted(groups.items(), key=lambda kv: str(kv[0])):
            refs = {}
            for member in members:
                for ref in member["evidenceRefs"]:
                    refs[(ref["kind"], ref["url"])] = ref
            origin = members[0]["origin"]
            missing = REQUIRED_EVIDENCE[origin] - {k for k, _ in refs}
            if missing:
                collector.miss(name, "evidenceRefs",
                               f"{origin} route (version {version}) lacks evidence kinds "
                               f"{sorted(missing)}")
            assets = sorted((m["asset"] for m in members),
                            key=lambda a: (a["pgMajor"] is None, a["pgMajor"] or 0,
                                           a["architecture"]))
            pg_majors = None if origin == "standalone" else sorted(
                {a["pgMajor"] for a in assets})
            route = {"providerId": provider_id, "priority": priority, "pgMajors": pg_majors,
                     "release": {"version": version, "packagingRevision": revision,
                                 "license": license_,
                                 "evidenceRefs": [refs[k] for k in sorted(refs)],
                                 "assets": assets}}
            packages.setdefault(name, {**meta[name], "routes": []})["routes"].append(route)
        return [packages[name] for name in sorted(packages)]

    central_inventory = {"packages": group_routes({"central"})}
    external_inventory = {"providers": [providers[k] for k in sorted(providers)],
                          "packages": group_routes({"external", "standalone"})}

    counts = {
        "centralExtensions": len(names), "centralSlots": len(central_slots),
        "noticeSlots": len(notice), "nonIncluded": len(non_included),
        "externalSelections": len(direct), "standaloneSelections": len(standalone),
        "packages": len(universe),
        "centralAssets": sum(1 for s in slots if s["origin"] == "central"),
        "externalAssets": sum(1 for s in slots if s["origin"] == "external"),
        "standaloneAssets": sum(1 for s in slots if s["origin"] == "standalone"),
        "paritySuppliedSlots": parity_supplied,
        "legacyIndexExtensions": len(index.get("extensions") or []),
        "legacyPackages": len(legacy_packages),
    }
    validation = "not-run (unresolved inputs)"
    if not collector.unresolved:
        registry = build_registry(
            central_inventory=central_inventory, external_inventory=external_inventory,
            build_repository_id=build_repository_id, supported_pg_majors=[15, 16, 17, 18, 19],
            reviewed_by=reviewed_by or "inventory-generator-validation-only",
            reviewed_at=reviewed_at or "2026-01-01",
            approval_status="approved" if reviewed_by and reviewed_at else "pending")
        verify_registry(registry, (names, central_slots, notice, non_included))
        validation = "build_registry + verify_registry (pending, no approval claimed)"
        if reviewed_by and reviewed_at and catalog_commit:
            feed = compile_feed(registry, catalog_commit=catalog_commit,
                                catalog_repository_id=catalog_repository_id,
                                build_repository_id=build_repository_id)
            counts["feedItems"] = len(feed["items"])
            validation = "build_registry + verify_registry + compile_feed with supplied review inputs"
    report = {
        "schema": REPORT_SCHEMA, "mode": mode, "genuine": mode == "genuine",
        "complete": not collector.unresolved, "counts": counts,
        "validation": validation, "provenance": provenance,
        "unresolved": sorted(collector.unresolved,
                             key=lambda r: (str(r["package"]), r["field"], str(r.get("slot")))),
        "warnings": collector.warnings,
    }
    return central_inventory, external_inventory, report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True, help="this catalog clone")
    parser.add_argument("--legacy-catalog", type=Path, required=True, help="old catalog-dev clone")
    parser.add_argument("--asset-manifest", type=Path)
    parser.add_argument("--supply-manifest", type=Path)
    parser.add_argument("--mode", choices=("genuine", "dry-run"), default="dry-run")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--build-repository-id", type=int, default=DEFAULT_BUILD_REPO_ID)
    parser.add_argument("--catalog-repository-id", type=int, default=DEFAULT_CATALOG_REPO_ID)
    parser.add_argument("--reviewed-by", help="only for in-memory compile_feed validation")
    parser.add_argument("--reviewed-at", help="only for in-memory compile_feed validation")
    parser.add_argument("--catalog-commit", help="only for in-memory compile_feed validation")
    args = parser.parse_args(argv)
    try:
        if args.mode == "genuine" and args.asset_manifest is None:
            raise InventoryGenerationError("genuine mode requires --asset-manifest")
        asset_manifest = strict_json(args.asset_manifest) if args.asset_manifest else None
        supply = strict_json(args.supply_manifest) if args.supply_manifest else None
        central, external, report = generate(
            root=args.root.resolve(), legacy=args.legacy_catalog.resolve(),
            asset_manifest=asset_manifest, supply=supply,
            build_repository_id=args.build_repository_id, mode=args.mode,
            reviewed_by=args.reviewed_by, reviewed_at=args.reviewed_at,
            catalog_commit=args.catalog_commit,
            catalog_repository_id=args.catalog_repository_id)
        report["inputs"] = {
            "baseline": {"path": DATA, "sha256": _digest(args.root / DATA)},
            "assetManifestSha256": _digest(args.asset_manifest) if args.asset_manifest else None,
            "supplyManifestSha256": _digest(args.supply_manifest) if args.supply_manifest else None,
        }
        args.output_dir.mkdir(parents=True, exist_ok=True)
        outputs = {"inventory-report.json": report}
        if report["complete"]:
            outputs["central-inventory.json"] = central
            outputs["external-inventory.json"] = external
        for filename, document in outputs.items():
            with (args.output_dir / filename).open("xb") as stream:
                stream.write(canonical(document))
        status = "INVENTORY_COMPLETE" if report["complete"] else "INVENTORY_INCOMPLETE_FAIL_CLOSED"
        print(status, "mode=" + args.mode,
              "unresolved=" + str(len(report["unresolved"])),
              "counts=" + json.dumps(report["counts"], sort_keys=True))
        return 0 if report["complete"] else 2
    except (ValueError, OSError, KeyError, TypeError) as exc:
        print(f"DENY_INVENTORY_GENERATION {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
