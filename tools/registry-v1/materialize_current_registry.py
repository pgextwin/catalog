"""Materialize an unsigned registry candidate from genuine reviewed release metadata.

Without genuine Release inventory, generate only the explicitly non-registry pending
inventory. Never invent asset identities, digests, approvals, or a v1 current.json.
"""
from __future__ import annotations

import argparse
import hashlib
import re
from pathlib import Path

from build_registry_candidate import build_registry
from compile_feed import canonical, compile_feed
from inspect_actions_package import compare_legacy
from test_inventory_consistency import (DATA, verify_baseline, verify_registry, verify_pins,
                                        strict_json, require, slot)

PENDING_SCHEMA = "pgextwin.registry-preparation/v1"
PENDING_PATH = "registry/current.pending.json"
CURRENT_PATH = "registry/current.json"
PRODUCTION_DATA = "tools/registry-v1/production-evidence-46.json"
LEGACY_DATA = "tools/registry-v1/legacy-sha-comparison-18.json"

def verify_inner_observation(row, receipt):
    """Validate the measured inner observation against its Actions outer identity."""
    fields={"kind","slot","buildHead","runId","runAttempt","artifactId","outerSha256","outerBytes",
        "packageZipName","finalPackageBytes","finalPackageSha256","sidecarSha256","spdxSha256",
        "packageInfoJsonSha256","packageInfoTextSha256","outerCrcOk","innerCrcOk","sidecarMatched",
        "packageIdentityMatched","spdxVersion"}
    require(set(receipt)==fields and receipt["kind"]=="actions_inner_zip_sidecar_observed",
        "unexpected inner observation shape")
    a=row["artifact"]
    require(receipt["slot"]==row["slot"] and receipt["buildHead"]==row["buildHead"] and
        receipt["runId"]==row["runId"] and receipt["artifactId"]==a["id"] and
        receipt["outerSha256"]==a["sha256"] and receipt["outerBytes"]==a["bytes"],
        "inner observation is not bound to Actions outer identity")
    name,major=row["slot"].split("|")
    require(receipt["packageZipName"].startswith(name+"-") and
        receipt["packageZipName"].endswith("-pg"+major+"-windows-x64.zip") and
        "/" not in receipt["packageZipName"] and "\\" not in receipt["packageZipName"] and
        type(receipt["runAttempt"]) is int and receipt["runAttempt"]>0 and
        type(receipt["finalPackageBytes"]) is int and receipt["finalPackageBytes"]>0 and
        all(isinstance(receipt[k],str) and re.fullmatch(r"[0-9a-f]{64}",receipt[k]) is not None for k in
            ("finalPackageSha256","sidecarSha256","spdxSha256","packageInfoJsonSha256","packageInfoTextSha256")) and
        all(receipt[k] is True for k in ("outerCrcOk","innerCrcOk","sidecarMatched","packageIdentityMatched")) and
        receipt["spdxVersion"]=="SPDX-2.3","invalid inner ZIP/sidecar observation")

def verify_legacy_typed_artifact(row):
    """Retain type-correct historical evidence without rewriting old hashes."""
    item=row["legacyTypedArtifact"];handoffs=row["legacyHandoffs"]
    fields={"kind","slot","runId","artifactId","outerBytes","outerSha256","zipName","zipBytes","zipSha256",
        "spdxName","spdxBytes","spdxSha256","zipMatchesT0T1CliRelease","spdxMatchesT2","outerCrcOk",
        "innerCrcOk","typedMemberEvidenceComplete","literalT2EqualsCli","signatureVerified"}
    require(set(item)==fields and item["kind"]=="legacy_typed_zip_and_spdx_observed" and item["slot"]==row["slot"] and
        all(type(item[k]) is int and item[k]>0 for k in ("runId","artifactId","outerBytes","zipBytes","spdxBytes")) and
        all(isinstance(item[k],str) and re.fullmatch(r"[0-9a-f]{64}",item[k]) is not None
            for k in ("outerSha256","zipSha256","spdxSha256")) and
        item["zipName"].endswith(".zip") and item["spdxName"]==item["zipName"][:-4]+".spdx.json" and
        set(handoffs)=={"T0","T1","T2"} and
        all(item[k] is True for k in ("zipMatchesT0T1CliRelease","spdxMatchesT2","outerCrcOk",
            "innerCrcOk","typedMemberEvidenceComplete")) and
        item["literalT2EqualsCli"] is False and item["signatureVerified"] is False,
        "invalid typed historical artifact observation")
    zsha=item["zipSha256"];ssha=item["spdxSha256"]
    require(zsha==row["cliSha256"]==row["legacyReleaseSha256"] and
        item["zipBytes"]==row["cliBytes"]==row["legacyReleaseBytes"] and
        ssha==row["t2Sha256"] and item["spdxBytes"]==row["t2Bytes"] and zsha!=ssha and
        all(handoffs[k]["fileName"]==item["zipName"] and handoffs[k]["sha256"]==zsha and
            handoffs[k]["bytes"]==item["zipBytes"] for k in ("T0","T1")) and
        handoffs["T2"]["fileName"]==item["spdxName"] and handoffs["T2"]["sha256"]==ssha and
        handoffs["T2"]["bytes"]==item["spdxBytes"] and
        handoffs["T1"]["previousSha256"]==zsha and handoffs["T2"]["previousSha256"]==zsha,
        "typed historical members differ from pinned legacy record")
    return True

def legacy_comparisons(document, roster):
    require(set(document)=={"schema","source","records"} and
        document["schema"]=="pgextwin.legacy-sha-comparison-input/v1","unexpected legacy comparison input")
    source=document["source"]
    require(source["reconciliationPr"]==1606 and
        all(isinstance(source[k],str) and re.fullmatch(r"[0-9a-f]{"+str(n)+r"}",source[k]) is not None
            for k,n in (("reconciliationHead",40),("legacyManifestHead",40),("legacyManifestSha256",64))),
        "invalid legacy comparison source")
    if "typedResolutionPr" in source:
        require(source["typedResolutionPr"]==1612 and
            isinstance(source["typedResolutionHead"],str) and re.fullmatch(r"[0-9a-f]{40}",source["typedResolutionHead"]) is not None,
            "invalid existing typed-resolution source")
    out={}
    for row in document["records"]:
        key=row["slot"]
        require(key in roster and key not in out and row["t2Sha256"]!=row["cliSha256"] and
            all(isinstance(row[k],str) and re.fullmatch(r"[0-9a-f]{64}",row[k]) is not None
                for k in ("t2Sha256","cliSha256","legacyReleaseSha256")) and
            all(type(row[k]) is int and row[k]>0 for k in ("t2Bytes","cliBytes","legacyReleaseBytes")),
            "invalid legacy SHA difference")
        verify_inner_observation(row,row["packageReceipt"])
        classification=compare_legacy(row["packageReceipt"],row["t2Sha256"],row["cliSha256"])
        if "legacyTypedArtifact" in row:
            classification["legacyTypedMemberEvidenceComplete"]=verify_legacy_typed_artifact(row)
        out[key]={"observation":row,"comparison":classification}
    return out

def production_observations(document, roster):
    """Validate observed Actions evidence; it never supplies a Release asset."""
    require(set(document)=={"schema","source","expectedSlots","records"} and
        document["schema"]=="pgextwin.production-artifact-observation/v1",
        "unsupported production observation input")
    source=document["source"]
    require(set(source)=={"reconciliationPr","reconciliationHead","repository"} and
        source["repository"]=="pgextwin/build-clean-candidate" and
        source["reconciliationPr"]==1604 and re.fullmatch(r"[0-9a-f]{40}",source["reconciliationHead"]) is not None,
        "unexpected reconciliation source")
    def digest(value, size=64):
        return isinstance(value,str) and re.fullmatch(r"[0-9a-f]{"+str(size)+r"}",value) is not None
    def positive(value):
        return type(value) is int and value>0
    expected=document["expectedSlots"]
    require(isinstance(expected,list) and len(expected)==len(set(expected)) and set(expected)<=roster,
        "observation scope differs from frozen roster")
    by_slot={}; ids=set()
    for row in document["records"]:
        ordinaryFields={"slot","runId","buildHead","workflowId","runConclusion","artifact","packageReceipt"}
        require(set(row) in (ordinaryFields,ordinaryFields|{"innerPackageObservation"}),
            "unexpected production observation fields")
        key=row["slot"]
        require(key in expected and key not in by_slot and positive(row["runId"]) and
            digest(row["buildHead"],40) and positive(row["workflowId"]) and
            row["runConclusion"]=="success","invalid production run observation")
        a=row["artifact"]
        name,major=key.split("|")
        require(set(a)=={"id","name","bytes","sha256"} and
            a["name"]==f"{name}-pg{major}-windows-x64" and positive(a["id"]) and
            a["id"] not in ids and positive(a["bytes"]) and digest(a["sha256"]),
            "invalid Actions outer artifact observation")
        ids.add(a["id"])
        receipt=row["packageReceipt"]
        if receipt is not None and receipt.get("kind")=="actions_inner_zip_sidecar_observed":
            verify_inner_observation(row,receipt)
        elif receipt is not None:
            require(name=="q3c" and set(receipt)=={"kind","artifactId","artifactBytes","artifactSha256",
                "memberSha256","slot","buildHead","status","finalPackageBytes","finalPackageSha256","formalBindingCount"} and
                receipt["kind"]=="q3c_same_build_join_receipt" and receipt["slot"]==key and
                receipt["buildHead"]==row["buildHead"] and
                receipt["status"]=="Q3C_SOURCE_AND_DLL_BYTE_JOIN_ONLY_NOT_FORMAL" and
                receipt["formalBindingCount"]==0 and positive(receipt["artifactId"]) and
                receipt["artifactId"] not in ids and positive(receipt["artifactBytes"]) and
                digest(receipt["artifactSha256"]) and digest(receipt["memberSha256"]) and
                positive(receipt["finalPackageBytes"]) and digest(receipt["finalPackageSha256"]),
                "invalid bounded same-build receipt projection")
            ids.add(receipt["artifactId"])
        if "innerPackageObservation" in row:
            inner=row["innerPackageObservation"]
            require(name=="q3c" and receipt is not None and receipt["kind"]=="q3c_same_build_join_receipt",
                "extra inner observation only for existing Q3C join")
            verify_inner_observation(row,inner)
            require(inner["finalPackageSha256"]==receipt["finalPackageSha256"] and
                inner["finalPackageBytes"]==receipt["finalPackageBytes"],"Q3C inner ZIP differs from join")
        by_slot[key]=row
    require(set(by_slot)==set(expected),"missing production observation row")
    return by_slot

def prepare_pending(baseline, production_records=None, legacy_records=None):
    names, slots, notice, nonincluded = verify_baseline(baseline)
    manifests={row["name"]:row for row in baseline["buildManifests"]}
    observations=production_observations(production_records,slots) if production_records is not None else {}
    comparisons=legacy_comparisons(legacy_records,slots) if legacy_records is not None else {}
    packages=[]
    for name in sorted(names):
        row=manifests[name]
        packages.append({"name":name,"buildManifestBlob":row["blob"],"slots":[
            {"slot":slot(name,major),"pgMajor":major,"architecture":"x64",
             "noticeRequired":slot(name,major) in notice,"releaseAsset":None}
            for major in sorted(row["pgMajors"])]})
    generated=[r["slot"] for p in packages for r in p["slots"]]
    require(len(generated)==347 and len(set(generated))==347 and set(generated)==slots,
            "pending projection differs from actual fixed slots")
    result={"schemaVersion":PENDING_SCHEMA,"status":"PENDING_GENUINE_RELEASE_ASSETS",
            "registryV1Ready":False,"publicationAuthorized":False,"realSignature":False,
            "source":baseline["source"],"scope":{"extensions":len(names),"slots":len(slots),
            "noticeSlots":len(notice),"nonIncluded":len(nonincluded)},
            "missingReleaseAssetFields":["releaseTag","assetName","downloadUrl","bytes","sha256",
                "repositoryId","releaseId","assetId","reviewedReleaseEvidence"],
            "packages":packages,"nonIncludedIds":sorted(nonincluded)}
    if production_records is not None:
        for package in packages:
            for row in package["slots"]:
                if row["slot"] in observations:
                    row["productionObservation"]=observations[row["slot"]]
        result["productionObservationSummary"]={"source":production_records["source"],
            "actionsOuterArtifactRows":len(observations),
            "sameBuildReceiptRows":sum(r["packageReceipt"] is not None and r["packageReceipt"]["kind"]=="q3c_same_build_join_receipt" for r in observations.values()),
            "observedInnerZipRows":sum("innerPackageObservation" in r or (r["packageReceipt"] is not None and r["packageReceipt"]["kind"]=="actions_inner_zip_sidecar_observed") for r in observations.values()),
            "releaseAssetsSatisfied":0}
    if legacy_records is not None:
        for package in packages:
            for row in package["slots"]:
                if row["slot"] in comparisons:
                    row["legacyShaComparison"]=comparisons[row["slot"]]
        result["legacyShaComparisonSummary"]={"source":legacy_records["source"],"comparedRows":len(comparisons),
            "legacyChainRepaired":sum(x["comparison"]["legacyChainRepaired"] for x in comparisons.values()),
            "legacyTypedMemberEvidenceComplete":sum(x["comparison"].get("legacyTypedMemberEvidenceComplete",False) for x in comparisons.values())}
    return result

def build_reviewed_candidate(central, external, *, build_repository_id, catalog_repository_id,
                             catalog_commit, reviewed_by, reviewed_at):
    # This is the existing registry builder's author-supplied review contract.
    # Nothing here verifies a reviewer identity or fetches Releases. The caller
    # must supply genuinely reviewed inputs; the compiler validates bound metadata.
    require(bool(reviewed_by and reviewed_at and catalog_commit),"explicit existing review inputs required")
    registry=build_registry(central_inventory=central,external_inventory=external,
        build_repository_id=build_repository_id,supported_pg_majors=[15,16,17,18,19],
        reviewed_by=reviewed_by,reviewed_at=reviewed_at,approval_status="approved")
    compile_feed(registry,catalog_commit=catalog_commit,catalog_repository_id=catalog_repository_id,
                 build_repository_id=build_repository_id)
    return registry

def materialize_current(baseline, central, external, *, build_repository_id, catalog_repository_id,
                        catalog_commit, reviewed_by, reviewed_at):
    inventory=verify_baseline(baseline)
    registry=build_reviewed_candidate(central,external,build_repository_id=build_repository_id,
        catalog_repository_id=catalog_repository_id,catalog_commit=catalog_commit,
        reviewed_by=reviewed_by,reviewed_at=reviewed_at)
    # Full actual reviewed central slots, not the pending projection or partial input.
    verify_registry(registry,inventory)
    return canonical(registry)

def write_exclusive(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root",type=Path,required=True)
    p.add_argument("--mode",choices=("prepare","materialize"),required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--central-inventory",type=Path)
    p.add_argument("--external-inventory",type=Path)
    p.add_argument("--catalog-commit")
    p.add_argument("--catalog-repository-id",type=int)
    p.add_argument("--build-repository-id",type=int)
    p.add_argument("--reviewed-by")
    p.add_argument("--reviewed-at")
    a=p.parse_args(argv)
    root=a.root.resolve()
    verify_pins(root)
    baseline=strict_json(root/DATA)
    if a.mode=="prepare":
        require(a.output.name=="current.pending.json","pending preparation cannot be named current.json")
        raw=canonical(prepare_pending(baseline,strict_json(root/PRODUCTION_DATA),strict_json(root/LEGACY_DATA)))
        status="PENDING_INVENTORY_GENERATED"
    else:
        require(a.output.name=="current.json","materialized registry must use its existing filename")
        require(a.central_inventory is not None and a.central_inventory.is_file() and
            a.catalog_repository_id is not None and a.build_repository_id is not None and
            a.catalog_commit and a.reviewed_by and a.reviewed_at,
            "genuine Release inventory, final identities, commit and actual review inputs required")
        central=strict_json(a.central_inventory)
        external=strict_json(a.external_inventory) if a.external_inventory is not None else None
        raw=materialize_current(baseline,central,external,build_repository_id=a.build_repository_id,
            catalog_repository_id=a.catalog_repository_id,catalog_commit=a.catalog_commit,
            reviewed_by=a.reviewed_by,reviewed_at=a.reviewed_at)
        status="UNSIGNED_REGISTRY_CANDIDATE_GENERATED"
    write_exclusive(a.output,raw)
    print(status,"bytes="+str(len(raw)),"sha256="+hashlib.sha256(raw).hexdigest())

if __name__=="__main__":
    try:
        main()
    except (ValueError,OSError,KeyError,TypeError) as exc:
        # Do not print supplied registry contents or private paths.
        print("DENY_REGISTRY_GENERATION",type(exc).__name__)
        raise SystemExit(2)
