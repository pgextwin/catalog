"""Read-only bounded inspection of exact Actions ZIP and existing sidecar evidence.
No extraction, execution, signing, publication, or original retention.
"""
from __future__ import annotations
import hashlib
import io
import json
import re
import stat
import zipfile

MAX_ARCHIVE = 256 * 1024 * 1024
MAX_EXPANDED = 512 * 1024 * 1024
MAX_MEMBERS = 20000

class ObservationError(ValueError):
    pass

def require(ok, code):
    if not ok:
        raise ObservationError(code)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def checked_zip(raw):
    require(0 < len(raw) <= MAX_ARCHIVE, "ARCHIVE_BOUND")
    z=zipfile.ZipFile(io.BytesIO(raw))
    members=z.infolist()
    require(0 < len(members) <= MAX_MEMBERS and sum(i.file_size for i in members) <= MAX_EXPANDED,
            "MEMBER_BOUND")
    names=set()
    for i in members:
        path=i.filename.rstrip("/")
        require(bool(path) and not path.startswith("/") and "\\" not in path and ":" not in path and
            all(p not in ("",".","..") for p in path.split("/")) and
            not (i.flag_bits & 1) and not stat.S_ISLNK(i.external_attr >> 16) and
            path.casefold() not in names,"UNSAFE_MEMBER")
        names.add(path.casefold())
    require(z.testzip() is None,"CRC_MISMATCH")
    return z

def inspected_package(raw, observed):
    """Return public-safe measured metadata, rejecting a different input."""
    a=observed["artifact"]
    require(len(raw)==a["bytes"] and digest(raw)==a["sha256"],"OUTER_API_DIGEST_MISMATCH")
    extension,major_text=observed["slot"].split("|")
    major=int(major_text)
    with checked_zip(raw) as outer:
        zips=[i.filename for i in outer.infolist() if not i.is_dir() and i.filename.endswith(".zip")]
        require(len(zips)==1,"PACKAGE_ZIP_COUNT")
        name=zips[0]
        require("/" not in name and name.startswith(extension+"-") and
            name.endswith("-pg"+major_text+"-windows-x64.zip"),"PACKAGE_SLOT_NAME")
        sidecar=name+".sha256"
        sbom=name[:-4]+".spdx.json"
        require(sidecar in outer.namelist() and sbom in outer.namelist(),"SIDECAR_OR_SBOM_MISSING")
        require(outer.getinfo(sidecar).file_size<=4096 and outer.getinfo(sbom).file_size<=32*1024*1024,
            "SIDECAR_BOUND")
        inner=outer.read(name); side=outer.read(sidecar); spdx_bytes=outer.read(sbom)
        matching=re.fullmatch(r"([0-9a-fA-F]{64})[ \t]+\*?([^\r\n]+)\r?\n?",side.decode("ascii"))
        require(matching is not None and matching.group(1).lower()==digest(inner) and
            matching.group(2)==name,"INNER_SIDECAR_MISMATCH")
        spdx=json.loads(spdx_bytes)
        require(spdx.get("spdxVersion")=="SPDX-2.3","SBOM_VERSION")
        with checked_zip(inner) as package:
            require("PACKAGE-INFO.json" in package.namelist() and "PACKAGE-INFO.txt" in package.namelist(),
                "PACKAGE_INFO_MISSING")
            require(package.getinfo("PACKAGE-INFO.json").file_size<=1024*1024 and
                package.getinfo("PACKAGE-INFO.txt").file_size<=1024*1024,"PACKAGE_INFO_BOUND")
            info_bytes=package.read("PACKAGE-INFO.json")
            txt_bytes=package.read("PACKAGE-INFO.txt")
            info=json.loads(info_bytes)
            run=info["workflowRun"];identity=info["package"];source=info["source"];infra=info["buildInfrastructure"]
            require(info.get("buildMode")=="normal" and identity["name"]==extension and
                identity["platform"]=="windows" and identity["architecture"]=="x64" and
                info["postgresql"]["major"]==major and source["packagingRepository"]=="pgextwin/build-clean-candidate" and
                source["packagingCommit"]==observed["buildHead"] and infra["commit"]==observed["buildHead"] and
                infra["repository"]=="pgextwin/build-clean-candidate" and run["id"]==observed["runId"] and
                type(run["attempt"]) is int and run["attempt"]>0,
                "PACKAGE_INFO_IDENTITY_MISMATCH")
            return {"kind":"actions_inner_zip_sidecar_observed","slot":observed["slot"],
                "buildHead":observed["buildHead"],"runId":observed["runId"],"runAttempt":run["attempt"],
                "artifactId":a["id"],"outerSha256":a["sha256"],"outerBytes":a["bytes"],
                "packageZipName":name,"finalPackageBytes":len(inner),"finalPackageSha256":digest(inner),
                "sidecarSha256":digest(side),"spdxSha256":digest(spdx_bytes),
                "packageInfoJsonSha256":digest(info_bytes),"packageInfoTextSha256":digest(txt_bytes),
                "outerCrcOk":True,"innerCrcOk":True,"sidecarMatched":True,"packageIdentityMatched":True,
                "spdxVersion":"SPDX-2.3"}

def compare_legacy(observed, t2_sha, cli_sha):
    """Compare only; a new build never authenticates the old T2 handoff."""
    actual=observed["finalPackageSha256"]
    return {"sameAsLegacyT2":actual==t2_sha,"sameAsLegacyCliReceipt":actual==cli_sha,
            "legacyChainRepaired":False}


def inspect_legacy_signed_members(raw, row):
    """Read the exact retained legacy ZIP and SPDX members by typed file identity."""
    a=row["artifact"];legacy=row["legacy"];handoffs=legacy["handoffs"]
    require(len(raw)==a["bytes"] and digest(raw)==a["sha256"],"LEGACY_OUTER_API_MISMATCH")
    zip_name=legacy["fileName"];spdx_name=zip_name[:-4]+".spdx.json"
    require(zip_name.endswith(".zip") and handoffs["T0"]["fileName"]==zip_name and
        handoffs["T1"]["fileName"]==zip_name and handoffs["T2"]["fileName"]==spdx_name,
        "LEGACY_HANDOFF_TYPE_MISMATCH")
    with checked_zip(raw) as outer:
        require(zip_name in outer.namelist() and spdx_name in outer.namelist(),"LEGACY_TYPED_MEMBERS_MISSING")
        package=outer.read(zip_name);spdx=outer.read(spdx_name)
        zsha=digest(package);ssha=digest(spdx)
        with checked_zip(package):pass
        spdx_doc=json.loads(spdx)
        require(spdx_doc.get("spdxVersion")=="SPDX-2.3","LEGACY_SPDX_VERSION")
        zip_matches=all(x["sha256"]==zsha and x["bytes"]==len(package)
            for x in (handoffs["T0"],handoffs["T1"],legacy["cliReceipt"],legacy["release"]))
        spdx_matches=handoffs["T2"]["sha256"]==ssha and handoffs["T2"]["bytes"]==len(spdx)
        require(zip_matches and spdx_matches and handoffs["T1"]["previousSha256"]==zsha and
            handoffs["T2"]["previousSha256"]==zsha and zsha!=ssha,
            "LEGACY_TYPED_MEMBER_SHA_MISMATCH")
        return {"kind":"legacy_typed_zip_and_spdx_observed","slot":row["slot"],"runId":row["runId"],
            "artifactId":a["id"],"outerBytes":a["bytes"],"outerSha256":a["sha256"],
            "zipName":zip_name,"zipBytes":len(package),"zipSha256":zsha,
            "spdxName":spdx_name,"spdxBytes":len(spdx),"spdxSha256":ssha,
            "zipMatchesT0T1CliRelease":True,"spdxMatchesT2":True,"outerCrcOk":True,"innerCrcOk":True,
            "typedMemberEvidenceComplete":True,"literalT2EqualsCli":False,
            "signatureVerified":False}
