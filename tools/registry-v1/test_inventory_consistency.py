"""Check the existing central/NOTICE/non-included inventory against real pinned records.
No asset retrieval, signatures, production publication or scope changes."""
from __future__ import annotations

import argparse
import copy
import hashlib
import html
import json
import re
from pathlib import Path

DATA = "tools/registry-v1/inventory-review-baseline.json"
TEST = "tools/registry-v1/test_inventory_consistency.py"
PINS = "tools/cli-fixture/source-pins.json"
SURFACES = {
    # README files link to the generated website instead of duplicating the
    # inventory lists; the website surfaces below are generated from the
    # catalog source of truth and remain the checked inventory surfaces.
    "site/en/index.html": ("central", None),
    "site/ja/index.html": ("central", None),
    "site/en/not-included.html": (None, "non-included"),
    "site/ja/not-included.html": (None, "non-included"),
}
CENTRAL = re.compile(r"^- ([A-Za-z0-9_]+) · PG ([0-9]+(?:, [0-9]+)*)$")
NON_INCLUDED = re.compile(r"^- .+ \(([A-Za-z0-9_]+)\) — .+$")
NAME = re.compile(r"^[A-Za-z0-9_]+$")
MAJORS = {15,16,17,18,19}

class InventoryError(ValueError):
    pass

def require(ok, message):
    if not ok:
        raise InventoryError(message)

def strict_json(path):
    def object_pairs(pairs):
        obj={}
        for key,value in pairs:
            require(key not in obj, "duplicate JSON key")
            obj[key]=value
        return obj
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=object_pairs)

def exact(rows, expected, count, label):
    require(len(rows)==count and len(set(rows))==count, f"{label}: count or duplicate mismatch")
    require(set(rows)==set(expected), f"{label}: missing or extra inventory row")

def slot(name, major):
    require(isinstance(name,str) and NAME.fullmatch(name) and type(major) is int and major in MAJORS,
            "invalid extension or PostgreSQL major")
    return f"{name}|{major}"

def verify_baseline(doc):
    require(doc.get("schema")=="pgextwin.candidate-inventory-fixture/v1", "inventory fixture schema")
    manifests=doc["buildManifests"]
    names=[]; build_slots=[]
    for row in manifests:
        name=row["name"]
        require(name==row["manifestName"] and re.fullmatch(r"[0-9a-f]{40}",row["blob"]),
                "Build manifest identity mismatch")
        names.append(name)
        build_slots.extend(slot(name,m) for m in row["pgMajors"])
    require(len(names)==80 and len(set(names))==80, "Build extension count or duplicate")
    matrix=doc["matrixRows"]
    canonical=[row[0] for row in matrix]
    exact(build_slots,canonical,352,"Build manifests vs frozen matrix")
    exact(canonical,build_slots,352,"frozen matrix uniqueness")
    cohort=[row[0] for row in matrix if row[1]=="NOTICE_MATERIALIZED_83"]
    notice=[]
    for row in doc["noticeRows"]:
        require(row[0]==slot(row[1],row[2]) and row[3]=="PASS_INDEPENDENT_ROUTE_A",
                "NOTICE existing final receipt identity or verdict")
        notice.append(row[0])
    exact(notice,cohort,83,"NOTICE final index vs frozen cohort")
    exact(cohort,notice,83,"NOTICE cohort uniqueness")
    excludes=doc["nonIncludedIds"]
    require(all(isinstance(x,str) and NAME.fullmatch(x) for x in excludes) and
            len(excludes)==21 and len(set(excludes))==21, "non-included canonical IDs")
    require(not set(excludes).intersection(names), "non-included overlaps central inventory")
    return (set(names),set(build_slots),set(notice),set(excludes))

def section(text, heading, is_html):
    if is_html:
        text=html.unescape(text)
    lines=text.splitlines()
    headings=[i for i,line in enumerate(lines) if line.strip()==heading]
    require(len(headings)==1,f"missing or duplicate section: {heading}")
    start=headings[0]+1
    end=next((i for i in range(start,len(lines)) if lines[i].strip().startswith("## ")),len(lines))
    return [line.strip() for line in lines[start:end] if line.strip().startswith("- ")]

def verify_surface(text, path, inventory):
    names,slots,notice,excluded=inventory
    central_heading, non_heading=SURFACES[path]
    if path.endswith(".html"):
        # Generated website: central rows carry data-name/data-origin/data-pg on
        # the top page; non-included rows carry data-id on their own page.
        if central_heading:
            rows=re.findall(r'data-name="([A-Za-z0-9_]+)" data-origin="central"[^>]*? data-pg="([0-9 ]*)"',text)
            exact([r[0] for r in rows],names,80,path+" central names")
            actual_slots=[slot(n,int(m)) for n,ms in rows for m in ms.split()]
            exact(actual_slots,slots,352,path+" central slots")
            require(notice.issubset(actual_slots),path+" NOTICE slot missing")
        if non_heading:
            ids=re.findall(r'data-id="([A-Za-z0-9_]+)"',text)
            exact(ids,excluded,21,path+" non-included IDs")
        return
    central=section(text,central_heading,False)
    actual_names=[]; actual_slots=[]
    for row in central:
        match=CENTRAL.fullmatch(row)
        require(match is not None,f"{path}: malformed central inventory row")
        name,majors=match.groups()
        actual_names.append(name)
        actual_slots.extend(slot(name,int(m)) for m in majors.split(", "))
    exact(actual_names,names,80,path+" central names")
    exact(actual_slots,slots,352,path+" central slots")
    require(notice.issubset(actual_slots),path+" NOTICE slot missing")
    actual_excluded=[]
    for row in section(text,non_heading,False):
        match=NON_INCLUDED.fullmatch(row)
        require(match is not None,f"{path}: malformed non-included row")
        actual_excluded.append(match.group(1))
    exact(actual_excluded,excluded,21,path+" non-included IDs")

def verify_registry(doc, inventory):
    """Inventory only; existing compiler/verifier still owns genuine authorization."""
    names,slots,notice,excludes=inventory
    check_names=[];check_slots=[]
    require(doc.get("schemaVersion")=="pgextwin.registry/v1","expected existing v1 registry")
    providers=doc["providers"]
    provider_ids=[r["id"] for r in providers]
    require(len(set(provider_ids))==len(provider_ids),"duplicate provider IDs")
    central={r["id"] for r in providers if r["origin"]=="central"}
    require(bool(central),"central provider absent")
    packages=doc["packages"]
    all_names=[p["name"] for p in packages]
    require(len(set(all_names))==len(all_names),"duplicate registry package names")
    for pkg in packages:
        routes=[r for r in pkg["routes"] if r["providerId"] in central]
        if not routes:
            continue
        name=pkg["name"];check_names.append(name)
        for route in routes:
            route_slots=[slot(name,m) for m in route["pgMajors"]]
            assets=route["release"]["assets"]
            require(all(a["architecture"]=="x64" and a["assetKind"]=="zip" for a in assets),
                    "central asset outside existing Windows x64 ZIP scope")
            asset_slots=[slot(name,a["pgMajor"]) for a in assets]
            exact(asset_slots,route_slots,len(route_slots),"central route vs assets")
            check_slots.extend(asset_slots)
    exact(check_names,names,80,"registry central extensions")
    exact(check_slots,slots,352,"registry central asset slots")
    require(notice.issubset(check_slots) and not excludes.intersection(check_names),"registry inventory overlap/missing NOTICE")

def verify_pins(root):
    p=strict_json(root/PINS)["inventoryVerificationFiles"]
    require(set(p)=={TEST,DATA},"inventory test pin roster")
    for path,digest in p.items():
        require(hashlib.sha256((root/path).read_bytes()).hexdigest()==digest,"inventory test/data pin mismatch")

def expect_failure(f,label):
    try:
        f()
    except InventoryError:
        return
    raise InventoryError("negative case unexpectedly accepted: "+label)

def negative_tests(doc, actual_en, actual_non, inventory):
    # Mutations operate only on copies of generated website text, never files.
    names=re.findall(r'data-name="([A-Za-z0-9_]+)" data-origin="central"',actual_en)
    ids=re.findall(r'data-id="([A-Za-z0-9_]+)"',actual_non)
    require(len(names)==80 and len(ids)==21,"negative test surface row counts")
    cases=[
        (lambda:verify_surface(actual_en.replace(f'data-name="{names[0]}"',f'data-name="{names[1]}"',1),"site/en/index.html",inventory),"duplicate central row"),
        (lambda:verify_surface(actual_en.replace(f'data-name="{names[0]}" data-origin="central"','data-name="removed" data-origin="other"',1),"site/en/index.html",inventory),"missing central row"),
        (lambda:verify_surface(actual_en.replace(f'data-name="{names[0]}"','data-name="not_a_real_candidate"',1),"site/en/index.html",inventory),"same-count substitution"),
        (lambda:verify_surface(actual_non.replace(f'data-id="{ids[0]}"',f'data-id="{ids[1]}"',1),"site/en/not-included.html",inventory),"duplicate non-included ID"),
        (lambda:verify_surface(actual_non.replace(f'data-id="{ids[0]}"','data-id="removed"',1),"site/en/not-included.html",inventory),"missing non-included ID"),
    ]
    def altered(key, mutation):
        q=copy.deepcopy(doc);mutation(q[key]);verify_baseline(q)
    cases.extend([
        (lambda:altered("matrixRows",lambda r:r.__setitem__(0,r[1])),"duplicate frozen slot"),
        (lambda:altered("buildManifests",lambda r:r.pop()),"missing actual Build manifest"),
        (lambda:altered("noticeRows",lambda r:r.__setitem__(0,r[1])),"duplicate NOTICE slot"),
        (lambda:altered("noticeRows",lambda r:r.pop()),"missing NOTICE slot"),
        (lambda:altered("nonIncludedIds",lambda r:r.__setitem__(0,r[1])),"duplicate canonical non-included ID"),
    ])
    for f,label in cases:
        expect_failure(f,label)
    return len(cases)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",type=Path,required=True)
    parser.add_argument("--registry",type=Path,help="explicit actual registry path; absent explicit input fails")
    args=parser.parse_args()
    root=args.root.resolve()
    verify_pins(root)
    baseline=strict_json(root/DATA)
    inventory=verify_baseline(baseline)
    for path in SURFACES:
        verify_surface((root/path).read_text(encoding="utf-8"),path,inventory)
    registry=args.registry if args.registry is not None else root/"registry/current.json"
    registry_checked=registry.is_file()
    if args.registry is not None:
        require(registry_checked,"explicit registry input absent")
    if registry_checked:
        verify_registry(strict_json(registry),inventory)
    negatives=negative_tests(baseline,(root/"site/en/index.html").read_text(encoding="utf-8"),(root/"site/en/not-included.html").read_text(encoding="utf-8"),inventory)
    # Unit-only structural projection, not a registry candidate and no asset IDs,
    # hashes, approvals or genuine feed. It exercises the optional registry reader.
    projection={"schemaVersion":"pgextwin.registry/v1",
        "providers":[{"id":"test-central","origin":"central"}],
        "packages":[{"name":r["name"],"routes":[{"providerId":"test-central",
            "pgMajors":r["pgMajors"],"release":{"assets":[{"pgMajor":m,"architecture":"x64","assetKind":"zip"}
                for m in r["pgMajors"]]}}]} for r in baseline["buildManifests"]]}
    verify_registry(projection,inventory)
    def mutate_registry(change):
        clone=copy.deepcopy(projection);change(clone);verify_registry(clone,inventory)
    expect_failure(lambda:mutate_registry(lambda r:r["packages"].pop()),"registry projection missing package")
    expect_failure(lambda:mutate_registry(lambda r:r["packages"].__setitem__(0,r["packages"][1])),"registry projection same-count duplicate")
    expect_failure(lambda:mutate_registry(lambda r:r["packages"][0]["routes"][0]["release"]["assets"].pop()),"registry projection missing asset")
    expect_failure(lambda:mutate_registry(lambda r:r["packages"][0]["routes"][0]["release"]["assets"].append(
        r["packages"][0]["routes"][0]["release"]["assets"][0])),"registry projection duplicate asset")
    print(json.dumps({"status":"pass","centralExtensions":80,"centralSlots":352,"noticeSlots":83,
          "nonIncluded":21,"actualCandidateSurfaces":len(SURFACES),"negativeTests":negatives,"registryProjectionUnitTests":5,
          "registryChecked":registry_checked,"registryStatus":"checked" if registry_checked else "not-supplied",
          "productionAuthorization":False},sort_keys=True))

if __name__=="__main__":
    main()
