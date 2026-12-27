"""Actual pending-inventory generation checks; existing synthetic builder units only."""
import copy
import hashlib
import io
import json
import zipfile
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from compile_feed import canonical, InvalidRegistry
from inspect_actions_package import inspected_package, inspect_legacy_signed_members, ObservationError
from materialize_current_registry import (prepare_pending, materialize_current, build_reviewed_candidate,
                                          PENDING_SCHEMA, PENDING_PATH, PRODUCTION_DATA, LEGACY_DATA, production_observations, legacy_comparisons)
from test_inventory_consistency import DATA, PINS, strict_json, verify_baseline, InventoryError
from test_build_registry_candidate import (sample_central_inventory, DEFAULT_BUILD_REPO_ID,
                                            DEFAULT_CATALOG_REPO_ID, COMMIT)

ROOT=Path(__file__).resolve().parents[2]
GEN="tools/registry-v1/materialize_current_registry.py"
TEST="tools/registry-v1/test_materialize_current_registry.py"

class MaterializationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.baseline=strict_json(ROOT/DATA)
        cls.inventory=verify_baseline(cls.baseline)
        cls.production=strict_json(ROOT/PRODUCTION_DATA)
        cls.legacy=strict_json(ROOT/LEGACY_DATA)
        cls.review={"build_repository_id":DEFAULT_BUILD_REPO_ID,"catalog_repository_id":DEFAULT_CATALOG_REPO_ID,
            "catalog_commit":COMMIT,"reviewed_by":"fixture-only-reviewer","reviewed_at":"2026-12-21"}

    def test_actual_pending_bytes_exact_deterministic(self):
        one=canonical(prepare_pending(self.baseline,self.production,self.legacy))
        two=canonical(prepare_pending(self.baseline,self.production,self.legacy))
        self.assertEqual(one,two)
        self.assertEqual(one,(ROOT/PENDING_PATH).read_bytes())
        pending=strict_json(ROOT/PENDING_PATH)
        self.assertEqual(pending["schemaVersion"],PENDING_SCHEMA)
        self.assertFalse(pending["registryV1Ready"])
        self.assertFalse(pending["publicationAuthorized"])
        self.assertEqual(pending["scope"],{"extensions":63,"slots":296,"noticeSlots":83,"nonIncluded":29})

    def test_actual_slots_and_no_invented_asset_metadata(self):
        p=prepare_pending(self.baseline,self.production,self.legacy)
        rows=[r for pkg in p["packages"] for r in pkg["slots"]]
        self.assertEqual(len(rows),296)
        self.assertEqual({r["slot"] for r in rows},self.inventory[1])
        self.assertEqual({r["slot"] for r in rows if r["noticeRequired"]},self.inventory[2])
        self.assertEqual(set(p["nonIncludedIds"]),self.inventory[3])
        self.assertTrue(all(r["releaseAsset"] is None for r in rows))

    def test_actual_preparation_entry_no_clobber(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"current.pending.json"
            cmd=[sys.executable,"-B",str(ROOT/GEN),"--root",str(ROOT),"--mode","prepare","--output",str(path)]
            self.assertEqual(subprocess.run(cmd,capture_output=True).returncode,0)
            self.assertEqual(path.read_bytes(),(ROOT/PENDING_PATH).read_bytes())
            self.assertNotEqual(subprocess.run(cmd,capture_output=True).returncode,0)
            self.assertEqual(path.read_bytes(),(ROOT/PENDING_PATH).read_bytes())

    def test_pending_must_not_be_named_current(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"current.json"
            cmd=[sys.executable,"-B",str(ROOT/GEN),"--root",str(ROOT),"--mode","prepare","--output",str(path)]
            self.assertNotEqual(subprocess.run(cmd,capture_output=True).returncode,0)
            self.assertFalse(path.exists())

    def test_genuine_materialization_requires_inputs(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"current.json"
            cmd=[sys.executable,"-B",str(ROOT/GEN),"--root",str(ROOT),"--mode","materialize","--output",str(path)]
            self.assertNotEqual(subprocess.run(cmd,capture_output=True).returncode,0)
            self.assertFalse(path.exists())

    def test_existing_builder_synthetic_contract_only(self):
        # Existing fixture, no claim of production assets or complete 296 slots.
        a=build_reviewed_candidate(sample_central_inventory(),None,**self.review)
        b=build_reviewed_candidate(sample_central_inventory(),None,**self.review)
        self.assertEqual(canonical(a),canonical(b))
        self.assertEqual(a["schemaVersion"],"pgextwin.registry/v1")
        self.assertEqual(len(a["packages"]),1)

    def test_partial_existing_builder_fixture_denied_by_actual_scope(self):
        with self.assertRaises(InventoryError):
            materialize_current(self.baseline,sample_central_inventory(),None,**self.review)

    def test_builder_missing_release_identity_denied(self):
        bad=copy.deepcopy(sample_central_inventory())
        bad["packages"][0]["routes"][0]["release"]["assets"][0]["assetId"]=None
        with self.assertRaises((InvalidRegistry,ValueError)):
            build_reviewed_candidate(bad,None,**self.review)

    def test_missing_review_denied(self):
        with self.assertRaises(InventoryError):
            build_reviewed_candidate(sample_central_inventory(),None,**(self.review|{"reviewed_by":""}))

    def test_actual_production_observation_distinct_from_release_assets(self):
        p=prepare_pending(self.baseline,self.production,self.legacy)
        rows=[r for pkg in p["packages"] for r in pkg["slots"]]
        observed=[r for r in rows if "productionObservation" in r]
        self.assertEqual(len(observed),46)
        self.assertEqual({r["slot"] for r in observed},set(self.production["expectedSlots"]))
        self.assertEqual(sum(r["productionObservation"]["packageReceipt"]["kind"]=="q3c_same_build_join_receipt" for r in observed),5)
        self.assertEqual(sum(r["productionObservation"]["packageReceipt"]["kind"]=="actions_inner_zip_sidecar_observed" for r in observed),41)
        self.assertEqual(sum("innerPackageObservation" in r["productionObservation"] for r in observed),5)
        self.assertEqual(p["productionObservationSummary"]["observedInnerZipRows"],46)
        self.assertEqual(p["productionObservationSummary"]["releaseAssetsSatisfied"],0)
        self.assertTrue(all(r["releaseAsset"] is None for r in rows))
        self.assertFalse(p["registryV1Ready"])

    def test_production_observation_does_not_admit_release_identity(self):
        for mutate in ("duplicate","missing","bad_sha","wrong_slot","release_field","receipt_head"):
            bad=copy.deepcopy(self.production)
            with self.subTest(mutate=mutate):
                if mutate=="duplicate": bad["records"].append(bad["records"][0])
                if mutate=="missing": bad["records"].pop()
                if mutate=="bad_sha": bad["records"][0]["artifact"]["sha256"]="not-sha"
                if mutate=="wrong_slot": bad["records"][0]["artifact"]["name"]="wrong-pg15-windows-x64"
                if mutate=="release_field": bad["records"][0]["releaseId"]=123
                if mutate=="receipt_head":
                    next(r for r in bad["records"] if r["packageReceipt"])["packageReceipt"]["buildHead"]="0"*40
                with self.assertRaises(InventoryError):
                    production_observations(bad,self.inventory[1])

    def test_actual_legacy_difference_is_not_repaired_by_new_build(self):
        comparisons=legacy_comparisons(self.legacy,self.inventory[1])
        self.assertEqual(len(comparisons),18)
        self.assertTrue(all(not x["comparison"]["sameAsLegacyT2"] and
            not x["comparison"]["sameAsLegacyCliReceipt"] and
            not x["comparison"]["legacyChainRepaired"] for x in comparisons.values()))
        self.assertTrue(all(x["comparison"]["legacyTypedMemberEvidenceComplete"] for x in comparisons.values()))

    def test_inner_observation_rejects_wrong_outer_id_or_receipt_sha(self):
        for key,value in (("artifactId",1),("finalPackageSha256","x"),("sidecarMatched",False)):
            bad=copy.deepcopy(self.production)
            next(r for r in bad["records"] if r["packageReceipt"]["kind"]=="actions_inner_zip_sidecar_observed")["packageReceipt"][key]=value
            with self.assertRaises(InventoryError):
                production_observations(bad,self.inventory[1])

    def test_read_only_inspector_fixture_and_negative(self):
        def archive(files):
            output=io.BytesIO()
            with zipfile.ZipFile(output,"w") as z:
                for name,value in files.items():z.writestr(name,value)
            return output.getvalue()
        head="a"*40
        info={"buildMode":"normal","package":{"name":"fixture","platform":"windows","architecture":"x64"},
            "postgresql":{"major":15},"source":{"packagingRepository":"pgextwin/build-clean-candidate","packagingCommit":head},
            "buildInfrastructure":{"repository":"pgextwin/build-clean-candidate","commit":head},
            "workflowRun":{"id":123,"attempt":1}}
        name="fixture-v1-pg15-windows-x64.zip"
        def sample(sidecar_bad=False,unsafe=False):
            contents={"PACKAGE-INFO.json":json.dumps(info),"PACKAGE-INFO.txt":"synthetic fixture"}
            if unsafe: contents["../outside"]=b"not extracted"
            inner=archive(contents)
            sha=hashlib.sha256(inner).hexdigest()
            raw=archive({name:inner,name+".sha256":("0"*64 if sidecar_bad else sha)+"  "+name,
                name[:-4]+".spdx.json":json.dumps({"spdxVersion":"SPDX-2.3"})})
            row={"slot":"fixture|15","buildHead":head,"runId":123,"artifact":{"id":456,
                "bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}}
            return raw,row
        raw,row=sample()
        self.assertTrue(inspected_package(raw,row)["sidecarMatched"])
        for kwargs in ({"sidecar_bad":True},{"unsafe":True}):
            with self.assertRaises(ObservationError): inspected_package(*sample(**kwargs))
        with self.assertRaises(ObservationError): inspected_package(raw+b"x",row)

    def test_q3c_inner_observation_must_agree_with_existing_join(self):
        bad=copy.deepcopy(self.production)
        q=next(r for r in bad["records"] if "innerPackageObservation" in r)
        q["innerPackageObservation"]["finalPackageSha256"]="0"*64
        with self.assertRaises(InventoryError):
            production_observations(bad,self.inventory[1])

    def test_legacy_typed_member_does_not_change_raw_t2_sha(self):
        bad=copy.deepcopy(self.legacy)
        bad["records"][0]["legacyTypedArtifact"]["spdxSha256"]=bad["records"][0]["cliSha256"]
        with self.assertRaises(InventoryError):
            legacy_comparisons(bad,self.inventory[1])

    def test_legacy_inspector_member_bindings(self):
        def archive(files):
            output=io.BytesIO()
            with zipfile.ZipFile(output,"w") as z:
                for name,value in files.items(): z.writestr(name,value)
            return output.getvalue()
        zname="fixture-pg15-windows-x64.zip";sname=zname[:-4]+".spdx.json"
        pkg=archive({"fixture.txt":"synthetic"});spdx=json.dumps({"spdxVersion":"SPDX-2.3"}).encode()
        zsha=hashlib.sha256(pkg).hexdigest();ssha=hashlib.sha256(spdx).hexdigest()
        raw=archive({zname:pkg,sname:spdx})
        binding={"fileName":zname,"sha256":zsha,"bytes":len(pkg)}
        row={"slot":"fixture|15","runId":1,"artifact":{"id":2,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()},
            "legacy":{"fileName":zname,"cliReceipt":binding,"release":binding,"handoffs":{
                "T0":binding,"T1":binding|{"previousSha256":zsha},
                "T2":{"fileName":sname,"sha256":ssha,"bytes":len(spdx),"previousSha256":zsha}}}}
        result=inspect_legacy_signed_members(raw,row)
        self.assertTrue(result["typedMemberEvidenceComplete"])
        self.assertFalse(result["literalT2EqualsCli"])
        row["legacy"]["handoffs"]["T2"]["sha256"]=zsha
        with self.assertRaises(ObservationError):inspect_legacy_signed_members(raw,row)

    def test_source_pins(self):
        pins=strict_json(ROOT/PINS)["registryMaterializationFiles"]
        self.assertEqual(set(pins),{GEN,TEST,PENDING_PATH,PRODUCTION_DATA,LEGACY_DATA,"tools/registry-v1/inspect_actions_package.py"})
        for p,digest in pins.items():
            self.assertEqual(hashlib.sha256((ROOT/p).read_bytes()).hexdigest(),digest)

if __name__=="__main__":
    unittest.main()
