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


# Frozen public receipt roster from pgextwin/build 854efcd52d2b10c0478fd1290a7a6b87874f744a,
# evidence/central-manifests/all/central-zip-t0-t3-manifest.json
# git blob 62da99ff556e2d04df7f998f15ff90403a7ad6df;
# recorded SHA-256 f3b84c5ae4476f8feca3a30c564dad34925f658363164c3b75f7cca3b5f7c6a9 (#1604).
# 255 INTEGRITY_ONLY receipt slots, NOT a claim of Release authorization.
LEGACY_RECEIPT_SLOTS = """
anon|15 anon|16 anon|17 anon|18 anon|19 credcheck|15 credcheck|16 credcheck|17
credcheck|18 credcheck|19 duckdb_fdw|15 duckdb_fdw|16 duckdb_fdw|17 duckdb_fdw|18 duckdb_fdw|19 h3|15
h3|16 h3|17 h3|18 h3|19 http|15 http|16 http|17 http|18
http|19 hypopg|15 hypopg|16 hypopg|17 hypopg|18 hypopg|19 index_advisor|15 index_advisor|16
index_advisor|17 index_advisor|18 index_advisor|19 odbc_fdw|15 odbc_fdw|16 odbc_fdw|17 odbc_fdw|18 odbc_fdw|19
orafce|15 orafce|16 orafce|17 orafce|18 orafce|19 pg_bigm|15 pg_bigm|16 pg_bigm|17
pg_bigm|18 pg_bigm|19 pg_cron|15 pg_cron|16 pg_cron|17 pg_cron|18 pg_cron|19 pg_dbms_metadata|15
pg_dbms_metadata|16 pg_dbms_metadata|17 pg_dbms_metadata|18 pg_dbms_metadata|19 pg_failover_slots|15 pg_failover_slots|16 pg_failover_slots|17 pg_failover_slots|18
pg_hint_plan|15 pg_hint_plan|16 pg_hint_plan|17 pg_hint_plan|18 pg_hint_plan|19 pg_incremental|15 pg_incremental|16 pg_incremental|17
pg_incremental|18 pg_incremental|19 pg_ivm|15 pg_ivm|16 pg_ivm|17 pg_ivm|18 pg_ivm|19 pg_partman|15
pg_partman|16 pg_partman|17 pg_partman|18 pg_partman|19 pg_permissions|15 pg_permissions|16 pg_permissions|17 pg_permissions|18
pg_permissions|19 pg_profile|15 pg_profile|16 pg_profile|17 pg_profile|18 pg_profile|19 pg_qualstats|15 pg_qualstats|16
pg_qualstats|17 pg_qualstats|18 pg_qualstats|19 pg_repack|15 pg_repack|16 pg_repack|17 pg_repack|18 pg_repack|19
pg_show_plans|15 pg_show_plans|16 pg_show_plans|17 pg_show_plans|18 pg_show_plans|19 pg_squeeze|15 pg_squeeze|16 pg_squeeze|17
pg_squeeze|18 pg_squeeze|19 pg_stat_monitor|15 pg_stat_monitor|16 pg_stat_monitor|17 pg_stat_monitor|18 pg_stat_monitor|19 pg_statviz|15
pg_statviz|16 pg_statviz|17 pg_statviz|18 pg_statviz|19 pg_store_plans|15 pg_store_plans|16 pg_store_plans|17 pg_store_plans|18
pg_textsearch|17 pg_textsearch|18 pg_textsearch|19 pg_tle|15 pg_tle|16 pg_tle|17 pg_tle|18 pg_tle|19
pg_track_settings|15 pg_track_settings|16 pg_track_settings|17 pg_track_settings|18 pg_track_settings|19 pg_variables|15 pg_variables|16 pg_variables|17
pg_variables|18 pg_wait_sampling|15 pg_wait_sampling|16 pg_wait_sampling|17 pg_wait_sampling|18 pg_wait_sampling|19 pgaudit|15 pgaudit|16
pgaudit|17 pgaudit|18 pgaudit|19 pgbouncer_fdw|15 pgbouncer_fdw|16 pgbouncer_fdw|17 pgbouncer_fdw|18 pgbouncer_fdw|19
pgfaceting|15 pgfaceting|16 pgfaceting|17 pgfaceting|18 pgfaceting|19 pgfr_analyze|15 pgfr_analyze|16 pgfr_analyze|17
pgfr_analyze|18 pgfr_record|15 pgfr_record|16 pgfr_record|17 pgfr_record|18 pglogical|15 pglogical|16 pglogical|17
pglogical|18 pglogical|19 pgmq|15 pgmq|16 pgmq|17 pgmq|18 pgmq|19 pgq|15
pgq|16 pgq|17 pgq|18 pgq|19 pgtap|15 pgtap|16 pgtap|17 pgtap|18
pgtap|19 pldebugger|15 pldebugger|16 pldebugger|17 pldebugger|18 pldebugger|19 plpgsql_check|15 plpgsql_check|16
plpgsql_check|17 plpgsql_check|18 plpgsql_check|19 powa|15 powa|16 powa|17 powa|18 powa|19
roaringbitmap|15 roaringbitmap|16 roaringbitmap|17 roaringbitmap|18 roaringbitmap|19 rum|15 rum|16 rum|17
rum|18 rum|19 set_user|15 set_user|16 set_user|17 set_user|18 set_user|19 sslutils|15
sslutils|16 sslutils|17 sslutils|18 sslutils|19 system_stats|15 system_stats|16 system_stats|17 system_stats|18
system_stats|19 tdigest|15 tdigest|16 tdigest|17 tdigest|18 tdigest|19 timescaledb|16 timescaledb|17
timescaledb|18 timeseries|15 timeseries|16 timeseries|17 timeseries|18 vector|15 vector|16 vector|17
vector|18 vector|19 wal2json|15 wal2json|16 wal2json|17 wal2json|18 wal2json|19
""".split()


def independently_bound_evidence_partition(roster, legacy_slots, pending):
    """Test-only set reconciliation; no new production admission gate."""
    if len(legacy_slots) != len(set(legacy_slots)):
        raise ValueError("duplicate legacy receipt slot")
    historical = set(legacy_slots) & roster
    out_of_roster = set(legacy_slots) - roster
    observed = []
    for package in pending["packages"]:
        for row in package["slots"]:
            record = row.get("productionObservation")
            if record is None:
                continue
            receipt = record.get("packageReceipt")
            # q3c join alone is not independently measured inner ZIP evidence.
            inner = record.get("innerPackageObservation",
                receipt if receipt and receipt.get("kind")=="actions_inner_zip_sidecar_observed" else None)
            if inner is not None and inner["kind"]=="actions_inner_zip_sidecar_observed":
                if inner["slot"]!=row["slot"]:
                    raise ValueError("wrong measured slot identity")
                observed.append(row["slot"])
    if len(observed)!=len(set(observed)) or set(observed)&historical:
        raise ValueError("overlapping or repeated evidence slot")
    if not set(observed)<=roster:
        raise ValueError("observation outside fixed roster")
    covered=historical|set(observed)
    return historical,set(observed),roster-covered,out_of_roster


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
        self.assertEqual(pending["scope"],{"extensions":78,"slots":347,"noticeSlots":83,"nonIncluded":23})

    def test_actual_slots_and_no_invented_asset_metadata(self):
        p=prepare_pending(self.baseline,self.production,self.legacy)
        rows=[r for pkg in p["packages"] for r in pkg["slots"]]
        self.assertEqual(len(rows),347)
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

    def test_cli_evidence_partition_reaches_exact_296_of_347_without_release_claim(self):
        pending=prepare_pending(self.baseline,self.production,self.legacy)
        historical,measured,missing,outside=independently_bound_evidence_partition(
            self.inventory[1],LEGACY_RECEIPT_SLOTS,pending)
        self.assertEqual(len(historical),250)
        self.assertEqual(len(measured),46)
        self.assertEqual(len(historical|measured),296)
        self.assertEqual(len(missing),51)  # 2026-12-29 formal inclusion slots carry current SLSA, not legacy/observed evidence
        self.assertEqual((historical|measured)|missing,self.inventory[1])
        self.assertEqual(outside,{f"sslutils|{pg}" for pg in range(15,20)})
        self.assertEqual({slot for slot in measured if slot.startswith("q3c|")},
            {f"q3c|{pg}" for pg in range(15,20)})
        self.assertTrue(all(row["releaseAsset"] is None for package in pending["packages"] for row in package["slots"]))
        self.assertFalse(pending["registryV1Ready"])

    def test_cli_evidence_partition_join_only_is_291_not_347(self):
        pending=copy.deepcopy(prepare_pending(self.baseline,self.production,self.legacy))
        for package in pending["packages"]:
            for row in package["slots"]:
                if row["slot"].startswith("q3c|"):
                    row["productionObservation"].pop("innerPackageObservation")
        historical,measured,missing,_=independently_bound_evidence_partition(
            self.inventory[1],LEGACY_RECEIPT_SLOTS,pending)
        self.assertEqual(len(historical|measured),291)
        self.assertEqual(len(missing),56)
        self.assertTrue({f"q3c|{pg}" for pg in range(15,20)} <= missing)

    def test_cli_evidence_partition_rejects_double_count(self):
        pending=prepare_pending(self.baseline,self.production,self.legacy)
        with self.assertRaises(ValueError):
            independently_bound_evidence_partition(self.inventory[1],
                LEGACY_RECEIPT_SLOTS+["q3c|15"],pending)
        with self.assertRaises(ValueError):
            independently_bound_evidence_partition(self.inventory[1],
                LEGACY_RECEIPT_SLOTS+[LEGACY_RECEIPT_SLOTS[0]],pending)

    def test_source_pins(self):
        pins=strict_json(ROOT/PINS)["registryMaterializationFiles"]
        self.assertEqual(set(pins),{GEN,TEST,PENDING_PATH,PRODUCTION_DATA,LEGACY_DATA,"tools/registry-v1/inspect_actions_package.py"})
        for p,digest in pins.items():
            self.assertEqual(hashlib.sha256((ROOT/p).read_bytes()).hexdigest(),digest)

if __name__=="__main__":
    unittest.main()
