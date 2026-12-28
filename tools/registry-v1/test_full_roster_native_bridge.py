"""Test-only bridge: exact #1640 compiled rows and install ZIP bytes for native tests."""
import argparse
import base64
import copy
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from test_full_roster_offline import (FullRosterOffline, REVIEW, COMPILE, digest,
    make_fixture, canonical, compile_feed, materialize_current, strict_json, ROOT, DATA, connector)

SLOTS = (("vector", 15), ("h3", 16))
MARKER = "FIXTURE-ONLY-NOT-A-RELEASE"
def generate():
    baseline = strict_json(ROOT/DATA)
    records = []
    for revision in (1,2,3):
        inventory,_ = make_fixture(baseline)
        payloads = {}
        for package in inventory["packages"]:
            name = package["name"]
            route = package["routes"][0]
            rel = route["release"]
            rel["packagingRevision"] = revision
            for asset in rel["assets"]:
                pg = asset["pgMajor"]
                asset["releaseTag"] = f"{name}/v0.0.0-windows.{revision}"
                asset["downloadUrl"] = f"https://github.com/pgextwin/build/releases/download/{asset['releaseTag']}/{asset['assetName']}"
                if (name, pg) not in SLOTS:
                    continue
                members = {f"share/extension/{name}.control":f"# {MARKER} {pg} {revision}".encode(),
                           f"share/extension/{name}--0.0.0.sql":f"-- {MARKER} {pg} {revision}".encode()}
                zbuf=io.BytesIO()
                with zipfile.ZipFile(zbuf,"w") as z:
                    for k,v in members.items():
                        z.writestr(zipfile.ZipInfo(k),v)
                raw=zbuf.getvalue()
                asset.update(sha256=digest(raw),bytes=len(raw))
                payloads[(name,pg)]=(raw,members)
        registry=materialize_current(baseline,inventory,None,**REVIEW)
        payload=canonical(compile_feed(json.loads(registry), **COMPILE))
        # Exact byte authentication via existing test-only raw key code. Never export a key or envelope.
        fixture=FullRosterOffline()
        envelope,pin=fixture.ephemeral_envelope(payload)
        auth=fixture.verified(envelope,pin)
        assert auth==payload
        parsed=json.loads(auth)
        assert len(parsed["items"])==296
        with tempfile.TemporaryDirectory(prefix="roster-native-FIXTURE-ONLY-") as tmp:
            p=Path(tmp)/"fixture-feed.json";p.write_bytes(auth)
            for row in parsed["items"]:
                key=(row["name"],row["pgMajor"])
                if key not in payloads: continue
                raw,members=payloads[key]
                a=Path(tmp)/row["assetName"];a.write_bytes(raw)
                assert connector.verify_real_feed(p,asset_path=a,extension=key[0],pg_major=key[1])["assetVerification"]["matched"]
                records.append({"revision":revision,"row":row,"zipBase64":base64.b64encode(raw).decode(),
                    "members":{k:digest(v) for k,v in members.items()},"authenticatedFixtureFeedSha256":digest(auth)})
    assert len(records)==6
    return {"marker":MARKER,"records":records}

class BridgeInputTests(unittest.TestCase):
    def test_six_exact_install_inputs_two_pg_majors(self):
        doc=generate()
        self.assertEqual(doc,generate())
        self.assertEqual({(x["row"]["name"],x["row"]["pgMajor"],x["revision"]) for x in doc["records"]},
                         {(n,p,r) for n,p in SLOTS for r in (1,2,3)})
        for record in doc["records"]:
            raw=base64.b64decode(record["zipBase64"],validate=True)
            self.assertEqual(digest(raw),record["row"]["sha256"])
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                self.assertIsNone(z.testzip())
                self.assertEqual({n:digest(z.read(n)) for n in z.namelist()},record["members"])

if __name__=="__main__":
    import sys
    if len(sys.argv)==3 and sys.argv[1]=="--export":
        path=Path(sys.argv[2])
        if path.name!="fixture-native-bridge.json":
            raise ValueError("Only explicit fixture filenames allowed")
        with path.open("xb") as f: f.write(canonical(generate()))
    else:
        unittest.main()
