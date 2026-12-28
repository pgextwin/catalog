import copy, json, pathlib, unittest
import jsonschema
from test_contract import fixture, seal, compile_sample
from compile_feed import InvalidRegistry

class Candidate(unittest.TestCase):
    def test_legacy_unchanged(self):
        rows=compile_sample(fixture())["items"]
        self.assertTrue(all("parity" not in x for x in rows))
    def test_explicit_and_bound(self):
        r=fixture(); route=r["packages"][0]["routes"][1]; a=route["release"]["assets"][0]
        a.update(parity="noted",sourcePatch="runtime_patch",parityReasons=["os_behavior"])
        with self.assertRaises(InvalidRegistry): compile_sample(r)
        seal(route,r["providers"][1],r["packages"][0]["name"])
        feed=compile_sample(r); row=next(x for x in feed["items"] if x["pgMajor"]==15)
        self.assertEqual((row["parity"],row["sourcePatch"],row["parityReasons"]),("noted","runtime_patch",["os_behavior"]))
        self.assertEqual(sum("parity" in x for x in feed["items"]),1)
        schemas=pathlib.Path(__file__).resolve().parent/"schema"
        for obj,name in [(r,"registry-v1"),(feed,"feed-v1")]: jsonschema.validate(obj,json.loads((schemas/(name+".schema.json")).read_text()))
    def test_partial_unknown_duplicate_rejected(self):
        for axes in [dict(parity="noted"),dict(parity="pending",sourcePatch="none",parityReasons=[]),dict(parity="noted",sourcePatch="none",parityReasons=["os_behavior","os_behavior"]),dict(parity="upstream",sourcePatch="none",parityReasons=["os_behavior"])]:
            r=fixture(); route=r["packages"][0]["routes"][1]; route["release"]["assets"][0].update(axes)
            seal(route,r["providers"][1],r["packages"][0]["name"])
            with self.subTest(axes=axes),self.assertRaises(InvalidRegistry): compile_sample(r)
