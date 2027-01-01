"""Offline workflow routing tests. All gh calls are mocked; no real signing or writes to GitHub."""
import base64
import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pair_delivery as pd
from compile_feed import FEED, canonical

A, B = "a"*40, "b"*40
NOW = datetime(2027, 1, 4, tzinfo=timezone.utc)
DATE = "2027-01-04T03:17:00Z"
OLD = "2026-12-28T03:17:00Z"


def content(kind, raw):
    feed = kind == "feed"
    stem = "catalog-latest" if feed else ("install-grant-v2" if kind == "grant-v2" else "install-grant")
    # Intentionally unverified synthetic proof. Production fetch_verified must
    # separately call gh with the existing signer/ref/digest/runner restrictions.
    statement = {"_type":"https://in-toto.io/Statement/v1", "predicateType":"https://slsa.dev/provenance/v1",
                 "subject":[{"name":stem+".json","digest":{"sha256":hashlib.sha256(raw).hexdigest()}}]}
    bundle = canonical({"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{},
                        "dsseEnvelope":{"signatures":[{}],"payloadType":"application/vnd.in-toto+json",
                                        "payload":base64.b64encode(canonical(statement)).decode()}})
    envelope = (pd.bind_feed if feed else pd.bind_grant)(raw, bundle)
    return {stem+".json":raw, stem+".sigstore.json":bundle,
            ("current-v2.json" if kind == "grant-v2" else "current.json"):envelope}


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.out, self.remote, self.calls = self.root/"output", {}, []
        self.addCleanup(patch.stopall)
        patch.object(pd.subprocess, "run", side_effect=self.gh_download).start()
        patch.object(pd.subprocess, "check_output", side_effect=self.gh_read).start()

    def gh_download(self, cmd, check):
        self.assertTrue(check)
        self.assertEqual(cmd[:3], ["gh","release","download"])
        self.assertEqual(cmd[4:7], ["--repo",pd.REPO,"--dir"])
        for name in cmd[9::2]:
            (Path(cmd[7])/name).write_bytes(self.remote[cmd[3]][1][name])

    def gh_read(self, cmd, **kwargs):
        if cmd[:3] == ["gh","api","--paginate"]:
            return "".join(f"{k}\t{v[0]}\n" for k,v in self.remote.items())
        self.assertEqual(cmd[:3], ["gh","attestation","verify"])
        self.assertIn("--deny-self-hosted-runners", cmd)
        self.assertEqual(cmd[cmd.index("--source-ref")+1], "refs/heads/main")
        self.assertEqual(cmd[cmd.index("--repo")+1], pd.REPO)
        self.calls.append((Path(cmd[3]).name, cmd[cmd.index("--source-digest")+1],
                           cmd[cmd.index("--signer-workflow")+1]))
        return b'[{}]'  # test process boundary only; not a Sigstore assertion

    def feed(self, sha):
        tag = "catalog-feed-"+sha
        raw = canonical({"schemaVersion":FEED,"repository":pd.REPO,
                         "catalogCommit":sha,"releaseTag":tag})
        self.remote[tag] = (DATE, content("feed", raw))
        return raw

    def grant(self, sha, seq, feed, legacy=False, **change):
        tag = "install-grant-"+sha + ("" if legacy else "-r"+str(seq))
        assets = {}
        for ver,n in (("v1",348),("v2",356)):
            data = {"schemaVersion":"pgextwin.install-grant/"+ver,"catalogCommit":sha,
                    "catalogDigest": hashlib.sha256(feed).hexdigest(),"sequence":seq,
                    "notBefore":"2027-01-03T03:17:00Z","notAfter":"2027-01-18T03:17:00Z",
                    "entries":[{}]*n}
            if ver == "v2":
                data.update(change)
            assets.update(content("grant-"+ver, canonical(data)))
        self.remote[tag]=(OLD if legacy else DATE, assets)
        return tag

    def cli(self, *args):
        with patch.object(sys,"argv",["pair_delivery.py",*map(str,args)]),contextlib.redirect_stdout(io.StringIO()) as o:
            pd.main()
        return o.getvalue().strip()

    def delivered(self, sha, grant):
        want = {"feed/v1/current.json":self.remote["catalog-feed-"+sha][1]["current.json"],
                "grant/v1/current.json":self.remote[grant][1]["current.json"],
                "grant/v2/current.json":self.remote[grant][1]["current-v2.json"]}
        self.assertEqual({p.relative_to(self.out).as_posix():p.read_bytes()
                          for p in self.out.rglob("*.json")}, want)
        self.assertEqual({call[1] for call in self.calls},{sha})
        for name,_,workflow in self.calls:
            self.assertEqual(workflow, pd.REPO+"/.github/workflows/"+
                             ("cli-signed-catalog-feed.yml" if name=="catalog-latest.json" else "cli-install-grant.yml"))

    def setUpClock(self):
        timer=patch.object(pd,"datetime",wraps=datetime).start()
        timer.now.return_value=NOW

    def test_same_sha_reuses_exact_feed_and_refreshes_grant(self):
        self.setUpClock()
        raw = self.feed(A)
        self.grant(A,9,raw,legacy=True)
        self.assertEqual(self.cli("feed-mode",A),"mode=reuse")
        compiled=self.root/"compiled"; compiled.write_bytes(raw)
        self.cli("verify-existing-feed",A,compiled)
        self.assertEqual(self.cli("published-grant",A,10),"deploy=false")
        tag=self.grant(A,10,raw)
        self.assertEqual(self.cli("published-grant",A,10),"deploy=true")
        self.assertEqual(json.loads(self.cli("assemble",self.out))["sequence"],10)
        self.delivered(A,tag)

    def test_new_sha_issues_feed_then_serves_new_matching_pair(self):
        self.setUpClock()
        old=self.grant(A,9,self.feed(A))
        self.assertEqual(self.cli("feed-mode",B),"mode=issue")
        raw=self.feed(B)
        # Feed B visible but grant B still in flight: both public endpoints stay A.
        self.assertEqual(json.loads(self.cli("assemble",self.out))["source"],A)
        self.delivered(A,old); self.calls.clear()
        tag=self.grant(B,10,raw)
        self.assertEqual(json.loads(self.cli("assemble",self.out))["source"],B)
        self.delivered(B,tag)

    def test_current_legacy_six_asset_release_is_usable(self):
        self.setUpClock()
        tag = self.grant(A, 9, self.feed(A), legacy=True)
        self.assertEqual(len(self.remote[tag][1]), 6)
        self.assertEqual(json.loads(self.cli("assemble", self.out))["sequence"], 9)
        self.delivered(A, tag)

    def test_postponed_older_generation_cannot_roll_back(self):
        self.setUpClock()
        tag=self.grant(B,11,self.feed(B))
        old=self.grant(A,9,self.feed(A))
        self.remote[old]=("2027-01-05T00:00:00Z",self.remote[old][1])
        self.cli("assemble",self.out); self.delivered(B,tag)

    def test_mixed_stale_or_incomplete_keeps_previous_output(self):
        self.setUpClock()
        raw=self.feed(A); tag=self.grant(A,9,raw)
        self.cli("assemble",self.out)
        for changes in ({"catalogDigest":"d"*64},{"catalogCommit":B},{"sequence":12},
                        {"notAfter":"2027-01-04T00:00:00Z"}):
            with self.subTest(changes):
                self.grant(A,10,raw,**changes)
                with self.assertRaises(ValueError): self.cli("assemble",self.out)
                self.delivered(A,tag)
        self.grant(B,11,raw)
        with self.assertRaisesRegex(ValueError,"no exactly matching"): self.cli("assemble",self.out)
        self.delivered(A,tag)

    def test_swapped_envelope_denied_before_write(self):
        self.setUpClock()
        tag=self.grant(A,1,self.feed(A)); self.remote[tag][1]["current-v2.json"]=b"{}"
        with self.assertRaisesRegex(ValueError,"envelope differs"): self.cli("assemble",self.out)
        self.assertFalse(self.out.exists())

    def test_mismatched_reuse_denied(self):
        self.feed(A)
        f=self.root/"compiled"; f.write_bytes(b"not the published feed")
        with self.assertRaisesRegex(ValueError,"differs from same-SHA compilation"):
            self.cli("verify-existing-feed",A,f)


if __name__ == "__main__":
    unittest.main(verbosity=2)
