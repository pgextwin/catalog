"""Resolve a feed once per catalog SHA and serve it with one grant generation."""
import argparse
import hashlib
import json
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from compile_feed import demand
from pack_envelope import encode as bind_feed, parse_bytes
from pack_grant_envelope import encode as bind_grant

REPO = "pgextwin/catalog"
SHA = r"[a-f0-9]{40}"
GRANT = re.compile(rf"install-grant-({SHA})(?:-r([1-9][0-9]*))?")
WORKFLOWS = {"feed": "cli-signed-catalog-feed.yml", "grant-v1": "cli-install-grant.yml",
             "grant-v2": "cli-install-grant.yml"}


def releases():
    # Each API page must succeed: absence must never mean a failed API call.
    out = subprocess.check_output([
        "gh", "api", "--paginate", f"repos/{REPO}/releases?per_page=100", "--jq",
        '.[] | select(.draft == false and .prerelease == false) | [.tag_name,.published_at] | @tsv',
    ], text=True)
    return dict(line.split("\t", 1) for line in out.splitlines())


def feed_mode(tags, source):
    demand(re.fullmatch(SHA, source), "invalid source commit")
    return "reuse" if f"catalog-feed-{source}" in tags else "issue"


def pair(tags):
    # Ignore unrelated releases. A feed alone cannot advance the public pair.
    choices = []
    for tag, published in tags.items():
        m = GRANT.fullmatch(tag)
        if m:
            choices.append((int(m[2] or 0), published, tag, m[1]))
    demand(choices, "no public install grant")
    # rN is github.run_number of the original grant signer, across all SHAs.
    # Legacy releases have no rN and retain their original publication order.
    seq, _, grant, source = max(choices)
    feed = "catalog-feed-" + source
    demand(feed in tags, "selected grant has no exactly matching public feed")
    return source, feed, grant, seq


def fetch_verified(tag, source, kind, temp):
    folder = temp / kind
    folder.mkdir()
    feed = kind == "feed"
    suffix = "-v2" if kind == "grant-v2" else ""
    stem = "catalog-latest" if feed else "install-grant" + suffix
    subj = folder / (stem + ".json")
    bundle = folder / (stem + ".sigstore.json")
    env = folder / ("current" + suffix + ".json")
    subprocess.run(["gh", "release", "download", tag, "--repo", REPO, "--dir", str(folder),
                    "--pattern", subj.name, "--pattern", bundle.name, "--pattern", env.name], check=True)
    verified = subprocess.check_output(["gh", "attestation", "verify", str(subj), "--repo", REPO,
        "--bundle", str(bundle), "--signer-workflow", f"{REPO}/.github/workflows/{WORKFLOWS[kind]}",
        "--source-ref", "refs/heads/main", "--source-digest", source,
        "--deny-self-hosted-runners", "--format", "json"])
    demand(isinstance(result := json.loads(verified), list) and len(result) >= 1, "attestation not verified")
    raw = subj.read_bytes()
    envelope = (bind_feed if feed else bind_grant)(raw, bundle.read_bytes())
    demand(envelope == env.read_bytes(), "released envelope differs from verified subject and bundle")
    return raw, envelope


def assemble(tags, fetch, output, now):
    source, feed_tag, grant_tag, sequence = pair(tags)
    feed, feed_envelope = fetch(feed_tag, source, "feed")
    demand(parse_bytes(feed)["catalogCommit"] == source, "feed/tag commit mismatch")
    digest = hashlib.sha256(feed).hexdigest()
    documents = {"feed/v1/current.json": feed_envelope}
    common = None
    for version in ("v1", "v2"):
        raw, envelope = fetch(grant_tag, source, "grant-" + version)
        grant = parse_bytes(raw)
        demand(grant["schemaVersion"] == "pgextwin.install-grant/" + version and
               grant["catalogCommit"] == source and grant["catalogDigest"] == digest,
               "grant and exact feed differ")
        start, end = (datetime.strptime(grant[k], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                      for k in ("notBefore", "notAfter"))
        demand(start <= now < end and 0 < (end-start).total_seconds() <= 30*86400, "invalid grant window")
        values = (grant["sequence"], start, end)
        demand(grant["sequence"] > 0 and (sequence == 0 or grant["sequence"] == sequence)
               and (common is None or common == values), "grant generation mismatch")
        common = values
        documents["grant/" + version + "/current.json"] = envelope
    # All checks precede writing; deployment uses one tar/artifact after this returns.
    for path, data in documents.items():
        dest = output / path
        dest.parent.mkdir(exist_ok=True, parents=True)
        dest.write_bytes(data)
    return {"source": source, "feedTag": feed_tag, "grantTag": grant_tag, "sequence": common[0]}


def main():
    p = argparse.ArgumentParser()
    cmd = p.add_subparsers(dest="action", required=True)
    cmd.add_parser("feed-mode").add_argument("source")
    ready = cmd.add_parser("published-grant")
    ready.add_argument("source")
    ready.add_argument("sequence", type=int)
    v = cmd.add_parser("verify-existing-feed")
    v.add_argument("source")
    v.add_argument("compiled", type=Path)
    cmd.add_parser("assemble").add_argument("output", type=Path)
    a = p.parse_args()
    if a.action == "feed-mode":
        print("mode=" + feed_mode(releases(), a.source))
    elif a.action == "published-grant":
        demand(re.fullmatch(SHA, a.source) and a.sequence > 0, "invalid grant run")
        published = f"install-grant-{a.source}-r{a.sequence}" in releases()
        print("deploy=" + str(published).lower())
    else:
        from tempfile import TemporaryDirectory
        with TemporaryDirectory(dir=os.getenv("RUNNER_TEMP")) as d:
            def fetch(tag, source, kind):
                return fetch_verified(tag, source, kind, Path(d))
            if a.action == "assemble":
                print(json.dumps(assemble(releases(), fetch, a.output, datetime.now(timezone.utc)), sort_keys=True))
            else:
                raw, _ = fetch("catalog-feed-" + a.source, a.source, "feed")
                demand(raw == a.compiled.read_bytes(), "reused feed differs from same-SHA compilation")


if __name__ == "__main__":
    main()
