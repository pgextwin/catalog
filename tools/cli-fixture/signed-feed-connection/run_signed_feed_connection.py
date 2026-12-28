#!/usr/bin/env python3
"""Run the pinned TEST ONLY signature fixture and emit a bounded receipt marker."""
import hashlib
import importlib.metadata
import io
import json
from pathlib import Path
import sys
import unittest


def main():
    root = Path(__file__).resolve().parent
    pins = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    dependencies = Path(sys.argv[2]).resolve()
    expected = pins["signedFeedConnectionFixtureFiles"]
    prefix = "tools/cli-fixture/signed-feed-connection/"
    actual = {prefix + p.name: hashlib.sha256(p.read_bytes()).hexdigest()
              for p in root.iterdir() if p.is_file()}
    if actual != expected:
        raise ValueError("fixture source pins disagree")
    versions = pins["signedFeedConnectionCI"]["dependencies"]
    installed = {d.metadata["Name"].lower(): d.version
                 for d in importlib.metadata.distributions(path=[str(dependencies)])}
    if any(installed.get(name) != version for name, version in versions.items()):
        raise ValueError("fixture dependency pins disagree")
    sys.path[:0] = [str(dependencies), str(root)]
    import test_signed_feed_connection
    suite = unittest.defaultTestLoader.loadTestsFromModule(test_signed_feed_connection)
    result = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)
    if not result.wasSuccessful() or result.testsRun != 5 or result.skipped:
        raise RuntimeError("signed feed connection fixture failed")
    print("PGEXTWIN_SIGNED_FEED_CONNECTION_PASS:5")


if __name__ == "__main__":
    main()
