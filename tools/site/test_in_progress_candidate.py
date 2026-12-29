#!/usr/bin/env python3
"""Tests for the In-Progress extensions list candidate (EN/JA)."""
from __future__ import annotations

import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CANDIDATE_JSON = ROOT / "site/data/in-progress-candidate.json"
NOT_INCLUDED_JSON = ROOT / "site/data/not-included.json"
RENDERER = ROOT / "tools/site/render_in_progress_candidate.py"
FORBIDDEN = ("hold48", "private-prep", "TBD", "TODO", "FIXME")


class TestInProgressCandidate(unittest.TestCase):
    def test_count_and_no_guessed_items_when_source_missing(self) -> None:
        cfg = json.loads(CANDIDATE_JSON.read_text(encoding="utf-8"))
        not_inc_ids = {i["id"] for i in json.loads(NOT_INCLUDED_JSON.read_text(encoding="utf-8"))["items"]}
        self.assertEqual(cfg["expectedCount"], 10)
        self.assertEqual(cfg["actualCount"], len(cfg["inProgressIds"]))

        if cfg["sourceStatus"] == "missing_authoritative_mapping":
            self.assertEqual(cfg["inProgressIds"], [])
            self.assertEqual(cfg["actualCount"], 0)
            for lang in ("en", "ja"):
                html_text = (ROOT / f"docs/website/in-progress-candidate/{lang}/in-progress.html").read_text(encoding="utf-8")
                card_matches = re.findall(r'<details class="pkg"', html_text)
                self.assertEqual(len(card_matches), 0, f"Guessed cards found in {lang} candidate HTML")
                self.assertIn(cfg["missingSource"][lang][:30], html_text)
        elif cfg["sourceStatus"] == "verified":
            self.assertEqual(len(cfg["inProgressIds"]), 10)
            self.assertEqual(len(set(cfg["inProgressIds"])), 10)
            self.assertTrue(set(cfg["inProgressIds"]).issubset(not_inc_ids))
            self.assertIn("wrappers", cfg["inProgressIds"])
            self.assertNotIn("pgagent", cfg["inProgressIds"])
            for lang in ("en", "ja"):
                html_text = (ROOT / f"docs/website/in-progress-candidate/{lang}/in-progress.html").read_text(encoding="utf-8")
                card_ids = re.findall(r'<details class="pkg" id="in-progress-([^"]+)"', html_text)
                self.assertEqual(card_ids, cfg["inProgressIds"])
        else:
            self.fail(f"Unexpected sourceStatus: {cfg['sourceStatus']}")

    def test_renderer_check_passes(self) -> None:
        res = subprocess.run(
            [sys.executable, str(RENDERER), "--check"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_no_forbidden_tokens_or_mojibake(self) -> None:
        paths = [
            CANDIDATE_JSON,
            ROOT / "docs/website/in-progress-candidate/en/in-progress.html",
            ROOT / "docs/website/in-progress-candidate/ja/in-progress.html",
        ]
        for path in paths:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\ufffd", text)
            for tok in FORBIDDEN:
                self.assertNotIn(tok.lower(), text.lower(), f"Forbidden token {tok} in {path}")


if __name__ == "__main__":
    unittest.main()
