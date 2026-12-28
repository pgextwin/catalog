#!/usr/bin/env python3
"""Tests for the 4-category classification of the 30 non-included items."""
from __future__ import annotations

import json
import re
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NOT_INCLUDED_JSON = ROOT / "site/data/not-included.json"
IN_PROGRESS_JSON = ROOT / "site/data/in-progress-candidate.json"
JA_RE = re.compile(r"[\u3040-\u30ff\u4e00-\u9fff]")
EXPECTED_COUNTS = {
    "in-progress": 10,
    "planned": 7,
    "ineligible-by-terms": 5,
    "out-of-scope": 8,
}


class TestNotIncludedClassification(unittest.TestCase):
    def test_categories_schema_and_bilingual_copy(self) -> None:
        data = json.loads(NOT_INCLUDED_JSON.read_text(encoding="utf-8"))
        cats = data.get("categories")
        self.assertIsInstance(cats, list)
        cat_ids = [c["id"] for c in cats]
        self.assertEqual(cat_ids, list(EXPECTED_COUNTS.keys()))
        for c in cats:
            for field in ("label", "description"):
                self.assertTrue(c[field]["en"].strip())
                self.assertTrue(c[field]["ja"].strip())
                self.assertFalse(JA_RE.search(c[field]["en"]), f"Japanese char in {c['id']}.{field}.en")
                self.assertTrue(JA_RE.search(c[field]["ja"]), f"No Japanese char in {c['id']}.{field}.ja")

    def test_all_30_items_classified_into_4_categories(self) -> None:
        data = json.loads(NOT_INCLUDED_JSON.read_text(encoding="utf-8"))
        items = data["items"]
        self.assertEqual(len(items), 30)
        allowed = set(EXPECTED_COUNTS.keys())
        counts = Counter()
        for item in items:
            cat = item.get("category")
            self.assertIn(cat, allowed, f"Invalid or missing category on {item['id']}: {cat}")
            counts[cat] += 1
        self.assertEqual(dict(counts), EXPECTED_COUNTS)

    def test_in_progress_candidate_matches_not_included_category(self) -> None:
        not_inc = json.loads(NOT_INCLUDED_JSON.read_text(encoding="utf-8"))
        cand = json.loads(IN_PROGRESS_JSON.read_text(encoding="utf-8"))
        in_prog_from_not_inc = {i["id"] for i in not_inc["items"] if i["category"] == "in-progress"}
        self.assertEqual(cand["sourceStatus"], "verified")
        self.assertEqual(set(cand["inProgressIds"]), in_prog_from_not_inc)
        self.assertEqual(len(cand["inProgressIds"]), 10)


if __name__ == "__main__":
    unittest.main()
