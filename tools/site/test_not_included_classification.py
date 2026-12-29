#!/usr/bin/env python3
"""Tests for the 4-category classification and grouped EN/JA non-included pages."""
from __future__ import annotations

import html
import json
import re
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NOT_INCLUDED_JSON = ROOT / "site/data/not-included.json"
IN_PROGRESS_JSON = ROOT / "site/data/in-progress-candidate.json"
JA_RE = re.compile(r"[\u3040-\u30ff\u4e00-\u9fff]")
EXPECTED_ORDER = ["in-progress", "planned", "ineligible-by-terms", "out-of-scope"]
EXPECTED_COUNTS = {
    "in-progress": 10,
    "planned": 7,
    "ineligible-by-terms": 5,
    "out-of-scope": 9,
}


class TestNotIncludedClassification(unittest.TestCase):
    def test_categories_schema_and_bilingual_copy(self) -> None:
        data = json.loads(NOT_INCLUDED_JSON.read_text(encoding="utf-8"))
        cats = data.get("categories")
        self.assertIsInstance(cats, list)
        cat_ids = [c["id"] for c in cats]
        self.assertEqual(cat_ids, EXPECTED_ORDER)
        for c in cats:
            for field in ("label", "description"):
                self.assertTrue(c[field]["en"].strip())
                self.assertTrue(c[field]["ja"].strip())
                self.assertFalse(JA_RE.search(c[field]["en"]), f"Japanese char in {c['id']}.{field}.en")
                self.assertTrue(JA_RE.search(c[field]["ja"]), f"No Japanese char in {c['id']}.{field}.ja")

    def test_all_31_items_classified_into_4_categories(self) -> None:
        data = json.loads(NOT_INCLUDED_JSON.read_text(encoding="utf-8"))
        items = data["items"]
        self.assertEqual(len(items), 31)
        allowed = set(EXPECTED_ORDER)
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
        self.assertIn("wrappers", in_prog_from_not_inc)
        self.assertNotIn("pgagent", in_prog_from_not_inc)
        out_of_scope_ids = {i["id"] for i in not_inc["items"] if i["category"] == "out-of-scope"}
        self.assertIn("pgagent", out_of_scope_ids)
        for item in not_inc["items"]:
            self.assertTrue(item["officialUrl"].startswith("https://"), f"Bad URL on {item['id']}")

    def test_rendered_not_included_pages_grouped_in_order(self) -> None:
        data = json.loads(NOT_INCLUDED_JSON.read_text(encoding="utf-8"))
        cats_by_id = {c["id"]: c for c in data["categories"]}
        expected_ids = {i["id"] for i in data["items"]}
        per_lang_counts: dict[str, dict[str, int]] = {}
        per_lang_groups: dict[str, dict[str, list[str]]] = {}

        section_re = re.compile(
            r'<section id="cat-([^"]+)" data-noninc-category="([^"]+)">'
            r'<h2>([^<]+)</h2><p>([^<]+)</p>(.*?)</section>',
            re.DOTALL,
        )
        card_re = re.compile(
            r'<details class="pkg" id="non-([^"]+)" data-id="([^"]+)" data-category="([^"]+)">'
        )

        for lang in ("en", "ja"):
            page = (ROOT / f"site/{lang}/not-included.html").read_text(encoding="utf-8")
            self.assertNotIn("\ufffd", page)
            self.assertNotIn("要再確認", page)
            self.assertNotIn("2026-12-29 00:11", page)

            sections = section_re.findall(page)
            self.assertEqual([s[0] for s in sections], EXPECTED_ORDER, f"Heading order mismatch in {lang}")
            self.assertEqual([s[1] for s in sections], EXPECTED_ORDER)

            seen_ids: list[str] = []
            counts: dict[str, int] = {}
            groups: dict[str, list[str]] = {}
            for sec_id, data_cat, h2_text, desc_text, body in sections:
                cat_def = cats_by_id[sec_id]
                cards = card_re.findall(body)
                counts[sec_id] = len(cards)
                groups[sec_id] = [c[0] for c in cards]
                self.assertEqual(
                    html.unescape(h2_text),
                    f"{cat_def['label'][lang]} ({EXPECTED_COUNTS[sec_id]})",
                )
                self.assertEqual(html.unescape(desc_text), cat_def["description"][lang])
                for card_id, data_id, card_cat in cards:
                    self.assertEqual(card_id, data_id)
                    self.assertEqual(card_cat, sec_id)
                    seen_ids.append(card_id)

            self.assertEqual(len(seen_ids), 31, f"Expected 31 total cards in {lang}")
            self.assertEqual(len(set(seen_ids)), 31, f"Duplicate card detected in {lang}")
            self.assertEqual(set(seen_ids), expected_ids)
            self.assertEqual(counts, EXPECTED_COUNTS)
            per_lang_counts[lang] = counts
            per_lang_groups[lang] = groups

        self.assertEqual(per_lang_counts["en"], per_lang_counts["ja"])
        self.assertEqual(per_lang_groups["en"], per_lang_groups["ja"])


if __name__ == "__main__":
    unittest.main()
