import html
import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
DATA_DIR = ROOT / "site" / "data"


class TestCatalogSummariesAndCategoriesV2(unittest.TestCase):
    def setUp(self):
        self.summaries = json.loads((DATA_DIR / "catalog-summaries.json").read_text(encoding="utf-8"))
        self.categories = json.loads((DATA_DIR / "catalog-categories-v2.json").read_text(encoding="utf-8"))
        self.ui_copy = json.loads((DATA_DIR / "catalog-ui-copy.json").read_text(encoding="utf-8"))

    def test_119_summaries_unique_and_normalized(self):
        items = self.summaries["items"]
        self.assertEqual(self.summaries["count"], 119)
        self.assertEqual(len(items), 119)
        ids = [x["id"] for x in items]
        self.assertEqual(len(set(ids)), 119)
        canonical_ids = {c["id"] for c in self.categories["canonical"]}
        for x in items:
            self.assertTrue(x["summary_en"].strip(), f"Empty summary_en for {x['id']}")
            self.assertTrue(x["summary_ja"].strip(), f"Empty summary_ja for {x['id']}")
            self.assertIn(x["category"], canonical_ids, f"Non-canonical category for {x['id']}: {x['category']}")

    def test_20_canonical_categories_and_39_legacy_mappings(self):
        canonical = self.categories["canonical"]
        self.assertEqual(len(canonical), 20)
        canonical_ids = {c["id"] for c in canonical}
        self.assertEqual(len(canonical_ids), 20)
        for c in canonical:
            self.assertRegex(c["id"], r"^[a-z0-9]+(-[a-z0-9]+)*$")
            for field in ("label_en", "label_ja", "description_en", "description_ja"):
                self.assertTrue(c[field].strip(), f"Missing {field} on {c['id']}")

        mapping = self.categories["legacyMapping"]
        self.assertEqual(len(mapping), 39)
        for old_cat, new_cat in mapping.items():
            self.assertIn(new_cat, canonical_ids, f"Invalid target {new_cat} for {old_cat}")

    def test_ui_copy_consistency_with_canonical_categories(self):
        for key in ("heading_en", "heading_ja", "intro_en", "intro_ja"):
            self.assertTrue(self.ui_copy["section"][key].strip())
        for key in (
            "label_en", "label_ja", "all_en", "all_ja",
            "search_placeholder_en", "search_placeholder_ja",
            "empty_en", "empty_ja", "count_en", "count_ja",
        ):
            self.assertTrue(self.ui_copy["filter"][key].strip())
        self.assertIn("{count}", self.ui_copy["filter"]["count_en"])
        self.assertIn("{count}", self.ui_copy["filter"]["count_ja"])
        self.assertEqual(self.ui_copy["categories"], self.categories["canonical"])

    def test_all_70_registry_packages_covered(self):
        reg = json.loads((ROOT / "registry" / "current.json").read_text(encoding="utf-8"))
        reg_ids = {p["name"] for p in reg["packages"]}
        summary_ids = {x["id"] for x in self.summaries["items"]}
        self.assertTrue(reg_ids.issubset(summary_ids), f"Missing registry IDs: {sorted(reg_ids - summary_ids)}")

    def test_generated_html_has_20_canonical_categories_and_70_summaries_en_ja(self):
        reg = json.loads((ROOT / "registry" / "current.json").read_text(encoding="utf-8"))
        reg_ids = sorted(p["name"] for p in reg["packages"])
        sum_map = {x["id"]: x for x in self.summaries["items"]}
        canonical = self.categories["canonical"]
        js_text = (ROOT / "site" / "assets" / "filter.js").read_text(encoding="utf-8")
        self.assertIn("pkg-count", js_text)
        self.assertIn("pkg-empty", js_text)

        for lang in ("en", "ja"):
            page = (ROOT / "site" / lang / "index.html").read_text(encoding="utf-8")
            sel = re.search(r'<select id="pkg-category"[^>]*>(.*?)</select>', page, re.S)
            self.assertIsNotNone(sel, f"Missing #pkg-category in {lang}")
            opt_vals = re.findall(r'<option value="([^"]*)"', sel.group(1))
            non_empty_opts = [v for v in opt_vals if v]
            self.assertEqual(len(non_empty_opts), 20, f"Expected 20 category options in {lang}, got {len(non_empty_opts)}")
            self.assertEqual(non_empty_opts, [c["id"] for c in canonical])
            for c in canonical:
                self.assertIn(html.escape(c[f"label_{lang}"], quote=True), sel.group(1))

            self.assertIn('id="pkg-count"', page)
            self.assertIn('id="pkg-empty"', page)
            rendered_pkgs = 0
            for pkg_id in reg_ids:
                self.assertIn(f'id="pkg-{pkg_id}"', page)
                expected_summary = html.escape(sum_map[pkg_id][f"summary_{lang}"], quote=True)
                self.assertIn(f"<p>{expected_summary}</p>", page, f"Missing {lang} summary for {pkg_id}")
                rendered_pkgs += 1
            self.assertEqual(rendered_pkgs, 70)


if __name__ == "__main__":
    unittest.main()
