#!/usr/bin/env python3
"""Sync and drift-check the separate 'not-included' section in README.md and README_ja.md.

Single source of truth: site/data/not-included.json.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

if __package__:
    from . import build_pages  # noqa: E402
else:
    import build_pages  # noqa: E402

BEGIN_MARKER = "<!-- BEGIN:not-included-section -->"
END_MARKER = "<!-- END:not-included-section -->"

TABLE_HEADERS = {
    "en": ("Extension / Package", "Official URL", "Reason"),
    "ja": ("対象", "公式 URL", "判断理由"),
}


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def validate_against_catalog(repo_root: Path, cfg: dict) -> list[str]:
    """Cross-check site/data/not-included.json against catalog ledgers and watch baseline."""
    errors: list[str] = []
    build_pages.validate_not_included_config(cfg)

    index_data = json.loads((repo_root / "index.json").read_text(encoding="utf-8"))
    distributed = set(index_data["extensions"])
    direct_records = json.loads((repo_root / "external" / "direct-get.json").read_text(encoding="utf-8"))["records"]
    standalone_records = json.loads((repo_root / "external" / "standalone-get.json").read_text(encoding="utf-8"))["records"]
    direct_exts = {r["extension"] for r in direct_records}
    standalone_items = {r["item"] for r in standalone_records}
    cli_downloadable = distributed | direct_exts | standalone_items

    baseline = json.loads(
        (repo_root / "external" / "official-windows-watch-baseline.json").read_text(encoding="utf-8")
    )["knownOfficial"]
    expected_self_built_not_adopted = set(baseline.keys()) - direct_exts

    tiers_by_id = {t["id"]: t for t in cfg["tiers"]}

    cli_unsupported_ids = {item["id"] for item in tiers_by_id["cli-unsupported"]["items"]}
    overlap_cli = sorted(cli_unsupported_ids & cli_downloadable)
    if overlap_cli:
        errors.append(f"cli-unsupported contains CLI-downloadable item(s): {overlap_cli}")

    official_not_adopted_ids = {item["id"] for item in tiers_by_id["official-not-adopted-self-built"]["items"]}
    not_in_dist = sorted(official_not_adopted_ids - distributed)
    if not_in_dist:
        errors.append(f"official-not-adopted-self-built contains non-distributed item(s): {not_in_dist}")
    already_adopted = sorted(official_not_adopted_ids & direct_exts)
    if already_adopted:
        errors.append(f"official-not-adopted-self-built contains already-adopted direct-get item(s): {already_adopted}")
    if official_not_adopted_ids != expected_self_built_not_adopted:
        missing = sorted(expected_self_built_not_adopted - official_not_adopted_ids)
        extra = sorted(official_not_adopted_ids - expected_self_built_not_adopted)
        errors.append(
            "official-not-adopted-self-built differs from official-windows-watch-baseline minus direct-get "
            f"(missing={missing}, extra={extra})"
        )

    return errors


def render_readme_section(cfg: dict, lang: str) -> str:
    """Render the Markdown block for README.md (en) or README_ja.md (ja)."""
    col_item, col_url, col_reason = TABLE_HEADERS[lang]
    lines: list[str] = [
        BEGIN_MARKER,
        f'## {cfg["sectionHeading"][lang]}',
        "",
        cfg["sectionIntro"][lang],
    ]
    for tier in cfg["tiers"]:
        lines.extend([
            "",
            f'### {tier["heading"][lang]}',
            "",
            tier["intro"][lang],
            "",
            f"| {col_item} | {col_url} | {col_reason} |",
            "| --- | --- | --- |",
        ])
        for item in tier["items"]:
            name = _md_escape(item["displayName"][lang])
            label = _md_escape(item["officialLabel"][lang])
            url = item["officialUrl"]
            reason = _md_escape(item["reason"][lang])
            lines.append(f"| {name} | [{label}]({url}) | {reason} |")
    lines.append(END_MARKER)
    return "\n".join(lines)


def replace_marked_section(readme_text: str, rendered_block: str) -> str:
    start = readme_text.find(BEGIN_MARKER)
    end = readme_text.find(END_MARKER)
    if start < 0 or end < 0 or end < start:
        raise ValueError(f"Missing or malformed markers ({BEGIN_MARKER} ... {END_MARKER})")
    end_after = end + len(END_MARKER)
    return readme_text[:start] + rendered_block + readme_text[end_after:]


def check_readme_sync(repo_root: Path, cfg: dict) -> list[str]:
    errors = validate_against_catalog(repo_root, cfg)
    for lang, filename in (("en", "README.md"), ("ja", "README_ja.md")):
        readme_path = repo_root / filename
        if not readme_path.is_file():
            errors.append(f"Missing {filename}")
            continue
        current = readme_path.read_text(encoding="utf-8")
        expected_block = render_readme_section(cfg, lang)
        try:
            expected_full = replace_marked_section(current, expected_block)
        except ValueError as exc:
            errors.append(f"{filename}: {exc}")
            continue
        if current != expected_full:
            errors.append(
                f"{filename} is out of sync with site/data/not-included.json "
                "(run: python3 scripts/sync_not_included_readme.py --write)"
            )
    return errors


def write_readme_sync(repo_root: Path, cfg: dict) -> None:
    errors = validate_against_catalog(repo_root, cfg)
    if errors:
        raise ValueError("; ".join(errors))
    for lang, filename in (("en", "README.md"), ("ja", "README_ja.md")):
        readme_path = repo_root / filename
        current = readme_path.read_text(encoding="utf-8")
        updated = replace_marked_section(current, render_readme_section(cfg, lang))
        readme_path.write_text(updated, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync or check README not-included sections from site/data/not-included.json.")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true", help="Verify README.md and README_ja.md match site/data/not-included.json")
    group.add_argument("--write", action="store_true", help="Update README.md and README_ja.md from site/data/not-included.json")
    args = parser.parse_args()

    repo_root = args.repo_root.resolve()
    cfg = json.loads((repo_root / "site" / "data" / "not-included.json").read_text(encoding="utf-8"))

    if args.write:
        write_readme_sync(repo_root, cfg)
        print("OK: README.md and README_ja.md synced from site/data/not-included.json")
        return 0

    errors = check_readme_sync(repo_root, cfg)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print("OK: README.md and README_ja.md are in sync with site/data/not-included.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
