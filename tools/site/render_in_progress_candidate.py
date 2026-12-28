#!/usr/bin/env python3
"""Render EN/JA candidate pages for the In-Progress extensions list.

Reads:
  site/data/in-progress-candidate.json
  site/data/not-included.json

Writes (candidate only; does not modify live site/ pages):
  docs/website/in-progress-candidate/en/in-progress.html
  docs/website/in-progress-candidate/ja/in-progress.html
"""
from __future__ import annotations

import argparse
import html
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CANDIDATE_JSON = ROOT / "site/data/in-progress-candidate.json"
NOT_INCLUDED_JSON = ROOT / "site/data/not-included.json"


def esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def render_pages() -> dict[str, str]:
    cfg = json.loads(CANDIDATE_JSON.read_text(encoding="utf-8"))
    not_inc_items = json.loads(NOT_INCLUDED_JSON.read_text(encoding="utf-8"))["items"]
    by_id = {item["id"]: item for item in not_inc_items}

    status = cfg["sourceStatus"]
    ids = cfg["inProgressIds"]

    if status == "missing_authoritative_mapping":
        if ids:
            raise ValueError("inProgressIds must be empty when sourceStatus is missing_authoritative_mapping")
        selected: list[dict] = []
    elif status == "verified":
        if len(ids) != cfg["expectedCount"] or len(set(ids)) != len(ids):
            raise ValueError(f"Expected {cfg['expectedCount']} unique IDs, got {len(ids)}")
        unknown = [i for i in ids if i not in by_id]
        if unknown:
            raise ValueError(f"Unknown IDs not in site/data/not-included.json: {unknown}")
        selected = [by_id[i] for i in ids]
    else:
        raise ValueError(f"Unsupported sourceStatus: {status}")

    out: dict[str, str] = {}
    for lang in ("en", "ja"):
        copy = cfg["pageCopy"][lang]
        other = "ja" if lang == "en" else "en"
        if status == "missing_authoritative_mapping":
            checked_li = "".join(f"<li><code>{esc(loc)}</code></li>" for loc in cfg["checkedLocations"])
            content = (
                f'<div class="card">'
                f'<h2>{esc(copy["missingHeading"])}</h2>'
                f'<p>{esc(cfg["missingSource"][lang])}</p>'
                f'<p>{esc(copy["missingHowToApply"])}</p>'
                f'<ul>{checked_li}</ul>'
                f'</div>'
            )
            count_suffix = f"0 / {cfg['expectedCount']}"
        else:
            cards = "".join(
                f'<details class="pkg" id="in-progress-{esc(item["id"])}" data-id="{esc(item["id"])}">\n'
                f'<summary>{esc(item["displayName"][lang])} '
                f'<span class="meta">{esc(item["id"])} · {esc(copy["last"])}: {esc(item["lastReviewedOn"])}</span></summary>\n'
                f'<p>{esc(item["reason"][lang])}</p>'
                f'<p><a href="{esc(item["officialUrl"])}">{esc(copy["official"])}</a></p></details>'
                for item in selected
            )
            content = cards
            count_suffix = str(len(selected))

        page = f"""<!doctype html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(copy["title"])}</title>
<meta name="description" content="{esc(copy["intro"])}">
<link rel="stylesheet" href="../../../../site/assets/styles.css">
</head>
<body>
<header><div class="shell"><div class="topbar">
<a class="brand" href="../../../../site/{lang}/">pgextwin</a>
<nav><a href="../../../../site/{lang}/">{esc(copy["home"])}</a><a href="../../../../site/{lang}/cli.html">{esc(copy["cli"])}</a><a href="../../../../site/{lang}/docs/index.html">{esc(copy["docs"])}</a><a href="../../../../site/{lang}/not-included.html">{esc(copy["noninc"])}</a></nav>
<span class="spacer"></span><nav><a href="../{other}/in-progress.html">{esc(copy["other"])}</a></nav>
</div></div></header>
<main><div class="shell">
<section><h1>{esc(copy["heading"])} ({esc(count_suffix)})</h1><p>{esc(copy["intro"])}</p>
{content}
</section>
</div></main>
<footer><div class="shell"><p>{esc(copy["footer"])}</p></div></footer>
</body>
</html>
"""
        out[f"docs/website/in-progress-candidate/{lang}/in-progress.html"] = page
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    out = render_pages()
    bad: list[str] = []
    for rel, content in sorted(out.items()):
        path = ROOT / rel
        if args.check:
            if not path.is_file() or path.read_text(encoding="utf-8") != content:
                bad.append(rel)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
    if bad:
        print("in-progress candidate diff:", *bad, sep="\n  ")
        return 1
    print(f"in_progress_candidate={'check PASS' if args.check else 'generated'} files={len(out)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
