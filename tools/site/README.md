# Public website generation

Canonical URL: https://pgextwin.github.io/catalog/ (`/en/`, `/ja/`). Do not change it.

`build_site.py` generates the top pages, CLI pages, non-included pages,
documentation HTML, assets, and `sitemap.xml` from `registry/current.json`,
`site/data/not-included.json`, `site/data/official-watch.json`,
`site/data/package-summaries-ja.json` (Japanese summary for every package;
the generator fails if one is missing or contains no Japanese text), and
`site/{en,ja}/docs/*.md`. Never hand-edit generated HTML; change the source
data or the generator, then run `python3 tools/site/build_site.py`.
CI (`validate.yml`) runs `--check` and fails on regeneration diff, so the
site always follows the catalog.

## Release check (required)

HTTP 200 / link / count / tag checks alone are not sufficient. After every
public-surface change and Pages deployment, open `/`, `/en/`, `/ja/`, and the
main sub-pages in a real browser and visually confirm the opening
composition, navigation, and rendering before reporting completion.
