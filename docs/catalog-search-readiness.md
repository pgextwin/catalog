# Catalog search readiness

This describes what the generated public site exposes to readers and crawlers.
It does not show whether a search engine chose to index a URL, its snippets, or
its position in search results.

| Area | Decision |
| --- | --- |
| Crawler discovery | Preserve the already deployed host-level `/robots.txt` sitemap reference. GitHub Pages' project copy at `/catalog/robots.txt` is not a substitute for the host's root file. |
| Language launcher | Keep the launcher out of search listings; its static English and Japanese links still provide a route without JavaScript. |
| Canonical URLs | The localized base URL remains canonical. Search and filter query strings are shareable UI state, not a new set of sitemap entries. Do not block the duplicates via robots to try to set canonical URLs. |
| Language alternates | Each English/Japanese pair remains reciprocal in HTML and the sitemap, with English as `x-default`. |
| Sitemap dates | List every localized document once. Omit `lastmod`: an extension release date, a verification date or the generation date is not evidence of when that HTML document was last substantially updated. |
| Static discovery | Catalog, CLI, guide, package details, major and topic hubs are reached through ordinary links, without the filter data or JavaScript. |
| Search snippets | Individual extension descriptions open with what the extension does and retain verified Windows x64, PostgreSQL major and SHA-256 context. Titles remain distinct and localized. A search engine can show different text. |
| Structured package data | Published binary addresses are `downloadUrl`; the GitHub Release page is `releaseNotes`. Per-major builds retain their own PostgreSQL requirement, upstream version and ZIP instead of presenting a single version for the bundle. Do not pass plain license labels as license-document URLs, or describe the translated page as the binary's supported interface language. Readable license and upstream links remain on the page. |
| Shared site metadata | A single bilingual website entity is consistent across the home pages; page descriptions and languages stay on the localized page nodes. Do not add unobserved ratings or claim rich-result eligibility from valid markup. |
| Regression checks | Run the existing projection check on all generated pages, including static reachability, canonical/alternate parity, title/description uniqueness, and download URLs matched to the ledger and visible links. |

## Reproduce

```sh
python3 scripts/build_pages.py --inputs site/inputs.json --output /tmp/pgextwin-pages
node site/tests/projection-parity.mjs --inputs site/inputs.json --site /tmp/pgextwin-pages --output /tmp/pgextwin-parity.json
```

After deployment, GET the [host robots file](https://pgextwin.github.io/robots.txt),
[catalog sitemap](https://pgextwin.github.io/catalog/sitemap.xml), and the
[English](https://pgextwin.github.io/catalog/en/extensions/vector/) and
[Japanese](https://pgextwin.github.io/catalog/ja/extensions/vector/) samples.
The root robots file must point to the project's sitemap; verify this separately
when changing hosts. Confirm the production canonical and alternate targets
and the actual page content, not just workflow success.

References: Google Search Central's guidance on [sitemaps and modification
dates](https://developers.google.com/search/docs/crawling-indexing/sitemaps/build-sitemap),
[canonical URLs](https://developers.google.com/search/docs/crawling-indexing/consolidate-duplicate-urls),
[language alternates](https://developers.google.com/search/docs/specialty/international/localized-versions),
and [snippets](https://developers.google.com/search/docs/appearance/snippet).
Schema.org defines [downloadUrl](https://schema.org/downloadUrl),
[releaseNotes](https://schema.org/releaseNotes), and [license](https://schema.org/license).
