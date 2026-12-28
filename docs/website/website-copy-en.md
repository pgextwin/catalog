# pgextwin Website Overview Copy (English)

> Bilingual pair: [日本語 (`website-copy-ja.md`)](website-copy-ja.md) | Docs Hub: `site/en/docs/index.md` (`https://pgextwin.github.io/catalog`)

## 1. Hero and Introduction

- **Headline**: pgextwin — Windows PostgreSQL 15–19 Extension Catalog & Verification CLI
- **Lead**: Discover, download, verify, and install eligible PostgreSQL `15`, `16`, `17`, `18`, and `19` extensions and standalone tools on Windows using the signed `pgextwin.catalog.feed/v1` catalog and Windows CLI (`pgextwin list`, `pgextwin download`, `pgextwin verify`, `pgextwin install`, `pgextwin --version`, `pgextwin COMMAND --help`).

## 2. Key Value Points

- **Transparent provenance**: Separates `central` builds, `external` packages, and `standalone` tools, with completion receipts, signed feed proofs, third-party license notices, and `pgextwin/catalog` (repo ID `1512723737`, `refs/heads/main`) signed install grants paired with frozen legacy provenance (`1405931353`, 250 slots), the `production-evidence-46.json` `observed-production` exception (46 slots / 11 extensions), or `pgextwin/build` (`1512723678`, `refs/tags/<releaseTag>`) provenance for future updates.
- **Non-invasive staging & protected install**: `pgextwin download` stages into a brand-new `--output DIR` without modifying PostgreSQL installations, Windows services, the Windows Registry, external config files, or custom `PGEXTWIN_*` environment variables; `pgextwin install` defaults to dry-run and writes only under an explicit `--apply` with `--proof-dir DIR` and `OWNERS.json` tracking.
- **Separate non-included list**: 29 reviewed items not included in the catalog are documented separately with factual status and official upstream links.
- **CLI release metadata**: Release `cli-v1.0.0` (version `1.0.0`, `https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe`, SHA-256 `a86f8fc14f0ca887b039afe87c82d57ea523be8a0730d2d2a002eb36c878fbbe`).

## 3. Section Transition Rule

This copy is integrated into `site/en/index.html` by `tools/site/build_site.py`, generated from `registry/current.json` and `site/data/*.json`. The verified non-included (29 items) list lives on its own page (`site/en/not-included.html`) without altering reviewed entries. Regenerate with `python3 tools/site/build_site.py`; CI fails on regeneration diff.

## 4. Related Documentation

- **Install Guide**: `site/en/docs/install.md` (`https://github.com/pgextwin/catalog/blob/main/site/en/docs/install.md`)
- **Documentation Hub**: `site/en/docs/index.md` (`https://pgextwin.github.io/catalog`)
- **Repository README & Release Notes**: `README.md`, `https://github.com/pgextwin/build/blob/main/docs/releases/release-notes-en.md`
- **Contributing, Security & Support**: `https://github.com/pgextwin/build/blob/main/CONTRIBUTING.md`, `https://github.com/pgextwin/build/blob/main/SECURITY.md` (GitHub Private Vulnerability Reporting; 7-day best-effort initial response), `https://github.com/pgextwin/build/blob/main/SUPPORT.md` (GitHub Discussions; no personal email published)
