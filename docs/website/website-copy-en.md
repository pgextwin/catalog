# pgextwin Website Overview Copy (English)

> Bilingual pair: [日本語 (`website-copy-ja.md`)](website-copy-ja.md) | Docs Hub: `docs-hub-en.md` (`https://pgextwin.github.io/catalog`)

## 1. Hero and Introduction

- **Headline**: pgextwin — Windows PostgreSQL 15–19 Extension Catalog & Verification CLI
- **Lead**: Discover, download, and verify PostgreSQL `15`, `16`, `17`, `18`, and `19` extensions and standalone tools on Windows using the signed `pgextwin.catalog.feed/v1` catalog and non-invasive CLI (`pgextwin list`, `pgextwin download`, `pgextwin verify`, `pgextwin --version`, `pgextwin COMMAND --help`).

## 2. Key Value Points

- **Transparent provenance**: Separates `central` builds, `external` packages, and `standalone` tools, with completion receipts, signed feed proofs, and third-party license notices.
- **Non-invasive staging**: Downloads into a brand-new `--output DIR` without modifying PostgreSQL installations, Windows services, the Windows Registry, external config files, or custom `PGEXTWIN_*` environment variables.
- **Separate non-included list**: 29 reviewed items not included in the catalog are documented separately with factual status and official upstream links.
- **CLI release metadata (candidate SHA-256 pre-applied; replace at official release)**: Release `{{CLI_RELEASE_TAG}}` (`{{CLI_EXE_URL}}`, candidate build SHA-256 `ff25d23ee9c50babd55fe0d0e7708d4ae5368eaf77bb98711e65914764dd0863` from HEAD `9db2ef3` / Run `52164260529` — candidate value only, NOT the official Release SHA-256; replace with official CLI 1.0 release metadata and signed SHA-256 at release time).

## 3. Section Transition Rule

When integrating this overview copy into `site/en/index.html`, preserve the verified `Non-included` (29 items) section directly below the overview block without altering reviewed non-included entries.

## 4. Related Documentation

- **Documentation Hub**: `docs-hub-en.md` (`https://pgextwin.github.io/catalog`)
- **Repository README & Release Notes**: `README.md`, `release-notes-en.md`
- **Contributing, Security & Support**: `CONTRIBUTING.md`, `SECURITY.md` (GitHub Private Vulnerability Reporting; 7-day best-effort initial response), `SUPPORT.md` (GitHub Discussions; no personal email published)
