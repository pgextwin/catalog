# pgextwin Documentation Hub

- Language: English | [日本語](../../ja/docs/index.md)
- Documentation Site: `https://pgextwin.github.io/catalog` | CLI Release: `cli-v1.0.0` | Last Reviewed: `2026-12-28`

## 1. Welcome to pgextwin Documentation

`pgextwin` (`1.0.0`) is a Windows CLI for listing, downloading, verifying, and optionally installing PostgreSQL extension packages from the signed `pgextwin.catalog.feed/v1` catalog. `list`, `download`, `verify`, and default `install` (dry-run) are non-invasive; opt-in `pgextwin install --apply` verifies `pgextwin/catalog` (repo ID `1512723737`, `refs/heads/main`) signed `INSTALL-AUTHORIZATION` proofs paired with frozen legacy provenance (`1405931353` / `central-extension-attested.yml` / `refs/heads/main`, 250 slots), the pinned `production-evidence-46.json` `observed-production` exception (46 slots / 11 extensions), or `pgextwin/build` (`1512723678`, `refs/tags/<releaseTag>`) provenance for future updates from `--proof-dir DIR` before applying verified central ZIP files into a stopped Windows NTFS PostgreSQL target without modifying Windows services, the Windows Registry, databases, external configuration files, or custom `PGEXTWIN_*` environment variables.

This Documentation Hub is the canonical entry point and master table of contents for all **34 required public documentation themes** (English and Japanese, 68 documents total), published together on the unified single-shot cutover date (`2026-12-28`).

## 2. Quick Command Orientation (CLI 1.0)

```powershell
pgextwin --version
pgextwin list --origin central --pg 17 --arch x64
pgextwin download vector --origin central --pg 17 --arch x64 --output C:\pgextwin-staging\pg17_x64_run01
pgextwin verify C:\pgextwin-staging\pg17_x64_run01
pgextwin download --help
```

Supported origins: `central`, `external`, `standalone`, `all`. Supported categories: `extensions`, `spatial`, `tools`, `drivers`. Supported PostgreSQL majors: `15`–`19` (or `all`; `standalone` tools appear only when no numeric `--pg MAJOR` is selected). Supported architectures: `x64`, `x86` (`--all` requires explicit `--origin` and `--arch`). For complete command syntax, see [CLI 1.0 Full Reference](cli-reference.md); for compact day-to-day commands, see [CLI Quick Reference](cli-quick-reference.md).

## 3. Start Here & Core Setup (Themes 1–10)

| # | Theme | Location / Document |
| --- | --- | --- |
| 1 | Documentation Hub (This Page) | [Documentation Hub](index.md) |
| 2 | Website Overview | [Website Home](../index.html) (`docs/website/website-copy-en.md`) |
| 3 | Getting Started | [Getting Started](getting-started.md) |
| 4 | Quickstart | [Quickstart Guide](quickstart.md) |
| 5 | Install Guide | [Install Guide](install.md) |
| 6 | Download Guide | [Download Guide](download.md) |
| 7 | Offline Verification Guide | [Verify Guide](verify.md) |
| 8 | Upgrade & Uninstall Guide | [Upgrade & Uninstall Guide](upgrade-uninstall.md) |
| 9 | Frequently Asked Questions (FAQ) | [FAQ](faq.md) |
| 10 | Troubleshooting | [Troubleshooting](troubleshooting.md) |

## 4. Concepts, Reference & Practical Guides (Themes 11–20)

| # | Theme | Location / Document |
| --- | --- | --- |
| 11 | CLI Quick Reference | [CLI Quick Reference](cli-quick-reference.md) |
| 12 | CLI 1.0 Full Reference | [CLI 1.0 Full Reference](cli-reference.md) |
| 13 | Catalog Feed Reference (`pgextwin.catalog.feed/v1`) | [Reference: Catalog & Signed Feed](reference-catalog-feed.md) |
| 14 | JSON Output & Automation Reference | [API Reference: JSON Output & Automation](api-json-automation.md) |
| 15 | Core Concepts | [Core Concepts](concepts.md) |
| 16 | Architecture Overview | [Architecture Overview](architecture-overview.md) |
| 17 | Glossary | [Glossary](glossary.md) |
| 18 | Use Cases | [Use Cases](use-cases.md) |
| 19 | CLI Examples | [CLI Examples](examples.md) |
| 20 | Operational Recipes | [Operational Recipes](recipes.md) |

## 5. Releases, Lifecycle & Repository Standards (Themes 21–31)

| # | Theme | Location / Document |
| --- | --- | --- |
| 21 | Repository README | [README](../../../README.md) |
| 22 | Release Notes | Release Notes (`docs/releases/release-notes-en.md` in build repository) |
| 23 | Changelog | [CHANGELOG](../../../CHANGELOG.md) |
| 24 | Versioning Policy | [Versioning Policy](../../../docs/VERSIONING.md) |
| 25 | Deprecation Policy | [Deprecation Policy](../../../docs/DEPRECATION.md) |
| 26 | Contributing Guide | Contributing Guide (`CONTRIBUTING.md` in build repository) |
| 27 | Security Policy | Security Policy (`SECURITY.md` in build repository) |
| 28 | Support Policy | Support Policy (`SUPPORT.md` in build repository) |
| 29 | Code of Conduct | [Code of Conduct](../../../CODE_OF_CONDUCT.md) |
| 30 | Issue Templates (Bug Report / Feature Request) | `.github/ISSUE_TEMPLATE/bug_report_en.md`, `.github/ISSUE_TEMPLATE/feature_request_en.md` |
| 31 | Pull Request Template | `.github/PULL_REQUEST_TEMPLATE.md` |

## 6. Legal, Privacy, Accessibility & Operational Policies (Themes 32–34)

| # | Theme | Location / Document |
| --- | --- | --- |
| 32 | Privacy Notice | [Privacy Policy](privacy.md) |
| 33 | Terms of Use | [Terms of Use](terms.md) |
| 34 | Accessibility Statement | [Accessibility Statement](accessibility.md) |

- **Bilingual Edition**: Switch to [日本語ドキュメントハブ (JA)](../../ja/docs/index.md) for the Japanese Documentation Hub covering the same 34 required themes.
- **Additional Operational Guides**: Specialized operational guides (covering migration, CI/CD, air-gapped transfers, Windows permissions, and audit workflows) are published under `https://pgextwin.github.io/catalog` separately from the 34 core themes.
- **Policy & Channel Summary**: Deprecation announcements provide 90-day advance notice (with exceptions for urgent security issues). No personal email address is published: community questions go to GitHub Discussions, and security vulnerabilities are reported via GitHub Private Vulnerability Reporting (initial response within 7 days, best-effort). Website analytics use Google Analytics 4 (GA4) as documented in the [Privacy Policy](privacy.md).
- **Offline Help**: Run `pgextwin COMMAND --help` at any time on Windows to confirm supported flags locally.
