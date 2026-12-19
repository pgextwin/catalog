# pgextwin catalog — PostgreSQL Extensions for Windows x64

[日本語](README_ja.md) | English

The [pgextwin website](https://pgextwin.github.io/catalog/en/) is the recommended place to browse **52 unofficial Windows x64 PostgreSQL extension binaries** (PostgreSQL 15–19) and get the [pgextwin Windows CLI](https://pgextwin.github.io/catalog/en/cli.html) to download pgextwin builds alongside external packages (PostGIS/pgRouting bundles, `oracle_fdw`, `pg_trickle`, PgBouncer, psqlODBC, and more) in one tool.

This repository contains the download information used by that website. It is **not** where ZIP files are hosted. Current pgextwin native binary packages and release notes are on the [central build Releases page](https://github.com/pgextwin/build/releases), with extension-qualified tags. Historical native releases remain in the archived extension repositories. External packages retain their own original download sources; use the catalog's version-specific links.

To share a filtered view, copy its address after selecting your filters. The English/Japanese links keep those filters and the selected package; search results may vary by language because descriptions are translated.

## Extension naming convention

pgextwin uses PostgreSQL extension names (`CREATE EXTENSION` / `.control` file names) rather than upstream repository names (for example, `http` for `pgsql-http`, `vector` for `pgvector`, `roaringbitmap` for `pg_roaringbitmap`, and `timeseries` for `pg_timeseries`). When the upstream repository name differs from the extension name, the website and build README show `(upstream: <name>)` alongside the extension name.

## Binary sources and review details

Users will see two provider groups: **external** (upstream/community binaries) and
**pgextwin** (including our reference and native builds). The pgextwin
CLI feed uses signed Catalog metadata. For external originals, the CLI uses
records with version-specific license evidence and pinned file sizes and hashes.
For provenance, the sources consulted, reference build choices, reasons to exclude a source, dependencies
and verification evidence, see [external sources and selection policy](docs/issue-112-external-windows-sources.md).

## Download packages with the Windows CLI

Windows CLI v0.8.2 (Native AOT self-contained binary) lists and downloads extensions, spatial bundles (PostGIS / pgRouting), tools (PgBouncer), and drivers (psqlODBC) from the unified signed Catalog feed v4 without requiring a PostgreSQL installation.

- **Bulk download (recommended)**: Run `pgextwin download-all --pg 18` to download all supported pgextwin extension ZIPs for PostgreSQL 18 at once (use `--pg all` for all supported majors), or `pgextwin download-all --source external --pg 18 --category extensions` to bulk-download external extension ZIPs.
- **Single item / specific version**: Run `pgextwin download oracle_fdw --source external --pg 18` (add `--version 2.9.0` for a specific version) or `pgextwin download postgis --source external --pg 19` for external provider packages, or `pgextwin download vector --source pgextwin --pg 18` for a single pgextwin-built extension.

The CLI checks the SHA-256 and exact size of each original file before saving it.

[CLI guide & package availability](https://pgextwin.github.io/catalog/en/cli.html) ·
[Download guide](docs/issue-112-public-external-original-get.md) ·
[CLI releases](https://github.com/pgextwin/catalog/releases)

<!-- BEGIN:not-included-section -->
## Excluded extensions and packages

Items below are intentionally listed separately from the pgextwin download catalog. Use the official links if you need the upstream distributions directly.

### Not supported by the CLI

Extensions, bundles, and installers that cannot be downloaded with the pgextwin CLI due to unresolved license evidence, restrictive redistribution terms, or project scope.

| Extension / Package | Official URL | Reason |
| --- | --- | --- |
| PGroonga | [PGroonga GitHub Releases](https://github.com/pgroonga/pgroonga/releases) | PGroonga 4.1.1 PGP signatures are verified, but third-party license evidence for bundled MRuby components (such as mruby-file-stat in LEGAL) remains unresolved. |
| pg_lockout | [CYBERTEC Windows Repository](https://repository.cybertec.at/windows/public/) | License evidence for the exact Windows package is still unavailable. |
| pg_prohibit_commands | [CYBERTEC Windows Repository](https://repository.cybertec.at/windows/public/) | License evidence for the exact Windows package is still unavailable. |
| pgAgent 4.2.3-1 | [pgAdmin / pgAgent Documentation](https://www.pgadmin.org/docs/pgadmin4/latest/pgagent.html) | The source uses the PostgreSQL License, but the Windows installer has no package-wide terms and three bundled helper EXEs could not be traced to a licensed source revision. |
| EDB Language Pack 3.13-1 / 4.12-1 | [EDB PostgreSQL Downloads](https://www.enterprisedb.com/downloads/postgres-postgresql-downloads) | Package-wide terms are missing, and the third-party notice omits OpenSSL, SQLite, the MSVC runtime, and libraries bundled with pip. |
| ASP Bluefin 1.7.0-1 | [EDB PostgreSQL Downloads](https://www.enterprisedb.com/downloads/postgres-postgresql-downloads) | The bundled EnterpriseDB Limited Use License 2.10 limits use to internal, non-commercial evaluation and prohibits distribution. |
| PostgreSQL minor-update installers | [PostgreSQL Windows Downloads](https://www.postgresql.org/download/windows/) | PostgreSQL server installers and minor updates are outside pgextwin's extension-focused scope. |
| EDB commercial tools | [EDB Downloads](https://www.enterprisedb.com/downloads) | PEM, Migration Toolkit, and other registration-required commercial tools are outside pgextwin's download scope. |

### Official Windows builds not adopted (provided via pgextwin self-builds)

Extensions that have upstream official Windows binaries, but pgextwin does not adopt those official binaries and instead distributes signed self-built packages.

| Extension / Package | Official URL | Reason |
| --- | --- | --- |
| TimescaleDB | [TimescaleDB GitHub Releases (TSL-bundled)](https://github.com/timescale/timescaledb/releases) | pgextwin provides Apache-2.0-only self-built binaries (-DAPACHE_ONLY=1). Official Windows releases are not adopted because they bundle TSL binaries (timescaledb-tsl-*.dll) under a non-OSI license and omit LICENSE/NOTICE files in the ZIP, among other unresolved provenance/notice issues. If you need TSL features, obtain the TSL-bundled official release from TimescaleDB GitHub Releases. |
| HypoPG | [HypoPG GitHub Releases](https://github.com/HypoPG/hypopg/releases) | Official Windows binaries stop at 1.4.1 (PG 10–16); pgextwin provides newer self-built binaries (PG 15–19) to avoid downgrading. |
| pg_qualstats | [pg_qualstats GitHub Releases](https://github.com/powa-team/pg_qualstats/releases) | Official Windows binaries stop at 2.1.1 (PG 10–16); pgextwin provides newer self-built binaries (PG 15–19) to avoid downgrading. |
| pg_permissions | [CYBERTEC Windows Repository](https://repository.cybertec.at/windows/public/) | CYBERTEC official Windows binaries are older (1.4.1, PG 15–18) than pgextwin's self-built release (PG 15–19); kept on self-built binaries until official builds catch up. |
| pg_squeeze | [CYBERTEC Windows Repository](https://repository.cybertec.at/windows/public/) | CYBERTEC official Windows binaries are older (1.9.1, PG 15–18) than pgextwin's self-built release (PG 15–19); kept on self-built binaries until official builds catch up. |
<!-- END:not-included-section -->

## What you can check

- Whether a package is published for your PostgreSQL major version.
- Direct download links and SHA-256 checksums for published ZIPs.
- Installation requirements, including preload settings and any separately installed executable.
- Availability of SPDX SBOMs (software bills of materials), signed build attestations, and (on selected legacy Releases only) vulnerability reports; current central Releases publish SPDX SBOMs and build/SBOM attestations without Grype vulnerability reports.

A published binary may remain available after the associated PostgreSQL version reaches end of support. Availability does not imply continued upstream support.

## Install safely

Select the ZIP for your PostgreSQL major version, [verify its SHA-256 checksum in PowerShell](https://pgextwin.github.io/catalog/en/guide.html#before-you-start), and follow the extension's own installation instructions. Consult the upstream project for functionality and limitations. The pgextwin project is independent of PostgreSQL, EDB and the upstream extension authors.

[English catalog](https://pgextwin.github.io/catalog/en/) · [Windows CLI (EN)](https://pgextwin.github.io/catalog/en/cli.html) · [日本語カタログ](https://pgextwin.github.io/catalog/ja/) · [Build & Releases](https://github.com/pgextwin/build)
