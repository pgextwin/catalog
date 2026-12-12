# pgextwin catalog

[日本語](README_ja.md) | English

The [pgextwin website](https://pgextwin.github.io/catalog/en/) is the recommended place to find published **unofficial Windows x64 PostgreSQL extension binaries**.

This repository contains the download information used by that website. It is **not** where ZIP files are hosted. Current pgextwin native binary packages and release notes are on the [central build Releases page](https://github.com/pgextwin/build/releases), with extension-qualified tags. Historical native releases remain in the archived extension repositories. External packages retain their own original download sources; use the catalog's version-specific links.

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

Windows CLI v0.7.0 lists and downloads extensions, spatial bundles, tools,
and drivers without requiring a PostgreSQL installation. Use
`pgextwin download pgvector --version 0.8.7 --pg 18` to fetch the named
external ZIP, or `pgextwin download-all --pg 18` to fetch the pgextwin ZIPs
for PostgreSQL 18 in bulk.
The CLI checks the SHA-256 and exact size of each original file before saving it.

[Download guide](docs/issue-112-public-external-original-get.md) ·
[CLI releases](https://github.com/pgextwin/catalog/releases)

## What you can check

- Whether a package is published for your PostgreSQL major version.
- Direct download links and SHA-256 checksums for published ZIPs.
- Installation requirements, including preload settings and any separately installed executable.
- Availability of SPDX SBOMs (software bills of materials), vulnerability reports, and signed build attestations, when included with a particular Release.

A published binary may remain available after the associated PostgreSQL version reaches end of support. Availability does not imply continued upstream support.

## Install safely

Select the ZIP for your PostgreSQL major version, verify its checksum, and follow the extension's own installation instructions. Consult the upstream project for functionality and limitations. The pgextwin project is independent of PostgreSQL, EDB and the upstream extension authors.

[English catalog](https://pgextwin.github.io/catalog/en/) · [日本語カタログ](https://pgextwin.github.io/catalog/ja/)
