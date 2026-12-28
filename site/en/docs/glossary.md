# Glossary — pgextwin

- Language: English | [日本語](../../ja/docs/glossary.md)
- Documentation Site: `https://pgextwin.github.io/catalog`

Definitions of core terms used across the `pgextwin` documentation, `pgextwin.catalog.feed/v1`, and CLI 1.0 (`1.0.0`).

## 1. Core Terms

- **Catalog**: The structured package index (`pgextwin.catalog.feed/v1`) queried by `pgextwin list` and `pgextwin download`.
- **Category (`--category`)**: Functional grouping of packages in the catalog: `extensions`, `spatial`, `tools`, or `drivers`.
- **CLI (`pgextwin`)**: The local Windows command-line client (`1.0.0`) providing `list`, `download`, `verify`, `install`, `COMMAND --help`, and `--version`.
- **Non-Invasive / Protected Apply Boundary**: The design guarantee that `list`, `download`, `verify`, and default `install` (dry-run) never modify PostgreSQL files, and only opt-in `pgextwin install --apply [--replace]` writes verified central ZIP files into a stopped Windows NTFS PostgreSQL target using `--proof-dir DIR` proofs and `.pgextwin-install\OWNERS.json` tracking (never altering Windows services, Registry, external config files, or databases).
- **Origin (`--origin`)**: Package distribution channel classification: `central`, `external`, `standalone`, or `all`.
- **Output Folder (`--output DIR`)**: A brand-new destination folder created inside an existing parent directory using only ASCII letters/digits, hyphens (`-`), and underscores (`_`), excluding Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`).
- **PostgreSQL Major Version (`--pg MAJOR`)**: Supported PostgreSQL major release line (`15`–`19`) required when downloading a single PostgreSQL-bound package.
- **Receipt**: The completion record written into `DIR` alongside the signed feed proof only when the entire `pgextwin download` selection succeeds.
- **Signed Feed Proof**: The cryptographic feed proof (`pgextwin.catalog.feed/v1`) saved into `DIR` on a completed download and rechecked by `pgextwin verify DIR`.
- **Slot**: A specific build/distribution unit defined by package name, PostgreSQL major version (`15`–`19`), and target architecture (`x64` or `x86`).
- **Standalone Tool**: A utility package not tied to a numeric PostgreSQL major version; included only when no numeric `--pg MAJOR` filter is specified.
- **Verification (`pgextwin verify DIR`)**: Read-only validation of an entire downloaded output folder (with no architecture filter) against its receipt, signed feed proof, and original file bytes.

## 2. Related Documents

- Bilingual pair: [用語集 (JA)](../../ja/docs/glossary.md)
- Companion conceptual guides: [Core Concepts](concepts.md) | [Architecture Overview](architecture-overview.md)
- Related documentation: [Getting Started](getting-started.md) | [CLI Quick Reference](cli-quick-reference.md) | [FAQ](faq.md) | [Versioning Policy](../../../docs/VERSIONING.md)

> **Support & Policy Note**: No personal email address is published. Use GitHub Discussions for general questions, GitHub Private Vulnerability Reporting (7-day best-effort initial response) for security issues, and see `docs/DEPRECATION.md` for the 90-day deprecation notice policy (with urgent security exceptions).
