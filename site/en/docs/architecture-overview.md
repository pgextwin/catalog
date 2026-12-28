# Architecture Overview — pgextwin

- Language: English | [日本語](../../ja/docs/architecture-overview.md)
- Documentation Site: `https://pgextwin.github.io/catalog`

`pgextwin` separates binary production, catalog distribution, and local client verification into three distinct layers so administrators can audit and verify every package before touching a PostgreSQL server.

## 1. Three-Layer Separation

1. **Build Layer** (repository: `https://github.com/pgextwin/build`):
   - Produces Windows binaries per supported PostgreSQL major version (`15`–`19`) and target architecture (`x64` / `x86`).
2. **Catalog & Signed Feed Layer** (repository: `https://github.com/pgextwin/catalog`, site: `https://pgextwin.github.io/catalog`):
   - Publishes package metadata across origins (`central`, `external`, `standalone`) and categories (`extensions`, `spatial`, `tools`, `drivers`), backed by the signed feed contract `pgextwin.catalog.feed/v1`.
3. **Local CLI Layer (`pgextwin`)** (`1.0.0`):
   - Runs locally on Windows with a minimal, auditable CLI 1.0 command surface:
     - `pgextwin list` — queries catalog metadata (`--query`, `--origin`, `--pg`, `--arch`, `--category`, `--json`)
     - `pgextwin download` — fetches a single package (`NAME`) or bulk selection (`--all`), rechecking original bytes
     - `pgextwin verify DIR` — verifies the entire output directory with no architecture filter against the saved receipt and signed feed proof
     - `pgextwin COMMAND --help` / `pgextwin --version`

## 2. End-to-End Verification Flow

1. Administrator queries available slots via `pgextwin list`.
2. `pgextwin download` transfers and rechecks original file bytes into a brand-new `--output DIR` folder.
3. Only if the entire selection succeeds does `pgextwin` write the receipt and signed `pgextwin.catalog.feed/v1` proof into `DIR`.
4. `pgextwin verify DIR [--json]` can be re-run offline or in CI at any time to confirm directory integrity before deployment.

## 3. Operational Boundary (What pgextwin Does Not Touch)

`pgextwin list`, `download`, `verify`, and default `install` (dry-run) stop at a verified local directory. Only opt-in `pgextwin install --apply [--replace]` (with verified `--proof-dir DIR` proofs combining a `pgextwin/catalog` repo ID `1512723737` `refs/heads/main` `597896707d40dbbb8a0fa9aaf6b3a48de8753e9f` signed grant with the frozen 250-slot legacy pin `1405931353`/`central-extension-attested.yml`/`refs/heads/main`, the 46-slot `production-evidence-46.json` SHA-256 `b5edd8f553102e0f0bfa7171067e2d0ac356129a6a3bb24204068e0f6c2ce4dc` `observed-production` exception, or `pgextwin/build` repo ID `1512723678` `refs/tags/<releaseTag>` provenance for future updates; no feed replacement for existing 296 slots) writes central ZIP extension files and `.pgextwin-install\OWNERS.json` into a stopped Windows NTFS PostgreSQL target. No command modifies `postgresql.conf`, `shared_preload_libraries`, PostgreSQL service state, Windows Registry, external config files, or database schemas; deployment choice ([Install Guide](install.md)) and SQL lifecycle operations (`CREATE EXTENSION` / `ALTER EXTENSION` / `DROP EXTENSION`, see [Upgrade & Uninstall Guide](upgrade-uninstall.md)) remain explicitly controlled by the database administrator.

## 4. Related Documents

- Bilingual pair: [アーキテクチャ概要 (JA)](../../ja/docs/architecture-overview.md)
- Companion conceptual guides: [Core Concepts](concepts.md) | [Glossary](glossary.md)
- Related documentation: [README](../../../README.md) | [Getting Started](getting-started.md) | [Download Guide](download.md) | [Verify Guide](verify.md) | [Install Guide](install.md) | [Upgrade & Uninstall Guide](upgrade-uninstall.md) | Security Policy (`https://github.com/pgextwin/build/blob/main/SECURITY.md`)

> **Support & Policy Note**: No personal email address is published. Use GitHub Discussions for general questions, GitHub Private Vulnerability Reporting (7-day best-effort initial response) for security issues, and see `docs/DEPRECATION.md` for the 90-day deprecation notice policy (with urgent security exceptions).
