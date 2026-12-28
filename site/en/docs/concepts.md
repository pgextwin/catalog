# Core Concepts — pgextwin

- Language: English | [日本語](../../ja/docs/concepts.md)
- Documentation Site: `https://pgextwin.github.io/catalog`

This page explains the core concepts behind `pgextwin` so you can browse `pgextwin.catalog.feed/v1`, download packages, and verify artifacts accurately.

## 1. Packages and Slots

PostgreSQL extensions on Windows are compiled against a specific PostgreSQL major version and CPU architecture. In `pgextwin`, a **slot** represents a concrete combination of:

- **Package name** (for example, an extension or driver)
- **PostgreSQL major version** (`--pg MAJOR`: supported majors `15` through `19` for PostgreSQL-bound packages)
- **Architecture** (`--arch`: `x64` or `x86`)

By contrast, **standalone** tools are not bound to a single PostgreSQL major version and are included in `pgextwin list` / `pgextwin download` only when no numeric `--pg MAJOR` filter is specified.

## 2. Origins and Categories

Every catalog entry is classified along two axes:

- **Origin (`--origin`)**:
  - `central`: Packages distributed through the central `pgextwin` distribution pipeline
  - `external`: Packages referencing external upstream distribution entries tracked in the catalog
  - `standalone`: Standalone utilities not tied to a numeric PostgreSQL major version
  - `all`: Wildcard selector across origins
- **Category (`--category`)**: `extensions`, `spatial`, `tools`, or `drivers`

## 3. Catalog and Signed Feed (`pgextwin.catalog.feed/v1`)

The **catalog** is the structured index queried by `pgextwin list` and `pgextwin download`. Integrity is anchored by the signed feed contract `pgextwin.catalog.feed/v1`.

## 4. Output Folder, Receipt, and Signed Feed Proof

When you run `pgextwin download` with `--output DIR`:
- `DIR` must be a **brand-new folder name** inside an existing parent directory using only ASCII letters/digits, hyphens (`-`), and underscores (`_`) (no Windows reserved device names `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`).
- Every download transfers and rechecks original file bytes.
- The **receipt** and **signed feed proof** are written into `DIR` **only when the entire requested selection succeeds**.
- Running `pgextwin verify DIR` later validates the entire directory with **no architecture filter**.

## 5. Safety Boundary & Related Documents

`pgextwin` intentionally separates artifact acquisition from server administration. Under the install-enabled CLI (`1.0.0`, release `cli-v1.0.0`), `list`, `download`, `verify`, and default `install` (dry-run) never modify PostgreSQL files; only opt-in `pgextwin install --apply [--replace]` deploys verified central ZIP extensions into a stopped Windows NTFS PostgreSQL target using `--proof-dir DIR` proofs, while still never modifying Windows services, the Windows Registry, external config files, or databases.

- Bilingual pair: [基本概念 (JA)](../../ja/docs/concepts.md)
- Companion conceptual guides: [Architecture Overview](architecture-overview.md) | [Glossary](glossary.md)
- Related documentation: [Getting Started](getting-started.md) | [Download Guide](download.md) | [Verify Guide](verify.md) | [Install Guide](install.md) | [Versioning Policy](../../../docs/VERSIONING.md)
