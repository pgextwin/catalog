# CLI 1.0 Full Reference — pgextwin

- Language: English | [日本語](../../ja/docs/cli-reference.md)
- Documentation Site: `https://pgextwin.github.io/catalog`

Complete command-line specification for `pgextwin` CLI 1.0 (`pgextwin.catalog.feed/v1`, `1.0.0`). For a compact newcomer checklist, see [Getting Started](getting-started.md) and [CLI Quick Reference](cli-quick-reference.md).

> **Non-Invasive Guarantee:** No `pgextwin` command installs, upgrades, or uninstalls software, modifies PostgreSQL servers, Windows Registry, or databases, or reads external config files / custom `PGEXTWIN_*` environment variables.

## 1. `pgextwin list`

```powershell
pgextwin list [--query TEXT] [--origin ORIGIN] [--pg MAJOR|all] [--arch x64|x86|all] [--category CATEGORY] [--json]
```

- Lists packages from `pgextwin.catalog.feed/v1` matching the specified filters.
- `ORIGIN`: `central` | `external` | `standalone` | `all`
- `CATEGORY`: `extensions` | `spatial` | `tools` | `drivers`
- `--pg MAJOR|all`: Numeric major (`15`–`19`) or `all`. `standalone` tools are included only when no numeric major is selected.

## 2. `pgextwin download` (Single Package)

```powershell
pgextwin download NAME [--origin ORIGIN] [--pg MAJOR] [--arch x64|x86] [--output DIR] [--json]
```

- Downloads a single named package and rechecks original bytes.
- A single PostgreSQL-bound package requires a numeric `--pg MAJOR` (`15`–`19`).
- `--output DIR` must be a brand-new ASCII folder name (letters, digits, `-`, `_`; no Windows reserved device names `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`) inside an existing parent directory.
- Receipt and signed `pgextwin.catalog.feed/v1` proof are saved into `DIR` only when the full selection succeeds.

## 3. `pgextwin download --all` (Bulk Download)

```powershell
pgextwin download --all --origin ORIGIN --pg MAJOR|all --arch x64|x86|all [--category CATEGORY] [--output DIR] [--json]
```

- Downloads every package matching the filter.
- Explicit `--origin` and `--arch` (`x64` | `x86` | `all`) are required.

## 4. `pgextwin verify`

```powershell
pgextwin verify DIR [--json]
```

- Verifies the entire output directory `DIR` with **no architecture filter** against its saved receipt, signed `pgextwin.catalog.feed/v1` proof, and original file bytes.

## 5. Help & Version

```powershell
pgextwin COMMAND --help
pgextwin --version
```

## 6. Related Documents

- Bilingual pair: [CLI 1.0 完全リファレンス (JA)](../../ja/docs/cli-reference.md)
- Companion references: [Reference: Catalog & Signed Feed](reference-catalog-feed.md) | [API Reference: JSON Output & Automation](api-json-automation.md)
- Related documentation: [Getting Started](getting-started.md) | [CLI Quick Reference](cli-quick-reference.md) | [Download Guide](download.md) | [Verify Guide](verify.md) | [Versioning Policy](../../../docs/VERSIONING.md)

> **Support & Policy Note**: No personal email address is published. Use GitHub Discussions for general questions, GitHub Private Vulnerability Reporting (7-day best-effort initial response) for security issues, and see `docs/DEPRECATION.md` for the 90-day deprecation notice policy (with urgent security exceptions).
