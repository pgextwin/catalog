# Download Guide — pgextwin

- Language: English | [日本語](../../ja/docs/download.md)
- Documentation Site: `https://pgextwin.github.io/catalog`

> **Non-Invasive Guarantee (`download`):** `pgextwin download` only downloads and verifies files from `pgextwin.catalog.feed/v1`; it never modifies PostgreSQL installations, databases, Windows services, Windows Registry entries, or external configuration files. For opt-in protected Windows NTFS installation (`pgextwin install --apply`), see the [Install Guide](install.md).

## 1. Prerequisites & CLI Version Check

- `pgextwin` CLI binary (release version: `1.0.0`, download URL: `https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe`)
- Verify your CLI version and inspect command help at any time:

```powershell
pgextwin --version
pgextwin download --help
```

## 2. Discover Available Packages (`pgextwin list`)

Before downloading, inspect available packages, supported PostgreSQL major versions (`15`–`19`), architectures (`x64` / `x86`), origins, and categories:

```powershell
pgextwin list [--query TEXT] [--origin ORIGIN] [--pg MAJOR|all] [--arch x64|x86|all] [--category CATEGORY] [--json]
```

- `--origin ORIGIN`: `central`, `external`, `standalone`, or `all`
- `--category CATEGORY`: `extensions`, `spatial`, `tools`, or `drivers`
- `--pg MAJOR|all`: Supported PostgreSQL major versions (`15`–`19`) or `all`
- `--arch x64|x86|all`: Target architecture
- `--json`: Machine-readable JSON output for scripts and CI pipelines

`standalone` tools are included only when no numeric `--pg MAJOR` filter is specified.

## 3. Download a Single Package

Use `pgextwin download NAME` to fetch a single package into a staging folder:

```powershell
pgextwin download NAME [--origin ORIGIN] [--pg MAJOR] [--arch x64|x86] [--output DIR | --cache DIR] [--json]
```

- A single PostgreSQL-bound package requires an explicit numeric `--pg MAJOR` (for example, `--pg 17`).
- `--output DIR` and `--cache DIR` are mutually exclusive; `--cache DIR` requires a fully qualified path and prepares a verified cache for `pgextwin install --offline --cache DIR`.
- Add `--json` when capturing structured download results in automation.

## 4. Bulk Download (`--all`)

To download all packages matching a filter in one run:

```powershell
pgextwin download --all --origin ORIGIN --pg MAJOR|all --arch x64|x86|all [--category CATEGORY] [--output DIR] [--json]
```

- Bulk `--all` downloads require explicit `--origin` and `--arch` values (`x64`, `x86`, or `all`).

## 5. Output Folder (`--output DIR`) Rules & Integrity

When specifying `--output DIR`:
- `DIR` must be a **brand-new folder name** inside an existing parent directory.
- Allowed characters are ASCII letters and digits, hyphens (`-`), and underscores (`_`).
- Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`) are prohibited.

Every download transfers and rechecks original file bytes. The download receipt and signed `pgextwin.catalog.feed/v1` proof are written into `DIR` **only when the entire requested selection succeeds**.

## 6. Next Steps & Related Documents

- Bilingual pair: [ダウンロードガイド (JA)](../../ja/docs/download.md)
- Companion workflow guides: [Verify Guide](verify.md) | [Upgrade & Uninstall Guide](upgrade-uninstall.md)
- Related documentation: [Install Guide](install.md) | [FAQ](faq.md) | [Troubleshooting](troubleshooting.md) | [Terms of Use](terms.md) | [Versioning Policy](../../../docs/VERSIONING.md)

> **Support & Policy Note**: No personal email address is published. Use GitHub Discussions for general questions, GitHub Private Vulnerability Reporting (7-day best-effort initial response) for security issues, and see `docs/DEPRECATION.md` for the 90-day deprecation notice policy (with urgent security exceptions).
