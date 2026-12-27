# API Reference: JSON Output & Automation — pgextwin

- Language: English | [日本語](../../ja/docs/api-json-automation.md)
- Documentation Site: `https://pgextwin.github.io/catalog`

Programmatic integration contract for invoking `pgextwin` CLI 1.0 (`pgextwin.catalog.feed/v1`, `1.0.0`) from scripts, PowerShell automation, and CI/CD pipelines.

> **Interface Scope:** `pgextwin` exposes its automation interface strictly via local CLI invocations with `--json`. It does not run a background daemon, uses no custom `PGEXTWIN_*` environment variables or external config files, and never modifies PostgreSQL installations, Windows Registry, or databases.

## 1. JSON-Enabled Commands

All three operational commands accept `--json` for structured stdout output (inspect version and help anytime with `pgextwin --version` and `pgextwin COMMAND --help`):

```powershell
pgextwin list [--query TEXT] [--origin ORIGIN] [--pg MAJOR|all] [--arch x64|x86|all] [--category CATEGORY] --json
pgextwin download NAME [--origin ORIGIN] [--pg MAJOR] [--arch x64|x86] [--output DIR] --json
pgextwin download --all --origin ORIGIN --pg MAJOR|all --arch x64|x86|all [--category CATEGORY] [--output DIR] --json
pgextwin verify DIR --json
```

## 2. Schema & Exit-Status Contract

- **JSON payload schema**: Canonical machine-readable schema URI: `https://github.com/pgextwin/catalog/blob/main/tools/registry-v1/schema/cli-result-v1.schema.json`.
- **Exit-status handling**: Treat exit code `0` as command success and any non-zero exit code as failure (specification: `https://github.com/pgextwin/catalog/blob/main/tools/registry-v1/README.md`). Never proceed to manual server deployment if `pgextwin verify DIR --json` exits non-zero.
- **Directory completeness guarantee**: Because the receipt and signed `pgextwin.catalog.feed/v1` proof are saved into `DIR` only when the entire `download` selection succeeds, automation can reliably treat `pgextwin verify DIR --json` as a single post-download gate covering the full directory with no architecture filter.

## 3. Automation Best Practices & Compatibility Policy

- Always pass explicit `--origin`, `--pg`, and `--arch` values in scripts so results remain deterministic across environments.
- Generate a brand-new ASCII `--output DIR` name per pipeline run (excluding Windows reserved device names `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`) rather than reusing an existing folder.
- **Change & deprecation notice**: Incompatible changes to JSON output schemas or exit codes follow the [Versioning Policy](../../../docs/VERSIONING.md) and [Deprecation Policy](../../../docs/DEPRECATION.md) with 90-day advance notice (with exceptions for urgent security issues).
- **Support & security channels**: Raise automation usage questions in GitHub Discussions (or file reproducible CLI bugs via GitHub Issues), and report security vulnerabilities through GitHub Private Vulnerability Reporting (initial response within 7 days, best-effort; no personal email published).

## 4. Related Documents

- Bilingual pair: [API リファレンス: JSON 出力・自動化連携 (JA)](../../ja/docs/api-json-automation.md)
- Companion references: [Reference: Catalog & Signed Feed](reference-catalog-feed.md) | [CLI 1.0 Full Reference](cli-reference.md)
- Related documentation: [CLI Examples](examples.md) | [Operational Recipes](recipes.md) | [Download Guide](download.md) | [Verify Guide](verify.md) | [Versioning Policy](../../../docs/VERSIONING.md) | [Deprecation Policy](../../../docs/DEPRECATION.md)
