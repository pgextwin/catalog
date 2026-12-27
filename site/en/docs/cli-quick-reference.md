# CLI Quick Reference & First-Run Checklist — pgextwin

- Language: English | [日本語](../../ja/docs/cli-quick-reference.md)
- Documentation Site: `https://pgextwin.github.io/catalog`

Compact reference for the verified `pgextwin` CLI 1.0 contract (`pgextwin.catalog.feed/v1`) and pre-deployment checks.

## 1. Command Synopsis

```powershell
pgextwin list [--query TEXT] [--origin ORIGIN] [--pg MAJOR|all] [--arch x64|x86|all] [--category CATEGORY] [--json]
pgextwin download NAME [--origin ORIGIN] [--pg MAJOR] [--arch x64|x86] [--output DIR] [--json]
pgextwin download --all --origin ORIGIN --pg MAJOR|all --arch x64|x86|all [--category CATEGORY] [--output DIR] [--json]
pgextwin verify DIR [--json]
pgextwin COMMAND --help
pgextwin --version
```

## 2. Option Reference

| Option | Allowed Values | Notes |
| --- | --- | --- |
| `--origin` | `central`, `external`, `standalone`, `all` | Required explicitly for `download --all`. |
| `--category` | `extensions`, `spatial`, `tools`, `drivers` | Optional filter for `list` and `download --all`. |
| `--pg` | `15`–`19`, `all` | Numeric `--pg MAJOR` required for single PG-bound `download NAME`; `standalone` tools included only when no numeric major is selected. |
| `--arch` | `x64`, `x86`, `all` | Required explicitly for `download --all`. |
| `--output DIR` | Brand-new folder name | ASCII letters/digits, `-`, `_` only inside an existing parent directory; no Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`). |
| `--json` | Flag | Machine-readable JSON output for automation. |

## 3. First-Run Checklist

- [ ] Confirmed `pgextwin --version` matches expected release (`1.0.0`).
- [ ] Confirmed target PostgreSQL major version (`15`–`19`) and architecture (`x64` / `x86`) before running `pgextwin download`.
- [ ] Used a brand-new `--output DIR` folder name obeying ASCII naming rules.
- [ ] Ran `pgextwin verify DIR` (checks entire directory with no architecture filter) and confirmed verification succeeded.
- [ ] Reviewed [Install Guide](install.md) before manually copying files into PostgreSQL (`pgextwin` never installs, upgrades, or uninstalls software or alters databases, Registry, or external config files).

## 4. Related Documents

- Bilingual pair: [CLI クイックリファレンス (JA)](../../ja/docs/cli-quick-reference.md)
- Companion onboarding guides: [Getting Started](getting-started.md) | [Quickstart Guide](quickstart.md)
- Related documentation: [Download Guide](download.md) | [Verify Guide](verify.md) | [Install Guide](install.md) | [Upgrade & Uninstall Guide](upgrade-uninstall.md) | [Versioning Policy](../../../docs/VERSIONING.md)

> **Support & Policy Note**: No personal email address is published. Use GitHub Discussions for general questions, GitHub Private Vulnerability Reporting (7-day best-effort initial response) for security issues, and see `docs/DEPRECATION.md` for the 90-day deprecation notice policy (with urgent security exceptions).
