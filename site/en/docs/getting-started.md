# Getting Started with pgextwin

- Language: English | [日本語](../../ja/docs/getting-started.md)
- Documentation Site: `https://pgextwin.github.io/catalog`

`pgextwin` helps Windows PostgreSQL administrators discover, download, and verify extension binaries and related tools from a signed catalog feed (`pgextwin.catalog.feed/v1`).

> **Scope & Safety Boundary:** Under the verified CLI 1.0 contract (`list`, `download`, `verify`, `install`, `--version`, `COMMAND --help`), `list`, `download`, `verify`, and default `install` (dry-run) never modify PostgreSQL files. Only opt-in `pgextwin install --apply [--replace]` deploys verified central `pgextwin/build` ZIP extensions into a stopped Windows NTFS PostgreSQL target using signed `--proof-dir` proofs; no command modifies Windows services, configuration files, Windows Registry, or databases.

## 1. What You Need Before Starting

- **Operating System**: Windows (matching your PostgreSQL architecture: `x64` or `x86`)
- **PostgreSQL Major Version**: Supported majors `15` through `19` (for PostgreSQL-bound packages)
- **`pgextwin` CLI binary**: Release `1.0.0` (download URL: `https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe`)

## 2. How pgextwin Organizes Packages

When browsing `pgextwin.catalog.feed/v1` with `pgextwin list`, packages are grouped by:

- **Origin (`--origin`)**: `central`, `external`, `standalone`, or `all`
- **Category (`--category`)**: `extensions`, `spatial`, `tools`, or `drivers`
- **PostgreSQL Major (`--pg`)**: Numeric major (`15`–`19`) or `all` (`standalone` tools appear only when no numeric `--pg MAJOR` filter is selected)
- **Architecture (`--arch`)**: `x64`, `x86`, or `all`

## 3. Recommended Workflow

1. **Follow the [Quickstart Guide](quickstart.md)** to run your first `list` → `download` → `verify` sequence.
2. **Keep the [CLI Quick Reference](cli-quick-reference.md)** handy for command syntax, `--output DIR` rules, and the first-run checklist.
3. **Use the [Download Guide](download.md) and [Verify Guide](verify.md)** for single-package and bulk (`--all`) options, receipt verification, and failure recovery.
4. **Install via `pgextwin install` (dry-run then `--apply` for central ZIPs) or deploy manually** using the [Install Guide](install.md), and consult the [Upgrade & Uninstall Guide](upgrade-uninstall.md) when updating or removing extensions later.

## 4. Related Documents

- Bilingual pair: [はじめに (JA)](../../ja/docs/getting-started.md)
- Companion onboarding guides: [Quickstart Guide](quickstart.md) | [CLI Quick Reference](cli-quick-reference.md)
- Related documentation: [README](../../../README.md) | [Download Guide](download.md) | [Verify Guide](verify.md) | [Install Guide](install.md) | [Upgrade & Uninstall Guide](upgrade-uninstall.md) | [FAQ](faq.md) | [Troubleshooting](troubleshooting.md)

> **Support & Policy Note**: No personal email address is published. Use GitHub Discussions for general questions, GitHub Private Vulnerability Reporting (7-day best-effort initial response) for security issues, and see `docs/DEPRECATION.md` for the 90-day deprecation notice policy (with urgent security exceptions).
