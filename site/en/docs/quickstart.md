# Quickstart Guide — pgextwin

- Language: English | [日本語](../../ja/docs/quickstart.md)
- Documentation Site: `https://pgextwin.github.io/catalog`

Go from zero to a verified local package folder in four steps using the `pgextwin` CLI and `pgextwin.catalog.feed/v1`.

> **Reminder:** `pgextwin` only downloads and verifies files into your chosen folder. It never modifies PostgreSQL, Windows Registry, or your databases.

## 1. Confirm the CLI Binary

Place the `pgextwin` executable (`1.0.0`, download URL: `https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe`) in a folder on your `PATH` (or run it directly) and confirm it responds:

```powershell
pgextwin --version
pgextwin list --help
```

## 2. Find a Package for Your PostgreSQL Major Version

List available packages matching your PostgreSQL major version (for example, `17`) and architecture (`x64`):

```powershell
pgextwin list --pg 17 --arch x64
```

Narrow results as needed with `--query TEXT`, `--origin central|external|standalone|all`, or `--category extensions|spatial|tools|drivers`.

## 3. Download Into a New Output Folder

Download a single PostgreSQL-bound package by specifying its name, numeric `--pg MAJOR`, and a **brand-new** `--output DIR` folder name inside an existing parent directory:

```powershell
pgextwin download NAME --pg 17 --arch x64 --output my_ext_pg17
```

- `my_ext_pg17` must not already exist and may use only ASCII letters/digits, hyphens (`-`), and underscores (`_`) (no Windows reserved device names `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`).
- During download, `pgextwin` transfers and rechecks original bytes and writes the receipt and signed `pgextwin.catalog.feed/v1` proof into `my_ext_pg17` only when the full selection succeeds.

## 4. Verify the Downloaded Folder

Verify the entire output folder (no architecture filter) before deploying any files:

```powershell
pgextwin verify my_ext_pg17
```

Add `--json` to `list`, `download`, or `verify` for machine-readable output in scripts or CI pipelines.

## 5. Next Steps & Related Documents

- Bilingual pair: [クイックスタートガイド (JA)](../../ja/docs/quickstart.md)
- Companion onboarding guides: [Getting Started](getting-started.md) | [CLI Quick Reference](cli-quick-reference.md)
- Related documentation: [Download Guide](download.md) | [Verify Guide](verify.md) | [Install Guide](install.md) | [FAQ](faq.md) | [Troubleshooting](troubleshooting.md)

> **Support & Policy Note**: No personal email address is published. Use GitHub Discussions for general questions, GitHub Private Vulnerability Reporting (7-day best-effort initial response) for security issues, and see `docs/DEPRECATION.md` for the 90-day deprecation notice policy (with urgent security exceptions).
