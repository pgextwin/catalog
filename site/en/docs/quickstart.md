# Quickstart Guide — pgextwin

- Language: English | [日本語](../../ja/docs/quickstart.md)
- Documentation Site: `https://pgextwin.github.io/catalog`

Go from zero to a verified local package folder in four steps using the `pgextwin` CLI and `pgextwin.catalog.feed/v1`.

> **Reminder:** `list`, `download`, `verify`, and default `install` (dry-run) never modify PostgreSQL. Only opt-in `pgextwin install --apply` writes verified central extension files into a stopped Windows NTFS PostgreSQL target; no command alters Windows services, the Windows Registry, or your databases.

## 1. Confirm the CLI Binary

Place the install-enabled `pgextwin` executable (`1.0.0`, asset-updated under release `cli-v1.0.0`, download URL: `https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe`, SHA-256: `a86f8fc14f0ca887b039afe87c82d57ea523be8a0730d2d2a002eb36c878fbbe`) in a folder on your `PATH` (or run it directly) and confirm it responds:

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

Add `--json` to `list`, `download`, `verify`, or `install` for machine-readable output in scripts or CI pipelines.

## 5. Optional: Install a Central Extension (`pgextwin install`)

For eligible central `pgextwin/build` ZIP extensions (covered by `pgextwin/catalog` repo ID `1512723737` `refs/heads/main` signed grants paired with the frozen 250-slot legacy pin `1405931353`, the 46-slot `production-evidence-46.json` `observed-production` exception, or `1512723678` tag provenance on future updates; no rebuild or feed replacement for existing 296 slots), place the three proof files in a local `--proof-dir DIR`, run a dry-run first (baseline: `hypopg` on PostgreSQL `18`), then stop PostgreSQL and pass `--apply`:

```powershell
pgextwin install hypopg --version 1.4.6 --revision 1 --pg-config "C:\Program Files\PostgreSQL\18\bin\pg_config.exe" --proof-dir C:\pgextwin-proofs\hypopg-pg18
# Stop PostgreSQL, then apply:
pgextwin install hypopg --version 1.4.6 --revision 1 --pg-config "C:\Program Files\PostgreSQL\18\bin\pg_config.exe" --proof-dir C:\pgextwin-proofs\hypopg-pg18 --apply
```

Start PostgreSQL, run `CREATE EXTENSION hypopg;`, and confirm `.pgextwin-install\OWNERS.json`. For `--offline`, `--replace`, policy pins, and rollback details, see the [Install Guide](install.md).

## 6. Next Steps & Related Documents

- Bilingual pair: [クイックスタートガイド (JA)](../../ja/docs/quickstart.md)
- Companion onboarding guides: [Getting Started](getting-started.md) | [CLI Quick Reference](cli-quick-reference.md)
- Related documentation: [Download Guide](download.md) | [Verify Guide](verify.md) | [Install Guide](install.md) | [FAQ](faq.md) | [Troubleshooting](troubleshooting.md)

> **Support & Policy Note**: No personal email address is published. Use GitHub Discussions for general questions, GitHub Private Vulnerability Reporting (7-day best-effort initial response) for security issues, and see `docs/DEPRECATION.md` for the 90-day deprecation notice policy (with urgent security exceptions).
