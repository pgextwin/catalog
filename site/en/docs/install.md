# Installation Guide — pgextwin (Windows)

> Bilingual pair: [日本語 (`site/ja/docs/install.md`)](../../ja/docs/install.md) | Docs Hub: `site/en/docs/index.md` (`https://pgextwin.github.io/catalog`)

## 1. Prerequisites

- **OS**: Windows (`x64` for central PostgreSQL extension builds; CLI also supports `--arch x86|all` filtering)
- **PostgreSQL**: Installed PostgreSQL `15`, `16`, `17`, `18`, or `19`
- **CLI**: `pgextwin.exe` (`cli-v1.0.0`) obtained from `https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe` and verified against SHA-256 `a86f8fc14f0ca887b039afe87c82d57ea523be8a0730d2d2a002eb36c878fbbe`. Confirm locally with `pgextwin --version`.

## 2. Step 1: Discover Matching Packages

List extensions for your PostgreSQL major version (for example, PostgreSQL `17`):

```powershell
pgextwin list --pg 17 --arch x64
```

You can filter by `--query TEXT`, `--origin central|external|standalone|all`, `--category extensions|spatial|tools|drivers`, or output JSON with `--json`. Run `pgextwin list --help` to confirm all supported flags.

## 3. Step 2: Download Verified Archives

Download a single PostgreSQL-bound extension into a **brand-new folder name** inside an existing parent directory (ASCII letters, digits, `-`, `_` only; avoid Windows reserved device names `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`):

```powershell
pgextwin download postgis --pg 17 --arch x64 --output .\pgextwin_pg17
```

Or download a bulk selection (bulk `--all` requires explicit `--origin` and `--arch`; `standalone` tools are included only when no numeric `--pg MAJOR` is selected):

```powershell
pgextwin download --all --origin central --pg 17 --arch x64 --output .\pgextwin_central_pg17
```

`pgextwin` is strictly non-invasive: it never modifies your PostgreSQL installation, Windows services, the Windows Registry, external configuration files, or custom `PGEXTWIN_*` environment variables. It writes the completion receipt and signed `pgextwin.catalog.feed/v1` proof into `--output DIR` only when the entire selection succeeds.

## 4. Step 3: Verify the Staged Directory Offline

Verify all downloaded files, receipts, and signed feed proofs before copying anything into PostgreSQL:

```powershell
pgextwin verify .\pgextwin_pg17 --json
```

`pgextwin verify DIR` validates the entire directory with no architecture filter and requires no network connection.

## 5. Step 4: Deploy to PostgreSQL and Enable

1. Review the package's README, license files, and third-party notices inside the verified archive.
2. Copy the extension files (`lib\`, `share\extension\`, etc.) into your matching PostgreSQL installation directory (restart PostgreSQL if the extension requires `shared_preload_libraries`).
3. Connect with `psql` and run `CREATE EXTENSION <extension_name>;`.

## 6. Related Documentation

- **FAQ & Troubleshooting**: [faq.md](faq.md), [troubleshooting.md](troubleshooting.md)
- **Detailed CLI Guides**: `site/en/docs/download.md`, `site/en/docs/verify.md`, `site/en/docs/upgrade-uninstall.md`, `site/en/docs/quickstart.md`, `site/en/docs/cli-reference.md`
- **Repository & Support**: `README.md`, `docs/website/website-copy-en.md`, `https://github.com/pgextwin/build/blob/main/SUPPORT.md`, `site/en/docs/index.md`
