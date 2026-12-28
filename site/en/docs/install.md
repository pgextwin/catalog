# Installation Guide — pgextwin (Windows)

> Bilingual pair: [日本語 (`site/ja/docs/install.md`)](../../ja/docs/install.md) | Docs Hub: `site/en/docs/index.md` (`https://pgextwin.github.io/catalog`)

## 1. Prerequisites

- **OS**: Windows (`x64` for central PostgreSQL extension builds; CLI also supports `--arch x86|all` filtering)
- **PostgreSQL**: Installed PostgreSQL `15`, `16`, `17`, `18`, or `19`
- **CLI**: `pgextwin.exe` (`cli-v1.0.0`) obtained from `https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe` and verified against SHA-256 `a86f8fc14f0ca887b039afe87c82d57ea523be8a0730d2d2a002eb36c878fbbe`. Confirm locally with `pgextwin --version` and `pgextwin install --help`.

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

`pgextwin list`, `download`, `verify`, and default `install` (dry-run plan) are non-invasive: they never modify your PostgreSQL installation, Windows services, the Windows Registry, external configuration files, or custom `PGEXTWIN_*` environment variables. `pgextwin download` writes the completion receipt and signed `pgextwin.catalog.feed/v1` proof into `--output DIR` only when the entire selection succeeds (use `--cache DIR` with an absolute path when preparing an offline cache for `pgextwin install --offline --cache DIR`).

## 4. Step 3: Verify the Staged Directory Offline

Verify all downloaded files, receipts, and signed feed proofs before deploying into PostgreSQL:

```powershell
pgextwin verify .\pgextwin_pg17 --json
```

`pgextwin verify DIR` validates the entire directory with no architecture filter and requires no network connection.

## 5. Step 4: Deploy to PostgreSQL and Enable

### Option A: Protected CLI Install (`pgextwin install`, Central `pgextwin/build` ZIP Extensions on Windows NTFS)

`pgextwin install` supports `origin == "central"` ZIP extension packages built by `pgextwin/build` (size `<= 128 MiB`) targeting a local Windows NTFS PostgreSQL installation. It **defaults to a dry-run plan** and modifies no PostgreSQL file unless `--apply` is explicitly passed.

1. **Prepare `--proof-dir DIR`** (must be an absolute local directory separate from the bundle/cache) containing all three signed proof files:
   - `INSTALL-AUTHORIZATION.json` (`schemaVersion`: `pgextwin.install-authorization/v1`, validity window `<= 30 days`, authorization sequence `>= 1`, signed on `pgextwin/catalog` repo ID `1512723737` `refs/heads/main` without replacing the existing signed feed)
   - `INSTALL-AUTHORIZATION.sigstore.json` (verified offline against `pgextwin/catalog` repo ID `1512723737` `refs/heads/main` and pinned `InstallApprovalWorkflow` `cli-install-grant.yml`)
   - `ARTIFACT-PROVENANCE.sigstore.json` (for the existing 250 central slots, verified offline against the frozen legacy allowlist on repo ID `1405931353` `central-extension-attested.yml` `refs/heads/main` only when matched by a real `pgextwin/catalog` repo ID `1512723737` signed grant; for the 46 slots across 11 extensions without individual attestations, authorized under the frozen `observed-production` exception pinned to `production-evidence-46.json` SHA-256 `b5edd8f553102e0f0bfa7171067e2d0ac356129a6a3bb24204068e0f6c2ce4dc` plus matching signed grant; no rebuild, re-Release, or feed replacement is performed for existing 296 slots, and future update builds transition to `pgextwin/build` repo ID `1512723678` `refs/tags/<releaseTag>` with `build-extension.yml`)
2. **Run a dry-run verification plan first** (no PostgreSQL file changed; baseline example: `hypopg` on PostgreSQL `18`):

```powershell
pgextwin install hypopg --version 1.4.6 --revision 1 --pg-config "C:\Program Files\PostgreSQL\18\bin\pg_config.exe" --proof-dir C:\pgextwin-proofs\hypopg-pg18
```

   For air-gapped or pre-cached installations, pass `--offline` with either `--cache DIR` or `--bundle DIR`:

```powershell
pgextwin install hypopg --version 1.4.6 --revision 1 --pg-config "C:\Program Files\PostgreSQL\18\bin\pg_config.exe" --offline --cache C:\pgextwin-cache --proof-dir C:\pgextwin-proofs\hypopg-pg18
```

3. **Stop the PostgreSQL service**, then run with `--apply` to execute the protected NTFS transaction (add `--replace` only when intentionally updating files already owned by `pgextwin`):

```powershell
pgextwin install hypopg --version 1.4.6 --revision 1 --pg-config "C:\Program Files\PostgreSQL\18\bin\pg_config.exe" --proof-dir C:\pgextwin-proofs\hypopg-pg18 --apply
```

4. **Start PostgreSQL**, connect with `psql`, run `CREATE EXTENSION hypopg;` (configure `shared_preload_libraries` first if required by the extension), and confirm `.pgextwin-install\OWNERS.json` records the installed files.

#### CLI Output, Error Handling, Ownership Protection, and Rollback

- **Success output (text mode)**:
  - Dry-run: `Verified plan only: <NAME> <VERSION> (revision <N>), PG<MAJOR>/<ARCH>, <COUNT> file(s). No PostgreSQL file changed.`
  - `--apply`: `Applied: <NAME> <VERSION> (revision <N>), PG<MAJOR>/<ARCH>, <APPLIED> file(s) updated (<TOTAL> total).`
- **Direct `V1Error` codes (printed verbatim in text and `--json`)**:
  - `install_trust_not_configured` (exit `5`): No independently pinned approval/build policy is enrolled in the binary; bundle files cannot grant trust.
  - `install_proofs_required` (exit `5`): `--proof-dir DIR` is missing.
  - `install_route_not_approved` (exit `5`): Selected package is not an approved central `pgextwin/build` extension ZIP (`external`, `standalone`, and MSI routes remain download-only).
  - `install_asset_too_large` (exit `5`): Archive exceeds `128 MiB`.
  - `unsupported_install_target` (exit `6`): Protected `--apply` requires a supported local Windows NTFS PostgreSQL target.
  - `no_match` (exit `3`) / `ambiguous_target` (exit `2`) / `invalid_argument` (exit `2`): Package/version/revision selection or flag syntax mismatch.
- **Verification, running-server, ownership, and rollback guards (`verification_failed`, exit `5`)**:
  - In the current CLI error handler, all `InvalidDataException` guards surface to users as exit `5` with code `verification_failed` and message `The Catalog, receipt or asset failed verification.` (or exit `6` `local_io_error` on filesystem/ACL I/O failures). This includes invalid/expired/replayed proofs, a running `postgres` process, unowned or externally modified destination files, updating CLI-owned bytes without `--replace`, and leftover `<PGROOT>\.pgextwin-install\JOURNAL.json` or `pending` state from an interrupted transaction.
- **Journaled rollback & recovery**: `--apply` writes `<PGROOT>\.pgextwin-install\JOURNAL.json`, renames files via handle-bound NTFS operations, commits `OWNERS.json` last, and automatically rolls back on mid-apply failure (cleaning up temp/backup files when rollback succeeds). If an abrupt interruption leaves `JOURNAL.json` or `pending`, subsequent runs refuse to proceed (`verification_failed`, exit `5`) until an operator inspects and resolves the leftover state.

### Option B: Manual Deployment (`external` / `standalone` Packages or Manual Workflows)

1. Review the package's README, license files, and third-party notices inside the verified archive.
2. Copy the extension files (`lib\`, `share\extension\`, etc.) into your matching PostgreSQL installation directory (restart PostgreSQL if the extension requires `shared_preload_libraries`).
3. Connect with `psql` and run `CREATE EXTENSION <extension_name>;`.

## 6. Related Documentation

- **FAQ & Troubleshooting**: [faq.md](faq.md), [troubleshooting.md](troubleshooting.md)
- **Detailed CLI Guides**: [download.md](download.md), [verify.md](verify.md), [upgrade-uninstall.md](upgrade-uninstall.md), [quickstart.md](quickstart.md), [cli-reference.md](cli-reference.md)
- **Repository & Support**: [README.md](../../../README.md), [SUPPORT.md](https://github.com/pgextwin/build/blob/main/SUPPORT.md), [index.md](index.md)
