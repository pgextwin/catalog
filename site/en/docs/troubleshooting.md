# Troubleshooting — pgextwin (Windows)

> Bilingual pair: [日本語 (`site/ja/docs/troubleshooting.md`)](../../ja/docs/troubleshooting.md) | Docs Hub: [Documentation Hub](index.md) (`https://pgextwin.github.io/catalog`)

## 1. CLI Download and Verification Issues

### Output folder rejected by `pgextwin download`
- `--output DIR` must point to a **brand-new folder name** inside an **existing parent directory**.
- Use only ASCII letters, digits, hyphens (`-`), and underscores (`_`), and avoid Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`).

### Package not found or selector error (`--pg`, `--arch`, `--origin`)
- A single PostgreSQL-bound extension requires a numeric `--pg MAJOR` (`15`–`19`); `standalone` tools are included only when no numeric `--pg MAJOR` is selected.
- Bulk downloads (`pgextwin download --all`) require explicit `--origin` (`central|external|standalone|all`) and `--arch` (`x64|x86|all`).
- Run `pgextwin list --query <name> --json` or `pgextwin COMMAND --help` to confirm exact package names, origins, and flags.

### `pgextwin verify DIR` fails
- Re-run `pgextwin download` into a **brand-new** output directory; aborted or partial downloads do not write the completion receipt or signed `pgextwin.catalog.feed/v1` proof.
- Confirm that antivirus software or manual edits did not quarantine or modify files inside `DIR`.
- Remember `pgextwin verify DIR` checks the entire directory with no architecture filter.

## 2. CLI Install Failure, Rollback, `OWNERS.json` & Re-Run Recovery

### Rollback and Interrupted-Transaction Recovery
- **Automatic rollback on mid-apply failure**: `pgextwin install --apply` writes `<PGROOT>\.pgextwin-install\JOURNAL.json`, renames files via handle-bound NTFS operations, commits `OWNERS.json` last, and automatically rolls back original files and cleans temporary/backup files if a write fails mid-transaction.
- **Interrupted transaction (`JOURNAL.json` or `pending` leftover)**: If power loss or abrupt process termination leaves `JOURNAL.json` or `pending` under `<PGROOT>\.pgextwin-install`, subsequent `pgextwin install --apply` runs refuse to proceed (`verification_failed`, exit `5`). Recover in order:
  1. Confirm the `postgres` service/process is stopped.
  2. Inspect `<PGROOT>\.pgextwin-install\JOURNAL.json` and `<PGROOT>\.pgextwin-install\OWNERS.json` and compare SHA-256 hashes of target files under `lib\` and `share\extension\`.
  3. Restore any original files from backup entries or remove incomplete staged files so the filesystem matches `OWNERS.json`.
  4. Remove the resolved `JOURNAL.json` / `pending` state only after target file hashes match `OWNERS.json`.
  5. Run a dry-run `pgextwin install ... --proof-dir DIR --json` and confirm `"status":"ok"`, `"phase":"plan"`, and `"dryRun":true` (or omit `--json` to confirm `Verified plan only:`) before retrying `--apply`.

### Checking the `OWNERS.json` Ownership Ledger
- Inspect `<PGROOT>\.pgextwin-install\OWNERS.json` (`sequence`, `lastGrant`, and `owners[]` entries containing `path`, `extension`, `hash`, `sequence`, and `assetSha256`) to confirm which files are CLI-owned and what authorization sequence watermark is active.
- Updating already CLI-owned files without `--replace`, or colliding with unowned or externally modified files, is rejected (`verification_failed`, exit `5`) to protect operator-managed files.

### Re-Run Eligibility
- **Safe to re-run after fixing inputs**: Any dry-run failure (no PostgreSQL file changed); `install_proofs_required`, `install_trust_not_configured`, `install_route_not_approved`, `install_asset_too_large`, `no_match`, `ambiguous_target`, `invalid_argument`, or `unsupported_install_target`; running `postgres` process (stop PostgreSQL first); or missing `--replace` on CLI-owned files (re-run with `--apply --replace`).
- **Do NOT re-run `--apply` before operator review**: Leftover `JOURNAL.json` or `pending` state; `local_io_error` (exit `6`, local I/O or access failure) or `internal_error` (exit `1`, e.g., Win32 `LOCK`/handle/ACL read failure); unowned or externally modified destination conflict (`verification_failed`, exit `5`); or a replayed/expired sequence watermark (`sequence < OWNERS.json.sequence`, which requires a newer signed `INSTALL-AUTHORIZATION.json` from `catalog@main`).

## 3. PostgreSQL Loading Issues

### `ERROR: could not load library ...` or missing DLL
- Confirm the downloaded package matches your exact PostgreSQL major version (`15`–`19`) and architecture (`x64`).
- Confirm all bundled dependency DLLs from the verified archive were copied alongside the extension DLL.
- Check whether the extension requires adding its library name to `shared_preload_libraries` in `postgresql.conf` followed by a PostgreSQL service restart.

## 4. Escalation and Support Channels

Before opening an issue, collect `pgextwin --version` (`1.0.0`), `pgextwin verify DIR --json`, dry-run `pgextwin install ... --json` exit/error code output, and whether `<PGROOT>\.pgextwin-install\JOURNAL.json` / `pending` exists (plus non-secret `OWNERS.json` summary) as described in [SUPPORT.md](https://github.com/pgextwin/build/blob/main/SUPPORT.md). No personal email address is published for support or security contact:

- **CLI / `install` / `OWNERS.json` / Catalog / Grant issues**: [pgextwin/catalog Issues](https://github.com/pgextwin/catalog/issues)
- **Build / Packaging / `pgextwin/build` (repo ID `1512723678`) & frozen legacy (`1405931353`) / `production-evidence-46.json` Provenance issues**: [pgextwin/build Issues](https://github.com/pgextwin/build/issues)
- **Community Q&A & general support**: [pgextwin/catalog Discussions](https://github.com/pgextwin/catalog/discussions)
- **Security vulnerabilities**: Never post in public issues; report via GitHub Private Vulnerability Reporting as described in [SECURITY.md](https://github.com/pgextwin/build/blob/main/SECURITY.md) (initial response within 7 days, best-effort).

## 4. Related Documentation

- **Installation, Verify & FAQ**: [Install Guide](install.md) | [Verify Guide](verify.md) | [FAQ](faq.md)
- **Lifecycle & Policies**: [Terms of Use](terms.md) | [Privacy Policy](privacy.md) | [Deprecation Policy](../../../docs/DEPRECATION.md)
- **Documentation Hub**: [Documentation Hub](index.md) (`https://pgextwin.github.io/catalog`)
