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

## 2. PostgreSQL Loading Issues

### `ERROR: could not load library ...` or missing DLL
- Confirm the downloaded package matches your exact PostgreSQL major version (`15`–`19`) and architecture (`x64`).
- Confirm all bundled dependency DLLs from the verified archive were copied alongside the extension DLL.
- Check whether the extension requires adding its library name to `shared_preload_libraries` in `postgresql.conf` followed by a PostgreSQL service restart.

## 3. Escalation and Support Channels

Before opening an issue, collect `pgextwin --version` and `pgextwin verify DIR --json` output as described in `https://github.com/pgextwin/build/blob/main/SUPPORT.md` (in the build repository). No personal email address is published for support or security contact:

- **CLI / Catalog bugs**: `https://github.com/pgextwin/catalog/issues`
- **Build / Packaging bugs**: `https://github.com/pgextwin/build/issues`
- **Community Q&A & general support**: GitHub Discussions (`https://github.com/pgextwin/catalog/discussions`, enabled at official cutover)
- **Security vulnerabilities**: Never post in public issues; report via GitHub Private Vulnerability Reporting as described in `https://github.com/pgextwin/build/blob/main/SECURITY.md` (initial response within 7 days, best-effort).

## 4. Related Documentation

- **Installation, Verify & FAQ**: [Install Guide](install.md) | [Verify Guide](verify.md) | [FAQ](faq.md)
- **Lifecycle & Policies**: [Terms of Use](terms.md) | [Privacy Policy](privacy.md) | [Deprecation Policy](../../../docs/DEPRECATION.md)
- **Documentation Hub**: [Documentation Hub](index.md) (`https://pgextwin.github.io/catalog`)
