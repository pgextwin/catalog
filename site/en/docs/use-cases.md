# Use Cases — pgextwin

- Language: English | [日本語](../../ja/docs/use-cases.md)
- Documentation Site: `https://pgextwin.github.io/catalog`

Common operational scenarios where teams use `pgextwin` (`1.0.0`) and `pgextwin.catalog.feed/v1` to acquire and verify Windows PostgreSQL extension packages.

> **Operational Boundary:** Across all scenarios below, `list`, `download`, `verify`, and default `install` (dry-run) never modify PostgreSQL directories. Only explicit opt-in `pgextwin install --apply [--replace]` deploys verified central ZIP extensions into a stopped Windows NTFS PostgreSQL target using `--proof-dir DIR` proofs (never altering Windows services, Windows Registry, or databases).

## 1. Offline & Air-Gapped Server Staging

Database servers in restricted networks often have no direct internet access. Teams run `pgextwin download` and `pgextwin verify DIR` on a connected staging workstation, transfer the verified folder to the target Windows server, and re-run `pgextwin verify DIR` offline before manual deployment ([Install Guide](install.md)).

## 2. CI/CD Artifact Pre-Verification

Infrastructure pipelines use `pgextwin list --json`, `pgextwin download ... --json`, and `pgextwin verify DIR --json` to record machine-readable manifests and verification results before bundling verified binaries into internal server images or release artifacts.

## 3. Multi-Version PostgreSQL Fleet Preparation (PG 15–19)

Organizations operating multiple PostgreSQL major versions (`15`–`19`) stage separate verified output directories per major version and architecture (`x64` / `x86`) so administrators can prepare major-version migrations ([Upgrade & Uninstall Guide](upgrade-uninstall.md)) without altering running instances.

## 4. Standalone Windows Tool Acquisition

When teams need standalone utilities (`--origin standalone`) that are not bound to a single PostgreSQL major version, they query and download them without specifying a numeric `--pg MAJOR` filter.

## 5. Related Documents

- Bilingual pair: [ユースケース (JA)](../../ja/docs/use-cases.md)
- Companion practical guides: [CLI Examples](examples.md) | [Operational Recipes](recipes.md)
- Related documentation: [Getting Started](getting-started.md) | [Download Guide](download.md) | [Verify Guide](verify.md) | [Install Guide](install.md) | [Upgrade & Uninstall Guide](upgrade-uninstall.md) | [Architecture Overview](architecture-overview.md)

> **Support & Policy Note**: No personal email address is published. Use GitHub Discussions for general questions, GitHub Private Vulnerability Reporting (7-day best-effort initial response) for security issues, and see `docs/DEPRECATION.md` for the 90-day deprecation notice policy (with urgent security exceptions).
