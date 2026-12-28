# Frequently Asked Questions (FAQ) — pgextwin

> Bilingual pair: [日本語 (`site/ja/docs/faq.md`)](../../ja/docs/faq.md) | Docs Hub: `site/en/docs/index.md` (`https://pgextwin.github.io/catalog`)

## 1. General Questions

### What is pgextwin?
`pgextwin` is an unofficial Windows PostgreSQL extension catalog, build pipeline (`pgextwin/build`, repo ID `1512723678`), and standalone CLI (`1.0.0`: `list`, `download`, `verify`, `install`, `--version`, `COMMAND --help`) backed by the signed `pgextwin.catalog.feed/v1` feed.

### Which PostgreSQL versions are supported?
PostgreSQL **15, 16, 17, 18, and 19** on Windows (`x64` for pgextwin-provided builds; CLI catalog filtering also supports `--arch x86|all` and `standalone` tools). Because PostgreSQL extension binaries are major-version-specific, always match `--pg MAJOR` to your server.

### Does `pgextwin` modify my PostgreSQL installation or database?
By default, no: `list`, `download`, `verify`, and default `install` (dry-run) never touch your PostgreSQL directory. Only opt-in `pgextwin install --apply [--replace]` writes verified central extension files and `.pgextwin-install` (`JOURNAL.json` / `OWNERS.json`) into a stopped Windows NTFS PostgreSQL target after verifying a `pgextwin/catalog` (repo ID `1512723737`, `refs/heads/main`) signed grant in `--proof-dir DIR` paired with frozen legacy provenance (`1405931353` / `central-extension-attested.yml` / `refs/heads/main`, 250 slots), the pinned `production-evidence-46.json` `observed-production` exception (46 slots / 11 extensions), or `pgextwin/build` (`1512723678`, `refs/tags/<releaseTag>`) provenance for future updates. No command modifies Windows services, edits the Windows Registry, reads external config files or custom `PGEXTWIN_*` environment variables, or alters any database.

## 2. Packages and Origins

### What is the difference between `central`, `external`, and `standalone` origins?
- **`central`**: Windows `x64` extension packages built and smoke-tested in `pgextwin/build`.
- **`external`**: Original archives supplied by external upstream providers, indexed and integrity-checked via `pgextwin.catalog.feed/v1`.
- **`standalone`**: Standalone tools not bound to a single PostgreSQL major version (included only when no numeric `--pg MAJOR` is specified).

### Why are 29 well-known extensions listed under "Non-included"?
29 reviewed items are documented separately under **Non-included** (see `docs/website/website-copy-en.md`) with factual status and official upstream links when redistribution licenses, bundled dependency notices, or Windows binary terms cannot be established cleanly.

## 3. Licensing and Verification

### How are licenses handled?
Original `pgextwin` tooling and documentation use the PostgreSQL License (`LICENSE`). Packaged extensions, bundled libraries, and upstream-derived patches retain their own licenses and third-party notices inside the archive (`THIRD-PARTY-NOTICES.md`).

### How do I confirm a staged directory has not been tampered with?
Run `pgextwin verify DIR --json`. It checks the entire directory offline with no architecture filter against the completion receipt and signed `pgextwin.catalog.feed/v1` proof.

## 4. Related Documentation

- **Installation & Troubleshooting**: [install.md](install.md), [troubleshooting.md](troubleshooting.md)
- **Overview, Security & Support**: `README.md`, `docs/website/website-copy-en.md`, `https://github.com/pgextwin/build/blob/main/SECURITY.md`, `https://github.com/pgextwin/build/blob/main/SUPPORT.md`
- **Documentation Hub**: `site/en/docs/index.md` (`https://pgextwin.github.io/catalog`)
