# pgextwin

[日本語](README_ja.md)

**pgextwin** provides a single Windows CLI for discovering, downloading, verifying, and installing PostgreSQL 15–19 extensions on Windows x64. Its catalog tracks **80 extensions across 352 slots** (extension × PostgreSQL major version). Where an upstream project publishes official Windows binaries, pgextwin fetches them; where none exist, pgextwin builds them itself. Every release undergoes per-version licence checks, signature verification, and fetched-byte integrity verification.

- **Catalog website:** <https://pgextwin.github.io/catalog/en/>
- **CLI v1.0.0 download:** [pgextwin.exe](https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe) (`SHA256SUMS.txt` is published in the same release)
- **CLI guide:** <https://pgextwin.github.io/catalog/en/cli.html>
- **Docs hub:** <https://pgextwin.github.io/catalog/en/docs/index.html>

## For PostgreSQL users

### Get the CLI

Download `pgextwin.exe` (v1.0.0) directly from GitHub Releases:

- Binary: <https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe>
- SHA-256: `bdef87b82d668cbb14696a26a7af1b03e27113c10eb478e080a8f3f09a8d72e9` (`SHA256SUMS.txt` is included in the same release)

The CLI is also available via the Scoop bucket at <https://github.com/pgextwin/scoop-pgextwin>.

### Quickstart

The CLI provides four core commands: `list`, `download`, `verify`, and `install`.

```powershell
# List available included extensions for PostgreSQL 17 (Windows x64)
pgextwin list --origin central --pg 17 --arch x64

# Download an extension package into a staging directory
pgextwin download vector --origin central --pg 17 --arch x64 --output C:\pgextwin-staging\pg17

# Verify downloaded files before installation
pgextwin verify C:\pgextwin-staging\pg17
```

For `pg_show_plans` 2.1.8, PG15–18 default to Cybertec. Use `install --origin central` for the pgextwin build. PG19 uses pgextwin.

`pgextwin install` runs in **dry-run** mode by default so you can inspect planned changes first. Stop PostgreSQL and pass `--apply` (`pgextwin install --apply`) to perform a verified, journaled installation with rollback support and an `OWNERS` ledger. Verification proofs are acquired automatically when online; for offline environments, pass `--proof-dir`. See the [CLI guide](https://pgextwin.github.io/catalog/en/cli.html) for full usage details.

### Find extensions

Browse the **Included extensions** catalog on the [pgextwin website](https://pgextwin.github.io/catalog/en/) to search and filter across all 80 extensions and 352 PostgreSQL 15–19 slots. Each entry lists supported PostgreSQL versions, extension versions, licences, ZIP packages, SHA-256 digests, and download commands.

Looking for an extension that is not listed? See [Non-included](#non-included) for the website page documenting the 21 non-included items and their reasons.

### Documentation

Visit the [Docs hub](https://pgextwin.github.io/catalog/en/docs/index.html) for usage guides, verification details, and reference documentation.

### Support

- **Usage questions:** [GitHub Discussions](https://github.com/pgextwin/catalog/discussions)
- **Bug reports and feature requests:** [GitHub Issues](https://github.com/pgextwin/catalog/issues)
- **Security vulnerabilities:** Report privately through GitHub Private Vulnerability Reporting in the repository's **Security** tab (no personal email address is published).

## For extension developers and upstream maintainers

### Build repository

Build recipes and per-extension Windows binary releases are maintained in [pgextwin/build](https://github.com/pgextwin/build).

### Signed feed, install grant, and registry

- **Signed feed (fixed URL):** <https://pgextwin.github.io/catalog/feed/v1/current.json>
- **Install grant (fixed URL):** <https://pgextwin.github.io/catalog/grant/v2/current.json> ([v1](https://pgextwin.github.io/catalog/grant/v1/current.json))
- **Registry source of truth:** [`registry/current.json`](registry/current.json)
- **CLI contract:** [`tools/registry-v1/README.md`](tools/registry-v1/README.md)

### Provenance

Builds carry SLSA/Sigstore provenance attestation verified against the signed install grant by the CLI before installation.

### Compatibility notes and upstream differences

Build recipes and Windows-specific packaging details live in [pgextwin/build](https://github.com/pgextwin/build), and general documentation is published on the [Docs hub](https://pgextwin.github.io/catalog/en/docs/index.html). pgextwin provides unofficial builds; upstream projects maintain the extensions themselves, and Windows-build-specific issues belong to pgextwin rather than upstream.

### Inclusion and licence policy

Every listed extension version goes through a per-version licence check, signature verification, and fetched-byte integrity verification. Published official Windows binaries are fetched when available; pgextwin builds its own binaries only when no official Windows binary exists. Extensions that are not included are documented on the website with reasons, last-checked dates, and official links.

### Upstream maintainer contact

If you maintain an upstream extension and want its listing changed or removed, please open an item in [GitHub Issues](https://github.com/pgextwin/catalog/issues) or [GitHub Discussions](https://github.com/pgextwin/catalog/discussions). Maintainer requests will be respected promptly.

## Non-included

The 23 items currently not included in the catalog—with reasons, last-checked dates, and links to official upstream pages—are published on the website:

- <https://pgextwin.github.io/catalog/en/not-included.html>

## Licence

- **pgextwin tooling and documentation:** [PostgreSQL License](LICENSE)
- **Extensions:** Extensions retain their respective upstream licences and notices. See [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) for details.

pgextwin distributes unofficial builds. Upstream projects maintain the extensions; please report Windows-build-specific issues to pgextwin, not upstream.
