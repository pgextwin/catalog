# CLI Examples — pgextwin

- Language: English | [日本語](../../ja/docs/examples.md)
- Documentation Site: `https://pgextwin.github.io/catalog`

Practical command examples aligned with the verified `pgextwin` CLI 1.0 contract (`pgextwin.catalog.feed/v1`, `1.0.0`). Replace `NAME` with an actual package name returned by `pgextwin list` (inspect options anytime with `pgextwin --version` and `pgextwin COMMAND --help`).

## 1. Filter Packages by Category, Major Version, and Architecture

```powershell
pgextwin list --category spatial --pg 17 --arch x64
```

## 2. Export Catalog Metadata as JSON

```powershell
pgextwin list --origin central --pg 17 --arch x64 --json
```

## 3. Download a Single PostgreSQL-Bound Package

A single PostgreSQL-bound package requires a numeric `--pg MAJOR` (`15`–`19`) and a brand-new ASCII `--output DIR` folder name inside an existing parent directory:

```powershell
pgextwin download NAME --pg 17 --arch x64 --output ext_pg17_x64
```

## 4. Bulk Download Central Extensions for PG 17 x64

Bulk `--all` downloads require explicit `--origin` and `--arch` options:

```powershell
pgextwin download --all --origin central --pg 17 --arch x64 --category extensions --output bulk_pg17_x64
```

## 5. List and Download Standalone Tools

`standalone` tools are included only when no numeric `--pg MAJOR` filter is specified:

```powershell
pgextwin list --origin standalone --arch x64
pgextwin download --all --origin standalone --pg all --arch x64 --output tools_x64
```

## 6. Verify a Downloaded Folder (Human-Readable & JSON)

`pgextwin verify DIR` checks the entire directory with no architecture filter:

```powershell
pgextwin verify bulk_pg17_x64
pgextwin verify bulk_pg17_x64 --json
```

## 7. Related Documents

- Bilingual pair: [CLI コマンド例 (JA)](../../ja/docs/examples.md)
- Companion practical guides: [Use Cases](use-cases.md) | [Operational Recipes](recipes.md)
- Related documentation: [Download Guide](download.md) | [Verify Guide](verify.md) | [CLI Quick Reference](cli-quick-reference.md) | [Quickstart Guide](quickstart.md)

> **Support & Policy Note**: No personal email address is published. Use GitHub Discussions for general questions, GitHub Private Vulnerability Reporting (7-day best-effort initial response) for security issues, and see `docs/DEPRECATION.md` for the 90-day deprecation notice policy (with urgent security exceptions).
