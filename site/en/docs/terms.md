# Terms of Use — pgextwin

> Bilingual pair: [日本語 (`site/ja/docs/terms.md`)](../../ja/docs/terms.md) | Docs Hub: [Documentation Hub](index.md) (`https://pgextwin.github.io/catalog`) | Effective Date: `2026-12-28`

## 1. Unofficial Community Project & Scope

pgextwin is an unofficial open-source project providing Windows builds, a signed catalog feed (`pgextwin.catalog.feed/v1`), and a verification CLI for PostgreSQL 15–19 extensions across origins (`central`, `external`, `standalone`) and categories (`extensions`, `spatial`, `tools`, `drivers`). It is not affiliated with, sponsored by, or endorsed by the PostgreSQL Global Development Group or any upstream extension vendor.

## 2. Licensing & Third-Party Rights

- Original pgextwin tooling, build definitions, and documentation are licensed under the **PostgreSQL License**.
- Third-party extensions, bundled libraries, and upstream-derived patches remain subject to their respective upstream licenses and third-party notices bundled inside each package.
- Users are solely responsible for reviewing and complying with all applicable third-party licenses and attribution requirements before deployment.

## 3. Verification Responsibility, CLI Safety Boundary & No Warranty

All archives, scripts, CLI binaries, and catalog entries are provided **"AS IS"** without warranty of any kind, express or implied.

- `pgextwin list`, `pgextwin download`, `pgextwin verify`, and default `pgextwin install` (dry-run) do not modify PostgreSQL installations or databases; only explicit opt-in `pgextwin install --apply [--replace]` writes verified central ZIP files into a stopped Windows NTFS PostgreSQL target using `--proof-dir DIR` proofs.
- Before running `pgextwin install --apply` or manually copying verified files into a PostgreSQL server, users must run `pgextwin verify DIR` / `pgextwin install` dry-run and validate compatibility, `OWNERS.json` ledger state, and licensing in a non-production environment.

## 4. Non-Included Items & External Links

The catalog documents 30 reviewed non-included items with factual status notes and official upstream references for informational clarity only (see `docs/website/website-copy-en.md`). pgextwin does not control, host, or guarantee the availability, security, or accuracy of external sites or third-party binaries.

## 5. Lifecycle, Channels & Changes to These Terms

- **Unified effective date**: These Terms of Use take effect on the unified single-shot official cutover date (`2026-12-28`) and may be updated as the project evolves.
- **Deprecation policy**: Breaking changes or deprecations follow the [Deprecation Policy](../../../docs/DEPRECATION.md) with 90-day advance notice (with exceptions for urgent security issues).
- **Contact & security channels**: No personal email address is published. General inquiries are handled through GitHub Discussions, and security vulnerabilities are reported via GitHub Private Vulnerability Reporting (initial response within 7 days, best-effort).
- **Website analytics**: Usage of Google Analytics 4 (GA4) on the catalog website is documented in the [Privacy Policy](privacy.md).

## 6. Related Documents

- **Companion policy documents**: [Privacy Policy](privacy.md) | [Accessibility Statement](accessibility.md) | [Deprecation Policy](../../../docs/DEPRECATION.md) | [Code of Conduct](../../../CODE_OF_CONDUCT.md)
- **Related documentation**: [Documentation Hub](index.md) | [Install Guide](install.md) | [Troubleshooting](troubleshooting.md) | [Versioning Policy](../../../docs/VERSIONING.md)
