# Privacy Policy — pgextwin Catalog Website & CLI

> Bilingual pair: [日本語 (`site/ja/docs/privacy.md`)](../../ja/docs/privacy.md) | Docs Hub: [Documentation Hub](index.md) (`https://pgextwin.github.io/catalog`) | Effective Date: `2026-12-28`

## 1. Static Website & Minimal Data Collection

The pgextwin Catalog Website (`https://pgextwin.github.io/catalog`) is a static documentation and catalog site hosted on GitHub Pages. It does not offer user accounts, sign-in sessions, or interactive comment forms, and it does not request or store personal profile data.

## 2. Hosting Provider Access Logs

Because the static website is served through GitHub Pages, standard web server access logs (such as IP address, browser user agent, referrer, and requested path) are processed by GitHub under GitHub's own Privacy Statement. pgextwin maintainers do not operate a separate application server or store raw visitor IP logs.

## 3. Website Analytics (Google Analytics 4)

The Catalog Website uses **Google Analytics 4 (GA4)** (Measurement ID: `G-L47JPK7V99`) solely to collect aggregate usage metrics (such as `page_view` counts) to understand documentation usage and improve site navigation.

- pgextwin static pages do not intentionally transmit personally identifiable information (PII).
- Visitors can restrict or disable analytics tracking through browser privacy controls, content blockers, or the Google Analytics Opt-out Browser Add-on.

## 4. `pgextwin` CLI Privacy & Non-Invasive Scope

The `pgextwin` CLI (1.0.0) provides a minimal command set (`list`, `download`, `verify`, `install`, `--version`, and `COMMAND --help`) designed to operate without collecting user data or making unexpected system changes.

- **No telemetry or data collection**: The CLI does not send usage telemetry, crash reports, host inventories, or database contents.
- **Public HTTPS retrieval and offline verification**: Online retrieval uses public HTTPS only to fetch the signed catalog feed, the install grant, and extension archives from GitHub Releases. Offline verification is also supported.
- **Non-invasive system boundaries**: The CLI does not modify Windows services or the Windows Registry, and it does not rely on external configuration files or custom `PGEXTWIN_*` environment variables.
- **Explicit, verified installation**: The CLI modifies the user's PostgreSQL installation directory only when the user explicitly runs `install`. Before placing any files, `install` verifies both a Sigstore-signed install grant from `pgextwin/catalog` and per-asset provenance. Verified extension files are placed into `lib` and `share/extension` within the PostgreSQL installation directory; `install` maintains an `OWNERS` ledger and supports rollback.

## 5. External Links & Third-Party Policies

Links from the catalog or documentation to upstream extension repositories, third-party download mirrors, or external project sites are governed by each third party's own privacy policy. pgextwin does not control external websites or their data collection practices.

## 6. Contact Channels & Related Documents

`pgextwin` does not publish a personal email address. Please use the official GitHub channels below depending on the nature of your inquiry:

- **General and privacy questions**: Use [GitHub Discussions](https://github.com/pgextwin/catalog/discussions) in `pgextwin/catalog` only (GitHub Discussions are disabled in `pgextwin/build`). Because discussions are public, please avoid sharing sensitive or confidential information there.
- **Security reports**: Report security vulnerabilities privately through GitHub Private Vulnerability Reporting, as documented in `SECURITY.md` in [`pgextwin/build`](https://github.com/pgextwin/build). Initial responses are provided within 7 days on a best-effort basis.
- **Companion policy documents**: [Terms of Use](terms.md) | [Accessibility Statement](accessibility.md) | [Deprecation Policy](../../../docs/DEPRECATION.md) | [Code of Conduct](../../../CODE_OF_CONDUCT.md)
- **Related documentation**: [Documentation Hub](index.md) | [FAQ](faq.md) | [Install Guide](install.md) | [Versioning Policy](../../../docs/VERSIONING.md)
