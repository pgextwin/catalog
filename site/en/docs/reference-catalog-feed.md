# Reference: Catalog & Signed Feed — pgextwin

- Language: English | [日本語](../../ja/docs/reference-catalog-feed.md)
- Documentation Site: `https://pgextwin.github.io/catalog`

Technical reference for the `pgextwin` catalog classification axes, output folder artifacts, and signed feed proof contract (`pgextwin.catalog.feed/v1`, CLI `1.0.0`).

## 1. Catalog Classification Dimensions

| Dimension | Flag | Valid Values | Rules |
| --- | --- | --- | --- |
| Origin | `--origin` | `central`, `external`, `standalone`, `all` | Explicit `--origin` is required for `pgextwin download --all`. |
| Category | `--category` | `extensions`, `spatial`, `tools`, `drivers` | Optional filter on `pgextwin list` and `pgextwin download --all`. |
| PostgreSQL Major | `--pg` | `15`, `16`, `17`, `18`, `19`, `all` | Numeric `--pg MAJOR` is required for single PG-bound `download NAME`; `standalone` tools are included only when no numeric major is selected. |
| Architecture | `--arch` | `x64`, `x86`, `all` | Explicit `--arch` is required for `pgextwin download --all`. |

## 2. Output Folder (`--output DIR`) Contract

- `DIR` must be a **brand-new folder name** inside an existing parent directory.
- Permitted characters: ASCII letters (`A–Z`, `a–z`), ASCII digits (`0–9`), hyphens (`-`), and underscores (`_`).
- Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`) are rejected.

## 3. Download Receipt & Signed Feed Proof (`pgextwin.catalog.feed/v1`)

- Every download transfers and rechecks original file bytes.
- Both the **download receipt** and the **signed feed proof** are written into `DIR` **only when the entire requested selection succeeds**.
- Verified catalog feed format identifier: `pgextwin.catalog.feed/v1` (public endpoint URL: `https://pgextwin.github.io/catalog/feed/v1/current.json`).
- `pgextwin verify DIR` verifies the entire output directory with **no architecture filter**.

## 4. Safety Contract, Lifecycle & Support Channels

Under the install-enabled CLI (`1.0.0`), `list`, `download`, `verify`, and default `install` (dry-run) never modify PostgreSQL files. Only opt-in `pgextwin install --apply [--replace]` deploys verified central ZIP extensions into a stopped Windows NTFS PostgreSQL target after verifying `--proof-dir DIR` proofs against pinned policy metadata (`InstallApprovalWorkflow`: `cli-install-grant.yml`, `InstallBuildWorkflow`: `build-extension.yml`, `InstallSequenceFloor`: `1`). No command modifies Windows services, Windows Registry, databases, or external config files / custom `PGEXTWIN_*` environment variables.

- **Feed & CLI deprecation policy**: Any deprecation of feed fields or CLI options follows the [Deprecation Policy](../../../docs/DEPRECATION.md) with 90-day advance notice (with exceptions for urgent security issues).
- **Support & security reporting**: Use GitHub Discussions for general catalog or feed questions, and report signed-feed or verification security concerns exclusively through GitHub Private Vulnerability Reporting (initial response within 7 days, best-effort; no personal email address is published).

## 5. Related Documents

- Bilingual pair: [リファレンス: カタログ・署名付きフィード (JA)](../../ja/docs/reference-catalog-feed.md)
- Companion references: [API Reference: JSON Output & Automation](api-json-automation.md) | [CLI 1.0 Full Reference](cli-reference.md)
- Related documentation: [Core Concepts](concepts.md) | [Architecture Overview](architecture-overview.md) | [Download Guide](download.md) | [Verify Guide](verify.md) | [Versioning Policy](../../../docs/VERSIONING.md) | [Deprecation Policy](../../../docs/DEPRECATION.md)
