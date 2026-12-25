# External Pinned Record Watch Design (`external/direct-get.json` & `external/standalone-get.json`)

## 1. Background & Gap

Prior to this proposal, `pgextwin` had two separate upstream watchers that left pinned external/standalone records without scheduled coverage:

| Watcher | Scope | Cadence | Gap |
| --- | --- | --- | --- |
| `pgextwin/build/.github/workflows/fleet-upstream-watch.yml` | Self-built central extensions | Hourly | Does not inspect `catalog/external/*.json` |
| `pgextwin/catalog/.github/workflows/official-windows-watch.yml` | 53 self-built extensions (`packages/*.json`) | Weekly (Mon 02:00 UTC) | Detects when a self-built extension gains an official Windows build; does not watch already-admitted external/standalone pins |
| `pgextwin/catalog/scripts/external_new_stable_watch.py` | Allowlisted GitHub providers (`external/discovery-providers-v1.json`) | Manual only | No GitHub Actions schedule; omits `pgbouncer`, `psqlodbc`, `pg_jis`, CYBERTEC (`pg_crash`, `pg_show_plans`), and OSGeo (`postgis`); does not detect same-version SHA-256 drift |

As a result, external pin lag (e.g. `pg_trickle`, `pgbouncer`, `psqlodbc`) and silent upstream in-place re-rolls (e.g. OSGeo PostGIS 3.7.0 re-roll in commit `0f0f180`) were only discovered during manual audits or downstream E2E failures.

## 2. Architecture & Cadence Separation

The new read-only watcher (`scripts/watch_external_pinned_records.py` + `.github/workflows/external-pinned-watch.yml`) reads `external/direct-get.json` and `external/standalone-get.json` directly as the single source of truth—no redundant manual provider list that can drift out of sync.

### Cadence Tiers

| Tier | Schedule (UTC) | Targets | Rationale |
| --- | --- | --- | --- |
| **`daily`** (high-frequency) | `15 3 * * *` (daily 03:15 UTC) | `pg_trickle`, `psqlodbc` | Frequent release cadence (multiple stable releases per month); fast GitHub API metadata scan (~2s, zero multi-MB downloads) |
| **`weekly`** / **`all`** (full matrix) | `30 2 * * 1` (Mon 02:30 UTC) | All 26 pinned records (`oracle_fdw`, `pg_trickle`, `pg_crash`, `postgis`, `pg_show_plans`, `pg_jis`, `pgbouncer`, `psqlodbc`) | Covers slower-moving upstreams and enables `--hash-non-github` streaming SHA-256 verification on OSGeo (~450 MiB total) and CYBERTEC (~380 KiB total) without daily bandwidth overhead |

`official-windows-watch.yml` remains dedicated to the 53 self-built extensions so its baseline (`external/official-windows-watch-baseline.json`) and issue fingerprints stay cleanly separated.

## 3. Detection Logic

### 3.1 New Stable Release Detection (`NEW_STABLE_RELEASE`)
- **GitHub Releases** (`oracle_fdw`, `pg_trickle`, `pg_jis`, `pgbouncer`, `psqlodbc`):
  - Queries GitHub Releases API (`NoRedirect`, bounded `per_page=25`), rejects drafts and prereleases, parses stable tags via extended `external_new_stable_watch.tag_key()` (supporting `vX.Y.Z`, `ORACLE_FDW_X_Y_Z`, `pgbouncer_X_Y_Z`, `REL-XX_XX_XXXX`, and rejecting variant tags such as `REL-18_00_0010-mimalloc`).
  - Requires at least one matching Windows asset (strict regex per item) before reporting a new release.
- **OSGeo PostGIS** (`postgis` PG15–19):
  - Scans `download-cache.osgeo.org/postgis/windows/pg<major>/` (fallback `ftp2.osuosl.org`) using `discover_osgeo_windows_bundles.parse_listing()` and `BUNDLE_ZIP`.
  - Reports `NEW_STABLE_RELEASE` **only** when a newer actual Windows bundle `.zip` exists—preventing false alerts when `postgis/postgis` tags a source release (e.g. `3.7.1` / `3.6.5`) or OSGeo publishes only an `.exe` installer without a `.zip`.
- **CYBERTEC** (`pg_crash`, `pg_show_plans` PG15–18):
  - Scans `repository.cybertec.at/windows/public/<major>/extension/`, excludes git snapshot builds (`-g<sha>`), and compares normalized versions against pinned `upstreamVersion`.

### 3.2 Same-Version SHA-256 / Integrity Drift Detection (`SAME_VERSION_SHA_DRIFT`, `PINNED_ASSET_MISSING`)
- **GitHub Releases**: Checks the exact pinned `releaseTag` + `assetName` for `state == "uploaded"`, `assetId`, `size == originalBytes`, and `digest == "sha256:" + originalSha256`. Any mismatch emits a `high`-severity `SAME_VERSION_SHA_DRIFT` (or `PINNED_ASSET_MISSING`) alert.
- **OSGeo / CYBERTEC**:
  - Fast path: `HEAD` `Content-Length != originalBytes` or HTTP 404 immediately triggers drift/missing alerts.
  - Full integrity path (`--hash-non-github`, enabled on weekly schedule; always enabled for small `<= 5 MiB` CYBERTEC ZIPs): streams the pinned HTTPS URL directly through SHA-256 in memory (never persisting untrusted binaries) and compares both exact byte count and SHA-256 against `originalBytes` / `originalSha256`.

## 4. Trust Boundary & Alerting

- **Strictly read-only**: `permissions: contents: read, issues: write`. All report JSON documents explicitly assert `readOnly: true`, `autoPrAuthorized: false`, `autoMergeAuthorized: false`, `downloadAuthorized: false`, and `publicationAuthorized: false`.
- **Deduplicated Issues**: Findings are hashed into a deterministic 16-char `fingerprint` embedded in the issue body (`Fingerprint: \`<hex>\``). Duplicate open issues are skipped. Drift alerts use a distinct title prefix `[external-watch][DRIFT][<tier>]` so integrity incidents stand out from routine version updates `[external-watch][<tier>]`.
- **Human / Gate Admission**: Creating candidate draft PRs, checking `zipProfile`, verifying per-version license evidence and bundled binary diffs, signing, and publishing remain outside the automated watcher.
