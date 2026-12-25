# External Binary Scheduled Watch Design (`external/direct-get.json` & `external/standalone-get.json`)

## 1. Background & Gap

Prior to this design, pgextwin had two separate read-only monitoring pieces with an operational blind spot:

1. **`.github/workflows/official-windows-watch.yml` (`scripts/watch_official_windows_builds.py`)**:
   - Scheduled weekly (`0 2 * * 1`), strictly read-only.
   - Covers only the **53 self-built extensions** (`packages/*.json`) to detect when an upstream project begins publishing official Windows builds, expands PG coverage, or catches up in version.
   - Does **not** monitor already-admitted external/standalone records in `external/direct-get.json` (23 records) or `external/standalone-get.json` (3 records).
2. **`scripts/external_new_stable_watch.py`**:
   - Manual-only (no scheduled workflow).
   - GitHub-only and limited to `external/discovery-providers-v1.json` (did not cover `standalone-get.json` items `pgbouncer`/`psqlodbc`, `pg_jis`, CYBERTEC `pg_crash`/`pg_show_plans`, or OSGeo `postgis`, nor same-version SHA-256 drift on pinned catalog records).

As a result, pinned external records drifted behind upstream releases (`pg_trickle`, `pgbouncer`, `psqlodbc`) and silent upstream in-place re-rolls (such as OSGeo PostGIS 3.7.0 re-rolls) were only discovered when E2E tests failed or during manual audits.

---

## 2. Architecture & Tiered Schedule

We extend `scripts/external_new_stable_watch.py` (`tag_key` support for `pgbouncer_X_Y_Z` and `REL-XX_YY_ZZZZ` excluding `-mimalloc`) and add a dedicated read-only watcher (`scripts/watch_external_binaries.py`) driven by a dual-schedule workflow (`.github/workflows/external-binary-watch.yml`).

`external/direct-get.json` and `external/standalone-get.json` are read directly as the single source of truth—no duplicate baseline ledger is introduced.

| Tier | Schedule (UTC) | Scope | Byte Verification Mode | Rationale |
| --- | --- | --- | --- | --- |
| **Daily (`--tier daily`)** | `20 3 * * *` (03:20 UTC daily) | High-frequency families: `pg_trickle` (`direct-get.json`), `psqlodbc` (`standalone-get.json`) | GitHub API `size` + `sha256:` digest check (fast, zero large binary downloads) | Frequent upstream security/feature releases require 24h detection latency without hammering slower vendor directories. |
| **Weekly (`--tier all --verify-bytes`)** | `30 2 * * 1` (Monday 02:30 UTC) | All 26 records across `direct-get.json` (23) + `standalone-get.json` (3): `oracle_fdw`, `pg_trickle`, `pg_crash`, `postgis`, `pg_show_plans`, `pg_jis`, `pgbouncer`, `psqlodbc` | GitHub API `size` + `sha256:` digest (plus streaming fallback if digest absent), CYBERTEC full streaming SHA-256, OSGeo HEAD `Content-Length` + full streaming SHA-256 | Catches both new stable releases and silent same-version in-place re-rolls (e.g., OSGeo bundle rebuilds) across every external provider. |

---

## 3. Detection Categories & False-Positive Exclusions

| Change Type | Severity | Trigger Condition |
| --- | --- | --- |
| `SAME_VERSION_SHA_DRIFT` | `critical` | Pinned URL or GitHub Release asset changed `size`, `sha256` digest, or `assetId` while keeping the same version/tag. Issue title prefixed with `[external-binary-watch][DRIFT]`. |
| `PINNED_ASSET_MISSING` | `critical` | Pinned URL returned HTTP 404/410, or pinned GitHub Release/asset disappeared or is no longer `uploaded`. |
| `NEW_STABLE_RELEASE` | `actionable` | Upstream published a newer stable Windows binary release strictly greater than the pinned `upstreamVersion`. |
| `PG_COVERAGE_EXPANDED` | `actionable` | An existing external extension added a new active PostgreSQL major (`15`–`19`) beyond pinned records. |

### False-Positive Exclusions
- **Prereleases & drafts**: Always ignored (`draft == false` and `prerelease == false`; `tag_key` rejects `-rc`, `-beta`, `-alpha`, etc.).
- **`psqlodbc` `-mimalloc` variants**: `REL-18_00_0010-mimalloc` is rejected by `PSQLODBC` regex (`REL-([0-9]+_[0-9]+_[0-9]+)\Z`); only standard `REL-XX_YY_ZZZZ` releases with `psqlodbc_x64.msi` / `psqlodbc_x86.msi` are evaluated.
- **OSGeo PostGIS Winnie buildbot snapshots**: Only canonical `https://download-cache.osgeo.org/postgis/windows/pg{15..19}/` `postgis-bundle-pg{NN}-{ver}x64.zip` official bundles are scanned. `winnie.postgis.net` buildbot PostGIS-only ZIPs (`postgis-pgNN-binaries-*w64.zip`) are explicitly excluded.
- **CYBERTEC git snapshots**: Filenames matching `-g[0-9a-f]{7,}` are excluded via `watch_official_windows_builds.parse_cybertec_directory`.

---

## 4. Security & Trust Boundary

- **Permissions**: `contents: read` and `issues: write` only. No `contents: write`, `pull-requests: write`, `id-token: write`, `gh pr create`, or `git push`.
- **Report flags**: Every JSON report (`pgextwin-external-binary-watch-report/v1`) sets `readOnly: true`, `downloadAuthorized: false`, `publicationAuthorized: false`, `autoPrAuthorized: false`, `autoSwitchAuthorized: false`.
- **Issue deduplication**: Issues include a deterministic 16-hex `Fingerprint: \`<hash>\`` computed from normalized findings; existing open issues with the same fingerprint suppress duplicates.
- **Human-gated intake**: Every alert directs operators through the 5 manual gates (official provenance, real download SHA-256/size + `zipProfile`/MSI check, per-version license & bundled dependency diff, cross-channel check, and candidate draft PR review) before any catalog pin is updated.
