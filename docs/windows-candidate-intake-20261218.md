# Windows extension candidate review (2026-12-18 UTC)

These are source-level reviews, not Windows build results. A candidate in the
[Windows extension landscape](https://pgextwin.github.io/catalog/en/cli.html?status=candidate)
is research only: no effect on the signed download feed, package ledgers, release
authority, or build fleet. Before registering a name, check both repositories'
current identities, build manifests, external distribution ledgers, and open
work for the same extension and upstream aliases. Do not count existing,
separately maintained, or vendor-only work as a new candidate.

## Added to the public research list

| Extension | Source pinned for this review | PostgreSQL evidence (not Windows evidence) | What a Windows x64 pilot would need to prove |
| --- | --- | --- | --- |
| `semver` | [0.43.0 source](https://github.com/theory/pg-semver/tree/4f3f390f6062c252b7e3b74cc3fe3167bda0d68d) · [PostgreSQL license](https://github.com/theory/pg-semver/blob/4f3f390f6062c252b7e3b74cc3fe3167bda0d68d/LICENSE) | [Same-commit Linux AMD64/ARM64 CI](https://github.com/theory/pg-semver/actions/runs/42660084097) passed PG15–19. The workflow excludes Windows. | C/PGXS with no extra native library declared. Reproduce the generated C version header and install SQL; test precedence, indexed comparisons and extension upgrade. |
| `tdigest` | [1.4.7 source](https://github.com/tvondra/tdigest/tree/c0af713163e78fe7d7717559fd4862adcb8162d7) · [PostgreSQL license](https://github.com/tvondra/tdigest/blob/c0af713163e78fe7d7717559fd4862adcb8162d7/LICENSE) | [Tagged Linux matrix](https://github.com/tvondra/tdigest/blob/c0af713163e78fe7d7717559fd4862adcb8162d7/.github/workflows/ci.yml) lists PG15–18; [change log](https://github.com/tvondra/tdigest/blob/c0af713163e78fe7d7717559fd4862adcb8162d7/Changes) records a PG19 branch fix in 1.4.4. This is not proof of 1.4.7 regression success on current PG19. | C/PGXS with no extra native library declared. Validate floating-point behavior under MSVC, percentile and merge parity, and versioned SQL installation and upgrades. |
| `ip4r` | [2.4.3 source](https://github.com/RhodiumToad/ip4r/tree/261341b1a4119226d22c2758f38bf63ac9e3a446) · [PostgreSQL license](https://github.com/RhodiumToad/ip4r/blob/261341b1a4119226d22c2758f38bf63ac9e3a446/LICENSE) | [Same-commit Linux CI](https://github.com/RhodiumToad/ip4r/actions/runs/26880087798) passed PG15–18 and a PG19 development snapshot, not the current PG19 release. | C/PGXS; verify IPv4/IPv6 input/output, range operators, GiST indexes, and fresh versus upgrade installation. |
| `pg_uuidv7` | [1.8.0 source](https://github.com/fboulnois/pg_uuidv7/tree/a1632a27e8de149c5bad4a40e11d0c4a8db41804) · [MPL-2.0](https://github.com/fboulnois/pg_uuidv7/blob/a1632a27e8de149c5bad4a40e11d0c4a8db41804/LICENSE) | [Same-tag Linux CI](https://github.com/fboulnois/pg_uuidv7/actions/runs/45295977958) passed PG15–19. The [release](https://github.com/fboulnois/pg_uuidv7/releases/tag/v1.8.0) quickstart targets Linux, not Windows. | Single C module and PostgreSQL headers; prove UUID/timestamp round trips and timestamp-derived range bounds. Prefer native [`uuidv7()`](https://www.postgresql.org/docs/18/functions-uuid.html) for generation alone on PG18+. Preserve the MPL source and notices if packaging ever proceeds. |
| `hll` | [2.21 source](https://github.com/citusdata/postgresql-hll/tree/2ea763a879b129101eccd7a48639f8da7fbe2354) · [Apache-2.0](https://github.com/citusdata/postgresql-hll/blob/2ea763a879b129101eccd7a48639f8da7fbe2354/LICENSE) · [bundled MurmurHash3 notice](https://github.com/citusdata/postgresql-hll/blob/2ea763a879b129101eccd7a48639f8da7fbe2354/src/MurmurHash3.cpp) | [Release history](https://github.com/citusdata/postgresql-hll/blob/2ea763a879b129101eccd7a48639f8da7fbe2354/CHANGELOG.md) documents PG15, PG16, PG18 and PG19 changes. A PG17-specific result and a full v2.21 matrix were not verified. | C and bundled C++; check generated SQL, MSVC linkage and equivalent hash/sketch/merge results, including stored sketch compatibility. This is approximate distinct counting, separate from tdigest percentiles. |

For these five entries no qualifying public Windows binary was identified in the
reviewed upstream release channels or the current pgextwin distribution
registries. That is not a statement that no third-party build exists. License
labels describe the reviewed **source**, not permission to redistribute a
particular Windows ZIP. No source was patched or built for Windows here.

## Reviewed but not registered

| Extension | Why defer |
| --- | --- |
| `pg_jsonschema` | [v0.3.4](https://github.com/supabase/pg_jsonschema/releases/tag/v0.3.4), [Apache-2.0](https://github.com/supabase/pg_jsonschema/blob/cbe74b570d38aa0c4d42914e7a118bcb3adaee7a/LICENSE). Release Linux packages cover PG15–18, but the [Rust/pgrx 0.16.1 manifest](https://github.com/supabase/pg_jsonschema/blob/cbe74b570d38aa0c4d42914e7a118bcb3adaee7a/Cargo.toml) has no PG19 feature. Revisit with an upstream PG19-capable release and a verifiable Windows build and transitive dependency closure. |
| `periods` | [v1.2.2](https://github.com/xocolatl/periods/tree/971941730312d0ac855afcce4c2be2b1c94fe744), [PostgreSQL license](https://github.com/xocolatl/periods/blob/971941730312d0ac855afcce4c2be2b1c94fe744/LICENSE), needs [`btree_gist`](https://github.com/xocolatl/periods/blob/971941730312d0ac855afcce4c2be2b1c94fe744/periods.control). The tagged [Linux matrix](https://github.com/xocolatl/periods/blob/971941730312d0ac855afcce4c2be2b1c94fe744/.github/workflows/regression.yml) stops at PG15, and the [Windows project](https://github.com/xocolatl/periods/blob/971941730312d0ac855afcce4c2be2b1c94fe744/periods.vcxproj) is v141-era. Revisit if newer stable evidence matches the required majors and system versioning remains a priority. |
| `sqlite_fdw` | [v2.5.0 source](https://github.com/pgspider/sqlite_fdw/tree/8c98f1e556cadb43eac994de5db23ce8f14eba80) · [source license](https://github.com/pgspider/sqlite_fdw/blob/8c98f1e556cadb43eac994de5db23ce8f14eba80/License). The tagged README covers PG15–17 and SQLite 3.46.0. The [Windows project](https://github.com/pgspider/sqlite_fdw/blob/8c98f1e556cadb43eac994de5db23ce8f14eba80/sqlite_fdw.vcxproj) uses v141 and a static vcpkg SQLite library. The [PG18/19 work](https://github.com/pgspider/sqlite_fdw/pull/118) was still open; do not rely on unmerged patches or assume binary compatibility. |
| `icu_ext` | [v1.11.0 source](https://github.com/dverite/icu_ext/tree/707adfc7b96cac212f37bc30aea655df22a66c6f) · [PostgreSQL-style license](https://github.com/dverite/icu_ext/blob/707adfc7b96cac212f37bc30aea655df22a66c6f/LICENSE.md). The README specifies PG11+ with ICU but does not establish an exact PG15–19 matrix. The [Makefile](https://github.com/dverite/icu_ext/blob/707adfc7b96cac212f37bc30aea655df22a66c6f/Makefile) links ICU directly. First establish the EDB Windows ICU ABI, data DLL and notices per PG major, then test representative Unicode operations. |
| `pg_hashids` | The [reviewed upstream commit](https://github.com/iCyberon/pg_hashids/tree/8c404dd86408f3a987a3ff6825ac7e42bd618b98) identifies extension version 1.3 in `pg_hashids.control`, bundles Hashids C, and includes an [MIT license](https://github.com/iCyberon/pg_hashids/blob/8c404dd86408f3a987a3ff6825ac7e42bd618b98/LICENSE). Its README documents tests for 9.5/9.6, not PG15–19; a matching 1.3 upstream release and current matrix were not verified. Prefer better-evidenced candidates first. |

No new CI job or gate is needed. The existing landscape validator, bilingual
Pages projection test, and browser smoke test cover the listings and
their separation from downloadable entries.
