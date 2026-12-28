# pgextwin Catalog

Catalog and command-line tools for locating and verifying PostgreSQL extension archives for Windows x64. [日本語](README_ja.md)
The Catalog distinguishes central builds from original packages supplied by an external provider. Use the signed Catalog to select a PostgreSQL major and verify before installing. See the [CLI contract](tools/registry-v1/README.md) for the commands, JSON output, and exit codes.
## Local checks

## Non-included

- PGroonga (pgroonga) — The exact bundled source versions and license notices for the reviewed Windows ZIPs have not been fully established. Upstream plans to address them in a future release. (Last checked: 2026-12-21) <https://pgroonga.github.io/>
- pg_lockout (pg_lockout) — CYBERTEC lists the reviewed PostgreSQL 17 Windows ZIP. Written confirmation of its binary license and notices is pending. (Last checked: 2026-12-21) <https://www.cybertec-postgresql.com/>
- pg_prohibit_commands (pg_prohibit_commands) — CYBERTEC lists the reviewed PostgreSQL 17 Windows ZIP. Written confirmation of its binary license and notices is pending. (Last checked: 2026-12-21) <https://www.cybertec-postgresql.com/>
- pgAgent (pgagent) — Upstream has announced the discontinuation of pgAgent. Terms and notices for the reviewed Windows installer and its three helper executables remain unverified. (Last checked: 2026-12-21) <https://github.com/pgadmin-org/pgagent>
- EDB Language Pack (edb_language_pack) — The official Windows list shows 3.13-2 for PostgreSQL 15 and 4.12-2 for PostgreSQL 16. The terms and notices for those installers remain unverified. No combined Windows package for PostgreSQL 17–19 appears on that list. (Last checked: 2026-12-21) <https://www.enterprisedb.com/docs/language_pack/latest/>
- ASP Bluefin (asp_bluefin) — The EnterpriseDB Limited Use License 2.10 found in the evaluated 1.7.0-1 build limits use to internal evaluation for non-commercial purposes and bars distribution. This is not a conclusion about other builds. (Last checked: 2026-12-21) <https://www.enterprisedb.com/docs/pg_extensions/advanced_storage_pack/>
- PostgreSQL server installers and minor updates (postgresql_minor_updates) — The PostgreSQL server and its updates are outside the extension catalog's scope. (Last checked: 2026-12-21) <https://www.postgresql.org/support/versioning/>
- EDB commercial tools (edb_commercial_tools) — The evaluated PEM and Migration Toolkit offerings are outside scope because they are commercial tools that require provider registration or access. (Last checked: 2026-12-21) <https://www.enterprisedb.com/docs/pem/latest/>
- semver (semver) — A Windows/MSVC declaration fix and integer-range handling remain unresolved upstream. (Last checked: 2026-12-21) <https://github.com/theory/pg-semver>
- pg_uuidv7 (pg_uuidv7) — The reviewed release provides source distributions. Windows deliverables for the target majors have not been verified. PostgreSQL's built-in UUIDv7 function does not necessarily replace the whole extension. (Last checked: 2026-12-21) <https://github.com/fboulnois/pg_uuidv7>
- postgresql-hll (hll) — A source release is available, but Windows builds, aggregation behavior and bundled notices such as MurmurHash have not been verified. (Last checked: 2026-12-21) <https://github.com/citusdata/postgresql-hll>
- pg_jsonschema (pg_jsonschema) — The reviewed pgrx configuration has no PostgreSQL 19 feature, and official Windows coverage has not been established. (Last checked: 2026-12-21) <https://github.com/supabase/pg_jsonschema>
- periods (periods) — Upstream source tag v1.2.3 lists PostgreSQL 18 in its Linux test matrix. Windows compatibility, the btree_gist dependency and PostgreSQL 19 support are not yet verified. (Last checked: 2026-12-21) <https://github.com/xocolatl/periods>
- sqlite_fdw (sqlite_fdw) — Upstream PostgreSQL 18/19 support is not established for the reviewed version; Windows builds and SQLite provenance are also unverified. (Last checked: 2026-12-21) <https://github.com/pgspider/sqlite_fdw>
- icu_ext (icu_ext) — Upstream v1.11.0 documents PostgreSQL 19 compatibility. The Windows ICU library, data, notices and ABI remain unverified. (Last checked: 2026-12-21) <https://github.com/dverite/icu_ext>
- pg_hashids (pg_hashids) — The reviewed untagged 1.3 source is distinct from the upstream v1.2.1 tag. Bundled Hashids C carries a separate MIT notice, and Windows builds for the target PostgreSQL majors remain unverified. (Last checked: 2026-12-21) <https://github.com/iCyberon/pg_hashids>
- sslutils (sslutils) — This Windows build is not included in the next catalog while the rights holder clarifies the difference between the root license and the C source notice. (Last checked: 2026-12-21) <https://github.com/EnterpriseDB/sslutils>
- file_textarray_fdw (file_textarray_fdw) — The PostgreSQL 15–19 source branches declare the PostgreSQL License in META.json, but the full terms for the reviewed versions are not established. An upstream reply is pending and Windows packages remain unverified. (Last checked: 2026-12-21) <https://github.com/adunstan/file_text_array_fdw>
- PL/.NET (pldotnet) — The published RC documents Linux packaging and explicitly says it is not packaged for Windows. (Last checked: 2026-12-21) <https://github.com/Brick-Abode/pldotnet>
- TimescaleDB Toolkit (timescaledb_toolkit) — The Toolkit uses the Timescale License, which distinguishes unmodified standalone distribution and derivative works. The planned Windows build and packaging have not been cleared. (Last checked: 2026-12-21) <https://github.com/timescale/timescaledb-toolkit>
- plpgsql_sec (plpgsql_sec) — The four CYBERTEC Windows ZIPs for PG15–18 were retrieved. Terms covering those binaries and compatibility with Community PostgreSQL have not been established. (Last checked: 2026-12-21) <https://www.cybertec-postgresql.com/en/products/plpgsql_sec-encrypt-source-code/>
- pg_statsinfo (pg_statsinfo) — Upstream 18.0 lists PG18 and RHEL/Rocky Linux. Its agent and OS measurements are unverified on native Windows. (Last checked: 2026-12-21) <https://github.com/ossc-db/pg_statsinfo>
- DocumentDB (documentdb) — Vendor packages target Linux PG17/18; Docker is the Windows evaluation route. A native Community PostgreSQL ABI and dependency set have not been demonstrated. (Last checked: 2026-12-21) <https://github.com/documentdb/documentdb>
- Citus (citus) — The current Citus distribution instructions use PG19 Linux packages or Docker. Native Windows coordinator/worker support has not been demonstrated. (Last checked: 2026-12-21) <https://github.com/citusdata/citus>
- pg_similarity (pg_similarity) — Release 1.0 does not compile with PG19 headers. An untagged upstream revision builds but fails one of the five upstream regressions. (Last checked: 2026-12-21) <https://github.com/eulerto/pg_similarity>
- pg_mooncake (pg_mooncake) — The reference for v0.3 uses a Linux PG18 container. Native standard Windows binaries and ABI for Moonlink, pg_duckdb and the DuckDB-side extension are not verified. (Last checked: 2026-12-21) <https://github.com/Mooncake-Labs/pg_mooncake>
- pgsodium (pgsodium) — The v3.1.11 ZIP contains source. A standard Windows module and libsodium ABI are not verified. Supabase flags it for deprecation on its platform. (Last checked: 2026-12-21) <https://github.com/michelp/pgsodium/blob/v3.1.11/LICENSE>
- pgvecto.rs (vectors) (vectors) — Version 0.4.0 explicitly rejects compilation outside Linux, macOS, and FreeBSD and uses Unix sockets for process communication. It does not support native Windows. Upstream points to VectorChord as its successor. (Last checked: 2026-12-21) <https://github.com/tensorchord/pgvecto.rs>
- pg_net (pg_net) — Version 0.20.5 implements event loops for Linux, macOS, and some BSD systems only. Native Windows compilation stops. (Last checked: 2026-12-21) <https://github.com/supabase/pg_net>

## Official builds under observation

- TimescaleDB (timescaledb) — pgextwin provides Apache-2.0-only self-built binaries (-DAPACHE_ONLY=1). Official Windows releases are not adopted because they bundle TSL binaries (timescaledb-tsl-*.dll) under a non-OSI license and omit LICENSE/NOTICE files in the ZIP, among other unresolved provenance/notice issues. If you need TSL features, obtain the TSL-bundled official release from TimescaleDB GitHub Releases. <https://github.com/timescale/timescaledb/releases>
- HypoPG (hypopg) — Official Windows binaries stop at 1.4.1 (PG 10–16); pgextwin provides newer self-built binaries (PG 15–19) to avoid downgrading. <https://github.com/HypoPG/hypopg/releases>
- pg_qualstats (pg_qualstats) — Official Windows binaries stop at 2.1.1 (PG 10–16); pgextwin provides newer self-built binaries (PG 15–19) to avoid downgrading. <https://github.com/powa-team/pg_qualstats/releases>
- pg_permissions (pg_permissions) — CYBERTEC official Windows binaries are older (1.4.1, PG 15–18) than pgextwin's self-built release (PG 15–19); kept on self-built binaries until official builds catch up. <https://repository.cybertec.at/windows/public/>
- pg_squeeze (pg_squeeze) — CYBERTEC official Windows binaries are older (1.9.1, PG 15–18) than pgextwin's self-built release (PG 15–19); kept on self-built binaries until official builds catch up. <https://repository.cybertec.at/windows/public/>

## Central extensions

- anon · PG 15, 16, 17, 18, 19
- credcheck · PG 15, 16, 17, 18, 19
- duckdb_fdw · PG 15, 16, 17, 18, 19
- h3 · PG 15, 16, 17, 18, 19
- http · PG 15, 16, 17, 18, 19
- hypopg · PG 15, 16, 17, 18, 19
- index_advisor · PG 15, 16, 17, 18, 19
- ip4r · PG 15, 16, 17, 18, 19
- odbc_fdw · PG 15, 16, 17, 18, 19
- orafce · PG 15, 16, 17, 18, 19
- pg_background · PG 15, 16, 17, 18, 19
- pg_bigm · PG 15, 16, 17, 18, 19
- pg_bulkload · PG 18
- pg_cron · PG 15, 16, 17, 18, 19
- pg_dbms_metadata · PG 15, 16, 17, 18, 19
- pg_failover_slots · PG 15, 16, 17, 18
- pg_hint_plan · PG 15, 16, 17, 18, 19
- pg_incremental · PG 15, 16, 17, 18, 19
- pg_ivm · PG 15, 16, 17, 18, 19
- pg_jobmon · PG 15, 16, 17, 18, 19
- pg_partman · PG 15, 16, 17, 18, 19
- pg_permissions · PG 15, 16, 17, 18, 19
- pg_profile · PG 15, 16, 17, 18, 19
- pg_qualstats · PG 15, 16, 17, 18, 19
- pg_repack · PG 15, 16, 17, 18, 19
- pg_show_plans · PG 15, 16, 17, 18, 19
- pg_squeeze · PG 15, 16, 17, 18, 19
- pg_stat_monitor · PG 15, 16, 17, 18, 19
- pg_statviz · PG 15, 16, 17, 18, 19
- pg_store_plans · PG 15, 16, 17, 18
- pg_textsearch · PG 17, 18, 19
- pg_tle · PG 15, 16, 17, 18, 19
- pg_track_settings · PG 15, 16, 17, 18, 19
- pg_variables · PG 15, 16, 17, 18
- pg_wait_sampling · PG 15, 16, 17, 18, 19
- pgaudit · PG 15, 16, 17, 18, 19
- pgbouncer_fdw · PG 15, 16, 17, 18, 19
- pgfaceting · PG 15, 16, 17, 18, 19
- pgfr_analyze · PG 15, 16, 17, 18
- pgfr_record · PG 15, 16, 17, 18
- pglogical · PG 15, 16, 17, 18, 19
- pgmq · PG 15, 16, 17, 18, 19
- pgq · PG 15, 16, 17, 18, 19
- pgsentinel · PG 15, 16, 17, 18, 19
- pgtap · PG 15, 16, 17, 18, 19
- pgtt · PG 15, 16, 17, 18, 19
- pguint · PG 15, 16, 17, 18, 19
- plan_filter · PG 15, 16, 17, 18
- pldebugger · PG 15, 16, 17, 18, 19
- pllua · PG 16
- plpgsql_check · PG 15, 16, 17, 18, 19
- powa · PG 15, 16, 17, 18, 19
- q3c · PG 15, 16, 17, 18, 19
- roaringbitmap · PG 15, 16, 17, 18, 19
- rum · PG 15, 16, 17, 18, 19
- safeupdate · PG 15, 16, 17, 18, 19
- set_user · PG 15, 16, 17, 18, 19
- system_stats · PG 15, 16, 17, 18, 19
- tdigest · PG 15, 16, 17, 18, 19
- timescaledb · PG 16, 17, 18
- timeseries · PG 15, 16, 17, 18
- vector · PG 15, 16, 17, 18, 19
- wal2json · PG 15, 16, 17, 18, 19


Run `python3 tools/registry-v1/test_contract.py` for the registry/serializer checks. With the SDK selected by `global.json`, run `dotnet build dotnet/PgExtWin.slnx` and `dotnet run --project dotnet/tests/PgExtWin.Contract.Tests` for the CLI checks.

Production distribution requires an approved registry, the signed feed from the pinned repository, and a release whose output bytes and offline verification material have been independently checked. Do not publish local test data as the catalog feed.

## License

First-party Catalog software and documentation use the [PostgreSQL License](LICENSE).
See [third-party notices](THIRD-PARTY-NOTICES.md) for dependency terms. Each distributed extension retains its own license and notices.
