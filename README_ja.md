# pgextwin · 非公開プレビュー

## 非収録

- PGroonga (pgroonga) — 対象Windows ZIPの同梱依存物について、正確なソース版とライセンス通知の結び付けを確認できていません。次のリリースでの上流対応を待っています。（最終確認日: 2026-12-21） <https://pgroonga.github.io/>
- pg_lockout (pg_lockout) — CYBERTECのPG17向け公式ZIPは確認済みです。対象バイナリのライセンスと通知について供給元の書面回答を待っています。（最終確認日: 2026-12-21） <https://www.cybertec-postgresql.com/>
- pg_prohibit_commands (pg_prohibit_commands) — CYBERTECのPG17向け公式ZIPは確認済みです。対象バイナリのライセンスと通知について供給元の書面回答を待っています。（最終確認日: 2026-12-21） <https://www.cybertec-postgresql.com/>
- pgAgent (pgagent) — 上流はpgAgentの廃止方針を公表しています。審査したWindowsインストーラー全体と同梱の補助EXE 3本についても、適用条件と通知を確定できていません。（最終確認日: 2026-12-21） <https://github.com/pgadmin-org/pgagent>
- EDB Language Pack (edb_language_pack) — Windows向けの公式一覧ではPG15は3.13-2、PG16は4.12-2です。各配布物の条件・通知は未確認です。PG17～19向けWindows一括版は一覧にありません。（最終確認日: 2026-12-21） <https://www.enterprisedb.com/docs/language_pack/latest/>
- ASP Bluefin (asp_bluefin) — 審査した1.7.0-1同梱のEnterpriseDB Limited Use License 2.10は利用を内部の非商用評価に限り、配布を禁止します。他の版や配布形態には一般化しません。（最終確認日: 2026-12-21） <https://www.enterprisedb.com/docs/pg_extensions/advanced_storage_pack/>
- PostgreSQL 本体・マイナー更新用インストーラー (postgresql_minor_updates) — PostgreSQLサーバー本体とその更新は拡張機能カタログの対象外です。（最終確認日: 2026-12-21） <https://www.postgresql.org/support/versioning/>
- EDB 商用ツール (edb_commercial_tools) — 審査対象としたPEMやMigration Toolkitは、利用者登録等を前提とする商用品のため扱いません。（最終確認日: 2026-12-21） <https://www.enterprisedb.com/docs/pem/latest/>
- semver (semver) — Windows/MSVCでの宣言と整数境界の上流修正待ちです。（最終確認日: 2026-12-21） <https://github.com/theory/pg-semver>
- pg_uuidv7 (pg_uuidv7) — 審査したリリースにはソース配布がありますが、対象PGメジャーのWindows配布物は検証できていません。PG18以降の組み込み関数は拡張機能全体の代替とは限りません。（最終確認日: 2026-12-21） <https://github.com/fboulnois/pg_uuidv7>
- postgresql-hll (hll) — 審査したソース版は対象にできますが、Windowsでのビルド・集計動作とMurmurHash等の同梱通知を照合していません。（最終確認日: 2026-12-21） <https://github.com/citusdata/postgresql-hll>
- pg_jsonschema (pg_jsonschema) — 審査した版のpgrx構成にPG19機能がなく、公式成果物のWindows対象範囲も確認できません。（最終確認日: 2026-12-21） <https://github.com/supabase/pg_jsonschema>
- periods (periods) — 上流のソースタグv1.2.3にはPG18向けLinux検証の記載がありますが、Windowsでの動作とbtree_gist依存、PG19対応は未確認です。（最終確認日: 2026-12-21） <https://github.com/xocolatl/periods>
- sqlite_fdw (sqlite_fdw) — 審査版でPG18/19の上流対応が確定せず、WindowsビルドとSQLite依存の来歴も未検証です。（最終確認日: 2026-12-21） <https://github.com/pgspider/sqlite_fdw>
- icu_ext (icu_ext) — 上流v1.11.0にはPG19対応が明記されています。Windowsで使用するICUのライブラリ・データ・通知と互換性は未確認です。（最終確認日: 2026-12-21） <https://github.com/dverite/icu_ext>
- pg_hashids (pg_hashids) — 審査した未タグの1.3ソースと上流タグv1.2.1は区別しています。組み込みHashids Cには別のMIT通知があり、対象PGメジャーのWindowsビルドは未確認です。（最終確認日: 2026-12-21） <https://github.com/iCyberon/pg_hashids>
- sslutils (sslutils) — ルートのライセンスとCソースの表記が一致しないため、この版のWindowsバイナリは次の構成に収録しません。再配布条件は権利者に確認中です。（最終確認日: 2026-12-21） <https://github.com/EnterpriseDB/sslutils>
- file_textarray_fdw (file_textarray_fdw) — PG15～19向けソースのMETA.jsonにはPostgreSQL Licenseとありますが、対象版のライセンス本文が確認できず、上流の回答を待っています。Windows配布物も未検証です。（最終確認日: 2026-12-21） <https://github.com/adunstan/file_text_array_fdw>
- PL/.NET (pldotnet) — 公開RCの上流配布はLinux向けで、Windowsパッケージは未提供と明記されています。（最終確認日: 2026-12-21） <https://github.com/Brick-Abode/pldotnet>
- TimescaleDB Toolkit (timescaledb_toolkit) — ToolkitのTimescale Licenseは未改変の単体配布と派生物を区別します。想定する独自Windowsビルド・変更・梱包に適用できる条件は確認できていません。（最終確認日: 2026-12-21） <https://github.com/timescale/timescaledb-toolkit>
- plpgsql_sec (plpgsql_sec) — CYBERTECのPG15–18向け公式Windows ZIPは実取得済みですが、対象バイトの適用条件とCommunity PostgreSQL互換性を確認できていません。（最終確認日: 2026-12-21） <https://www.cybertec-postgresql.com/en/products/plpgsql_sec-encrypt-source-code/>
- pg_statsinfo（NTT） (pg_statsinfo) — 上流18.0の要件はPG18とRHEL/Rocky Linuxです。Windows向け常駐プロセスとOS統計取得は未検証です。（最終確認日: 2026-12-21） <https://github.com/ossc-db/pg_statsinfo>
- DocumentDB (documentdb) — ベンダー現行パッケージはLinux PG17/18向けで、Windowsでの評価手段はDockerです。標準Windows PostgreSQLに追加する独立DLLの依存とABIは未実証です。（最終確認日: 2026-12-21） <https://github.com/documentdb/documentdb>
- Citus（Microsoft） (citus) — 公式のCitus 15配布手順はPG19のLinuxパッケージまたはDockerであり、標準Windowsの分散構成は実証できていません。（最終確認日: 2026-12-21） <https://github.com/citusdata/citus>
- pg_similarity (pg_similarity) — 公開タグ1.0はPG19ヘッダーでコンパイルできず、未タグの上流HEADでも公式回帰5件中1件が失敗しました。（最終確認日: 2026-12-21） <https://github.com/eulerto/pg_similarity>
- pg_mooncake (pg_mooncake) — 公式v0.3はPG18のLinuxコンテナ経路です。Moonlink、pg_duckdbおよびDuckDB用拡張が標準Windows上で連携する原本・ABIを確認できません。（最終確認日: 2026-12-21） <https://github.com/Mooncake-Labs/pg_mooncake>
- pgsodium (pgsodium) — v3.1.11のZIPはソースで、標準Windows上のlibsodiumとの動作経路は未確認です。Supabaseは同社環境で非推奨化予定と案内しています。（最終確認日: 2026-12-21） <https://github.com/michelp/pgsodium/blob/v3.1.11/LICENSE>
- pgvecto.rs（vectors） (vectors) — v0.4.0はLinux・macOS・FreeBSD以外でコンパイルを明示的に拒否し、プロセス間通信もUnixソケットに依存するため、ネイティブWindows非対応です。上流は後継のVectorChordを案内しています。（最終確認日: 2026-12-21） <https://github.com/tensorchord/pgvecto.rs>
- pg_net (pg_net) — v0.20.5はLinux、macOS、一部BSD向けのイベント処理のみを実装し、ネイティブWindowsではコンパイルが停止します。（最終確認日: 2026-12-21） <https://github.com/supabase/pg_net>

## 公式配布物の確認対象

- TimescaleDB (timescaledb) — pgextwin では Apache-2.0 のみの自前ビルド（-DAPACHE_ONLY=1）を提供しています。上流公式の Windows リリースは、非 OSI ライセンスの TSL バイナリ（timescaledb-tsl-*.dll）を同梱し、ZIP 内に LICENSE/NOTICE が含まれない等の理由から不採用としています。TSL 機能が必要な場合は、TSL 同梱の公式リリース URL から直接取得してください。 <https://github.com/timescale/timescaledb/releases>
- HypoPG (hypopg) — 上流公式 Windows バイナリは 1.4.1（PG 10–16）で止まっているため、ダウングレードを避けて pgextwin 自前ビルド（PG 15–19）を提供しています。 <https://github.com/HypoPG/hypopg/releases>
- pg_qualstats (pg_qualstats) — 上流公式 Windows バイナリは 2.1.1（PG 10–16）で止まっているため、ダウングレードを避けて pgextwin 自前ビルド（PG 15–19）を提供しています。 <https://github.com/powa-team/pg_qualstats/releases>
- pg_permissions (pg_permissions) — CYBERTEC 公式 Windows バイナリ（1.4.1、PG 15–18）が pgextwin 自前ビルド（PG 15–19）より旧版のため、公式版が追いつくまで自前ビルドを提供しています。 <https://repository.cybertec.at/windows/public/>
- pg_squeeze (pg_squeeze) — CYBERTEC 公式 Windows バイナリ（1.9.1、PG 15–18）が pgextwin 自前ビルド（PG 15–19）より旧版のため、公式版が追いつくまで自前ビルドを提供しています。 <https://repository.cybertec.at/windows/public/>

## 中央ビルド候補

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

[English](README.md)
