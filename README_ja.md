# pgextwin カタログ — Windows x64 向け PostgreSQL 拡張機能

[English](README.md) | 日本語

PostgreSQL 15〜19 対応の **53 拡張機能の非公式 Windows x64 バイナリ**を探す場合は、[pgextwin の日本語カタログ](https://pgextwin.github.io/catalog/ja/)をご利用ください。[pgextwin Windows CLI](https://pgextwin.github.io/catalog/ja/cli.html) を使えば、pgextwin 独自ビルドに加えて外部提供元のパッケージ（PostGIS／pgRouting バンドル、`oracle_fdw`、`pg_trickle`、PgBouncer、psqlODBC など）も CLI 一つでまとめて取得できます。

このリポジトリは、サイトに掲載するダウンロード情報を管理しています。**ZIPファイルの配布先ではありません。** pgextwin独自ビルドの最新バイナリとリリースノートは、拡張機能名付きタグで[中央buildリポジトリのReleases](https://github.com/pgextwin/build/releases)に公開されます。過去の独自ビルドはアーカイブ済みの個別リポジトリに残っています。外部成果物は元の配布先を維持しているため、カタログのバージョン別リンクをご利用ください。

絞り込んだ一覧を共有するには、条件を選んだあとでページのURLをコピーしてください。日英を切り替えても絞り込み条件と開いていたパッケージは引き継がれます。説明文が翻訳されているため、キーワード検索の結果は言語によって異なる場合があります。

## 拡張機能名の命名規則

pgextwin の拡張機能名は、上流リポジトリ名ではなく PostgreSQL の拡張機能名（`CREATE EXTENSION` 名・`.control` ファイル名）に合わせています（例: 上流 `pgsql-http` → `http`、`pgvector` → `vector`、`pg_roaringbitmap` → `roaringbitmap`、`pg_timeseries` → `timeseries`）。拡張機能名と上流リポジトリ名が異なるもののみ、サイトや build README で `（上流: <名前>）` として上流名を併記しています。

## 配布元と詳しい検証情報

利用者向けの配布元は、公式・コミュニティによる **external** と、参考ビルド・
独自ビルドを含む **pgextwin** の2種類に分類しています。CLIはpgextwinの成果物には
署名付きCatalogフィードを、外部成果物にはバージョンごとのライセンス確認と
原本の照合情報がそろった記録を使います。参照したソース、来歴、参考ビルドの選択、
採用・不採用の理由、依存関係、検証の証跡は
[外部成果物の調査・選択方針](docs/issue-112-external-windows-sources.md)にまとめています。

## Windows CLIでパッケージを取得する

Windows CLI v0.8.2（Native AOT 単一バイナリ）では、統一署名付きカタログフィードv4を使い、PostgreSQLが入っていないPCでも拡張機能、空間拡張バンドル（PostGIS／pgRouting）、ツール（PgBouncer）、ドライバー（psqlODBC）を検索して取得できます。

- **一括取得（おすすめ）**: `pgextwin download-all --pg 18` で PostgreSQL 18 対応の pgextwin 配布拡張機能 ZIP をまとめて取得できます（全対応バージョンは `--pg all`）。外部提供元の拡張機能 ZIP をまとめて取得する場合は `pgextwin download-all --source external --pg 18 --category extensions` を使います。
- **個別取得・バージョン指定**: 外部提供元のパッケージは `pgextwin download oracle_fdw --source external --pg 18`（バージョン指定は `--version 2.9.0` を追加）や `pgextwin download postgis --source external --pg 19`、pgextwin 配布の個別拡張機能は `pgextwin download vector --source pgextwin --pg 18` で取得できます。

ファイルを保存する前に、SHA-256と正確なバイト数を照合します。

[CLIガイドと対応状況](https://pgextwin.github.io/catalog/ja/cli.html) ·
[ダウンロード手順](docs/issue-112-public-external-original-get.md) ·
[CLIのリリース一覧](https://github.com/pgextwin/catalog/releases)

<!-- BEGIN:not-included-section -->
## 対応しない拡張機能・パッケージ

以下の項目は pgextwin のダウンロード一覧とは別枠で掲載しています。上流公式の配布物が必要な場合は、各公式リンクから直接ご確認ください。

### CLI 非対応

ライセンス根拠の未解決、再配布制限、またはプロジェクトの対象範囲外であることから、pgextwin CLI では取得できない拡張機能・パッケージです。

| 対象 | 公式 URL | 判断理由 |
| --- | --- | --- |
| PGroonga | [PGroonga 公式 GitHub Releases](https://github.com/pgroonga/pgroonga/releases) | PGroonga 4.1.1 の PGP 署名は検証済みですが、同梱 MRuby コンポーネント（LEGAL 内の mruby-file-stat 等）のライセンス根拠が未解決のため CLI 対象から分離しています。 |
| pg_lockout | [CYBERTEC 公式 Windows リポジトリ](https://repository.cybertec.at/windows/public/) | 対象の Windows パッケージのライセンス根拠を確認できていません。 |
| pg_prohibit_commands | [CYBERTEC 公式 Windows リポジトリ](https://repository.cybertec.at/windows/public/) | 対象の Windows パッケージのライセンス根拠を確認できていません。 |
| pgAgent 4.2.3-1 | [pgAdmin / pgAgent 公式ドキュメント](https://www.pgadmin.org/docs/pgadmin4/latest/pgagent.html) | ソースには PostgreSQL License が適用されますが、インストーラー全体の利用条件が確認できず、同梱の補助 EXE 3 本もライセンスを確認できるソースの版に紐づけられませんでした。 |
| EDB Language Pack 3.13-1 / 4.12-1 | [EDB 公式ダウンロードページ](https://www.enterprisedb.com/downloads/postgres-postgresql-downloads) | パッケージ全体の利用条件が確認できず、第三者ライセンスの通知にも OpenSSL、SQLite、MSVC ランタイム、pip 同梱ライブラリの記載がありません。 |
| ASP Bluefin 1.7.0-1 | [EDB 公式ダウンロードページ](https://www.enterprisedb.com/downloads/postgres-postgresql-downloads) | 同梱の EnterpriseDB Limited Use License 2.10 は社内での非商用評価に利用を限り、配布を禁止しています。 |
| PostgreSQL のマイナーアップデート用インストーラー | [PostgreSQL 公式 Windows ダウンロード](https://www.postgresql.org/download/windows/) | PostgreSQL サーバー本体およびマイナーアップデート用インストーラーは pgextwin の対象外です。 |
| EDB の商用ツール | [EDB 公式ダウンロード](https://www.enterprisedb.com/downloads) | PEM、Migration Toolkit など、EDB への登録が必要な商用ツールは pgextwin の取得対象外です。 |

### 公式ビルド不採用（pgextwin 自前ビルドで提供中）

上流公式の Windows バイナリが存在するものの、ライセンス構成やバージョン・対応 PG 範囲の理由から公式ビルドを採用せず、pgextwin 自前ビルドを提供している拡張機能です。

| 対象 | 公式 URL | 判断理由 |
| --- | --- | --- |
| TimescaleDB | [TimescaleDB 公式 GitHub Releases（TSL 同梱）](https://github.com/timescale/timescaledb/releases) | pgextwin では Apache-2.0 のみの自前ビルド（-DAPACHE_ONLY=1）を提供しています。上流公式の Windows リリースは、非 OSI ライセンスの TSL バイナリ（timescaledb-tsl-*.dll）を同梱し、ZIP 内に LICENSE/NOTICE が含まれない等の理由から不採用としています。TSL 機能が必要な場合は、TSL 同梱の公式リリース URL から直接取得してください。 |
| HypoPG | [HypoPG 公式 GitHub Releases](https://github.com/HypoPG/hypopg/releases) | 上流公式 Windows バイナリは 1.4.1（PG 10–16）で止まっているため、ダウングレードを避けて pgextwin 自前ビルド（PG 15–19）を提供しています。 |
| pg_qualstats | [pg_qualstats 公式 GitHub Releases](https://github.com/powa-team/pg_qualstats/releases) | 上流公式 Windows バイナリは 2.1.1（PG 10–16）で止まっているため、ダウングレードを避けて pgextwin 自前ビルド（PG 15–19）を提供しています。 |
| pg_permissions | [CYBERTEC 公式 Windows リポジトリ](https://repository.cybertec.at/windows/public/) | CYBERTEC 公式 Windows バイナリ（1.4.1、PG 15–18）が pgextwin 自前ビルド（PG 15–19）より旧版のため、公式版が追いつくまで自前ビルドを提供しています。 |
| pg_squeeze | [CYBERTEC 公式 Windows リポジトリ](https://repository.cybertec.at/windows/public/) | CYBERTEC 公式 Windows バイナリ（1.9.1、PG 15–18）が pgextwin 自前ビルド（PG 15–19）より旧版のため、公式版が追いつくまで自前ビルドを提供しています。 |
<!-- END:not-included-section -->

## 確認できる情報

- 利用中のPostgreSQLメジャーバージョン向けの公開状況
- 公開済みZIPのダウンロード先とSHA-256チェックサム
- 事前ロードや追加の実行ファイルなど、インストール時の要件
- 各Releaseに付属するSPDX形式の構成部品表（SBOM）・署名付き証明、および一部過去Releaseのみの脆弱性レポートの有無（現行の集約ReleaseではSPDX SBOMと署名付き証明を公開し、脆弱性レポートは未公開）

PostgreSQLのサポートが終了しても、過去のバイナリが残る場合があります。ダウンロードできることは、上流のサポートが続いていることを意味しません。

## 導入するときは

利用中のPostgreSQLメジャーバージョンと一致するZIPを選び、[PowerShellでSHA-256を照合してください](https://pgextwin.github.io/catalog/ja/guide.html#before-you-start)。インストール手順は各拡張機能のREADMEを、機能や制限事項は上流プロジェクトの説明を参照してください。pgextwinはPostgreSQL、EDB、各拡張機能の開発元とは独立しています。

[日本語カタログ](https://pgextwin.github.io/catalog/ja/) · [Windows CLI（日本語）](https://pgextwin.github.io/catalog/ja/cli.html) · [English catalog](https://pgextwin.github.io/catalog/en/) · [ビルド・リリース](https://github.com/pgextwin/build)
