# pgextwin カタログ

[English](README.md) | 日本語

PostgreSQL拡張機能の**非公式Windows x64バイナリ**を探す場合は、[pgextwinの日本語サイト](https://pgextwin.github.io/catalog/ja/)をご利用ください。

このリポジトリは、サイトに掲載するダウンロード情報を管理しています。**ZIPファイルの配布先ではありません。** pgextwin独自ビルドの最新バイナリとリリースノートは、拡張機能名付きタグで[中央buildリポジトリのReleases](https://github.com/pgextwin/build/releases)に公開されます。過去の独自ビルドはアーカイブ済みの個別リポジトリに残っています。外部成果物は元の配布先を維持しているため、カタログのバージョン別リンクをご利用ください。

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

Windows CLI v0.7.0では、PostgreSQLが入っていないPCでも、拡張機能、空間拡張バンドル、
ツール、ドライバーを検索して取得できます。`pgextwin download pgvector --version 0.8.7 --pg 18`
でPostgreSQL 18用のpgvector 0.8.7の外部ZIPを取得できます。`pgextwin download-all --pg 18`
を使うと、PostgreSQL 18用のpgextwin配布ZIPをまとめて取得できます。
ファイルを保存する前に、SHA-256と正確なバイト数を照合します。

[ダウンロード手順](docs/issue-112-public-external-original-get.md) ·
[CLIのリリース一覧](https://github.com/pgextwin/catalog/releases)

## 確認できる情報

- 利用中のPostgreSQLメジャーバージョン向けの公開状況
- 公開済みZIPのダウンロード先とSHA-256チェックサム
- 事前ロードや追加の実行ファイルなど、インストール時の要件
- 各Releaseに付属するSPDX形式の構成部品表（SBOM）、脆弱性レポート、署名付き証明の有無

PostgreSQLのサポートが終了しても、過去のバイナリが残る場合があります。ダウンロードできることは、上流のサポートが続いていることを意味しません。

## 導入するときは

利用中のPostgreSQLメジャーバージョンと一致するZIPを選び、SHA-256を照合してください。インストール手順は各拡張機能のREADMEを、機能や制限事項は上流プロジェクトの説明を参照してください。pgextwinはPostgreSQL、EDB、各拡張機能の開発元とは独立しています。

[日本語カタログ](https://pgextwin.github.io/catalog/ja/) · [English catalog](https://pgextwin.github.io/catalog/en/)
