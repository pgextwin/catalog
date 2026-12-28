# 用語集（Glossary）— pgextwin

- 言語: [English](../../en/docs/glossary.md) | 日本語
- ドキュメントサイト: `https://pgextwin.github.io/catalog`

`pgextwin` のドキュメント、`pgextwin.catalog.feed/v1`、および CLI 1.0（`1.0.0`）で使用される主要用語の定義です。

## 1. 主要用語

- **カタログ（Catalog）**: `pgextwin list` および `pgextwin download` が参照する構造化パッケージ一覧（`pgextwin.catalog.feed/v1`）。
- **カテゴリ（Category / `--category`）**: パッケージの用途別分類（`extensions` / `spatial` / `tools` / `drivers`）。
- **CLI（`pgextwin`）**: `list`、`download`、`verify`、`install`、`COMMAND --help`、`--version` を提供するローカル Windows コマンドラインツール（`1.0.0`）。
- **非侵襲／保護付き適用境界**: `list`・`download`・`verify` および既定の `install`（ドライラン）は PostgreSQL ファイルを一切変更せず、明示指定の `pgextwin install --apply [--replace]` のみが `--proof-dir DIR` 証跡と `.pgextwin-install\OWNERS.json` 台帳を用いて停止済み Windows NTFS 上の PostgreSQL へpgextwin提供のZIP を適用する設計保証（Windows サービス・レジストリ・外部設定ファイル・データベースは変更しません）。
- **配布元（Origin / `--origin`）**: パッケージの配布経路分類（`central` / `external` / `standalone` / `all`）。
- **出力フォルダ（Output Folder / `--output DIR`）**: 既存の親ディレクトリ配下に作成する新規フォルダ。半角英数字・ハイフン（`-`）・アンダースコア（`_`）のみ使用可能で、Windows 予約デバイス名（`CON`/`PRN`/`AUX`/`NUL`/`COM1`〜`COM9`/`LPT1`〜`LPT9`）は不可。
- **PostgreSQL メジャーバージョン（`--pg MAJOR`）**: 対応する PostgreSQL メジャー系統（`15`〜`19`）。単体の PostgreSQL 紐づきパッケージ取得時は数値指定が必須。
- **受領記録（Receipt）**: `pgextwin download` で指定した全対象の取得が成功した場合にのみ、署名付きフィード証明とともに `DIR` 内へ保存される完了記録。
- **署名付きフィード証明（Signed Feed Proof）**: ダウンロード成功時に `DIR` 内へ保存され、`pgextwin verify DIR` で再検証されるカタログ署名証明（`pgextwin.catalog.feed/v1`）。
- **枠（Slot）**: パッケージ名・PostgreSQL メジャーバージョン（`15`〜`19`）・アーキテクチャ（`x64` / `x86`）の具体的な組み合わせ単位。
- **Standalone ツール（Standalone Tool）**: 特定の PostgreSQL メジャーバージョンに紐づかない単体ツール。数値の `--pg MAJOR` を指定しない場合のみ対象に含まれる。
- **検証（Verification / `pgextwin verify DIR`）**: 出力フォルダ全体を対象に（アーキテクチャフィルタなし）、受領記録・署名付きフィード証明・元ファイルバイト列を読み取り専用で再確認する処理。

## 2. 関連文書

- 対訳: [Glossary (EN)](../../en/docs/glossary.md)
- 関連概念ガイド: [基本概念](concepts.md) | [アーキテクチャ概要](architecture-overview.md)
- 関連文書: [はじめに](getting-started.md) | [CLI クイックリファレンス](cli-quick-reference.md) | [FAQ](faq.md) | [バージョニング方針](../../../docs/VERSIONING_ja.md)

> **サポート・ポリシー注記**: 個人メールアドレスは非公開です。一般的なご質問は GitHub Discussions、セキュリティ脆弱性の報告は GitHub Private Vulnerability Reporting（初回応答7日以内ベストエフォート）をご利用ください。廃止告知期間（90日・セキュリティ緊急時を除く）は `docs/DEPRECATION_ja.md` を参照してください。
