# アーキテクチャ概要（Architecture Overview）— pgextwin

- 言語: [English](../../en/docs/architecture-overview.md) | 日本語
- ドキュメントサイト: `https://pgextwin.github.io/catalog`

`pgextwin` は、バイナリ生成・カタログ配布・ローカル検証を 3 つの層に明確に分離し、管理者が PostgreSQL サーバーへ手を加える前に全パッケージを監査・検証できる構成を採用しています。

## 1. 3 層分離の構成

1. **ビルド層**（リポジトリ: `https://github.com/pgextwin/build`）:
   - 対応する PostgreSQL メジャーバージョン（`15`〜`19`）および対象アーキテクチャ（`x64` / `x86`）ごとに Windows 向けバイナリを生成します。
2. **カタログ・署名付きフィード層**（リポジトリ: `https://github.com/pgextwin/catalog`、サイト: `https://pgextwin.github.io/catalog`）:
   - 配布元（`central` / `external` / `standalone`）およびカテゴリ（`extensions` / `spatial` / `tools` / `drivers`）ごとのメタデータを、署名付きフィード契約 `pgextwin.catalog.feed/v1` とともに提供します。
3. **ローカル CLI 層（`pgextwin`）**（`1.0.0`）:
   - Windows 上でローカル実行される最小限の CLI 1.0 コマンド群を提供します。
     - `pgextwin list` — カタログメタデータの検索（`--query`、`--origin`、`--pg`、`--arch`、`--category`、`--json`）
     - `pgextwin download` — 単体（`NAME`）または一括（`--all`）で取得し、元バイト列を再検証
     - `pgextwin verify DIR` — アーキテクチャフィルタなしで出力フォルダ全体を、保存済みの受領記録と署名付きフィード証明に対して検証
     - `pgextwin COMMAND --help` / `pgextwin --version`

## 2. 検証までのデータフロー

1. 管理者が `pgextwin list` で対象枠（Slot）を確認する。
2. `pgextwin download` が新規フォルダ（`--output DIR`）へ元バイト列を転送・再検証する。
3. 指定した全対象の取得が成功した場合にのみ、`DIR` 内へ受領記録（receipt）と署名付き `pgextwin.catalog.feed/v1` 証明が書き込まれる。
4. 配置前や CI 上でいつでも `pgextwin verify DIR [--json]` を実行し、フォルダ全体の整合性を再確認できる。

## 3. 運用境界（pgextwin が変更しない範囲）

`pgextwin list`・`download`・`verify` および既定の `install`（ドライラン）の責務は検証済みローカルフォルダの作成までです。明示指定の `pgextwin install --apply [--replace]` のみが、`--proof-dir DIR` 内の `pgextwin/catalog`（repo ID `1512723737`・`refs/heads/main`・`597896707d40dbbb8a0fa9aaf6b3a48de8753e9f`）真正署名 grant と、既存 250 枠の凍結 legacy pin（`1405931353`・`central-extension-attested.yml`・`refs/heads/main`）・46 枠の `production-evidence-46.json` SHA-256 `b5edd8f553102e0f0bfa7171067e2d0ac356129a6a3bb24204068e0f6c2ce4dc` 固定 `observed-production` 例外・今後の更新ビルドの `pgextwin/build`（repo ID `1512723678`・`refs/tags/<releaseTag>`）来歴を検証した上で（既存 296 枠の feed 差し替えなし）、停止済み Windows NTFS 上の PostgreSQL へpgextwin提供のZIP拡張と `.pgextwin-install\OWNERS.json` を適用します。いずれのコマンドも `postgresql.conf`・`shared_preload_libraries`・PostgreSQL サービス状態・Windows レジストリ・外部設定ファイル・データベーススキーマには一切触れず、配置方法の選択（[インストールガイド](install.md)）および SQL ライフサイクル操作（`CREATE EXTENSION` / `ALTER EXTENSION` / `DROP EXTENSION`、[アップグレード・アンインストールガイド](upgrade-uninstall.md) 参照）は管理者が明示的に実行します。

## 4. 関連文書

- 対訳: [Architecture Overview (EN)](../../en/docs/architecture-overview.md)
- 関連概念ガイド: [基本概念](concepts.md) | [用語集](glossary.md)
- 関連文書: [README](../../../README_ja.md) | [はじめに](getting-started.md) | [ダウンロードガイド](download.md) | [検証（Verify）ガイド](verify.md) | [インストールガイド](install.md) | [アップグレード・アンインストールガイド](upgrade-uninstall.md) | セキュリティポリシー（`https://github.com/pgextwin/build/blob/main/SECURITY_ja.md`）

> **サポート・ポリシー注記**: 個人メールアドレスは非公開です。一般的なご質問は GitHub Discussions、セキュリティ脆弱性の報告は GitHub Private Vulnerability Reporting（初回応答7日以内ベストエフォート）をご利用ください。廃止告知期間（90日・セキュリティ緊急時を除く）は `docs/DEPRECATION_ja.md` を参照してください。
