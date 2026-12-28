# ユースケース（Use Cases）— pgextwin

- 言語: [English](../../en/docs/use-cases.md) | 日本語
- ドキュメントサイト: `https://pgextwin.github.io/catalog`

Windows 環境の PostgreSQL 運用チームが `pgextwin`（`1.0.0`）と `pgextwin.catalog.feed/v1` を使って拡張機能パッケージを取得・検証する代表的な利用シーンです。

> **運用境界:** いずれの利用シーンでも、`list`・`download`・`verify` および既定の `install`（ドライラン）は PostgreSQL ディレクトリを変更しません。明示的に `pgextwin install --apply [--replace]` を指定した場合のみ、`--proof-dir DIR` 証跡を検証した上で停止済み Windows NTFS 上の PostgreSQL へpgextwin提供のZIP拡張を配置します（Windows サービス・Windows レジストリ・データベースは変更しません）。

## 1. オフライン・閉域網サーバーへの事前ステージング

外部ネットワークに接続できない DB サーバー向けに、インターネット接続可能な作業端末で `pgextwin download` と `pgextwin verify DIR` を実行し、検証済みフォルダを閉域網へ持ち込んでからオフラインで再度 `pgextwin verify DIR` を実行し、手動配置（[インストールガイド](install.md)）を行います。

## 2. CI/CD パイプラインでの事前検証と監査ログ取得

インフラ自動化パイプラインから `pgextwin list --json`、`pgextwin download ... --json`、`pgextwin verify DIR --json` を実行し、機械可読な検証ログを残したうえで社内イメージや配布アーカイブへ組み込みます。

## 3. 複数 PostgreSQL メジャーバージョン環境（PG 15〜19）の準備

複数の PostgreSQL メジャーバージョン（`15`〜`19`）を並行運用する組織では、メジャーバージョン・アーキテクチャ（`x64` / `x86`）ごとに別の出力フォルダを作成して事前検証することで、稼働中インスタンスへ影響を与えずに移行準備（[アップグレード・アンインストールガイド](upgrade-uninstall.md)）を進められます。

## 4. Standalone ツールの単独取得

特定の PostgreSQL メジャーバージョンに依存しない単体ツール（`--origin standalone`）が必要な場合は、数値の `--pg MAJOR` を指定せずに検索・取得して利用します。

## 5. 関連文書

- 対訳: [Use Cases (EN)](../../en/docs/use-cases.md)
- 関連実践ガイド: [CLI コマンド例](examples.md) | [運用レシピ](recipes.md)
- 関連文書: [はじめに](getting-started.md) | [ダウンロードガイド](download.md) | [検証（Verify）ガイド](verify.md) | [インストールガイド](install.md) | [アップグレード・アンインストールガイド](upgrade-uninstall.md) | [アーキテクチャ概要](architecture-overview.md)

> **サポート・ポリシー注記**: 個人メールアドレスは非公開です。一般的なご質問は GitHub Discussions、セキュリティ脆弱性の報告は GitHub Private Vulnerability Reporting（初回応答7日以内ベストエフォート）をご利用ください。廃止告知期間（90日・セキュリティ緊急時を除く）は `docs/DEPRECATION_ja.md` を参照してください。
