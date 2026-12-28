# pgextwin はじめに（Getting Started）

- 言語: [English](../../en/docs/getting-started.md) | 日本語
- ドキュメントサイト: `https://pgextwin.github.io/catalog`

`pgextwin` は、Windows 版 PostgreSQL 向けの拡張機能バイナリおよび関連ツールを、署名付きカタログフィード（`pgextwin.catalog.feed/v1`）から検索・ダウンロード・検証するためのツールです。

> **動作範囲と安全境界:** 検証済み CLI 1.0 契約（`list` / `download` / `verify` / `install` / `--version` / `COMMAND --help`）では、`list`・`download`・`verify` および既定の `install`（ドライラン）は PostgreSQL ファイルを一切変更しません。明示的に `--apply`（必要に応じ `--replace`）を指定した `pgextwin install` のみが、署名付き `--proof-dir` 証跡を検証した上で停止済み Windows NTFS 上の PostgreSQL へpgextwin提供のZIP拡張を配置します。Windows サービス・設定ファイル・Windows レジストリ・データベースは変更しません。

## 1. 開始前の前提条件

- **OS**: Windows（ご利用の PostgreSQL に合わせた `x64` または `x86`）
- **PostgreSQL メジャーバージョン**: 対応メジャー `15`〜`19`（PostgreSQL 紐づきパッケージの場合）
- **`pgextwin` CLI バイナリ**: リリース版 `1.0.0`（配布 URL: `https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe`）

## 2. カタログの分類軸

`pgextwin list` で `pgextwin.catalog.feed/v1` を検索する際は、次の軸で絞り込みできます。

- **配布元（`--origin`）**: `central` / `external` / `standalone` / `all`
- **カテゴリ（`--category`）**: `extensions` / `spatial` / `tools` / `drivers`
- **PostgreSQL メジャー（`--pg`）**: 数値のメジャーバージョン（`15`〜`19`）または `all`（`standalone` ツールは数値の `--pg MAJOR` を指定しない場合のみ対象）
- **アーキテクチャ（`--arch`）**: `x64` / `x86` / `all`

## 3. 基本的な利用フロー

1. **[クイックスタートガイド](quickstart.md)** で、最初の `list` → `download` → `verify` の一連手順を試す。
2. **[CLI クイックリファレンス](cli-quick-reference.md)** でコマンド構文、`--output DIR` 規則、初回チェックリストを確認する。
3. **[ダウンロードガイド](download.md) および [検証（Verify）ガイド](verify.md)** で単体・一括（`--all`）取得オプション、受領記録検証、失敗時の対処を確認する。
4. **pgextwin提供のZIP の `pgextwin install`（ドライラン後に `--apply`）または手動配置**は [インストールガイド](install.md) を参照し、将来の更新・削除時は [アップグレード・アンインストールガイド](upgrade-uninstall.md) を参照する。

## 4. 関連文書

- 対訳: [Getting Started (EN)](../../en/docs/getting-started.md)
- 関連オンボーディング文書: [クイックスタートガイド](quickstart.md) | [CLI クイックリファレンス](cli-quick-reference.md)
- 関連文書: [README](../../../README_ja.md) | [ダウンロードガイド](download.md) | [検証（Verify）ガイド](verify.md) | [インストールガイド](install.md) | [アップグレード・アンインストールガイド](upgrade-uninstall.md) | [FAQ](faq.md) | [トラブルシューティング](troubleshooting.md)

> **サポート・ポリシー注記**: 個人メールアドレスは非公開です。一般的なご質問は GitHub Discussions、セキュリティ脆弱性の報告は GitHub Private Vulnerability Reporting（初回応答7日以内ベストエフォート）をご利用ください。廃止告知期間（90日・セキュリティ緊急時を除く）は `docs/DEPRECATION_ja.md` を参照してください。
