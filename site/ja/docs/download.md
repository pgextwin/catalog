# ダウンロードガイド — pgextwin

- 言語: [English](../../en/docs/download.md) | 日本語
- ドキュメントサイト: `https://pgextwin.github.io/catalog`

> **非侵襲保証（`download`）:** `pgextwin download` は `pgextwin.catalog.feed/v1` に基づきファイルのダウンロードと検証のみを行い、PostgreSQL 本体・データベース・Windows サービス・Windows レジストリ・外部設定ファイルを一切変更しません。明示指定による保護付き Windows NTFS インストール（`pgextwin install --apply`）は [インストールガイド](install.md) を参照してください。

## 1. 前提条件と CLI バージョン確認

- `pgextwin` CLI バイナリ（リリース版: `1.0.0`、配布 URL: `https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe`）
- CLI のバージョン確認およびヘルプ表示:

```powershell
pgextwin --version
pgextwin download --help
```

## 2. 配布パッケージの一覧確認（`pgextwin list`）

ダウンロード前に、対象パッケージ・対応 PostgreSQL メジャーバージョン（`15`〜`19`）・アーキテクチャ（`x64` / `x86`）・配布元（origin）・カテゴリを確認します。

```powershell
pgextwin list [--query TEXT] [--origin ORIGIN] [--pg MAJOR|all] [--arch x64|x86|all] [--category CATEGORY] [--json]
```

- `--origin ORIGIN`: `central` / `external` / `standalone` / `all`
- `--category CATEGORY`: `extensions` / `spatial` / `tools` / `drivers`
- `--pg MAJOR|all`: 対応する PostgreSQL メジャーバージョン（`15`〜`19`）または `all`
- `--arch x64|x86|all`: 対象アーキテクチャ
- `--json`: スクリプトや CI 向けの JSON 形式出力

`standalone` ツールは、数値の `--pg MAJOR` を指定しない場合のみ一覧・対象に含まれます。

## 3. 単体パッケージのダウンロード

特定のパッケージをステージングフォルダへ取得する場合は `pgextwin download NAME` を実行します。

```powershell
pgextwin download NAME [--origin ORIGIN] [--pg MAJOR] [--arch x64|x86] [--output DIR | --cache DIR] [--json]
```

- PostgreSQL バージョンに紐づく単体パッケージでは、数値の `--pg MAJOR`（例: `--pg 17`）の明示指定が必要です。
- `--output DIR` と `--cache DIR` は排他指定です。`--cache DIR` には完全修飾パスを指定し、`pgextwin install --offline --cache DIR` 用の検証済みキャッシュを構築します。
- 自動化スクリプトで構造化結果を受け取る場合は `--json` を併用できます。

## 4. 一括ダウンロード（`--all`）

条件に一致するパッケージをまとめて取得する場合は `--all` を使用します。

```powershell
pgextwin download --all --origin ORIGIN --pg MAJOR|all --arch x64|x86|all [--category CATEGORY] [--output DIR] [--json]
```

- `--all` による一括ダウンロードでは、`--origin` と `--arch`（`x64` / `x86` / `all`）の明示指定が必須です。

## 5. 出力先フォルダ（`--output DIR`）規則と整合性

`--output DIR` を指定する際は、以下の条件を満たす必要があります。
- 既存の親ディレクトリ配下に作成する **新規フォルダ名** であること。
- 使用できる文字は半角英数字、ハイフン（`-`）、アンダースコア（`_`）のみ。
- Windows の予約デバイス名（`CON`、`PRN`、`AUX`、`NUL`、`COM1`〜`COM9`、`LPT1`〜`LPT9`）は使用不可。

各ダウンロードでは元のバイト列を転送・再検証します。受領記録（receipt）および署名付き `pgextwin.catalog.feed/v1` 証明は、**指定した全対象の取得が成功した場合にのみ** `DIR` 内に保存されます。

## 6. 次の手順および関連文書

- 対訳: [Download Guide (EN)](../../en/docs/download.md)
- 関連ワークフローガイド: [検証（Verify）ガイド](verify.md) | [アップグレード・アンインストールガイド](upgrade-uninstall.md)
- 関連文書: [インストールガイド](install.md) | [FAQ](faq.md) | [トラブルシューティング](troubleshooting.md) | [利用規約](terms.md) | [バージョニング方針](../../../docs/VERSIONING_ja.md)

> **サポート・ポリシー注記**: 個人メールアドレスは非公開です。一般的なご質問は GitHub Discussions、セキュリティ脆弱性の報告は GitHub Private Vulnerability Reporting（初回応答7日以内ベストエフォート）をご利用ください。廃止告知期間（90日・セキュリティ緊急時を除く）は `docs/DEPRECATION_ja.md` を参照してください。
