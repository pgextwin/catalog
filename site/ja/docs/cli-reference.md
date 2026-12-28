# CLI 1.0 完全リファレンス — pgextwin

- 言語: [English](../../en/docs/cli-reference.md) | 日本語
- ドキュメントサイト: `https://pgextwin.github.io/catalog`

`pgextwin` CLI 1.0（`pgextwin.catalog.feed/v1`、`1.0.0`）のコマンドライン完全仕様です。初回利用者向けの簡易チェックリストは [はじめに](getting-started.md) および [CLI クイックリファレンス](cli-quick-reference.md) を参照してください。

> **非侵襲保証:** いずれの `pgextwin` コマンドもインストール・アップグレード・アンインストールを行わず、PostgreSQL サーバー・Windows レジストリ・データベースを変更せず、外部設定ファイルや独自の `PGEXTWIN_*` 環境変数も読み込みません。

## 1. `pgextwin list`

```powershell
pgextwin list [--query TEXT] [--origin ORIGIN] [--pg MAJOR|all] [--arch x64|x86|all] [--category CATEGORY] [--json]
```

- 指定条件に一致するパッケージを `pgextwin.catalog.feed/v1` から一覧表示します。
- `ORIGIN`: `central` / `external` / `standalone` / `all`
- `CATEGORY`: `extensions` / `spatial` / `tools` / `drivers`
- `--pg MAJOR|all`: 数値のメジャーバージョン（`15`〜`19`）または `all`。`standalone` ツールは数値メジャーを指定しない場合のみ対象に含まれます。

## 2. `pgextwin download`（単体取得）

```powershell
pgextwin download NAME [--origin ORIGIN] [--pg MAJOR] [--arch x64|x86] [--output DIR] [--json]
```

- 指定した単体パッケージを取得し、元バイト列を再検証します。
- 単体の PostgreSQL 紐づきパッケージでは数値の `--pg MAJOR`（`15`〜`19`）指定が必須です。
- `--output DIR` は既存の親ディレクトリ配下に作成する新規 ASCII フォルダ名（英数字・`-`・`_`、Windows 予約デバイス名 `CON`/`PRN`/`AUX`/`NUL`/`COM1`〜`COM9`/`LPT1`〜`LPT9` 不可）である必要があります。
- 受領記録（receipt）および署名付き `pgextwin.catalog.feed/v1` 証明は、全対象の取得が成功した場合にのみ `DIR` 内へ保存されます。

## 3. `pgextwin download --all`（一括取得）

```powershell
pgextwin download --all --origin ORIGIN --pg MAJOR|all --arch x64|x86|all [--category CATEGORY] [--output DIR] [--json]
```

- 条件に一致する全パッケージを一括取得します。
- `--origin` および `--arch`（`x64` / `x86` / `all`）の明示指定が必須です。

## 4. `pgextwin verify`

```powershell
pgextwin verify DIR [--json]
```

- **アーキテクチャフィルタなし** で出力フォルダ `DIR` 全体を、保存済み受領記録・署名付き `pgextwin.catalog.feed/v1` 証明・元ファイルバイト列に対して検証します。

## 5. ヘルプ・バージョン確認

```powershell
pgextwin COMMAND --help
pgextwin --version
```

## 6. 関連文書

- 対訳: [CLI 1.0 Full Reference (EN)](../../en/docs/cli-reference.md)
- 関連リファレンス: [リファレンス: カタログ・署名付きフィード](reference-catalog-feed.md) | [API リファレンス: JSON 出力・自動化連携](api-json-automation.md)
- 関連文書: [はじめに](getting-started.md) | [CLI クイックリファレンス](cli-quick-reference.md) | [ダウンロードガイド](download.md) | [検証（Verify）ガイド](verify.md) | [バージョニング方針](../../../docs/VERSIONING_ja.md)

> **サポート・ポリシー注記**: 個人メールアドレスは非公開です。一般的なご質問は GitHub Discussions、セキュリティ脆弱性の報告は GitHub Private Vulnerability Reporting（初回応答7日以内ベストエフォート）をご利用ください。廃止告知期間（90日・セキュリティ緊急時を除く）は `docs/DEPRECATION_ja.md` を参照してください。
