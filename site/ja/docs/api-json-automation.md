# API リファレンス: JSON 出力・自動化連携 — pgextwin

- 言語: [English](../../en/docs/api-json-automation.md) | 日本語
- ドキュメントサイト: `https://pgextwin.github.io/catalog`

スクリプト、PowerShell 自動化、および CI/CD パイプラインから `pgextwin` CLI 1.0（`pgextwin.catalog.feed/v1`、`1.0.0`）をプログラム連携するための仕様です。

> **インターフェース範囲:** `pgextwin` の自動化インターフェースは `--json` を指定したローカル CLI 呼び出しのみで提供されます。常駐デーモンは動作せず、独自の `PGEXTWIN_*` 環境変数や外部設定ファイルを持たず、PostgreSQL 本体・Windows レジストリ・データベースを変更しません。

## 1. JSON 出力対応コマンド

主要な 3 つの実行コマンドすべてで `--json` を指定し、構造化された標準出力を取得できます（版数・ヘルプは `pgextwin --version`・`pgextwin COMMAND --help` で確認できます）。

```powershell
pgextwin list [--query TEXT] [--origin ORIGIN] [--pg MAJOR|all] [--arch x64|x86|all] [--category CATEGORY] --json
pgextwin download NAME [--origin ORIGIN] [--pg MAJOR] [--arch x64|x86] [--output DIR] --json
pgextwin download --all --origin ORIGIN --pg MAJOR|all --arch x64|x86|all [--category CATEGORY] [--output DIR] --json
pgextwin verify DIR --json
```

## 2. スキーマおよび終了コード契約

- **JSON スキーマ**: 正式なスキーマ URI: `https://github.com/pgextwin/catalog/blob/main/tools/registry-v1/schema/cli-result-v1.schema.json`。
- **終了コード判定**: 終了コード `0` を正常完了、非ゼロを失敗として扱います（詳細仕様: `https://github.com/pgextwin/catalog/blob/main/tools/registry-v1/README.md`）。`pgextwin verify DIR --json` が非ゼロ終了した場合は、手動配置へ進まないでください。
- **フォルダ完全性の保証**: 受領記録と署名付き `pgextwin.catalog.feed/v1` 証明は `download` で指定した全対象の取得が成功した場合にのみ `DIR` へ保存されるため、自動化では `pgextwin verify DIR --json` をアーキテクチャフィルタなしの単一ゲートとして利用できます。

## 3. 自動化での推奨事項および互換性方針

- 環境間で再現性を保つため、スクリプト内では `--origin`・`--pg`・`--arch` を明示指定してください。
- パイプライン実行ごとに既存フォルダを再利用せず、ASCII 規則（Windows 予約デバイス名 `CON`/`PRN`/`AUX`/`NUL`/`COM1`〜`COM9`/`LPT1`〜`LPT9` 不可）に従う新規 `--output DIR` 名を生成してください。
- **変更・非推奨化告知**: JSON 出力スキーマや終了コードの互換性変更は [バージョニング方針](../../../docs/VERSIONING_ja.md) および [非推奨化方針](../../../docs/DEPRECATION_ja.md) に従い、90日前告知（セキュリティ緊急時は例外）を行います。
- **問い合わせ・セキュリティ報告**: 自動化連携の一般的な相談は GitHub Discussions（再現可能な CLI 不具合は GitHub Issues）、セキュリティ上の脆弱性報告は個人メール非公開のうえ GitHub Private Vulnerability Reporting へ集約します（初回応答は 7 日以内のベストエフォート）。

## 4. 関連文書

- 対訳: [API Reference: JSON Output & Automation (EN)](../../en/docs/api-json-automation.md)
- 関連リファレンス: [リファレンス: カタログ・署名付きフィード](reference-catalog-feed.md) | [CLI 1.0 完全リファレンス](cli-reference.md)
- 関連文書: [CLI コマンド例](examples.md) | [運用レシピ](recipes.md) | [ダウンロードガイド](download.md) | [検証（Verify）ガイド](verify.md) | [バージョニング方針](../../../docs/VERSIONING_ja.md) | [非推奨化方針](../../../docs/DEPRECATION_ja.md)
