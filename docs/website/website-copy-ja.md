# pgextwin Web サイト紹介コピー（日本語）

> 対訳: [English (`website-copy-en.md`)](website-copy-en.md) | ドキュメントハブ: `site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）

## 1. ヒーロー・導入文

- **見出し**: pgextwin — Windows 向け PostgreSQL 15〜19 拡張機能カタログ & 検証 CLI
- **リード文**: 署名済みカタログ（`pgextwin.catalog.feed/v1`）と非侵襲 CLI（`pgextwin list` / `pgextwin download` / `pgextwin verify` / `pgextwin --version` / `pgextwin COMMAND --help`）により、Windows 上で PostgreSQL `15` / `16` / `17` / `18` / `19` 向け拡張機能およびスタンドアロンツールを検索・取得・オフライン検証できます。

## 2. 主な特徴

- **透明な来歴と検証**: `central` 中央ビルド・`external` 外部配布物・`standalone` ツールを明確に区別し、完了レシート・署名済みフィード証跡・第三者ライセンス通知を備えています。
- **非侵襲ステージング**: PostgreSQL 本体・Windows サービス・Windows レジストリ・外部設定ファイル・独自の `PGEXTWIN_*` 環境変数を変更せず、指定した新規 `--output DIR` にのみ出力します。
- **非収録リストの別掲**: 審査の結果、収録対象外とした29件については事実に基づく確認状況と公式リンクを別枠で公開しています。
- **CLI リリース情報**: リリース `cli-v1.0.0`（`https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe`、SHA-256 `c83dbc86efda9b4ec965127f636fbdaff1ee578eec33d05376ac1736d17f8233`）。

## 3. セクション接続ルール

本紹介コピーを `site/ja/index.html` へ組み込む際は、導入ブロックの直下にある検証済み「非収録」（29件）本文を改変せずにそのまま維持してください。

## 4. 関連ドキュメント

- **ドキュメントハブ**: `site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）
- **リポジトリ README・リリースノート**: `README_ja.md`、`https://github.com/pgextwin/build/blob/main/docs/releases/release-notes-ja.md`
- **貢献・セキュリティ・サポート**: `https://github.com/pgextwin/build/blob/main/CONTRIBUTING_ja.md`、`https://github.com/pgextwin/build/blob/main/SECURITY_ja.md`（GitHub Private Vulnerability Reporting・初回応答7日以内ベストエフォート）、`https://github.com/pgextwin/build/blob/main/SUPPORT_ja.md`（GitHub Discussions・個人メール非公開）
