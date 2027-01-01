# pgextwin Web サイト紹介コピー（日本語）

> 対訳: [English (`website-copy-en.md`)](website-copy-en.md) | ドキュメントハブ: `site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）

## 1. ヒーロー・導入文

- **見出し**: pgextwin — Windows 向け PostgreSQL 15〜19 拡張機能カタログ & 検証 CLI
- **リード文**: 署名済みカタログ（`pgextwin.catalog.feed/v1`）と Windows CLI（`pgextwin list` / `pgextwin download` / `pgextwin verify` / `pgextwin install` / `pgextwin --version` / `pgextwin COMMAND --help`）により、Windows 上で PostgreSQL `15` / `16` / `17` / `18` / `19` 向け拡張機能およびスタンドアロンツールを検索・取得・オフライン検証・対象パッケージの安全インストールまで実行できます。

## 2. 主な特徴

- **透明な来歴と検証**: `central` pgextwin提供ビルド・`external` 外部配布物・`standalone` ツールを明確に区別し、完了レシート・署名済みフィード証跡・第三者ライセンス通知に加え、`pgextwin install` では署名済み install grant とパッケージ来歴の検証を行います（検証の詳細は `site/ja/docs/install.md` を参照）。
- **非侵襲ステージングと保護付きインストール**: `pgextwin download` は PostgreSQL 本体・Windows サービス・Windows レジストリ・外部設定ファイル・独自の `PGEXTWIN_*` 環境変数を変更せず新規 `--output DIR` にのみ出力します。`pgextwin install` は既定ドライランで動作し、明示的な `--apply` と `--proof-dir DIR` 指定時のみ `OWNERS.json` 管理下で配置します。
- **非収録リストの別掲**: 審査の結果、収録対象外とした21件については事実に基づく確認状況と公式リンクを別枠で公開しています。
- **CLI リリース情報**: リリース `cli-v1.1.0`（バージョン `1.1.0`、`https://github.com/pgextwin/catalog/releases/download/cli-v1.1.0/pgextwin.exe`、SHA-256 `7c59efcc4e024f18366d6a7e9f903e831af55328d435d465ae1ca1ec777ac3f8`）。

## 3. セクション接続ルール

本紹介コピーは `tools/site/build_site.py` が `registry/current.json` と `site/data/*.json` から生成して `site/ja/index.html` へ組み込みます。検証済み「非収録」（21件）は本文を改変せず専用ページ（`site/ja/not-included.html`）に掲載します。再生成は `python3 tools/site/build_site.py`、CIで再生成差分を検出します。

## 4. 関連ドキュメント

- **インストールガイド**: `site/ja/docs/install.md`（`https://github.com/pgextwin/catalog/blob/main/site/ja/docs/install.md`）
- **ドキュメントハブ**: `site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）
- **リポジトリ README・リリースノート**: `README_ja.md`、`https://github.com/pgextwin/build/blob/main/docs/releases/release-notes-ja.md`
- **貢献・セキュリティ・サポート**: `https://github.com/pgextwin/build/blob/main/CONTRIBUTING_ja.md`、`https://github.com/pgextwin/build/blob/main/SECURITY_ja.md`（GitHub Private Vulnerability Reporting・初回応答7日以内ベストエフォート）、`https://github.com/pgextwin/build/blob/main/SUPPORT_ja.md`（GitHub Discussions・個人メール非公開）
