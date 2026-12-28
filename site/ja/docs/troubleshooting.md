# トラブルシューティング — pgextwin（Windows）

> 対訳: [English (`site/en/docs/troubleshooting.md`)](../../en/docs/troubleshooting.md) | ドキュメントハブ: [ドキュメントハブ](index.md)（`https://pgextwin.github.io/catalog`）

## 1. CLI ダウンロード・検証時の問題

### `pgextwin download` で出力先フォルダが拒否される
- `--output DIR` は**既存の親ディレクトリ配下の新規フォルダ名**である必要があります。
- 使用可能文字は ASCII 英数字、ハイフン（`-`）、アンダースコア（`_`）のみで、Windows 予約デバイス名（`CON`、`PRN`、`AUX`、`NUL`、`COM1`–`COM9`、`LPT1`–`LPT9`）は使用できません。

### パッケージが見つからない／セレクタ指定エラー（`--pg`・`--arch`・`--origin`）
- PostgreSQL 依存の単体拡張には数値の `--pg MAJOR`（`15`–`19`）が必要です。`standalone` ツールは数値の `--pg MAJOR` を指定しない場合のみ対象に含まれます。
- 一括取得（`pgextwin download --all`）では `--origin`（`central|external|standalone|all`）と `--arch`（`x64|x86|all`）の明示が必要です。
- 正確なパッケージ名・origin・オプション確認には `pgextwin list --query <name> --json` または `pgextwin COMMAND --help` を実行してください。

### `pgextwin verify DIR` が失敗する
- **新しい**出力フォルダ名を指定して `pgextwin download` をやり直してください。途中中断したダウンロードでは完了レシートや署名済み `pgextwin.catalog.feed/v1` 証跡は生成されません。
- ウイルス対策ソフトによる隔離や手動編集が `DIR` 内で発生していないか確認してください。
- `pgextwin verify DIR` はアーキテクチャフィルタなしでディレクトリ全体を検証します。

## 2. PostgreSQL 読み込み時の問題

### `ERROR: could not load library ...` または DLL 不足
- 取得パッケージが対象 PostgreSQL メジャーバージョン（`15`–`19`）およびアーキテクチャ（`x64`）と一致しているか確認してください。
- 検証済みアーカイブに含まれる依存 DLL がすべて拡張 DLL とあわせて配置されているか確認してください。
- 拡張機能が `postgresql.conf` の `shared_preload_libraries` 設定と PostgreSQL サービス再起動を必要とするか確認してください。

## 3. 解決しない場合の問い合わせ先

Issue 起票前に、ビルド側リポジトリの `https://github.com/pgextwin/build/blob/main/SUPPORT_ja.md` の案内に従い `pgextwin --version` および `pgextwin verify DIR --json` の出力を控えてください。サポート・セキュリティ連絡先として個人メールアドレスは公開していません。

- **CLI・カタログの不具合**: `https://github.com/pgextwin/catalog/issues`
- **ビルド・パッケージの不具合**: `https://github.com/pgextwin/build/issues`
- **コミュニティ Q&A・一般的な問い合わせ**: GitHub Discussions（`https://github.com/pgextwin/catalog/discussions`、正式切替時に有効化）
- **セキュリティ脆弱性**: 公開 Issue には投稿せず、ビルド側リポジトリの `https://github.com/pgextwin/build/blob/main/SECURITY_ja.md` に従い GitHub Private Vulnerability Reporting から報告してください（初回応答は 7 日以内のベストエフォート）。

## 4. 関連ドキュメント

- **インストール・検証・FAQ**: [インストールガイド](install.md) | [検証（Verify）ガイド](verify.md) | [FAQ](faq.md)
- **ライフサイクル・ポリシー**: [利用規約](terms.md) | [プライバシー方針](privacy.md) | [非推奨化方針](../../../docs/DEPRECATION_ja.md)
- **ドキュメントハブ**: [ドキュメントハブ](index.md)（`https://pgextwin.github.io/catalog`）
