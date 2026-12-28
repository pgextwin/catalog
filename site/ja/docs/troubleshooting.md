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

## 2. CLI `install` 失敗時の切り戻し・`OWNERS.json` 確認・再実行可否

### 切り戻し手順と中断トランザクションからの復旧
- **適用途中失敗時の自動ロールバック**: `pgextwin install --apply` は `<PGROOT>\.pgextwin-install\JOURNAL.json` を記録し、ハンドル束縛 NTFS リネーム後に `OWNERS.json` を最後にコミットします。適用途中で失敗した場合は自動ロールバックにより元ファイルを復元し、切り戻し成功時は一時／バックアップファイルを整理します。
- **異常中断（`JOURNAL.json` または `pending` 残存）時の手動復旧**: 電源断や強制終了等で `<PGROOT>\.pgextwin-install` 配下に `JOURNAL.json` または `pending` が残存した場合、以降の `pgextwin install --apply` は `verification_failed`（終了コード `5`）で停止します。次の順で復旧してください。
  1. `postgres` サービス／プロセスが停止していることを確認する。
  2. `<PGROOT>\.pgextwin-install\JOURNAL.json` と `<PGROOT>\.pgextwin-install\OWNERS.json` を確認し、`lib\`・`share\extension\` 配下ファイルの SHA-256 と突合する。
  3. バックアップから元ファイルを復元、または未完了の配置残骸を除去し、実ファイル状態を `OWNERS.json` と一致させる。
  4. 突合完了後にのみ、解消済みの `JOURNAL.json` / `pending` を削除する。
  5. `--apply` を再試行する前にドライラン `pgextwin install ... --proof-dir DIR --json` を実行し、`"status":"ok"`・`"phase":"plan"`・`"dryRun":true`（`--json` 省略時は `Verified plan only:`）を確認する。

### `OWNERS.json` 台帳の確認
- `<PGROOT>\.pgextwin-install\OWNERS.json`（`sequence`・`lastGrant` および `owners[]` 内の `path`・`extension`・`hash`・`sequence`・`assetSha256`）を確認し、CLI 管理対象ファイルと現在の認可シーケンス下限を把握します。
- 既存 CLI 管理ファイルを `--replace` なしで更新しようとした場合や、CLI 未管理／外部改変ファイルと衝突した場合は、保護のため `verification_failed`（終了コード `5`）で拒否されます。

### 再実行可否の判断基準
- **入力修正後にそのまま再実行可能**: ドライラン失敗（PostgreSQL ファイル未変更）、`install_proofs_required` / `install_trust_not_configured` / `install_route_not_approved` / `install_asset_too_large` / `no_match` / `ambiguous_target` / `invalid_argument` / `unsupported_install_target`、`postgres` 稼働中（停止後に再実行）、既存 CLI 管理ファイルへの `--replace` 未指定（`--apply --replace` で再実行）。
- **運用者確認なしに `--apply` を再実行しないこと**: `JOURNAL.json` / `pending` 残存、`local_io_error`（終了コード `6`、ローカル I/O・アクセス失敗）または `internal_error`（終了コード `1`、Win32 `LOCK`・ハンドル・ACL 読取失敗など）、未管理／外部改変ファイル衝突（`verification_failed`、終了コード `5`）、過去シーケンス再送または期限切れ（`sequence < OWNERS.json.sequence` — `catalog@main` からの新しい署名済み `INSTALL-AUTHORIZATION.json` が必要）。

## 3. PostgreSQL 読み込み時の問題

### `ERROR: could not load library ...` または DLL 不足
- 取得パッケージが対象 PostgreSQL メジャーバージョン（`15`–`19`）およびアーキテクチャ（`x64`）と一致しているか確認してください。
- 検証済みアーカイブに含まれる依存 DLL がすべて拡張 DLL とあわせて配置されているか確認してください。
- 拡張機能が `postgresql.conf` の `shared_preload_libraries` 設定と PostgreSQL サービス再起動を必要とするか確認してください。

## 4. 解決しない場合の問い合わせ先集約

Issue 起票前に、[SUPPORT_ja.md](https://github.com/pgextwin/build/blob/main/SUPPORT_ja.md) の案内に従い `pgextwin --version`（`1.0.0`）・`pgextwin verify DIR --json`・ドライラン `pgextwin install ... --json` の終了／エラーコード・`<PGROOT>\.pgextwin-install\JOURNAL.json` / `pending` の有無および秘密情報を含まない `OWNERS.json` 概要を控えてください。サポート・セキュリティ連絡先として個人メールアドレスは公開していません。

- **CLI・`install`・`OWNERS.json`・カタログ・認可 grant の不具合**: [pgextwin/catalog Issues](https://github.com/pgextwin/catalog/issues)
- **ビルド・パッケージ・`pgextwin/build`（repo ID `1512723678`）・凍結 legacy（`1405931353`）・`production-evidence-46.json` 来歴の不具合**: [pgextwin/build Issues](https://github.com/pgextwin/build/issues)
- **コミュニティ Q&A・一般的な問い合わせ**: [pgextwin/catalog Discussions](https://github.com/pgextwin/catalog/discussions)
- **セキュリティ脆弱性**: 公開 Issue には投稿せず、[SECURITY_ja.md](https://github.com/pgextwin/build/blob/main/SECURITY_ja.md) に従い GitHub Private Vulnerability Reporting から報告してください（初回応答は 7 日以内のベストエフォート）。

## 4. 関連ドキュメント

- **インストール・検証・FAQ**: [インストールガイド](install.md) | [検証（Verify）ガイド](verify.md) | [FAQ](faq.md)
- **ライフサイクル・ポリシー**: [利用規約](terms.md) | [プライバシー方針](privacy.md) | [非推奨化方針](../../../docs/DEPRECATION_ja.md)
- **ドキュメントハブ**: [ドキュメントハブ](index.md)（`https://pgextwin.github.io/catalog`）
