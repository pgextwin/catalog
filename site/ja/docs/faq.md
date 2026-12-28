# よくある質問（FAQ）— pgextwin

> 対訳: [English (`site/en/docs/faq.md`)](../../en/docs/faq.md) | ドキュメントハブ: `site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）

## 1. 全般

### pgextwin とは何ですか？
`pgextwin` は、署名済みカタログ（`pgextwin.catalog.feed/v1`）を基盤とする非公式の Windows 版 PostgreSQL 拡張機能カタログ、ビルドパイプライン（`pgextwin/build`、repo ID `1512723678`）、および単体 CLI（`1.0.0`: `list` / `download` / `verify` / `install` / `--version` / `COMMAND --help`）です。

### 対応している PostgreSQL バージョンは？
Windows 版 PostgreSQL **15・16・17・18・19** です（pgextwin提供ビルドは `x64`。CLI のカタログフィルタは `--arch x86|all` および `standalone` ツールにも対応）。拡張機能バイナリは PostgreSQL メジャーバージョンごとに異なるため、必ずサーバーに合わせて `--pg MAJOR` を指定してください。

### `pgextwin` は PostgreSQL 本体やデータベースを書き換えますか？
既定動作では書き換えません（`list`・`download`・`verify` および既定の `install` ドライランは PostgreSQL ディレクトリに一切触れません）。明示的に `pgextwin install --apply [--replace]` を指定した場合のみ、`--proof-dir DIR` 内の `pgextwin/catalog`（repo ID `1512723737`・`refs/heads/main`）真正署名 grant と、既存 250 枠の凍結 legacy pin（`1405931353`・`central-extension-attested.yml`・`refs/heads/main`）・46 枠（11 拡張）の `production-evidence-46.json` 固定 `observed-production` 例外・今後の更新ビルドの `pgextwin/build`（`1512723678`・`refs/tags/<releaseTag>`）来歴を検証した上で、停止済み Windows NTFS 上の PostgreSQL へ検証済みpgextwin提供の拡張と `.pgextwin-install`（`JOURNAL.json` / `OWNERS.json`）を適用します。いずれのコマンドも Windows サービス変更、Windows レジストリ変更、外部設定ファイルや独自の `PGEXTWIN_*` 環境変数の参照、データベース変更は一切行いません。

## 2. パッケージと origin 区分

### `central`・`external`・`standalone` の違いは何ですか？
- **`central`**: `pgextwin/build` でビルド・スモークテストされた Windows `x64` 拡張機能パッケージ。
- **`external`**: 外部提供元のオリジナルアーカイブを `pgextwin.catalog.feed/v1` で索引化・整合性検証対象としたもの。
- **`standalone`**: 特定の PostgreSQL メジャーバージョンに紐づかない単体ツール（数値の `--pg MAJOR` を指定しない場合のみ対象）。

### なぜ 29 件の拡張機能が「非収録」として別掲されているのですか？
再配布ライセンス、同梱依存物の通知、または Windows バイナリ条件を明確に確定できない 29 件については、事実に基づく確認状況と公式リンクを「非収録」欄に別掲しています（詳細は `docs/website/website-copy-ja.md`）。

## 3. ライセンスと整合性検証

### ライセンスはどのように扱われますか？
`pgextwin` 独自のツールおよび文書には PostgreSQL License（`LICENSE`）を適用します。収録拡張機能・同梱ライブラリ・上流由来パッチは各自のライセンスと第三者通知をアーカイブ内に保持します（`THIRD-PARTY-NOTICES.md`）。

### ステージング済みディレクトリが改ざんされていないか確認するには？
`pgextwin verify DIR --json` を実行します。アーキテクチャフィルタなしでディレクトリ全体をオフライン検証し、完了レシートと署名済み `pgextwin.catalog.feed/v1` 証跡との一致を確認します。

## 4. 関連ドキュメント

- **インストール・トラブルシューティング**: [install.md](install.md)、[troubleshooting.md](troubleshooting.md)
- **概要・セキュリティ・サポート**: `README_ja.md`、`docs/website/website-copy-ja.md`、`https://github.com/pgextwin/build/blob/main/SECURITY_ja.md`、`https://github.com/pgextwin/build/blob/main/SUPPORT_ja.md`
- **ドキュメントハブ**: `site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）
