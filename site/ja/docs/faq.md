# よくある質問（FAQ）— pgextwin

> 対訳: [English (`site/en/docs/faq.md`)](../../en/docs/faq.md) | ドキュメントハブ: `site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）

## 1. 全般

### pgextwin とは何ですか？
`pgextwin` は、署名済みカタログ（`pgextwin.catalog.feed/v1`）を基盤とする非公式の Windows 版 PostgreSQL 拡張機能カタログ、ビルドパイプライン（`pgextwin/build`）、および非侵襲単体 CLI（`pgextwin list` / `pgextwin download` / `pgextwin verify` / `pgextwin --version` / `pgextwin COMMAND --help`）です。

### 対応している PostgreSQL バージョンは？
Windows 向け PostgreSQL **15 / 16 / 17 / 18 / 19** です（中央ビルドは `x64`。CLI フィルタは `--arch x86|all` および `standalone` ツールにも対応）。拡張機能バイナリはメジャーバージョン固有のため、必ず `--pg MAJOR` を対象サーバーに一致させてください。

### `pgextwin` は PostgreSQL 本体やデータベースを書き換えますか？
いいえ。設計上、`pgextwin` は `Program Files` への書き込み、Windows レジストリ変更、外部設定ファイルや独自の `PGEXTWIN_*` 環境変数の参照、データベース変更を一切行いません。新規 `--output DIR` への取得と検証のみを行うため、配備タイミングは利用者が完全に制御できます。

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
