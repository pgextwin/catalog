# アップグレード・アンインストールガイド — pgextwin

- 言語: [English](../../en/docs/upgrade-uninstall.md) | 日本語
- ドキュメントサイト: `https://pgextwin.github.io/catalog`

> **重要:** 検証済み CLI 1.0 契約（`pgextwin.catalog.feed/v1`）に基づき、`pgextwin` CLI コマンド（`list` / `download` / `verify` / `--version` / `COMMAND --help`）はソフトウェアのインストール・アップグレード・アンインストールや、PostgreSQL サーバー・データベースの自動変更を行いません。以下の配置・SQL 適用・削除手順は管理者が手動で実施します。

## 1. 拡張機能のアップグレード（同一 PostgreSQL メジャーバージョン内）

1. **データベースのバックアップを取得**し、現在導入されている拡張バージョンを記録します。
   ```sql
   SELECT extname, extversion FROM pg_extension ORDER BY extname;
   ```
2. **新パッケージのダウンロードと検証**を新しい出力フォルダに対して実行します（[ダウンロードガイド](download.md) および [検証（Verify）ガイド](verify.md) を参照）。
   ```powershell
   pgextwin download NAME --pg MAJOR --arch x64 --output NEW_DIR
   pgextwin verify NEW_DIR
   ```
3. **DLL がロックされている場合は PostgreSQL サービスを停止**し、`NEW_DIR` 内の検証済み DLL・`.control`・`.sql` ファイルを PostgreSQL インストールディレクトリへ上書き配置した後、サービスを再起動します。
4. 拡張機能を導入している **各データベースで SQL アップグレードを実行**します。
   ```sql
   ALTER EXTENSION <extension_name> UPDATE;
   ```
   （拡張機能側の要件によりバージョン指定が必要な場合は `ALTER EXTENSION <extension_name> UPDATE TO '<target_version>';` を使用します。）
5. `SELECT extname, extversion FROM pg_extension;` で更新後のバージョンを確認します。

## 2. PostgreSQL メジャーバージョン更新時（PG 15〜19）の注意

拡張機能バイナリは PostgreSQL メジャーバージョン（`15`〜`19`、[バージョニング方針](../../../docs/VERSIONING_ja.md) および [非推奨化方針](../../../docs/DEPRECATION_ja.md) 参照）ごとにビルドされています。新しいメジャーバージョンへ移行する場合は以下を実施してください。
- 移行先の `--pg MAJOR` に一致するパッケージを `pgextwin download` で取得し、`pgextwin verify DIR` で検証する。
- `pg_upgrade` や論理バックアップ復元（`pg_dump` / `pg_restore`）の前に、検証済みバイナリを移行先 PostgreSQL のディレクトリへ配置する。

## 3. 拡張機能のアンインストール

1. 拡張機能を導入している **すべてのデータベースで拡張を削除**します。
   ```sql
   DROP EXTENSION <extension_name>;
   ```
   依存オブジェクトがある場合は、`CASCADE` を使う前に影響範囲を必ず確認してください。
2. **`postgresql.conf` の設定解除（該当する場合）**: `shared_preload_libraries` に当該拡張を記載している場合は記述を削除し、PostgreSQL サービスを再起動して DLL の読み込みを解除します。
3. **配置済みファイルの手動削除**: PostgreSQL インストールディレクトリ（`lib` および `share\extension`）から当該拡張の DLL・`.control`・`.sql` ファイルを手動で削除し、不要になった作業用ダウンロードフォルダも整理します。

## 4. 関連文書

- 対訳: [Upgrade & Uninstall Guide (EN)](../../en/docs/upgrade-uninstall.md)
- 関連ワークフローガイド: [ダウンロードガイド](download.md) | [検証（Verify）ガイド](verify.md)
- 関連文書: [インストールガイド](install.md) | [FAQ](faq.md) | [トラブルシューティング](troubleshooting.md) | [利用規約](terms.md) | [バージョニング方針](../../../docs/VERSIONING_ja.md) | [非推奨化方針](../../../docs/DEPRECATION_ja.md)
