# クイックスタートガイド — pgextwin

- 言語: [English](../../en/docs/quickstart.md) | 日本語
- ドキュメントサイト: `https://pgextwin.github.io/catalog`

`pgextwin` CLI と `pgextwin.catalog.feed/v1` を使い、4 ステップで検証済みのローカルパッケージフォルダを作成する最短手順です。

> **注意:** `list`・`download`・`verify` および既定の `install`（ドライラン）は PostgreSQL を一切変更しません。明示的に `--apply` を指定した `pgextwin install` のみが停止済み Windows NTFS 上の PostgreSQL へ検証済みpgextwin提供の拡張を適用します（Windows サービス・Windows レジストリ・データベースは変更しません）。

## 1. CLI バイナリの動作確認

`cli-v1.0.0` の配布資産を差し替えた `install` 有効化済み `pgextwin` 実行ファイル（`1.0.0`、配布 URL: `https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe`、SHA-256: `a86f8fc14f0ca887b039afe87c82d57ea523be8a0730d2d2a002eb36c878fbbe`）を `PATH` の通ったフォルダへ配置（または直接実行）し、応答を確認します。

```powershell
pgextwin --version
pgextwin list --help
```

## 2. 利用中の PostgreSQL メジャー向けパッケージを検索

ご利用の PostgreSQL メジャーバージョン（例: `17`）とアーキテクチャ（`x64`）に一致するパッケージを一覧表示します。

```powershell
pgextwin list --pg 17 --arch x64
```

必要に応じて `--query TEXT`、`--origin central|external|standalone|all`、`--category extensions|spatial|tools|drivers` で絞り込めます。

## 3. 新規出力フォルダへダウンロード

単体の PostgreSQL 紐づきパッケージを取得する場合は、パッケージ名・数値の `--pg MAJOR`・既存の親ディレクトリ配下の **新規フォルダ名**（`--output DIR`）を指定します。

```powershell
pgextwin download NAME --pg 17 --arch x64 --output my_ext_pg17
```

- `my_ext_pg17` は未作成のフォルダ名である必要があり、半角英数字・ハイフン（`-`）・アンダースコア（`_`）のみ使用できます（Windows 予約デバイス名 `CON` / `PRN` / `AUX` / `NUL` / `COM1`〜`COM9` / `LPT1`〜`LPT9` は不可）。
- ダウンロード時に元バイト列を転送・再検証し、指定した全対象の取得が成功した場合にのみ受領記録（receipt）と署名付き `pgextwin.catalog.feed/v1` 証明が `my_ext_pg17` 内に保存されます。

## 4. 出力フォルダの検証

ファイルを配置する前に、出力フォルダ全体（アーキテクチャフィルタなし）を検証します。

```powershell
pgextwin verify my_ext_pg17
```

`list` / `download` / `verify` / `install` はいずれも `--json` を付けることで、スクリプトや CI パイプライン向けの JSON 出力を取得できます。

## 5. 任意: pgextwin提供の拡張の保護付きインストール（`pgextwin install`）

`pgextwin/catalog`（repo ID `1512723737`・`refs/heads/main`）の真正署名 grant と、既存 250 枠の凍結 legacy pin（`1405931353`）・46 枠の `production-evidence-46.json` `observed-production` 例外・今後の更新ビルドの `1512723678` タグ来歴が揃ったpgextwin提供のZIP拡張（既存 296 枠は再ビルド・feed 差し替えなし）では、ローカルの `--proof-dir DIR` に 3 証跡を配置してまずドライランを実行し（基準例: PostgreSQL `18` の `hypopg`）、PostgreSQL を停止してから `--apply` を実行します。

```powershell
pgextwin install hypopg --version 1.4.6 --revision 1 --pg-config "C:\Program Files\PostgreSQL\18\bin\pg_config.exe" --proof-dir C:\pgextwin-proofs\hypopg-pg18
# PostgreSQL 停止後に適用:
pgextwin install hypopg --version 1.4.6 --revision 1 --pg-config "C:\Program Files\PostgreSQL\18\bin\pg_config.exe" --proof-dir C:\pgextwin-proofs\hypopg-pg18 --apply
```

PostgreSQL を起動して `CREATE EXTENSION hypopg;` を実行し、`.pgextwin-install\OWNERS.json` 台帳を確認します。`--offline`、`--replace`、ポリシー固定値、ロールバック詳細は [インストールガイド](install.md) を参照してください。

## 6. 次のステップおよび関連文書

- 対訳: [Quickstart Guide (EN)](../../en/docs/quickstart.md)
- 関連オンボーディング文書: [はじめに](getting-started.md) | [CLI クイックリファレンス](cli-quick-reference.md)
- 関連文書: [ダウンロードガイド](download.md) | [検証（Verify）ガイド](verify.md) | [インストールガイド](install.md) | [FAQ](faq.md) | [トラブルシューティング](troubleshooting.md)

> **サポート・ポリシー注記**: 個人メールアドレスは非公開です。一般的なご質問は GitHub Discussions、セキュリティ脆弱性の報告は GitHub Private Vulnerability Reporting（初回応答7日以内ベストエフォート）をご利用ください。廃止告知期間（90日・セキュリティ緊急時を除く）は `docs/DEPRECATION_ja.md` を参照してください。
