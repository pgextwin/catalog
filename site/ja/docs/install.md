# インストールガイド — pgextwin（Windows）

> 対訳: [English (`site/en/docs/install.md`)](../../en/docs/install.md) | ドキュメントハブ: `site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）

## 1. 前提条件

- **OS**: Windows（中央ビルド拡張機能は `x64`。CLI のフィルタは `--arch x86|all` にも対応）
- **PostgreSQL**: 導入済みの PostgreSQL `15` / `16` / `17` / `18` / `19`
- **CLI**: `https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe` から取得し、SHA-256 `a86f8fc14f0ca887b039afe87c82d57ea523be8a0730d2d2a002eb36c878fbbe` を確認した `pgextwin.exe`（`cli-v1.0.0`）。ローカルで `pgextwin --version` を確認します。

## 2. ステップ 1: 適合パッケージの確認

対象 PostgreSQL メジャーバージョン（例: PostgreSQL `17`）のパッケージ一覧を確認します。

```powershell
pgextwin list --pg 17 --arch x64
```

`--query TEXT`、`--origin central|external|standalone|all`、`--category extensions|spatial|tools|drivers` での絞り込みや `--json` 出力にも対応しています。詳細は `pgextwin list --help` で確認できます。

## 3. ステップ 2: 検証済みアーカイブのダウンロード

既存の親ディレクトリ配下に**新規フォルダ名**を指定して単体パッケージを取得します（ASCII 英数字、`-`、`_` のみ。`CON`、`PRN`、`AUX`、`NUL`、`COM1`–`COM9`、`LPT1`–`LPT9` の予約デバイス名は不可）。

```powershell
pgextwin download postgis --pg 17 --arch x64 --output .\pgextwin_pg17
```

一括取得する場合は `--origin` と `--arch` を明示します（`standalone` ツールは数値の `--pg MAJOR` を指定しない場合にのみ含まれます）。

```powershell
pgextwin download --all --origin central --pg 17 --arch x64 --output .\pgextwin_central_pg17
```

`pgextwin` は非侵襲であり、PostgreSQL 本体・Windows サービス・Windows レジストリ・外部設定ファイル・独自の `PGEXTWIN_*` 環境変数を変更しません。選択対象すべてが成功した場合にのみ、完了レシートと署名済み `pgextwin.catalog.feed/v1` 証跡を `--output DIR` に書き出します。

## 4. ステップ 3: ステージングディレクトリのオフライン検証

PostgreSQL へコピーする前に、取得ファイル・レシート・署名済みフィード証跡を検証します。

```powershell
pgextwin verify .\pgextwin_pg17 --json
```

`pgextwin verify DIR` はアーキテクチャフィルタなしでディレクトリ全体をオフライン検証します。

## 5. ステップ 4: PostgreSQL への配置と有効化

1. 検証済みアーカイブ内の README、ライセンスファイル、第三者通知を確認します。
2. 拡張機能ファイル（`lib\`、`share\extension\` など）を対応する PostgreSQL インストール先へコピーします（`shared_preload_libraries` が必要な拡張では PostgreSQL サービスを再起動します）。
3. `psql` で接続し、`CREATE EXTENSION <extension_name>;` を実行します。

## 6. 関連ドキュメント

- **FAQ・トラブルシューティング**: [faq.md](faq.md)、[troubleshooting.md](troubleshooting.md)
- **詳細 CLI ガイド**: `site/ja/docs/download.md`、`site/ja/docs/verify.md`、`site/ja/docs/upgrade-uninstall.md`、`site/ja/docs/quickstart.md`、`site/ja/docs/cli-reference.md`
- **リポジトリ・サポート**: `README_ja.md`、`docs/website/website-copy-ja.md`、`https://github.com/pgextwin/build/blob/main/SUPPORT_ja.md`、`site/ja/docs/index.md`
