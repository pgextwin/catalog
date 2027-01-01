# インストールガイド — pgextwin（Windows）

> 対訳: [English (`site/en/docs/install.md`)](../../en/docs/install.md) | ドキュメントハブ: `site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）

## 1. 前提条件

- **OS**: Windows（pgextwin提供の拡張機能は `x64`。CLI のフィルタは `--arch x86|all` にも対応）
- **PostgreSQL**: 導入済みの PostgreSQL `15` / `16` / `17` / `18` / `19`
- **CLI**: `https://github.com/pgextwin/catalog/releases/download/cli-v1.1.0/pgextwin.exe` から取得し、SHA-256 `7c59efcc4e024f18366d6a7e9f903e831af55328d435d465ae1ca1ec777ac3f8` を確認した `pgextwin.exe`（`cli-v1.1.0`）。ローカルで `pgextwin --version` および `pgextwin install --help` を確認します。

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

`pgextwin list`・`download`・`verify` および既定の `install`（ドライラン計画）は非侵襲であり、PostgreSQL 本体・Windows サービス・Windows レジストリ・外部設定ファイル・独自の `PGEXTWIN_*` 環境変数を変更しません。`pgextwin download` は選択対象すべてが成功した場合にのみ、完了レシートと署名済み `pgextwin.catalog.feed/v1` 証跡を `--output DIR` に書き出します（`pgextwin install --offline --cache DIR` 向けのオフラインキャッシュを準備する場合は絶対パスで `--cache DIR` を指定します）。

## 4. ステップ 3: ステージングディレクトリのオフライン検証

PostgreSQL へ配置する前に、取得ファイル・レシート・署名済みフィード証跡を検証します。

```powershell
pgextwin verify .\pgextwin_pg17 --json
```

`pgextwin verify DIR` はアーキテクチャフィルタなしでディレクトリ全体をオフライン検証します。

## 5. ステップ 4: PostgreSQL への配置と有効化

### Windows NTFS 上の保護付き CLI インストール

`pgextwin install` は、ローカルの Windows NTFS 上の PostgreSQL を対象に、承認済みの ZIP 拡張パッケージ（サイズ `<= 128 MiB`）に対応します。**既定動作はドライラン計画のみ**であり、`--apply` を明示指定しない限り PostgreSQL 側のファイルは一切変更しません。

`pg_show_plans` 2.1.8 は PG15〜18 では既定で Cybertec 版を使用します。オンラインで pgextwin 版を導入するには `--origin central` を指定します。PG19 は pgextwin 版です。オフラインでは保存済みの提供元と一致する必要があります。

1. オンラインでは証跡を自動取得します。オフラインでは `INSTALL-GRANT.json`（v2）と `INSTALL-GRANT.sigstore.json` を含むディレクトリを `--proof-dir DIR` に絶対パスで指定します。SLSA 対象の場合のみ `ARTIFACT-PROVENANCE.sigstore.json` も必要です。
2. **まずドライラン検証計画を実行**します（PostgreSQL ファイルは変更されません。基準例: PostgreSQL `18` の `hypopg`）。

```powershell
pgextwin install hypopg --version 1.4.6 --revision 1 --pg-config "C:\Program Files\PostgreSQL\18\bin\pg_config.exe" --proof-dir C:\pgextwin-proofs\hypopg-pg18
```

   エアギャップ環境や事前キャッシュ済みパッケージを利用する場合は、`--offline` と `--cache DIR` または `--bundle DIR` を指定します。

```powershell
pgextwin install hypopg --version 1.4.6 --revision 1 --pg-config "C:\Program Files\PostgreSQL\18\bin\pg_config.exe" --offline --cache C:\pgextwin-cache --proof-dir C:\pgextwin-proofs\hypopg-pg18
```

3. **PostgreSQL サービスを停止**した上で、`--apply` を付けて保護付き NTFS トランザクションを実行します（既存の `pgextwin` 管理下ファイルを意図的に更新する場合のみ `--replace` を併用します）。

```powershell
pgextwin install hypopg --version 1.4.6 --revision 1 --pg-config "C:\Program Files\PostgreSQL\18\bin\pg_config.exe" --proof-dir C:\pgextwin-proofs\hypopg-pg18 --apply
```

4. **PostgreSQL を起動**し、`psql` で接続して `CREATE EXTENSION hypopg;` を実行し（`shared_preload_libraries` が必要な拡張では事前に設定）、`.pgextwin-install\OWNERS.json` 台帳に導入ファイルが記録されたことを確認します。

#### CLI 出力文言・エラー対処・所有権保護・ロールバックと復旧

- **成功時の標準出力（テキスト形式）**:
  - ドライラン: `Verified plan only: <NAME> <VERSION> (revision <N>, <ORIGIN>), PG<MAJOR>/<ARCH>, <COUNT> file(s). No PostgreSQL file changed.`
  - `--apply` 成功: `Applied: <NAME> <VERSION> (revision <N>, <ORIGIN>), PG<MAJOR>/<ARCH>, <APPLIED> file(s) updated (<TOTAL> total).`
- **そのまま出力される `V1Error` コード（テキスト・`--json` 共通）**:
  - `install_trust_not_configured`（終了コード `5`）: バイナリ内に独立固定された承認／ビルドポリシーが未登録（バンドル内ファイルから信頼付与不可）。
  - `install_proofs_required`（終了コード `5`）: `--proof-dir DIR` 未指定。
  - `install_route_not_approved`（終了コード `5`）は未対応のパッケージ形式を示します。
  - `install_asset_too_large`（終了コード `5`）: アーカイブが `128 MiB` 超過。
  - `unsupported_install_target`（終了コード `6`）: 保護付き `--apply` は対応するローカル Windows NTFS 上の PostgreSQL が必須。
  - `no_match`（終了コード `3`）・`ambiguous_target`（終了コード `2`）・`invalid_argument`（終了コード `2`）: パッケージ／版／リビジョン不一致または引数不正。
- **検証・稼働中サーバー・所有権・中断復旧ガード（`verification_failed`、終了コード `5`）**:
  - 現行 CLI の例外ハンドラでは、`InvalidDataException` に該当する内部ガード違反はすべて終了コード `5`・コード `verification_failed`・メッセージ `The Catalog, receipt or asset failed verification.` として出力されます（I/O・ACL 失敗時は終了コード `6` `local_io_error`）。証跡の期限切れ・不一致・過去シーケンス再送、`postgres` プロセス稼働中、CLI 未管理または外部改変ファイルとの衝突、`--replace` なしの既存 CLI 管理ファイル更新、中断トランザクションによる `<PGROOT>\.pgextwin-install\JOURNAL.json` / `pending` 残存がいずれも該当します。
- **ジャーナル記録によるロールバックと復旧**: `--apply` は `<PGROOT>\.pgextwin-install\JOURNAL.json` を記録し、ハンドル束縛 NTFS リネーム後に `OWNERS.json` を最後にコミットします。適用途中で失敗した場合は自動ロールバックされ、切り戻し成功時は一時／バックアップファイルを整理します。異常終了等で `JOURNAL.json` または `pending` が残存した場合、次回実行は `verification_failed`（終了コード `5`）で停止するため、運用者が残存状態を確認・解消してから再実行してください。

### 方法 B: 手動配置（`external` / `standalone` パッケージまたは手動運用）

1. 検証済みアーカイブ内の README、ライセンスファイル、第三者通知を確認します。
2. 拡張機能ファイル（`lib\`、`share\extension\` など）を対応する PostgreSQL インストール先へコピーします（`shared_preload_libraries` が必要な拡張では PostgreSQL サービスを再起動します）。
3. `psql` で接続し、`CREATE EXTENSION <extension_name>;` を実行します。

## 6. 関連ドキュメント

- **FAQ・トラブルシューティング**: [faq.md](faq.md)、[troubleshooting.md](troubleshooting.md)
- **詳細 CLI ガイド**: [download.md](download.md)、[verify.md](verify.md)、[upgrade-uninstall.md](upgrade-uninstall.md)、[quickstart.md](quickstart.md)、[cli-reference.md](cli-reference.md)
- **リポジトリ・サポート**: [README_ja.md](../../../README_ja.md)、[SUPPORT_ja.md](https://github.com/pgextwin/build/blob/main/SUPPORT_ja.md)、[index.md](index.md)
