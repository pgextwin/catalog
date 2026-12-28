# CLI 1.0 完全リファレンス — pgextwin

- 言語: [English](../../en/docs/cli-reference.md) | 日本語
- ドキュメントサイト: `https://pgextwin.github.io/catalog`

`pgextwin` CLI 1.0（`pgextwin.catalog.feed/v1`、`1.0.0`）のコマンドライン完全仕様です。初回利用者向けの簡易チェックリストは [はじめに](getting-started.md) および [CLI クイックリファレンス](cli-quick-reference.md) を参照してください。

> **安全境界:** `list`・`download`・`verify` および既定の `install`（ドライラン）は厳格に非侵襲です。明示的に `--apply`（必要に応じ `--replace`）を指定した `pgextwin install` のみが、停止済み Windows NTFS 上の PostgreSQL 対象ディレクトリ（`lib\`・`share\extension\`・`.pgextwin-install\`）へ検証済みpgextwin提供の拡張を適用します。いずれのコマンドも Windows サービス・Windows レジストリ・データベース・外部設定ファイルを変更せず、独自の `PGEXTWIN_*` 環境変数も読み込みません。

## 1. `pgextwin list`

```powershell
pgextwin list [--query TEXT] [--origin ORIGIN] [--pg MAJOR|all] [--arch x64|x86|all] [--category CATEGORY] [--json]
```

- 指定条件に一致するパッケージを `pgextwin.catalog.feed/v1` から一覧表示します。
- `ORIGIN`: `central` / `external` / `standalone` / `all`
- `CATEGORY`: `extensions` / `spatial` / `tools` / `drivers`
- `--pg MAJOR|all`: 数値のメジャーバージョン（`15`〜`19`）または `all`。`standalone` ツールは数値メジャーを指定しない場合のみ対象に含まれます。

## 2. `pgextwin download`（単体取得）

```powershell
pgextwin download NAME [--origin ORIGIN] [--pg MAJOR] [--arch x64|x86] [--output DIR] [--json]
```

- 指定した単体パッケージを取得し、元バイト列を再検証します。
- 単体の PostgreSQL 紐づきパッケージでは数値の `--pg MAJOR`（`15`〜`19`）指定が必須です。
- `--output DIR` は既存の親ディレクトリ配下に作成する新規 ASCII フォルダ名（英数字・`-`・`_`、Windows 予約デバイス名 `CON`/`PRN`/`AUX`/`NUL`/`COM1`〜`COM9`/`LPT1`〜`LPT9` 不可）である必要があります。
- 受領記録（receipt）および署名付き `pgextwin.catalog.feed/v1` 証明は、全対象の取得が成功した場合にのみ `DIR` 内へ保存されます。

## 3. `pgextwin download --all`（一括取得）

```powershell
pgextwin download --all --origin ORIGIN --pg MAJOR|all --arch x64|x86|all [--category CATEGORY] [--output DIR] [--json]
```

- 条件に一致する全パッケージを一括取得します。
- `--origin` および `--arch`（`x64` / `x86` / `all`）の明示指定が必須です。

## 4. `pgextwin verify`

```powershell
pgextwin verify DIR [--json]
```

- **アーキテクチャフィルタなし** で出力フォルダ `DIR` 全体を、保存済み受領記録・署名付き `pgextwin.catalog.feed/v1` 証明・元ファイルバイト列に対して検証します。

## 5. `pgextwin install`

```powershell
pgextwin install NAME --version VERSION --revision NUMBER --pg-config ABSOLUTE_PATH --proof-dir DIR [--apply [--replace]] [--json]
pgextwin install NAME --version VERSION --revision NUMBER --pg-config ABSOLUTE_PATH --offline (--cache DIR | --bundle DIR) --proof-dir DIR [--apply [--replace]] [--json]
```

- ローカルの Windows NTFS 上の PostgreSQL を対象に、`pgextwin/build` 配布の `origin == "central"` ZIP 拡張（`<= 128 MiB`）に対応します。
- **既定動作はドライラン**であり、PostgreSQL ファイルを変更せずにフィード・アーカイブ・`--proof-dir` の信頼証跡を検証します。
- `--proof-dir DIR`（必須のローカル絶対パス）には、`INSTALL-AUTHORIZATION.json`、`INSTALL-AUTHORIZATION.sigstore.json`（`cli-install-grant.yml` で検証）、`ARTIFACT-PROVENANCE.sigstore.json`（既存 250 枠は凍結 legacy pin `1405931353`/`central-extension-attested.yml`/`refs/heads/main`、46 枠は `production-evidence-46.json` SHA-256 `b5edd8f553102e0f0bfa7171067e2d0ac356129a6a3bb24204068e0f6c2ce4dc` 固定の `observed-production` 例外、今後の更新ビルドは `1512723678` の `build-extension.yml` で検証）およびシーケンス `>= 1` が必要です。
- `--apply` は PostgreSQL 停止状態でジャーナル付き NTFS 適用（`.pgextwin-install\JOURNAL.json`、最後に `OWNERS.json` コミット、失敗時自動ロールバック）を実行します。`--replace` は `--apply` 必須で、既存 CLI 管理ファイルの置換を許可します。
- 成功時標準出力: ドライランは `Verified plan only: ... No PostgreSQL file changed.`、`--apply` は `Applied: ... file(s) updated (... total).` を出力します。
- 主なエラーコード: `install_trust_not_configured`（終了コード `5`）、`install_proofs_required`（終了コード `5`）、`install_route_not_approved`（終了コード `5`）、`install_asset_too_large`（終了コード `5`）、`verification_failed`（終了コード `5`、証跡・稼働中 PG・所有権・シーケンス・中断ジャーナルの各ガードを集約）、`unsupported_install_target`（終了コード `6`）、`local_io_error`（終了コード `6`）。詳細と復旧手順は [インストールガイド](install.md) を参照してください。

## 6. ヘルプ・バージョン確認

```powershell
pgextwin COMMAND --help
pgextwin --version
```

## 7. 関連文書

- 対訳: [CLI 1.0 Full Reference (EN)](../../en/docs/cli-reference.md)
- 関連リファレンス: [リファレンス: カタログ・署名付きフィード](reference-catalog-feed.md) | [API リファレンス: JSON 出力・自動化連携](api-json-automation.md)
- 関連文書: [はじめに](getting-started.md) | [CLI クイックリファレンス](cli-quick-reference.md) | [ダウンロードガイド](download.md) | [検証（Verify）ガイド](verify.md) | [インストールガイド](install.md) | [バージョニング方針](../../../docs/VERSIONING_ja.md)

> **サポート・ポリシー注記**: 個人メールアドレスは非公開です。一般的なご質問は GitHub Discussions、セキュリティ脆弱性の報告は GitHub Private Vulnerability Reporting（初回応答7日以内ベストエフォート）をご利用ください。廃止告知期間（90日・セキュリティ緊急時を除く）は `docs/DEPRECATION_ja.md` を参照してください。
