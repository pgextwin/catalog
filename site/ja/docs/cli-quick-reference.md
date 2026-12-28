# CLI クイックリファレンス・初回チェックリスト — pgextwin

- 言語: [English](../../en/docs/cli-quick-reference.md) | 日本語
- ドキュメントサイト: `https://pgextwin.github.io/catalog`

検証済み `pgextwin` CLI 1.0 契約（`pgextwin.catalog.feed/v1`）の早見表と、初回配置前の確認チェックリストです。

## 1. コマンド一覧

```powershell
pgextwin list [--query TEXT] [--origin ORIGIN] [--pg MAJOR|all] [--arch x64|x86|all] [--category CATEGORY] [--json]
pgextwin download NAME [--origin ORIGIN] [--pg MAJOR] [--arch x64|x86] [--output DIR | --cache DIR] [--json]
pgextwin download --all --origin ORIGIN --pg MAJOR|all --arch x64|x86|all [--category CATEGORY] [--output DIR] [--json]
pgextwin verify DIR [--json]
pgextwin install NAME --version VERSION --revision NUMBER --pg-config ABSOLUTE_PATH --proof-dir DIR [--apply [--replace]] [--json]
pgextwin install NAME --version VERSION --revision NUMBER --pg-config ABSOLUTE_PATH --offline (--cache DIR | --bundle DIR) --proof-dir DIR [--apply [--replace]] [--json]
pgextwin COMMAND --help
pgextwin --version
```

## 2. オプション早見表

| オプション | 指定可能な値 | 補足 |
| --- | --- | --- |
| `--origin` | `central` / `external` / `standalone` / `all` | `download --all` では明示指定が必須。 |
| `--category` | `extensions` / `spatial` / `tools` / `drivers` | `list` および `download --all` の任意フィルタ。 |
| `--pg` | `15`〜`19` / `all` | 単体 PG 紐づきパッケージの `download NAME` では数値指定が必須。`standalone` ツールは数値メジャー未指定時のみ対象。 |
| `--arch` | `x64` / `x86` / `all` | `download --all` では明示指定が必須。 |
| `--output DIR` | 新規フォルダ名 | 既存の親ディレクトリ配下に半角英数字・`-`・`_` のみで指定（Windows 予約デバイス名 `CON`/`PRN`/`AUX`/`NUL`/`COM1`〜`COM9`/`LPT1`〜`LPT9` は不可）。 |
| `--proof-dir DIR` | ローカル絶対パス | `pgextwin install` に必須の証跡ディレクトリ（`INSTALL-AUTHORIZATION.json`・`INSTALL-AUTHORIZATION.sigstore.json`・`ARTIFACT-PROVENANCE.sigstore.json`）。 |
| `--apply` / `--replace` | フラグ | 停止済み PostgreSQL への明示的な保護付き Windows NTFS 適用（`OWNERS.json` 管理下ファイルの更新には `--apply --replace` を併用）。 |
| `--json` | フラグ | 自動化・CI 向けの JSON 形式出力。 |

## 3. 初回チェックリスト

- [ ] `pgextwin --version` が `install` 有効化済みリリース（`1.0.0`）と一致することを確認した。
- [ ] `pgextwin download` または `pgextwin install` 実行前に、対象 PostgreSQL メジャーバージョン（`15`〜`19`）とアーキテクチャ（`x64` / `x86`）を確認した。
- [ ] ASCII 命名規則を満たす新規の `--output DIR` フォルダ名（オフライン `install` 時は `--cache DIR`）を指定した。
- [ ] `pgextwin verify DIR`（アーキテクチャフィルタなしで全体検証）および `pgextwin install` ドライランを実行し、検証成功を確認した。
- [ ] PostgreSQL 停止状態での `pgextwin install --apply`（`hypopg` PG18 実 E2E 基準: `CREATE EXTENSION` および `OWNERS.json` 台帳確認まで）または手動配置の前に [インストールガイド](install.md) を確認した。

## 4. 関連文書

- 対訳: [CLI Quick Reference & First-Run Checklist (EN)](../../en/docs/cli-quick-reference.md)
- 関連オンボーディング文書: [はじめに](getting-started.md) | [クイックスタートガイド](quickstart.md)
- 関連文書: [ダウンロードガイド](download.md) | [検証（Verify）ガイド](verify.md) | [インストールガイド](install.md) | [アップグレード・アンインストールガイド](upgrade-uninstall.md) | [バージョニング方針](../../../docs/VERSIONING_ja.md)

> **サポート・ポリシー注記**: 個人メールアドレスは非公開です。一般的なご質問は GitHub Discussions、セキュリティ脆弱性の報告は GitHub Private Vulnerability Reporting（初回応答7日以内ベストエフォート）をご利用ください。廃止告知期間（90日・セキュリティ緊急時を除く）は `docs/DEPRECATION_ja.md` を参照してください。
