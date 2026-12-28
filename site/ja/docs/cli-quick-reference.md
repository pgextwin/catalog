# CLI クイックリファレンス・初回チェックリスト — pgextwin

- 言語: [English](../../en/docs/cli-quick-reference.md) | 日本語
- ドキュメントサイト: `https://pgextwin.github.io/catalog`

検証済み `pgextwin` CLI 1.0 契約（`pgextwin.catalog.feed/v1`）の早見表と、初回配置前の確認チェックリストです。

## 1. コマンド一覧

```powershell
pgextwin list [--query TEXT] [--origin ORIGIN] [--pg MAJOR|all] [--arch x64|x86|all] [--category CATEGORY] [--json]
pgextwin download NAME [--origin ORIGIN] [--pg MAJOR] [--arch x64|x86] [--output DIR] [--json]
pgextwin download --all --origin ORIGIN --pg MAJOR|all --arch x64|x86|all [--category CATEGORY] [--output DIR] [--json]
pgextwin verify DIR [--json]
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
| `--json` | フラグ | 自動化・CI 向けの JSON 形式出力。 |

## 3. 初回チェックリスト

- [ ] `pgextwin --version` が想定リリース（`1.0.0`）と一致することを確認した。
- [ ] `pgextwin download` 実行前に、対象 PostgreSQL メジャーバージョン（`15`〜`19`）とアーキテクチャ（`x64` / `x86`）を確認した。
- [ ] ASCII 命名規則を満たす新規の `--output DIR` フォルダ名を指定した。
- [ ] `pgextwin verify DIR`（アーキテクチャフィルタなしでフォルダ全体を検証）を実行し、検証成功を確認した。
- [ ] 手動配置の前に [インストールガイド](install.md) を確認した（`pgextwin` はインストール・アップグレード・アンインストールや DB・レジストリ・外部設定変更を行いません）。

## 4. 関連文書

- 対訳: [CLI Quick Reference & First-Run Checklist (EN)](../../en/docs/cli-quick-reference.md)
- 関連オンボーディング文書: [はじめに](getting-started.md) | [クイックスタートガイド](quickstart.md)
- 関連文書: [ダウンロードガイド](download.md) | [検証（Verify）ガイド](verify.md) | [インストールガイド](install.md) | [アップグレード・アンインストールガイド](upgrade-uninstall.md) | [バージョニング方針](../../../docs/VERSIONING_ja.md)

> **サポート・ポリシー注記**: 個人メールアドレスは非公開です。一般的なご質問は GitHub Discussions、セキュリティ脆弱性の報告は GitHub Private Vulnerability Reporting（初回応答7日以内ベストエフォート）をご利用ください。廃止告知期間（90日・セキュリティ緊急時を除く）は `docs/DEPRECATION_ja.md` を参照してください。
