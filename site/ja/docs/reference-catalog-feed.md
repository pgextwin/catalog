# リファレンス: カタログ・署名付きフィード — pgextwin

- 言語: [English](../../en/docs/reference-catalog-feed.md) | 日本語
- ドキュメントサイト: `https://pgextwin.github.io/catalog`

`pgextwin` のカタログ分類軸、出力フォルダ生成物、および署名付きフィード証明仕様（`pgextwin.catalog.feed/v1`、CLI `1.0.0`）の技術リファレンスです。

## 1. カタログ分類軸

| 分類軸 | オプション | 指定可能な値 | 規則 |
| --- | --- | --- | --- |
| 配布元（Origin） | `--origin` | `central`, `external`, `standalone`, `all` | `pgextwin download --all` では明示指定が必須。 |
| カテゴリ（Category） | `--category` | `extensions`, `spatial`, `tools`, `drivers` | `pgextwin list` および `pgextwin download --all` の任意フィルタ。 |
| PostgreSQL メジャー | `--pg` | `15`, `16`, `17`, `18`, `19`, `all` | 単体 PG 紐づきパッケージの `download NAME` では数値指定が必須。`standalone` ツールは数値メジャー未指定時のみ対象。 |
| アーキテクチャ | `--arch` | `x64`, `x86`, `all` | `pgextwin download --all` では明示指定が必須。 |

## 2. 出力フォルダ（`--output DIR`）仕様

- `DIR` は既存の親ディレクトリ配下に作成する **新規フォルダ名** であること。
- 使用可能文字は半角英字（`A–Z`, `a–z`）、半角数字（`0–9`）、ハイフン（`-`）、アンダースコア（`_`）のみ。
- Windows 予約デバイス名（`CON`, `PRN`, `AUX`, `NUL`, `COM1`〜`COM9`, `LPT1`〜`LPT9`）は不可。

## 3. 受領記録（Receipt）と署名付きフィード証明（`pgextwin.catalog.feed/v1`）

- 各ダウンロードは元ファイルのバイト列を転送・再検証します。
- **受領記録（receipt）** および **署名付きフィード証明** は、**指定した全対象の取得が成功した場合にのみ** `DIR` 内に保存されます。
- 検証済みカタログフィード形式識別子は `pgextwin.catalog.feed/v1` です（公開エンドポイント URL: `https://pgextwin.github.io/catalog/feed/v1/current.json`）。
- `pgextwin verify DIR` は **アーキテクチャフィルタなし** で出力フォルダ全体を検証します。

## 4. 安全契約・ライフサイクルおよびサポート窓口

`install` 有効化済み CLI（`1.0.0`）では、`list`・`download`・`verify` および既定の `install`（ドライラン）は PostgreSQL ファイルを一切変更しません。明示指定の `pgextwin install --apply [--replace]` のみが、固定ポリシー（`InstallApprovalWorkflow`: `cli-install-grant.yml`、`InstallBuildWorkflow`: `build-extension.yml`、`InstallSequenceFloor`: `1`）に対して `--proof-dir DIR` 証跡を検証した上で、停止済み Windows NTFS 上の PostgreSQL へpgextwin提供のZIP拡張を配置します。Windows サービス・Windows レジストリ・データベース・外部設定ファイル・独自の `PGEXTWIN_*` 環境変数は変更・定義しません。

- **フィード・CLI の非推奨化方針**: フィード項目や CLI オプションの廃止・非推奨化は [非推奨化方針](../../../docs/DEPRECATION_ja.md) に従い、90日前告知（セキュリティ緊急時は例外）を行います。
- **問い合わせ・セキュリティ報告**: カタログやフィードに関する一般的な質問は GitHub Discussions を利用してください。署名付きフィードや検証証明に関する脆弱性報告は、個人メールアドレスを非公開としたうえで GitHub Private Vulnerability Reporting へ集約します（初回応答は 7 日以内のベストエフォート）。

## 5. 関連文書

- 対訳: [Reference: Catalog & Signed Feed (EN)](../../en/docs/reference-catalog-feed.md)
- 関連リファレンス: [API リファレンス: JSON 出力・自動化連携](api-json-automation.md) | [CLI 1.0 完全リファレンス](cli-reference.md)
- 関連文書: [基本概念](concepts.md) | [アーキテクチャ概要](architecture-overview.md) | [ダウンロードガイド](download.md) | [検証（Verify）ガイド](verify.md) | [バージョニング方針](../../../docs/VERSIONING_ja.md) | [非推奨化方針](../../../docs/DEPRECATION_ja.md)
