# pgextwin ドキュメントハブ

- 言語: [English](../../en/docs/index.md) | 日本語
- ドキュメントサイト: `https://pgextwin.github.io/catalog` | CLI リリース: `cli-v1.0.0` | 最終確認日: `2026-12-28`

## 1. pgextwin ドキュメントへようこそ

`pgextwin`（`1.0.0`）は、署名済みカタログ（`pgextwin.catalog.feed/v1`）から Windows 版 PostgreSQL 拡張機能パッケージ等を一覧表示・ダウンロード・検証し、必要に応じて保護付きインストールを行う Windows CLI です。`list`・`download`・`verify` および既定の `install`（ドライラン）は非侵襲であり、明示指定の `pgextwin install --apply` は `--proof-dir DIR` 上の `pgextwin/catalog`（repo ID `1512723737`・`refs/heads/main`）真正署名 `INSTALL-AUTHORIZATION` と、既存 250 枠の凍結 legacy pin（`1405931353`・`central-extension-attested.yml`・`refs/heads/main`）・46 枠（11 拡張）の `production-evidence-46.json` 固定 `observed-production` 例外・今後の更新ビルドの `pgextwin/build`（`1512723678`・`refs/tags/<releaseTag>`）来歴を検証した上で、停止済み Windows NTFS 上の PostgreSQL へpgextwin提供のZIP拡張を適用します（Windows サービス・Windows レジストリ・データベース・外部設定ファイル・独自の `PGEXTWIN_*` 環境変数は変更しません）。

本ドキュメントハブは、**必須公開ドキュメント 34 テーマ（EN/JA 計 68 文書）**の正本入口・総目次であり、一括正式公開日（`2026-12-28`）に統一公開されます。

## 2. クイックコマンド確認（CLI 1.0）

```powershell
pgextwin --version
pgextwin list --origin central --pg 17 --arch x64
pgextwin download vector --origin central --pg 17 --arch x64 --output C:\pgextwin-staging\pg17_x64_run01
pgextwin verify C:\pgextwin-staging\pg17_x64_run01
pgextwin download --help
```

対応 `--origin`: `central` / `external` / `standalone` / `all`。対応 `--category`: `extensions` / `spatial` / `tools` / `drivers`。対応 PostgreSQL メジャーバージョン: `15`–`19`（または `all`。`standalone` ツールは数値の `--pg MAJOR` を指定しない場合にのみ含まれます）。対応アーキテクチャ: `x64` / `x86`（`--all` 指定時は `--origin` と `--arch` の明示が必須）。コマンド全仕様は [CLI 1.0 完全リファレンス](cli-reference.md)、日常の早見表は [CLI クイックリファレンス](cli-quick-reference.md) を参照してください。

## 3. はじめに・導入と基本操作（テーマ 1–10）

| # | テーマ | 配置先 / ドキュメント |
| --- | --- | --- |
| 1 | ドキュメントハブ（本ページ） | [ドキュメントハブ](index.md) |
| 2 | Web サイト紹介コピー | [Web サイトトップ](../index.html)（`docs/website/website-copy-ja.md`） |
| 3 | Getting Started（導入ガイド） | [はじめに](getting-started.md) |
| 4 | クイックスタート | [クイックスタートガイド](quickstart.md) |
| 5 | インストールガイド | [インストールガイド](install.md) |
| 6 | ダウンロードガイド | [ダウンロードガイド](download.md) |
| 7 | オフライン検証ガイド | [検証（Verify）ガイド](verify.md) |
| 8 | アップグレード・アンインストールガイド | [アップグレード・アンインストールガイド](upgrade-uninstall.md) |
| 9 | よくある質問（FAQ） | [FAQ](faq.md) |
| 10 | トラブルシューティング | [トラブルシューティング](troubleshooting.md) |

## 4. 概念・リファレンス・実践レシピ（テーマ 11–20）

| # | テーマ | 配置先 / ドキュメント |
| --- | --- | --- |
| 11 | CLI クイックリファレンス | [CLI クイックリファレンス](cli-quick-reference.md) |
| 12 | CLI 1.0 完全リファレンス | [CLI 1.0 完全リファレンス](cli-reference.md) |
| 13 | カタログフィードリファレンス（`pgextwin.catalog.feed/v1`） | [リファレンス: カタログ・署名付きフィード](reference-catalog-feed.md) |
| 14 | JSON 出力・自動化リファレンス | [API リファレンス: JSON 出力・自動化連携](api-json-automation.md) |
| 15 | 基本概念（Concepts） | [基本概念](concepts.md) |
| 16 | アーキテクチャ概要 | [アーキテクチャ概要](architecture-overview.md) |
| 17 | 用語集（Glossary） | [用語集](glossary.md) |
| 18 | ユースケース | [ユースケース](use-cases.md) |
| 19 | 実行例（Examples） | [CLI コマンド例](examples.md) |
| 20 | 実践レシピ（Recipes） | [運用レシピ](recipes.md) |

## 5. リリース・ライフサイクル・リポジトリ規約（テーマ 21–31）

| # | テーマ | 配置先 / ドキュメント |
| --- | --- | --- |
| 21 | リポジトリ README | [README](../../../README_ja.md) |
| 22 | リリースノート | リリースノート（ビルド側リポジトリ `docs/releases/release-notes-ja.md`） |
| 23 | 変更履歴（Changelog） | [CHANGELOG](../../../CHANGELOG_ja.md) |
| 24 | バージョニング方針 | [バージョニング方針](../../../docs/VERSIONING_ja.md) |
| 25 | 非推奨化（Deprecation）方針 | [非推奨化方針](../../../docs/DEPRECATION_ja.md) |
| 26 | コントリビューションガイド | コントリビューションガイド（ビルド側リポジトリ `CONTRIBUTING_ja.md`） |
| 27 | セキュリティポリシー | セキュリティポリシー（ビルド側リポジトリ `SECURITY_ja.md`） |
| 28 | サポートポリシー | サポートポリシー（ビルド側リポジトリ `SUPPORT_ja.md`） |
| 29 | 行動規範（Code of Conduct） | [行動規範](../../../CODE_OF_CONDUCT_ja.md) |
| 30 | Issue テンプレート（バグ報告／機能要望） | `.github/ISSUE_TEMPLATE/bug_report_ja.md`、`.github/ISSUE_TEMPLATE/feature_request_ja.md` |
| 31 | Pull Request テンプレート | `.github/PULL_REQUEST_TEMPLATE_ja.md` |

## 6. 法務・プライバシー・アクセシビリティおよび運用方針（テーマ 32–34）

| # | テーマ | 配置先 / ドキュメント |
| --- | --- | --- |
| 32 | プライバシー方針 | [プライバシー方針](privacy.md) |
| 33 | 利用規約 | [利用規約](terms.md) |
| 34 | アクセシビリティ方針 | [アクセシビリティ方針](accessibility.md) |

- **対訳版**: 同一の必須 34 テーマを収録する英語版ドキュメントハブは [Documentation Hub (EN)](../../en/docs/index.md) を参照してください。
- **追加運用ガイド**: 移行・CI/CD・エアギャップ搬送・Windows 権限・監査運用などの追加運用ガイドは、必須 34 テーマとは別枠で `https://pgextwin.github.io/catalog` 配下に公開されます。
- **サポート・セキュリティ・運用方針**: 非推奨化告知は 90 日前（セキュリティ緊急時は例外）とします。個人メールアドレスは非公開とし、一般的な問い合わせは GitHub Discussions、セキュリティ脆弱性報告は GitHub Private Vulnerability Reporting（初回応答は 7 日以内のベストエフォート）へ集約します。Web サイトのアクセス解析には [プライバシー方針](privacy.md) に定める Google Analytics 4（GA4）を利用します。
- **オフラインヘルプ**: ローカル環境でオプションを確認したい場合は、いつでも `pgextwin COMMAND --help` を実行できます。
