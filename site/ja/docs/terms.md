# 利用規約（Terms of Use）— pgextwin

> 対訳: [English (`site/en/docs/terms.md`)](../../en/docs/terms.md) | ドキュメントハブ: [ドキュメントハブ](index.md)（`https://pgextwin.github.io/catalog`） | 施行日: `2026-12-28`

## 1. 非公式コミュニティプロジェクトおよび対象範囲

pgextwin は、PostgreSQL 15〜19 拡張機能向けの Windows ビルド、署名付きカタログフィード（`pgextwin.catalog.feed/v1`）、および検証 CLI を提供する非公式オープンソースプロジェクトです（対象 origin: `central` / `external` / `standalone`、対象 category: `extensions` / `spatial` / `tools` / `drivers`）。PostgreSQL Global Development Group や各上流拡張開発元による公式提供・支援・推奨ではありません。

## 2. ライセンスおよび第三者の権利

- pgextwin 独自のツール、ビルド定義、およびドキュメントには **PostgreSQL License** を適用します。
- 各拡張機能、同梱ライブラリ、上流由来パッチには、各パッケージに同梱された上流ライセンスおよび第三者通知の条件がそのまま適用されます。
- 利用者は導入前に、該当するすべての第三者ライセンスおよび帰属表示要件を確認・遵守する責任を負います。

## 3. 検証責任・CLI 安全境界および無保証

すべてのアーカイブ、スクリプト、CLI バイナリ、およびカタログ情報は明示・黙示を問わずいかなる保証もなく**現状有姿（AS IS）**で提供されます。

- `pgextwin list`、`pgextwin download`、`pgextwin verify` および既定の `pgextwin install`（ドライラン）は PostgreSQL 本体やデータベースを変更しません。明示的に `pgextwin install --apply [--replace]` を指定した場合のみ、`--proof-dir DIR` 証跡を検証した上で停止済み Windows NTFS 上の PostgreSQL へ検証済みpgextwin提供のZIPファイルを適用します。
- `pgextwin install --apply` の実行または検証済みファイルの手動配置の前に、利用者は `pgextwin verify DIR` / `pgextwin install` ドライランを実行し、非本番環境で互換性・`OWNERS.json` 台帳状態・ライセンスを確認してください。

## 4. 非収録項目と外部リンク

カタログ内の「非収録」一覧（審査済み 23 件）は情報提供を目的として確認状況と公式参照先を掲載するものです（詳細は `docs/website/website-copy-ja.md` を参照）。pgextwin は外部サイトや第三者バイナリの可用性、安全性、正確性を管理・保証しません。

## 5. ライフサイクル・窓口および本規約の変更

- **統一施行日**: 本利用規約は一括正式公開の正式切替日（`2026-12-28`）より施行され、プロジェクトの更新に伴い改定されることがあります。
- **非推奨化方針**: 廃止・非推奨化は [非推奨化方針](../../../docs/DEPRECATION_ja.md) に従い、90日前告知（セキュリティ緊急時は例外）を行います。
- **問い合わせ・セキュリティ窓口**: 個人メールアドレスは非公開とします。一般的な問い合わせは GitHub Discussions、セキュリティ脆弱性報告は GitHub Private Vulnerability Reporting へ集約します（初回応答は 7 日以内のベストエフォート）。
- **アクセス解析**: カタログ Web サイトにおける Google Analytics 4（GA4）の利用については [プライバシー方針](privacy.md) に定めます。

## 6. 関連文書

- **関連ポリシー文書**: [プライバシー方針](privacy.md) | [アクセシビリティ方針](accessibility.md) | [非推奨化方針](../../../docs/DEPRECATION_ja.md) | [行動規範](../../../CODE_OF_CONDUCT_ja.md)
- **関連ドキュメント**: [ドキュメントハブ](index.md) | [インストールガイド](install.md) | [トラブルシューティング](troubleshooting.md) | [バージョニング方針](../../../docs/VERSIONING_ja.md)
