# アクセシビリティ声明 — pgextwin カタログ Web サイトおよび CLI

> 対訳: [English (`site/en/docs/accessibility.md`)](../../en/docs/accessibility.md) | ドキュメントハブ: `site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）

## 1. 基本方針

pgextwin は、日英バイリンガルのカタログ Web サイトおよびコマンドライン向けドキュメントを軽量かつ読みやすく保ち、支援技術、キーボード単独操作、スクリーンリーダー、および端末ツールを利用する開発者・運用者にとって使いやすい公開面を目指しています。

## 2. Web サイトのアクセシビリティ配慮事項

- **セマンティック HTML**: 適切な見出し階層（`h1`〜`h3`）、ランドマーク構造、および明示的な言語属性（`lang="ja"` / `lang="en"`）の付与。
- **キーボード・支援技術対応**: 必須クライアント側 JavaScript 依存を避けた静的 HTML 構成、文脈が伝わるリンク文言、構造化された表とコードブロック。
- **視認性**: 十分なコントラスト比と、デスクトップ・モバイル双方のブラウザ拡大表示時にも崩れにくいレスポンシブレイアウト。

## 3. CLI の可読性と機械可読出力

検証済み CLI 1.0 契約（`pgextwin.catalog.feed/v1`）に基づき、`pgextwin list`、`pgextwin download`、`pgextwin verify` はプレーンテキスト出力に加えて構造化された `--json` 出力をサポートし、`pgextwin --version` および `pgextwin COMMAND --help` を提供します。スクリーンリーダー、点字ディスプレイ、またはカスタム端末フォーマッタを利用する環境でも、色情報のみに依存せず結果を確認できます。

## 4. 適合性に関する注記

本静的サイトは WCAG 2.1 レベル AA 等の一般的なウェブアクセシビリティ原則を意識して設計しています。**第三者機関による公式適合監査、認証取得、または VPAT/ACR の完了を主張するものではありません。**

## 5. フィードバック窓口および関連文書

本プロジェクトでは個人のメールアドレスを公開していません。`https://pgextwin.github.io/catalog` 上または CLI 出力においてアクセシビリティ上の課題を発見された場合は、該当ページパスまたは実行コマンド、ご利用環境（ブラウザ・端末・支援技術）を添えて `https://github.com/pgextwin/catalog/issues`（`.github/ISSUE_TEMPLATE/bug_report_ja.md` を利用可能）または GitHub Discussions までお知らせください。

- **関連ポリシー文書**: [privacy.md](privacy.md) | [terms.md](terms.md)
- **関連ドキュメント**: `site/ja/docs/index.md` | `https://github.com/pgextwin/build/blob/main/SUPPORT_ja.md` | `CODE_OF_CONDUCT_ja.md` | `docs/website/website-copy-ja.md`
