# プライバシー方針（Privacy Policy）— pgextwin カタログ Web サイトおよび CLI

> 対訳: [English (`site/en/docs/privacy.md`)](../../en/docs/privacy.md) | ドキュメントハブ: [ドキュメントハブ](index.md)（`https://pgextwin.github.io/catalog`） | 施行日: `2026-12-28`

## 1. 静的サイトおよびデータ収集の最小化

pgextwin カタログ Web サイト（`https://pgextwin.github.io/catalog`）は、GitHub Pages 上で配信する静的ドキュメントおよびカタログサイトです。ユーザーアカウント登録、ログインセッション、コメント入力欄は設けず、利用者の個人プロフィール情報を直接収集・保存しません。

## 2. ホスティング事業者のアクセスログ

本静的サイトは GitHub Pages 経由で配信されるため、標準的なサーバーアクセスログ（IP アドレス、ブラウザのユーザーエージェント、リファラ、アクセスパス等）は GitHub のプライバシー声明に従って取り扱われます。pgextwin メンテナ側で独自のアプリケーションサーバーを運用したり、生の IP ログを保存したりすることはありません。

## 3. アクセス解析（Google Analytics 4）

本カタログ Web サイトでは、ドキュメントの利用状況を把握し導線を改善する目的のみで **Google Analytics 4（GA4）**（測定 ID: `G-L47JPK7V99`）を利用し、集計的な利用指標（`page_view` 数等）を取得します。

- pgextwin の静的ページから個人を特定する情報（PII）を意図的に送信することはありません。
- 利用者はブラウザのプライバシー設定、コンテンツブロッカー、または Google アナリティクス オプトアウト アドオンにより計測を制限・無効化できます。

## 4. `pgextwin` CLI のプライバシーと非侵襲スコープ

`pgextwin` CLI（1.0.0）は、ユーザーデータの収集や意図しないシステム変更を行わずに動作するよう設計された最小限のコマンド構成（`list`、`download`、`verify`、`install`、`--version`、`COMMAND --help`）を提供します。

- **テレメトリおよびデータ収集の非実施**: CLI は利用状況テレメトリ、クラッシュレポート、ホスト構成情報（インベントリ）、データベースの内容を一切送信しません。
- **公開 HTTPS 取得とオフライン検証**: オンライン取得は公開 HTTPS のみを使用し、署名済みカタログフィード、インストールグラント（install grant）、および GitHub Releases の拡張機能アーカイブを取得します。オフライン検証にも対応しています。
- **非侵襲なシステム境界**: CLI は Windows サービスや Windows レジストリを変更せず、外部設定ファイルや独自の `PGEXTWIN_*` 環境変数にも依存しません。
- **明示的かつ検証済みのインストール**: CLI がユーザーの PostgreSQL インストールディレクトリを変更するのは、ユーザーが明示的に `install` を実行した場合のみです。ファイルを配置する前に、`install` は `pgextwin/catalog` の Sigstore 署名付きインストールグラントおよびアセットごとのプロベナンス（provenance）を検証します。検証済みの拡張機能ファイルは PostgreSQL インストールディレクトリ内の `lib` および `share/extension` に配置され、`install` は `OWNERS` 台帳（ledger）を維持するとともにロールバックに対応しています。

## 5. 外部リンクおよび第三者のポリシー

カタログやドキュメントからリンクしている上流拡張リポジトリ、外部配布ミラー、その他外部サイトにおけるデータ取り扱いは、各提供元のプライバシーポリシーに従います。pgextwin は外部サイトの運用やデータ収集を管理しません。

## 6. 問い合わせ窓口および関連文書

`pgextwin` では個人のメールアドレスを公開していません。お問い合わせ内容に応じて、以下の公式 GitHub チャネルをご利用ください。

- **一般・プライバシーに関するお問い合わせ**: `pgextwin/catalog` の [GitHub Discussions](https://github.com/pgextwin/catalog/discussions) のみをご利用ください（`pgextwin/build` の GitHub Discussions は無効化されています）。ディスカッションは公開されるため、機微情報や機密情報の投稿はお控えください。
- **セキュリティに関する報告**: [`pgextwin/build`](https://github.com/pgextwin/build) の `SECURITY.md` に記載された手順に従い、GitHub Private Vulnerability Reporting から非公開でご報告ください。初回応答はベストエフォートで 7 日以内を目安としています。
- **関連ポリシー文書**: [利用規約](terms.md) | [アクセシビリティ方針](accessibility.md) | [非推奨化方針](../../../docs/DEPRECATION_ja.md) | [行動規範](../../../CODE_OF_CONDUCT_ja.md)
- **関連ドキュメント**: [ドキュメントハブ](index.md) | [FAQ](faq.md) | [インストールガイド](install.md) | [バージョニング方針](../../../docs/VERSIONING_ja.md)
