# pgextwin

[English](README.md)

**pgextwin** は、Windows x64 版 PostgreSQL 15〜19 向けの拡張機能を 1 つの Windows CLI で検索・取得・検証・導入できるようにするプロジェクトです。カタログには **80 拡張機能・352 枠**（拡張機能 × PostgreSQL メジャーバージョン）を収録しています。上流から公式の Windows バイナリが配布されている場合はそれを取得し、公式バイナリがない場合に独自ビルドを提供します。すべての収録バージョンでライセンス確認、署名検証、取得バイト列の整合性検証を実施しています。

- **カタログサイト:** <https://pgextwin.github.io/catalog/ja/>
- **CLI v1.1.0 ダウンロード:** [pgextwin.exe](https://github.com/pgextwin/catalog/releases/download/cli-v1.1.0/pgextwin.exe)（同一リリースに `SHA256SUMS.txt` を掲載）
- **CLI ガイド:** <https://pgextwin.github.io/catalog/ja/cli.html>
- **ドキュメント一覧:** <https://pgextwin.github.io/catalog/ja/docs/index.html>

## 利用者向け

### CLI の入手

GitHub Releases から `pgextwin.exe`（v1.1.0）を直接ダウンロードできます。

- バイナリ: <https://github.com/pgextwin/catalog/releases/download/cli-v1.1.0/pgextwin.exe>
- SHA-256: `7c59efcc4e024f18366d6a7e9f903e831af55328d435d465ae1ca1ec777ac3f8`（同一リリースの `SHA256SUMS.txt` でも確認できます）

Scoop バケット（<https://github.com/pgextwin/scoop-pgextwin>）からも入手できます。

### クイックスタート

CLI は `list`・`download`・`verify`・`install` の 4 つの基本コマンドを備えています。

```powershell
# PostgreSQL 17（Windows x64）向けの収録拡張機能を一覧表示
pgextwin list --origin central --pg 17 --arch x64

# 拡張機能パッケージを作業ディレクトリへダウンロード
pgextwin download vector --origin central --pg 17 --arch x64 --output C:\pgextwin-staging\pg17

# インストール前にダウンロード済みファイルを検証
pgextwin verify C:\pgextwin-staging\pg17
```

`pg_show_plans` 2.1.8 は PG15〜18 では既定で Cybertec 版を使用します。pgextwin 版は `install --origin central` で選択できます。PG19 は pgextwin 版です。

`pgextwin install` は既定で **dry-run** 動作となり、ファイルを書き換えずに適用内容を確認できます。PostgreSQL を停止したうえで `pgextwin install --apply` を実行すると、検証済みのジャーナル付きインストール（ロールバック対応・`OWNERS` 台帳記録付き）が行われます。検証用証跡はオンライン環境で自動取得され、オフライン環境では `--proof-dir` で指定できます。詳細は [CLI ガイド](https://pgextwin.github.io/catalog/ja/cli.html) を参照してください。

### 拡張機能を探す

収録拡張の 80 拡張機能・352 枠（PostgreSQL 15〜19）は、[pgextwin カタログサイト](https://pgextwin.github.io/catalog/ja/) で検索・絞り込みができます。各拡張機能のページで、対応 PostgreSQL バージョン、拡張バージョン、ライセンス、ZIP ファイル、SHA-256 ハッシュ、ダウンロードコマンドを確認できます。

カタログに見当たらない拡張機能については、[非収録](#非収録) セクションから非収録 21 件の一覧と理由を確認してください。

### ドキュメント

使い方や検証の仕組みなどの関連資料は [ドキュメント一覧](https://pgextwin.github.io/catalog/ja/docs/index.html) にまとめています。

### サポート

- **使い方の質問:** [GitHub Discussions](https://github.com/pgextwin/catalog/discussions)
- **不具合報告・機能要望:** [GitHub Issues](https://github.com/pgextwin/catalog/issues)
- **脆弱性報告:** リポジトリの **Security** タブにある GitHub Private Vulnerability Reporting から非公開で報告してください（個人のメールアドレスは公開していません）。

## 拡張機能開発者・上流メンテナ向け

### ビルドリポジトリ

各拡張機能のビルドレシピと Windows バイナリのリリースは [pgextwin/build](https://github.com/pgextwin/build) で管理しています。

### 署名済みフィード・インストール許可（grant）・レジストリ

- **署名済みフィード（固定 URL）:** <https://pgextwin.github.io/catalog/feed/v1/current.json>
- **インストール許可情報（固定 URL）:** <https://pgextwin.github.io/catalog/grant/v2/current.json> ([v1](https://pgextwin.github.io/catalog/grant/v1/current.json))
- **レジストリ正本:** [`registry/current.json`](registry/current.json)
- **CLI 契約仕様:** [`tools/registry-v1/README.md`](tools/registry-v1/README.md)

### 来歴証明（Provenance）

ビルド成果物には SLSA/Sigstore による来歴証明（provenance attestation）が付与されており、インストール前に CLI が署名済みインストール許可情報と照合して検証します。

### 互換性情報・上流との差分

Windows 向けビルドのレシピや構成は [pgextwin/build](https://github.com/pgextwin/build) に置いており、関連ドキュメントは [ドキュメント一覧](https://pgextwin.github.io/catalog/ja/docs/index.html) で公開しています。pgextwin の配布物は非公式ビルドであり、拡張機能本体の保守は各上流プロジェクトが行っています。Windows ビルド固有の問題は上流ではなく pgextwin 側へお寄せください。

### 収録・ライセンス方針

収録するすべてのバージョンについて、ライセンス確認・署名検証・取得バイト列の整合性検証を行っています。上流から公式の Windows バイナリが公開されている場合はそれを優先して取得し、公式バイナリがない場合に限り独自ビルドを行います。収録していない拡張機能については、理由・最終確認日・公式リンクをウェブサイトで公開しています。

### 上流メンテナからの連絡窓口

上流プロジェクトのメンテナの方で、掲載内容の変更や掲載停止をご希望の場合は、[GitHub Issues](https://github.com/pgextwin/catalog/issues) または [GitHub Discussions](https://github.com/pgextwin/catalog/discussions) よりご連絡ください。速やかに対応します。

## 非収録

カタログに収録していない 21 件の項目については、非収録の理由・最終確認日・公式ページへのリンクをウェブサイトで公開しています。

- <https://pgextwin.github.io/catalog/ja/not-included.html>

## ライセンス

- **pgextwin のツール・ドキュメント:** [PostgreSQL License](LICENSE)
- **各拡張機能:** 配布・参照される各拡張機能には、それぞれの上流ライセンスと著作権表示が適用されます。詳細は [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) を参照してください。

pgextwin が提供するバイナリは非公式ビルドです。拡張機能本体の保守は各上流プロジェクトが行っているため、Windows ビルド固有の不具合については上流ではなく pgextwin 側へ報告してください。
