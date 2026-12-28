# 検証（Verify）ガイド — pgextwin

- 言語: [English](../../en/docs/verify.md) | 日本語
- ドキュメントサイト: `https://pgextwin.github.io/catalog`

> **読み取り専用保証:** `pgextwin verify` はローカルファイルの検証のみを行います。ダウンロード済みファイル、PostgreSQL バイナリ、設定ファイル、Windows レジストリ、データベースを一切変更しません。

## 1. フォルダ検証の実行

正常完了した `pgextwin download` で作成された出力フォルダを指定して `pgextwin verify` を実行します（ヘルプおよび版数は `pgextwin verify --help`・`pgextwin --version` で確認できます）。

```powershell
pgextwin verify DIR [--json]
```

- `DIR`: 正常完了した `pgextwin download` によって作成された出力フォルダ。
- `--json`: CI/CD ログや自動化チェックで扱いやすい JSON 形式で検証結果を出力します。
- `pgextwin verify DIR` はアーキテクチャによる絞り込みを行わず、**フォルダ全体**を検証対象とします。

## 2. 検証される内容

`pgextwin download` が全対象の取得に成功すると、`DIR` 内に受領記録（receipt）と署名付き `pgextwin.catalog.feed/v1` 証明が保存されます。`pgextwin verify DIR` は以下を確認します。

1. **署名付きフィード証明**: 保存されたカタログ証明が署名付き `pgextwin.catalog.feed/v1` 契約に適合していること。
2. **受領記録（receipt）の整合性**: 受領記録に記載された対象ファイルが欠損なく揃っていること。
3. **元ファイルバイト列の一致**: ダウンロード済み各ファイルのバイト列を検証済み SHA-256 メタデータと照合し、破損・途中切断・改ざんがないこと。

## 3. 検証が失敗した場合の対処

中断されたダウンロードによる受領記録の欠落、ファイル改変、ハッシュ／署名不一致などで `pgextwin verify DIR` が失敗した場合は、以下を実施してください。

1. そのフォルダ内のファイルは **PostgreSQL へ配置しない** でください。
2. [ダウンロードガイド](download.md) の `--output DIR` 規則に従った **新しい** 出力フォルダ（`--output NEW_DIR`）を指定し、`pgextwin download` を再実行します。
3. `pgextwin verify NEW_DIR` を再実行し、検証成功を確認してから `pgextwin install`（対象のpgextwin提供のZIP は `--apply`）または手動配置（[インストールガイド](install.md)）へ進んでください。

## 4. 関連文書

- 対訳: [Verify Guide (EN)](../../en/docs/verify.md)
- 関連ワークフローガイド: [ダウンロードガイド](download.md) | [アップグレード・アンインストールガイド](upgrade-uninstall.md)
- 関連文書: [インストールガイド](install.md) | [FAQ](faq.md) | [トラブルシューティング](troubleshooting.md) | [利用規約](terms.md) | セキュリティポリシー（`https://github.com/pgextwin/build/blob/main/SECURITY_ja.md`）
