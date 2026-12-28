# 運用レシピ（Recipes）— pgextwin

- 言語: [English](../../en/docs/recipes.md) | 日本語
- ドキュメントサイト: `https://pgextwin.github.io/catalog`

検証済み `pgextwin` CLI 1.0 契約（`pgextwin.catalog.feed/v1`、`1.0.0`）と安全な Windows PostgreSQL 運用手順を組み合わせた定型レシピ集です。

## 1. レシピ 1: オフライン環境への持ち込みバンドル作成

1. インターネット接続可能な作業端末で新規 ASCII フォルダへダウンロード・検証します。
   ```powershell
   pgextwin download --all --origin central --pg 17 --arch x64 --output bundle_pg17_x64
   pgextwin verify bundle_pg17_x64 --json
   ```
2. `bundle_pg17_x64` フォルダ全体（受領記録および署名付き `pgextwin.catalog.feed/v1` 証明を含む）をオフラインの Windows サーバーへコピーします。
3. 持ち込み先サーバー上で `pgextwin verify bundle_pg17_x64` を再実行し、転送中の破損がないことを確認します。
4. 対象のpgextwin提供のZIP拡張では PostgreSQL 停止状態でオフライン `pgextwin install NAME --version VERSION --revision NUMBER --pg-config ABSOLUTE_PATH --offline (--bundle DIR | --cache DIR) --proof-dir PROOF_DIR --apply` を実行するか、または [インストールガイド](install.md) に従って手動配置します。

## 2. レシピ 2: PostgreSQL メジャーバージョン更新（PG 15〜19）前の事前準備

1. 移行元クラスタで導入済み拡張を確認します（`SELECT extname, extversion FROM pg_extension;`）。
2. 移行先メジャーバージョン向けのバイナリを専用の新規フォルダへ取得・検証します（例: PG 18 への移行）。
   ```powershell
   pgextwin download NAME --pg 18 --arch x64 --output stage_pg18_x64
   pgextwin verify stage_pg18_x64
   ```
3. 配置および SQL アップグレード手順は [アップグレード・アンインストールガイド](upgrade-uninstall.md) に従って実施します。

## 3. レシピ 3: CI での PowerShell 検証ゲート

```powershell
$verifyJson = pgextwin verify bundle_pg17_x64 --json
if ($LASTEXITCODE -ne 0) {
    Write-Error "pgextwin verify failed; aborting deployment."
    exit 1
}
$verifyJson | Out-File -Encoding utf8 verify-result.json
```

## 4. レシピ 4: ダウンロード中断時の安全なやり直し

受領記録（receipt）および署名付きフィード証明は、指定した全対象の取得が成功した場合にのみ `DIR` 内へ保存されます。中断や `pgextwin verify DIR` の失敗が起きたフォルダは配置に使用せず、ASCII 命名規則（半角英数字・`-`・`_`、Windows 予約デバイス名 `CON`/`PRN`/`AUX`/`NUL`/`COM1`〜`COM9`/`LPT1`〜`LPT9` 不可）を満たす新規の `--output NEW_DIR` を指定して `pgextwin download` と `pgextwin verify NEW_DIR` をやり直してください。

## 5. 関連文書

- 対訳: [Operational Recipes (EN)](../../en/docs/recipes.md)
- 関連実践ガイド: [ユースケース](use-cases.md) | [CLI コマンド例](examples.md)
- 関連文書: [ダウンロードガイド](download.md) | [検証（Verify）ガイド](verify.md) | [インストールガイド](install.md) | [アップグレード・アンインストールガイド](upgrade-uninstall.md) | [トラブルシューティング](troubleshooting.md)

> **サポート・ポリシー注記**: 個人メールアドレスは非公開です。一般的なご質問は GitHub Discussions、セキュリティ脆弱性の報告は GitHub Private Vulnerability Reporting（初回応答7日以内ベストエフォート）をご利用ください。廃止告知期間（90日・セキュリティ緊急時を除く）は `docs/DEPRECATION_ja.md` を参照してください。
