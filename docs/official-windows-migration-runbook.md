# 自前ビルド拡張 → 公式 Windows ビルド移行・逆移行ランブック

本書は、pgextwin が自前ビルド（`pgextwin/build` central / legacy）で提供している PostgreSQL 拡張機能について、上流公式 Windows バイナリが出現・版追いつき・対応 PostgreSQL バージョン範囲拡大を起こした際の**採用ゲート**、**移行手順（自前 → 公式）**、および**逆移行手順（公式 → 自前）**を定める運用ランブックです。

---

## 1. 週次読み取り専用検出の仕組み

- **スクリプト**: `scripts/watch_official_windows_builds.py`
- **ワークフロー**: `.github/workflows/official-windows-watch.yml`（毎週月曜 02:00 UTC + 手動 `workflow_dispatch`）
- **ベースライン**: `external/official-windows-watch-baseline.json`
- **検出源**:
  1. `packages/*.json` に登録された全自前ビルド拡張の上流 GitHub Releases（`identities/<ext>.json` の `upstreamRepository`）の Windows バイナリ資産
     - 自前ビルド現行版・対応 PG メジャーは `packages/*.json` の先頭要素ではなく `latestReleaseId` に一致するリリースから読み取る。
     - `.zip` アセットは HTTP Range リクエストで Central Directory のエントリ一覧を確認し、Windows バイナリ（`.dll` / `.exe` / `.msi` / `.pyd`）を含むアーカイブのみを対象とする（例: `pg_textsearch` の Linux `.deb` 同梱 `.zip` による誤検出を防止）。
  2. 既知の公式ディレクトリ:
     - CYBERTEC 公式 Windows 公開ディレクトリ（`https://repository.cybertec.at/windows/public/{15,16,17,18,19}/extension/` — `cybertec-postgresql/*` 由来拡張のみを公式として扱う）
     - OSGeo 公式 PostGIS Windows ディレクトリ（`https://download-cache.osgeo.org/postgis/windows/pg{15,16,17,18,19}/`）
- **厳格な読み取り専用境界**:
  - 自動 PR 作成、自動切替、カタログファイル書き換え、フィード公開は一切行わない。
  - 以下のいずれかが発生した場合のみ、重複排除付きで GitHub Issue を起票して手動ゲート審査を促す:
    - **新規の公式 Windows ビルド検出**（`NEW_OFFICIAL_BUILD`）
    - **既存公式ビルドの PostgreSQL メジャー対応範囲拡大**（`PG_COVERAGE_EXPANDED`）
    - **既存公式ビルドの版追いつき**（`VERSION_CAUGHT_UP`: ベースライン時点で自前ビルド版未満だった公式ビルドが現行自前ビルド版以上へ追いつき、未採用の場合。例: `pg_permissions`・`pg_squeeze` 等の CYBERTEC 拡張）
    - 上記 2 件の同時発生（`PG_COVERAGE_AND_VERSION_CAUGHT_UP`）
- **公式版不採用の記録**:
  - `timescaledb` は上流公式 Windows ビルドが存在し版も自前版以上だが、公式 ZIP に非 OSI ライセンスの TSL バイナリ（`timescaledb-tsl-*.dll`）が同梱され ZIP 内に LICENSE/NOTICE が含まれない等の理由から公式版は不採用とし、pgextwin は Apache-2.0 自前ビルド（`-DAPACHE_ONLY=1`）を提供する。TSL が必要な利用者には TSL 同梱の公式 URL（<https://github.com/timescale/timescaledb/releases>）を案内する（ベースラインに `holdReason`、`site/data/not-included.json`・Website・README に明記）。

---

## 2. 公式 Windows ビルド採用ゲート（全 5 項目必須）

外部公式バイナリを `external/direct-get.json` へ登録（ハイブリッドまたは完全移行）するには、以下の 5 ゲートをすべて満たす必要があります。

| # | ゲート | 必須基準 |
| --- | --- | --- |
| 1 | **公式出所** | 上流開発元・公式組織が直接公開する GitHub Releases または公式ディレクトリからの取得であること。**コミュニティビルド（第三者ビルド、例: `andreiramani/pgvector_pgsql_windows`, `portalcorp/pgvector_compiled`, `HiraokaHyperTools/pg_bigm`, `semihkiroglu/pglogical-windows` 等）は対象外**。 |
| 2 | **版ごとライセンス証跡** | 対象バージョンに固定されたライセンスファイル URL（コミット SHA または不変タグ固定）と実ファイルの SHA-256 を `licenseEvidence` に記録すること。同梱サードパーティ依存のライセンス・NOTICE に未解決事項がある場合（例: PGroonga 4.1.1 の MRuby `LEGAL` / `mruby-file-stat` 問題）は解決まで保留する。 |
| 3 | **版の新しさと PG カバレッジ** | 公式バイナリのバージョンが現行の自前ビルド版以上（サイレントなダウングレード不可）であること。対応 PG メジャー（現行アクティブ: PG 15–19）を確認する。**ハイブリッド運用可**: 公式が一部 PG メジャーのみ提供している場合は、公式カバー範囲を `external`、未カバー PG メジャーを `central`（自前ビルド）で補完してよい。自前ビルドの完全廃止は、全アクティブ PG メジャーを公式が同等以上の版でカバーし実機検証を通過した後にのみ判断する。 |
| 4 | **実 ZIP の SHA-256・サイズ・構造** | 公式 URL から実 ZIP を取得し、`originalBytes`・`originalSha256` を独立計測してピン固定すること。ZIP 構造（パストラバーサル無し、PE x64 DLL + `.control`/`.sql` の整合、`zipProfile`: `standard` または `large-bundle` に適合）および Windows 実機でのロード・基本 SQL 実行を確認すること。 |
| 5 | **上流署名の検証** | 上流が PGP 署名（`.asc`）、Sigstore、または Authenticode 署名を提供している場合は採用前に暗号検証を実施し、`upstreamVerification.strength`（`pgp-detached` / `sigstore` 等）と検証証跡を記録すること。上流が署名を提供しない場合は `https-pin-only`（`intake-byte-hash-pin`）として明記し、統一署名済みカタログフィード v4（Sigstore 署名）でハッシュピンを保護する。 |

---

## 3. 移行手順（自前ビルド → 公式 Windows ビルド）

1. **検出とトリアージ**:
   - 週次監視 Issue（`[official-windows-watch]`）または手動調査で対象拡張・バージョン・PG メジャーを確認する。
2. **5 ゲート検証**:
   - 公式出所・ライセンス証跡（コミット固定 URL + SHA-256）・実 ZIP ダウンロードと SHA-256 / バイト数 / 構造検査・上流署名検証（存在する場合）・Windows 実機ロード確認を行う。
3. **カタログ登録（`external/direct-get.json`）**:
   - 検証済みの各 PG メジャー行を `external/direct-get.json` に追加する（ハイブリッド運用の場合は既存の `packages/<ext>.json` を保持したまま追加）。
   - 必要に応じて `external/official-windows-watch-baseline.json` を最新観測へ更新する。
4. **ローカル検証**:
   - `python3 -m unittest discover -s tests`
   - `python3 scripts/validate_catalog.py --verify-remote`
   - `dotnet build dotnet/PgExtWin.slnx -c Release && dotnet run --project dotnet/tests/PgExtWin.Contract.Tests -c Release --no-build`
5. **PR 作成・マージ・公開確認**:
   - `pgextwin/catalog` に PR を作成し、CI（`Validate catalog`、Windows CLI candidate 等）の緑を確認してマージする。
   - マージ後、統一署名済みフィード v4 生成（`Publish Sigstore-attested public Catalog ZIP selection feed`）、Pages デプロイ（`Deploy Catalog Pages`）、Windows canary（`CLI latest Catalog real Windows GET-only canary`）、および外部実機 E2E（`Issue112 real Windows original-provider GET-only E2E`）の緑を確認する。
6. **自前ビルド廃止（任意・完全移行時のみ）**:
   - 公式が全アクティブ PG メジャー（15–19）を現行版以上でカバーし、ハイブリッド運用で安定した後に、別 PR で `pgextwin/build` 側のビルド対象からの除外を検討する（`packages/<ext>.json` の歴史的リリース記録は保持する）。

---

## 4. 逆移行手順（公式 Windows ビルド → 自前ビルドへの切り戻し）

### 逆移行トリガー
- 上流が Windows バイナリの提供を停止・遅延し、アクティブ PG メジャーへの追従が途絶えた。
- 公式 URL のリンク切れ・改変・ZIP 構造破壊によりハッシュピン検証や Windows 実機ロードが失敗した。
- 新版でライセンス・サードパーティ NOTICE の未解決回帰が発生した。

### 手順
1. **自前ビルドのカバレッジ確保**:
   - `packages/<ext>.json` に現行アクティブ PG メジャーをカバーする `pgextwin/build` の署名済みリリースが登録されていることを確認する。不足している場合は先に `pgextwin/build` でビルド・公開し、`packages/<ext>.json` へ登録する。
2. **外部エントリの縮退または撤去**:
   - `external/direct-get.json` から問題のある PG メジャー行（または当該拡張の全行）を削除する。
   - 統一フィード v4 では、同一拡張に `central` と `external` が併存していた場合、`external` 行を外すだけで CLI（v0.8.0+）は即座に `central` 側へフォールバックする。
3. **検証・マージ・確認**:
   - `validate_catalog.py`・Python/NET テストを実行し、PR をマージする。
   - マージ後に v4 フィード再生成・Pages デプロイ・Windows canary の緑を確認し、対象拡張のダウンロードが `central`（`pgextwin/build`）から正常に完了することを確認する。

---

## 5. 初回適用例: `pg_show_plans`（ハイブリッド移行済み）

`pg_show_plans`（上流: `cybertec-postgresql/pg_show_plans`）は、Phase 3（PR `#654`、マージコミット `d88b2234716a2fd4f0a610405e76339ce38c76cb`）にて**ハイブリッド移行**の初回適用例として統一フィード v4 に登録済みです。実機検証の詳細は `docs/issue-112-pg-show-plans-latest-native-pilot.md` を参照してください。

### 適用状況サマリー

- **自前ビルド（`central`）**: `packages/pg_show_plans.json`
  - リリースタグ: `pg_show_plans/v2.1.8-windows.1`（`pgextwin/build`、`publishedAt`: `2026-12-01T23:34:20Z`）
  - カバレッジ: **PG 15, 16, 17, 18, 19**（Sigstore Build Provenance + SPDX SBOM あり）
- **公式外部バイナリ（`external`）**: `external/direct-get.json`
  - 提供元: CYBERTEC 公式 Windows 公開ディレクトリ（`https://repository.cybertec.at/windows/public/{15,16,17,18}/extension/`）
  - リリースタグ / バージョン: `cybertec-v2.1.8-1` / `2.1.8`
  - カバレッジ: **PG 15, 16, 17, 18**（PG 19 は CYBERTEC 公式未公開のため `central` で継続補完）
  - 上流署名: なし（`strength`: `https-pin-only`、`method`: `intake-byte-hash-pin`、`verifiedAt`: `2026-12-12T16:00:00Z`）
  - ライセンス証跡: `PostgreSQL` — [`cybertec-postgresql/pg_show_plans` `LICENSE` (`92ecb21f8f2307a4bc7db8f01623599e75930fc2`)](https://github.com/cybertec-postgresql/pg_show_plans/blob/92ecb21f8f2307a4bc7db8f01623599e75930fc2/LICENSE)（SHA-256: `a6258ba92e55c3ed3eb7c94b629fb85b4454844fced4956325c7eba577e1ffe0`）

### 実 ZIP 計測ピン（`external/direct-get.json` 登録値）

| PG | アセット名 | バイト数 | SHA-256 |
| --- | --- | ---: | --- |
| 15 | `pg_show_plans-15-public-v2.1.8-1.zip` | 69,609 | `9b40d733da7b308d8e8a4cd7b6ee236b924962699967504b1cd524125cc4ac1a` |
| 16 | `pg_show_plans-16-public-v2.1.8-1.zip` | 70,171 | `eee84e28e3d7d779bb67af5ecb7605451e0eab04e2a9db9960b1c50d0460bd89` |
| 17 | `pg_show_plans-17-public-v2.1.8-1.zip` | 41,278 | `0335c1d7682424fd6f8ebe093f9c07218389b1b9985decabaa896b7c2b5fdee5` |
| 18 | `pg_show_plans-18-public-v2.1.8-1.zip` | 41,267 | `d1e9a3200f998945b76a3a7d78774df570b728f02c49a570d7c1944a78c6c491` |

### ゲート判定と今後の展開
- 5 ゲートすべて通過（公式出所: CYBERTEC、ライセンス証跡: コミット固定 SHA-256 確認済、版: 2.1.8 で自前版と同等、実 ZIP 検証済、上流署名なしのため `https-pin-only` + v4 Sigstore フィードで保護）。
- PG 19 は未公開のためハイブリッド運用を維持し、週次監視（`official-windows-watch.yml`）が CYBERTEC 公式ディレクトリでの PG 19 追加（`PG_COVERAGE_EXPANDED`）を検出した時点で完全移行を再評価する。
