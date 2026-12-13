# sslutils 1.4.2 公式 Windows 原本確認記録

- **調査日**: 2026-12-13 (UTC)
- **対象拡張**: `sslutils` 1.4.2（上流: `EnterpriseDB/sslutils`、ライセンス: `PostgreSQL`）
- **現行 pgextwin 提供**: `pgextwin/build` 自前ビルド `sslutils/v1.4.2-windows.1`（`packages/sslutils.json`、PG 15 / 16 / 17 / 18 / 19、Sigstore Build Provenance + SPDX SBOM あり）
- **判定**: **公式 Windows 原本への切替不可（自前ビルド継続）**

---

## 1. 一次資料の確認結果サマリー

| 配布経路 | 一次資料 URL | 確認結果（実測値） | 対応 PG | 取得・採用可否 |
| --- | --- | --- | --- | --- |
| GitHub Releases (`EnterpriseDB/sslutils`) | `https://github.com/EnterpriseDB/sslutils` | タグ `v1.4.2`（コミット `33028767557f529f3fdda01009816d04ab7a12de`, `2026-11-09T01:57:07Z`）のみ。Releases は `v1.4` (`2024-08-12T10:09:58Z`) と `v1.3` (`2020-04-30T15:06:36Z`) の 2 件のみで、いずれも `assets: []`（バイナリ資産 0 件）。`v1.4.2` の Release は未作成。 | ソースのみ（Windows バイナリなし） | 不可 |
| StackBuilder 公式カタログ | `https://www.postgresql.org/applications-v2.xml` | HTTP 200、`78,243` bytes、全 70 エントリ（`windows*` 48 エントリ）中、`sslutils` 単体エントリは **0 件**（`id`/`name`/`description` に `ssl` を含むエントリ自体が 0 件）。 | なし（単体配布なし） | 不可 |
| PEM Server Windows インストーラ | `https://sbp.enterprisedb.com/getfile.jsp?fileid=1260739` -> HTTP 302 `https://get.enterprisedb.com/pem/pem-server-10.6.1-1-windows-x64.exe` | HEAD HTTP 200、`670,079,528` bytes、`Content-Type: application/x-msdos-program`、`Last-Modified: Thu, 19 Nov 2026 14:57:55 GMT`、`ETag: "2e7ef95ff1fd83862a2ef7218f24da64-80"`、XML MD5 `f563b307ab7bf2659751dc29937cefab`。StackBuilder カテゴリは `Registration-required and trial products\EnterpriseDB Tools`、説明に `"This is a trial download."`。単体 `sslutils` ZIP ではなく、PostgreSQL 17.x・PEM-HTTPD・Language Pack・PEM Server を一体化した BitRock InstallBuilder `.exe`。 | XML 上は `pgversion: 14+`（PEM 10.3.0 で PG `17.6-2`、10.5.0 で PG `17.10-1` 同梱。単体拡張の PG 15–19 個別バイナリ配布なし） | 不可（トライアル商用製品インストーラ `.exe` のため対象外） |
| `get.enterprisedb.com` 単体 URL | `https://get.enterprisedb.com/sslutils/` ほか 5 URL | `/sslutils/`、`/sslutils/sslutils-1.4.2-1-windows-x64.{exe,zip}`、`/pem/sslutils-1.4.2-{1,pg17,pg18}-windows-x64.exe` の全 6 URL が **HTTP 403**。 | なし | 不可 |
| EDB 公式 PostgreSQL Windows バイナリ ZIP | `https://get.enterprisedb.com/postgresql/postgresql-<ver>-windows-x64-binaries.zip` | StackBuilder 掲載の PG 15–19 現行版 ZIP 末尾 2,097,152 bytes（ZIP Central Directory）を HTTP Range で検査。全 5 メジャーで `sslutils` / `sslutils.dll` / `sslutils.control` は **0 件（未同梱）**。 | PG 15–19 いずれも未同梱 | 不可 |
| EDB リポジトリ (`repos.enterprisedb.com`) | `https://www.enterprisedb.com/docs/repos/getting_started/with_cli/adding_edb_repositories/` | `https://repos.enterprisedb.com/` は HTTP 301 -> `https://www.enterprisedb.com:443/repos`。サブスクリプションおよび `$EDB_SUBSCRIPTION_TOKEN` 必須。配布対象は Linux パッケージマネージャ（`setup.rpm.sh`: RHEL/AlmaLinux/RockyLinux/Oracle Linux/SUSE、`setup.deb.sh`: Ubuntu/Debian）のみで Windows 配布なし。 | Linux RPM/DEB のみ（`sslutils_<x>` / `edb-as<x>-server-sslutils` / `edb-postgresextended<x>-sslutils`） | 不可 |
| EDB ソフトウェアダウンロードページ | `https://www.enterprisedb.com/software-downloads-postgres` / `https://www.enterprisedb.com/downloads/edb-postgres-enterprise-manager` | `SSL Utils` の掲載は `Modified GPL and Source Code Utilities` 配下の **`SRC - SSL Utils 1.3`**（旧版ソースのみ）であり、1.4.2 Windows バイナリ単体配布は存在しない。 | なし（1.3 ソースのみ） | 不可 |

---

## 2. 実測詳細

### 2.1 GitHub (`EnterpriseDB/sslutils`)

- リポジトリメタデータ（`gh api repos/EnterpriseDB/sslutils`）:
  - `default_branch`: `master`
  - `license.spdx_id`: `PostgreSQL`
  - `pushed_at`: `2026-12-03T10:12:23Z`
- タグ `v1.4.2`:
  - コミット SHA: `33028767557f529f3fdda01009816d04ab7a12de`
  - 日時: `2026-11-09T01:57:07Z`
  - コミットメッセージ: `fix(PEM-6056): Release sslutils 1.4.2 with restricted SECURITY DEFINER functions (#23)`
- リポジトリ内には `installer/sslutils/build-windows-x64.sh` および `installer/sslutils/installer.xml.in`（BitRock InstallBuilder 定義）が含まれるが、ビルド済み Windows バイナリは GitHub Releases に公開されていない。

### 2.2 StackBuilder (`applications-v2.xml`) および PEM 10.6.1

- `https://www.postgresql.org/applications-v2.xml` の PEM 関連 Windows エントリ（3 件のみ）:
  - `edb_pem_server`: version `10.6.1-1`, platform `windows-x64`, `pgversion: 14+`, `format: exe`, `category: Registration-required and trial products\EnterpriseDB Tools`, `alturl: https://sbp.enterprisedb.com/getfile.jsp?fileid=1260739`, `manifesturl: http://get.enterprisedb.com/manifest/pem-server-win64.xml`
  - `edb_pem_agent`: version `10.6.1-1`, platform `windows-x64`, `pgversion: 14+`, `format: exe`, `category: Registration-required and trial products\EnterpriseDB Tools`, `alturl: https://sbp.enterprisedb.com/getfile.jsp?fileid=1260738`, `manifesturl: http://get.enterprisedb.com/manifest/pem-agent-windows.xml`
  - `pemhttpd`: version `2.4.68-1`, platform `windows-x64`, `format: exe`, `category: Web Development`, `alturl: https://sbp.enterprisedb.com/getfile.jsp?fileid=1260606`
- PEM 10.6.1 リリースノート（2026-11-19、`https://www.enterprisedb.com/docs/pem/latest/pem_rel_notes/pem_10.6.1_rel_notes/`）は CVE-2026-132658（`https://www.enterprisedb.com/docs/security/advisories/cve2026132658/`）の修正に伴い、PEM サーバーホスト上で `sslutils 1.4.2 or later` が必須と記載している。
- PEM 10.3.0 / 10.5.0 リリースノートによれば、Windows 版 PEM Server インストーラは PostgreSQL 17.x（10.3.0 で `17.6-2`、10.5.0 で `17.10-1`）や `sslutils` 等を統合したインストーラであり、スタンドアロンの PostgreSQL 拡張 ZIP としては公開されていない。

### 2.3 EDB 公式 PostgreSQL Windows バイナリ ZIP 検査

StackBuilder 掲載の現行 PG 15–19 Windows x64 バイナリ ZIP について、HTTP HEAD および末尾 2,097,152 bytes（ZIP Central Directory）の HTTP Range 取得により `sslutils` / `sslutils.dll` / `sslutils.control` の有無を検査した。

| PG | URL | HTTP | Content-Length (bytes) | `sslutils` 検出数 |
| --- | --- | ---: | ---: | ---: |
| 15 | `https://get.enterprisedb.com/postgresql/postgresql-15.20-4-windows-x64-binaries.zip` | 200 | 376,090,444 | 0 |
| 16 | `https://get.enterprisedb.com/postgresql/postgresql-16.16-4-windows-x64-binaries.zip` | 200 | 378,074,150 | 0 |
| 17 | `https://get.enterprisedb.com/postgresql/postgresql-17.12-4-windows-x64-binaries.zip` | 200 | 386,261,230 | 0 |
| 18 | `https://get.enterprisedb.com/postgresql/postgresql-18.7-4-windows-x64-binaries.zip` | 200 | 389,514,203 | 0 |
| 19 | `https://get.enterprisedb.com/postgresql/postgresql-19.0-4-windows-x64-binaries.zip` | 200 | 68,540,492 | 0 |

---

## 3. 採用ゲート照合（`docs/official-windows-migration-runbook.md`）

| # | ゲート | 判定 | 根拠 |
| --- | --- | --- | --- |
| 1 | 公式出所 | **不適合** | `EnterpriseDB/sslutils` GitHub Releases、StackBuilder、EDB PostgreSQL Windows ZIP、EDB リポジトリのいずれにも `sslutils` 1.4.2 単体の公開 Windows 原本が存在しない。 |
| 2 | 版ごとライセンス証跡 | **不適合** | 唯一 1.4.2 に関連する Windows 配布物は登録必須・トライアル商用製品（`edb_pem_server` 10.6.1-1 `.exe`）であり、PostgreSQL License 単体拡張としての配布証跡にならない。 |
| 3 | 版の新しさと PG カバレッジ | **不適合** | PG 15–19 個別の公式 Windows バイナリ提供が存在しない（自前ビルドは PG 15–19 全 5 メジャーを 1.4.2 でカバー済み）。 |
| 4 | 実 ZIP の SHA-256・サイズ・構造 | **不適合** | 公式拡張 ZIP が存在せず（PEM Server は 670 MB の BitRock InstallBuilder `.exe`）、`zipProfile`（`standard` / `large-bundle`）に適合しない。 |
| 5 | 上流署名の検証 | **対象外** | 対象となる公式単体 ZIP が存在しない。 |

---

## 4. 方針と再評価条件

- **現行方針**: `pgextwin/build` による自前ビルド `sslutils/v1.4.2-windows.1`（PG 15–19）の提供を継続する。`external/direct-get.json` および `external/official-windows-watch-baseline.json` には追加しない。
- **再評価条件**: EnterpriseDB が `EnterpriseDB/sslutils` GitHub Releases、StackBuilder、または公開 HTTPS ディレクトリにおいて、認証不要かつ PostgreSQL License の `sslutils` 単体 Windows x64 ZIP を公開した場合に 5 ゲートを再審査する。
