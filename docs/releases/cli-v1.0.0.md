# pgextwin CLI `cli-v1.0.0` (Windows x64)

## English

`pgextwin` CLI `1.0.0` (`cli-v1.0.0`) is a standalone, non-invasive Windows x64 command-line tool (`pgextwin.exe`) for discovering, downloading, and verifying PostgreSQL extension archives and tools published through the signed `pgextwin.catalog.feed/v1` catalog.

### Commands (CLI 1.0 contract)

```powershell
pgextwin list [--query TEXT] [--origin ORIGIN] [--pg MAJOR|all] [--arch x64|x86|all] [--category CATEGORY] [--json]
pgextwin download NAME [--origin ORIGIN] [--pg MAJOR] [--arch x64|x86] [--output DIR] [--json]
pgextwin download --all --origin ORIGIN --pg MAJOR|all --arch x64|x86|all [--category CATEGORY] [--output DIR] [--json]
pgextwin verify DIR [--json]
pgextwin COMMAND --help
pgextwin --version
```

- **Catalog filtering**: Filter by `--origin` (`central`, `external`, `standalone`, `all`), `--category` (`extensions`, `spatial`, `tools`, `drivers`), `--pg` (`15`, `16`, `17`, `18`, `19`, `all`), `--arch` (`x64`, `x86`, `all`), and `--query`. Single PostgreSQL-bound packages require a numeric `--pg MAJOR`; `standalone` tools are included only when no numeric major is selected.
- **Machine-readable output**: Pass `--json` for single-object UTF-8 JSON output on stdout (errors are emitted as a single JSON object on stderr).

### Fixed Signed Feed & Offline Verification

- **Fixed catalog feed**: `pgextwin` reads the signed `pgextwin.catalog.feed/v1` catalog at `https://pgextwin.github.io/catalog/feed/v1/current.json` and does not look up the GitHub latest release to locate a feed. It does not read external configuration files or custom `PGEXTWIN_*` environment variables.
- **Atomic staging**: `pgextwin download` transfers and rechecks original file bytes into a brand-new `--output DIR` (ASCII letters, digits, `-`, `_` only; no Windows reserved device names) inside an existing parent directory. A completion receipt and the signed `pgextwin.catalog.feed/v1` proof are written into `DIR` only when the full selection succeeds.
- **Offline verification**: `pgextwin verify DIR [--json]` validates the entire directory offline with no architecture filter using the saved feed proof, a trusted root embedded at build time, the receipt, and original file SHA-256 bytes. `verify` confirms the signed catalog claim and local file integrity; it does not claim that an external publisher's own signature was verified, that an artifact remains currently offered, or that it is authorized for installation.

### Non-Invasive Scope (No `install` Command)

`pgextwin` CLI `1.0.0` provides `list`, `download`, and `verify` only. No `pgextwin` command installs, upgrades, or uninstalls software, modifies PostgreSQL installations, `postgresql.conf`, Windows services, the Windows Registry, or databases. Manual file placement and SQL activation (`CREATE EXTENSION`) remain under administrator control.

### Getting Started

Place `pgextwin.exe` in a directory on your `PATH` (or invoke it directly), verify the release asset digest, and confirm the binary responds:

```powershell
pgextwin --version
pgextwin list --origin central --pg 17 --arch x64
pgextwin download vector --origin central --pg 17 --arch x64 --output .\pgextwin_pg17
pgextwin verify .\pgextwin_pg17 --json
```

### Documentation, Support, and Licensing

- **Catalog Website & Docs Hub**: <https://pgextwin.github.io/catalog>
- **CLI Reference**: [CLI 1.0 Full Reference](https://github.com/pgextwin/catalog/blob/main/site/en/docs/cli-reference.md) | [Verify Guide](https://github.com/pgextwin/catalog/blob/main/site/en/docs/verify.md) | [Install Guide (Manual Deployment)](https://github.com/pgextwin/catalog/blob/main/site/en/docs/install.md)
- **Policies**: [Versioning](https://github.com/pgextwin/catalog/blob/main/docs/VERSIONING.md) | [Deprecation](https://github.com/pgextwin/catalog/blob/main/docs/DEPRECATION.md) | [Security Policy](https://github.com/pgextwin/build/blob/main/SECURITY.md)
- **Central Extension Builds**: [`pgextwin/build`](https://github.com/pgextwin/build)
- **Support**: Use GitHub Discussions for general questions and GitHub Private Vulnerability Reporting for security issues.
- **License**: Original `pgextwin` CLI software and documentation are licensed under the [PostgreSQL License](https://github.com/pgextwin/catalog/blob/main/LICENSE). See [THIRD-PARTY-NOTICES.md](https://github.com/pgextwin/catalog/blob/main/THIRD-PARTY-NOTICES.md) for bundled dependency notices. Each distributed extension retains its own license and notices.

---

## 日本語

`pgextwin` CLI `1.0.0`（`cli-v1.0.0`）は、署名済みカタログ（`pgextwin.catalog.feed/v1`）を通じて公開される Windows 向け PostgreSQL 拡張機能アーカイブ・ツールの一覧取得・ダウンロード・検証を行う、自己完結型の非侵襲 Windows x64 単体 CLI（`pgextwin.exe`）です。

### 提供コマンド（CLI 1.0 契約）

```powershell
pgextwin list [--query TEXT] [--origin ORIGIN] [--pg MAJOR|all] [--arch x64|x86|all] [--category CATEGORY] [--json]
pgextwin download NAME [--origin ORIGIN] [--pg MAJOR] [--arch x64|x86] [--output DIR] [--json]
pgextwin download --all --origin ORIGIN --pg MAJOR|all --arch x64|x86|all [--category CATEGORY] [--output DIR] [--json]
pgextwin verify DIR [--json]
pgextwin COMMAND --help
pgextwin --version
```

- **カタログ絞り込み**: `--origin`（`central` / `external` / `standalone` / `all`）、`--category`（`extensions` / `spatial` / `tools` / `drivers`）、`--pg`（`15` / `16` / `17` / `18` / `19` / `all`）、`--arch`（`x64` / `x86` / `all`）、`--query` で絞り込めます。PostgreSQL に紐づく単体パッケージの取得には数値の `--pg MAJOR` 指定が必要で、`standalone` ツールは数値メジャー未指定時のみ対象になります。
- **JSON 出力**: `--json` を指定すると、標準出力に単一の UTF-8 JSON オブジェクトを出力します（エラー時は標準エラー出力に単一の JSON オブジェクトを出力します）。

### 固定署名付きフィードとオフライン検証

- **固定カタログフィード**: `pgextwin` は署名済みカタログフィード `pgextwin.catalog.feed/v1`（`https://pgextwin.github.io/catalog/feed/v1/current.json`）を固定参照し、GitHub の最新リリース検索でフィードを探索しません。外部設定ファイルや独自の `PGEXTWIN_*` 環境変数も読み込みません。
- **安全なステージング出力**: `pgextwin download` は取得した元ファイルのバイト列を再検証し、既存の親ディレクトリ配下に作成した新規の `--output DIR`（ASCII 英数字・`-`・`_` のみ。Windows 予約デバイス名不可）へ保存します。完了レシート（receipt）および署名付き `pgextwin.catalog.feed/v1` 証明は、指定した全対象の取得が成功した場合にのみ `DIR` に書き出されます。
- **オフライン検証**: `pgextwin verify DIR [--json]` はネットワーク接続なしで、保存済みフィード証明、ビルド時に組み込まれた信頼ルート（trusted root）、完了レシート、および元ファイルの SHA-256 バイト列を、アーキテクチャフィルタなしでフォルダ全体に対して検証します。`verify` は署名済みカタログの主張とローカルファイルの整合性を確認するものであり、外部配布元独自の署名検証、継続配布の保証、またはインストール認可を主張するものではありません。

### 非侵襲の責務範囲（`install` コマンドは含みません）

`pgextwin` CLI `1.0.0` が提供するのは `list`、`download`、`verify` のみです。いずれの `pgextwin` コマンドもインストール・アップグレード・アンインストールを行わず、PostgreSQL 本体、`postgresql.conf`、Windows サービス、Windows レジストリ、データベースを変更しません。PostgreSQL への手動配置および SQL による有効化（`CREATE EXTENSION`）は管理者が明示的に実施します。

### 使い始め方

`pgextwin.exe` を `PATH` の通ったフォルダへ配置（または直接実行）し、リリースアセットのダイジェストを確認したうえで動作を確かめます。

```powershell
pgextwin --version
pgextwin list --origin central --pg 17 --arch x64
pgextwin download vector --origin central --pg 17 --arch x64 --output .\pgextwin_pg17
pgextwin verify .\pgextwin_pg17 --json
```

### ドキュメント・サポート・ライセンス

- **カタログ Web サイト・ドキュメントハブ**: <https://pgextwin.github.io/catalog>
- **CLI リファレンス**: [CLI 1.0 完全リファレンス](https://github.com/pgextwin/catalog/blob/main/site/ja/docs/cli-reference.md) | [検証（Verify）ガイド](https://github.com/pgextwin/catalog/blob/main/site/ja/docs/verify.md) | [インストールガイド（手動配置）](https://github.com/pgextwin/catalog/blob/main/site/ja/docs/install.md)
- **運用方針**: [バージョニング方針](https://github.com/pgextwin/catalog/blob/main/docs/VERSIONING_ja.md) | [非推奨化方針](https://github.com/pgextwin/catalog/blob/main/docs/DEPRECATION_ja.md) | [セキュリティポリシー](https://github.com/pgextwin/build/blob/main/SECURITY_ja.md)
- **中央ビルド配布リポジトリ**: [`pgextwin/build`](https://github.com/pgextwin/build)
- **サポート**: 一般的なご質問は GitHub Discussions、セキュリティ脆弱性の報告は GitHub Private Vulnerability Reporting をご利用ください。
- **ライセンス**: `pgextwin` 独自の CLI および文書には [PostgreSQL License](https://github.com/pgextwin/catalog/blob/main/LICENSE) を適用します。同梱依存物の通知は [THIRD-PARTY-NOTICES.md](https://github.com/pgextwin/catalog/blob/main/THIRD-PARTY-NOTICES.md) を参照してください。配布される各拡張機能にはそれぞれのライセンスと通知が適用されます。
