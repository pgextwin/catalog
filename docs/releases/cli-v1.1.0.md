# pgextwin CLI `cli-v1.1.0` (Windows x64)

## English

`pgextwin` CLI `1.1.0` (`cli-v1.1.0`) is a standalone Windows x64 command-line tool (`pgextwin.exe`) for discovering, downloading, verifying, and installing PostgreSQL extension archives and tools published through the signed `pgextwin.catalog.feed/v1` catalog.

### What's New in `1.1.0`

- **Exact version/revision selection in `pgextwin download`**: Added `--version VERSION --revision NUMBER` to `pgextwin download NAME` to fetch a specific version and revision published in the catalog, sharing the same `--version` / `--revision` option specification as `pgextwin install`.
- **Expanded central catalog coverage**: Central builds now cover 80 extensions and 352 slots (install grant covering 352 central slots; grant v1: 348 entries / v2: 356 entries).
- **Compatibility**: All other commands, the fixed signed catalog feed, offline verification, and `pgextwin install` behavior remain unchanged from `1.0.0`.

### Commands (CLI 1.1 contract)

```powershell
pgextwin list [--query TEXT] [--origin ORIGIN] [--pg MAJOR|all] [--arch x64|x86|all] [--category CATEGORY] [--json]
pgextwin download NAME [--version VERSION --revision NUMBER] [--origin ORIGIN] [--pg MAJOR] [--arch x64|x86] [--output DIR] [--json]
pgextwin download --all --origin ORIGIN --pg MAJOR|all --arch x64|x86|all [--category CATEGORY] [--output DIR] [--json]
pgextwin verify DIR [--json]
pgextwin install NAME --version VERSION --revision NUMBER --pg-config ABSOLUTE_PATH [--proof-dir DIR] [--apply [--replace]] [--json]
pgextwin install NAME --version VERSION --revision NUMBER --pg-config ABSOLUTE_PATH --offline (--cache DIR | --bundle DIR) --proof-dir DIR [--apply [--replace]] [--json]
pgextwin COMMAND --help
pgextwin --version
```

- **Catalog filtering**: Filter by `--origin` (`central`, `external`, `standalone`, `all`), `--category` (`extensions`, `spatial`, `tools`, `drivers`), `--pg` (`15`, `16`, `17`, `18`, `19`, `all`), `--arch` (`x64`, `x86`, `all`), and `--query`. Single PostgreSQL-bound packages require a numeric `--pg MAJOR`; `standalone` tools are included only when no numeric major is selected.
- **Pinned version/revision download**: Pass `--version VERSION --revision NUMBER` to `pgextwin download NAME` to fetch an exact version and revision listed in the catalog (shared with `pgextwin install`).
- **Machine-readable output**: Pass `--json` for single-object UTF-8 JSON output on stdout (errors are emitted as a single JSON object on stderr).

### Fixed Signed Feed & Offline Verification

- **Fixed catalog feed**: `pgextwin` reads the signed `pgextwin.catalog.feed/v1` catalog at `https://pgextwin.github.io/catalog/feed/v1/current.json` and does not look up the GitHub latest release to locate a feed. It does not read external configuration files or custom `PGEXTWIN_*` environment variables.
- **Atomic staging**: `pgextwin download` transfers and rechecks original file bytes into a brand-new `--output DIR` (ASCII letters, digits, `-`, `_` only; no Windows reserved device names) inside an existing parent directory. A completion receipt and the signed `pgextwin.catalog.feed/v1` proof are written into `DIR` only when the full selection succeeds.
- **Offline verification**: `pgextwin verify DIR [--json]` validates the entire directory offline with no architecture filter using the saved feed proof, a trusted root embedded at build time, the receipt, and original file SHA-256 bytes. `verify` confirms the signed catalog claim and local file integrity; it does not claim that an external publisher's own signature was verified, that an artifact remains currently offered, or that it is authorized for installation.

### Verified Installation (`pgextwin install`)

- **Dry-run default & journaled `--apply`**: By default, `pgextwin install` outputs a dry-run plan only without writing files. Passing `--apply` writes verified files into the PostgreSQL prefix via a protected NTFS journal with an `OWNERS.json` ownership ledger under `.pgextwin-install`, automatically rolls back on interruption, and requires PostgreSQL to be stopped. Passing `--replace` with `--apply` replaces only files owned by the ledger.
- **Install grant & SLSA provenance verification**: Online `install` automatically fetches the signed install grant (80 central extensions / 352 central slots; grant v1: 348 entries / v2: 356 entries) from `https://pgextwin.github.io/catalog/grant/v1/current.json` and the per-asset SLSA provenance bundle, verifying both offline against the embedded Sigstore trust root and pinned workflow identities before placement. Tampered proofs are rejected. `--proof-dir DIR` supplies the same proofs locally for offline use (with `--offline` and `--cache DIR` or `--bundle DIR`).
- **Placement scope & boundaries**: `pgextwin install` places `lib/*.dll`, `share/extension/*.control/*.sql`, and data subdirectories into the PostgreSQL prefix. Running `CREATE EXTENSION` remains an explicit administrator SQL step. `pgextwin` does not modify Windows services, the Windows Registry, `postgresql.conf`, or databases.

### Getting Started

Place `pgextwin.exe` in a directory on your `PATH` (or invoke it directly), verify the release asset digest, and confirm the binary responds:

```powershell
pgextwin --version
pgextwin list --origin central --pg 17 --arch x64
pgextwin download vector --origin central --pg 17 --arch x64 --output .\pgextwin_pg17
pgextwin download NAME --version VERSION --revision NUMBER --origin central --pg 17 --arch x64 --output .\pgextwin_pg17_pinned
pgextwin verify .\pgextwin_pg17 --json
pgextwin install NAME --version VERSION --revision NUMBER --pg-config ABSOLUTE_PATH
```

### Documentation, Support, and Licensing

- **Catalog Website & Docs Hub**: <https://pgextwin.github.io/catalog>
- **CLI Reference**: [CLI 1.1 Full Reference](https://github.com/pgextwin/catalog/blob/main/site/en/docs/cli-reference.md) | [Verify Guide](https://github.com/pgextwin/catalog/blob/main/site/en/docs/verify.md) | [Install Guide](https://github.com/pgextwin/catalog/blob/main/site/en/docs/install.md)
- **Policies**: [Versioning](https://github.com/pgextwin/catalog/blob/main/docs/VERSIONING.md) | [Deprecation](https://github.com/pgextwin/catalog/blob/main/docs/DEPRECATION.md) | [Security Policy](https://github.com/pgextwin/build/blob/main/SECURITY.md)
- **Central Extension Builds**: [`pgextwin/build`](https://github.com/pgextwin/build)
- **Support**: Use GitHub Discussions for general questions and GitHub Private Vulnerability Reporting for security issues.
- **License**: Original `pgextwin` CLI software and documentation are licensed under the [PostgreSQL License](https://github.com/pgextwin/catalog/blob/main/LICENSE). See [THIRD-PARTY-NOTICES.md](https://github.com/pgextwin/catalog/blob/main/THIRD-PARTY-NOTICES.md) for bundled dependency notices. Each distributed extension retains its own license and notices.

---

## 日本語

`pgextwin` CLI `1.1.0`（`cli-v1.1.0`）は、署名済みカタログ（`pgextwin.catalog.feed/v1`）を通じて公開される Windows 向け PostgreSQL 拡張機能アーカイブ・ツールの一覧取得・ダウンロード・検証・インストールを行う、自己完結型の Windows x64 単体 CLI（`pgextwin.exe`）です。

### `1.1.0` での主な変更点

- **`pgextwin download` への指定版取得の追加**: `pgextwin download NAME` に `--version VERSION --revision NUMBER` を追加し、カタログに掲載された版・リビジョンを正確に指定して取得できるようになりました（`pgextwin install` の `--version` / `--revision` と共通仕様）。
- **pgextwin提供ビルド（中央収録）の拡充**: 中央収録は 80 拡張・352 スロットに拡充されました（インストールグラントは 352 スロット相当、grant v1: 348 エントリ / v2: 356 エントリ）。
- **互換性**: その他のコマンド、固定署名付きフィード、オフライン検証、および `pgextwin install` の仕様は `1.0.0` から変更ありません。

### 提供コマンド（CLI 1.1 契約）

```powershell
pgextwin list [--query TEXT] [--origin ORIGIN] [--pg MAJOR|all] [--arch x64|x86|all] [--category CATEGORY] [--json]
pgextwin download NAME [--version VERSION --revision NUMBER] [--origin ORIGIN] [--pg MAJOR] [--arch x64|x86] [--output DIR] [--json]
pgextwin download --all --origin ORIGIN --pg MAJOR|all --arch x64|x86|all [--category CATEGORY] [--output DIR] [--json]
pgextwin verify DIR [--json]
pgextwin install NAME --version VERSION --revision NUMBER --pg-config ABSOLUTE_PATH [--proof-dir DIR] [--apply [--replace]] [--json]
pgextwin install NAME --version VERSION --revision NUMBER --pg-config ABSOLUTE_PATH --offline (--cache DIR | --bundle DIR) --proof-dir DIR [--apply [--replace]] [--json]
pgextwin COMMAND --help
pgextwin --version
```

- **カタログ絞り込み**: `--origin`（`central` / `external` / `standalone` / `all`）、`--category`（`extensions` / `spatial` / `tools` / `drivers`）、`--pg`（`15` / `16` / `17` / `18` / `19` / `all`）、`--arch`（`x64` / `x86` / `all`）、`--query` で絞り込めます。PostgreSQL に紐づく単体パッケージの取得には数値の `--pg MAJOR` 指定が必要で、`standalone` ツールは数値メジャー未指定時のみ対象になります。
- **指定版ダウンロード**: `pgextwin download NAME` に `--version VERSION --revision NUMBER` を指定すると、カタログに掲載された版・リビジョンを正確に指定して取得できます（`pgextwin install` と共通仕様）。
- **JSON 出力**: `--json` を指定すると、標準出力に単一の UTF-8 JSON オブジェクトを出力します（エラー時は標準エラー出力に単一の JSON オブジェクトを出力します）。

### 固定署名付きフィードとオフライン検証

- **固定カタログフィード**: `pgextwin` は署名済みカタログフィード `pgextwin.catalog.feed/v1`（`https://pgextwin.github.io/catalog/feed/v1/current.json`）を固定参照し、GitHub の最新リリース検索でフィードを探索しません。外部設定ファイルや独自の `PGEXTWIN_*` 環境変数も読み込みません。
- **安全なステージング出力**: `pgextwin download` は取得した元ファイルのバイト列を再検証し、既存の親ディレクトリ配下に作成した新規の `--output DIR`（ASCII 英数字・`-`・`_` のみ。Windows 予約デバイス名不可）へ保存します。完了レシート（receipt）および署名付き `pgextwin.catalog.feed/v1` 証明は、指定した全対象の取得が成功した場合にのみ `DIR` に書き出されます。
- **オフライン検証**: `pgextwin verify DIR [--json]` はネットワーク接続なしで、保存済みフィード証明、ビルド時に組み込まれた信頼ルート（trusted root）、完了レシート、および元ファイルの SHA-256 バイト列を、アーキテクチャフィルタなしでフォルダ全体に対して検証します。`verify` は署名済みカタログの主張とローカルファイルの整合性を確認するものであり、外部配布元独自の署名検証、継続配布の保証、またはインストール認可を主張するものではありません。

### 検証済みインストール（`pgextwin install`）

- **デフォルトのドライランとジャーナル付き `--apply`**: 既定では `pgextwin install` はファイルを書き込まずドライラン計画のみを出力します。`--apply` を指定すると、`.pgextwin-install` 配下の `OWNERS.json` 所有台帳と保護された NTFS ジャーナルを用いて検証済みファイルを PostgreSQL プレフィックスへ書き込みます。中断時は自動的にロールバックされ、実行時は PostgreSQL が停止している必要があります。`--apply` と併用する `--replace` は、所有台帳が管理するファイルのみを置き換えます。
- **インストールグラントと SLSA プロベナンス検証**: オンライン `install` は、署名付きインストールグラント（pgextwin提供ビルド 80 拡張・352 スロット相当；grant v1: 348 エントリ / v2: 356 エントリ）を `https://pgextwin.github.io/catalog/grant/v1/current.json` から自動取得し、アセットごとの SLSA プロベナンスバンドルも取得して、配置前に組み込み Sigstore 信頼ルートおよび固定されたワークフロー ID に対してオフライン検証します。改ざんされた証明は拒否されます。オフライン利用時（`--offline` と `--cache DIR` または `--bundle DIR` の併用時）は、`--proof-dir DIR` で同じ証明をローカルから指定します。
- **配置範囲と責務境界**: `pgextwin install` は PostgreSQL プレフィックスへ `lib/*.dll`、`share/extension/*.control/*.sql`、およびデータサブディレクトリを配置します。`CREATE EXTENSION` の実行は管理者が明示的に行う SQL 手順のままです。`pgextwin` は Windows サービス、Windows レジストリ、`postgresql.conf`、データベースを変更しません。

### 使い始め方

`pgextwin.exe` を `PATH` の通ったフォルダへ配置（または直接実行）し、リリースアセットのダイジェストを確認したうえで動作を確かめます。

```powershell
pgextwin --version
pgextwin list --origin central --pg 17 --arch x64
pgextwin download vector --origin central --pg 17 --arch x64 --output .\pgextwin_pg17
pgextwin download NAME --version VERSION --revision NUMBER --origin central --pg 17 --arch x64 --output .\pgextwin_pg17_pinned
pgextwin verify .\pgextwin_pg17 --json
pgextwin install NAME --version VERSION --revision NUMBER --pg-config ABSOLUTE_PATH
```

### ドキュメント・サポート・ライセンス

- **カタログ Web サイト・ドキュメントハブ**: <https://pgextwin.github.io/catalog>
- **CLI リファレンス**: [CLI 1.1 完全リファレンス](https://github.com/pgextwin/catalog/blob/main/site/ja/docs/cli-reference.md) | [検証（Verify）ガイド](https://github.com/pgextwin/catalog/blob/main/site/ja/docs/verify.md) | [インストールガイド](https://github.com/pgextwin/catalog/blob/main/site/ja/docs/install.md)
- **運用方針**: [バージョニング方針](https://github.com/pgextwin/catalog/blob/main/docs/VERSIONING_ja.md) | [非推奨化方針](https://github.com/pgextwin/catalog/blob/main/docs/DEPRECATION_ja.md) | [セキュリティポリシー](https://github.com/pgextwin/build/blob/main/SECURITY_ja.md)
- **pgextwin提供ビルド配布リポジトリ**: [`pgextwin/build`](https://github.com/pgextwin/build)
- **サポート**: 一般的なご質問は GitHub Discussions、セキュリティ脆弱性の報告は GitHub Private Vulnerability Reporting をご利用ください。
- **ライセンス**: `pgextwin` 独自の CLI および文書には [PostgreSQL License](https://github.com/pgextwin/catalog/blob/main/LICENSE) を適用します。同梱依存物の通知は [THIRD-PARTY-NOTICES.md](https://github.com/pgextwin/catalog/blob/main/THIRD-PARTY-NOTICES.md) を参照してください。配布される各拡張機能にはそれぞれのライセンスと通知が適用されます。
