# 基本概念（Concepts）— pgextwin

- 言語: [English](../../en/docs/concepts.md) | 日本語
- ドキュメントサイト: `https://pgextwin.github.io/catalog`

このページでは、`pgextwin` のカタログ（`pgextwin.catalog.feed/v1`）検索・ダウンロード・検証を正しく理解するための基本概念を説明します。

## 1. パッケージと枠（Slot）

Windows 向け PostgreSQL 拡張機能は、特定の PostgreSQL メジャーバージョンおよび CPU アーキテクチャごとにビルドされます。`pgextwin` における **枠（Slot）** は、次の具体的な組み合わせを指します。

- **パッケージ名**（拡張機能やドライバ等）
- **PostgreSQL メジャーバージョン**（`--pg MAJOR`: PostgreSQL 紐づきパッケージの対応メジャーは `15`〜`19`）
- **アーキテクチャ**（`--arch`: `x64` または `x86`）

一方、**standalone** ツールは特定の PostgreSQL メジャーバージョンに紐づかず、`pgextwin list` / `pgextwin download` で数値の `--pg MAJOR` を指定しない場合のみ対象に含まれます。

## 2. 配布元（Origin）とカテゴリ（Category）

カタログ内の各項目は 2 つの軸で分類されます。

- **配布元（`--origin`）**:
  - `central`: `pgextwin` のpgextwinの配布経路で提供されるパッケージ
  - `external`: カタログ上で外部配布元として管理されるパッケージ
  - `standalone`: 数値の PostgreSQL メジャーバージョンに依存しない単体ツール
  - `all`: 全配布元を対象とする指定
- **カテゴリ（`--category`）**: `extensions` / `spatial` / `tools` / `drivers`

## 3. カタログと署名付きフィード（`pgextwin.catalog.feed/v1`）

**カタログ**は、`pgextwin list` および `pgextwin download` が参照する構造化インデックスです。整合性は署名付きフィード契約 `pgextwin.catalog.feed/v1` によって担保されます。

## 4. 出力フォルダ・受領記録（Receipt）・署名付きフィード証明

`pgextwin download` で `--output DIR` を指定すると、次の規則で動作します。
- `DIR` は既存の親ディレクトリ配下に作成する **新規フォルダ名** とし、半角英数字・ハイフン（`-`）・アンダースコア（`_`）のみ使用できます（Windows 予約デバイス名 `CON` / `PRN` / `AUX` / `NUL` / `COM1`〜`COM9` / `LPT1`〜`LPT9` は不可）。
- 各ダウンロードで元ファイルのバイト列を転送・再検証します。
- **受領記録（receipt）** と **署名付きフィード証明** は、**指定した全対象の取得が成功した場合にのみ** `DIR` 内に保存されます。
- 後から `pgextwin verify DIR` を実行すると、**アーキテクチャフィルタなしでフォルダ全体** を検証できます。

## 5. 安全境界および関連文書

`pgextwin` はバイナリ取得・検証とサーバー運用を意図的に分離しています。`install` 有効化済み CLI（`1.0.0`、リリース `cli-v1.0.0`）では、`list`・`download`・`verify` および既定の `install`（ドライラン）は PostgreSQL ファイルを一切変更せず、明示指定の `pgextwin install --apply [--replace]` のみが `--proof-dir DIR` 証跡を検証した上で停止済み Windows NTFS 上の PostgreSQL へpgextwin提供のZIP拡張を配置します（Windows サービス・Windows レジストリ・外部設定ファイル・データベースは変更しません）。

- 対訳: [Core Concepts (EN)](../../en/docs/concepts.md)
- 関連概念ガイド: [アーキテクチャ概要](architecture-overview.md) | [用語集](glossary.md)
- 関連文書: [はじめに](getting-started.md) | [ダウンロードガイド](download.md) | [検証（Verify）ガイド](verify.md) | [インストールガイド](install.md) | [バージョニング方針](../../../docs/VERSIONING_ja.md)
