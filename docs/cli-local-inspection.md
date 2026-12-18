# Inspect a local Catalog with the CLI built from source

These examples use the CLI from this checkout. They do not describe or replace
the published executable on the Releases page. From the repository root, with
the SDK pinned in `global.json`:

```powershell
dotnet run --project dotnet/src/PgExtWin.Cli -- help list
dotnet run --project dotnet/src/PgExtWin.Cli -- list --catalog-dir . --pg 19.0 --format json
dotnet run --project dotnet/src/PgExtWin.Cli -- search vector --catalog-dir . --pg 19 --format json
```

- For **list** and **search**, `19.0` and `19` select the same PostgreSQL major.
  This does not select an exact PostgreSQL build. Download and verification
  commands continue to require a bare major where a single major is needed.
- For **search**, supply a nonblank term. Surrounding whitespace is ignored.
- `--catalog-dir` reads package metadata locally. It does not authenticate the
  Catalog, download or install anything, or grant distribution permission.
- With `--format json`, a result is written to stdout: exit **0** for matches,
  **3** for no matches (still valid JSON), or **2** for invalid input or a read
  failure (diagnostics on stderr).

## ソースからビルドしたCLIでローカルカタログを調べる

上記はこのチェックアウトのCLIを実行する例で、公開済みのEXEの説明ではありません。
`list` と `search` の `--pg 19.0` は `--pg 19` と同じ条件です。
`search` は空白だけの検索語を受け付けず、語の前後の空白は無視します。
`--catalog-dir` はローカルのメタデータを読むだけで、認証や配布、インストールは行いません。
JSON指定時の終了コードは **0** が一致あり、**3** が一致なし（有効な空の結果）、
**2** が入力・読み込みエラーです。
