# Operational Recipes — pgextwin

- Language: English | [日本語](../../ja/docs/recipes.md)
- Documentation Site: `https://pgextwin.github.io/catalog`

Repeatable end-to-end recipes combining the verified `pgextwin` CLI 1.0 contract (`pgextwin.catalog.feed/v1`, `1.0.0`) with safe Windows PostgreSQL administration practices.

## 1. Recipe 1: Air-Gapped Transfer Bundle

1. On a connected workstation, download and verify into a brand-new ASCII folder:
   ```powershell
   pgextwin download --all --origin central --pg 17 --arch x64 --output bundle_pg17_x64
   pgextwin verify bundle_pg17_x64 --json
   ```
2. Copy the entire `bundle_pg17_x64` directory (including its receipt and signed `pgextwin.catalog.feed/v1` proof) to the offline Windows host.
3. On the offline host, re-run `pgextwin verify bundle_pg17_x64` to confirm no transfer corruption occurred.
4. Deploy verified files via offline `pgextwin install NAME --version VERSION --revision NUMBER --pg-config ABSOLUTE_PATH --offline (--bundle DIR | --cache DIR) --proof-dir PROOF_DIR --apply` (for eligible central ZIPs with PostgreSQL stopped) or manually following the [Install Guide](install.md).

## 2. Recipe 2: Pre-Staging Binaries Before a PostgreSQL Major Upgrade (PG 15–19)

1. Identify all extensions currently installed in your source cluster (`SELECT extname, extversion FROM pg_extension;`).
2. Stage target-major binaries in a dedicated new folder (for example, upgrading to PG 18):
   ```powershell
   pgextwin download NAME --pg 18 --arch x64 --output stage_pg18_x64
   pgextwin verify stage_pg18_x64
   ```
3. Complete file placement and SQL upgrade steps per the [Upgrade & Uninstall Guide](upgrade-uninstall.md).

## 3. Recipe 3: PowerShell Verification Gate in CI

```powershell
$verifyJson = pgextwin verify bundle_pg17_x64 --json
if ($LASTEXITCODE -ne 0) {
    Write-Error "pgextwin verify failed; aborting deployment."
    exit 1
}
$verifyJson | Out-File -Encoding utf8 verify-result.json
```

## 4. Recipe 4: Recovering Safely From an Interrupted Download

Because `pgextwin` writes the receipt and signed feed proof into `DIR` only when the full selection succeeds, never deploy from a directory where `pgextwin verify DIR` fails or was interrupted. Choose a brand-new `--output NEW_DIR` folder name (ASCII letters/digits, `-`, `_`; no Windows reserved device names `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), re-run `pgextwin download`, and confirm `pgextwin verify NEW_DIR` succeeds.

## 5. Related Documents

- Bilingual pair: [運用レシピ (JA)](../../ja/docs/recipes.md)
- Companion practical guides: [Use Cases](use-cases.md) | [CLI Examples](examples.md)
- Related documentation: [Download Guide](download.md) | [Verify Guide](verify.md) | [Install Guide](install.md) | [Upgrade & Uninstall Guide](upgrade-uninstall.md) | [Troubleshooting](troubleshooting.md)

> **Support & Policy Note**: No personal email address is published. Use GitHub Discussions for general questions, GitHub Private Vulnerability Reporting (7-day best-effort initial response) for security issues, and see `docs/DEPRECATION.md` for the 90-day deprecation notice policy (with urgent security exceptions).
