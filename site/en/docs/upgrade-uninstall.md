# Upgrade & Uninstall Guide — pgextwin

- Language: English | [日本語](../../ja/docs/upgrade-uninstall.md)
- Documentation Site: `https://pgextwin.github.io/catalog`

> **Important:** Under the install-enabled CLI (`1.0.0`), `list`, `download`, `verify`, and default `install` (dry-run) never modify PostgreSQL. For eligible central `pgextwin/build` ZIP extensions with verified `--proof-dir DIR` proofs, opt-in `pgextwin install --apply --replace` can replace previously CLI-owned files tracked in `.pgextwin-install\OWNERS.json` while PostgreSQL is stopped. SQL upgrades (`ALTER EXTENSION ... UPDATE`), `DROP EXTENSION`, and file removal remain administrator-controlled.

## 1. Upgrading an Extension (Same PostgreSQL Major Version)

1. **Back up your databases** and record currently installed extension versions:
   ```sql
   SELECT extname, extversion FROM pg_extension ORDER BY extname;
   ```
2. **Download and verify** the updated package into a brand-new output folder (see [Download Guide](download.md) and [Verify Guide](verify.md)):
   ```powershell
   pgextwin download NAME --pg MAJOR --arch x64 --output NEW_DIR
   pgextwin verify NEW_DIR
   ```
3. **Stop PostgreSQL if DLL files are locked**, replace the extension's DLL, `.control`, and `.sql` files in your PostgreSQL installation directory with the verified files from `NEW_DIR`, and restart the PostgreSQL service.
4. **Apply the SQL upgrade** in each database where the extension is installed:
   ```sql
   ALTER EXTENSION <extension_name> UPDATE;
   ```
   (Use `ALTER EXTENSION <extension_name> UPDATE TO '<target_version>';` when an explicit target version is required by the extension.)
5. **Confirm the upgraded version** with `SELECT extname, extversion FROM pg_extension;`.

## 2. Upgrading Across PostgreSQL Major Versions (PG 15–19)

Extension binaries are built per PostgreSQL major version (`15`–`19`; see [Versioning Policy](../../../docs/VERSIONING.md) and [Deprecation Policy](../../../docs/DEPRECATION.md)). When migrating to a newer PostgreSQL major version:
- Download packages matching the **target** `--pg MAJOR` and verify the folder with `pgextwin verify DIR`.
- Deploy the verified target-version binaries into the new PostgreSQL major version directory before running `pg_upgrade` or restoring a logical backup (`pg_dump` / `pg_restore`).

## 3. Uninstalling an Extension

1. **Drop the extension** in every database where it is installed:
   ```sql
   DROP EXTENSION <extension_name>;
   ```
   Inspect dependent database objects carefully before considering `CASCADE`.
2. **Clean up `postgresql.conf` if needed**: If the extension was listed in `shared_preload_libraries`, remove its entry and restart the PostgreSQL service so the DLL is no longer loaded.
3. **Remove deployed files**: Manually delete the extension's DLL, `.control`, and `.sql` files from your PostgreSQL installation directory (`lib` and `share\extension`), along with any local staging folders you no longer need.

## 4. Related Documents

- Bilingual pair: [アップグレード・アンインストールガイド (JA)](../../ja/docs/upgrade-uninstall.md)
- Companion workflow guides: [Download Guide](download.md) | [Verify Guide](verify.md)
- Related documentation: [Install Guide](install.md) | [FAQ](faq.md) | [Troubleshooting](troubleshooting.md) | [Terms of Use](terms.md) | [Versioning Policy](../../../docs/VERSIONING.md) | [Deprecation Policy](../../../docs/DEPRECATION.md)
