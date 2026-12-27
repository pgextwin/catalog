# Acceptance for the initial Windows CLI and signed Catalog

- On a clean Windows x64 machine, use only the initial published CLI and the
  authenticated fixed feed. Check `list --origin external --pg 18 --arch x64
  --category extensions --json` lists five assets on the admission baseline:
  oracle_fdw, pg_trickle, pg_crash, pg_show_plans, and pg_jis.
  The matching spatial category selects one PostGIS ZIP, with PostGIS,
  pgRouting, and pg_sphere exposed as three names in the signed metadata.
  A changed roster must be reconciled against approved records, not made to
  pass by changing expected numbers or downloading an arbitrary sample.
- Verify external and standalone selections (baseline 23 + 3), and the
  integrated selection (296 central slots, plus external and standalone selections),
  supplying `--arch all` and `--pg all` for full scope. Compare every signed
  slot by provider ID, origin, PG major, architecture, format, selected version,
  tag, URL, filename, exact bytes and SHA-256. Windows results may not be
  counted from a static scan, skip, fabricated proof, or an earlier candidate.
- `pg_show_plans`: confirm the anonymous official upstream downloads for
  PG15–18, and the central release for PG19. Use the normal route rules.
- Individually downloading the PostGIS bundle by the canonical name or by the
  signed pgRouting or pg_sphere aliases selects one underlying asset. Aliases
  are scoped to the applicable variant and carry the component version; the
  canonical bundle's version is not overwritten by its component version.
  User-controlled arbitrary aliases, collisions, and legacy exact-version
  selection are not accepted. The CLI exposes only the admitted current item.
- Retain the unedited CLI-generated `DOWNLOAD-INFO.json` and preserved
  signed envelope, with every referenced original. Independently SHA-256
  the receipt as evidence; use its actual byte count and hash in the run
  report. Verify uses the original receipt read-only. A parsed or regenerated
  JSON report cannot stand in for that original. Keep both the verify result
  and input/receipt byte proofs; never install or execute a downloaded MSI.
- Catalogue descriptions describe features. For pg_statviz, note the SQL
  default version through its upstream control/runtime evidence and the
  Catalog's selected version field, not a manually repeated version in the
  descriptive prose. The current source check identifies 1.3; confirm it
  with `CREATE EXTENSION` and the actual staged artifacts when authorized.
