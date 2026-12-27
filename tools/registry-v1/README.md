# pgextwin 1.0 registry, signed feed, and CLI

## Public CLI contract

```text
pgextwin list [--query TEXT] [--origin ORIGIN] [--pg MAJOR|all] [--arch x64|x86|all] [--category CATEGORY] [--json]
pgextwin download NAME [--origin ORIGIN] [--pg MAJOR] [--arch x64|x86] [--output DIR] [--json]
pgextwin download --all --origin ORIGIN --pg MAJOR|all --arch x64|x86|all [--category CATEGORY] [--output DIR] [--json]
pgextwin verify DIR [--json]
pgextwin COMMAND --help
pgextwin --version
```

Origin is `central`, `external`, `standalone` or `all`.
Category is `extensions`, `spatial`, `tools` or `drivers`.
Numeric PG selectors match exactly one supported PostgreSQL major: standalone
tools are included only when no numeric major is selected. A single
PostgreSQL-bound package requires a major, and a standalone package does not
accept one. Architecture is a separate selector: list defaults to all; an
individual download needs one architecture only if more than one matches.
Bulk requires explicit x64, x86 or all. Verify checks the whole directory,
with no architecture filter. The Windows x64 CLI can retrieve both x64 and x86
standalone files. A signed component alias resolves to its one canonical
bundle and never creates an extra download or historical version. Use a new folder name
(ASCII letters/digits, hyphens and underscores, no Windows device names)
and an existing directory for its parent. No command installs software
or changes the database. Every download transfers and rechecks original bytes;
the receipt and feed proof are saved with the download only when the full
selection succeeds.

`--json` reserves stdout for result JSON, one UTF-8 object. Errors are one
JSON object on stderr, no stdout. `--verbose` is human-readable progress and
cannot be combined with `--json`. Help/version are human output. Exit codes:
`0` success; `1` internal error; `2` invalid/ambiguous request; `3` no matching
packages; `4` network/endpoint unavailable; `5` signature, feed, receipt or asset
verification failure; `6` unsafe/failed local I/O; `130` cancellation caught by
the CLI. Only an empty list emits a JSON result with `count:0` for code 3.

`verify` uses only the saved proof, a trusted root embedded independently
at build time, and the original assets and their receipt. It verifies the signed Catalog
claim with the same workflow/repository/commit policy as `list` and
`download`. It does not claim that the asset's original publisher signature was
verified, that an artifact is still currently offered, or that it is
authorized for installation. A receipt is not a separately signed record of
the user's original selection. Missing offline trust material is an explicit
failure, not a prompt to supply a root downloaded alongside the asset.

The signed slot identity is (package, nullable PostgreSQL major, architecture).
Paths include both slot and architecture. Receipts preserve provider, format,
arch, exact size/SHA-256 and the canonical relative path. A single request also
records its requested name (canonical or alias). ZIPs retain the archive
safety checks. MSI is a standalone format: the compound file header and
Windows Installer Package root CLSID are checked with bounded reads, plus
size and SHA-256. No MSI is executed, installed or extracted. Architecture
comes from signed provider metadata, not a claim about the embedded code.


## Optional 1.0 install-plan build profile

Set `-p:EnablePgExtWinInstallPlan=true` for the installation
module and its contract tests. The default core profile contains only
list/download/verify, rejects install and --cache, and does not compile any
install implementation or tests. The optional `download --cache ABSOLUTE_DIR`
is an alias for output in the same receipt layout, mutually exclusive with
`--output`. It does not change fixed feed selection or `verify` semantics.

For the install-plan profile, use exact `--version` and `--revision`, an
absolute local PostgreSQL `--pg-config` path and a separate `--proof-dir`.
Offline requires an existing `--cache` or `--bundle` with its own saved
receipt and original ZIP; no network fallback. Online plan can use temporary
storage, not the PostgreSQL target. A successful plan is not installation.
This private candidate never enables `--apply`; no SQL, MSI or service changes.

Emit the selected result schema with
`python3 tools/registry-v1/write-cli-result-profile.py --profile install-plan`
(or `--profile core` for the three-verb build). Ship only a matching schema
and selected bilingual documentation after acceptance. Existing public
release and feed URLs are not changed by this preparation.

## Creating a feed candidate

JSON schemas are under `schema/`; they describe serialized structure.
`compile_feed.py` also enforces referential integrity, actual selected route
scope, repository ID consistency, signed-URL and resource restrictions.

```sh
python3 tools/registry-v1/compile_feed.py --registry registry/current.json \
  --catalog-commit FULL_CATALOG_SHA --catalog-repository-id CATALOG_NUMERIC_ID \
  --build-repository-id BUILD_NUMERIC_ID --output catalog-latest.json
```

A route is one provider, upstream release, packaging revision, priority, and
PG set. `null` represents only a major-independent provider. Distinct PG
subsets may specify different upstream releases from the same provider.
Lowest priority wins **per package, PG, and architecture slot**. Duplicate priorities on
the same slot are denied. An unapproved first choice denies publication;
there is no silent fallthrough. This also permits a package to use an official
external provider on some majors and a central package on others without code
branching. The registry's approval is bound to the selected route's provider,
package, priority, PG/architecture scope, release version, evidence and every asset's byte
pin; changing these requires review. The review record is not itself a
cryptographic signature by the named reviewer. Only authorized review and
protected commits establish authorization; legal rights and evidence are
verified outside this compiler.

The feed's current format is `pgextwin.catalog.feed/v1`. The registry,
distribution envelope, CLI results and receipt formats are independently
versioned. Machine fields and bounded resource profiles are defined by the
schemas and test fixtures, not by example output before approvals are valid.

## Signing, publication and offline verification

This directory creates **unsigned candidates** only. Run the approved
feed workflow at the exact protected Catalog commit after main's push
validation succeeds on attempt 1. Official signer identity is
`https://github.com/pgextwin/catalog/.github/workflows/cli-signed-catalog-feed.yml@refs/heads/main`;
independent Sigstore verification also requires the GitHub Actions issuer,
repository URI/numeric ID, branch ref, GitHub-hosted runner, source commit,
transparency log, attested timestamp, SLSA predicate and exact SHA-256
subject `catalog-latest.json`. Make no substitute signature from staging.

After independently verifying the real signature, use the same files:
```sh
python3 tools/registry-v1/pack_envelope.py --feed catalog-latest.json \
  --bundle catalog-latest.sigstore.json --output current.json
```
The packer checks the statement/subject binding, not trust. Publish the
confirmed originals as a commit-scoped Release; deploy only that matching
envelope to `https://pgextwin.github.io/catalog/feed/v1/current.json`.
The exact feed bytes are base64 within the single envelope; JSON reformatting
will not create acceptable alternative feed bytes. The CLI does not look up
the global GitHub latest Release to locate a feed. CLI Release latest and
feed discovery do not override each other.

For positive offline verification, acquire the production public-good trust
root through official TUF verification in the controlled build lane, record the
origin and expected SHA-256 in build evidence, then provide
`-p:OfflineTrustRootPath=...` and `-p:OfflineTrustRootSha256=...` at build.
The build rejects a hash mismatch. No proof or root is accepted from a receipt
or envelope. Review root validity and refresh policy before every release.

## Reproducing the checks

```sh
python3 tools/registry-v1/test_contract.py
cd dotnet
dotnet build src/PgExtWin.Cli -c Release
dotnet run --project tests/PgExtWin.Contract.Tests
cd ..
python3 tools/registry-v1/smoke_cli.py dotnet dotnet/src/PgExtWin.Cli/bin/Release/net11.0/pgextwin.dll
```

Public acceptance additionally requires the approved registry populated from
the new real central builds and reviewed upstream files, final feed
registration and verification, a Windows single-file build, full positive
anonymous GET and offline receipt verification. Synthetic fixtures in the
unit tests are never proof of these operations.

See [Windows acceptance](ACCEPTANCE.md) for the original-receipt and provider checks.
