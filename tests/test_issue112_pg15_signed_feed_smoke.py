"""Regression of PG15-18 post-EOL read-only public CLI smoke expectations."""
import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = (
    ".github/workflows/cli-anonymous-latest.yml",
    ".github/workflows/cli-authenticated-latest-canary.yml",
    ".github/workflows/cli-published-e2e.yml",
    ".github/workflows/cli-release.yml",
)

RECEIPT_FIXTURE = r"""
    $ErrorActionPreference = 'Stop'
    $source = 'a' * 40
    $previous = 'c' * 40
    $earlier = 'd' * 40
    $sha256 = 'b' * 64
    $row = [pscustomobject]@{
        extension = 'demo'; pgMajor = '15'; releaseTag = 'demo/v1'; releaseId = 1; assetId = 2
        sha256 = $sha256; bytes = 42; relativePath = 'pg15/demo.zip'
    }
    $receipt = [pscustomobject]@{zipCount = 1; packages = @($row)}
    $package = [pscustomobject]@{pgMajor = '15'; sha256 = $sha256; asset = 'demo.zip'; assetId = 2}
    $latest = [pscustomobject]@{releaseId = 1; releaseTag = 'demo/v1'; repository = 'pgextwin/build'; packages = @($package)}
    $legacy = [pscustomobject]@{releaseId = 3; releaseTag = 'v1'; packages = @($package)}
    $binding = [pscustomobject]@{catalogCommit = $source; sha256 = $sha256; bytes = 42; relativePath = $row.relativePath}
    $releaseAsset = [pscustomobject]@{
        releaseId = 1; tag = 'demo/v1'; assetId = 2; assetName = 'demo.zip'; assetSha256 = $sha256; assetSize = 42
    }
    $manifest = [pscustomobject]@{
        extension = 'demo'; schemaVersion = 1; stageStatus = 'COMPLETE_T0_T3'
        od01Tag = 'demo/v1'; expectedTargetCount = 1
        entries = @([pscustomobject]@{
            extension = 'demo'; pgMajor = 15; sha256 = $sha256; size = 42; cliReceipt = $binding; release = $releaseAsset
        })
    }
    $published = [pscustomobject]@{
        id = 1; tag_name = 'demo/v1'; draft = $false; prerelease = $false; published_at = '2026-01-01T00:00:00Z'
        assets = @([pscustomobject]@{id = 2; name = 'demo.zip'; state = 'uploaded'; digest = "sha256:$sha256"; size = 42})
    }
    $cohort = [pscustomobject]@{schemaVersion = 1; postgresqlMajors = @('15'); optionalPostgresqlMajor = ''}
    $publicManifest = 'https://raw.githubusercontent.com/pgextwin/build/main/evidence/central-manifests/all/central-zip-t0-t3-manifest.json'
    $responses = @{manifest = @($manifest); latest = $latest; previous = $legacy; earlier = $latest}
    $requests = @{manifest = 0; commit = 0; release = 0; earlierLedger = 0}
    function Invoke-RestMethod {
        [CmdletBinding()] param([string]$Uri, [int]$TimeoutSec)
        switch ($Uri) {
            "https://raw.githubusercontent.com/pgextwin/catalog/$source/config/cli-feed-majors.json" { $cohort }
            "https://raw.githubusercontent.com/pgextwin/catalog/$source/index.json" { [pscustomobject]@{extensions = @('demo')} }
            "https://raw.githubusercontent.com/pgextwin/catalog/$source/packages/demo.json" {
                [pscustomobject]@{schemaVersion = 1; latestReleaseId = $responses.latest.releaseId; releases = @($responses.latest)}
            }
            "https://api.github.com/repos/pgextwin/catalog/commits/$source" {
                $requests.commit++
                [pscustomobject]@{sha = $source; parents = @([pscustomobject]@{sha = $previous})}
            }
            "https://raw.githubusercontent.com/pgextwin/catalog/$previous/packages/demo.json" {
                [pscustomobject]@{schemaVersion = 1; latestReleaseId = $responses.previous.releaseId; releases = @($responses.previous)}
            }
            "https://raw.githubusercontent.com/pgextwin/catalog/$earlier/packages/demo.json" {
                $requests.earlierLedger++
                [pscustomobject]@{schemaVersion = 1; latestReleaseId = $responses.earlier.releaseId; releases = @($responses.earlier)}
            }
            'https://api.github.com/repos/pgextwin/build/releases/1' { $requests.release++; $published }
            $publicManifest { $requests.manifest++; return ,$responses.manifest }
            default { throw "Unexpected URL $Uri" }
        }
    }
    function Assert-Rejected([string]$Message, [scriptblock]$Check) {
        try { & $Check } catch {
            if ($_.Exception.Message -ne $Message) { throw }
            return
        }
        throw "Expected rejection: $Message"
    }
    $argsByName = @{Source = $source; Folder = 'pgextwin-pg15-15'; Receipt = $receipt}
    $liveCheck = { & ./scripts/check-cli-signed-feed-receipt.ps1 @argsByName -FetchCentralManifest }
"""


class SignedFeedTransitionSmokeContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = {p: (ROOT / p).read_text(encoding="utf-8") for p in FILES}

    def test_protected_policy_keeps_current_required_major_cohort(self):
        policy = json.loads((ROOT / "config/cli-feed-majors.json").read_text())
        self.assertEqual(policy["schemaVersion"], 1)
        self.assertEqual(policy["postgresqlMajors"], ["15", "16", "17", "18"])

    def test_all_real_smokes_follow_signed_cohort_not_stale_five_major_path(self):
        for path, source in self.sources.items():
            with self.subTest(path=path):
                self.assertNotIn("'pgextwin-pg14-18'", source)
                self.assertNotIn("(% 5)", source)
                self.assertIn("CATALOG_COMMIT=([0-9a-f]{40})", source)
                self.assertIn("Expected exactly one signed PG cohort directory", source)
                self.assertIn("check-cli-signed-feed-receipt.ps1", source)
                self.assertIn("ZIP", source)
                self.assertIn("SHA256", source)

    def test_no_publishing_or_manual_dispatch_added_to_anonymous_or_canary(self):
        for path in FILES[:2]:
            with self.subTest(path=path):
                s = self.sources[path]
                self.assertIn("permissions:\n  contents: read", s)
                self.assertNotIn("contents: write", s)
                self.assertNotIn("workflow_dispatch:", s)
                self.assertNotIn("pull_request_target:", s)

    def test_all_live_smokes_opt_into_central_manifest_fetch(self):
        for path in FILES:
            with self.subTest(path=path):
                self.assertRegex(
                    self.sources[path],
                    r"check-cli-signed-feed-receipt\.ps1[^\n]+ -FetchCentralManifest\b",
                )

    def check_receipt(self, script):
        result = subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-Command", RECEIPT_FIXTURE + script + "\nexit 0"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell 7 is required")
    def test_receipt_checker_fetches_only_for_central_ledger_rows(self):
        self.check_receipt(r"""
            $responses.latest = $legacy
            $row.releaseTag = $legacy.releaseTag
            & $liveCheck
            $cohort.optionalPostgresqlMajor = '16'
            & $liveCheck
            if ($requests.manifest -ne 0) { throw 'Legacy receipt requested a central manifest' }

            $responses.latest = $latest
            $row.releaseTag = $latest.releaseTag
            & $liveCheck
            if ($requests.manifest -ne 1) { throw 'Expected one central manifest request' }
        """)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell 7 is required")
    def test_live_manifest_replaces_stale_sha_with_exact_asset_binding(self):
        self.check_receipt(r"""
            # Manifest bound to an earlier central commit ($earlier) verifies against $earlier's ledger
            # while the receipt verifies against $source's ledger (per-artifact commit binding).
            $binding.catalogCommit = $earlier
            & $liveCheck
            if ($requests.commit -ne 0 -or $requests.release -ne 0) { throw 'Matching manifest rows need no extra API lookup' }
            if ($requests.earlierLedger -ne 1) { throw 'Expected manifest ledger lookup at declared earlier commit' }

            # A commit where the extension was still legacy ($previous) must be rejected fail-closed.
            $binding.catalogCommit = $previous
            Assert-Rejected "Central manifest ledger at $previous is not central for demo" $liveCheck
            $binding.catalogCommit = $earlier

            # Receipt row catalogCommit (when present) must match $source.
            $row | Add-Member -NotePropertyName catalogCommit -NotePropertyValue $source
            & $liveCheck
            $row.catalogCommit = $earlier
            Assert-Rejected 'Receipt row catalogCommit mismatch for demo|15' $liveCheck
            $row.catalogCommit = 'unknown'
            Assert-Rejected 'Receipt row catalogCommit mismatch for demo|15' $liveCheck
            $row.catalogCommit = $source

            foreach ($field in @('releaseId', 'tag', 'assetId', 'assetName', 'assetSha256', 'assetSize')) {
                $value = $releaseAsset.$field
                $releaseAsset.$field = '0'
                Assert-Rejected 'Central manifest release asset and receipt differ for demo|15' $liveCheck
                $releaseAsset.$field = $value
            }
            $package.assetId++
            Assert-Rejected 'Central ledger and receipt asset differ for demo|15' $liveCheck
            $package.assetId--
            $binding.relativePath = 'pg15/wrong.zip'
            Assert-Rejected 'Central manifest cliReceipt binding mismatch for demo|15' $liveCheck
            $binding.relativePath = $row.relativePath
            $binding.catalogCommit = 'unknown'
            Assert-Rejected 'Central manifest cliReceipt binding mismatch for demo|15' $liveCheck
            $binding.catalogCommit = $earlier

            $manifestFile = New-TemporaryFile
            try {
                $localCheck = { & ./scripts/check-cli-signed-feed-receipt.ps1 @argsByName -CentralManifestPath $manifestFile.FullName }
                # Per-artifact commit binding works identically for -CentralManifestPath:
                # $earlier (central ledger) passes; $previous (legacy ledger) fails; 'unknown' fails.
                $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifestFile.FullName
                & $localCheck
                $binding.catalogCommit = $previous
                $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifestFile.FullName
                Assert-Rejected "Central manifest ledger at $previous is not central for demo" $localCheck
                $binding.catalogCommit = 'unknown'
                $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifestFile.FullName
                Assert-Rejected 'Central manifest cliReceipt binding mismatch for demo|15' $localCheck
                $binding.catalogCommit = $source
                $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifestFile.FullName
                & $localCheck
                # Asset/ledger tampering is also caught in -CentralManifestPath mode.
                $package.assetId++
                Assert-Rejected 'Central ledger and receipt asset differ for demo|15' $localCheck
                $package.assetId--
                $releaseAsset.assetId = '0'
                $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifestFile.FullName
                Assert-Rejected 'Central manifest release asset and receipt differ for demo|15' $localCheck
                $releaseAsset.assetId = 2
            } finally { Remove-Item -LiteralPath $manifestFile.FullName }
        """)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell 7 is required")
    def test_first_central_generation_binds_unlisted_rows_to_the_published_release(self):
        self.check_receipt(r"""
            $responses.manifest = @([pscustomobject]@{extension = 'other'})
            & $liveCheck
            if ($requests.commit -ne 1 -or $requests.release -ne 1) { throw 'Expected one parent and one release lookup' }

            $responses.previous = $latest
            Assert-Rejected 'Missing central manifest for central-route extension demo' $liveCheck
            $responses.previous = $legacy
            $legacy | Add-Member -NotePropertyName repository -NotePropertyValue 'another/provider'
            Assert-Rejected 'Missing central manifest for central-route extension demo' $liveCheck
            if ($requests.release -ne 1) { throw 'Only a legacy route can use published release evidence' }
            $legacy.repository = 'pgextwin/demo'
            & $liveCheck

            $asset = $published.assets[0]
            foreach ($field in @('id', 'digest', 'size', 'name')) {
                $value = $asset.$field
                $asset.$field = '0'
                Assert-Rejected 'Published central release asset and receipt differ for demo|15' $liveCheck
                $asset.$field = $value
            }
            $published.tag_name = 'demo/v2'
            Assert-Rejected 'Published central release identity differs for demo' $liveCheck
        """)

    def test_live_smokes_follow_successful_feed_publication(self):
        anonymous, canary = (self.sources[path] for path in FILES[:2])
        self.assertIn('workflows: ["Publish Sigstore-attested public Catalog ZIP selection feed"]', canary)
        self.assertIn("branches: [main]", canary)
        self.assertIn("github.event.workflow_run.conclusion == 'success'", canary)
        self.assertIn('.name == "publish-metadata-only" and .conclusion == "success"', canary)
        self.assertEqual(canary.count("if: needs.publication.outputs.ready == 'true'"), 2)
        self.assertIn("ref: ${{ github.event.workflow_run.head_sha }}", canary)
        self.assertIn("uses: ./.github/workflows/cli-anonymous-latest.yml", canary)
        self.assertIn("  workflow_call:", anonymous)
        self.assertIn("ref: ${{ inputs.source }}", anonymous)
        for source in (anonymous, canary):
            self.assertNotIn("  pull_request:", source)
            self.assertNotIn("  push:", source)

    def test_published_exe_acceptance_is_still_genuine_main_only(self):
        s = self.sources[FILES[2]]
        self.assertIn("workflow_dispatch:", s)
        self.assertNotIn("  push:", s)
        self.assertIn("github.ref == 'refs/heads/main'", s)
        self.assertIn("PUBLIC_EXE_SIGSTORE=PASS", s)
        self.assertIn("PUBLIC_CLI_REAL_ZIPS=PASS", s)
        self.assertNotIn("contents: write", s)


if __name__ == "__main__":
    unittest.main()
