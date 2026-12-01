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
)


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

    def test_both_canary_jobs_opt_into_central_manifest_fetch(self):
        for path in FILES[:2]:
            with self.subTest(path=path):
                self.assertRegex(
                    self.sources[path],
                    r"check-cli-signed-feed-receipt\.ps1[^\n]+ -FetchCentralManifest\b",
                )

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell 7 is required")
    def test_receipt_checker_fetches_only_for_central_ledger_rows(self):
        script = r"""
            $ErrorActionPreference = 'Stop'
            $source = 'a' * 40
            $sha256 = 'b' * 64
            $folder = 'pgextwin-pg15-15'
            $row = [pscustomobject]@{
                extension = 'demo'; pgMajor = '15'; releaseTag = 'v1'
                sha256 = $sha256; bytes = 42; relativePath = 'pg15/demo.zip'
            }
            $receipt = [pscustomobject]@{zipCount = 1; packages = @($row)}
            $latest = [pscustomobject]@{releaseId = 1; releaseTag = 'v1'; packages = @($row)}
            $binding = [pscustomobject]@{
                catalogCommit = $source; sha256 = $sha256; bytes = 42; relativePath = $row.relativePath
            }
            $manifest = [pscustomobject]@{
                extension = 'demo'; schemaVersion = 1; stageStatus = 'COMPLETE_T0_T3'
                od01Tag = 'demo/v1'; expectedTargetCount = 1
                entries = @([pscustomobject]@{
                    extension = 'demo'; pgMajor = '15'; sha256 = $sha256; size = 42; cliReceipt = $binding
                })
            }
            $publicManifest = 'https://raw.githubusercontent.com/pgextwin/build/main/evidence/central-manifests/all/central-zip-t0-t3-manifest.json'
            $requests = @{manifest = 0}
            function Invoke-RestMethod {
                [CmdletBinding()] param([string]$Uri)
                switch ($Uri) {
                    "https://raw.githubusercontent.com/pgextwin/catalog/$source/config/cli-feed-majors.json" {
                        [pscustomobject]@{schemaVersion = 1; postgresqlMajors = @('15')}
                    }
                    "https://raw.githubusercontent.com/pgextwin/catalog/$source/packages/demo.json" {
                        [pscustomobject]@{schemaVersion = 1; latestReleaseId = 1; releases = @($latest)}
                    }
                    $publicManifest { $requests.manifest++; return ,@($manifest) }
                    default { throw "Unexpected URL $Uri" }
                }
            }

            $argsByName = @{Source = $source; Folder = $folder; Receipt = $receipt}
            & ./scripts/check-cli-signed-feed-receipt.ps1 @argsByName -FetchCentralManifest
            if ($requests.manifest -ne 0) { throw 'Legacy receipt requested a central manifest' }

            $row.releaseTag = 'demo/v1'
            $latest.releaseTag = $row.releaseTag
            $latest | Add-Member -NotePropertyName repository -NotePropertyValue 'pgextwin/build'
            & ./scripts/check-cli-signed-feed-receipt.ps1 @argsByName -FetchCentralManifest
            if ($requests.manifest -ne 1) { throw 'Expected one central manifest request' }

            $binding.catalogCommit = 'c' * 40
            try {
                & ./scripts/check-cli-signed-feed-receipt.ps1 @argsByName -FetchCentralManifest
                throw 'Expected stale manifest rejection'
            } catch {
                if ($_.Exception.Message -ne 'Central manifest cliReceipt binding mismatch for demo|15') { throw }
            }
            exit 0
        """
        result = subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-Command", script],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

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
