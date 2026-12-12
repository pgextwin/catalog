# Issue #112: rehash external files fetched by an already verified or freshly built CLI.
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$CliPath,
    [Parameter(Mandatory)] [ValidateSet('private','public')] [string]$CliKind
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
if ($env:GITHUB_ACTIONS -cne 'true' -or
    $env:GITHUB_REPOSITORY -cne 'pgextwin/catalog' -or
    ($env:GITHUB_EVENT_NAME -cne 'workflow_run' -and
        ($env:GITHUB_EVENT_NAME -cne 'workflow_dispatch' -or $CliKind -cne 'public')) -or
    $env:RUNNER_OS -cne 'Windows' -or -not $env:GITHUB_WORKSPACE -or
    -not $env:RUNNER_TEMP) { throw 'Expected a disposable Catalog Windows acceptance job' }
# Expectations are fixed from this authenticated checkout BEFORE the CLI reads main.
# Never refresh them from mutable main to accommodate a changed or incomplete result.
$manifestPath=Join-Path $env:GITHUB_WORKSPACE 'external/direct-get.json'
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw 'Direct manifest absent' }
$manifest=Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ($manifest.schemaVersion -cne 'pgextwin-external-direct-get/v1' -or
    $manifest.records -isnot [array] -or $manifest.records.Count -lt 1) {
    throw 'Direct manifest schema/records invalid'
}
$standalone=Get-Content -LiteralPath (Join-Path $env:GITHUB_WORKSPACE 'external/standalone-get.json') -Raw | ConvertFrom-Json
if ($standalone.schemaVersion -cne 'pgextwin-standalone-get/v1' -or
    $standalone.records -isnot [array] -or $standalone.records.Count -lt 1) {
    throw 'Standalone manifest schema/records invalid'
}
$identities=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$selectedPaths=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$expected=@(foreach ($row in $manifest.records) {
    # Match ValidatePin's external ZIP major range for every row, including historical versions.
    foreach ($field in @('extension','pgMajor','upstreamVersion','license','assetName','originalSha256')) {
        if ($row.$field -isnot [string] -or [string]::IsNullOrWhiteSpace($row.$field)) {
            throw "Missing exact-version direct record field: $field"
        }
    }
    if ($row.licenseEvidence -isnot [array] -or $row.licenseEvidence.Count -lt 1 -or
        $row.latest -isnot [bool] -or $row.pgMajor -cnotin @('14','15','16','17','18','19')) {
        throw 'Direct record license evidence/latest/PG14-19 scope invalid'
    }
    $identity=$row.extension + ':' + $row.pgMajor + ':' + $row.upstreamVersion
    if (-not $identities.Add($identity)) { throw "Duplicate direct identity: $identity" }
    if ($row.originalBytes -isnot [long] -and $row.originalBytes -isnot [int]) {
        throw 'Invalid direct original byte count'
    }
    $provider=$row.PSObject.Properties['provider']
    $outOfBounds=if ($null -ne $provider -and $provider.Value -ceq 'osgeo') {
        $row.originalBytes -lt 4 -or $row.originalBytes -gt 134217728
    } else {
        $row.originalBytes -lt 4 -or $row.originalBytes -gt 67108864
    }
    if ($outOfBounds -or $row.originalSha256 -cnotmatch '^[0-9a-f]{64}$' -or
        $row.assetName -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._+-]*\.(?i:zip)$') {
        throw 'Invalid direct original filename/byte pins'
    }
    # --pg all, no extension/version: only latest:true across all supported majors.
    if ($row.latest -eq $true) {
        $path=Join-Path 'pgextwin-external-all' "pg$($row.pgMajor)" $row.extension $row.assetName
        $v4Path=Join-Path 'pgextwin-pg15-19' "pg$($row.pgMajor)" $row.assetName
        $isHybrid=Test-Path -LiteralPath (Join-Path $env:GITHUB_WORKSPACE "packages/$($row.extension).json") -PathType Leaf
        if (-not $selectedPaths.Add($path)) { throw 'Duplicate selected ZIP path' }
        @{path=$path;v4Path=$v4Path;hybrid=$isHybrid;bytes=[long]$row.originalBytes;sha=[string]$row.originalSha256;source='external/direct-get.json'}
    }
})
$expected+=@(foreach ($row in $standalone.records) {
    if ($row.latest -ne $true) { continue }
    $major=if ($null -eq $row.pgMajor) { 'any' } else { "pg$($row.pgMajor)" }
    $path=Join-Path 'pgextwin-external-all' $major $row.item $row.assetName
    $v4Path=Join-Path 'pgextwin-pg15-19' $major $row.assetName
    if (-not $selectedPaths.Add($path)) { throw 'Duplicate selected original path' }
    @{path=$path;v4Path=$v4Path;hybrid=$false;bytes=[long]$row.originalBytes;sha=[string]$row.originalSha256;source='external/standalone-get.json'}
})
if ($expected.Count -lt 1 -or $expected.Count -gt 1000) { throw 'Direct selected batch bound is 1-1000' }
if (-not (Test-Path -LiteralPath $CliPath -PathType Leaf)) { throw 'Expected CLI EXE missing' }
Remove-Item Env:GH_TOKEN -ErrorAction SilentlyContinue
Remove-Item Env:GITHUB_TOKEN -ErrorAction SilentlyContinue
$dest=Join-Path $env:RUNNER_TEMP "issue112-user-local-$CliKind"
New-Item -ItemType Directory -Path $dest -ErrorAction Stop | Out-Null
try {
    & $CliPath download-all --source external --pg all --output $dest
    $cliExit=$LASTEXITCODE
    if ($cliExit -ne 0) {
        # Anonymous diagnostics only, AFTER a genuine rejected local GET.
        # No job token, response body, redirect fallback or auth elevation.
        foreach ($endpoint in @(
            @{name='RATE_LIMIT';url='https://api.github.com/rate_limit'},
            @{name='DIRECT_MANIFEST';url='https://raw.githubusercontent.com/pgextwin/catalog/main/external/direct-get.json'}
        )) {
            try {
                $probe=Invoke-WebRequest -Uri $endpoint.url -Method Get -SkipHttpErrorCheck `
                    -TimeoutSec 10 -MaximumRedirection 0 -Headers @{
                        'User-Agent'='pgextwin-original-get-anon-diagnostic/1'
                        'Accept'='application/vnd.github+json'
                    }
                $remaining=[string]$probe.Headers['X-RateLimit-Remaining']
                $limit=[string]$probe.Headers['X-RateLimit-Limit']
                $reset=[string]$probe.Headers['X-RateLimit-Reset']
                $retry=[string]$probe.Headers['Retry-After']
                Write-Output "ANON_CATALOG_HTTP_DIAGNOSTIC ENDPOINT=$($endpoint.name) STATUS=$([int]$probe.StatusCode) RATE_REMAINING=$remaining RATE_LIMIT=$limit RATE_RESET=$reset RETRY_AFTER=$retry"
            } catch {
                Write-Output "ANON_CATALOG_HTTP_DIAGNOSTIC ENDPOINT=$($endpoint.name) STATUS=UNAVAILABLE (DENY)"
            }
        }
        throw "Actual $CliKind CLI provider GET failed (exit=$cliExit)"
    }
    $isV4Layout=Test-Path -LiteralPath (Join-Path $dest 'pgextwin-pg15-19/DOWNLOAD-INFO.json') -PathType Leaf
    $activeExpected=if ($isV4Layout) { @($expected | Where-Object { -not $_.hybrid }) } else { $expected }
    $originals=@(Get-ChildItem -LiteralPath $dest -Recurse -File | Where-Object { -not $isV4Layout -or $_.Name -cne 'DOWNLOAD-INFO.json' })
    if ($originals.Count -ne $activeExpected.Count) {
        throw "Original cohort completeness mismatch: expected=$($activeExpected.Count) got=$($originals.Count)"
    }
    foreach ($pin in $activeExpected) {
        $relPath=if ($isV4Layout) { $pin.v4Path } else { $pin.path }
        $path=Join-Path $dest $relPath
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing exact original $relPath" }
        $original=Get-Item -LiteralPath $path
        $hash=(Get-FileHash -LiteralPath $original.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($original.Length -ne $pin.bytes -or $hash -cne $pin.sha) {
            throw "Original provider exact byte mismatch for $relPath"
        }
        Write-Output "REAL_WINDOWS_ORIGINAL_PROVIDER_BYTE=PASS SOURCE=$($pin.source) CLI_KIND=$CliKind FILE=$relPath BYTES=$($original.Length) SHA256=$hash"
    }
} finally {
    try {
        if (Test-Path -LiteralPath $dest) {
            Remove-Item -LiteralPath $dest -Recurse -Force -ErrorAction Stop
        }
        if (Test-Path -LiteralPath $dest) {
            throw 'Destination path still exists after Remove-Item'
        }
    } catch {
        $cleanupError=if ($_.Exception) { ($_.Exception.Message -replace '[\r\n]+', ' ').Trim() } else { ([string]$_ -replace '[\r\n]+', ' ').Trim() }
        Write-Warning "STAGING_CLEANUP_WARNING CLI_KIND=$CliKind ERROR=$cleanupError" -WarningAction Continue
    }
}
Write-Output "DIRECT_PATH_ORIGINAL_GET_E2E=PASS CLI_KIND=$CliKind FILE_COUNT=$($activeExpected.Count) MIRROR=DENY"
