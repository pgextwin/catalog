[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Folder,
    [Parameter(Mandatory)][string]$CatalogCommit,
    [Parameter(Mandatory)][string]$DirectManifest,
    [Parameter(Mandatory)][string]$OutputDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($CatalogCommit -cnotmatch '^[0-9a-f]{40}$') { throw 'Invalid signed Catalog commit' }

function Read-PlainItem([string]$Path, [bool]$Directory) {
    $item = Get-Item -LiteralPath $Path
    if ($item.PSIsContainer -ne $Directory -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected evidence file type (stop without uploading)'
    }
    return $item
}

$null = Read-PlainItem $Folder $true
$null = Read-PlainItem $DirectManifest $false
$ledger = Get-Content -LiteralPath $DirectManifest -Raw | ConvertFrom-Json
if ($ledger.schemaVersion -cne 'pgextwin-external-direct-get/v1' -or $ledger.records -isnot [array]) {
    throw 'Unexpected protected-checkout external manifest'
}
$pins = @($ledger.records | Where-Object { $_.extension -ceq 'pg_jis' -and $_.upstreamVersion -ceq '1.0.0' })
if ($pins.Count -ne 5) { throw 'Expected five protected-checkout pg_jis 1.0.0 pins' }

$receiptPath = Join-Path $Folder 'DOWNLOAD-INFO.json'
$null = Read-PlainItem $receiptPath $false
$receiptHash = (Get-FileHash -LiteralPath $receiptPath -Algorithm SHA256).Hash.ToLowerInvariant()
$receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
if ($receipt.schemaVersion -cne 'pgextwin-cli-batch-download/v1' -or
    $receipt.source -cne 'SIGSTORE_SIGNED_CATALOG_FEED_ORIGINAL_ZIPS' -or
    $receipt.verificationLevel -cne 'INTEGRITY_ONLY' -or
    $receipt.zipCount -ne 5 -or @($receipt.packages).Count -ne 5) {
    throw 'Expected an original receipt scoped to exactly five signed-feed ZIPs'
}
foreach ($flag in 'releaseMetadataVerified','signatureVerified','provenanceVerified','publicationAuthorized','distributionAuthorized','installAuthorized') {
    if ($null -eq $receipt.PSObject.Properties[$flag] -or $receipt.$flag -isnot [bool] -or $receipt.$flag) {
        throw "Unexpected receipt flag: $flag"
    }
}

$assetIds = [Collections.Generic.HashSet[long]]::new()
$checked = @(
    foreach ($major in 15..19) {
        $majorDir = "pg$major"
        $filename = "pg_jis-v1.0.0-$majorDir-windows-x64.zip"
        $assetUrl = "https://github.com/ShutenOishi/pg_jis/releases/download/v1.0.0/$filename"
        $pinRows = @($pins | Where-Object { [string]$_.pgMajor -ceq [string]$major })
        if ($pinRows.Count -ne 1) { throw "Missing or repeated protected-checkout pin for PG$major" }
        $pin = $pinRows[0]
        if ($pin.sourceRepo -cne 'ShutenOishi/pg_jis' -or $pin.repositoryId -ne 1504187507 -or
            $pin.releaseId -ne 489948038 -or $pin.releaseTag -cne 'v1.0.0' -or
            $pin.assetName -cne $filename -or $pin.originalProviderUrl -cne $assetUrl -or
            $pin.originalSha256 -cnotmatch '^[0-9a-f]{64}$' -or $pin.originalBytes -le 0 -or
            [long]$pin.assetId -le 0 -or !$assetIds.Add([long]$pin.assetId)) {
            throw "External release pin differs for PG$major"
        }
        $relativePath = "$majorDir/$filename"
        $actual = @($receipt.packages | Where-Object { $_.extension -ceq 'pg_jis' -and [string]$_.pgMajor -ceq [string]$major })
        if ($actual.Count -ne 1) { throw "Missing or repeated receipt row for PG$major" }
        $row = $actual[0]
        if ($row.version -cne '1.0.0' -or $row.releaseTag -cne $pin.releaseTag -or
            $row.catalogCommit -cne $CatalogCommit -or $row.relativePath -cne $relativePath -or
            $row.repositoryId -ne $pin.repositoryId -or $row.releaseId -ne $pin.releaseId -or
            $row.assetId -ne $pin.assetId -or $row.bytes -ne $pin.originalBytes -or
            $row.sha256 -cne $pin.originalSha256) {
            throw "Native receipt row differs from signed-feed input or protected pin for PG$major"
        }
        $majorFolder = Join-Path $Folder $majorDir
        $null = Read-PlainItem $majorFolder $true
        $zip = Read-PlainItem (Join-Path $majorFolder $filename) $false
        $sha = (Get-FileHash -LiteralPath $zip.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($zip.Length -ne $pin.originalBytes -or $sha -cne $pin.originalSha256) {
            throw "Actual Windows ZIP differs for PG$major"
        }
        "PUBLIC_PG_JIS_ORIGINAL_BYTES=PASS PG=$major BYTES=$($zip.Length) SHA256=$sha"
    }
)

# Keep only the CLI's exact five-row receipt, never other roster entries, logs, or ZIPs.
if (Test-Path -LiteralPath $OutputDirectory) { throw 'Refusing to overwrite a receipt artifact directory' }
New-Item -ItemType Directory -Path $OutputDirectory | Out-Null
$copy = Join-Path $OutputDirectory 'DOWNLOAD-INFO.json'
Copy-Item -LiteralPath $receiptPath -Destination $copy
if ((Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash.ToLowerInvariant() -cne $receiptHash) {
    throw 'Receipt copy differs from original'
}
$checked | Write-Output
Write-Output "PUBLIC_PG_JIS_NATIVE_RECEIPT=PASS ZIP_COUNT=5 CATALOG_COMMIT=$CatalogCommit SHA256=$receiptHash"
