param(
    [Parameter(Mandatory)][string]$Folder,
    [Parameter(Mandatory)][string]$CatalogCommit,
    [Parameter(Mandatory)][string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
if ($CatalogCommit -cnotmatch '^[0-9a-f]{40}$') {
    throw 'Published v0.8.2 receipt capture requires the signed Catalog commit'
}

# Exact public Release inputs for this evidence request; no separate download.
$pins = @(
    [pscustomobject]@{ extension='pg_statviz'; pgMajor=15; tag='pg_statviz/v1.3-windows.1'; releaseId=488841215; assetId=904735918; fileName='pg_statviz-v1.3-pg15-windows-x64.zip'; bytes=55187; sha256='9151d1e3bad6013a4cf3d127c135e3109e400c0724d3bdb15257752d6817df3f' },
    [pscustomobject]@{ extension='pg_statviz'; pgMajor=16; tag='pg_statviz/v1.3-windows.1'; releaseId=488841215; assetId=904735967; fileName='pg_statviz-v1.3-pg16-windows-x64.zip'; bytes=55186; sha256='6d5b4d1918d25114318a7767981e1ad6dfffcba69b9952749093b5543e68244c' },
    [pscustomobject]@{ extension='pg_statviz'; pgMajor=17; tag='pg_statviz/v1.3-windows.1'; releaseId=488841215; assetId=904736030; fileName='pg_statviz-v1.3-pg17-windows-x64.zip'; bytes=55187; sha256='871c087a9407e5443055fab82ce1aa4fc6e0fee4f62cecb5c6cda16551865770' },
    [pscustomobject]@{ extension='pg_statviz'; pgMajor=18; tag='pg_statviz/v1.3-windows.1'; releaseId=488841215; assetId=904736064; fileName='pg_statviz-v1.3-pg18-windows-x64.zip'; bytes=55187; sha256='0ed9c1221479c5de1164ee8bb210026f9ceca38db10af7a1e840f186909c6e18' },
    [pscustomobject]@{ extension='pg_statviz'; pgMajor=19; tag='pg_statviz/v1.3-windows.1'; releaseId=488841215; assetId=904736106; fileName='pg_statviz-v1.3-pg19-windows-x64.zip'; bytes=55186; sha256='5fe70a657b86ae1e76e5e59397a67d02ef4bc65d32614ecabc962505371976a7' },
    [pscustomobject]@{ extension='tdigest'; pgMajor=15; tag='tdigest/v1.4.7-windows.1'; releaseId=488795455; assetId=904502861; fileName='tdigest-v1.4.7-pg15-windows-x64.zip'; bytes=31757; sha256='8abd3ec83770b5e730504b6742494f7cff8e54c2a3076449cc2bcf83e8594d33' },
    [pscustomobject]@{ extension='tdigest'; pgMajor=16; tag='tdigest/v1.4.7-windows.1'; releaseId=488795455; assetId=904502906; fileName='tdigest-v1.4.7-pg16-windows-x64.zip'; bytes=31744; sha256='d9653e8dd0e8a985c4c81223e3940c4e95d082219b3972dfcbb8f99386cff7d7' },
    [pscustomobject]@{ extension='tdigest'; pgMajor=17; tag='tdigest/v1.4.7-windows.1'; releaseId=488795455; assetId=904502940; fileName='tdigest-v1.4.7-pg17-windows-x64.zip'; bytes=31744; sha256='74c29d56ea2fb72097173cd7e8945a40790e30abc2c171888dd6fbd85bb1fcc4' },
    [pscustomobject]@{ extension='tdigest'; pgMajor=18; tag='tdigest/v1.4.7-windows.1'; releaseId=488795455; assetId=904502981; fileName='tdigest-v1.4.7-pg18-windows-x64.zip'; bytes=31745; sha256='24d4f61d77d4212ba5a4abc73b61bd487b369b8488bddccaa15002e0b55ef435' },
    [pscustomobject]@{ extension='tdigest'; pgMajor=19; tag='tdigest/v1.4.7-windows.1'; releaseId=488795455; assetId=904503013; fileName='tdigest-v1.4.7-pg19-windows-x64.zip'; bytes=31769; sha256='d9f813a05c1a370124fe411dd1824d8cfcf8a3b669af9967c063067170cfd00c' }
)

function Read-PlainItem([string]$Path, [bool]$Directory) {
    $item = Get-Item -LiteralPath $Path
    if ($item.PSIsContainer -ne $Directory -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Unexpected evidence file type: $Path"
    }
    return $item
}

$null = Read-PlainItem $Folder $true
$receiptPath = Join-Path $Folder 'DOWNLOAD-INFO.json'
$null = Read-PlainItem $receiptPath $false
$receiptHash = (Get-FileHash -LiteralPath $receiptPath -Algorithm SHA256).Hash
$receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
if ($receipt.schemaVersion -cne 'pgextwin-cli-batch-download/v1' -or
    $receipt.source -cne 'SIGSTORE_SIGNED_CATALOG_FEED_ORIGINAL_ZIPS' -or
    $receipt.verificationLevel -cne 'INTEGRITY_ONLY' -or
    $receipt.zipCount -le 0 -or $receipt.zipCount -ne @($receipt.packages).Count) {
    throw 'Not an exact signed-feed batch receipt'
}
foreach ($flag in 'releaseMetadataVerified','signatureVerified','provenanceVerified','publicationAuthorized','distributionAuthorized','installAuthorized') {
    if ($receipt.$flag -isnot [bool] -or $receipt.$flag) {
        throw "Unexpected trust/authorization flag in receipt: $flag"
    }
}

$selected = @($receipt.packages | Where-Object { $_.extension -cin @('pg_statviz','tdigest') })
if ($selected.Count -ne $pins.Count -or @($selected | ForEach-Object { "$($_.extension)|$($_.pgMajor)" } | Sort-Object -Unique).Count -ne $pins.Count) {
    throw 'The real CLI receipt must contain exactly ten distinct target rows'
}

foreach ($pin in $pins) {
    $rows = @($selected | Where-Object { $_.extension -ceq $pin.extension -and [string]$_.pgMajor -ceq [string]$pin.pgMajor })
    if ($rows.Count -ne 1) { throw "Missing target row $($pin.extension) PG$($pin.pgMajor)" }
    $row = $rows[0]
    $majorDir = "pg$($pin.pgMajor)"
    # Construct paths only from fixed target data, never from untrusted receipt paths.
    $relativePath = "$majorDir/$($pin.fileName)"
    if ($row.relativePath -cne $relativePath -or $row.catalogCommit -cne $CatalogCommit -or
        $row.releaseTag -cne $pin.tag -or $row.repositoryId -ne 1405931353 -or
        $row.releaseId -ne $pin.releaseId -or $row.assetId -ne $pin.assetId -or
        $row.bytes -ne $pin.bytes -or $row.sha256 -cne $pin.sha256) {
        throw "Receipt pin differs for $($pin.extension) PG$($pin.pgMajor)"
    }
    $majorPath = Join-Path $Folder $majorDir
    $null = Read-PlainItem $majorPath $true
    $zipPath = Join-Path $majorPath $pin.fileName
    $zip = Read-PlainItem $zipPath $false
    if ($zip.Length -ne $pin.bytes -or (Get-FileHash -LiteralPath $zip.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -cne $pin.sha256) {
        throw "ZIP bytes differ for $($pin.extension) PG$($pin.pgMajor)"
    }
}

# Capture only after all ten rows pass, without changing the receipt.
# This does not complete or waive the separate hosted central-manifest check.
if (Test-Path -LiteralPath $OutputDirectory) {
    throw 'Refusing to overwrite an existing receipt evidence directory'
}
New-Item -ItemType Directory -Path $OutputDirectory | Out-Null
$receiptCopy = Join-Path $OutputDirectory 'DOWNLOAD-INFO.json'
Copy-Item -LiteralPath $receiptPath -Destination $receiptCopy
if ((Get-FileHash -LiteralPath $receiptCopy -Algorithm SHA256).Hash -cne $receiptHash) {
    throw 'Receipt copy differs from the original'
}
foreach ($major in 15..19) {
    $majorDir = "pg$major"
    $dest = New-Item -ItemType Directory -Path (Join-Path $OutputDirectory $majorDir)
    foreach ($pin in @($pins | Where-Object { $_.pgMajor -eq $major })) {
        $item = Join-Path (Join-Path $Folder $majorDir) $pin.fileName
        $copy = Join-Path $dest.FullName $pin.fileName
        Copy-Item -LiteralPath $item -Destination $copy
        if ((Get-Item -LiteralPath $copy).Length -ne $pin.bytes -or
            (Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash.ToLowerInvariant() -cne $pin.sha256) {
            throw "Captured ZIP differs for $($pin.extension) PG$($pin.pgMajor)"
        }
    }
}
