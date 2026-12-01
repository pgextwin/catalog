param(
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][string]$Folder,
    [Parameter(Mandatory)]$Receipt,
    [string]$CentralManifestPath = '',
    [switch]$FetchCentralManifest
)

$catalog = "https://raw.githubusercontent.com/pgextwin/catalog/$Source"
$cohort = Invoke-RestMethod -Uri "$catalog/config/cli-feed-majors.json"
$required = [string[]]@($cohort.postgresqlMajors)
if ($cohort.schemaVersion -ne 1 -or $required.Count -lt 1) {
    throw 'Invalid signed Catalog PG cohort policy'
}

$extensions = @($Receipt.packages.extension | Sort-Object -Unique)
$optional = [string]$cohort.optionalPostgresqlMajor
if ($optional) {
    $index = Invoke-RestMethod -Uri "$catalog/index.json"
    $extensions = $index.extensions
}
$expected = @(
    foreach ($extension in $extensions) {
        foreach ($major in $required) { "$extension|$major" }
    }
)
$lastMajor = $required[-1]
$centralLatestByExtension = @{}
# A namespaced receipt tag also triggers ledger lookup when there is no optional cohort.
$hasNamespacedTag = $FetchCentralManifest -and ($Receipt.packages.releaseTag -like '*/*')
if ($optional -or $CentralManifestPath -or $hasNamespacedTag) {
    # Check the optional subset and detect central-route rows against immutable Catalog ledgers at $Source.
    foreach ($extension in $extensions) {
        $ledger = Invoke-RestMethod -Uri "$catalog/packages/$extension.json"
        if ($ledger.schemaVersion -ne 1 -or
            ($ledger.latestReleaseId -isnot [int] -and $ledger.latestReleaseId -isnot [long]) -or
            $ledger.latestReleaseId -le 0) {
            throw "Invalid Catalog package ledger for $extension"
        }
        $latest = @($ledger.releases | Where-Object { $_.releaseId -eq $ledger.latestReleaseId })
        if ($latest.Count -ne 1 -or
            $null -ne $latest[0].PSObject.Properties['admission'] -or
            $null -ne $latest[0].PSObject.Properties['legacyInventoryCommit']) {
            throw "Invalid Catalog package ledger latest release for $extension"
        }
        if ($null -ne $latest[0].PSObject.Properties['repository'] -and
            $latest[0].repository -ceq 'pgextwin/build') {
            $centralLatestByExtension[$extension] = $latest[0]
        }
        if ($optional) {
            $optionalRows = @($latest[0].packages | Where-Object { $_.pgMajor -is [string] -and $_.pgMajor -ceq $optional })
            if ($optionalRows.Count -gt 1) {
                throw "Duplicate PG$optional package row in Catalog ledger for $extension"
            }
            $unavailable = @($ledger.unavailableMajors | Where-Object { $_ -is [string] -and $_ -ceq $optional })
            if ($optionalRows.Count -eq 1 -and $unavailable.Count -gt 0) {
                throw "Conflicting PG$optional availability in Catalog ledger for $extension"
            }
            if ($optionalRows.Count -eq 1) {
                $expected += "$extension|$optional"
                $lastMajor = $optional
            }
        }
    }
}

$actual = @($Receipt.packages | ForEach-Object { "$($_.extension)|$($_.pgMajor)" })
if ($Receipt.zipCount -ne $actual.Count -or
    (($actual | Sort-Object) -join ',') -cne (($expected | Sort-Object) -join ',') -or
    (Split-Path $Folder -Leaf) -cne "pgextwin-pg$($required[0])-$lastMajor") {
    throw 'Signed Catalog cohort and actual ZIP matrix differ'
}

if ($centralLatestByExtension.Count -gt 0) {
    # Central-route rows require matching PR-B7 manifest binding (metadata-only; never rehash ZIP bytes here).
    if ($FetchCentralManifest -and !$CentralManifestPath) {
        $manifestUri = 'https://raw.githubusercontent.com/pgextwin/build/main/evidence/central-manifests/all/central-zip-t0-t3-manifest.json'
        $rawManifest = Invoke-RestMethod -Uri $manifestUri -ErrorAction Stop
    } else {
        if ([string]::IsNullOrWhiteSpace($CentralManifestPath) -or !(Test-Path -LiteralPath $CentralManifestPath -PathType Leaf)) {
            throw 'Central-route ledger rows require -CentralManifestPath pointing to an existing manifest file'
        }
        $rawManifest = Get-Content -LiteralPath $CentralManifestPath -Raw | ConvertFrom-Json
    }
    $manifests = if ($rawManifest -is [System.Array]) { @($rawManifest) } else { @($rawManifest) }
    $manifestByExt = @{}
    foreach ($m in $manifests) {
        if ($null -eq $m -or [string]::IsNullOrWhiteSpace([string]$m.extension)) {
            throw 'Invalid central manifest entry: missing extension'
        }
        if ($manifestByExt.ContainsKey([string]$m.extension)) {
            throw "Duplicate central manifest for extension $($m.extension)"
        }
        $manifestByExt[[string]$m.extension] = $m
    }

    foreach ($extName in ($centralLatestByExtension.Keys | Sort-Object)) {
        if (!$manifestByExt.ContainsKey($extName)) {
            throw "Missing central manifest for central-route extension $extName"
        }
        $manifest = $manifestByExt[$extName]
        $latestRow = $centralLatestByExtension[$extName]
        if ($manifest.schemaVersion -ne 1 -or
            $manifest.stageStatus -cne 'COMPLETE_T0_T3' -or
            $manifest.od01Tag -cne $latestRow.releaseTag) {
            throw "Central manifest header or stageStatus mismatch for $extName"
        }
        $entries = @($manifest.entries)
        if ($entries.Count -lt 1 -or $entries.Count -ne [int]$manifest.expectedTargetCount) {
            throw "Central manifest entries count mismatch for $extName"
        }
        $receiptRows = @($Receipt.packages | Where-Object { $_.extension -ceq $extName })
        if ($receiptRows.Count -ne $entries.Count) {
            throw "Central manifest and receipt row count differ for $extName"
        }
        $receiptByKey = @{}
        foreach ($r in $receiptRows) {
            $k = "$($r.extension)|$($r.pgMajor)"
            if ($receiptByKey.ContainsKey($k)) {
                throw "Duplicate receipt row for central extension $k"
            }
            $receiptByKey[$k] = $r
        }
        foreach ($entry in $entries) {
            $k = "$($entry.extension)|$([string]$entry.pgMajor)"
            if (!$receiptByKey.ContainsKey($k)) {
                throw "Central manifest target $k missing from receipt"
            }
            $r = $receiptByKey[$k]
            if ($r.sha256 -cne $entry.sha256 -or [long]$r.bytes -ne [long]$entry.size) {
                throw "Central manifest and receipt sha256/bytes differ for $k"
            }
            if ($null -eq $entry.cliReceipt -or
                $entry.cliReceipt.catalogCommit -cne $Source -or
                $entry.cliReceipt.sha256 -cne $r.sha256 -or
                [long]$entry.cliReceipt.bytes -ne [long]$r.bytes -or
                $entry.cliReceipt.relativePath -cne $r.relativePath) {
                throw "Central manifest cliReceipt binding mismatch for $k"
            }
        }
    }
}
