param(
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][string]$Folder,
    [Parameter(Mandatory)]$Receipt,
    [string]$CentralManifestPath = '',
    [switch]$FetchCentralManifest
)

if ($Source -cnotmatch '^[0-9a-f]{40}$') {
    throw "Invalid Catalog source commit: $Source"
}

function Get-LatestCatalogRelease($Ledger, [string]$Extension) {
    if ($Ledger.schemaVersion -ne 1 -or
        ($Ledger.latestReleaseId -isnot [int] -and $Ledger.latestReleaseId -isnot [long]) -or
        $Ledger.latestReleaseId -le 0) {
        throw "Invalid Catalog package ledger for $Extension"
    }
    $latest = @($Ledger.releases | Where-Object { $_.releaseId -eq $Ledger.latestReleaseId })
    if ($latest.Count -ne 1 -or
        $null -ne $latest[0].PSObject.Properties['admission'] -or
        $null -ne $latest[0].PSObject.Properties['legacyInventoryCommit']) {
        throw "Invalid Catalog package ledger latest release for $Extension"
    }
    return $latest[0]
}

function Assert-CentralLedgerReceipt($Latest, $Row, [string]$ExpectedCommit) {
    if ($null -ne $Row.PSObject.Properties['catalogCommit'] -and
        ([string]$Row.catalogCommit -cnotmatch '^[0-9a-f]{40}$' -or
            [string]$Row.catalogCommit -cne $ExpectedCommit)) {
        throw "Receipt row catalogCommit mismatch for $($Row.extension)|$($Row.pgMajor)"
    }
    $packages = @($Latest.packages | Where-Object { $_.pgMajor -ceq [string]$Row.pgMajor })
    if ($packages.Count -ne 1 -or
        $Latest.releaseTag -cne $Row.releaseTag -or [long]$Latest.releaseId -ne [long]$Row.releaseId -or
        [long]$packages[0].assetId -le 0 -or [long]$packages[0].assetId -ne [long]$Row.assetId -or
        $packages[0].sha256 -cne $Row.sha256 -or
        $Row.relativePath -cne "pg$($Row.pgMajor)/$($packages[0].asset)") {
        throw "Central ledger and receipt asset differ for $($Row.extension)|$($Row.pgMajor)"
    }
}

function Get-CentralLedgerLatestAtCommit([string]$Commit, [string]$Extension, [hashtable]$Cache) {
    $cacheKey = "$Commit|$Extension"
    if ($Cache.ContainsKey($cacheKey)) {
        return $Cache[$cacheKey]
    }
    $ledger = Invoke-RestMethod -Uri "https://raw.githubusercontent.com/pgextwin/catalog/$Commit/packages/$Extension.json" -ErrorAction Stop -TimeoutSec 30
    $latest = Get-LatestCatalogRelease $ledger $Extension
    if ($latest.repository -cne 'pgextwin/build') {
        throw "Central manifest ledger at $Commit is not central for $Extension"
    }
    $Cache[$cacheKey] = $latest
    return $latest
}

function Test-CentralOnlyIdentity($Identity, [string]$Extension) {
    return (
        $null -ne $Identity -and
        ($Identity.schemaVersion -is [int] -or $Identity.schemaVersion -is [long]) -and
        $Identity.schemaVersion -eq 1 -and
        $Identity.name -ceq $Extension -and
        $null -ne $Identity.intake -and
        $Identity.intake.class -ceq 'distributed' -and
        ($Identity.intake.distributionAllowed -is [bool] -and $Identity.intake.distributionAllowed) -and
        $Identity.intake.registrationSource -ceq 'first-release-registry' -and
        $null -ne $Identity.distribution -and
        ($Identity.distribution.centralOnly -is [bool] -and $Identity.distribution.centralOnly) -and
        $Identity.distribution.repository -ceq 'pgextwin/build'
    )
}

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
    $extensions = @($index.extensions)
}
$allowedWindow = @($required)
if ($optional) {
    $allowedWindow += $optional
}
$firstRequired = [int]$required[0]
$expected = @()
$lastMajor = $required[-1]
$centralLatestByExtension = @{}
$centralLedgerByExtension = @{}
$partialCohortCentralExtensions = @{}
# A namespaced receipt tag also triggers ledger lookup when there is no optional cohort.
$hasNamespacedTag = $FetchCentralManifest -and ($Receipt.packages.releaseTag -like '*/*')
if ($optional -or $CentralManifestPath -or $hasNamespacedTag) {
    # Check the optional subset, include v4 partial-cohort central extensions,
    # and detect central-route rows against immutable Catalog ledgers at $Source.
    foreach ($extension in $extensions) {
        $ledger = Invoke-RestMethod -Uri "$catalog/packages/$extension.json"
        $latest = Get-LatestCatalogRelease $ledger $extension
        $isCentral = $latest.repository -ceq 'pgextwin/build'
        $latestMajors = @()
        $seenMajors = @{}
        foreach ($pkg in @($latest.packages)) {
            if ($pkg.pgMajor -isnot [string] -or $pkg.pgMajor -cnotmatch '^[1-9][0-9]*$') {
                throw "Invalid PG major in Catalog ledger for $extension"
            }
            if ($seenMajors.ContainsKey($pkg.pgMajor)) {
                throw "Duplicate PG$($pkg.pgMajor) package row in Catalog ledger for $extension"
            }
            $seenMajors[$pkg.pgMajor] = $true
            $latestMajors += $pkg.pgMajor
        }
        $unexpectedMajors = @($latestMajors | Where-Object {
            $_ -cnotin $allowedWindow -and !([int]$_ -ge 14 -and [int]$_ -lt $firstRequired)
        })
        if ($unexpectedMajors.Count -gt 0) {
            throw "Incomplete or unexpected latest signed-feed cohort in Catalog ledger for $extension"
        }
        $missingRequired = @($required | Where-Object { !$seenMajors.ContainsKey($_) })
        if ($missingRequired.Count -gt 0) {
            $inWindow = @($latestMajors | Where-Object { $_ -cin $allowedWindow })
            if ($isCentral -and $inWindow.Count -gt 0) {
                # v4 unified signed feed includes valid partial-cohort central-route
                # extensions (for example pg_textsearch PG17-19 and timescaledb PG16-18).
                foreach ($major in $inWindow) {
                    if ($optional -and $major -ceq $optional) {
                        $unavailable = @($ledger.unavailableMajors | Where-Object { $_ -is [string] -and $_ -ceq $optional })
                        if ($unavailable.Count -gt 0) {
                            throw "Conflicting PG$optional availability in Catalog ledger for $extension"
                        }
                        $lastMajor = $optional
                    }
                    $expected += "$extension|$major"
                }
                $centralLatestByExtension[$extension] = $latest
                $centralLedgerByExtension[$extension] = $ledger
                $partialCohortCentralExtensions[$extension] = $true
                continue
            }
            throw "Incomplete or unexpected latest signed-feed cohort in Catalog ledger for $extension"
        }
        foreach ($major in $required) {
            $expected += "$extension|$major"
        }
        if ($isCentral) {
            $centralLatestByExtension[$extension] = $latest
            $centralLedgerByExtension[$extension] = $ledger
        }
        if ($optional) {
            $optionalRows = @($latest.packages | Where-Object { $_.pgMajor -is [string] -and $_.pgMajor -ceq $optional })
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
} else {
    $expected = @(
        foreach ($extension in $extensions) {
            foreach ($major in $required) { "$extension|$major" }
        }
    )
}

$actual = @($Receipt.packages | ForEach-Object { "$($_.extension)|$($_.pgMajor)" })
if ($expected.Count -lt 1 -or
    $Receipt.zipCount -ne $actual.Count -or
    (($actual | Sort-Object) -join ',') -cne (($expected | Sort-Object) -join ',') -or
    (Split-Path $Folder -Leaf) -cne "pgextwin-pg$($required[0])-$lastMajor") {
    throw 'Signed Catalog cohort and actual ZIP matrix differ'
}
foreach ($row in @($Receipt.packages)) {
    if ($null -ne $row.PSObject.Properties['catalogCommit'] -and
        ([string]$row.catalogCommit -cnotmatch '^[0-9a-f]{40}$' -or [string]$row.catalogCommit -cne $Source)) {
        throw "Receipt row catalogCommit mismatch for $($row.extension)|$($row.pgMajor)"
    }
}

if ($centralLatestByExtension.Count -gt 0) {
    # Bind central-route rows to public release evidence. The callers verify the ZIP bytes.
    $liveManifest = $FetchCentralManifest -and !$CentralManifestPath
    if ($liveManifest) {
        $manifestUri = 'https://raw.githubusercontent.com/pgextwin/build/main/evidence/central-manifests/all/central-zip-t0-t3-manifest.json'
        $rawManifest = Invoke-RestMethod -Uri $manifestUri -ErrorAction Stop -TimeoutSec 30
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

    $previousSource = $null
    $previousExtensions = $null
    $centralLedgerCache = @{}
    foreach ($extKey in $centralLatestByExtension.Keys) {
        $centralLedgerCache["$Source|$extKey"] = $centralLatestByExtension[$extKey]
    }
    $githubApiParams = @{
        ErrorAction = 'Stop'
        TimeoutSec  = 30
    }
    if (![string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) {
        $githubApiParams['Headers'] = @{ Authorization = "Bearer $env:GITHUB_TOKEN" }
    }
    foreach ($extName in ($centralLatestByExtension.Keys | Sort-Object)) {
        $latestRow = $centralLatestByExtension[$extName]
        $receiptRows = @($Receipt.packages | Where-Object { $_.extension -ceq $extName })
        foreach ($row in $receiptRows) { Assert-CentralLedgerReceipt $latestRow $row $Source }

        if (!$manifestByExt.ContainsKey($extName)) {
            if (!$liveManifest) {
                throw "Missing central manifest for central-route extension $extName"
            }
            # Phase A has no entry yet for an extension that just moved from its legacy repository
            # or a brand-new central-only extension registered for the first time at $Source.
            if ($null -eq $previousSource) {
                $commit = Invoke-RestMethod -Uri "https://api.github.com/repos/pgextwin/catalog/commits/$Source" @githubApiParams
                $previousSource = [string]($commit.parents | Select-Object -First 1).sha
                if ($commit.sha -cne $Source -or $previousSource -cnotmatch '^[0-9a-f]{40}$') {
                    throw "Cannot determine the previous Catalog commit for $Source"
                }
            }
            $ledgerRow = $centralLedgerByExtension[$extName]
            if ($ledgerRow.repository -ceq 'pgextwin/build') {
                if (!(($ledgerRow.repositoryId -is [int] -or $ledgerRow.repositoryId -is [long]) -and
                        [long]$ledgerRow.repositoryId -eq 1405931353) -or
                    @($ledgerRow.releases).Count -ne 1) {
                    throw "Invalid central-only Catalog ledger for $extName"
                }
                $identity = Invoke-RestMethod -Uri "$catalog/identities/$extName.json" -ErrorAction Stop -TimeoutSec 30
                if (!(Test-CentralOnlyIdentity $identity $extName)) {
                    throw "Invalid central-only Catalog identity for $extName"
                }
                if ($null -eq $previousExtensions) {
                    $previousIndex = Invoke-RestMethod -Uri "https://raw.githubusercontent.com/pgextwin/catalog/$previousSource/index.json" -ErrorAction Stop -TimeoutSec 30
                    $previousExtensions = [string[]]@($previousIndex.extensions)
                    if ($previousExtensions.Count -lt 1) {
                        throw "Invalid previous Catalog index at $previousSource"
                    }
                }
                if ($extName -cin $previousExtensions -and !$partialCohortCentralExtensions.ContainsKey($extName)) {
                    throw "Missing central manifest for central-route extension $extName"
                }
            } else {
                $previousLedger = Invoke-RestMethod -Uri "https://raw.githubusercontent.com/pgextwin/catalog/$previousSource/packages/$extName.json" -ErrorAction Stop -TimeoutSec 30
                $previousLatest = Get-LatestCatalogRelease $previousLedger $extName
                if ($previousLatest.releaseTag -cnotmatch '^[^/]+$' -or
                    ($null -ne $previousLatest.PSObject.Properties['repository'] -and
                        $previousLatest.repository -cne "pgextwin/$extName")) {
                    throw "Missing central manifest for central-route extension $extName"
                }
            }

            $release = Invoke-RestMethod -Uri "https://api.github.com/repos/pgextwin/build/releases/$($latestRow.releaseId)" @githubApiParams
            if ([long]$release.id -ne [long]$latestRow.releaseId -or $release.tag_name -cne $latestRow.releaseTag -or
                $release.draft -ne $false -or $release.prerelease -ne $false -or !$release.published_at) {
                throw "Published central release identity differs for $extName"
            }
            foreach ($row in $receiptRows) {
                $assets = @($release.assets | Where-Object { [long]$_.id -eq [long]$row.assetId })
                if ($assets.Count -ne 1 -or $assets[0].state -cne 'uploaded' -or
                    $assets[0].name -cne (Split-Path $row.relativePath -Leaf) -or
                    $assets[0].digest -cne "sha256:$($row.sha256)" -or [long]$assets[0].size -ne [long]$row.bytes) {
                    throw "Published central release asset and receipt differ for $extName|$($row.pgMajor)"
                }
            }
            continue
        }
        $manifest = $manifestByExt[$extName]
        if ($manifest.schemaVersion -ne 1 -or
            $manifest.stageStatus -cne 'COMPLETE_T0_T3' -or
            $manifest.od01Tag -cne $latestRow.releaseTag) {
            throw "Central manifest header or stageStatus mismatch for $extName"
        }
        $entries = @($manifest.entries)
        if ($entries.Count -lt 1 -or $entries.Count -ne [int]$manifest.expectedTargetCount) {
            throw "Central manifest entries count mismatch for $extName"
        }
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
        $manifestCommit = $null
        $manifestLatest = $null
        foreach ($entry in $entries) {
            $k = "$($entry.extension)|$([string]$entry.pgMajor)"
            if (!$receiptByKey.ContainsKey($k)) {
                throw "Central manifest target $k missing from receipt or repeated"
            }
            $r = $receiptByKey[$k]
            $receiptByKey.Remove($k)
            if ($r.sha256 -cne $entry.sha256 -or [long]$r.bytes -ne [long]$entry.size) {
                throw "Central manifest and receipt sha256/bytes differ for $k"
            }
            if ($null -eq $entry.cliReceipt -or
                [string]$entry.cliReceipt.catalogCommit -cnotmatch '^[0-9a-f]{40}$' -or
                ($null -ne $manifestCommit -and [string]$entry.cliReceipt.catalogCommit -cne $manifestCommit) -or
                $entry.cliReceipt.sha256 -cne $r.sha256 -or
                [long]$entry.cliReceipt.bytes -ne [long]$r.bytes -or
                $entry.cliReceipt.relativePath -cne $r.relativePath) {
                throw "Central manifest cliReceipt binding mismatch for $k"
            }
            if ($null -eq $entry.release -or
                [long]$entry.release.releaseId -ne [long]$r.releaseId -or $entry.release.tag -cne $r.releaseTag -or
                [long]$entry.release.assetId -ne [long]$r.assetId -or
                $entry.release.assetName -cne (Split-Path $r.relativePath -Leaf) -or
                $entry.release.assetSha256 -cne $r.sha256 -or [long]$entry.release.assetSize -ne [long]$r.bytes) {
                throw "Central manifest release asset and receipt differ for $k"
            }
            # Verify the manifest against the immutable Catalog ledger at its own declared cliReceipt.catalogCommit.
            if ($null -eq $manifestCommit) {
                $manifestCommit = [string]$entry.cliReceipt.catalogCommit
                $manifestLatest = Get-CentralLedgerLatestAtCommit $manifestCommit $extName $centralLedgerCache
                if ($manifest.od01Tag -cne $manifestLatest.releaseTag -or
                    @($manifestLatest.packages).Count -ne $entries.Count) {
                    throw "Central manifest ledger binding mismatch for $extName"
                }
            }
            $manifestPkgs = @($manifestLatest.packages | Where-Object { $_.pgMajor -ceq [string]$entry.pgMajor })
            if ($manifestPkgs.Count -ne 1 -or
                $manifestPkgs[0].sha256 -cne $entry.sha256 -or
                [long]$manifestPkgs[0].assetId -le 0 -or
                $entry.cliReceipt.relativePath -cne "pg$($entry.pgMajor)/$($manifestPkgs[0].asset)" -or
                [long]$entry.release.releaseId -ne [long]$manifestLatest.releaseId -or
                $entry.release.tag -cne $manifestLatest.releaseTag -or
                [long]$entry.release.assetId -ne [long]$manifestPkgs[0].assetId -or
                $entry.release.assetName -cne $manifestPkgs[0].asset -or
                $entry.release.assetSha256 -cne $manifestPkgs[0].sha256 -or
                [long]$entry.release.assetSize -ne [long]$entry.size) {
                throw "Central manifest ledger binding mismatch for $k"
            }
        }
    }
}
