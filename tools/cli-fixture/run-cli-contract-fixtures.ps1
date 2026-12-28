# Private, manual contract fixture runner. No production CLI or deployment.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$receiptPath = Join-Path $env:RUNNER_TEMP 'pgextwin-cli-fixture-receipt.json'
$receipt = [ordered]@{
    schema = 'pgextwin.cli-contract-fixture-receipt/v1'
    status = 'not_started'; phase = 'dispatch_scope'; fixtureOnly = $true
    commit = $env:GITHUB_SHA; runId = $env:GITHUB_RUN_ID
    runAttempt = $env:GITHUB_RUN_ATTEMPT; runner = 'windows-2022'
    architecture = $env:RUNNER_ARCH; sdkVersion = $null
    sourceCheck = $null; dependencySource = 'https://api.nuget.org/v3/index.json'
    transitiveVersionsPreLocked = $false; modes = @(); scratchCleanup = $false
    scratchCleanupDiagnostic = $null
    realPgApply = $false; realProductionFeedVerified = $false
    realProductionRegistryOrAssetFetched = $false
    realSignature = $false; formalBindingCount = 0
}
$scratch = $null
$ok = $false

function Invoke-Isolated {
    param([string] $Program, [string[]] $Argv, [string] $Work, [string] $LocalHome, [int] $TimeoutSeconds)
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Program
    $start.WorkingDirectory = $Work
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($a in $Argv) { $start.ArgumentList.Add($a) }
    # No inherited repo tokens, credentials, PG paths or signing inputs.
    $start.Environment.Clear()
    foreach ($key in @('SystemRoot','windir','SystemDrive','ComSpec','PATH','PATHEXT',
        'ProgramFiles','ProgramFiles(x86)','ProgramW6432','ProgramData',
        'PROCESSOR_ARCHITECTURE','NUMBER_OF_PROCESSORS','DOTNET_ROOT','DOTNET_ROOT_X64')) {
        $value = [Environment]::GetEnvironmentVariable($key)
        if (-not [string]::IsNullOrEmpty($value)) { $start.Environment[$key] = $value }
    }
    foreach ($key in @('TEMP','TMP','USERPROFILE','HOME','LOCALAPPDATA','APPDATA','DOTNET_CLI_HOME')) {
        $start.Environment[$key] = $LocalHome
    }
    $start.Environment['DOTNET_CLI_TELEMETRY_OPTOUT'] = '1'
    $start.Environment['DOTNET_NOLOGO'] = '1'
    $start.Environment['DOTNET_SKIP_FIRST_TIME_EXPERIENCE'] = '1'
    $start.Environment['NUGET_PACKAGES'] = Join-Path $LocalHome 'packages'
    $start.Environment['NUGET_HTTP_CACHE_PATH'] = Join-Path $LocalHome 'nuget-http'
    $start.Environment['NUGET_PLUGINS_CACHE_PATH'] = Join-Path $LocalHome 'nuget-plugins'
    $process = [Diagnostics.Process]::new()
    try {
        $process.StartInfo = $start
        if (-not $process.Start()) { throw 'Fixture process not started.' }
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        $timedOut = -not $process.WaitForExit($TimeoutSeconds * 1000)
        if ($timedOut) { $process.Kill($true); $process.WaitForExit() }
        $exitCode = if ($timedOut) { -1 } else { $process.ExitCode }
        return @{exit=$exitCode; stdout=$stdout.GetAwaiter().GetResult(); stderr=$stderr.GetAwaiter().GetResult(); timedOut=$timedOut}
    } finally { $process.Dispose() }
}

function Diagnostic-Codes($result) {
    # No raw process output in logs or artifact.
    @([regex]::Matches(($result.stdout + [Environment]::NewLine + $result.stderr),
        '\berror\s+((?:CS|MSB|NU|NETSDK|IL|CA)\d{3,5})\s*:',
        [Text.RegularExpressions.RegexOptions]::IgnoreCase) |
        ForEach-Object { $_.Groups[1].Value.ToUpperInvariant() } | Sort-Object -Unique)
}

function Get-ResolvedPackages([string] $Source) {
    $packages = @{}
    $assets = @(Get-ChildItem -LiteralPath (Join-Path $Source 'dotnet') -Recurse -File -Filter 'project.assets.json')
    if ($assets.Count -ne 4) { throw 'Expected four existing restored projects.' }
    foreach ($asset in $assets) {
        $data = Get-Content -LiteralPath $asset.FullName -Raw | ConvertFrom-Json -AsHashtable
        foreach ($entry in $data.libraries.GetEnumerator()) {
            if ($entry.Value.type -ne 'package') { continue }
            $key = [string]$entry.Key
            $sha = [string]$entry.Value.sha512
            if ($key -cnotmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9.+-]+$' -or
                $sha -cnotmatch '^(?:sha512-)?[A-Za-z0-9+/]{86}==$') { throw 'Unexpected package identity or content hash.' }
            if ($packages.ContainsKey($key) -and $packages[$key] -cne $sha) { throw 'Package identities disagree.' }
            $packages[$key] = $sha
        }
    }
    if (-not $packages.ContainsKey('Sigstore/1.1.1')) { throw 'Existing direct Sigstore version not resolved.' }
    @($packages.Keys | Sort-Object | ForEach-Object { [ordered]@{identity=$_; sha512=$packages[$_]} })
}

function Test-FixtureSource([string] $Source, $Manifest) {
    $expected = @{}
    foreach ($pin in $Manifest.reviewedSeedPostimages.GetEnumerator()) { $expected[$pin.Key] = $pin.Value }
    foreach ($pin in $Manifest.privateCleanRecordedOverrides.GetEnumerator()) { $expected[$pin.Key] = $pin.Value }
    $actual = @(Get-ChildItem -LiteralPath $Source -Recurse -File -Force | ForEach-Object {
        [IO.Path]::GetRelativePath($Source, $_.FullName).Replace('\', '/')
    })
    $matched = 0
    $wrong = @()
    foreach ($key in $expected.Keys | Sort-Object) {
        $path = Join-Path $Source $key
        if ($actual -ccontains $key -and (Test-Path -LiteralPath $path -PathType Leaf) -and
            (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant() -ceq $expected[$key]) {
            $matched++
        } else { $wrong += $key }
    }
    $extra = @($actual | Where-Object { -not $expected.ContainsKey($_) }).Count
    return [ordered]@{
        expected=$expected.Count; matched=$matched; knownMissingOrDifferent=$wrong
        unexpectedCount=$extra; variant='reviewed integrated postimages plus two recorded clean preimages'
        passed=($matched -eq $expected.Count -and $extra -eq 0 -and $actual.Count -eq $expected.Count)
    }
}


# Fail-closed cleanup observation: only fixed labels and bounded numeric codes.
# Never serialize an ErrorRecord, exception message, filesystem path or PID.
function Get-ScratchBucket([string] $Relative) {
    if ($Relative -eq '.') { return 'ROOT' }
    if ([IO.Path]::IsPathRooted($Relative)) { return 'UNBOUND' }
    $parts = @($Relative -split '[\\/]')
    if ($parts.Count -eq 0 -or $parts[0] -in @('', '..')) { return 'UNBOUND' }
    $scope = switch ($parts[0]) {
        'source.zip' { 'SOURCE_ARCHIVE' }
        'source-0' { 'SOURCE_0' }
        'source-1' { 'SOURCE_1' }
        'home-0' { 'HOME_0' }
        'home-1' { 'HOME_1' }
        default { 'OTHER' }
    }
    if ($scope -in @('SOURCE_0','SOURCE_1')) {
        if ($parts -contains 'bin') { return ($scope + '_BIN') }
        if ($parts -contains 'obj') { return ($scope + '_OBJ') }
    }
    if ($scope -in @('HOME_0','HOME_1') -and $parts.Count -gt 1) {
        switch -Regex ($parts[1]) {
            '^packages$' { return ($scope + '_NUGET_PACKAGES') }
            '^nuget-http$' { return ($scope + '_NUGET_HTTP') }
            '^nuget-plugins$' { return ($scope + '_NUGET_PLUGINS') }
            '^\.dotnet$' { return ($scope + '_DOTNET') }
            '^pgextwin-' { return ($scope + '_FIXTURE_TEMP') }
        }
    }
    return $scope
}

function Get-ScratchCleanupDiagnostic([string] $Root, [System.Management.Automation.ErrorRecord] $Failure) {
    $result = [ordered]@{errorKind='OTHER'; win32Code=$null
        targetBucket='UNKNOWN'; targetKind='UNKNOWN'; targetExtension='OTHER'
        remainingTopLevel=@(); remainingScan='UNKNOWN'}
    $e = $Failure.Exception
    for ($depth = 0; $e -and $depth -lt 4; $depth++) {
        if ($e -is [ComponentModel.Win32Exception]) {
            $result.errorKind = 'WIN32'
            if ($e.NativeErrorCode -ge 0 -and $e.NativeErrorCode -le 65535) {
                $result.win32Code = [int]$e.NativeErrorCode
            }
            break
        }
        if ($e -is [UnauthorizedAccessException]) { $result.errorKind = 'ACCESS' }
        elseif ($e -is [IO.IOException] -and $result.errorKind -eq 'OTHER') { $result.errorKind = 'IO' }
        if (($e.HResult -band 0x1fff0000) -eq 0x00070000) {
            $result.win32Code = [int]($e.HResult -band 0xffff)
            break
        }
        $e = $e.InnerException
    }
    try {
        $target = $Failure.TargetObject
        $path = if ($target -is [IO.FileSystemInfo]) { $target.FullName }
                elseif ($target -is [string]) { $target }
                else { '' }
        if ($path -and [IO.Path]::IsPathFullyQualified($path)) {
            $relative = [IO.Path]::GetRelativePath([IO.Path]::GetFullPath($Root), [IO.Path]::GetFullPath($path))
            $result.targetBucket = Get-ScratchBucket $relative
            if ($result.targetBucket -ne 'UNBOUND') {
                $result.targetKind = if ($target -is [IO.DirectoryInfo]) { 'DIRECTORY' }
                                     elseif ($target -is [IO.FileInfo]) { 'FILE' }
                                     else { 'PATH' }
                $ext = [IO.Path]::GetExtension($path).ToLowerInvariant()
                if ($ext -in @('.dll','.exe','.pdb','.json','.zip','.cache','.lock','.tmp')) {
                    $result.targetExtension = $ext.Substring(1).ToUpperInvariant()
                }
            }
        }
    } catch { $result.targetBucket = 'UNKNOWN'; $result.targetKind = 'UNKNOWN'; $result.targetExtension = 'OTHER' }
    try {
        if (Test-Path -LiteralPath $Root) {
            $rootItem = Get-Item -LiteralPath $Root -Force -ErrorAction Stop
            if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                $result.remainingScan = 'REPARSE'
            } else {
                # Inspect only immediate names beneath the created scratch, never recurse.
                $result.remainingTopLevel = @(Get-ChildItem -LiteralPath $Root -Force -ErrorAction Stop |
                    ForEach-Object { Get-ScratchBucket $_.Name } | Sort-Object -Unique)
                $result.remainingScan = 'OK'
            }
        } else { $result.remainingScan = 'ABSENT' }
    } catch { $result.remainingScan = 'UNREADABLE'; $result.remainingTopLevel = @() }
    return $result
}

function Invoke-ContractMode([string] $Mode, [string] $Source, [string] $HomeDir, [string] $Dotnet) {
    $row = [ordered]@{
        installPlan=($Mode -eq 'true'); status='not_started'; phase='restore'
        restoreExitCode=$null; buildExitCode=$null; fixtureExitCode=$null; fixtureChecks=$null
        timedOut=$false; dependencyGraph=@(); diagnosticCodes=@()
        temporaryFirewallBlocked=$false; temporaryFirewallCleanup=$false
    }
    $names = [Collections.Generic.List[string]]::new()
    try {
        $project = Join-Path $Source 'dotnet/tests/PgExtWin.Contract.Tests/PgExtWin.Contract.Tests.csproj'
        $config = Join-Path $HomeDir 'NuGet.Config'
        '<?xml version="1.0" encoding="utf-8"?><configuration><packageSources><clear/><add key="nuget.org" value="https://api.nuget.org/v3/index.json"/></packageSources></configuration>' | Set-Content -LiteralPath $config -Encoding utf8NoBOM
        # Build only existing test project. No production trust root or authority.
        $properties = @("-p:EnablePgExtWinInstallPlan=$Mode",'-p:InstallApprovalWorkflow=',
            '-p:InstallBuildWorkflow=','-p:InstallSequenceFloor=',
            '-p:OfflineTrustRootPath=','-p:OfflineTrustRootSha256=','-p:UseAppHost=true')
        # The isolated fixture has no reason to keep compiler/MSBuild servers
        # alive beyond either command. Do not stop unrelated runner processes.
        $restore = Invoke-Isolated $Dotnet (@('restore',$project,'--disable-build-servers','--configfile',$config,
            '--source','https://api.nuget.org/v3/index.json','--packages',(Join-Path $HomeDir 'packages')) + $properties) $Source $HomeDir 300
        $row.restoreExitCode = $restore.exit; $row.timedOut = $restore.timedOut
        $row.diagnosticCodes = @(Diagnostic-Codes $restore)
        if ($restore.exit -ne 0) { throw 'Restore failed.' }
        $row.phase = 'dependency_graph'
        $row.dependencyGraph = @(Get-ResolvedPackages $Source)
        $row.phase = 'build'
        $build = Invoke-Isolated $Dotnet (@('build',$project,'--disable-build-servers','--configuration','Release','--no-restore') + $properties) $Source $HomeDir 240
        $row.buildExitCode = $build.exit; $row.timedOut = $build.timedOut
        $row.diagnosticCodes = @(Diagnostic-Codes $build)
        if ($build.exit -ne 0) { throw 'Build failed.' }
        $exe = Join-Path $Source 'dotnet/tests/PgExtWin.Contract.Tests/bin/Release/net11.0/PgExtWin.Contract.Tests.exe'
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Fixed fixture apphost missing.' }

        # Ephemeral hosted runner only: temporary outbound block for the test
        # images. No profile/service changes. Never fall back to online tests.
        $row.phase = 'fixture_egress_isolation'
        $active = @(Get-NetConnectionProfile)
        if ($active.Count -eq 0) { throw 'Runner network profile unknown.' }
        foreach ($profile in $active) {
            $profileName = if ($profile.NetworkCategory -eq 'DomainAuthenticated') { 'Domain' } else { [string]$profile.NetworkCategory }
            if ((Get-NetFirewallProfile -Name $profileName -PolicyStore ActiveStore).Enabled -ne 'True') {
                throw 'Runner firewall profile is not enabled.'
            }
        }
        $programs = @($Dotnet,$exe)
        $cliExe = Join-Path $Source 'dotnet/src/PgExtWin.Cli/bin/Release/net11.0/pgextwin.exe'
        $cliCopiedExe = Join-Path (Split-Path -Parent $exe) 'pgextwin.exe'
        foreach ($optional in @($cliExe,$cliCopiedExe)) {
            if (Test-Path -LiteralPath $optional -PathType Leaf) { $programs += $optional }
        }
        foreach ($program in $programs | Sort-Object -Unique) {
            $name = 'pgextwin-cli-fixture-' + [Guid]::NewGuid().ToString('N')
            $names.Add($name)
            New-NetFirewallRule -Name $name -DisplayName $name -Direction Outbound -Action Block -Program $program -Profile Any -Enabled True | Out-Null
            $rule = Get-NetFirewallRule -Name $name -PolicyStore ActiveStore
            $app = $rule | Get-NetFirewallApplicationFilter
            if ($rule.Enabled -ne 'True' -or $rule.Direction -ne 'Outbound' -or $rule.Action -ne 'Block' -or
                [Environment]::ExpandEnvironmentVariables($app.Program) -ine [IO.Path]::GetFullPath($program)) { throw 'Fixture isolation not active.' }
        }
        $row.temporaryFirewallBlocked = $true
        $row.phase = 'fixture_test'
        # Independent synthetic bounded-read observation, not a full feed or signature pass.
        if (-not $row.installPlan) {
            $bounded = Invoke-Isolated -Program $exe -Argv @('--feed-bounded-read-fixture') -Work (Split-Path -Parent $exe) -LocalHome $HomeDir -TimeoutSeconds 30
            $boundedPassLines = @([regex]::Matches($bounded.stdout,'(?m)^PGEXTWIN_FEED_BOUNDED_READ_PASS:([1-9][0-9]{0,2})\r?$'))
            $boundedPassed = ($bounded.exit -eq 0 -and -not $bounded.timedOut -and $boundedPassLines.Count -eq 1 -and $boundedPassLines[0].Groups[1].Value -ceq '4')
            $row.feedBoundedReadFixture = [ordered]@{
                status=$(if ($boundedPassed) { 'pass' } else { 'fail' })
                exitCode=$bounded.exit; timedOut=$bounded.timedOut
                checks=$(if ($boundedPassed) { [int]$boundedPassLines[0].Groups[1].Value } else { $null })
            }
        }
        # Independent result-only observation, same fixture apphost/firewall/scratch.
        # Do not credit this as the full journal suite or change aggregate outcome.
        if ($row.installPlan) {
            $preflight = Invoke-Isolated -Program $exe -Argv @('--journal-readonly-preflight-fixture') -Work (Split-Path -Parent $exe) -LocalHome $HomeDir -TimeoutSeconds 60
            $preflightPassLines = @([regex]::Matches($preflight.stdout,'(?m)^PGEXTWIN_JOURNAL_PREFLIGHT_PASS:([1-9][0-9]{0,2})\r?$'))
            $passed = ($preflight.exit -eq 0 -and -not $preflight.timedOut -and $preflightPassLines.Count -eq 1 -and $preflightPassLines[0].Groups[1].Value -ceq '3')
            $row.journalReadOnlyPreflight = [ordered]@{
                status= $(if ($passed) { 'pass' } else { 'fail' })
                exitCode=$preflight.exit; timedOut=$preflight.timedOut
                checks=$(if ($passed) { [int]$preflightPassLines[0].Groups[1].Value } else { $null })
            }
        }
        # Exactly the test apphost without arguments; no restore, no production
        # command. Its native fixture children use the same executable path.
        $test = Invoke-Isolated -Program $exe -Argv @() -Work (Split-Path -Parent $exe) -LocalHome $HomeDir -TimeoutSeconds 240
        $row.fixtureExitCode = $test.exit; $row.timedOut = $test.timedOut
        # Result-only allowlisted failure marker; never copy raw stderr.
        $fixtureFailureCodes = @([regex]::Matches($test.stderr,
            '(?m)^PGEXTWIN_FIXTURE_FAILURE:(?:CLI|MSI|INSTALL|PROTECTED|JOURNAL):(?:INVALID_DATA|ACCESS|CANCELLED|TIMEOUT|IO|WIN32|EXTERNAL|PLATFORM|INVALID_OPERATION|ARGUMENT|OTHER):(?:0|[1-9][0-9]{0,5})\r?$') |
            ForEach-Object { $_.Value.TrimEnd("`r") } | Sort-Object -Unique)
        $nativeFailureCodes = @([regex]::Matches($test.stderr,
            '(?m)^PGEXTWIN_FIXTURE_NATIVE:(?:SET_RENAME|OPEN|CREATE|STREAM|ACL|UNCLASSIFIED):(?:0|[1-9][0-9]{0,9})\r?$') |
            ForEach-Object { $_.Value.TrimEnd("`r") } | Sort-Object -Unique)
        $row.diagnosticCodes = @((@(Diagnostic-Codes $test) + $fixtureFailureCodes + $nativeFailureCodes) | Sort-Object -Unique)
        $passLines = @([regex]::Matches($test.stdout,'(?m)^PASS: ([1-9][0-9]*) CLI v1 contract checks\.\r?$'))
        if ($test.exit -ne 0 -or $passLines.Count -ne 1) { throw 'Test did not report success.' }
        $row.fixtureChecks = [int]$passLines[0].Groups[1].Value
        $row.phase = 'complete'; $row.status = 'pass'
    } catch {
        $row.status = 'fail'
    } finally {
        $clean = $true
        foreach ($name in $names) {
            try {
                Remove-NetFirewallRule -Name $name -ErrorAction Stop
                if (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue) { $clean = $false }
            } catch { $clean = $false }
        }
        $row.temporaryFirewallCleanup = $clean
        if (-not $clean) { $row.status = 'fail'; $row.phase = 'fixture_egress_cleanup' }
    }
    return $row
}

try {
    if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_OS -cne 'Windows' -or
        $env:RUNNER_ARCH -cne 'X64' -or $env:GITHUB_EVENT_NAME -cne 'workflow_dispatch' -or
        $env:GITHUB_REPOSITORY -cne 'pgextwin/catalog-clean-candidate' -or
        $env:GITHUB_REPOSITORY_ID -cne '1512723737' -or $env:GITHUB_RUN_ATTEMPT -cne '1' -or
        $env:EXPECTED_COMMIT -cnotmatch '^[0-9a-f]{40}$' -or
        $env:GITHUB_SHA -cne $env:EXPECTED_COMMIT) { throw 'Invalid manual fixture target.' }
    $repo = $env:GITHUB_WORKSPACE
    $receipt.phase = 'checkout_identity'
    $checkedOut = (& git -C $repo rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0 -or $checkedOut -cne $env:EXPECTED_COMMIT) { throw 'Checkout commit disagrees.' }
    $manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'source-pins.json') -Raw | ConvertFrom-Json -AsHashtable
    if ($manifest.schema -ne 'pgextwin.cli-contract-fixture-source/v1' -or
        $manifest.sdkVersion -ne '11.0.100' -or -not $manifest.fixtureOnly) { throw 'Unexpected fixture manifest.' }

    $scratch = Join-Path $env:RUNNER_TEMP ('pgextwin-cli-contract-fixture-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $scratch -ErrorAction Stop | Out-Null
    $archive = Join-Path $scratch 'source.zip'
    $receipt.phase = 'fixed_fixture_source'
    # Exact committed source bytes, no CRLF conversion, real asset, site data
    # or repository history. Archive remains in this runner's scratch only.
    & git -C $repo archive --format=zip "--output=$archive" $checkedOut -- global.json dotnet
    if ($LASTEXITCODE -ne 0) { throw 'Fixed source archive failed.' }
    $source0 = Join-Path $scratch 'source-0'
    $source1 = Join-Path $scratch 'source-1'
    Expand-Archive -LiteralPath $archive -DestinationPath $source0
    Expand-Archive -LiteralPath $archive -DestinationPath $source1
    $receipt.sourceCheck = Test-FixtureSource $source0 $manifest
    $otherSource = Test-FixtureSource $source1 $manifest
    if (-not $receipt.sourceCheck.passed -or -not $otherSource.passed) { throw 'Fixture source pins disagree.' }
    $receipt.phase = 'sdk'
    $dotnet = (Get-Command dotnet -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $home0 = Join-Path $scratch 'home-0'
    $home1 = Join-Path $scratch 'home-1'
    New-Item -ItemType Directory -Path $home0,$home1 | Out-Null
    $sdk = Invoke-Isolated $dotnet @('--version') $source0 $home0 60
    if ($sdk.exit -ne 0 -or $sdk.stdout.Trim() -cne $manifest.sdkVersion) { throw 'Exact SDK not available.' }
    $receipt.sdkVersion = $sdk.stdout.Trim()
    $receipt.phase = 'contract_modes'
    $receipt.modes = @(
        (Invoke-ContractMode 'false' $source0 $home0 $dotnet)
        (Invoke-ContractMode 'true' $source1 $home1 $dotnet)
    )
    $ok = ($receipt.modes.Count -eq 2 -and @($receipt.modes | Where-Object { $_.status -eq 'pass' }).Count -eq 2)
    if ($ok) { $receipt.phase = 'complete' }
} catch {
    $ok = $false
} finally {
    if ($scratch -and (Test-Path -LiteralPath $scratch)) {
        try {
            Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction Stop
            $receipt.scratchCleanup = -not (Test-Path -LiteralPath $scratch)
        } catch {
            $receipt.scratchCleanup = $false
            try { $receipt.scratchCleanupDiagnostic = Get-ScratchCleanupDiagnostic $scratch $_ }
            catch { $receipt.scratchCleanupDiagnostic = [ordered]@{errorKind='UNKNOWN'; win32Code=$null
                targetBucket='UNKNOWN'; targetKind='UNKNOWN'; targetExtension='OTHER'
                remainingTopLevel=@(); remainingScan='UNKNOWN'} }
        }
    }
    if (-not $receipt.scratchCleanup) {
        $ok = $false
        if ($receipt.phase -eq 'complete') { $receipt.phase = 'scratch_cleanup' }
    }
    $receipt.status = if ($ok) { 'pass' } else { 'fail' }
    $receipt | ConvertTo-Json -Depth 16 | Set-Content -LiteralPath $receiptPath -Encoding utf8NoBOM
}
if (-not $ok) { throw 'CLI fixture run did not pass; see result-only receipt.' }
