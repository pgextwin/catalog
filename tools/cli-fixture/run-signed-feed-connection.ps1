# Test-only manual Windows signed-feed integration. No production trust or credentials.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$receiptPath = Join-Path $env:RUNNER_TEMP 'pgextwin-cli-fixture-receipt.json'
$receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json -AsHashtable
$row = [ordered]@{status='not_started'; sourcePins=$null; dependencies=$null; checks=$null
    exitCode=$null; timedOut=$false; temporaryFirewallBlocked=$false; temporaryFirewallCleanup=$false
    scratchCleanup=$false; fixtureOnly=$true; realSignature=$false; realProductionFeedVerified=$false}
$scratch = $null
$names = [Collections.Generic.List[string]]::new()
$ok = $false

function Invoke-SignedFixtureIsolated([string] $Program, [string[]] $Argv, [string] $Work, [string] $LocalHome, [int] $Timeout) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName=$Program; $start.WorkingDirectory=$Work; $start.UseShellExecute=$false
    $start.RedirectStandardOutput=$true; $start.RedirectStandardError=$true
    foreach ($arg in $Argv) { $start.ArgumentList.Add($arg) }
    $start.Environment.Clear()
    foreach ($key in @('SystemRoot','windir','SystemDrive','ComSpec','PATH','PATHEXT','ProgramFiles','ProgramFiles(x86)','ProgramW6432','PROCESSOR_ARCHITECTURE')) {
        $value=[Environment]::GetEnvironmentVariable($key)
        if ($value) { $start.Environment[$key]=$value }
    }
    foreach ($key in @('TEMP','TMP','USERPROFILE','HOME','LOCALAPPDATA','APPDATA')) { $start.Environment[$key]=$LocalHome }
    $start.Environment['PIP_CONFIG_FILE']='NUL'
    $process=[Diagnostics.Process]::new()
    try {
        $process.StartInfo=$start
        if (-not $process.Start()) { throw 'Fixture child not started.' }
        $stdout=$process.StandardOutput.ReadToEndAsync()
        $stderr=$process.StandardError.ReadToEndAsync()
        $timedOut=-not $process.WaitForExit($Timeout*1000)
        if ($timedOut) { $process.Kill($true); $process.WaitForExit() }
        return @{exit=$(if ($timedOut) {-1} else {$process.ExitCode}); timedOut=$timedOut
            stdout=$stdout.GetAwaiter().GetResult(); stderr=$stderr.GetAwaiter().GetResult()}
    } finally { $process.Dispose() }
}

try {
    if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_OS -cne 'Windows' -or
        $env:RUNNER_ARCH -cne 'X64' -or $env:GITHUB_EVENT_NAME -cne 'workflow_dispatch' -or
        $env:GITHUB_REPOSITORY -cne 'pgextwin/catalog-clean-candidate' -or
        $env:GITHUB_REPOSITORY_ID -cne '1512723737' -or $env:GITHUB_RUN_ATTEMPT -cne '1' -or
        $env:EXPECTED_COMMIT -cnotmatch '^[0-9a-f]{40}$' -or
        $env:GITHUB_SHA -cne $env:EXPECTED_COMMIT -or $receipt.commit -cne $env:EXPECTED_COMMIT -or
        $receipt.runId -cne $env:GITHUB_RUN_ID -or $receipt.status -cne 'pass') { throw 'Invalid manual fixture target.' }
    $repo=$env:GITHUB_WORKSPACE
    if ((& git -C $repo rev-parse HEAD).Trim() -cne $env:EXPECTED_COMMIT -or $LASTEXITCODE -ne 0) { throw 'Checkout differs.' }
    $scratch=Join-Path $env:RUNNER_TEMP ('pgextwin-signed-feed-fixture-'+[Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $scratch -ErrorAction Stop | Out-Null
    $archive=Join-Path $scratch 'source.zip'; $source=Join-Path $scratch 'source'; $homeDir=Join-Path $scratch 'home'
    New-Item -ItemType Directory -Path $homeDir | Out-Null
    & git -C $repo archive --format=zip "--output=$archive" $env:EXPECTED_COMMIT -- tools/cli-fixture/source-pins.json tools/cli-fixture/signed-feed-connection
    if ($LASTEXITCODE -ne 0) { throw 'Fixed fixture source archive failed.' }
    Expand-Archive -LiteralPath $archive -DestinationPath $source
    $manifestPath=Join-Path $source 'tools/cli-fixture/source-pins.json'
    $manifest=Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json -AsHashtable
    $fixtureDir=Join-Path $source 'tools/cli-fixture/signed-feed-connection'
    $pins=$manifest.signedFeedConnectionFixtureFiles
    $actual=@(Get-ChildItem -LiteralPath $fixtureDir -File -Recurse -Force)
    if ($pins.Count -ne 6 -or $actual.Count -ne $pins.Count) { throw 'Unexpected fixture sources.' }
    foreach ($f in $actual) {
        $relative=[IO.Path]::GetRelativePath($source,$f.FullName).Replace('\','/')
        if (-not $pins.Contains($relative) -or (Get-FileHash -Algorithm SHA256 -LiteralPath $f.FullName).Hash.ToLowerInvariant() -cne $pins[$relative]) { throw 'Fixture source pin mismatch.' }
    }
    $row.sourcePins=$pins.Count
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $PSCommandPath).Hash.ToLowerInvariant() -cne $manifest.signedFeedConnectionCI.runnerSha256) { throw 'Runner source pin mismatch.' }
    $deps=$manifest.signedFeedConnectionCI.dependencies
    if ($deps.Count -ne 3 -or $deps.cryptography -cne '50.0.0' -or $deps.cffi -cne '2.1.1' -or $deps.pycparser -cne '3.0') { throw 'Unexpected public fixture dependencies.' }
    $python=(Get-Command python -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $paths=Invoke-SignedFixtureIsolated $python @('-I','-S','-B','-c','import sys; assert sys.version_info >= (3, 11); print(sys.executable); print(sys._base_executable)') $source $homeDir 30
    if ($paths.exit -ne 0 -or $paths.timedOut) { throw 'Python interpreter identity unavailable.' }
    $programs=@($python)+ @($paths.stdout.Trim() -split '[\r\n]+' | Where-Object {$_})
    foreach ($program in $programs) {
        if (-not [IO.Path]::IsPathFullyQualified($program) -or [IO.Path]::GetExtension($program) -ine '.exe' -or
            -not (Test-Path -LiteralPath $program -PathType Leaf)) { throw 'Invalid interpreter identity.' }
    }
    # Existing runner already restores public build dependencies before its own
    # outbound block. This separate public wheel-only restore does not access
    # registry, feed, assets, signing keys, project credentials or private indexes.
    $depDir=Join-Path $scratch 'python-deps'
    $requirements=@($deps.Keys | Sort-Object | ForEach-Object { "$_==$($deps[$_])" })
    $restore=Invoke-SignedFixtureIsolated $python (@('-I','-B','-m','pip','--isolated','--disable-pip-version-check','--no-input','install','--no-cache-dir','--only-binary=:all:','--no-deps','--no-compile','--index-url','https://pypi.org/simple','--target',$depDir)+$requirements) $source $homeDir 180
    if ($restore.exit -ne 0 -or $restore.timedOut) { throw 'Pinned public fixture wheels unavailable.' }
    $row.dependencies=$deps
    $active=@(Get-NetConnectionProfile)
    if ($active.Count -eq 0) { throw 'Runner network profile unknown.' }
    foreach ($profile in $active) {
        $profileName=if ($profile.NetworkCategory -eq 'DomainAuthenticated') {'Domain'} else {[string]$profile.NetworkCategory}
        if ((Get-NetFirewallProfile -Name $profileName -PolicyStore ActiveStore).Enabled -ne 'True') { throw 'Runner firewall profile is not enabled.' }
    }
    foreach ($program in $programs | Sort-Object -Unique) {
        $name='pgextwin-signed-feed-fixture-'+[Guid]::NewGuid().ToString('N')
        $names.Add($name)
        New-NetFirewallRule -Name $name -DisplayName $name -Direction Outbound -Action Block -Program $program -Profile Any -Enabled True | Out-Null
        $rule=Get-NetFirewallRule -Name $name -PolicyStore ActiveStore
        $app=$rule | Get-NetFirewallApplicationFilter
        if ($rule.Enabled -ne 'True' -or $rule.Direction -ne 'Outbound' -or $rule.Action -ne 'Block' -or
            [Environment]::ExpandEnvironmentVariables($app.Program) -ine [IO.Path]::GetFullPath($program)) { throw 'Fixture isolation not active.' }
    }
    $row.temporaryFirewallBlocked=$true
    $test=Invoke-SignedFixtureIsolated $python @('-I','-S','-B',(Join-Path $fixtureDir 'run_signed_feed_connection.py'),$manifestPath,$depDir) $source $homeDir 120
    $row.exitCode=$test.exit; $row.timedOut=$test.timedOut
    if ($test.exit -ne 0 -or $test.timedOut -or $test.stdout.Trim() -cne 'PGEXTWIN_SIGNED_FEED_CONNECTION_PASS:5') { throw 'Signed feed fixture did not pass.' }
    $row.checks=5
    $ok=$true
} catch {
    $ok=$false
} finally {
    $clean=$true
    foreach ($name in $names) {
        try { Remove-NetFirewallRule -Name $name -ErrorAction Stop
            if (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue) { $clean=$false }
        } catch { $clean=$false }
    }
    $row.temporaryFirewallCleanup=$clean
    if ($scratch -and (Test-Path -LiteralPath $scratch)) {
        try { Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction Stop
            $row.scratchCleanup=-not (Test-Path -LiteralPath $scratch)
        } catch { $row.scratchCleanup=$false }
    }
    $ok=$ok -and $clean -and $row.scratchCleanup
    $row.status=if ($ok) {'pass'} else {'fail'}
    $receipt.signedFeedConnectionFixture=$row
    if (-not $ok) { $receipt.status='fail'; $receipt.phase='signed_feed_connection_fixture' }
    $receipt | ConvertTo-Json -Depth 16 | Set-Content -LiteralPath $receiptPath -Encoding utf8NoBOM
}
if (-not $ok) { throw 'Signed feed connection fixture did not pass; see result-only receipt.' }
