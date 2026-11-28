[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$ApprovedTestRoot)

# This test launches only its own short-lived Windows PowerShell child. The
# production helper's top-level CI/client launch block is never evaluated.
$ErrorActionPreference='Stop'
if (-not [IO.Path]::IsPathRooted($ApprovedTestRoot) -or -not (Test-Path -LiteralPath $ApprovedTestRoot -PathType Container)) { throw 'EXPLICIT_EXISTING_TEST_ROOT_REQUIRED' }
$env:TEMP=[IO.Path]::GetFullPath($ApprovedTestRoot)
$env:TMP=$env:TEMP
$helper=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'windows_ci_probe.ps1') -Raw
$prelude=[regex]::Match($helper,'(?s)\A(.*?)\r?\ntry \{\r?\n    # A customer').Groups[1].Value
$native=[regex]::Match($helper,"(?s)Add-Type -TypeDefinition @'\r?\n(.*?)\r?\n'@").Groups[1].Value
if ([string]::IsNullOrWhiteSpace($prelude) -or [string]::IsNullOrWhiteSpace($native)) { throw 'OWN_HELPER_TEST_SEAMS_NOT_FOUND' }
. ([scriptblock]::Create($prelude)) -SessionDirectory $ApprovedTestRoot
Add-Type -TypeDefinition $native
$fixtureProcess=[Diagnostics.Process]::new()
$watch=$null
try {
    $fixtureProcess.StartInfo.FileName=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $code='[Threading.Thread]::Sleep(2200);exit 17'
    $fixtureProcess.StartInfo.Arguments='-NoProfile -NonInteractive -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
    $fixtureProcess.StartInfo.UseShellExecute=$false
    $fixtureProcess.StartInfo.CreateNoWindow=$true
    $fixtureProcess.StartInfo.RedirectStandardOutput=$true
    $fixtureProcess.StartInfo.RedirectStandardError=$true
    $null=$fixtureProcess.Start()
    $watch=[HongaiRendererCi.Native]::BeginLifetime([uint32]$fixtureProcess.Id)
    $initial=$watch.Sample()
    if (-not $initial.AliveKnown -or -not $initial.Alive -or $initial.ExitCodeKnown) { throw 'OWN_CHILD_INITIAL_LIFETIME_UNKNOWN' }
    Assert-StartupBaselineProcess $watch ([uint32]$fixtureProcess.Id) $watch.Created
    $baselineRejected=0
    foreach ($baselineCase in @(@{watch=$null;pid=[uint32]$fixtureProcess.Id;created=$watch.Created},@{watch=$watch;pid=([uint32]$fixtureProcess.Id+1);created=$watch.Created},@{watch=$watch;pid=[uint32]$fixtureProcess.Id;created=($watch.Created+1)})) {
        try { Assert-StartupBaselineProcess $baselineCase.watch $baselineCase.pid $baselineCase.created;throw 'BAD_BASELINE_IDENTITY_ACCEPTED' }
        catch {if((Get-ProbeFailureCode $_) -cnotin @('OFFICIAL_BASELINE_PROCESS_HANDLE_REQUIRED','OFFICIAL_BASELINE_PROCESS_IDENTITY_MISMATCH')){throw 'BASELINE_IDENTITY_REJECTION_WRONG'};$baselineRejected++}
    }
    $rootPid=[uint32]$fixtureProcess.Id
    $rootLifetimeWatch=$watch
    $rootLifetimeClock=[Diagnostics.Stopwatch]::StartNew()
    # Keep identity false: our unsigned own child is not an official client.
    $rootLifetimeIdentityVerified=$false
    $StartupBaseline=$true
    $rootLifetimeIdentityVerified=$true
    $baselineCimReads=0
    function Get-CimInstance {param([string]$ClassName,[string]$Filter);$script:baselineCimReads++;return $null}
    $baselineFlag=Get-RootExactPortFlagObservation
    if($baselineFlag.known -or $null -ne $baselineFlag.present -or $baselineCimReads -ne 0){throw 'BASELINE_READ_DEBUG_ARGUMENTS'}
    $StartupBaseline=$false
    $rootLifetimeIdentityVerified=$false
    Start-Sleep -Milliseconds 1100
    Record-DueLifetimeSamples
    if (-not $lifetimeSamples[0].observed -or -not $lifetimeSamples[0].aliveKnown -or -not $lifetimeSamples[0].alive -or $lifetimeSamples[0].exactPortFlagKnown) { throw 'ONE_SECOND_LIFETIME_SAMPLE_INCORRECT' }
    if (-not $fixtureProcess.WaitForExit(10000)) { throw 'OWN_CHILD_DID_NOT_EXIT' }
    $exited=$watch.Sample()
    if (-not $exited.AliveKnown -or $exited.Alive -or -not $exited.ExitCodeKnown -or $exited.ExitCode -ne 17) { throw 'SAME_HANDLE_EXIT_CODE_NOT_OBSERVED' }
    try {Assert-StartupBaselineProcess $watch ([uint32]$fixtureProcess.Id) $watch.Created;throw 'EXITED_BASELINE_ACCEPTED'}
    catch {if((Get-ProbeFailureCode $_) -cne 'OFFICIAL_BASELINE_PROCESS_EXITED'){throw 'EARLY_BASELINE_EXIT_NOT_REJECTED'};$baselineRejected++}
    $watch.Dispose()
    try {Assert-StartupBaselineProcess $watch ([uint32]$fixtureProcess.Id) $watch.Created;throw 'UNKNOWN_BASELINE_ACCEPTED'}
    catch {if((Get-ProbeFailureCode $_) -cne 'OFFICIAL_BASELINE_PROCESS_LIVENESS_UNKNOWN'){throw 'UNKNOWN_BASELINE_NOT_REJECTED'};$baselineRejected++}
    if (@($lifetimeSamples|Where-Object {$_.requestedSeconds -gt 1 -and $_.observed}).Count -ne 0) { throw 'FUTURE_SAMPLES_FABRICATED' }
    if (-not [HongaiRendererCi.Native]::HasExactArgument('own-fixture --remote-debugging-port=50194','--remote-debugging-port=50194')) { throw 'EXACT_ARGUMENT_NOT_RECOGNIZED' }
    foreach ($command in @('own-fixture --remote-debugging-port=501940','own-fixture --remote-debugging-port=50195','own-fixture --label="text --remote-debugging-port=50194"')) {
        if ([HongaiRendererCi.Native]::HasExactArgument($command,'--remote-debugging-port=50194')) { throw 'NONEXACT_ARGUMENT_ACCEPTED' }
    }
    $rootLifetimeWatch=$null
    $owned=@{([uint32]700)=[pscustomobject]@{Pid=[uint32]700;Created=[long]100};([uint32]701)=[pscustomobject]@{Pid=[uint32]701;Created=[long]101}}
    $ownedLiveness=@{([uint32]700)=@{known=$true;alive=$true};([uint32]701)=@{known=$true;alive=$true}}
    $rootPid=[uint32]700
    function Get-CimInstance { param([string]$ClassName) if ($ClassName -cne 'Win32_Process') { throw 'UNEXPECTED_FIXTURE_CLASS' };return @() }
    Update-OwnedProcesses
    $unknown=Get-LifetimeSnapshot $false
    if ($ownedLiveness[[uint32]701].known -or $unknown.verifiedDescendantsKnown -or $null -ne $unknown.verifiedLiveDescendants) { throw 'CACHED_DESCENDANT_PROMOTED_TO_LIVE_FACT' }
    $fixture259=[Diagnostics.Process]::new()
    $watch259=$null
    try {
        $fixture259.StartInfo.FileName=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $fixture259.StartInfo.Arguments='-NoProfile -NonInteractive -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('[Threading.Thread]::Sleep(150);exit 259'))
        $fixture259.StartInfo.UseShellExecute=$false
        $fixture259.StartInfo.CreateNoWindow=$true
        $null=$fixture259.Start()
        $watch259=[HongaiRendererCi.Native]::BeginLifetime([uint32]$fixture259.Id)
        if (-not $fixture259.WaitForExit(5000)) { throw 'OWN_259_CHILD_DID_NOT_EXIT' }
        $state259=$watch259.Sample()
        if (-not $state259.AliveKnown -or $state259.Alive -or -not $state259.ExitCodeKnown -or $state259.ExitCode -ne 259) { throw 'EXIT_259_MISREAD_AS_STILL_ACTIVE' }
    } finally {
        if ($null -ne $watch259) { $watch259.Dispose() }
        if ($fixture259.Id -gt 0 -and -not $fixture259.HasExited) { $fixture259.Kill();$fixture259.WaitForExit() }
        $fixture259.Dispose()
    }
    Write-Probe @{type='lifetime-fixture';source='OWN_POWERSHELL_CHILD_ONLY';sameHandleExitCode17Verified=$true;exitCode259Disambiguated=$true;oneSecondAliveSampleVerified=$true;futureSamplesUnknown=$true;exactArgumentBooleanVerified=$true;staleOwnedLivenessNotReused=$true;baselineRejectedCases=$baselineRejected;baselineDoesNotReadDebugArguments=$true;actualClaudeLaunched=$false}
} finally {
    if ($null -ne $watch) { $watch.Dispose() }
    if ($fixtureProcess.Id -gt 0 -and -not $fixtureProcess.HasExited) { $fixtureProcess.Kill();$fixtureProcess.WaitForExit() }
    $fixtureProcess.Dispose()
}
