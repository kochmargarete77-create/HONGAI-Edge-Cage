[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$SessionDirectory,
    [ValidateRange(10, 180)][int]$TimeoutSeconds = 120,
    [switch]$StartupBaseline,
    [switch]$FreshCiDevToolsSetting
)

# Disposable GitHub-hosted CI only. Do not run this against a customer machine.
# Explicit experiment mode: a fresh disposable CI user's normal default profile.
# Success proves an owned official Electron loopback debug listener, not profile
# isolation, native signal replacement, account acceptance or renderer override.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$started = [DateTime]::UtcNow
$clock = [Diagnostics.Stopwatch]::StartNew()
$owned = @{}
$ownedLiveness = @{}
$ownedRefreshKnown = $false
$excludedExistingServices = @{}
$allowedExistingServicesCount = 0
$packageName = $null
$packageRoot = $null
$rootPid = [uint32]0
$controlStarted = $false
$ready = $false
$startupObservedSeconds = 0
$freshDevToolsSettingWritten = $false
$failureCode = $null
$existingProcessSummary = $null
$startupExperiment = $null
$rootLifetimeWatch = $null
$rootLifetimeClock = $null
$rootLifetimeIdentityVerified = $false
$rootLifetimeHandleAttempted = $false
$lifetimeSamples = @()
foreach ($milestone in @(1,5,15,30)) {
    $lifetimeSamples += @{requestedSeconds=$milestone;observed=$false;observedSeconds=$null;aliveKnown=$false;alive=$null;exitCodeKnown=$false;exitCode=$null;exactPortFlagKnown=$false;exactPortFlagPresent=$null;verifiedDescendantsKnown=$false;verifiedLiveDescendants=$null}
}
$profileMode = 'FRESH_GITHUB_CI_USER_DEFAULT'
$probeStage = 'CI_GUARD'
$stageFallbacks = @{
    CI_GUARD='WINDOWS_CI_GUARD_FAILED'; SESSION_VALIDATION='WINDOWS_CI_SESSION_VALIDATION_FAILED'
    POWERSHELL_MODULE_COMPATIBILITY='WINDOWS_CI_POWERSHELL_MODULE_COMPATIBILITY_FAILED'
    PROFILE_PRECHECK='WINDOWS_CI_PROFILE_PRECHECK_FAILED'; PACKAGE_DISCOVERY='WINDOWS_CI_PACKAGE_DISCOVERY_FAILED'
    PACKAGE_MANIFEST='WINDOWS_CI_PACKAGE_MANIFEST_FAILED'; PACKAGE_SIGNATURE='WINDOWS_CI_PACKAGE_SIGNATURE_FAILED'
    NATIVE_BRIDGE_COMPILE='WINDOWS_CI_NATIVE_BRIDGE_COMPILE_FAILED'; EXISTING_PROCESS_CHECK='WINDOWS_CI_EXISTING_PROCESS_CHECK_FAILED'
    CONTROL_SETUP='WINDOWS_CI_CONTROL_SETUP_FAILED'; PROFILE_CREATE='WINDOWS_CI_PROFILE_CREATE_FAILED'
    PORT_PREFLIGHT='WINDOWS_CI_PORT_PREFLIGHT_FAILED'
    APPMODEL_ACTIVATION='WINDOWS_CI_APPMODEL_ACTIVATION_FAILED'; ACTIVATED_PROCESS_VERIFY='WINDOWS_CI_ACTIVATED_PROCESS_VERIFY_FAILED'
    DEBUG_PORT_WAIT='WINDOWS_CI_DEBUG_PORT_WAIT_FAILED'; DEBUG_PORT_READ='WINDOWS_CI_DEBUG_PORT_READ_FAILED'
    DEBUG_LISTENER_VERIFY='WINDOWS_CI_DEBUG_LISTENER_VERIFY_FAILED'; ISOLATED_ARGUMENT_VERIFY='WINDOWS_CI_ISOLATED_ARGUMENT_VERIFY_FAILED'
    READY='WINDOWS_CI_READY_EMIT_FAILED'; CONTROL_WAIT='WINDOWS_CI_CONTROL_WAIT_FAILED'; CLEANUP='WINDOWS_CI_CLEANUP_FAILED'
    BASELINE_OBSERVE='WINDOWS_CI_BASELINE_OBSERVATION_FAILED'
}
# Only these fixed source-defined symbols may leave the process. In particular,
# never export MethodInvocationException.Message: it can embed paths/arguments.
$knownFailureCodes = @(
    'WINDOWS_RENDERER_PROBE_TIMEOUT','WINDOWS_RENDERER_PROBE_CONTROL_STOPPED','WINDOWS_RENDERER_PROBE_UNKNOWN_CONTROL','WINDOWS_RENDERER_PROBE_CONTROL_READ_FAILED',
    'SESSION_DIRECTORY_NOT_PLAIN','OFFICIAL_PROCESS_IDENTITY_MISMATCH','OFFICIAL_PROCESS_SIGNATURE_INVALID','OFFICIAL_PROCESS_PUBLISHER_INVALID',
    'OFFICIAL_SIGNATURE_LOOKUP_EXCEPTION','OFFICIAL_SIGNATURE_COMMAND_UNAVAILABLE',
    'CI_ONLY_GITHUB_HOSTED_WINDOWS_REQUIRED','ABSOLUTE_CI_SESSION_DIRECTORY_REQUIRED','SESSION_MUST_BE_BENEATH_RUNNER_TEMP','SESSION_ANCESTRY_INVALID',
    'CI_PROFILE_MUST_NOT_EXIST','DEFAULT_PROFILE_PRESENT_NO_PROBE','OFFICIAL_REGISTERED_PACKAGE_REQUIRED','OFFICIAL_APPLICATION_ID_REQUIRED',
    'OFFICIAL_IMAGE_OUTSIDE_PACKAGE','OFFICIAL_SIGNATURE_REQUIRED','OFFICIAL_PUBLISHER_REQUIRED','EXISTING_OFFICIAL_PROCESS_NO_PROBE',
    'ACTIVATION_RETURNED_EXISTING_PROCESS','ACTIVATION_RETURNED_EXISTING_SERVICE','DEFAULT_PROFILE_CREATED_FLAGS_NOT_HONORED','DEBUG_PORT_FILE_INVALID','DEBUG_LISTENER_NOT_LOOPBACK',
    'DEBUG_LISTENER_IS_EXISTING_SERVICE',
    'RANDOM_HIGH_PORT_UNAVAILABLE','DEBUG_PORT_ALREADY_LISTENING_BEFORE_ACTIVATION','DEBUG_LISTENER_PORT_MISMATCH',
    'DEBUG_LISTENER_NOT_OWNED_BY_THIS_RUN','DEBUG_LISTENER_PID_REUSED','DEBUG_LISTENER_MULTIPLE_OWNERS','OFFICIAL_PROCESS_DID_NOT_RETAIN_ISOLATED_FLAGS',
    'OFFICIAL_DEBUG_FLAGS_OR_PROFILE_NOT_AVAILABLE','APPMODEL_COM_INITIALIZATION_FAILED','APPMODEL_MANAGER_UNAVAILABLE','APPMODEL_ACTIVATION_FAILED',
    'PROCESS_NOT_RUNNING','PROCESS_IMAGE_UNAVAILABLE','PROCESS_PACKAGE_UNAVAILABLE','PROCESS_TIME_UNAVAILABLE','PROCESS_HANDLE_UNAVAILABLE','COMMAND_LINE_UNAVAILABLE',
    'LIFETIME_HANDLE_IDENTITY_MISMATCH','OFFICIAL_BASELINE_TIMEOUT_BUDGET_INSUFFICIENT','OFFICIAL_BASELINE_PROCESS_HANDLE_REQUIRED',
    'OFFICIAL_BASELINE_PROCESS_IDENTITY_MISMATCH','OFFICIAL_BASELINE_PROCESS_LIVENESS_UNKNOWN','OFFICIAL_BASELINE_PROCESS_EXITED',
    'FRESH_DEVTOOLS_SETTING_REQUIRES_NORMAL_STARTUP','FRESH_DEVTOOLS_SETTINGS_PARENT_INVALID','FRESH_DEVTOOLS_SETTINGS_DIRECTORY_EXISTS','FRESH_DEVTOOLS_SETTINGS_CREATE_FAILED'
)

function Set-ProbeStage([string]$Value) {
    if (-not $stageFallbacks.ContainsKey($Value)) { throw [InvalidOperationException]::new('INVALID_INTERNAL_STAGE') }
    $script:probeStage = $Value
}

function Get-ProbeFailureCode([Management.Automation.ErrorRecord]$Record) {
    $cause = $Record.Exception
    for ($depth=0; $depth -lt 10 -and $null -ne $cause; $depth++) {
        if ($knownFailureCodes -ccontains [string]$cause.Message) { return [string]$cause.Message }
        $cause = $cause.InnerException
    }
    # An unrecognized external error gets only the current fixed stage's code.
    # No exception text, FullyQualifiedErrorId, path, command line or URI leaks.
    if ($stageFallbacks.ContainsKey($probeStage)) { return [string]$stageFallbacks[$probeStage] }
    return 'WINDOWS_RENDERER_PROBE_REJECTED'
}

function Get-ProbeControlState {
    if (-not $controlStarted) { return 0 }
    $state = [HongaiRendererCi.Native]::ControlState()
    if ($state -eq 2) { Reject 'WINDOWS_RENDERER_PROBE_UNKNOWN_CONTROL' }
    if ($state -eq 3) { Reject 'WINDOWS_RENDERER_PROBE_CONTROL_READ_FAILED' }
    return $state
}

function Write-Probe([hashtable]$Value) {
    [Console]::Out.WriteLine(($Value | ConvertTo-Json -Depth 8 -Compress))
    [Console]::Out.Flush()
}

function Reject([string]$Code) { throw [InvalidOperationException]::new($Code) }

function Assert-NotStopped {
    if ($clock.Elapsed.TotalSeconds -ge $TimeoutSeconds) { Reject 'WINDOWS_RENDERER_PROBE_TIMEOUT' }
    if ((Get-ProbeControlState) -eq 1) { Reject 'WINDOWS_RENDERER_PROBE_CONTROL_STOPPED' }
}

function Assert-PlainDirectory([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if (-not $item.PSIsContainer -or (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) { Reject 'SESSION_DIRECTORY_NOT_PLAIN' }
}

function Write-FreshCiDevToolsSetting {
    # Only the documented new settings file is created. A partial failure is
    # preserved on the disposable runner; never delete or take over a profile.
    if (-not $FreshCiDevToolsSetting -or -not $StartupBaseline) { Reject 'FRESH_DEVTOOLS_SETTING_REQUIRES_NORMAL_STARTUP' }
    if (-not [IO.Path]::IsPathRooted($env:APPDATA)) { Reject 'FRESH_DEVTOOLS_SETTINGS_PARENT_INVALID' }
    $parent=[IO.Path]::GetFullPath($env:APPDATA).TrimEnd([IO.Path]::DirectorySeparatorChar)
    $walk=$parent
    while (-not [string]::IsNullOrEmpty($walk)) {
        Assert-PlainDirectory $walk
        $next=[IO.Path]::GetDirectoryName($walk)
        if ($next -eq $walk) { Reject 'FRESH_DEVTOOLS_SETTINGS_PARENT_INVALID' }
        $walk=$next
    }
    $settingsRoot=Join-Path $parent 'Claude'
    [HongaiRendererCi.Native]::CreateFreshSettingsDirectory($settingsRoot)
    Assert-PlainDirectory $settingsRoot
    $settings=Join-Path $settingsRoot 'developer_settings.json'
    $bytes=[Text.Encoding]::UTF8.GetBytes('{"allowDevTools":true}' + "`n")
    $stream=[IO.FileStream]::new($settings,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $stream.Write($bytes,0,$bytes.Length);$stream.Flush($true) } finally { $stream.Dispose() }
    Assert-PlainDirectory $settingsRoot
    $script:freshDevToolsSettingWritten=$true
    Write-Probe @{type='fresh_devtools_setting';createdNew=$true;setting='allowDevTools';settingPathMode='DOCUMENTED_APPDATA_CLAUDE';beforeProfilesAbsentVerified=$true;officialCodeModified=$false;debugArgumentsRequested=$false}
}

function Get-OfficialSignature([string]$SelectedImage) {
    # The parent Node process may inherit pwsh 7's PSModulePath. This helper
    # runs Windows PowerShell 5, so use its explicitly loaded Security module.
    try { return (Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $SelectedImage -ErrorAction Stop) }
    catch { Reject 'OFFICIAL_SIGNATURE_LOOKUP_EXCEPTION' }
}

function Get-VerifiedFact([uint32]$Id) {
    $fact = [HongaiRendererCi.Native]::Read($Id)
    if (-not $fact.Running -or $fact.Package -cne $packageName -or -not $fact.Image.StartsWith($packageRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { Reject 'OFFICIAL_PROCESS_IDENTITY_MISMATCH' }
    $signature = Get-OfficialSignature $fact.Image
    if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate) { Reject 'OFFICIAL_PROCESS_SIGNATURE_INVALID' }
    $publisher = $signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    if ($publisher -cnotin @('Anthropic, PBC', 'Anthropic PBC')) { Reject 'OFFICIAL_PROCESS_PUBLISHER_INVALID' }
    return $fact
}

function Test-ExcludedExistingService([object]$Fact) {
    return ($excludedExistingServices.ContainsKey([uint32]$Fact.Pid) -and $excludedExistingServices[[uint32]$Fact.Pid] -eq $Fact.Created)
}

function Update-OwnedProcesses {
    if ($rootPid -eq 0) { return }
    $script:ownedRefreshKnown=$false
    foreach ($knownId in @($owned.Keys)) { $ownedLiveness[$knownId]=@{known=$false;alive=$null} }
    $processes = @(Get-CimInstance Win32_Process)
    # Repeated passes admit grandchildren only through a previously verified
    # parent. No global Claude/process-name kill is ever used.
    for ($pass = 0; $pass -lt 6; $pass++) {
        $added = $false
        foreach ($p in $processes) {
            $id = [uint32]$p.ProcessId
            if ($owned.ContainsKey($id)) {
                # Refresh OS identity/liveness for accepted instances without
                # repeatedly hashing/verifying the same immutable package file.
                try {
                    $current=[HongaiRendererCi.Native]::Read($id)
                    if ($current.Created -eq $owned[$id].Created -and $current.Package -ceq $packageName -and [string]::Equals($current.Image,$owned[$id].Image,[StringComparison]::OrdinalIgnoreCase)) {
                        $ownedLiveness[$id]=@{known=$true;alive=$current.Running}
                    } else { $ownedLiveness[$id]=@{known=$false;alive=$null} }
                } catch { $ownedLiveness[$id]=@{known=$false;alive=$null} }
                continue
            }
            if ($id -ne $rootPid -and -not $owned.ContainsKey([uint32]$p.ParentProcessId)) { continue }
            try {
                $fact = Get-VerifiedFact $id
                if (Test-ExcludedExistingService $fact) { continue }
                if ($fact.Created -lt $started.ToFileTimeUtc()) { continue }
                $owned[$id] = $fact
                $ownedLiveness[$id]=@{known=$true;alive=$true}
                $added = $true
            } catch { }
        }
        if (-not $added) { break }
    }
    $script:ownedRefreshKnown=$true
}

function Get-RootExactPortFlagObservation {
    $result=@{known=$false;present=$null}
    if ($StartupBaseline) { return $result }
    if ($null -eq $rootLifetimeWatch -or -not $rootLifetimeIdentityVerified) { return $result }
    try {
        $state=$rootLifetimeWatch.Sample()
        if (-not $state.AliveKnown -or -not $state.Alive) { return $result }
        $record=Get-CimInstance Win32_Process -Filter ("ProcessId="+$rootPid)
        if ($null -eq $record -or [string]::IsNullOrEmpty([string]$record.CommandLine)) { return $result }
        $confirmation=[HongaiRendererCi.Native]::Read($rootPid)
        if ($confirmation.Created -ne $rootLifetimeWatch.Created -or $confirmation.Package -cne $packageName -or -not $confirmation.Running) { return $result }
        # The raw command line is used only by this local Boolean check and is
        # never persisted, returned in an event, or added to a report object.
        $result.present=[HongaiRendererCi.Native]::HasExactArgument([string]$record.CommandLine,('--remote-debugging-port='+$port))
        $result.known=$true
    } catch { }
    finally { $record=$null }
    return $result
}

function Assert-StartupBaselineProcess([object]$Watch,[uint32]$ExpectedPid,[long]$ExpectedCreated) {
    if ($null -eq $Watch) { Reject 'OFFICIAL_BASELINE_PROCESS_HANDLE_REQUIRED' }
    if ($Watch.Pid -ne $ExpectedPid -or $Watch.Created -ne $ExpectedCreated) { Reject 'OFFICIAL_BASELINE_PROCESS_IDENTITY_MISMATCH' }
    $state=$Watch.Sample()
    if (-not $state.AliveKnown) { Reject 'OFFICIAL_BASELINE_PROCESS_LIVENESS_UNKNOWN' }
    if (-not $state.Alive) { Reject 'OFFICIAL_BASELINE_PROCESS_EXITED' }
}

function Get-LifetimeSnapshot([bool]$IncludeFlag) {
    $snapshot=@{aliveKnown=$false;alive=$null;exitCodeKnown=$false;exitCode=$null;exactPortFlagKnown=$false;exactPortFlagPresent=$null;verifiedDescendantsKnown=$ownedRefreshKnown;verifiedLiveDescendants=0}
    if ($null -ne $rootLifetimeWatch) {
        try {
            $state=$rootLifetimeWatch.Sample()
            $snapshot.aliveKnown=$state.AliveKnown
            if ($state.AliveKnown) { $snapshot.alive=$state.Alive }
            $snapshot.exitCodeKnown=$state.ExitCodeKnown
            if ($state.ExitCodeKnown) { $snapshot.exitCode=[long]$state.ExitCode }
        } catch { }
    }
    foreach ($id in @($owned.Keys)) {
        if ([uint32]$id -eq $rootPid -or (Test-ExcludedExistingService $owned[$id])) { continue }
        if (-not $ownedLiveness.ContainsKey($id) -or -not $ownedLiveness[$id].known) { $snapshot.verifiedDescendantsKnown=$false;continue }
        if ($ownedLiveness[$id].alive) { $snapshot.verifiedLiveDescendants++ }
    }
    if (-not $snapshot.verifiedDescendantsKnown) { $snapshot.verifiedLiveDescendants=$null }
    if ($IncludeFlag) {
        $flag=Get-RootExactPortFlagObservation
        $snapshot.exactPortFlagKnown=$flag.known
        $snapshot.exactPortFlagPresent=$flag.present
    }
    return $snapshot
}

function Record-DueLifetimeSamples {
    if ($null -eq $rootLifetimeClock) { return }
    foreach ($sample in $lifetimeSamples) {
        if (-not $sample.observed -and $rootLifetimeClock.Elapsed.TotalSeconds -ge $sample.requestedSeconds) {
            $snapshot=Get-LifetimeSnapshot $true
            foreach ($key in $snapshot.Keys) { $sample[$key]=$snapshot[$key] }
            $sample.observed=$true
            $sample.observedSeconds=[Math]::Round($rootLifetimeClock.Elapsed.TotalSeconds,3)
        }
    }
}

function Save-OfficialProcessLifetime([hashtable]$BeforeCleanup,[hashtable]$AfterCleanup,[int]$Terminated) {
    if ([string]::IsNullOrEmpty($env:HONGAI_RENDERER_EVIDENCE)) { return }
    try {
        $evidenceRoot=[IO.Path]::GetFullPath($env:HONGAI_RENDERER_EVIDENCE)
        if (-not [string]::Equals($evidenceRoot,[IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'dist')),[StringComparison]::OrdinalIgnoreCase)) { return }
        Assert-PlainDirectory $evidenceRoot
        $argvScope='ROOT_COMMAND_LINE_ONLY_NOT_ACTIVATION_CALLBACK'
        if ($StartupBaseline) { $argvScope='NOT_REQUESTED_NORMAL_STARTUP_BASELINE' }
        $report=@{schema='hongai.windows-official-process-lifetime.v1';scope='ACTIVATION_RETURNED_PID_ONLY';activationReturnedPid=($rootPid -ne 0);handleAttempted=$rootLifetimeHandleAttempted;handleHeld=($null -ne $rootLifetimeWatch);identityVerified=$rootLifetimeIdentityVerified;startupBaselineOnly=[bool]$StartupBaseline;startupObservedSeconds=$startupObservedSeconds;samples=$lifetimeSamples;finalBeforeCleanup=$BeforeCleanup;afterOwnedCleanup=$AfterCleanup;probeTerminatedOwnedCount=$Terminated;failureCode=$failureCode;argvScope=$argvScope;descendantScope='OBSERVED_VERIFIED_DESCENDANTS_NOT_EXHAUSTIVE';rawCommandLineSaved=$false;existingServicesTouched=$false}
        if ($FreshCiDevToolsSetting) { $report.startupBaselineOnly=$false;$report.normalStartupWithFreshDevToolsSetting=$true;$report.freshDevToolsSettingWritten=$freshDevToolsSettingWritten }
        $bytes=(New-Object Text.UTF8Encoding($false)).GetBytes(($report|ConvertTo-Json -Depth 8)+[Environment]::NewLine)
        $stream=[IO.File]::Open((Join-Path $evidenceRoot 'windows-official-process-lifetime.json'),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $stream.Write($bytes,0,$bytes.Length);$stream.Flush() } finally { $stream.Dispose() }
    } catch { }
}

function Get-FreshProbePort {
    for ($attempt=0; $attempt -lt 8; $attempt++) {
        Assert-NotStopped
        $reservation=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
        try { $reservation.Start();$candidatePort=[int]$reservation.LocalEndpoint.Port }
        finally { $reservation.Stop() }
        if ($candidatePort -lt 49152 -or $candidatePort -gt 65535) { continue }
        if (@(Get-NetTCPConnection -LocalPort $candidatePort -State Listen -ErrorAction SilentlyContinue).Count -eq 0) { return $candidatePort }
    }
    Reject 'RANDOM_HIGH_PORT_UNAVAILABLE'
}

function Get-VerifiedProbeListenerOwner([object[]]$Listeners,[int]$ExpectedPort) {
    $listenerPid=[uint32]0
    foreach ($listener in $Listeners) {
        if ([int]$listener.LocalPort -ne $ExpectedPort) { Reject 'DEBUG_LISTENER_PORT_MISMATCH' }
        if ($listener.LocalAddress -cnotin @('127.0.0.1','::1')) { Reject 'DEBUG_LISTENER_NOT_LOOPBACK' }
        $owner=[uint32]$listener.OwningProcess
        if (-not $owned.ContainsKey($owner)) { Reject 'DEBUG_LISTENER_NOT_OWNED_BY_THIS_RUN' }
        $fact=Get-VerifiedFact $owner
        if (Test-ExcludedExistingService $fact) { Reject 'DEBUG_LISTENER_IS_EXISTING_SERVICE' }
        if ($fact.Created -ne $owned[$owner].Created) { Reject 'DEBUG_LISTENER_PID_REUSED' }
        if ($listenerPid -ne 0 -and $listenerPid -ne $owner) { Reject 'DEBUG_LISTENER_MULTIPLE_OWNERS' }
        $listenerPid=$owner
    }
    return $listenerPid
}

function Get-ManifestServiceDeclarations([xml]$SelectedManifest, [string]$InstallRoot) {
    $images = @{}
    $unresolved = 0
    foreach ($extension in @($SelectedManifest.SelectNodes("//*[local-name()='Extension' and @Category='windows.service']"))) {
        $declaredExecutable = [string]$extension.GetAttribute('Executable')
        if ([string]::IsNullOrEmpty($declaredExecutable)) {
            $declaringApplication = $extension.SelectSingleNode("ancestor::*[local-name()='Application'][1]")
            if ($null -ne $declaringApplication) { $declaredExecutable = [string]$declaringApplication.GetAttribute('Executable') }
        }
        if ([string]::IsNullOrEmpty($declaredExecutable) -or [IO.Path]::IsPathRooted($declaredExecutable)) { $unresolved++; continue }
        try { $declaredPath = [IO.Path]::GetFullPath((Join-Path $InstallRoot $declaredExecutable)) } catch { $unresolved++; continue }
        if (-not $declaredPath.StartsWith($InstallRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { $unresolved++; continue }
        $serviceNames = @($extension.SelectNodes(".//*[local-name()='Service']") | ForEach-Object { [string]$_.GetAttribute('Name') } | Where-Object { -not [string]::IsNullOrEmpty($_) })
        $images[$declaredPath.ToLowerInvariant()] = $serviceNames
    }
    return @{ images=$images; unresolved=$unresolved }
}

function Get-ExistingProcessSummary([object[]]$MatchingFacts, [xml]$SelectedManifest, [string]$InteractiveImage) {
    $declarations = Get-ManifestServiceDeclarations $SelectedManifest $packageRoot
    $runningServices = @()
    $serviceQueryAccepted = $true
    if ($MatchingFacts.Count -gt 0) {
        try { $runningServices = @(Get-CimInstance Win32_Service | Where-Object { [uint32]$_.ProcessId -ne 0 -and $_.State -eq 'Running' }) }
        catch { $serviceQueryAccepted=$false }
    }
    $groups = @{}
    foreach ($fact in $MatchingFacts) {
        $basename = [IO.Path]::GetFileName($fact.Image).ToLowerInvariant()
        if ($basename -cnotmatch '^[a-z0-9][a-z0-9._-]{0,95}$') { $basename='unrecognized-executable' }
        $declared = $declarations.images.ContainsKey($fact.Image.ToLowerInvariant())
        $registeredService = $false
        if ($declared) {
            foreach ($service in $runningServices) {
                if ([uint32]$service.ProcessId -eq $fact.Pid -and $declarations.images[$fact.Image.ToLowerInvariant()] -icontains [string]$service.Name) { $registeredService=$true; break }
            }
        }
        $interactive = [string]::Equals($fact.Image, $InteractiveImage, [StringComparison]::OrdinalIgnoreCase)
        $verifiedSignature = $false
        try {
            $sig = Get-OfficialSignature $fact.Image
            if ($sig.Status -eq 'Valid' -and $null -ne $sig.SignerCertificate) {
                $signer = $sig.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
                $verifiedSignature = $signer -cin @('Anthropic, PBC', 'Anthropic PBC')
            }
        } catch { }
        $classification = 'OTHER_SAME_PACKAGE_EXECUTABLE'
        if ($interactive) { $classification='INTERACTIVE_ENTRY_EXECUTABLE' }
        elseif ($declared -and $registeredService) { $classification='DECLARED_RUNNING_SERVICE_EXECUTABLE' }
        elseif ($declared) { $classification='DECLARED_SERVICE_EXECUTABLE' }
        $key = $basename + '|' + $classification + '|' + $verifiedSignature
        if (-not $groups.ContainsKey($key)) { $groups[$key]=@{basename=$basename;count=0;classification=$classification;manifestServiceDeclared=$declared;windowsServicePidMatched=$registeredService;interactiveEntryExecutable=$interactive;signatureVerified=$verifiedSignature} }
        $groups[$key].count++
    }
    return @{
        schema='hongai.windows-existing-process-classification.v1';stage='EXISTING_PROCESS_CHECK'
        matchingProcessCount=$MatchingFacts.Count;manifestServiceExecutableCount=$declarations.images.Count
        unresolvedServiceDeclarationCount=$declarations.unresolved;serviceRegistrationQueryAccepted=$serviceQueryAccepted;processes=@($groups.Values | Sort-Object { $_.basename }, { $_.classification })
        probeLaunched=$false;existingProcessesTouched=$false;evidenceSaved=$false
        allowedExistingServicesCount=0
    }
}

function Get-AllowedExistingServicesCount([hashtable]$Summary) {
    # Admission is by observed package/SCM/signature facts, never a guessed
    # executable name. A single unknown/interactive member rejects the run.
    if ($Summary.matchingProcessCount -isnot [int] -or $Summary.matchingProcessCount -lt 0) { Reject 'EXISTING_OFFICIAL_PROCESS_NO_PROBE' }
    if ($Summary.matchingProcessCount -eq 0) { return 0 }
    if ($Summary.serviceRegistrationQueryAccepted -isnot [bool] -or -not $Summary.serviceRegistrationQueryAccepted -or $Summary.unresolvedServiceDeclarationCount -ne 0) { Reject 'EXISTING_OFFICIAL_PROCESS_NO_PROBE' }
    $count=0
    foreach ($group in @($Summary.processes)) {
        if ($group.count -isnot [int] -or $group.count -lt 1 -or $group.classification -cne 'DECLARED_RUNNING_SERVICE_EXECUTABLE' -or
            $group.manifestServiceDeclared -isnot [bool] -or -not $group.manifestServiceDeclared -or
            $group.windowsServicePidMatched -isnot [bool] -or -not $group.windowsServicePidMatched -or
            $group.signatureVerified -isnot [bool] -or -not $group.signatureVerified -or
            $group.interactiveEntryExecutable -isnot [bool] -or $group.interactiveEntryExecutable) { Reject 'EXISTING_OFFICIAL_PROCESS_NO_PROBE' }
        $count += $group.count
    }
    if ($count -ne $Summary.matchingProcessCount) { Reject 'EXISTING_OFFICIAL_PROCESS_NO_PROBE' }
    return $count
}

function Save-ExistingProcessSummary([hashtable]$Summary) {
    # This fixed evidence artifact contains only counts, bounded basenames and
    # booleans. It never serializes raw paths, PIDs, services names or arguments.
    if ([string]::IsNullOrEmpty($env:HONGAI_RENDERER_EVIDENCE)) { return }
    try {
        $evidenceRoot=[IO.Path]::GetFullPath($env:HONGAI_RENDERER_EVIDENCE)
        $expectedRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'dist'))
        if (-not [string]::Equals($evidenceRoot,$expectedRoot,[StringComparison]::OrdinalIgnoreCase)) { return }
        Assert-PlainDirectory $evidenceRoot
        $output=Join-Path $evidenceRoot 'windows-process-preflight.json'
        $Summary.evidenceSaved=$true
        $bytes=(New-Object Text.UTF8Encoding($false)).GetBytes(($Summary|ConvertTo-Json -Depth 8)+[Environment]::NewLine)
        $stream=[IO.File]::Open($output,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $stream.Write($bytes,0,$bytes.Length);$stream.Flush() } finally { $stream.Dispose() }
    } catch { $Summary.evidenceSaved=$false }
}

function Save-StartupExperiment([hashtable]$Report) {
    # Fixed, non-sensitive facts for this explicit experiment. No profile
    # contents, account values, paths, request text or command lines are saved.
    if ([string]::IsNullOrEmpty($env:HONGAI_RENDERER_EVIDENCE)) { return }
    try {
        $evidenceRoot=[IO.Path]::GetFullPath($env:HONGAI_RENDERER_EVIDENCE)
        if (-not [string]::Equals($evidenceRoot,[IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'dist')),[StringComparison]::OrdinalIgnoreCase)) { return }
        Assert-PlainDirectory $evidenceRoot
        $bytes=(New-Object Text.UTF8Encoding($false)).GetBytes(($Report|ConvertTo-Json -Depth 6)+[Environment]::NewLine)
        $stream=[IO.File]::Open((Join-Path $evidenceRoot 'windows-renderer-startup-plan.json'),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $stream.Write($bytes,0,$bytes.Length);$stream.Flush() } finally { $stream.Dispose() }
    } catch { }
}

try {
    # A customer must never reach Add-Type/activation by invoking this helper.
    if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows' -or [string]::IsNullOrEmpty($env:RUNNER_TEMP)) { Reject 'CI_ONLY_GITHUB_HOSTED_WINDOWS_REQUIRED' }
    if ($FreshCiDevToolsSetting -and -not $StartupBaseline) { Reject 'FRESH_DEVTOOLS_SETTING_REQUIRES_NORMAL_STARTUP' }
    if ($StartupBaseline -and $TimeoutSeconds -lt 35) { Reject 'OFFICIAL_BASELINE_TIMEOUT_BUDGET_INSUFFICIENT' }
    Set-ProbeStage 'POWERSHELL_MODULE_COMPATIBILITY'
    $env:PSModulePath = (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\Modules') + ';' + (Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules')
    Import-Module -Name (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1') -Force -ErrorAction Stop | Out-Null
    $signatureCommand = Get-Command 'Microsoft.PowerShell.Security\Get-AuthenticodeSignature' -ErrorAction Stop
    if ($signatureCommand.ModuleName -cne 'Microsoft.PowerShell.Security' -or $signatureCommand.CommandType -ne 'Cmdlet') { Reject 'OFFICIAL_SIGNATURE_COMMAND_UNAVAILABLE' }
    Set-ProbeStage 'SESSION_VALIDATION'
    if (-not [IO.Path]::IsPathRooted($SessionDirectory)) { Reject 'ABSOLUTE_CI_SESSION_DIRECTORY_REQUIRED' }
    $runnerRoot = [IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd([IO.Path]::DirectorySeparatorChar)
    $session = [IO.Path]::GetFullPath($SessionDirectory).TrimEnd([IO.Path]::DirectorySeparatorChar)
    if (-not $session.StartsWith($runnerRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { Reject 'SESSION_MUST_BE_BENEATH_RUNNER_TEMP' }
    Assert-PlainDirectory $runnerRoot
    $walk = $session
    while (-not [string]::Equals($walk, $runnerRoot, [StringComparison]::OrdinalIgnoreCase)) {
        if (Test-Path -LiteralPath $walk) { Assert-PlainDirectory $walk }
        $next = [IO.Path]::GetDirectoryName($walk)
        if ([string]::IsNullOrEmpty($next) -or $next -eq $walk) { Reject 'SESSION_ANCESTRY_INVALID' }
        $walk = $next
    }
    if (-not (Test-Path -LiteralPath $session)) { [IO.Directory]::CreateDirectory($session) | Out-Null }

    Set-ProbeStage 'PROFILE_PRECHECK'
    $family = 'Claude_pzs8sxrjxfjjc'
    $defaults = @(
        (Join-Path $env:LOCALAPPDATA ('Claude-Data\' + $family)),
        (Join-Path $env:LOCALAPPDATA ('Packages\' + $family + '\LocalCache\Roaming\Claude')),
        (Join-Path $env:APPDATA 'Claude')
    )
    foreach ($candidate in $defaults) { if (Test-Path -LiteralPath $candidate) { Reject 'DEFAULT_PROFILE_PRESENT_NO_PROBE' } }
    Set-ProbeStage 'PACKAGE_DISCOVERY'
    $pkg = Get-AppxPackage -Name Claude | Where-Object { $_.PackageFamilyName -ceq $family } | Sort-Object Version -Descending | Select-Object -First 1
    if ($null -eq $pkg) { Reject 'OFFICIAL_REGISTERED_PACKAGE_REQUIRED' }
    $packageName = [string]$pkg.PackageFullName
    $packageRoot = [IO.Path]::GetFullPath([string]$pkg.InstallLocation).TrimEnd([IO.Path]::DirectorySeparatorChar)
    Set-ProbeStage 'PACKAGE_MANIFEST'
    $manifest = Get-AppxPackageManifest -Package $packageName
    $app = @($manifest.Package.Applications.Application) | Where-Object { $_.Id -ceq 'Claude' } | Select-Object -First 1
    if ($null -eq $app) { Reject 'OFFICIAL_APPLICATION_ID_REQUIRED' }
    $exe = [IO.Path]::GetFullPath((Join-Path $packageRoot ([string]$app.Executable)))
    if (-not $exe.StartsWith($packageRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { Reject 'OFFICIAL_IMAGE_OUTSIDE_PACKAGE' }
    Set-ProbeStage 'PACKAGE_SIGNATURE'
    $signature = Get-OfficialSignature $exe
    if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate) { Reject 'OFFICIAL_SIGNATURE_REQUIRED' }
    $publisher = $signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    if ($publisher -cnotin @('Anthropic, PBC', 'Anthropic PBC')) { Reject 'OFFICIAL_PUBLISHER_REQUIRED' }

    Set-ProbeStage 'NATIVE_BRIDGE_COMPILE'
    Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
using System.Threading;
namespace HongaiRendererCi {
  public sealed class Fact {
    public uint Pid; public string Image; public string Package;
    public long Created; public bool Running;
  }
  [ComImport, Guid("2E941141-7F97-4756-BA1D-9DECDE894A3D"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  interface IActivation {
    [PreserveSig] int ActivateApplication([MarshalAs(UnmanagedType.LPWStr)] string id, [MarshalAs(UnmanagedType.LPWStr)] string args, uint options, out uint pid);
    [PreserveSig] int ActivateForFile(IntPtr id, IntPtr items, IntPtr verb, out uint pid);
    [PreserveSig] int ActivateForProtocol(IntPtr id, IntPtr items, out uint pid);
  }
  public static class Native {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true, EntryPoint="CreateDirectoryW")]
    static extern bool CreateDirectory(string path, IntPtr security);
    public static void CreateFreshSettingsDirectory(string path) {
      if (!CreateDirectory(path, IntPtr.Zero)) {
        int error=Marshal.GetLastWin32Error();
        throw new InvalidOperationException(error==183?"FRESH_DEVTOOLS_SETTINGS_DIRECTORY_EXISTS":"FRESH_DEVTOOLS_SETTINGS_CREATE_FAILED");
      }
    }
    public sealed class LifetimeState { public bool AliveKnown; public bool Alive; public bool ExitCodeKnown; public uint ExitCode; }
    public sealed class LifetimeWatch : IDisposable {
      IntPtr handle; public readonly uint Pid; public readonly long Created;
      internal LifetimeWatch(IntPtr h,uint pid,long created){handle=h;Pid=pid;Created=created;}
      public LifetimeState Sample(){
        LifetimeState state=new LifetimeState();if(handle==IntPtr.Zero)return state;
        uint wait=WaitForSingleObject(handle,0);
        if(wait==258){state.AliveKnown=true;state.Alive=true;}
        else if(wait==0){state.AliveKnown=true;state.Alive=false;uint code;if(GetExitCodeProcess(handle,out code)){state.ExitCodeKnown=true;state.ExitCode=code;}}
        return state;
      }
      public void Dispose(){if(handle!=IntPtr.Zero){CloseHandle(handle);handle=IntPtr.Zero;}}
    }
    static volatile int controlState;
    public static void BeginControl() {
      // .NET Framework Console.In.ReadLineAsync can synchronously block before
      // returning its Task. A dedicated background reader must own that wait.
      Thread reader=new Thread(delegate() {
        try {string line=Console.In.ReadLine();controlState=(line==null || line=="stop")?1:2;}
        catch {controlState=3;}
      });
      reader.IsBackground=true;reader.Start();
    }
    public static int ControlState() {return controlState;}
    [DllImport("ole32.dll")] static extern int CoInitializeEx(IntPtr p, uint mode);
    [DllImport("ole32.dll")] static extern void CoUninitialize();
    [DllImport("ole32.dll")] static extern int CoCreateInstance(ref Guid cls, IntPtr outer, uint context, ref Guid iid, [MarshalAs(UnmanagedType.Interface)] out IActivation obj);
    [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint milliseconds);
    [DllImport("kernel32.dll", EntryPoint="QueryFullProcessImageNameW", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern bool QueryFullProcessImageName(IntPtr h, uint flags, StringBuilder image, ref uint length);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern int GetPackageFullName(IntPtr h, ref uint length, StringBuilder name);
    [DllImport("kernel32.dll")] static extern bool GetProcessTimes(IntPtr h, out long created, out long exited, out long kernel, out long user);
    [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr h, uint code);
    [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("shell32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern IntPtr CommandLineToArgvW(string command,out int count);
    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr memory);
    public static LifetimeWatch BeginLifetime(uint pid){
      IntPtr h=OpenProcess(0x00101000,false,pid);if(h==IntPtr.Zero)throw new InvalidOperationException("LIFETIME_HANDLE_UNAVAILABLE");
      long created,exit,kernel,user;if(!GetProcessTimes(h,out created,out exit,out kernel,out user)){CloseHandle(h);throw new InvalidOperationException("LIFETIME_TIME_UNAVAILABLE");}
      return new LifetimeWatch(h,pid,created);
    }
    public static bool HasExactArgument(string command,string expected){
      int count;IntPtr block=CommandLineToArgvW(command,out count);
      if(block==IntPtr.Zero || count<1 || count>256)throw new InvalidOperationException("COMMAND_LINE_UNAVAILABLE");
      try{for(int i=0;i<count;i++){if(String.Equals(Marshal.PtrToStringUni(Marshal.ReadIntPtr(block,i*IntPtr.Size)),expected,StringComparison.Ordinal))return true;}return false;}
      finally{LocalFree(block);}
    }
    public static uint Activate(string id, string arguments) {
      int init=CoInitializeEx(IntPtr.Zero, 0);
      if (init<0 && init!=unchecked((int)0x80010106)) throw new InvalidOperationException("APPMODEL_COM_INITIALIZATION_FAILED");
      IActivation manager=null;
      try {
        Guid cls=new Guid("45BA127D-10A8-46EA-8AB7-56EA9078943C");
        Guid iid=new Guid("2E941141-7F97-4756-BA1D-9DECDE894A3D");
        int hr=CoCreateInstance(ref cls, IntPtr.Zero, 4, ref iid, out manager);
        if(hr<0 || manager==null) throw new InvalidOperationException("APPMODEL_MANAGER_UNAVAILABLE");
        uint pid; hr=manager.ActivateApplication(id, arguments, 2, out pid);
        if(hr<0 || pid==0) throw new InvalidOperationException("APPMODEL_ACTIVATION_FAILED");
        return pid;
      } finally { if(manager!=null) Marshal.FinalReleaseComObject(manager); if(init>=0) CoUninitialize(); }
    }
    static Fact ReadHandle(IntPtr h, uint pid) {
      Fact fact=new Fact(); fact.Pid=pid;
      if(WaitForSingleObject(h,0)!=258) throw new InvalidOperationException("PROCESS_NOT_RUNNING");
      uint length=32768; StringBuilder image=new StringBuilder((int)length);
      if(!QueryFullProcessImageName(h,0,image,ref length)) throw new InvalidOperationException("PROCESS_IMAGE_UNAVAILABLE");
      fact.Image=image.ToString();
      length=0; int rc=GetPackageFullName(h,ref length,null);
      if(rc!=122 || length<2 || length>32768) throw new InvalidOperationException("PROCESS_PACKAGE_UNAVAILABLE");
      StringBuilder package=new StringBuilder((int)length);
      if(GetPackageFullName(h,ref length,package)!=0) throw new InvalidOperationException("PROCESS_PACKAGE_UNAVAILABLE");
      fact.Package=package.ToString(); long exit,kernel,user;
      if(!GetProcessTimes(h,out fact.Created,out exit,out kernel,out user)) throw new InvalidOperationException("PROCESS_TIME_UNAVAILABLE");
      fact.Running=WaitForSingleObject(h,0)==258; return fact;
    }
    public static Fact Read(uint pid) {
      IntPtr h=OpenProcess(0x00101000,false,pid);
      if(h==IntPtr.Zero) throw new InvalidOperationException("PROCESS_HANDLE_UNAVAILABLE");
      try{return ReadHandle(h,pid);}finally{CloseHandle(h);}
    }
    public static bool TerminateOwned(uint pid,long created,string package,string prefix) {
      IntPtr h=OpenProcess(0x00101001,false,pid);
      if(h==IntPtr.Zero) return false;
      try { Fact f=ReadHandle(h,pid); if(f.Created!=created || f.Package!=package || !f.Image.StartsWith(prefix,StringComparison.OrdinalIgnoreCase)) return false; return TerminateProcess(h,0); }
      catch {return false;} finally{CloseHandle(h);}
    }
  }
}
'@ | Out-Null

    # Reject an existing interactive/unknown client. A separately verified,
    # manifest-declared running SCM service may remain, always outside ownership.
    Set-ProbeStage 'EXISTING_PROCESS_CHECK'
    $matchingExisting = @()
    foreach ($p in @(Get-CimInstance Win32_Process)) {
        try {
            $fact = [HongaiRendererCi.Native]::Read([uint32]$p.ProcessId)
            if ($fact.Package -ceq $packageName) { $matchingExisting += $fact }
        } catch { }
    }
    $existingProcessSummary = Get-ExistingProcessSummary $matchingExisting $manifest $exe
    try { $allowedExistingServicesCount = Get-AllowedExistingServicesCount $existingProcessSummary }
    catch { Save-ExistingProcessSummary $existingProcessSummary;throw }
    $existingProcessSummary.allowedExistingServicesCount = $allowedExistingServicesCount
    foreach ($serviceFact in $matchingExisting) { $excludedExistingServices[[uint32]$serviceFact.Pid] = $serviceFact.Created }
    Save-ExistingProcessSummary $existingProcessSummary
    Set-ProbeStage 'CONTROL_SETUP'
    [HongaiRendererCi.Native]::BeginControl()
    $controlStarted = $true
    Assert-NotStopped
    foreach ($candidate in $defaults) { if (Test-Path -LiteralPath $candidate) { Reject 'DEFAULT_PROFILE_PRESENT_NO_PROBE' } }
    if ($StartupBaseline) {
        $port=$null
        $arguments=''
        $startupExperiment=@{schema='hongai.windows-normal-startup-baseline-plan.v1';startupBaselineOnly=$true;debugArgumentsRequested=$false;portAllocated=$false;profileMode=$profileMode;profileIsolationVerified=$false;freshCiProfileVerified=$true;disposableCiOnly=$true;beforeProfileEmptyVerified=$true;knownDefaultProfileCandidatesCount=$defaults.Count;allowedExistingServicesCount=$allowedExistingServicesCount;existingServicesTouched=$false}
    } else {
        Set-ProbeStage 'PORT_PREFLIGHT'
        $port=Get-FreshProbePort
        if (@(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue).Count -ne 0) { Reject 'DEBUG_PORT_ALREADY_LISTENING_BEFORE_ACTIVATION' }
        $startupExperiment=@{schema='hongai.windows-fresh-ci-renderer-experiment.v1';profileMode=$profileMode;profileIsolationVerified=$false;freshCiProfileVerified=$true;disposableCiOnly=$true;beforeProfileEmptyVerified=$true;knownDefaultProfileCandidatesCount=$defaults.Count;portUnusedBeforeActivation=$true;debugPort=$port;allowedExistingServicesCount=$allowedExistingServicesCount;existingServicesTouched=$false}
        # Existing debug-port mode retains its single documented switch.
        $arguments = '--remote-debugging-port=' + $port
    }
    foreach ($candidate in $defaults) { if (Test-Path -LiteralPath $candidate) { Reject 'DEFAULT_PROFILE_PRESENT_NO_PROBE' } }
    if ($FreshCiDevToolsSetting) {
        Set-ProbeStage 'PROFILE_CREATE'
        Write-FreshCiDevToolsSetting
        $startupExperiment.startupBaselineOnly=$false
        $startupExperiment.normalStartupWithFreshDevToolsSetting=$true
        $startupExperiment.freshDevToolsSettingWritten=$freshDevToolsSettingWritten
        $startupExperiment.settingPathMode='DOCUMENTED_APPDATA_CLAUDE'
    }
    Save-StartupExperiment $startupExperiment
    Set-ProbeStage 'APPMODEL_ACTIVATION'
    $rootPid = [HongaiRendererCi.Native]::Activate(($family + '!' + [string]$app.Id), $arguments)
    $rootLifetimeClock=[Diagnostics.Stopwatch]::StartNew()
    $rootLifetimeHandleAttempted=$true
    try { $rootLifetimeWatch=[HongaiRendererCi.Native]::BeginLifetime($rootPid) } catch { }
    Set-ProbeStage 'ACTIVATED_PROCESS_VERIFY'
    try { $rootFact = Get-VerifiedFact $rootPid }
    catch {
        if ($StartupBaseline -and $null -ne $rootLifetimeWatch) {
            $earlyState=$rootLifetimeWatch.Sample()
            if ($earlyState.AliveKnown -and -not $earlyState.Alive) { Reject 'OFFICIAL_BASELINE_PROCESS_EXITED' }
        }
        throw
    }
    if (Test-ExcludedExistingService $rootFact) { Reject 'ACTIVATION_RETURNED_EXISTING_SERVICE' }
    if ($rootFact.Created -lt $started.ToFileTimeUtc()) { Reject 'ACTIVATION_RETURNED_EXISTING_PROCESS' }
    if ($null -ne $rootLifetimeWatch -and $rootLifetimeWatch.Created -ne $rootFact.Created) { Reject 'LIFETIME_HANDLE_IDENTITY_MISMATCH' }
    $rootLifetimeIdentityVerified=$true
    $owned[$rootPid] = $rootFact
    $ownedLiveness[$rootPid]=@{known=$true;alive=$true}
    if ($StartupBaseline) {
        Set-ProbeStage 'BASELINE_OBSERVE'
        while ($rootLifetimeClock.Elapsed.TotalSeconds -lt 30) {
            Assert-NotStopped
            Assert-StartupBaselineProcess $rootLifetimeWatch $rootPid $rootFact.Created
            Update-OwnedProcesses
            Record-DueLifetimeSamples
            Start-Sleep -Milliseconds 200
        }
        Assert-NotStopped
        Assert-StartupBaselineProcess $rootLifetimeWatch $rootPid $rootFact.Created
        Record-DueLifetimeSamples
        $startupObservedSeconds=30
        $ready=$true
        Set-ProbeStage 'READY'
        $baselineReady=@{type='ready';startupBaselineOnly=$true;signatureVerified=$true;pid=$rootPid;startupObservedSeconds=30;stableOfficialProcessObserved=$true;loopbackListenerVerified=$false;allowedExistingServicesCount=$allowedExistingServicesCount}
        if ($FreshCiDevToolsSetting) {
            $baselineReady.startupBaselineOnly=$false
            $baselineReady.normalStartupWithFreshDevToolsSetting=$true
            $baselineReady.freshDevToolsSettingWritten=$freshDevToolsSettingWritten
            $baselineReady.settingPathMode='DOCUMENTED_APPDATA_CLAUDE'
            $baselineReady.processCreatedFileTime=$rootFact.Created
        }
        Write-Probe $baselineReady
    } else {
      $startupDeadline = [Math]::Min(45, $TimeoutSeconds - 2)
      while ($clock.Elapsed.TotalSeconds -lt $startupDeadline) {
        Set-ProbeStage 'DEBUG_PORT_WAIT'
        Assert-NotStopped
        Update-OwnedProcesses
        Record-DueLifetimeSamples
        Set-ProbeStage 'DEBUG_LISTENER_VERIFY'
        $listeners = @(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue)
        $listenerPid=Get-VerifiedProbeListenerOwner $listeners $port
        if ($listenerPid -ne 0) {
            $ready = $true
            Set-ProbeStage 'READY'
            Write-Probe @{ type='ready'; port=$port; pid=$listenerPid; signatureVerified=$true; profileIsolationVerified=$false;freshCiProfileVerified=$true;profileMode=$profileMode;disposableCiOnly=$true;loopbackListenerVerified=$true;allowedExistingServicesCount=$allowedExistingServicesCount }
            break
        }
        Start-Sleep -Milliseconds 200
      }
      if (-not $ready) { Reject 'OFFICIAL_DEBUG_FLAGS_OR_PROFILE_NOT_AVAILABLE' }
    }
    Set-ProbeStage 'CONTROL_WAIT'
    while ($true) {
        if ($clock.Elapsed.TotalSeconds -ge $TimeoutSeconds) { Reject 'WINDOWS_RENDERER_PROBE_TIMEOUT' }
        if ((Get-ProbeControlState) -eq 1) { break }
        Update-OwnedProcesses
        Record-DueLifetimeSamples
        Start-Sleep -Milliseconds 200
    }
} catch {
    $failureCode = Get-ProbeFailureCode $_
    $errorEvent=@{type='error';stage=$probeStage;code=$failureCode}
    if ($StartupBaseline) {
        $errorEvent.startupBaselineOnly=$true
        if ($FreshCiDevToolsSetting) { $errorEvent.startupBaselineOnly=$false;$errorEvent.normalStartupWithFreshDevToolsSetting=$true;$errorEvent.freshDevToolsSettingWritten=$freshDevToolsSettingWritten }
        $errorEvent.startupMethod='PUBLIC_WINDOWS_APPMODEL'
        if ($null -ne $rootLifetimeWatch) {
            $state=$rootLifetimeWatch.Sample()
            $exitCode=$null
            if ($state.ExitCodeKnown) { $exitCode=[long]$state.ExitCode }
            $errorEvent.processExit=@{observed=$state.ExitCodeKnown;terminationObserved=($state.AliveKnown -and -not $state.Alive);exitCode=$exitCode;signalNumber=$null;signalName=$null;exitStatusSource='HELD_WINDOWS_PROCESS_HANDLE'}
        }
    }
    if ($null -ne $existingProcessSummary) { $errorEvent.existingProcessSummary=$existingProcessSummary }
    if ($null -ne $startupExperiment) { $errorEvent.startupExperiment=$startupExperiment }
    Write-Probe $errorEvent
} finally {
    Set-ProbeStage 'CLEANUP'
    try { Update-OwnedProcesses;Record-DueLifetimeSamples } catch { }
    $beforeCleanup=Get-LifetimeSnapshot $true
    $terminated = 0
    $cleanupVerified = $true
    if ($rootPid -ne 0) {
        try { Update-OwnedProcesses } catch { }
        if (-not $owned.ContainsKey($rootPid)) { $cleanupVerified=$false }
        foreach ($fact in @($owned.Values | Sort-Object Pid -Descending)) {
            if (Test-ExcludedExistingService $fact) { continue }
            if ([HongaiRendererCi.Native]::TerminateOwned($fact.Pid,$fact.Created,$packageName,($packageRoot+[IO.Path]::DirectorySeparatorChar))) { $terminated++ }
        }
        Start-Sleep -Milliseconds 150
        foreach ($fact in @($owned.Values)) {
            if (Test-ExcludedExistingService $fact) { continue }
            if ($fact.Pid -eq $rootPid -and $null -ne $rootLifetimeWatch -and $fact.Created -eq $rootLifetimeWatch.Created) {
                $state=$rootLifetimeWatch.Sample()
                if (-not $state.AliveKnown -or $state.Alive) { $cleanupVerified=$false }
                continue
            }
            try { $current=[HongaiRendererCi.Native]::Read($fact.Pid);if ($current.Created -eq $fact.Created -and $current.Running) { $cleanupVerified=$false } } catch {
                if ($null -ne (Get-Process -Id $fact.Pid -ErrorAction SilentlyContinue)) { $cleanupVerified=$false }
            }
        }
    }
    try { Update-OwnedProcesses } catch { }
    $afterCleanup=Get-LifetimeSnapshot $false
    Save-OfficialProcessLifetime $beforeCleanup $afterCleanup $terminated
    if ($null -ne $rootLifetimeWatch) { $rootLifetimeWatch.Dispose() }
    $finishedEvent=@{type='finished';terminated=$terminated;cleanupVerified=$cleanupVerified;allowedExistingServicesCount=$allowedExistingServicesCount}
    if ($StartupBaseline) { $finishedEvent.startupBaselineOnly=$true;$finishedEvent.startupObservedSeconds=$startupObservedSeconds }
    if ($FreshCiDevToolsSetting) { $finishedEvent.startupBaselineOnly=$false;$finishedEvent.normalStartupWithFreshDevToolsSetting=$true;$finishedEvent.freshDevToolsSettingWritten=$freshDevToolsSettingWritten }
    Write-Probe $finishedEvent
}
if ($null -ne $failureCode) { exit 3 }
