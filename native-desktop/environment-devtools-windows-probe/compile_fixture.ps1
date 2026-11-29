# Pure local source/parser/compile fixture. Does not activate any app, inspect a
# real process, access UIAutomation desktop elements, or create profile files.
[CmdletBinding()]
param([string]$LauncherSource=(Join-Path (Split-Path $PSScriptRoot -Parent) 'native-renderer-attachment\windows_ci_probe.ps1'))
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$uia=Join-Path $PSScriptRoot 'uia_stage1.ps1'
$launcher=$LauncherSource
foreach($source in @($uia,$launcher)){
 $tokens=$null;$parseErrors=$null
 [Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$parseErrors)|Out-Null
 if($parseErrors.Count -ne 0){throw 'POWERSHELL_PARSE_FIXTURE_FAILED'}
}
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes,WindowsBase
$refs=@([System.Windows.Automation.AutomationElement].Assembly.Location,[System.Windows.Automation.ControlType].Assembly.Location,[System.Windows.DependencyObject].Assembly.Location,[System.Diagnostics.Process].Assembly.Location)
$raw=[IO.File]::ReadAllText($uia).Replace("`r`n","`n")
$marker="-TypeDefinition @'`n"
$first=$raw.IndexOf($marker)
if($first -lt 0){throw 'COMPILE_FIXTURE_SOURCE_MARKER_MISSING'}
$begin=$first+$marker.Length
$end=$raw.IndexOf("`n'@",$begin)
if($end -lt $begin){throw 'COMPILE_FIXTURE_SOURCE_END_MISSING'}
Add-Type -ReferencedAssemblies $refs -TypeDefinition $raw.Substring($begin,$end-$begin) | Out-Null
$baseSource=[IO.File]::ReadAllText($launcher).Replace("`r`n","`n")
$baseFirst=$baseSource.IndexOf($marker);$baseBegin=$baseFirst+$marker.Length;$baseEnd=$baseSource.IndexOf("`n'@",$baseBegin)
if($baseFirst -lt 0 -or $baseEnd -lt $baseBegin){throw 'BASELINE_COMPILE_SOURCE_MARKER_MISSING'}
Add-Type -TypeDefinition $baseSource.Substring($baseBegin,$baseEnd-$baseBegin) | Out-Null
$cases=@(
 @{groups=(,@('Console','Elements','Sources'));customize=1;expected=$true},
 @{groups=(,@('Console','Elements','Sources'));customize=0;expected=$false},
 @{groups=(,@('Console','Elements','Sources'));customize=2;expected=$false},
 @{groups=(,@('Console','Elements','Elements'));customize=1;expected=$false},
 @{groups=(,@('Console','Console','Elements','Sources'));customize=1;expected=$false},
 @{groups=(,@('Elements','Sources','Network'));customize=1;expected=$false},
 @{groups=@(@('Console','Elements'),@('Sources','Network'));customize=1;expected=$false},
 @{groups=@(@('Console','Elements','Sources'),@('Console','Elements','Network'));customize=1;expected=$false}
)
foreach($case in $cases){
 $groups=New-Object 'System.Collections.Generic.List[string[]]'
 foreach($group in $case.groups){$groups.Add([string[]]$group)}
 if([HongaiWindowsUia.Probe]::PanelsMatch($groups.ToArray(),$case.customize) -ne $case.expected){throw 'PURE_UIA_STRUCTURE_POLICY_FIXTURE_FAILED'}
}
function New-OwnerFixture([uint32]$Id,[long]$Created,[string]$Package='SYNTHETIC_PACKAGE',[string]$Image='E:\SYNTHETIC\Claude.exe',[bool]$Running=$true){
 $value=New-Object HongaiWindowsUia.Identity
 $value.Pid=$Id;$value.Created=$Created;$value.Package=$Package;$value.Image=$Image;$value.Running=$Running
 return $value
}
$root=New-OwnerFixture 100 100
$direct=New-OwnerFixture 101 101
$middle=New-OwnerFixture 102 102
$ownerCases=@(
 @{root=$root;reported=101;chain=(,$direct);parents=@(100);expected='VERIFIED_DESCENDANT'},
 @{root=$root;reported=102;chain=@($middle,$direct);parents=@(101,100);expected='VERIFIED_DESCENDANT'},
 @{root=(New-OwnerFixture 100 100 'SYNTHETIC_PACKAGE' 'E:\SYNTHETIC\Claude.exe' $false);reported=101;chain=(,$direct);parents=@(100);expected='ROOT_IDENTITY_UNKNOWN'},
 @{root=$root;reported=0;chain=(,$direct);parents=@(100);expected='ZERO_PID'},
 @{root=$root;reported=101;chain=(,(New-OwnerFixture 101 101 'OTHER_PACKAGE'));parents=@(100);expected='OTHER_PACKAGE'},
 @{root=$root;reported=101;chain=(,(New-OwnerFixture 101 101 'SYNTHETIC_PACKAGE' 'E:\SYNTHETIC\other.exe'));parents=@(100);expected='OTHER_IMAGE'},
 @{root=$root;reported=101;chain=(,$direct);parents=@(200);expected='UNRELATED_PARENT'},
 @{root=$root;reported=101;chain=(,(New-OwnerFixture 101 99));parents=@(100);expected='PARENT_CREATED_AFTER_CHILD'},
 @{root=$root;reported=101;chain=@($direct,$direct);parents=@(101,100);expected='UNRELATED_PARENT'},
 @{root=$root;reported=101;chain=(,$null);parents=@(100);expected='IDENTITY_UNKNOWN'},
 @{root=$root;reported=101;chain=(,(New-OwnerFixture 101 101 'SYNTHETIC_PACKAGE' 'E:\SYNTHETIC\Claude.exe' $false));parents=@(100);expected='IDENTITY_UNKNOWN'},
 @{root=$root;reported=200;chain=(,$direct);parents=@(100);expected='UNRELATED_PARENT'}
)
$ownerPolicyCases=0
foreach($case in $ownerCases){
 if([HongaiWindowsUia.Probe]::OwnerChainClass($case.root,$case.reported,[HongaiWindowsUia.Identity[]]$case.chain,[uint32[]]$case.parents) -cne $case.expected){throw 'PURE_OWNER_CHAIN_POLICY_FIXTURE_FAILED'}
 $ownerPolicyCases++
}
if([HongaiWindowsUia.Probe]::SameIdentity($direct,(New-OwnerFixture 101 102))){throw 'PID_REUSE_IDENTITY_ACCEPTED'};$ownerPolicyCases++
if(-not [HongaiWindowsUia.Probe]::SameIdentity($direct,(New-OwnerFixture 101 101 'SYNTHETIC_PACKAGE' 'e:\synthetic\claude.exe'))){throw 'EXACT_WINDOWS_IMAGE_CASE_FIXTURE_FAILED'};$ownerPolicyCases++
foreach($depth in @(8,9)){
 $chain=New-Object 'System.Collections.Generic.List[HongaiWindowsUia.Identity]'
 $parents=New-Object 'System.Collections.Generic.List[uint32]'
 for($index=$depth;$index -gt 0;$index--){$chain.Add((New-OwnerFixture (100+$index) (100+$index)));$parents.Add([uint32](99+$index))}
 $expected=if($depth -eq 8){'VERIFIED_DESCENDANT'}else{'PARENT_CHAIN_UNKNOWN'}
 if([HongaiWindowsUia.Probe]::OwnerChainClass($root,[uint32](100+$depth),$chain.ToArray(),$parents.ToArray()) -cne $expected){throw 'OWNER_CHAIN_DEPTH_BOUND_FIXTURE_FAILED'};$ownerPolicyCases++
}
# Actual kernel snapshot/held-handle test: only our own short-lived PS child.
$child=New-Object Diagnostics.Process
$ownChildCases=0
try{
 $child.StartInfo.FileName=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $child.StartInfo.Arguments='-NoProfile -NonInteractive -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('[Threading.Thread]::Sleep(1800);exit 0'))
 $child.StartInfo.UseShellExecute=$false;$child.StartInfo.CreateNoWindow=$true
 $child.StartInfo.RedirectStandardOutput=$true;$child.StartInfo.RedirectStandardError=$true
 $null=$child.Start()
 $parent=[Diagnostics.Process]::GetCurrentProcess()
 $childCreated=$child.StartTime.ToUniversalTime().ToFileTimeUtc();$parentCreated=$parent.StartTime.ToUniversalTime().ToFileTimeUtc()
 if(-not [HongaiWindowsUia.Probe]::OwnChildParentFixture([uint32]$child.Id,$childCreated,[uint32]$parent.Id,$parentCreated)){throw 'OWN_CHILD_KERNEL_PARENT_FIXTURE_FAILED'};$ownChildCases++
 if([HongaiWindowsUia.Probe]::OwnChildParentFixture([uint32]$child.Id,($childCreated+1),[uint32]$parent.Id,$parentCreated)){throw 'OWN_CHILD_CHANGED_TIME_ACCEPTED'};$ownChildCases++
 if([HongaiWindowsUia.Probe]::OwnChildParentFixture([uint32]$child.Id,$childCreated,[uint32]$parent.Id,($parentCreated+1))){throw 'OWN_PARENT_CHANGED_TIME_ACCEPTED'};$ownChildCases++
 if(-not $child.WaitForExit(8000)){throw 'OWN_CHILD_DID_NOT_EXIT'}
 if([HongaiWindowsUia.Probe]::OwnChildParentFixture([uint32]$child.Id,$childCreated,[uint32]$parent.Id,$parentCreated)){throw 'OWN_EXITED_CHILD_ACCEPTED'};$ownChildCases++
}finally{if($child.Id -and -not $child.HasExited){$child.Kill();$child.WaitForExit(3000)|Out-Null};$child.Dispose()}
# Test actual fresh-file writer functions, exclusively under this task's TEMP.
# No real APPDATA/Claude directory is inspected or changed.
$tokens=$null;$parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($launcher,[ref]$tokens,[ref]$parseErrors)
$wanted=@('Reject','Assert-PlainDirectory','Write-FreshCiDevToolsSetting')
foreach($definition in $ast.FindAll({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $wanted -ccontains $node.Name},$false)){
 Invoke-Expression $definition.Extent.Text
}
function Write-Probe([hashtable]$Value){$script:lastSettingEvent=$Value}
$originalAppData=$env:APPDATA
$fixtureRoot=Join-Path $env:TEMP ('owned-settings-fixture-'+[Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($fixtureRoot)|Out-Null
$settingsCases=0
try{
 $env:APPDATA=$fixtureRoot;$FreshCiDevToolsSetting=$true;$StartupBaseline=$false
 $rejected=$false;try{Write-FreshCiDevToolsSetting}catch{$rejected=$true}
 if(-not $rejected -or [IO.Directory]::Exists((Join-Path $fixtureRoot 'Claude'))){throw 'SETTING_OPT_IN_GUARD_FIXTURE_FAILED'};$settingsCases++
 $StartupBaseline=$true;Write-FreshCiDevToolsSetting
 $settingsPath=Join-Path $fixtureRoot 'Claude\developer_settings.json'
 if([IO.File]::ReadAllText($settingsPath) -cne ('{"allowDevTools":true}'+"`n") -or $lastSettingEvent.createdNew -ne $true){throw 'SETTING_CREATE_NEW_FIXTURE_FAILED'};$settingsCases++
 [IO.File]::WriteAllText($settingsPath,'owned fixture preservation sentinel')
 $rejected=$false;try{Write-FreshCiDevToolsSetting}catch{$rejected=$true}
 if(-not $rejected -or [IO.File]::ReadAllText($settingsPath) -cne 'owned fixture preservation sentinel'){throw 'SETTING_EXISTING_PROFILE_PRESERVATION_FIXTURE_FAILED'};$settingsCases++
}finally{
 $env:APPDATA=$originalAppData
 # Own bounded fixture only, exact known files then non-recursive empty dirs.
 $settingsPath=Join-Path $fixtureRoot 'Claude\developer_settings.json'
 if([IO.File]::Exists($settingsPath)){[IO.File]::Delete($settingsPath)}
 $created=Join-Path $fixtureRoot 'Claude';if([IO.Directory]::Exists($created)){[IO.Directory]::Delete($created,$false)}
 [IO.Directory]::Delete($fixtureRoot,$false)
}
[Console]::Out.WriteLine(('{"schema":"hongai.windows-uia-compile-fixture.v1","status":"PASS","pureStructureCases":8,"ownerPolicyCases":'+$ownerPolicyCases+',"ownChildKernelCases":'+$ownChildCases+',"ownedTempSettingsCases":3,"officialClientLaunched":false,"desktopInspected":false,"realProfileWritten":false}'))
