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
[Console]::Out.WriteLine('{"schema":"hongai.windows-uia-compile-fixture.v1","status":"PASS","pureStructureCases":8,"ownedTempSettingsCases":3,"officialClientLaunched":false,"desktopInspected":false,"realProfileWritten":false}')
