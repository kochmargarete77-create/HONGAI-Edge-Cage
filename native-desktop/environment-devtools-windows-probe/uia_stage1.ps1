[CmdletBinding()]
param([Parameter(Mandatory=$true)][uint32]$OfficialPid,[Parameter(Mandatory=$true)][long]$ExpectedCreated)
# CI-only, owned-window structure observation. No renderer evaluation or typing.
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=New-Object Text.UTF8Encoding($false)
$result=@{schema='hongai.windows-devtools-uia-structure.v1';source='OFFICIAL_OWNED_WINDOW_UIA';status='NOT_OBSERVED';code='NOT_STARTED';signatureVerified=$false;processIdentityVerified=$false;interactiveDesktopVerified=$false;initialWindowVerified=$false;keyboardEventsSent=$false;newOwnedWindowObserved=$false;devToolsStructureVerified=$false;consoleTabIdentified=$false;newOwnedWindowCount=0;scannedControlCount=0;metadataReadbackAccepted=$false;targetContextVerified=$false;rendererEvaluationAttempted=$false;nativeHardwareReadsCovered=$false;fullEnvironmentAccepted=$false;clipboardReadOrWritten=$false;pageBodyOrNetworkRead=$false}
try {
 if($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows'){throw 'FRESH_GITHUB_HOSTED_WINDOWS_REQUIRED'}
 $env:PSModulePath=(Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\Modules')+';'+(Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules')
 Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1') -Force | Out-Null
 Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes,WindowsBase
 $uiReferences=@([System.Windows.Automation.AutomationElement].Assembly.Location,[System.Windows.Automation.ControlType].Assembly.Location,[System.Windows.DependencyObject].Assembly.Location,[System.Diagnostics.Process].Assembly.Location)
 Add-Type -ReferencedAssemblies $uiReferences -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Automation;
namespace HongaiWindowsUia {
 public sealed class Identity { public uint Pid; public long Created; public string Image; public string Package; }
 public sealed class Structure { public int Count; public int Matches; public bool Console; }
 public static class Probe {
  const uint QUERY=0x1000, WAIT=0x100000;
  public static IntPtr Held=IntPtr.Zero;
  [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint access,bool inherit,uint pid);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
  [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr handle,uint ms);
  [DllImport("kernel32.dll")] static extern bool GetProcessTimes(IntPtr handle,out long created,out long exited,out long kernel,out long user);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern bool QueryFullProcessImageName(IntPtr handle,uint flags,StringBuilder image,ref int len);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern int GetPackageFullName(IntPtr handle,ref uint length,StringBuilder name);
  [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
  [DllImport("kernel32.dll")] static extern uint WTSGetActiveConsoleSessionId();
  [DllImport("user32.dll")] static extern IntPtr GetThreadDesktop(uint thread);
  [DllImport("user32.dll",SetLastError=true)] static extern IntPtr OpenInputDesktop(uint flags,bool inherit,uint access);
  [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr desktop);
  [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern bool GetUserObjectInformation(IntPtr handle,int index,StringBuilder info,uint size,out uint needed);
  delegate bool EnumProc(IntPtr window,IntPtr data);
  [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc callback,IntPtr data);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window,out uint pid);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
  [DllImport("user32.dll")] static extern IntPtr GetWindow(IntPtr window,uint command);
  [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr window);
  [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] static extern uint SendInput(uint count,INPUT[] input,int size);
  [StructLayout(LayoutKind.Sequential)] struct INPUT { public uint type; public UNION value; }
  [StructLayout(LayoutKind.Explicit)] struct UNION { [FieldOffset(0)] public KEY key; [FieldOffset(0)] public MOUSE mouse; }
  [StructLayout(LayoutKind.Sequential)] struct KEY { public ushort vk,scan; public uint flags,time; public UIntPtr extra; }
  [StructLayout(LayoutKind.Sequential)] struct MOUSE { public int x,y; public uint data,flags,time; public UIntPtr extra; }
  static Identity Read(IntPtr h,uint pid) {
   if(h==IntPtr.Zero || WaitForSingleObject(h,0)!=258)throw new Exception("OFFICIAL_PROCESS_NOT_RUNNING");
   long c,e,k,u; if(!GetProcessTimes(h,out c,out e,out k,out u))throw new Exception("OFFICIAL_PROCESS_TIME_UNAVAILABLE");
   int n=32768; var image=new StringBuilder(n); if(!QueryFullProcessImageName(h,0,image,ref n))throw new Exception("OFFICIAL_PROCESS_IMAGE_UNAVAILABLE");
   uint m=1024;var package=new StringBuilder((int)m);if(GetPackageFullName(h,ref m,package)!=0)throw new Exception("OFFICIAL_PROCESS_PACKAGE_UNAVAILABLE");
   return new Identity{Pid=pid,Created=c,Image=image.ToString(),Package=package.ToString()};
  }
  public static Identity Hold(uint pid) { Held=OpenProcess(QUERY|WAIT,false,pid);return Read(Held,pid); }
  public static void Verify(Identity expected) {
   var actual=Read(Held,expected.Pid);
   if(actual.Created!=expected.Created || actual.Package!=expected.Package || !String.Equals(actual.Image,expected.Image,StringComparison.OrdinalIgnoreCase))throw new Exception("OFFICIAL_PROCESS_IDENTITY_CHANGED");
  }
  public static void Release(){if(Held!=IntPtr.Zero){CloseHandle(Held);Held=IntPtr.Zero;}}
  static bool DefaultDesktop(IntPtr desktop){uint needed;var text=new StringBuilder(256);return desktop!=IntPtr.Zero && GetUserObjectInformation(desktop,2,text,512,out needed)&&String.Equals(text.ToString(),"Default",StringComparison.OrdinalIgnoreCase);}
  public static bool InteractiveDesktop(uint pid) {
   var ours=Process.GetCurrentProcess();var official=Process.GetProcessById((int)pid);
   if(ours.SessionId==0 || ours.SessionId!=official.SessionId || (uint)ours.SessionId!=WTSGetActiveConsoleSessionId())return false;
   var input=OpenInputDesktop(0,false,0x41);try{return DefaultDesktop(input)&&DefaultDesktop(GetThreadDesktop(GetCurrentThreadId()));}finally{if(input!=IntPtr.Zero)CloseDesktop(input);}
  }
  public static long[] Windows(uint pid) {
   var found=new List<long>();EnumWindows(delegate(IntPtr window,IntPtr unused){uint owner;GetWindowThreadProcessId(window,out owner);if(owner==pid && IsWindowVisible(window)&&GetWindow(window,4)==IntPtr.Zero)found.Add(window.ToInt64());return found.Count<=16;},IntPtr.Zero);
   if(found.Count>16)throw new Exception("OWNED_WINDOW_LIMIT");return found.ToArray();
  }
  public static void Shortcut(Identity identity,long handle){
   Verify(identity);var h=new IntPtr(handle);uint owner;GetWindowThreadProcessId(h,out owner);if(owner!=identity.Pid)throw new Exception("INITIAL_WINDOW_OWNER_CHANGED");
   var element=AutomationElement.FromHandle(h);if(element.Current.ProcessId!=(int)identity.Pid)throw new Exception("INITIAL_UIA_OWNER_CHANGED");
   if(!SetForegroundWindow(h))throw new Exception("OWNED_WINDOW_FOCUS_DENIED");Thread.Sleep(100);
   Verify(identity);if(GetForegroundWindow()!=h || AutomationElement.FocusedElement.Current.ProcessId!=(int)identity.Pid)throw new Exception("OWNED_WINDOW_NOT_FOCUSED");
   var keys=new ushort[]{0x11,0x12,0x49,0x49,0x12,0x11};var records=new INPUT[6];
   for(int i=0;i<6;i++){records[i].type=1;records[i].value.key.vk=keys[i];records[i].value.key.flags=i>=3?2u:0u;}
   if(SendInput(6,records,Marshal.SizeOf(typeof(INPUT)))!=6){
    var release=new INPUT[3];for(int i=0;i<3;i++){release[i].type=1;release[i].value.key.vk=keys[3+i];release[i].value.key.flags=2;}
    SendInput(3,release,Marshal.SizeOf(typeof(INPUT)));throw new Exception("SHORTCUT_INPUT_INCOMPLETE");
   }
  }
  sealed class Node {public AutomationElement Element;public int Depth;public int Group;}
  public static bool PanelsMatch(string[][] groups,int customize){
   if(customize!=1)return false;int matches=0;
   foreach(var labels in groups){int console=0;var companions=new HashSet<string>();foreach(var label in labels){if(label=="Console")console++;else if(label=="Elements"||label=="Sources"||label=="Network"||label=="Performance"||label=="Memory"||label=="Application"||label=="Security")companions.Add(label);}
    if(console==1&&companions.Count>=2)matches++;
   }return matches==1;
  }
  public static Structure Inspect(Identity identity,long handle){
   Verify(identity);uint owner;GetWindowThreadProcessId(new IntPtr(handle),out owner);if(owner!=identity.Pid)throw new Exception("CANDIDATE_WINDOW_OWNER_CHANGED");
   var root=AutomationElement.FromHandle(new IntPtr(handle));if(root.Current.ProcessId!=(int)identity.Pid)throw new Exception("CANDIDATE_UIA_OWNER_CHANGED");
   var watch=Stopwatch.StartNew();var queue=new Queue<Node>();queue.Enqueue(new Node{Element=root,Depth=0,Group=0});var groups=new Dictionary<int,List<string>>();int groupNumber=0,count=0,customize=0;
   while(queue.Count>0){if(watch.Elapsed.TotalSeconds>6 || ++count>512)throw new Exception("UIA_STRUCTURE_LIMIT");var row=queue.Dequeue();
    var current=row.Element.Current;if(current.ProcessId!=(int)identity.Pid)throw new Exception("UIA_DESCENDANT_OWNER_CHANGED");
    int group=row.Group;if(current.ControlType==ControlType.Tab){group=++groupNumber;groups[group]=new List<string>();}
    if(current.ControlType==ControlType.TabItem && group!=0){string label=current.Name;if(label=="Console"||label=="Elements"||label=="Sources"||label=="Network"||label=="Performance"||label=="Memory"||label=="Application"||label=="Security")groups[group].Add(label);}
    if(current.ControlType==ControlType.Button){string label=current.Name;if(label=="Customize and control DevTools")customize++;}
    if(row.Depth>=12)continue;var child=TreeWalker.ControlViewWalker.GetFirstChild(row.Element);int children=0;
    while(child!=null){if(++children>64 || queue.Count+count>=512 || watch.Elapsed.TotalSeconds>6)throw new Exception("UIA_STRUCTURE_LIMIT");queue.Enqueue(new Node{Element=child,Depth=row.Depth+1,Group=group});child=TreeWalker.ControlViewWalker.GetNextSibling(child);}
   }
   var labelGroups=new List<string[]>();foreach(var labels in groups.Values)labelGroups.Add(labels.ToArray());bool match=PanelsMatch(labelGroups.ToArray(),customize);
   Verify(identity);return new Structure{Count=count,Matches=match?1:0,Console=match};
  }
 }
}
'@ | Out-Null
 $pkg=Get-AppxPackage -Name Claude | Where-Object {$_.PackageFamilyName -ceq 'Claude_pzs8sxrjxfjjc'} | Sort-Object Version -Descending | Select-Object -First 1
 if($null -eq $pkg){throw 'OFFICIAL_REGISTERED_PACKAGE_REQUIRED'}
 $identity=[HongaiWindowsUia.Probe]::Hold($OfficialPid)
 if($identity.Created -ne $ExpectedCreated){throw 'OFFICIAL_PROCESS_IDENTITY_CHANGED'}
 $packageRoot=[IO.Path]::GetFullPath([string]$pkg.InstallLocation).TrimEnd('\')
 if($identity.Package -cne [string]$pkg.PackageFullName -or -not $identity.Image.StartsWith($packageRoot+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'OFFICIAL_PACKAGE_IDENTITY_MISMATCH'}
 $manifest=Get-AppxPackageManifest -Package $pkg.PackageFullName
 $app=@($manifest.Package.Applications.Application) | Where-Object {$_.Id -ceq 'Claude'} | Select-Object -First 1
 if($null -eq $app){throw 'OFFICIAL_PACKAGE_IDENTITY_MISMATCH'}
 $main=[IO.Path]::GetFullPath((Join-Path $packageRoot ([string]$app.Executable)))
 if(-not [string]::Equals($main,$identity.Image,[StringComparison]::OrdinalIgnoreCase)){throw 'OFFICIAL_PACKAGE_IDENTITY_MISMATCH'}
 $sig=Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $identity.Image
 if($sig.Status -ne 'Valid' -or $null -eq $sig.SignerCertificate){throw 'OFFICIAL_SIGNATURE_REQUIRED'}
 $publisher=$sig.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false)
 if($publisher -cnotin @('Anthropic, PBC','Anthropic PBC')){throw 'OFFICIAL_PUBLISHER_REQUIRED'}
 [HongaiWindowsUia.Probe]::Verify($identity);$result.signatureVerified=$true;$result.processIdentityVerified=$true
 if(-not [HongaiWindowsUia.Probe]::InteractiveDesktop($OfficialPid)){throw 'INTERACTIVE_DEFAULT_DESKTOP_UNAVAILABLE'}
 $result.interactiveDesktopVerified=$true
 $before=@([HongaiWindowsUia.Probe]::Windows($OfficialPid))
 if($before.Count -ne 1){throw 'UNIQUE_INITIAL_OWNED_WINDOW_REQUIRED'}
 $result.initialWindowVerified=$true
 [HongaiWindowsUia.Probe]::Shortcut($identity,$before[0]);$result.keyboardEventsSent=$true
 $windowClock=[Diagnostics.Stopwatch]::StartNew();$new=@()
 while($windowClock.Elapsed.TotalSeconds -lt 8){
  [HongaiWindowsUia.Probe]::Verify($identity)
  $after=@([HongaiWindowsUia.Probe]::Windows($OfficialPid));$new=@($after | Where-Object {$before -notcontains $_})
  if($new.Count -gt 0){break};Start-Sleep -Milliseconds 150
 }
 if($new.Count -lt 1 -or $new.Count -gt 2){throw 'BOUNDED_NEW_OWNED_DEVTOOLS_WINDOW_NOT_OBSERVED'}
 $result.newOwnedWindowObserved=$true;$result.newOwnedWindowCount=$new.Count;$matches=0
 foreach($handle in $new){$structure=[HongaiWindowsUia.Probe]::Inspect($identity,$handle);$result.scannedControlCount+=$structure.Count;$matches+=$structure.Matches}
 if($matches -ne 1){throw 'UNIQUE_DEVTOOLS_CONTROL_STRUCTURE_NOT_OBSERVED'}
 $result.devToolsStructureVerified=$true;$result.consoleTabIdentified=$true;$result.status='OBSERVED';$result.code='DEVTOOLS_STRUCTURE_ONLY_OBSERVED'
}catch{
 $known=@('FRESH_GITHUB_HOSTED_WINDOWS_REQUIRED','OFFICIAL_REGISTERED_PACKAGE_REQUIRED','OFFICIAL_PACKAGE_IDENTITY_MISMATCH','OFFICIAL_SIGNATURE_REQUIRED','OFFICIAL_PUBLISHER_REQUIRED','OFFICIAL_PROCESS_NOT_RUNNING','OFFICIAL_PROCESS_TIME_UNAVAILABLE','OFFICIAL_PROCESS_IMAGE_UNAVAILABLE','OFFICIAL_PROCESS_PACKAGE_UNAVAILABLE','OFFICIAL_PROCESS_IDENTITY_CHANGED','INTERACTIVE_DEFAULT_DESKTOP_UNAVAILABLE','OWNED_WINDOW_LIMIT','UNIQUE_INITIAL_OWNED_WINDOW_REQUIRED','INITIAL_WINDOW_OWNER_CHANGED','INITIAL_UIA_OWNER_CHANGED','OWNED_WINDOW_FOCUS_DENIED','OWNED_WINDOW_NOT_FOCUSED','SHORTCUT_INPUT_INCOMPLETE','BOUNDED_NEW_OWNED_DEVTOOLS_WINDOW_NOT_OBSERVED','CANDIDATE_WINDOW_OWNER_CHANGED','CANDIDATE_UIA_OWNER_CHANGED','UIA_DESCENDANT_OWNER_CHANGED','UIA_STRUCTURE_LIMIT','UNIQUE_DEVTOOLS_CONTROL_STRUCTURE_NOT_OBSERVED')
 $code='WINDOWS_UIA_STAGE1_UNAVAILABLE';$cause=$_.Exception
 for($i=0;$i -lt 10 -and $null -ne $cause;$i++){if($known -ccontains [string]$cause.Message){$code=[string]$cause.Message;break};$cause=$cause.InnerException}
 $result.code=$code
}finally{try{[HongaiWindowsUia.Probe]::Release()}catch{}}
[Console]::Out.WriteLine(($result|ConvertTo-Json -Compress -Depth 4))
if($result.status -cne 'OBSERVED'){exit 3}
