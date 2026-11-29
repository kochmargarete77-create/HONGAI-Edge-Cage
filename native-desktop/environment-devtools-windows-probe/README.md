# Windows official DevTools UIA Stage 1 — disposable CI research

This probe observes the original, signed, already registered official Windows
Claude package. It is **not a customer installer or a completed environment
model**. No MCP helper result is accepted as an official renderer result.

The present stage can prove a normal official process remained alive for 30
seconds, an owned interactive window received the documented DevTools shortcut,
and a uniquely matching DevTools control structure was observed. It does **not**
evaluate JavaScript or read origin, login route, time zone, prompt text, console
output, account information, page bodies, network payloads, or native hardware.
All related acceptance flags remain false. A successful structure observation
does not prove which renderer context it represents.

## CI command

Use a new GitHub-hosted Windows job with the same independently pinned/verified
official MSIX used by the existing baseline. The official package must already be
registered. Do not enable this job on a self-hosted/customer machine.

```powershell
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:TEMP = Join-Path $env:RUNNER_TEMP 'uia-tool-temp'
$env:TMP = $env:TEMP
New-Item -ItemType Directory -Path $env:TEMP -ErrorAction Stop | Out-Null
python -B native-devtools-windows-probe/run_probe.py `
  --session-directory (Join-Path $env:RUNNER_TEMP 'official-windows-uia-session')
```

Optional `--launcher <absolute-source-path>` selects the known source helper
`native-renderer-attachment/windows_ci_probe.ps1`. Its SHA-256 and the UIA agent's
SHA-256 are reported. It is not copied or textually patched by the wrapper.

The wrapper invokes the helper with **`-StartupBaseline
-FreshCiDevToolsSetting`**. The explicit opt-in is accepted only on fresh hosted
CI and with empty normal AppModel activation arguments. The old baseline and
debug-port modes are unchanged when the new switch is omitted.

After the existing profile-absence checks, the opt-in exclusively creates the
documented `%APPDATA%\Claude\developer_settings.json`, containing exactly
`{"allowDevTools":true}` plus LF. Every existing settings ancestor must be a
plain directory; the new Claude directory uses `CreateDirectoryW` with
already-exists refusal and the file uses `FileMode.CreateNew`. It does not try
private/guessed MSIX data paths if this documented setting is ignored.

The ready record explicitly distinguishes this experiment from the unmodified
normal baseline:

```json
{"type":"ready","startupBaselineOnly":false,
 "normalStartupWithFreshDevToolsSetting":true,
 "freshDevToolsSettingWritten":true,
 "settingPathMode":"DOCUMENTED_APPDATA_CLAUDE",
 "processCreatedFileTime":133799250000000001,
 "signatureVerified":true,"pid":145,"startupObservedSeconds":30,
 "stableOfficialProcessObserved":true,"loopbackListenerVerified":false}
```

Values above are illustrative, not runtime evidence.

## Ownership, structure, and limits

The UIA worker reopens the ready PID, holds its process handle, matches creation
time, registered package and manifest main executable, and verifies the Anthropic
signature. It requires the same nonzero active-console session and accessible
Default input/thread desktop. An unavailable desktop yields
`INTERACTIVE_DEFAULT_DESKTOP_UNAVAILABLE`; it does not repair the host.

Only a unique visible unowned top-level window belonging to that exact process
can receive `Ctrl+Alt+I`, after foreground and UIA focus checks. A failed/partial
`SendInput` call attempts modifier key-up cleanup and fails. The probe does not
change accessibility policy or inject application code.

Only one or two newly created top-level windows of the same process are eligible
for bounded structure inspection. Their UIA trees are traversed in memory, at
most 512 controls, depth 12, 64 siblings and six seconds per window. Only tab and
button roles have names compared against a small fixed DevTools label set. No
arbitrary UIA text or tree is exported. Acceptance requires exactly one candidate
with exactly one same-Tab-group Console tab, at least two distinct companion
panels, and exactly one `Customize and control DevTools` button. Two matching
DevTools windows remain ambiguous and fail this stage. Docked DevTools is not
silently treated as a new owned window.

The wrapper gives the separate UIA worker a 45-second hard deadline; hung UIA
provider calls cannot keep the worker alive indefinitely. The launcher has its
own 150-second bound. The wrapper sends `stop`/EOF in `finally`, waits for the
launcher's existing process-identity-based cleanup and requires its `finished`
`cleanupVerified=true` record. It never globally kills by process name. Failure
to confirm cleanup prevents acceptance. Default profiles are never deleted;
fresh settings, any partial new settings, and newly created normal app data are
disposed with the disposable runner. No existing account/profile is read.

Only `windows-uia-outcome.json` plus the existing launcher's bounded evidence
files should be uploaded. There are no screenshots, raw paths, window titles,
full UIA trees, console text, or process arguments in this probe's result.

## Local tests, without running official Claude

```powershell
python -B -m unittest discover -s native-devtools-windows-probe -p test_probe.py -v
& "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" `
  -NoLogo -NoProfile -NonInteractive `
  -File native-devtools-windows-probe/compile_fixture.ps1
```

Redirect TEMP/TMP to the project drive before testing. The PowerShell fixture
only parses/compiles our own helper C#, runs eight pure structure policy cases,
and tests the actual exclusive settings writer in its own TEMP fixture. It never
activates an app or inspects the real desktop/profile. Python tests cover fresh
CI/session guards, symlink refusal, bounded result schemas, missing ownership
gates, ambiguous observations, and attempts to falsely claim metadata adoption.

Public entry points:
[Claude DevTools instructions](https://modelcontextprotocol.io/docs/tools/debugging),
[UI Automation tree](https://learn.microsoft.com/en-us/dotnet/framework/ui-automation/ui-automation-tree-overview),
[SendInput](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-sendinput).
