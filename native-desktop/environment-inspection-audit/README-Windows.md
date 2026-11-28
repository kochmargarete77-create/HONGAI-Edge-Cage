# Windows main-executable Electron fuse audit

This is a bounded, read-only static prerequisite audit, not an inspector
connection, renderer override, hardware provider, or customer acceptance test.
It never executes the selected executable, reads profiles/accounts, changes
signatures or fuses, or changes system/network settings.

## CI invocation

Run only on a fresh **GitHub-hosted Windows** runner after the workflow verifies
and registers its pinned official MSIX. The caller resolves the main application
executable from that package's manifest and passes that explicit absolute local
`Claude.exe` path. No package/profile discovery is performed by this auditor.

```powershell
python native-inspection-audit/audit_windows_fuses.py $ExplicitOfficialMainExe
```

Requires Python 3.10+ stdlib and Windows' installed System32 Windows PowerShell
5.1 and Security module. No Python packages are required. Actual inspection
requires all three environment facts: `GITHUB_ACTIONS=true`,
`RUNNER_ENVIRONMENT=github-hosted`, and `RUNNER_OS=Windows`.

The single JSON output uses `hongai.windows-electron-fuse-audit.v1` and contains
PE architecture, before/after signature-verification booleans, SHA-256,
file-stability facts and named fuse observations. It contains no raw path,
certificate contents, original exception, command diagnostic, profile data or
binary data. Exit code **0** means all known fuse indices were statically
observed; exit **2** includes missing/unknown/unsupported states and failures.
An unknown fuse is never reported as disabled.

The source is restricted to an explicit regular local PE32+ x64/arm64 main
executable, max **512 MiB**. UNC/device paths, symbolic links and reparse
components are rejected. The auditor checks identity and SHA-256 before and
after its bounded scanner, and obtains `Get-AuthenticodeSignature` through a
fixed System32 PowerShell executable and fixed Security module both before and
after inspection. Signature responses require valid trust and Anthropic PBC
publisher identity. The source executable is opened read-only. The scanner
reuses `electron_fuses.scan_slice`, including its strict `parse_wire` parser.
Command output is capped at **16 KiB**, signature commands at **30 seconds**,
and the full audit at **180 seconds**.

`OBSERVED` describes only static bytes of the selected main executable. Even an
enabled fuse does not prove a working runtime inspector. Helper executables are
outside this audit's scope. Runtime/client/hardware/customer-ready fields remain
false in every output.

## Local fixture verification

```powershell
python -m unittest discover -s native-inspection-audit -p test_windows_fuses.py -v
```

Tests use self-created PE fixtures in the project-local `tmp` directory and an
explicit synthetic signature runner. Every successful fixture report is marked
`SYNTHETIC_FIXED_FIXTURE`. These results do not establish real Authenticode
trust or any official running-client behavior. No local official client is
launched or inspected by these tests.
