# Windows MSIX capability audit

Read-only file inspection. It accepts an existing **local absolute `.msix` path** and writes JSON to stdout. It does not install, register, extract, launch or modify the package; it does not inspect installed packages, accounts, login state, hardware IDs or network configuration. No administrator privileges are required.

Run in Windows PowerShell 5.1 (the native Windows signature provider is preferred for MSIX):

```powershell
& "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -File .\Audit-Msix.ps1 -PackagePath E:\fixtures\official-Claude.msix
```

Exit `0` means the file passed this bounded metadata audit. Exit `2` means `BLOCKED`; only a fixed error code is emitted. The tool does not print input paths, source XML, environment variables or raw exception/provider messages. JSON contains only public package/signature metadata and fixed audit statements. Redirect stdout to an approved project output path when a report is needed.

Defaults require package identity `Claude`, a Windows-valid Authenticode signature, signer simple name exactly `Anthropic, PBC` or `Anthropic PBC`, and the manifest Publisher matching the signing certificate subject (exact text or identical encoded X.500 name). No certificates are installed and no trust/revocation policy is changed. Windows trust verification may use the host's normal certificate/revocation facilities. Future publisher or package-name changes need an explicit reviewed policy update; they must not silently pass. A trusted signature alone is not a claim that an arbitrary package is the intended vendor distribution.

The parser reads **only `AppxManifest.xml` into bounded memory** (1 MiB), checks a unique root manifest/signature/blockmap, disables XML DTD/entity resolution and records:

- package name, version, processor architecture and Publisher;
- each application's ID, `uap10:RuntimeBehavior`, `uap10:TrustLevel` and legacy EntryPoint;
- package `runFullTrust` capability and full-trust-process extension declarations.

`TrustLevel="mediumIL"` means the application declares full trust, not AppContainer. `TrustLevel="appContainer"` is an AppContainer declaration, even when another part of the package declares `runFullTrust`. A legacy `Windows.FullTrustApplication` entry is recorded separately. Missing/unknown trust metadata stays **undetermined**. MSIX is a packaging format, not proof of AppContainer isolation. No process token, helper behavior, actual isolation, hardware access, login continuity or application capability is proven by this file audit. This is not a full deployment/schema validation or installation acceptance test.

Local regression tests (no real package download, installation or execution):

```powershell
powershell.exe -NoProfile -NonInteractive -File .\Test-MsixAudit.ps1
```

The fixtures distinguish medium IL, explicit AppContainer, legacy full trust, mixed applications, namespace aliases/spoofing, unknown declarations, malformed/oversized XML, DTD/entity rejection, duplicate ZIP manifests, missing signatures and invalid paths. Fixture ZIP signatures are deliberately not cryptographic signatures, and the fixture report explicitly says real signature verification was not tested. Run `Audit-Msix.ps1` separately against the existing official CI fixture to validate the real signature path.

References: [Microsoft application manifest](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-application), [packaged desktop process behavior](https://learn.microsoft.com/en-us/windows/msix/desktop/desktop-to-uwp-behind-the-scenes), [capability declarations](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations), [package publisher/signature identity](https://learn.microsoft.com/en-us/windows/win32/appxpkg/how-to-sign-a-package-using-signtool).
