#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackagePath,
    [string]$ExpectedPackageName = 'Claude'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    Import-Module (Join-Path $PSScriptRoot 'MsixAudit.psm1') -Force -ErrorAction Stop
    Invoke-MsixFileAudit -PackagePath $PackagePath -ExpectedPackageName $ExpectedPackageName | ConvertTo-Json -Depth 12
    exit 0
} catch {
    # Never print exception messages, file paths, XML text or provider status messages.
    $code = 'AUDIT_FAILED'
    $safeCode = $_.Exception.Message
    if ($safeCode -cmatch '^(INPUT|AUDIT|PACKAGE|MANIFEST|SIGNATURE|SIGNER|PUBLISHER|WINDOWS)_[A-Z0-9_]{1,100}$') { $code = $safeCode }
    [pscustomobject][ordered]@{
        schemaVersion = 'hongai.windows-msix-capability-audit.v1'
        status = 'BLOCKED'
        scope = 'READ_ONLY_UNINSTALLED_PACKAGE_METADATA'
        errorCode = $code
    } | ConvertTo-Json -Depth 4
    exit 2
}
