#Requires -Version 5.1
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'MsixAudit.psm1') -Force
$script:Passed = 0
function Assert-Check([bool]$Condition, [string]$Code) {
    if (-not $Condition) { throw ('TEST_FAILED_' + $Code) }
    $script:Passed++
}
function Read-XmlFixture([string]$Xml) { Read-MsixManifestSummary -XmlBytes ([Text.Encoding]::UTF8.GetBytes($Xml)) }
function Assert-Rejected([scriptblock]$Action, [string]$ExpectedCode) {
    $actual = ''
    try { & $Action | Out-Null } catch { $actual = $_.Exception.Message }
    Assert-Check ($actual -ceq $ExpectedCode) $ExpectedCode
}

$mediumXml = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'fixtures/medium-il.xml'))
$medium = Read-XmlFixture $mediumXml
Assert-Check ($medium.packageName -ceq 'Fixture.Medium') 'NAME'
Assert-Check ($medium.version -ceq '1.2.3.4' -and $medium.architecture -ceq 'x64') 'VERSION_ARCH'
Assert-Check ($medium.runFullTrustCapabilityDeclared) 'FULL_TRUST_CAPABILITY'
Assert-Check ($medium.applications[0].appContainerDeclared -eq $false) 'MSIX_NOT_CONTAINER'
Assert-Check ($medium.applications[0].fullTrustDeclared -eq $true) 'MEDIUM_IS_FULL_TRUST'
Assert-Check ($medium.applications[0].runtimeBehavior -ceq 'packagedClassicApp') 'RUNTIME'
Assert-Check (-not $medium.isolationVerified -and -not $medium.runtimeTokenInspected) 'DECLARATION_NOT_RUNTIME'

$containerXml = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'fixtures/app-container.xml'))
$container = Read-XmlFixture $containerXml
Assert-Check ($container.applications[0].appContainerDeclared -eq $true) 'NAMESPACE_ALIAS_CONTAINER'
Assert-Check ($container.runFullTrustCapabilityDeclared -and -not $container.applications[0].fullTrustDeclared) 'CAPABILITY_NOT_GLOBAL_TRUST'
$legacy = Read-XmlFixture ($mediumXml.Replace(' uap10:RuntimeBehavior="packagedClassicApp" uap10:TrustLevel="mediumIL"',''))
Assert-Check ($legacy.applications[0].classification -ceq 'LEGACY_FULL_TRUST_ENTRY_NOT_APPCONTAINER') 'LEGACY_ENTRY'
$unknown = Read-XmlFixture ($mediumXml.Replace(' EntryPoint="Windows.FullTrustApplication" uap10:RuntimeBehavior="packagedClassicApp" uap10:TrustLevel="mediumIL"',''))
Assert-Check ($null -eq $unknown.applications[0].appContainerDeclared) 'ABSENCE_UNKNOWN'
$spoof = Read-XmlFixture ($mediumXml.Replace('http://schemas.microsoft.com/appx/manifest/uap/windows10/10','urn:untrusted'))
Assert-Check ($spoof.applications[0].classification -ceq 'UNRECOGNIZED_TRUST_OR_RUNTIME_NAMESPACE') 'NO_LOCALNAME_SPOOF'
$unknownTrust = Read-XmlFixture ($mediumXml.Replace('TrustLevel="mediumIL"','TrustLevel="futureUnknown"'))
Assert-Check ($null -eq $unknownTrust.applications[0].appContainerDeclared) 'FUTURE_TRUST_UNKNOWN'
$mixed = Read-XmlFixture ($mediumXml.Replace('</Applications>', '<Application Id="Other" uap10:TrustLevel="appContainer" /></Applications>'))
Assert-Check ($mixed.applications.Count -eq 2 -and $mixed.applications[0].appContainerDeclared -eq $false -and $mixed.applications[1].appContainerDeclared -eq $true) 'PER_APPLICATION_TRUST'
$helper = Read-XmlFixture ($containerXml.Replace('/></Applications>', '><Extensions><desktop:Extension xmlns:desktop="http://schemas.microsoft.com/appx/manifest/desktop/windows10" Category="windows.fullTrustProcess" /></Extensions></Application></Applications>'))
Assert-Check ($helper.fullTrustProcessExtensionDeclared -and $helper.applications[0].appContainerDeclared) 'FULL_TRUST_HELPER_RECORDED_SEPARATELY'
$foreignHelper = Read-XmlFixture ($containerXml.Replace('/></Applications>', '><Extensions><fake:Extension xmlns:fake="urn:untrusted" Category="windows.fullTrustProcess" /></Extensions></Application></Applications>'))
Assert-Check (-not $foreignHelper.fullTrustProcessExtensionDeclared) 'NO_HELPER_NAMESPACE_SPOOF'
Assert-Rejected { Read-XmlFixture ($mediumXml.Replace('</Applications>','<Application Id="Desktop" /></Applications>')) } 'MANIFEST_APPLICATION_ID_INVALID'
Assert-Rejected { Read-XmlFixture ($mediumXml.Replace('1.2.3.4','65536.0.0.0')) } 'MANIFEST_VERSION_INVALID'
Assert-Rejected { Read-XmlFixture ($mediumXml.Replace('EntryPoint="Windows.FullTrustApplication"','EntryPoint="not a schema token"')) } 'MANIFEST_APPLICATION_METADATA_INVALID'
Assert-Rejected { Read-XmlFixture ($mediumXml.Replace('xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"','xmlns="urn:untrusted"')) } 'MANIFEST_PACKAGE_NAMESPACE_REQUIRED'
Assert-Rejected { Read-XmlFixture ('<!DOCTYPE Package [<!ENTITY leak SYSTEM "file:///DO_NOT_READ">]>' + $mediumXml.Replace('<?xml version="1.0" encoding="utf-8"?>','').Replace('Fixture.Medium','&leak;')) } 'MANIFEST_XML_REJECTED'
Assert-Rejected { Read-XmlFixture '<Package>' } 'MANIFEST_XML_REJECTED'
Assert-Rejected { Read-MsixManifestSummary -XmlBytes ([Text.Encoding]::UTF8.GetBytes($mediumXml)) -MaximumBytes 16 } 'MANIFEST_SIZE_LIMIT'
Assert-Rejected { Assert-AuditLocalFile -Path '\\server\share\client.msix' -Extension '.msix' } 'INPUT_LOCAL_ABSOLUTE_FILE_REQUIRED'
Assert-Rejected { Assert-AuditLocalFile -Path 'relative.msix' -Extension '.msix' } 'INPUT_LOCAL_ABSOLUTE_FILE_REQUIRED'
Assert-Rejected { Assert-AuditLocalFile -Path 'E:\one.msix:secret' -Extension '.msix' } 'INPUT_LOCAL_ABSOLUTE_FILE_REQUIRED'
Assert-Rejected { Assert-AuditLocalFile -Path 'E:\folder\..\one.msix' -Extension '.msix' } 'INPUT_LOCAL_ABSOLUTE_FILE_REQUIRED'
Assert-Rejected { Assert-AuditLocalFile -Path 'E:\fixture.exe' -Extension '.msix' } 'INPUT_EXTENSION_NOT_ALLOWED'

# In-memory ZIP fixtures exercise the actual archive path without extraction or a disk artifact.
Add-Type -AssemblyName System.IO.Compression
function New-TestArchive([string[]]$ManifestNames, [bool]$WithSignature = $true) {
    $memory = New-Object IO.MemoryStream
    $zip = New-Object IO.Compression.ZipArchive($memory, [IO.Compression.ZipArchiveMode]::Create, $true)
    try {
        foreach ($name in $ManifestNames) {
            $entry = $zip.CreateEntry($name)
            $writer = New-Object IO.StreamWriter($entry.Open())
            try { $writer.Write($mediumXml) } finally { $writer.Dispose() }
        }
        $otherNames = @('AppxBlockMap.xml')
        if ($WithSignature) { $otherNames += 'AppxSignature.p7x' }
        foreach ($name in $otherNames) {
            $entry = $zip.CreateEntry($name)
            $writer = New-Object IO.StreamWriter($entry.Open())
            try { $writer.Write('fixture-not-a-real-signature') } finally { $writer.Dispose() }
        }
    } finally { $zip.Dispose() }
    $memory.Position = 0
    return ,$memory
}
$zipFixture = New-TestArchive @('AppxManifest.xml')
try {
    $parsed = Read-MsixArchiveManifest -Stream $zipFixture
    Assert-Check ($parsed.packageName -ceq 'Fixture.Medium') 'ZIP_DIRECT_MANIFEST_READ'
} finally { $zipFixture.Dispose() }
$duplicateZip = New-TestArchive @('AppxManifest.xml','appxmanifest.xml')
try { Assert-Rejected { Read-MsixArchiveManifest -Stream $duplicateZip } 'PACKAGE_MANIFEST_CARDINALITY' } finally { $duplicateZip.Dispose() }
$missingSignatureZip = New-TestArchive @('AppxManifest.xml') $false
try { Assert-Rejected { Read-MsixArchiveManifest -Stream $missingSignatureZip } 'PACKAGE_SIGNATURE_ENTRY_REQUIRED' } finally { $missingSignatureZip.Dispose() }
$invalidZip = New-Object IO.MemoryStream(,[Text.Encoding]::UTF8.GetBytes('not a ZIP'))
try { Assert-Rejected { Read-MsixArchiveManifest -Stream $invalidZip } 'PACKAGE_ARCHIVE_REJECTED' } finally { $invalidZip.Dispose() }

[pscustomobject]@{ status = 'PASS'; checks = $script:Passed; scope = 'LOCAL_XML_AND_IN_MEMORY_ARCHIVE_FIXTURES'; officialPackageSignatureTested = $false; packageInstalled = $false; accountsRead = $false } | ConvertTo-Json
