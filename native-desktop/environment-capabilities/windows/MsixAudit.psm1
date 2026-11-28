Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:FoundationNamespace = 'http://schemas.microsoft.com/appx/manifest/foundation/windows10'
$script:Uap10Namespace = 'http://schemas.microsoft.com/appx/manifest/uap/windows10/10'
$script:RestrictedNamespace = 'http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities'

function Assert-AuditLocalFile {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Extension)
    if ($Path.Length -gt 32760 -or $Path -match '[\x00-\x1f\x7f*?]' -or
        $Path -notmatch '^[A-Za-z]:[\\/]' -or $Path.Substring(2).Contains(':') -or
        $Path -match '(^|[\\/])\.\.?([\\/]|$)') { throw 'INPUT_LOCAL_ABSOLUTE_FILE_REQUIRED' }
    if ([IO.Path]::GetExtension($Path) -ine $Extension) { throw 'INPUT_EXTENSION_NOT_ALLOWED' }
    try { $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop } catch { throw 'INPUT_FILE_NOT_READABLE' }
    if ($item -isnot [IO.FileInfo] -or $item.PSIsContainer) { throw 'INPUT_REGULAR_FILE_REQUIRED' }
    $cursor = $item
    while ($null -ne $cursor) {
        if (($cursor.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'INPUT_REPARSE_PATH_NOT_ALLOWED' }
        if ($cursor -is [IO.FileInfo]) { $cursor = $cursor.Directory } else { $cursor = $cursor.Parent }
    }
    return $item
}

function Get-AuditAttribute {
    param([Xml.XmlElement]$Element, [string]$Name, [string]$Namespace = '', [int]$MaximumLength = 512)
    $value = $Element.GetAttribute($Name, $Namespace)
    if ($value.Length -gt $MaximumLength -or $value -match '[\x00-\x1f\x7f]') { throw 'MANIFEST_ATTRIBUTE_INVALID' }
    return $value
}

function Read-MsixManifestSummary {
    [CmdletBinding()]
    param([Parameter(Mandatory)][byte[]]$XmlBytes, [int]$MaximumBytes = 1048576)
    if ($MaximumBytes -lt 1 -or $MaximumBytes -gt 4194304 -or $XmlBytes.Length -eq 0 -or $XmlBytes.Length -gt $MaximumBytes) {
        throw 'MANIFEST_SIZE_LIMIT'
    }
    $settings = New-Object Xml.XmlReaderSettings
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = $MaximumBytes
    $settings.MaxCharactersFromEntities = 0
    $stream = New-Object IO.MemoryStream(,$XmlBytes)
    $reader = $null
    try {
        $reader = [Xml.XmlReader]::Create($stream, $settings)
        $doc = New-Object Xml.XmlDocument
        $doc.XmlResolver = $null
        $doc.Load($reader)
    } catch { throw 'MANIFEST_XML_REJECTED' } finally {
        if ($null -ne $reader) { $reader.Dispose() }
        $stream.Dispose()
    }
    if ($doc.DocumentElement.LocalName -cne 'Package' -or $doc.DocumentElement.NamespaceURI -cne $script:FoundationNamespace) {
        throw 'MANIFEST_PACKAGE_NAMESPACE_REQUIRED'
    }
    $ns = New-Object Xml.XmlNamespaceManager($doc.NameTable)
    $ns.AddNamespace('f', $script:FoundationNamespace)
    $ns.AddNamespace('r', $script:RestrictedNamespace)
    $identities = @($doc.SelectNodes('/f:Package/f:Identity', $ns))
    if ($identities.Count -ne 1) { throw 'MANIFEST_IDENTITY_CARDINALITY' }
    $identity = $identities[0]
    $name = Get-AuditAttribute $identity 'Name'
    $version = Get-AuditAttribute $identity 'Version'
    $publisher = Get-AuditAttribute $identity 'Publisher' '' 2048
    $architecture = Get-AuditAttribute $identity 'ProcessorArchitecture'
    if ($name -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{2,49}$' -or
        $version -notmatch '^\d{1,5}\.\d{1,5}\.\d{1,5}\.\d{1,5}$' -or
        $architecture -cnotin @('x86','x64','arm','arm64','neutral') -or [string]::IsNullOrWhiteSpace($publisher)) {
        throw 'MANIFEST_IDENTITY_INVALID'
    }
    foreach ($part in $version.Split('.')) { if ([int]$part -gt 65535) { throw 'MANIFEST_VERSION_INVALID' } }
    try { $null = New-Object Security.Cryptography.X509Certificates.X500DistinguishedName($publisher) } catch { throw 'MANIFEST_PUBLISHER_INVALID' }
    $capabilityNodes = @($doc.SelectNodes('/f:Package/f:Capabilities/r:Capability[@Name="runFullTrust"]', $ns))
    $desktopNamespaces = @('http://schemas.microsoft.com/appx/manifest/desktop/windows10')
    foreach ($number in 2..20) { $desktopNamespaces += ('http://schemas.microsoft.com/appx/manifest/desktop/windows10/' + $number) }
    $fullTrustExtensionNodes = @($doc.SelectNodes('//*[local-name()="Extension" and @Category="windows.fullTrustProcess"]') | Where-Object {
        $_.NamespaceURI -cin $desktopNamespaces
    })
    $applications = @($doc.SelectNodes('/f:Package/f:Applications/f:Application', $ns))
    if ($applications.Count -lt 1 -or $applications.Count -gt 128) { throw 'MANIFEST_APPLICATION_CARDINALITY' }
    $ids = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $results = @()
    foreach ($app in $applications) {
        $id = Get-AuditAttribute $app 'Id'
        if ($id -notmatch '^[A-Za-z][A-Za-z0-9.]{0,63}$' -or -not $ids.Add($id)) { throw 'MANIFEST_APPLICATION_ID_INVALID' }
        $runtime = Get-AuditAttribute $app 'RuntimeBehavior' $script:Uap10Namespace
        $trust = Get-AuditAttribute $app 'TrustLevel' $script:Uap10Namespace
        $entry = Get-AuditAttribute $app 'EntryPoint'
        # Emit bounded schema tokens only, never executable paths, parameters or arbitrary XML text.
        if (($runtime -ne '' -and $runtime -notmatch '^[A-Za-z][A-Za-z0-9]{0,63}$') -or
            ($trust -ne '' -and $trust -notmatch '^[A-Za-z][A-Za-z0-9]{0,63}$') -or
            ($entry -ne '' -and $entry -notmatch '^[A-Za-z_][A-Za-z0-9_.]{0,255}$')) { throw 'MANIFEST_APPLICATION_METADATA_INVALID' }
        $foreignTrustAttributes = @($app.Attributes | Where-Object {
            $_.LocalName -in @('TrustLevel','RuntimeBehavior') -and $_.NamespaceURI -cne $script:Uap10Namespace
        })
        $classification = 'UNDETERMINED_FROM_MANIFEST'
        $appContainer = $null
        $fullTrust = $null
        if ($foreignTrustAttributes.Count -gt 0) {
            $classification = 'UNRECOGNIZED_TRUST_OR_RUNTIME_NAMESPACE'
        } elseif ($trust -ceq 'appContainer') {
            $appContainer = $true; $fullTrust = $false
            $classification = 'DECLARED_APPCONTAINER'
        } elseif ($trust -ceq 'mediumIL') {
            $appContainer = $false; $fullTrust = $true
            $classification = 'DECLARED_MEDIUM_IL_NOT_APPCONTAINER'
        } elseif ($trust -eq '' -and $entry -ceq 'Windows.FullTrustApplication') {
            $appContainer = $false; $fullTrust = $true
            $classification = 'LEGACY_FULL_TRUST_ENTRY_NOT_APPCONTAINER'
        } elseif ($trust -ne '') {
            $classification = 'UNRECOGNIZED_TRUST_LEVEL'
        }
        $results += [pscustomobject][ordered]@{
            id = $id
            runtimeBehavior = $runtime
            trustLevel = $trust
            entryPoint = $entry
            appContainerDeclared = $appContainer
            fullTrustDeclared = $fullTrust
            classification = $classification
        }
    }
    return [pscustomobject][ordered]@{
        packageName = $name
        version = $version
        architecture = $architecture
        publisher = $publisher
        runFullTrustCapabilityDeclared = ($capabilityNodes.Count -gt 0)
        fullTrustProcessExtensionDeclared = ($fullTrustExtensionNodes.Count -gt 0)
        applications = @($results)
        runtimeTokenInspected = $false
        isolationVerified = $false
        interpretation = 'MSIX packaging alone does not imply AppContainer. These are manifest declarations, not observed process tokens or isolation proof.'
    }
}

function Read-MsixArchiveManifest {
    param([Parameter(Mandatory)][IO.Stream]$Stream, [int]$MaximumManifestBytes = 1048576)
    Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
    $archive = $null
    try {
        $archive = New-Object IO.Compression.ZipArchive($Stream, [IO.Compression.ZipArchiveMode]::Read, $true)
        if ($archive.Entries.Count -gt 100000) { throw 'PACKAGE_ENTRY_LIMIT' }
        $manifests = @($archive.Entries | Where-Object { $_.FullName -ieq 'AppxManifest.xml' })
        $signatures = @($archive.Entries | Where-Object { $_.FullName -ieq 'AppxSignature.p7x' })
        $blockmaps = @($archive.Entries | Where-Object { $_.FullName -ieq 'AppxBlockMap.xml' })
        if ($manifests.Count -ne 1 -or $manifests[0].FullName -cne 'AppxManifest.xml') { throw 'PACKAGE_MANIFEST_CARDINALITY' }
        if ($signatures.Count -ne 1 -or $signatures[0].Length -lt 1 -or $signatures[0].Length -gt 4194304) { throw 'PACKAGE_SIGNATURE_ENTRY_REQUIRED' }
        if ($blockmaps.Count -ne 1 -or $blockmaps[0].Length -lt 1 -or $blockmaps[0].Length -gt 16777216) { throw 'PACKAGE_BLOCKMAP_ENTRY_REQUIRED' }
        if ($manifests[0].Length -lt 1 -or $manifests[0].Length -gt $MaximumManifestBytes) { throw 'MANIFEST_SIZE_LIMIT' }
        $entryStream = $null
        $memory = New-Object IO.MemoryStream
        try {
            $entryStream = $manifests[0].Open()
            $buffer = New-Object byte[] 8192
            while (($read = $entryStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                if ($memory.Length + $read -gt $MaximumManifestBytes) { throw 'MANIFEST_SIZE_LIMIT' }
                $memory.Write($buffer, 0, $read)
            }
            return Read-MsixManifestSummary -XmlBytes $memory.ToArray() -MaximumBytes $MaximumManifestBytes
        } finally {
            if ($null -ne $entryStream) { $entryStream.Dispose() }
            $memory.Dispose()
        }
    } catch {
        if ($_.Exception.Message -match '^(PACKAGE_|MANIFEST_)') { throw $_.Exception.Message }
        throw 'PACKAGE_ARCHIVE_REJECTED'
    } finally { if ($null -ne $archive) { $archive.Dispose() } }
}

function Invoke-MsixFileAudit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$PackagePath,
        [string]$ExpectedPackageName = 'Claude',
        [string[]]$ExpectedSignerSimpleName = @('Anthropic, PBC','Anthropic PBC'),
        [long]$MaximumPackageBytes = 2147483648
    )
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'WINDOWS_REQUIRED' }
    if ($ExpectedPackageName -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{2,49}$' -or $MaximumPackageBytes -lt 1 -or $MaximumPackageBytes -gt 2147483648) {
        throw 'AUDIT_POLICY_INVALID'
    }
    if ($ExpectedSignerSimpleName.Count -lt 1 -or $ExpectedSignerSimpleName.Count -gt 8) { throw 'AUDIT_POLICY_INVALID' }
    foreach ($expected in $ExpectedSignerSimpleName) {
        if ([string]::IsNullOrWhiteSpace($expected) -or $expected.Length -gt 200 -or $expected -match '[\x00-\x1f\x7f]') { throw 'AUDIT_POLICY_INVALID' }
    }
    $file = Assert-AuditLocalFile -Path $PackagePath -Extension '.msix'
    if ($file.Length -lt 1 -or $file.Length -gt $MaximumPackageBytes) { throw 'PACKAGE_SIZE_LIMIT' }
    $stream = $null
    $hashAlgorithm = $null
    try {
        # FileShare.Read prevents concurrent replacement/writing during the signature/hash/manifest audit.
        $stream = [IO.File]::Open($file.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        $hashAlgorithm = [Security.Cryptography.SHA256]::Create()
        $hash = [BitConverter]::ToString($hashAlgorithm.ComputeHash($stream)).Replace('-', '').ToLowerInvariant()
        $stream.Position = 0
        try { $signature = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $file.FullName -ErrorAction Stop } catch { throw 'SIGNATURE_PROVIDER_FAILED' }
        if ([string]$signature.Status -cne 'Valid' -or $null -eq $signature.SignerCertificate) { throw 'SIGNATURE_NOT_VALID' }
        $certificate = $signature.SignerCertificate
        $simpleName = $certificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
        if ($simpleName -cnotin $ExpectedSignerSimpleName) { throw 'SIGNER_NOT_APPROVED' }
        $manifest = Read-MsixArchiveManifest -Stream $stream
        if ($manifest.packageName -cne $ExpectedPackageName) { throw 'PACKAGE_NAME_NOT_APPROVED' }
        $manifestDn = New-Object Security.Cryptography.X509Certificates.X500DistinguishedName($manifest.publisher)
        $publisherExactMatch = $manifest.publisher -ceq $certificate.Subject
        $publisherEncodedMatch = [Convert]::ToBase64String($manifestDn.RawData) -ceq [Convert]::ToBase64String($certificate.SubjectName.RawData)
        if (-not ($publisherExactMatch -or $publisherEncodedMatch)) { throw 'PUBLISHER_SIGNER_MISMATCH' }
        return [pscustomobject][ordered]@{
            schemaVersion = 'hongai.windows-msix-capability-audit.v1'
            observedAtUtc = [DateTime]::UtcNow.ToString('o')
            status = 'PASS'
            scope = 'READ_ONLY_UNINSTALLED_PACKAGE_METADATA'
            packageFile = [pscustomobject]@{ sizeBytes = $stream.Length; sha256 = $hash }
            signature = [pscustomobject][ordered]@{
                authenticodeStatus = [string]$signature.Status
                signerSimpleName = $simpleName
                signerSubject = $certificate.Subject
                publisherMatchesSigner = $true
                publisherExactTextMatch = $publisherExactMatch
                publisherEncodedNameMatch = $publisherEncodedMatch
                verificationProvider = 'Windows Get-AuthenticodeSignature'
            }
            manifest = $manifest
            execution = [pscustomobject]@{ packageExtracted = $false; packageInstalled = $false; packageExecuted = $false; accountsRead = $false; systemSettingsChanged = $false }
            limitations = @('Signature trust is reported by Windows on this host; the tool does not change certificate stores or revocation policy.', 'Archive metadata parsing is bounded and does not substitute for full deployment/schema validation.', 'No claim is made about runtime behavior, helper processes, actual AppContainer tokens, login continuity, or hardware metadata access.')
        }
    } finally {
        if ($null -ne $hashAlgorithm) { $hashAlgorithm.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

Export-ModuleMember -Function Invoke-MsixFileAudit, Read-MsixManifestSummary, Assert-AuditLocalFile, Read-MsixArchiveManifest
