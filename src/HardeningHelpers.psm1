<#
.SYNOPSIS
    Shared pure helpers for the Windows installation-hardening tools.

.DESCRIPTION
    Logging, hashing, evidence-manifest, and settings-catalogue loaders used by
    WS1 (WIM-Servicer-0.1.0.ps1) and WS2 (Invoke-EnrollmentRemediation.ps1).

    These are PURE helpers only:
      * no DISM / reg.exe / native commands,
      * no registry writes,
      * the only filesystem writes are Add-FileLine / Export-EvidenceManifest,
        which write ONLY to operator-supplied evidence / output paths.

    Windows PowerShell 5.1 Desktop edition. No PS 7-only syntax.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Run identifier
# ---------------------------------------------------------------------------
function New-HardeningRunId {
    [CmdletBinding()]
    param()
    $stamp = [datetime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
    $suffix = ([guid]::NewGuid().ToString('N')).Substring(0, 8)
    return "RUN-$stamp-$suffix"
}

# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# WhatIf-safe file hashing
# ---------------------------------------------------------------------------
#
# Get-FileHash is a ShouldProcess cmdlet: it honours -WhatIf (including an inherited
# $WhatIfPreference) and emits NOTHING, so `(Get-FileHash ...).Hash` throws
# "The property 'Hash' cannot be found on this object" during a preview.
#
# That is not a hypothetical: it broke the WS1 preview gate on a real -WhatIf run
# (CI run 49078609624) because a preview still has to read the source image to know
# what it is looking at. Hashing is a READ, so it must happen even in preview;
# -WhatIf means "write nothing", not "read nothing".
#
# These helpers compute the digest directly with the .NET crypto stack, so they are
# immune to ShouldProcess state while returning the same uppercase hex as
# Get-FileHash -Algorithm SHA256.
function Get-FileHashSha256Hex {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Get-FileHashSha256Hex: path not found: $Path"
    }
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $digest = $sha.ComputeHash($stream)
        }
        finally {
            $sha.Dispose()
        }
    }
    finally {
        $stream.Dispose()
    }
    return ([System.BitConverter]::ToString($digest) -replace '-', '').ToUpperInvariant()
}

function Get-Sha256FileHex {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Path
    )
    # Delegates to the WhatIf-safe implementation: a preview must be able to hash.
    return (Get-FileHashSha256Hex -Path $Path).ToLowerInvariant()
}

function Get-Sha256StringHex {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Text
    )
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    $algo = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = $algo.ComputeHash($bytes)
    }
    finally {
        if ($algo -is [System.IDisposable]) { $algo.Dispose() }
    }
    $sb = New-Object System.Text.StringBuilder
    foreach ($b in $digest) { [void]$sb.Append($b.ToString('x2')) }
    return $sb.ToString()
}

# ---------------------------------------------------------------------------
# Deterministic, BOM-free file appends (UTF-8 without signature)
# ---------------------------------------------------------------------------
function Add-FileLine {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Path,

        [Parameter(Mandatory = $true)]
        [string] $Line
    )
    # UTF-8 without BOM keeps JSON Lines and transcripts diff-friendly.
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::AppendAllText($Path, $Line + [Environment]::NewLine, $utf8NoBom)
}

function Write-JsonEventLogLine {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $LogPath,

        [Parameter(Mandatory = $true)]
        [hashtable] $Event
    )
    $record = $Event.Clone()
    if (-not $record.ContainsKey('ts_utc')) {
        $record['ts_utc'] = [datetime]::UtcNow.ToString('o')
    }
    $line = $record | ConvertTo-Json -Compress -Depth 8
    Add-FileLine -Path $LogPath -Line $line
}

function Write-HumanTranscriptLine {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Path,

        [Parameter(Mandatory = $true)]
        [string] $Message
    )
    $stamp = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    Add-FileLine -Path $Path -Line ("$stamp  $Message")
}

# ---------------------------------------------------------------------------
# Evidence manifest
# ---------------------------------------------------------------------------
function Export-EvidenceManifest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $ManifestPath,

        [Parameter(Mandatory = $true)]
        [hashtable] $Manifest
    )
    $Manifest['generated_utc'] = [datetime]::UtcNow.ToString('o')
    $json = $Manifest | ConvertTo-Json -Depth 10
    # Write UTF-8 without BOM for stable, diff-friendly evidence files.
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($ManifestPath, $json, $utf8NoBom)
}

# ---------------------------------------------------------------------------
# Settings catalogue loader (data-driven rows for both workstreams)
# ---------------------------------------------------------------------------
function Import-SettingsCatalogue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Path
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Import-SettingsCatalogue: catalogue not found: $Path"
    }
    $raw = [System.IO.File]::ReadAllText($Path)
    $data = $raw | ConvertFrom-Json
    if (-not (Get-Member -InputObject $data -Name 'settings' -MemberType Properties)) {
        throw "Import-SettingsCatalogue: catalogue missing 'settings' member"
    }
    if (-not ($data.settings -is [System.Array])) {
        throw "Import-SettingsCatalogue: 'settings' must be an array"
    }
    return $data
}

# ---------------------------------------------------------------------------
# Reversible registry-value snapshot planning (pure; performs no registry I/O)
# ---------------------------------------------------------------------------
function ConvertTo-RegistryValueSnapshot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][bool] $KeyExisted,
        [Parameter(Mandatory = $true)][bool] $ValueExisted,
        [string] $Kind,
        [object] $Data
    )

    $supportedKinds = @('String', 'ExpandString', 'Binary', 'DWord', 'MultiString', 'QWord')
    if ($ValueExisted -and -not $KeyExisted) { throw 'An existing registry value requires an existing key.' }
    if ($ValueExisted) {
        if ($Kind -notin $supportedKinds) { throw "Unsupported registry value kind for reversible snapshot: '$Kind'." }
        switch ($Kind) {
            'String' { if ($Data -isnot [string]) { throw 'String registry data must be a string.' } }
            'ExpandString' { if ($Data -isnot [string]) { throw 'ExpandString registry data must be a string.' } }
            'Binary' {
                if ($Data -is [byte[]]) { $Data = [Convert]::ToBase64String($Data) }
                if ($Data -isnot [string]) { throw 'Binary registry data must be byte[] or base64 text.' }
                try { $null = [Convert]::FromBase64String($Data) } catch { throw 'Binary registry data is not valid base64.' }
            }
            'DWord' { if ($Data -isnot [int] -and $Data -isnot [long]) { throw 'DWord registry data must be an integer.' }; if ([long]$Data -lt 0 -or [long]$Data -gt 4294967295) { throw 'DWord registry data is out of range.' }; $Data = [long]$Data }
            'QWord' { if ($Data -isnot [long] -and $Data -isnot [int]) { throw 'QWord registry data must be an integer.' }; $Data = [long]$Data }
            'MultiString' { if ($Data -isnot [string[]] -and $Data -isnot [object[]]) { throw 'MultiString registry data must be a string array.' }; foreach ($entry in $Data) { if ($entry -isnot [string]) { throw 'MultiString registry entries must be strings.' } }; $Data = @($Data) }
        }
    }
    else {
        # Test what the CALLER supplied, not whether the variable is non-null. An unbound
        # [string] parameter is null but binds as an empty string in some hosts, and an
        # explicitly-passed $null must still count as 'not specified'. Comparing against
        # $null alone made a legitimate absent-value snapshot throw in the R4 gate.
        $kindSupplied = $PSBoundParameters.ContainsKey('Kind') -and -not [string]::IsNullOrEmpty($Kind)
        $dataSupplied = $PSBoundParameters.ContainsKey('Data') -and $null -ne $Data
        if ($kindSupplied -or $dataSupplied) { throw 'Absent registry values must not specify Kind or Data.' }
    }

    return @{
        schema = 1
        key_existed = $KeyExisted
        value_existed = $ValueExisted
        kind = if ($ValueExisted) { $Kind } else { $null }
        data = if ($ValueExisted) { $Data } else { $null }
    }
}

function Get-RegistryValueRestorePlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable] $Snapshot,
        [Parameter(Mandatory = $true)][hashtable] $CurrentState
    )

    if ($Snapshot.schema -ne 1 -or $null -eq $Snapshot.key_existed -or $null -eq $Snapshot.value_existed) {
        throw 'Registry snapshot schema is invalid.'
    }
    if ($Snapshot.value_existed -and $Snapshot.kind -notin @('String', 'ExpandString', 'Binary', 'DWord', 'MultiString', 'QWord')) {
        throw 'Registry snapshot has an unsupported value kind.'
    }

    $valueMatches = $false
    if ($Snapshot.value_existed -and $CurrentState.value_existed -and $Snapshot.kind -eq $CurrentState.kind) {
        $snapshotData = $Snapshot.data
        $currentData = $CurrentState.data
        if ($Snapshot.kind -eq 'Binary') {
            if ($snapshotData -is [byte[]]) { $snapshotData = [Convert]::ToBase64String($snapshotData) }
            if ($currentData -is [byte[]]) { $currentData = [Convert]::ToBase64String($currentData) }
        }
        $snapshotJson = ConvertTo-Json -InputObject $snapshotData -Compress -Depth 6
        $currentJson = ConvertTo-Json -InputObject $currentData -Compress -Depth 6
        $valueMatches = $snapshotJson -ceq $currentJson
    }
    elseif (-not $Snapshot.value_existed -and -not $CurrentState.value_existed) {
        $valueMatches = $true
    }

    if ($valueMatches) {
        $removeEmptyNewKey = [bool](-not $Snapshot.key_existed -and $CurrentState.key_existed -and -not $Snapshot.value_existed)
        return [ordered]@{ operation = 'NoOp'; remove_key_if_empty = $removeEmptyNewKey; kind = $null; data = $null }
    }
    if ($Snapshot.value_existed) {
        return [ordered]@{ operation = 'RestoreValue'; remove_key_if_empty = $false; kind = $Snapshot.kind; data = $Snapshot.data }
    }
    return [ordered]@{
        operation = if ($CurrentState.value_existed) { 'RemoveValue' } else { 'NoOp' }
        remove_key_if_empty = [bool](-not $Snapshot.key_existed -and $CurrentState.key_existed)
        kind = $null
        data = $null
    }
}

# ---------------------------------------------------------------------------
# Module scope: pure helpers only (no WS-context guards). The WS2 context guards
# (Assert-NotWs1Parameters / Assert-NotMountedImagePath) live inline in
# Invoke-EnrollmentRemediation.ps1 so the script is self-contained and its
# refusal literals are statically verifiable.
# ---------------------------------------------------------------------------

Export-ModuleMember -Function @(
    'New-HardeningRunId',
    'Get-FileHashSha256Hex',
    'Get-Sha256FileHex',
    'Get-Sha256StringHex',
    'Add-FileLine',
    'Write-JsonEventLogLine',
    'Write-HumanTranscriptLine',
    'Export-EvidenceManifest',
    'Import-SettingsCatalogue',
    'ConvertTo-RegistryValueSnapshot',
    'Get-RegistryValueRestorePlan'
)
