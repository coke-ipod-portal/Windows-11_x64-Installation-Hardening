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
function Get-Sha256FileHex {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Path
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Get-Sha256FileHex: path not found: $Path"
    }
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    return $hash.ToLowerInvariant()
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
# Module scope: pure helpers only (no WS-context guards). The WS2 context guards
# (Assert-NotWs1Parameters / Assert-NotMountedImagePath) live inline in
# Invoke-EnrollmentRemediation.ps1 so the script is self-contained and its
# refusal literals are statically verifiable.
# ---------------------------------------------------------------------------

Export-ModuleMember -Function @(
    'New-HardeningRunId',
    'Get-Sha256FileHex',
    'Get-Sha256StringHex',
    'Add-FileLine',
    'Write-JsonEventLogLine',
    'Write-HumanTranscriptLine',
    'Export-EvidenceManifest',
    'Import-SettingsCatalogue'
)
