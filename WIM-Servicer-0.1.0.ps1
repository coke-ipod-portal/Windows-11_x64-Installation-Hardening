<#
PSScriptInfo
.VERSION 0.1.0
.AUTHOR Alex Eska (pseudonym)
.TAGS wpbt, wim, dism, mdm, privacy, hardening
.EXTERNALMODULEDEPENDENCIES
.REQUIREDSCRIPTS
.EXTERNALSCRIPTDEPENDENCIES
.PRIVATEDATA
#>
#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
.SYNOPSIS
    Service one offline Windows installation WIM index.
.DESCRIPTION
    By explicit opt-in only, writes the UNVERIFIED DisableWpbtExecution value;
    otherwise leaves it unchanged. Also writes selected machine policy values.
    This does not create local Group Policy
    objects, guarantee policy enforcement, or block every enrollment or AI path.
    Review README.md and the policy catalog before use. Test a disposable image.
    A commit requires -WorkingCopyPath naming a new WIM destination; the source
    image is copied and hash-verified before servicing, and DISM commits only to
    that working copy. In-place source-image commits are refused.
    -WhatIf previews without creating a log, backup, copy, mount, or registry changes.
    -Discard performs real servicing but discards the mounted changes.
.EXAMPLE
    .\WIM-Servicer-0.1.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -WhatIf
.EXAMPLE
    .\WIM-Servicer-0.1.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup
.EXAMPLE
    .\WIM-Servicer-0.1.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\test.wim -Discard
.NOTES
    Windows PowerShell 5.1 Desktop x64 on Windows, elevated; DISM must support
    the target image. Registry readback verifies data, not feature effectiveness.
    A failed or interrupted DISM operation may require manual recovery; restore
    from an independent backup when in doubt. See README.md for risks and sources.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'OfflineImage')]
param(

    [Parameter(Mandatory = $false, Position = 0, HelpMessage = 'Specify the .wim file to mount when invoking the servicing operation', ParameterSetName = 'OfflineImage')]
    [ValidateNotNullOrEmpty()]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string] $ImageFile,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional new WIM path to copy the source to and service; destination must not exist.', ParameterSetName = 'OfflineImage')]
    [string] $WorkingCopyPath,

    [Parameter(Mandatory = $false, Position = 1, HelpMessage = 'Image index to service (1-based). 0 = list and prompt.', ParameterSetName = 'OfflineImage')]
    [ValidateRange(0, 2147483647)]
    [int] $Index = 0,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional mount directory (must be empty).', ParameterSetName = 'OfflineImage')]
    [string] $MountDir,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional empty local DISM scratch directory.', ParameterSetName = 'OfflineImage')]
    [string] $ScratchDir,

    [Parameter(Mandatory = $false, HelpMessage = 'Copy WIM to .bak before modifying.', ParameterSetName = 'OfflineImage')]
    [switch] $Backup,

    [Parameter(Mandatory = $false, HelpMessage = 'Discard changes instead of committing (test mode).', ParameterSetName = 'OfflineImage')]
    [switch] $Discard,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip Edge policies.', ParameterSetName = 'OfflineImage')]
    [switch] $SkipEdge,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip Windows AI policies.', ParameterSetName = 'OfflineImage')]
    [switch] $SkipWindowsAI,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip privacy/telemetry policies.', ParameterSetName = 'OfflineImage')]
    [switch] $SkipPrivacy,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip anti-MDM policies.', ParameterSetName = 'OfflineImage')]
    [switch] $SkipAntiMDM,

    [Parameter(Mandatory = $false, HelpMessage = 'Explicitly opt in to the UNVERIFIED W1-0157 autoWorkplaceJoin policy value; no effectiveness claim is made.', ParameterSetName = 'OfflineImage') ]
    [switch] $EnableUnverifiedWorkplaceJoinValue,

    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to writing the UNVERIFIED DisableWpbtExecution DWORD value; presence does not prove WPBT suppression.', ParameterSetName = 'OfflineImage')]
    [switch] $EnableUnverifiedWpbtValue,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip hardening policies.', ParameterSetName = 'OfflineImage')]
    [switch] $SkipHardening,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip Windows Update policies.', ParameterSetName = 'OfflineImage')]
    [switch] $SkipWindowsUpdate,

    [Parameter(Mandatory = $false, HelpMessage = 'Omit the Store automatic app-update restriction; existing policy is not cleared.', ParameterSetName = 'OfflineImage')]
    [switch] $SkipStoreAutoUpdate,

    [Parameter(Mandatory = $false, HelpMessage = 'AllowTelemetry value 0, 1, or 3 (default 0).', ParameterSetName = 'OfflineImage')]
    [ValidateSet(0, 1, 3)]
    [int] $AllowTelemetryValue = 0,

    [Parameter(Mandatory = $false, HelpMessage = 'Delivery Optimization mode (default 0 = HTTP only).', ParameterSetName = 'OfflineImage')]
    [ValidateSet(0, 1, 2, 3, 99, 100)]
    [int] $DODownloadMode = 0,

    [Parameter(Mandatory = $false, HelpMessage = 'Feature-update deferral in days (default 30).', ParameterSetName = 'OfflineImage')]
    [ValidateRange(0, 365)]
    [int] $DeferFeatureDays = 30,

    [Parameter(Mandatory = $false, HelpMessage = 'Quality-update deferral in days (default 0).', ParameterSetName = 'OfflineImage')]
    [ValidateRange(0, 30)]
    [int] $DeferQualityDays = 0,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional feature-update pin, e.g. 24H2.', ParameterSetName = 'OfflineImage')]
    [ValidateScript({ [string]::IsNullOrEmpty($_) -or $_ -match '^\d{2}H[12]$' })]
    [string] $TargetReleaseVersionInfo,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional log file path.')]
    [string] $LogPath,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional expected SHA-256 of the source image. If supplied, the script refuses to service the image when its computed hash differs (Part 11 step 1).', ParameterSetName = 'OfflineImage')]
    [ValidateScript({ if ([string]::IsNullOrEmpty($_)) { return $true }; if ($_ -match '^[0-9a-fA-F]{64}$') { return $true }; throw 'ReferenceSha256 must be a 64-character hexadecimal SHA-256 value.' })]
    [string] $ReferenceSha256,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional evidence-manifest path (JSON-lines). Written once, never overwritten. Emitted only on non-WhatIf runs (Part 11 step 9).', ParameterSetName = 'OfflineImage')]
    [string] $EvidenceManifestPath,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip post-write verification (not recommended).', ParameterSetName = 'OfflineImage')]
    [switch] $SkipVerification,

    [Parameter(Mandatory = $false, HelpMessage = 'No longer supported: backups are never overwritten.', ParameterSetName = 'OfflineImage')]
    [switch] $Force,

    [Parameter(Mandatory = $true, ParameterSetName = 'LiveRemediation', HelpMessage = 'Choose one live local-remediation phase; live execution is currently fail-closed pending unified dispatch validation.')]
    [ValidateSet('Inventory', 'Plan', 'Apply', 'ReEnrollmentReduction', 'Verify', 'Rollback')]
    [string] $Phase,

    [Parameter(ParameterSetName = 'LiveRemediation')]
    [ValidateNotNullOrEmpty()]
    [string] $OutputDirectory,

    [Parameter(ParameterSetName = 'LiveRemediation')]
    [ValidateNotNullOrEmpty()]
    [string] $PlanPath,

    [Parameter(ParameterSetName = 'LiveRemediation')]
    [ValidatePattern('^[0-9a-fA-F]{64}$')]
    [string] $PlanHash,

    [Parameter(ParameterSetName = 'LiveRemediation')]
    [switch] $BreakGlassLocalAdminAvailable,

    [Parameter(ParameterSetName = 'LiveRemediation')]
    [switch] $BitLockerRecoveryKeyAvailable,

    [Parameter(ParameterSetName = 'LiveRemediation')]
    [switch] $RiskGateOverride,

    [Parameter(ParameterSetName = 'LiveRemediation')]
    [ValidateSet('AuthorizedIRPlan', 'DisposableLab', 'OtherDocumentedReason')]
    [string] $RiskGateOverrideReason,

    [Parameter(ParameterSetName = 'LiveRemediation')]
    [ValidateNotNullOrEmpty()]
    [string[]] $Selection,

    [Parameter(ParameterSetName = 'LiveRemediation')]
    [ValidateNotNullOrEmpty()]
    [string] $InventoryPath,

    [Parameter(ParameterSetName = 'LiveRemediation')]
    [switch] $SkipCertificateInventory,

    [Parameter(ParameterSetName = 'LiveRemediation')]
    [switch] $SkipEventLogExport,

    [Parameter(ParameterSetName = 'LiveRemediation')]
    [switch] $IncludeIncidentIdentifiers
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Script state (for cleanup in finally)
# ---------------------------------------------------------------------------
$script:LogPathResolved = $null
$script:MountDirPath = $null
$script:MountDirCreatedByScript = $false
$script:ScratchDirPath = $null
$script:Mounted = $false
$script:MountAttempted = $false
$script:MountResidueDetected = $false
$script:SystemHiveLoaded = $false
$script:SoftwareHiveLoaded = $false
$script:Committed = $false
$script:CommitAttempted = $false
$script:DiscardAttempted = $false
$script:ExitCode = 0
$script:SourceSha256 = $null
$script:SourceImageFile = $null
$script:WorkingCopyPathResolved = $null
$script:WorkingCopyHashVerified = $false
$script:EvidenceRows = [System.Collections.ArrayList]::new()
$script:NestedWs2PhaseResults = [System.Collections.ArrayList]::new()
$script:WpbtEvidence = $null
# Rows whose catalogue label is UNVERIFIED. Populated by Get-PolicyCatalog and
# disclosed in the plan/preview, the log and the evidence envelope so an operator
# cannot write an unverified value without being told.
$script:CatalogueUnverifiedRows = [System.Collections.ArrayList]::new()
$script:CatalogueRowsRequiringBeforeFirstBoot = 0
$script:CatalogueRowsWithRuntimeGate = 0
$script:FinalImageSha256 = $null
$script:ManifestPathResolved = $null
$script:EvidenceManifestWritten = $false
$script:WriteSuccess = 0
$script:WriteFailed = 0
$script:VerifyPassed = 0
$script:VerifyFailed = 0
$script:StartTime = Get-Date
$runId = [guid]::NewGuid().ToString('N')
$script:SystemHiveName = 'OWH_SYS_' + $runId
$script:SoftwareHiveName = 'OWH_SOFT_' + $runId
$script:RegExe = Join-Path $env:SystemRoot 'System32\reg.exe'
$script:DismExe = Join-Path $env:SystemRoot 'System32\dism.exe'

# ---------------------------------------------------------------------------
# Functions
# ---------------------------------------------------------------------------
function Write-StatusLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string] $Message,

        [Parameter(Mandatory = $false)]
        [ValidateSet('Info', 'Warning', 'Error', 'Success', 'Verbose')]
        [string] $Level = 'Info'
    )

    $timestamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $line = "[$timestamp] [$Level] $Message"

    switch ($Level) {
        'Warning'  { Write-Host $line -ForegroundColor Yellow }
        'Error'    { Write-Host $line -ForegroundColor Red }
        'Success'  { Write-Host $line -ForegroundColor Green }
        'Verbose'  { Write-Verbose $line }
        default    { Write-Host $line }
    }

    if (-not [string]::IsNullOrEmpty($script:LogPathResolved)) {
        try {
            Add-FileLine -Path $script:LogPathResolved -Line $line
        }
        catch {
            # Logging must never break servicing; warn once to console only.
            Write-Host "[$timestamp] [Warning] Could not write to log file '$($script:LogPathResolved)': $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
}

function Get-FileSystemProviderPath {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $Path)

    # Translate PowerShell-only drives before passing paths to .NET and DISM.
    # Reject other providers instead of interpreting their internal paths as
    # filesystem paths. Translation does not resolve physical aliases/reparse points.
    $provider = $null
    $drive = $null
    $result = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$drive)
    if ($null -eq $provider -or $provider.Name -ne 'FileSystem') {
        throw "Path must use the FileSystem provider: '$Path'."
    }
    return $result
}

function Assert-WindowsHost {
    [CmdletBinding()]
    param()

    # NOTE: Do NOT reference $PSEdition here. It does not exist in Windows PowerShell 5.1,
    # and under Set-StrictMode -Version Latest referencing it throws. Use .NET OS detection
    # (works identically on 5.1 and 7.x) plus $PSVersionTable.Platform hashtable access (safe).
    $windowsHost = $false
    if ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT) {
        $windowsHost = $true
    }
    else {
        try {
            $platform = $PSVersionTable.Platform
        }
        catch {
            $platform = $null
        }
        if ($platform -eq 'Win32NT') {
            $windowsHost = $true
        }
    }

    if (-not $windowsHost) {
        throw 'Microsoft Windows is required to run Disable-WpbtExecution (DISM.exe and reg.exe are Windows-only).'
    }
}

function Assert-Administrator {
    [CmdletBinding()]
    param()

    $principal = [System.Security.Principal.WindowsPrincipal][System.Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Elevated (Administrator) permissions are required to run Disable-WpbtExecution. Start PowerShell with "Run as administrator".'
    }
}

function Assert-NativeArgumentFragment {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [AllowNull()]
        [AllowEmptyString()]
        [string[]] $ArgumentList
    )

    # Windows PowerShell 5.1 does not quote native arguments. It joins the parsed
    # arguments into one space-separated command line, which the target program then
    # re-splits with the C runtime / CommandLineToArgvW rules. Each fragment must
    # therefore re-parse as exactly one token. Backslashes immediately before a double
    # quote are escape characters for that parser, so a fragment whose trailing quote
    # is backslash-escaped (for example a quoted path ending in '\') would absorb the
    # next argument; empty arguments are dropped outright. See README.md for sources.
    if ($null -eq $ArgumentList) { return }
    for ($argumentIndex = 0; $argumentIndex -lt $ArgumentList.Count; $argumentIndex++) {
        $fragment = $ArgumentList[$argumentIndex]
        if ($null -eq $fragment) {
            throw "Native argument $argumentIndex is null; pass an explicit string."
        }
        if ($fragment.Length -eq 0) {
            throw "Native argument $argumentIndex is empty; Windows PowerShell 5.1 drops empty native arguments, so the argument list would shift."
        }

        $inQuotes = $false
        $tokenCount = 0
        $position = 0
        $length = $fragment.Length
        while ($position -lt $length) {
            $character = $fragment[$position]
            if ($character -eq [char]32 -or $character -eq [char]9) {
                $position++
                continue
            }
            $tokenCount++
            while ($position -lt $length) {
                $character = $fragment[$position]
                if ($character -eq [char]92) {
                    $backslashes = 0
                    while ($position -lt $length -and $fragment[$position] -eq [char]92) {
                        $backslashes++
                        $position++
                    }
                    if ($position -lt $length -and $fragment[$position] -eq [char]34) {
                        if (($backslashes % 2) -eq 1) {
                            throw "Native argument $argumentIndex ('$fragment') contains a backslash-escaped double quote; it cannot re-parse as one token."
                        }
                        $inQuotes = -not $inQuotes
                        $position++
                    }
                    continue
                }
                if ($character -eq [char]34) {
                    $inQuotes = -not $inQuotes
                    $position++
                    continue
                }
                if (-not $inQuotes -and ($character -eq [char]32 -or $character -eq [char]9)) {
                    break
                }
                $position++
            }
        }

        if ($inQuotes) {
            throw "Native argument $argumentIndex ('$fragment') has an unmatched double quote; the fragment would absorb later arguments."
        }
        if ($tokenCount -ne 1) {
            throw "Native argument $argumentIndex ('$fragment') parses as $tokenCount tokens; each native argument must parse as exactly one token. Wrap a value containing spaces in embedded double quotes."
        }
    }
}

function Format-NativeArgumentForLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [AllowNull()]
        [string[]] $ArgumentList
    )
    foreach ($argument in @($ArgumentList)) {
        if ($null -eq $argument) { continue }
        if ($argument -match '\s') {
            '"' + ($argument -replace '"', '\"') + '"'
        }
        else {
            $argument
        }
    }
}

function Invoke-NativeCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string] $FilePath,

        [Parameter(Mandatory = $false)]
        [string[]] $ArgumentList = @(),

        [Parameter(Mandatory = $true)]
        [string] $Description
    )

    Assert-NativeArgumentFragment -ArgumentList $ArgumentList
    Write-StatusLog "Running: $Description" -Level Verbose
    $logArguments = Format-NativeArgumentForLog -ArgumentList $ArgumentList
    Write-StatusLog "  $FilePath $logArguments" -Level Verbose

    # In Windows PowerShell 5.1 native stderr may become a terminating error
    # when redirected by a caller using Stop. Inspect the process exit code instead.
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) { throw "Native executable not found: '$FilePath'." }
    $savedPreference = $ErrorActionPreference
    $global:LASTEXITCODE = $null
    try {
        $ErrorActionPreference = 'Continue'
        & $FilePath @ArgumentList
        $code = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = $savedPreference }
    if ($null -eq $code) { throw "$Description did not return an exit code; the process may not have started." }
    if ($code -ne 0) {
        throw "$Description failed with exit code $code ($FilePath $logArguments). See DISM/reg output above and C:\Windows\Logs\Dism\dism.log."
    }
}

function Get-ImageIndexList {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string] $WimPath
    )

    Write-StatusLog "Listing images in '$WimPath' ..."
    Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @('/Get-ImageInfo', "/ImageFile:`"$WimPath`"") -Description 'DISM /Get-ImageInfo'
}

function Test-ImageIndexValid {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string] $WimPath,

        [Parameter(Mandatory = $true)]
        [int] $ImageIndex
    )

    # DISM returns non-zero for an invalid index. Display its detailed information
    # to the host for manual review without leaking it into the function result.
    # Do not parse localized text or treat a successful query as target validation.
    Write-StatusLog "Validating and displaying details for index $ImageIndex ..."
    try {
        Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @('/Get-ImageInfo', "/ImageFile:`"$WimPath`"", "/Index:$ImageIndex") -Description "DISM /Get-ImageInfo index $ImageIndex" | Out-Host
    }
    catch {
        throw "Could not validate image index $ImageIndex for '$WimPath': $($_.Exception.Message)"
    }
}

function Resolve-ImageIndex {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)]
        [string] $WimPath,

        [Parameter(Mandatory = $true)]
        [int] $RequestedIndex
    )

    Get-ImageIndexList -WimPath $WimPath | Out-Host

    if ($RequestedIndex -gt 0) {
        Test-ImageIndexValid -WimPath $WimPath -ImageIndex $RequestedIndex
        return $RequestedIndex
    }

    # Interactive fallback: redirected stdin is rejected, but this check is not a general host-interactivity test.
    if ([System.Console]::IsInputRedirected) {
        throw 'No -Index was supplied and stdin is redirected (non-interactive). Supply -Index explicitly.'
    }

    for ($attempt = 1; $attempt -le 3; $attempt++) {
        $answer = Read-Host "Specify the index of the image on which to perform the disable operation (attempt $attempt of 3)"
        $parsed = 0
        if ([int]::TryParse($answer, [ref]$parsed) -and $parsed -ge 1) {
            try {
                Test-ImageIndexValid -WimPath $WimPath -ImageIndex $parsed
                return $parsed
            }
            catch {
                Write-StatusLog $_.Exception.Message -Level Warning
            }
        }
        else {
            Write-StatusLog "Invalid index '$answer'. Enter a positive 32-bit integer shown in the list above." -Level Warning
        }
    }

    throw 'Could not determine a valid image index after 3 attempts. Supply -Index explicitly.'
}

function Get-ServicerFileHash {
    # Why not Get-FileHash: it is a ShouldProcess cmdlet. With -WhatIf (or an inherited
    # $WhatIfPreference) it emits NOTHING, so `(Get-FileHash ...).Hash` throws
    # "The property 'Hash' cannot be found on this object" and the preview dies before it
    # can prove anything (observed in the preview gate, CI run 49078609624). Hashing is a
    # read: -WhatIf suppresses writes, not reads.
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Get-ServicerFileHash: path not found: $Path"
    }
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $digest = $sha.ComputeHash($stream) }
        finally { $sha.Dispose() }
    }
    finally {
        $stream.Dispose()
    }
    # Same casing as Get-FileHash -Algorithm SHA256 so downstream comparisons are unchanged.
    return ([System.BitConverter]::ToString($digest) -replace '-', '').ToUpperInvariant()
}

function Test-WimContainer {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string] $LiteralPath
    )

    # Windows Imaging Format (WIM / ESD / SWM) containers begin at offset 0 with an
    # 8-byte signature "MSWIM\0\0\0" (0x4D 0x53 0x57 0x49 0x4D 0x00 0x00 0x00).
    # SOURCED (WS1-FORMAT-INSPECT-001): Microsoft _WIMHEADER_V1_PACKED ImageTag[8]
    # == "MSWIM\0\0". ESD and the first SWM segment share this exact signature, so a
    # matching signature proves a WIM-family container, NOT a specific variant. This
    # inspection complements (does not replace) the extension check, satisfying
    # Part 11 step 2 (detect format by inspection, not by extension alone).
    $magic = [byte[]] @(0x4D, 0x53, 0x57, 0x49, 0x4D, 0x00, 0x00, 0x00)
    $buffer = New-Object 'byte[]' 8
    $stream = $null
    $byteLength = 0
    try {
        $stream = [System.IO.File]::OpenRead($LiteralPath)
        $byteLength = $stream.Length
        if ($byteLength -lt 8) {
            return [pscustomobject]@{
                LiteralPath = $LiteralPath; ByteLength = $byteLength; MagicBytes = ''
                IsWimFamily = $false; Reason = 'File is shorter than the 8-byte WIM header signature.'
            }
        }
        $read = $stream.Read($buffer, 0, 8)
        if ($read -ne 8) {
            return [pscustomobject]@{
                LiteralPath = $LiteralPath; ByteLength = $byteLength; MagicBytes = ''
                IsWimFamily = $false; Reason = 'Could not read the first 8 bytes of the file.'
            }
        }
    }
    catch {
        throw "Could not read '$LiteralPath' for WIM header inspection: $($_.Exception.Message)"
    }
    finally {
        if ($null -ne $stream) { $stream.Dispose() }
    }

    $match = $true
    $hex = New-Object 'System.Text.StringBuilder'
    for ($i = 0; $i -lt 8; $i++) {
        $null = $hex.Append($buffer[$i].ToString('X2'))
        if ($buffer[$i] -ne $magic[$i]) { $match = $false }
    }

    return [pscustomobject]@{
        LiteralPath = $LiteralPath
        ByteLength  = $byteLength
        MagicBytes  = $hex.ToString()
        IsWimFamily = $match
        Reason      = if ($match) { '' } else { "Signature '$($hex.ToString())' does not match the WIM-family '4D5357494D000000'." }
    }
}

function Get-OfflineNestedWs2PhaseResults {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][bool] $RunCompleted,
        [Parameter(Mandatory = $true)][bool] $Committed,
        [Parameter(Mandatory = $true)][bool] $Discarded,
        [Parameter(Mandatory = $true)][bool] $VerificationEnabled,
        [Parameter(Mandatory = $true)][bool] $VerificationPassed,
        [Parameter(Mandatory = $true)][bool] $SourceHashRecorded,
        [Parameter(Mandatory = $true)][bool] $WorkingCopyHashVerified,
        [Parameter(Mandatory = $true)][bool] $HivesUnloaded,
        [Parameter(Mandatory = $true)][bool] $MountClean,
        [Parameter(Mandatory = $true)][bool] $RecoverySourceAvailable
    )
    $inventoryStatus = if ($RunCompleted) { 'Inventoried' } else { 'Blocked' }
    $planStatus = if ($RunCompleted) { 'Planned' } else { 'Blocked' }
    $configurationStatus = if ($Committed) { 'Applied' } elseif ($Discarded) { 'NotApplicable' } else { 'Blocked' }
    $verifyStatus = if (-not $VerificationEnabled) { 'Blocked' } elseif ($VerificationPassed) { 'Verified' } else { 'Blocked' }
    $rollbackStatus = if ($Discarded) { 'Discarded' } elseif ($Committed) { 'NotApplicable' } else { 'Blocked' }
    $offlineRiskChecks = [ordered]@{
        source_hash_recorded = $SourceHashRecorded
        working_copy_hash_verified = $WorkingCopyHashVerified
        hive_cleanup_complete = $HivesUnloaded
        mount_cleanup_complete = $MountClean
        verification_passed = [bool]($VerificationEnabled -and $VerificationPassed)
        commit_or_discard_resolved = [bool]($Committed -or $Discarded)
        recovery_source_available = $RecoverySourceAvailable
    }
    $offlineRiskBlockers = @($offlineRiskChecks.GetEnumerator() | Where-Object { -not $_.Value } | ForEach-Object { $_.Key })
    $riskGateStatus = if ($RunCompleted -and $offlineRiskBlockers.Count -eq 0) { 'Planned' } else { 'Blocked' }
    $riskGateReason = if ($RunCompleted -and $offlineRiskBlockers.Count -eq 0) {
        'Offline image-risk checks passed for source integrity, working-copy integrity, hive/mount cleanup, verification, disposition, and recovery source. Live sign-in, tenant, network, and EDR risks remain unassessable offline.'
    }
    elseif ($offlineRiskBlockers.Count -gt 0) {
        'Offline image-risk gate blocked; checks not satisfied: ' + ($offlineRiskBlockers -join ', ') + '. Live sign-in, tenant, network, and EDR risks remain unassessable offline.'
    }
    else {
        'Offline image-risk gate blocked because the servicing run did not complete. Live sign-in, tenant, network, and EDR risks remain unassessable offline.'
    }
    return @(
        [pscustomobject]@{ phase = 'Inventory'; status = $inventoryStatus; reason = if ($RunCompleted) { 'Finite offline file and hive inventories ran; no live join, service, current-user, or token state was simulated.' } else { 'Servicing did not complete; inventory completeness is unknown.' } },
        [pscustomobject]@{ phase = 'Plan'; status = $planStatus; reason = if ($RunCompleted) { 'Image policy catalogue was selected for this offline image; no incident-specific enrollment was selected.' } else { 'No complete offline plan result is available because servicing did not complete.' } },
        [pscustomobject]@{ phase = 'RiskGate'; status = $riskGateStatus; reason = $riskGateReason; checks = $offlineRiskChecks },
        [pscustomobject]@{ phase = 'ArtifactRemoval'; status = 'Blocked'; reason = 'WS1 never automatically removes provisioning packages, enrollment leftovers, certificates, or persistence findings; no live enrollment linkage exists offline.' },
        [pscustomobject]@{ phase = 'ReEnrollmentReduction'; status = $configurationStatus; reason = if ($Committed) { 'Only the configured offline policy catalogue was committed; it does not guarantee future enrollment prevention.' } elseif ($Discarded) { 'Policy writes were made only in the temporary mount and then discarded; no serviced-image policy state remains.' } else { 'No committed configuration result is available.' } },
        [pscustomobject]@{ phase = 'Verify'; status = $verifyStatus; reason = if ($VerificationPassed) { 'Configured values were reread before unload; runtime/OOBE behavior remains unverified.' } elseif (-not $VerificationEnabled) { 'Value verification was explicitly skipped.' } else { 'Verification did not pass or the run did not complete.' } },
        [pscustomobject]@{ phase = 'Rollback'; status = $rollbackStatus; reason = if ($Discarded) { 'Mounted changes were discarded; this does not restore any live endpoint state.' } elseif ($Committed) { 'No rollback was performed; use the verified backup/working copy recovery procedure if needed.' } else { 'Rollback outcome is unknown because servicing did not complete.' } }
    )
}

function Write-EvidenceManifest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $ManifestPath,
        [Parameter(Mandatory = $true)][hashtable] $Run
    )

    # JSON-lines evidence manifest (Part 11 step 9): one JSON object per line.
    # Line 1 is the run envelope; subsequent lines are per-setting before/after
    # records. UTF-8 without BOM, LF line endings, to match the repository
    # convention and the JSON-lines spec. Writes never overwrite (caller has
    # already confirmed the path is absent via CreateNew semantics).
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $null = $lines.Add(($Run | ConvertTo-Json -Compress -Depth 4))

    foreach ($row in $script:EvidenceRows) {
        $record = [ordered]@{
            kind        = 'setting'
            hive        = $row.Hive
            path        = $row.Path
            name        = $row.Name
            type        = $row.Type
            desired     = $row.Desired
            before      = $row.Before
            before_kind = $row.BeforeKind
            after       = $row.After
            after_kind  = $row.AfterKind
            passed      = $row.Passed
            # Reviewable origin for the written value: catalogue id, CLAIMS.csv anchors,
            # evidence label and the runtime validation still owed. Without these the
            # manifest would record bytes with no traceable justification.
            catalogue_id      = $row.CatalogueId
            claims            = $row.Claims
            evidence_label    = $row.Label
            goal              = $row.Goal
            runtime_validation = $row.RuntimeValidation
            still_needs_runtime_validation = $true
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    foreach ($phaseResult in $script:NestedWs2PhaseResults) {
        $record = [ordered]@{
            kind = 'nested_ws2_phase'
            phase = $phaseResult.phase
            status = $phaseResult.status
            reason = $phaseResult.reason
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    if ($null -ne $script:WpbtEvidence) {
        $w = $script:WpbtEvidence
        $record = [ordered]@{
            kind        = 'setting'
            hive        = $w.Hive
            path        = $w.Path
            name        = $w.Name
            type        = $w.Type
            desired     = $w.Desired
            before      = $w.Before
            before_kind = $w.BeforeKind
            after       = $w.After
            after_kind  = $w.AfterKind
            passed      = $w.Passed
            note        = $w.Note
            catalogue_id       = 'WPBT-DISABLEWPBTEXECUTION'
            claims             = @('C-0012')
            evidence_label     = 'UNVERIFIED'
            goal               = 'G5'
            runtime_validation = 'R7 human gate: value presence only; WPBT suppression is not proven by any readback.'
            still_needs_runtime_validation = $true
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    $enc = New-Object System.Text.UTF8Encoding($false)
    $sw = $null
    $tempPath = $null
    try {
        # Write the complete JSONL document to a sibling temporary file, then move the
        # finished file over the path reserved with CreateNew. A mid-write failure leaves
        # only a temporary file; the reserved target is never presented as a complete
        # manifest.
        $manifestDir = [System.IO.Path]::GetDirectoryName($ManifestPath)
        $manifestName = [System.IO.Path]::GetFileName($ManifestPath)
        $tempPath = [System.IO.Path]::Combine($manifestDir, ($manifestName + '.tmp-' + [guid]::NewGuid().ToString('N')))
        $sw = New-Object System.IO.StreamWriter($tempPath, $false, $enc)
        foreach ($line in $lines) {
            $sw.Write($line)
            $sw.Write([char]10)
        }
        $sw.Dispose()
        $sw = $null
        if (Test-Path -LiteralPath $ManifestPath -PathType Leaf) {
            [System.IO.File]::Replace($tempPath, $ManifestPath, $null)
        }
        else {
            [System.IO.File]::Move($tempPath, $ManifestPath)
        }
        $tempPath = $null
    }
    finally {
        if ($null -ne $sw) { $sw.Dispose() }
        if ($null -ne $tempPath -and (Test-Path -LiteralPath $tempPath -PathType Leaf)) {
            Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Get-OfflineScheduledTaskInventory {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $TaskRoot)

    if (-not (Test-Path -LiteralPath $TaskRoot -PathType Container)) {
        throw "Scheduled-task directory does not exist: '$TaskRoot'."
    }

    $rootItem = Get-Item -LiteralPath $TaskRoot -Force -ErrorAction Stop
    if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Scheduled-task root must not be a reparse point: '$TaskRoot'."
    }

    $results = New-Object 'System.Collections.Generic.List[object]'
    $pending = New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push($rootItem.FullName)
    $maximumBytes = 1MB

    while ($pending.Count -gt 0) {
        $directory = $pending.Pop()
        try {
            $children = @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop)
        }
        catch {
            $results.Add([pscustomobject]@{
                TaskFile = $directory; TaskUri = ''; Principal = ''; ActionTypes = ''
                Commands = ''; Arguments = ''; WorkingDirectories = ''; TriggerCount = 0
                Status = 'EnumerationError'; Error = $_.Exception.Message
            })
            continue
        }

        foreach ($child in $children) {
            if (($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                $results.Add([pscustomobject]@{
                    TaskFile = $child.FullName; TaskUri = ''; Principal = ''; ActionTypes = ''
                    Commands = ''; Arguments = ''; WorkingDirectories = ''; TriggerCount = 0
                    Status = 'SkippedReparsePoint'; Error = 'Not traversed; inspect target separately.'
                })
                continue
            }
            if ($child.PSIsContainer) {
                $pending.Push($child.FullName)
                continue
            }

            if ($child.Length -gt $maximumBytes) {
                $results.Add([pscustomobject]@{
                    TaskFile = $child.FullName; TaskUri = ''; Principal = ''; ActionTypes = ''
                    Commands = ''; Arguments = ''; WorkingDirectories = ''; TriggerCount = 0
                    Status = 'SkippedOversize'; Error = "File exceeds $maximumBytes byte limit."
                })
                continue
            }

            $reader = $null
            try {
                $settings = New-Object System.Xml.XmlReaderSettings
                $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
                $settings.XmlResolver = $null
                $settings.MaxCharactersInDocument = $maximumBytes
                $reader = [System.Xml.XmlReader]::Create($child.FullName, $settings)
                $document = New-Object System.Xml.XmlDocument
                $document.XmlResolver = $null
                $document.Load($reader)
                if ($null -eq $document.DocumentElement -or $document.DocumentElement.LocalName -ne 'Task') {
                    throw 'XML document root is not a Task element.'
                }

                $uriNode = $document.SelectSingleNode("//*[local-name()='Task']/*[local-name()='RegistrationInfo']/*[local-name()='URI']")
                $principalNode = $document.SelectSingleNode("//*[local-name()='Task']/*[local-name()='Principals']/*[local-name()='Principal']/*[local-name()='UserId' or local-name()='GroupId' or local-name()='LogonType']")
                $triggerNodes = $document.SelectNodes("//*[local-name()='Task']/*[local-name()='Triggers']/*")
                $actionNodes = $document.SelectNodes("//*[local-name()='Task']/*[local-name()='Actions']/*")
                $actionTypes = New-Object 'System.Collections.Generic.List[string]'
                $commands = New-Object 'System.Collections.Generic.List[string]'
                $arguments = New-Object 'System.Collections.Generic.List[string]'
                $workingDirectories = New-Object 'System.Collections.Generic.List[string]'
                foreach ($action in $actionNodes) {
                    $actionTypes.Add($action.LocalName)
                    foreach ($tuple in @(
                        @{ Name = 'Command'; List = $commands },
                        @{ Name = 'Arguments'; List = $arguments },
                        @{ Name = 'WorkingDirectory'; List = $workingDirectories }
                    )) {
                        $node = $action.SelectSingleNode("./*[local-name()='$($tuple.Name)']")
                        if ($null -ne $node) { $tuple.List.Add($node.InnerText) }
                    }
                }
                $results.Add([pscustomobject]@{
                    TaskFile = $child.FullName
                    TaskUri = if ($null -ne $uriNode) { $uriNode.InnerText } else { '' }
                    Principal = if ($null -ne $principalNode) { $principalNode.InnerText } else { '' }
                    ActionTypes = ($actionTypes -join ' | ')
                    Commands = ($commands -join ' | ')
                    Arguments = ($arguments -join ' | ')
                    WorkingDirectories = ($workingDirectories -join ' | ')
                    TriggerCount = $triggerNodes.Count
                    Status = 'Parsed'
                    Error = ''
                })
            }
            catch {
                $results.Add([pscustomobject]@{
                    TaskFile = $child.FullName; TaskUri = ''; Principal = ''; ActionTypes = ''
                    Commands = ''; Arguments = ''; WorkingDirectories = ''; TriggerCount = 0
                    Status = 'ParseError'; Error = $_.Exception.Message
                })
            }
            finally {
                if ($null -ne $reader) { $reader.Dispose() }
            }
        }
    }

    return $results.ToArray()
}

function Get-OfflineRegistryKeyMetadataSnapshot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $KeyPath,
        [ValidateRange(1, 8192)][int] $MaximumValues = 8192
    )

    $registryPath = "$HiveName\$KeyPath"
    $key = $null
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($registryPath, $false)
        if ($null -eq $key) {
            return [pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; ValueName = ''
                Kind = ''; Status = 'MissingOrInaccessible'; Error = 'Not found or access could not be confirmed.'
            }
        }

        $valueNames = @($key.GetValueNames())
        $totalValues = $valueNames.Count
        $valuesLimited = $totalValues -gt $MaximumValues
        if ($valuesLimited) { $valueNames = @($valueNames | Select-Object -First $MaximumValues) }
        if ($valueNames.Count -eq 0) {
            return [pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; ValueName = ''
                Kind = ''; Status = 'KeyEmpty'; Error = ''
            }
        }

        $records = New-Object 'System.Collections.Generic.List[object]'
        foreach ($valueName in $valueNames) {
            $kind = $key.GetValueKind($valueName)
            $records.Add([pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; ValueName = $valueName
                Kind = $kind.ToString(); Status = 'Read'; Error = ''
            })
        }
        if ($valuesLimited) {
            $records.Add([pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; ValueName = ''
                Kind = ''; Status = 'LimitReached'
                Error = "Value limit $MaximumValues reached; $totalValues names were present."
            })
        }
        return $records.ToArray()
    }
    catch {
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $KeyPath; ValueName = ''
            Kind = ''; Status = 'ReadError'; Error = $_.Exception.Message
        }
    }
    finally {
        if ($null -ne $key) { $key.Close() }
    }
}

function Get-OfflineRegistryKeySnapshot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $KeyPath,
        [ValidateRange(1, 8192)][int] $MaximumValues = 8192
    )

    $registryPath = "$HiveName\$KeyPath"
    $key = $null
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($registryPath, $false)
        if ($null -eq $key) {
            return [pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; ValueName = ''
                Kind = ''; Data = $null; Status = 'MissingOrInaccessible'; Error = 'Not found or access could not be confirmed.'
            }
        }

        $valueNames = @($key.GetValueNames())
        $totalValues = $valueNames.Count
        $valuesLimited = $totalValues -gt $MaximumValues
        if ($valuesLimited) { $valueNames = @($valueNames | Select-Object -First $MaximumValues) }
        if ($valueNames.Count -eq 0) {
            return [pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; ValueName = ''
                Kind = ''; Data = $null; Status = 'KeyEmpty'; Error = ''
            }
        }

        $records = New-Object 'System.Collections.Generic.List[object]'
        foreach ($valueName in $valueNames) {
            $kind = $key.GetValueKind($valueName)
            $data = $key.GetValue($valueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $records.Add([pscustomobject]@{
                HiveName = $HiveName
                KeyPath = $KeyPath
                ValueName = $valueName
                Kind = $kind.ToString()
                Data = $data
                Status = 'Read'
                Error = ''
            })
        }
        if ($valuesLimited) {
            $records.Add([pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; ValueName = ''
                Kind = ''; Data = $totalValues; Status = 'LimitReached'
                Error = "Value limit $MaximumValues reached; $totalValues names were present."
            })
        }
        return $records.ToArray()
    }
    catch {
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $KeyPath; ValueName = ''
            Kind = ''; Data = $null; Status = 'ReadError'; Error = $_.Exception.Message
        }
    }
    finally {
        if ($null -ne $key) { $key.Close() }
    }
}

function Get-OfflineRegistrySubKeySnapshot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $KeyPath,
        [ValidateRange(1, 8192)][int] $MaximumSubKeys = 256
    )

    $registryPath = "$HiveName\$KeyPath"
    $key = $null
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($registryPath, $false)
        if ($null -eq $key) {
            return [pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; SubKeyName = ''
                Status = 'MissingOrInaccessible'; Error = 'Not found or access could not be confirmed.'
            }
        }

        $subKeyNames = @($key.GetSubKeyNames())
        if ($subKeyNames.Count -eq 0) {
            return [pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; SubKeyName = ''
                Status = 'KeyEmpty'; Error = ''
            }
        }

        $totalSubKeys = $subKeyNames.Count
        $limitReached = $totalSubKeys -gt $MaximumSubKeys
        if ($limitReached) { $subKeyNames = @($subKeyNames | Select-Object -First $MaximumSubKeys) }

        $records = New-Object 'System.Collections.Generic.List[object]'
        foreach ($subKeyName in $subKeyNames) {
            $records.Add([pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; SubKeyName = $subKeyName
                Status = 'Read'; Error = ''
            })
        }
        if ($limitReached) {
            $records.Add([pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; SubKeyName = ''
                Status = 'LimitReached'; Error = "Subkey limit $MaximumSubKeys reached; $totalSubKeys names were present."
            })
        }
        return $records.ToArray()
    }
    catch {
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $KeyPath; SubKeyName = ''
            Status = 'ReadError'; Error = $_.Exception.Message
        }
    }
    finally {
        if ($null -ne $key) { $key.Close() }
    }
}

function Get-OfflineServiceInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $ControlSet,
        [Parameter(Mandatory = $true)][scriptblock] $SubKeyReader,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader,
        [ValidateRange(1, 8192)][int] $MaximumServices = 2048
    )

    if ($ControlSet -notmatch '^ControlSet(?!000)[0-9]{3}$') {
        throw "Invalid selected control-set name '$ControlSet'."
    }

    # The SCM database is inventoried read-only. Preserve opaque values; do not
    # classify, alter, or remove service/driver configuration.
    $serviceRoot = "$ControlSet\Services"
    $results = New-Object 'System.Collections.Generic.List[object]'
    try {
        $serviceSnapshots = @(& $SubKeyReader -HiveName $HiveName -KeyPath $serviceRoot)
    }
    catch {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = ''
            KeyPath = $serviceRoot; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = 'ReadError'; Error = $_.Exception.Message
        })
        return $results.ToArray()
    }

    if ($serviceSnapshots.Count -eq 0) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = ''
            KeyPath = $serviceRoot; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = 'NoSnapshot'; Error = 'Subkey reader returned no record.'
        })
        return $results.ToArray()
    }

    foreach ($snapshot in @($serviceSnapshots | Where-Object { $_.Status -ne 'Read' })) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = ''
            KeyPath = $serviceRoot; SubKeyName = $snapshot.SubKeyName; ValueName = ''; Kind = ''; Data = $null
            Status = $snapshot.Status; Error = $snapshot.Error
        })
    }

    $serviceNames = @($serviceSnapshots | Where-Object { $_.Status -eq 'Read' } | ForEach-Object { [string]$_.SubKeyName })
    if ($serviceNames.Count -eq 0) {
        if ($results.Count -eq 0) {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = ''
                KeyPath = $serviceRoot; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $null
                Status = 'NoSnapshot'; Error = 'No service names were returned.'
            })
        }
        return $results.ToArray()
    }

    if ($serviceNames.Count -gt $MaximumServices) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = ''
            KeyPath = $serviceRoot; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $serviceNames.Count
            Status = 'LimitReached'; Error = "Only the first $MaximumServices service names returned by the key reader will be inspected."
        })
        $serviceNames = @($serviceNames | Select-Object -First $MaximumServices)
    }

    foreach ($serviceName in $serviceNames) {
        if ([string]::IsNullOrEmpty($serviceName) -or $serviceName.Contains('\')) {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                KeyPath = $serviceRoot; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $null
                Status = 'InvalidServiceName'; Error = 'Empty service name or path separator was returned.'
            })
            continue
        }

        $servicePath = "$serviceRoot\$serviceName"
        try {
            $valueSnapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $servicePath)
            if ($valueSnapshots.Count -eq 0) {
                $results.Add([pscustomobject]@{
                    HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                    KeyPath = $servicePath; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $null
                    Status = 'NoSnapshot'; Error = 'Key reader returned no record.'
                })
            }
            else {
                foreach ($snapshot in $valueSnapshots) {
                    $results.Add([pscustomobject]@{
                        HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                        KeyPath = $servicePath; SubKeyName = ''; ValueName = $snapshot.ValueName
                        Kind = $snapshot.Kind; Data = $snapshot.Data; Status = $snapshot.Status; Error = $snapshot.Error
                    })
                }
            }
        }
        catch {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                KeyPath = $servicePath; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $null
                Status = 'ReadError'; Error = $_.Exception.Message
            })
        }

        try {
            $childSnapshots = @(& $SubKeyReader -HiveName $HiveName -KeyPath $servicePath)
            if ($childSnapshots.Count -eq 0) {
                $results.Add([pscustomobject]@{
                    HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                    KeyPath = $servicePath; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $null
                    Status = 'NoSnapshot'; Error = 'Subkey reader returned no record.'
                })
            }
            foreach ($childSnapshot in $childSnapshots) {
                if ($childSnapshot.Status -ne 'Read') {
                    $results.Add([pscustomobject]@{
                        HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                        KeyPath = $servicePath; SubKeyName = $childSnapshot.SubKeyName; ValueName = ''; Kind = ''; Data = $null
                        Status = $childSnapshot.Status; Error = $childSnapshot.Error
                    })
                    continue
                }

                $childName = [string]$childSnapshot.SubKeyName
                if ([string]::IsNullOrEmpty($childName) -or $childName.Contains('\')) {
                    $results.Add([pscustomobject]@{
                        HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                        KeyPath = $servicePath; SubKeyName = $childName; ValueName = ''; Kind = ''; Data = $null
                        Status = 'InvalidSubKeyName'; Error = 'Empty child key name or path separator was returned.'
                    })
                    continue
                }

                $results.Add([pscustomobject]@{
                    HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                    KeyPath = $servicePath; SubKeyName = $childName; ValueName = ''; Kind = ''; Data = $null
                    Status = 'SubKeyPresent'; Error = ''
                })
                if ($childName -ine 'Parameters') { continue }

                $parametersPath = "$servicePath\$childName"
                try {
                    $parameterSnapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $parametersPath)
                    if ($parameterSnapshots.Count -eq 0) {
                        $results.Add([pscustomobject]@{
                            HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                            KeyPath = $parametersPath; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $null
                            Status = 'NoSnapshot'; Error = 'Key reader returned no record.'
                        })
                    }
                    else {
                        foreach ($snapshot in $parameterSnapshots) {
                            $results.Add([pscustomobject]@{
                                HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                                KeyPath = $parametersPath; SubKeyName = ''; ValueName = $snapshot.ValueName
                                Kind = $snapshot.Kind; Data = $snapshot.Data; Status = $snapshot.Status; Error = $snapshot.Error
                            })
                        }
                    }
                }
                catch {
                    $results.Add([pscustomobject]@{
                        HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                        KeyPath = $parametersPath; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $null
                        Status = 'ReadError'; Error = $_.Exception.Message
                    })
                }
            }
        }
        catch {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                KeyPath = $servicePath; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $null
                Status = 'ReadError'; Error = $_.Exception.Message
            })
        }
    }

    return $results.ToArray()
}

function Get-OfflineRegistryPathInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $RootPath,
        [Parameter(Mandatory = $true)][scriptblock] $SubKeyReader,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader,
        [ValidateRange(1, 8192)][int] $MaximumEntries = 256,
        [ValidateRange(1, 8192)][int] $MaximumValues = 64
    )

    # Inventory one registry root and the raw values in its immediate children.
    # Callers define the relevant tree; this helper never follows entries deeply.
    $results = New-Object 'System.Collections.Generic.List[object]'
    try {
        $rootSnapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $RootPath -MaximumValues $MaximumValues)
        if ($rootSnapshots.Count -eq 0) {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; RootPath = $RootPath; KeyPath = $RootPath
                ImageName = ''; ValueName = ''; Kind = ''; Data = $null
                Status = 'NoSnapshot'; Error = 'Root key reader returned no record.'
            })
        }
        else {
            foreach ($snapshot in $rootSnapshots) {
                if ($snapshot.Status -eq 'Read') {
                    $results.Add([pscustomobject]@{
                        HiveName = $HiveName; RootPath = $RootPath; KeyPath = $RootPath
                        ImageName = ''; ValueName = $snapshot.ValueName; Kind = $snapshot.Kind
                        Data = $snapshot.Data; Status = $snapshot.Status; Error = $snapshot.Error
                    })
                }
                elseif ($snapshot.Status -ne 'KeyEmpty') {
                    $results.Add([pscustomobject]@{
                        HiveName = $HiveName; RootPath = $RootPath; KeyPath = $RootPath
                        ImageName = ''; ValueName = ''; Kind = ''; Data = $null
                        Status = $snapshot.Status; Error = $snapshot.Error
                    })
                }
            }
        }
    }
    catch {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; RootPath = $RootPath; KeyPath = $RootPath
            ImageName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = 'ReadError'; Error = $_.Exception.Message
        })
    }

    try {
        $subKeySnapshots = @(& $SubKeyReader -HiveName $HiveName -KeyPath $RootPath)
    }
    catch {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; RootPath = $RootPath; KeyPath = $RootPath
            ImageName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = 'ReadError'; Error = $_.Exception.Message
        })
        return $results.ToArray()
    }

    if ($subKeySnapshots.Count -eq 0) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; RootPath = $RootPath; KeyPath = $RootPath
            ImageName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = 'NoSnapshot'; Error = 'Root subkey reader returned no record.'
        })
        return $results.ToArray()
    }

    foreach ($snapshot in @($subKeySnapshots | Where-Object { $_.Status -ne 'Read' })) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; RootPath = $RootPath; KeyPath = $RootPath
            ImageName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = $snapshot.Status; Error = $snapshot.Error
        })
    }

    $imageNames = @($subKeySnapshots | Where-Object { $_.Status -eq 'Read' } | ForEach-Object { [string]$_.SubKeyName })
    if ($imageNames.Count -gt $MaximumEntries) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; RootPath = $RootPath; KeyPath = $RootPath
            ImageName = ''; ValueName = ''; Kind = ''; Data = $imageNames.Count
            Status = 'LimitReached'; Error = "Only the first $MaximumEntries child names will be inspected."
        })
        $imageNames = @($imageNames | Select-Object -First $MaximumEntries)
    }

    foreach ($imageName in $imageNames) {
        if ([string]::IsNullOrEmpty($imageName) -or $imageName.Contains('\')) {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; RootPath = $RootPath; KeyPath = $RootPath
                ImageName = $imageName; ValueName = ''; Kind = ''; Data = $null
                Status = 'InvalidSubKeyName'; Error = 'Empty child name or path separator was returned.'
            })
            continue
        }

        $imagePath = "$RootPath\$imageName"
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; RootPath = $RootPath; KeyPath = $imagePath
            ImageName = $imageName; ValueName = ''; Kind = ''; Data = $null
            Status = 'SubKeyPresent'; Error = ''
        })
        try {
            $valueSnapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $imagePath -MaximumValues $MaximumValues)
            if ($valueSnapshots.Count -eq 0) {
                $results.Add([pscustomobject]@{
                    HiveName = $HiveName; RootPath = $RootPath; KeyPath = $imagePath
                    ImageName = $imageName; ValueName = ''; Kind = ''; Data = $null
                    Status = 'NoSnapshot'; Error = 'Child key reader returned no record.'
                })
            }
            else {
                foreach ($snapshot in $valueSnapshots) {
                    $results.Add([pscustomobject]@{
                        HiveName = $HiveName; RootPath = $RootPath; KeyPath = $imagePath
                        ImageName = $imageName; ValueName = $snapshot.ValueName; Kind = $snapshot.Kind
                        Data = $snapshot.Data; Status = $snapshot.Status; Error = $snapshot.Error
                    })
                }
            }
        }
        catch {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; RootPath = $RootPath; KeyPath = $imagePath
                ImageName = $imageName; ValueName = ''; Kind = ''; Data = $null
                Status = 'ReadError'; Error = $_.Exception.Message
            })
        }
    }

    return $results.ToArray()
}

function Get-OfflineRegistryValueInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $KeyPath,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader,
        [ValidateRange(1, 8192)][int] $MaximumValues = 64
    )

    # Snapshot exactly one key. Preserve opaque registry values and reader states.
    try {
        $snapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues)
    }
    catch {
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $KeyPath; ValueName = ''
            Kind = ''; Data = $null; Status = 'ReadError'; Error = $_.Exception.Message
        }
    }

    if ($snapshots.Count -eq 0) {
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $KeyPath; ValueName = ''
            Kind = ''; Data = $null; Status = 'NoSnapshot'; Error = 'Key reader returned no record.'
        }
    }

    $results = New-Object 'System.Collections.Generic.List[object]'
    foreach ($snapshot in $snapshots) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; KeyPath = $KeyPath; ValueName = $snapshot.ValueName
            Kind = $snapshot.Kind; Data = $snapshot.Data
            Status = $snapshot.Status; Error = $snapshot.Error
        })
    }
    return $results.ToArray()
}

function Get-OfflineShellFolderInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader,
        [ValidateRange(1, 8192)][int] $MaximumValues = 64
    )

    # UNVERIFIED target layout: raw machine SOFTWARE probes, not folder resolution.
    # Do not expand or follow the returned paths. User hives are out of scope.
    foreach ($keyPath in @(
        'Microsoft\Windows\CurrentVersion\Explorer\Shell Folders',
        'Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
    )) {
        Get-OfflineRegistryValueInventory -HiveName $HiveName -KeyPath $keyPath -KeyReader $KeyReader -MaximumValues $MaximumValues
    }
}

function Get-OfflineCertificateInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][scriptblock] $SubKeyReader,
        [ValidateRange(1, 64)][int] $MaximumStores = 32,
        [ValidateRange(1, 4096)][int] $MaximumEntries = 256
    )

    # Scope: machine and machine-policy store roots; see docs/offline-inventory-coverage.md (claim LOCAL-G3-INVENTORY-SCOPE-021).
    # INFERRED probe: Certificates child names only; never parse blobs or assert trust.
    $roots = @('Microsoft\SystemCertificates', 'Policies\Microsoft\SystemCertificates')
    # Project only names/statuses. Do not forward arbitrary reader fields or exception text.
    $readNames = {
        param([string] $Path, [int] $Limit)
        try {
            $snapshots = @(& $SubKeyReader -HiveName $HiveName -KeyPath $Path -MaximumSubKeys $Limit)
            if ($snapshots.Count -eq 0) {
                [pscustomobject]@{ Name = ''; Status = 'NoSnapshot' }
                return
            }
            $count = 0
            foreach ($snapshot in $snapshots) {
                if ($count -ge ($Limit + 1)) {
                    [pscustomobject]@{ Name = ''; Status = 'LimitReached' }
                    break
                }
                $count++
                if ($snapshot.Status -ne 'Read') {
                    $status = [string]$snapshot.Status
                    if ($status -notin @('KeyEmpty', 'MissingOrInaccessible', 'ReadError', 'LimitReached')) { $status = 'InvalidSnapshot' }
                    [pscustomobject]@{ Name = ''; Status = $status }
                    continue
                }
                if ($count -gt $Limit) {
                    [pscustomobject]@{ Name = ''; Status = 'LimitReached' }
                    break
                }
                $name = [string]$snapshot.SubKeyName
                if ([string]::IsNullOrWhiteSpace($name) -or $name.Length -gt 255 -or $name -match '[\\/\x00-\x1f]' -or $name -in @('.', '..')) {
                    [pscustomobject]@{ Name = ''; Status = 'InvalidName' }
                    continue
                }
                [pscustomobject]@{ Name = $name; Status = 'Read' }
            }
        }
        catch {
            [pscustomobject]@{ Name = ''; Status = 'ReadError' }
        }
    }

    foreach ($root in $roots) {
        $stores = @(& $readNames -Path $root -Limit $MaximumStores)
        foreach ($store in $stores) {
            if ($store.Status -ne 'Read') {
                [pscustomobject]@{
                    HiveName = $HiveName; RootPath = $root; KeyPath = $root
                    StoreName = ''; EntryName = ''; Status = $store.Status
                }
                continue
            }
            $entryPath = "$root\$($store.Name)\Certificates"
            foreach ($entry in @(& $readNames -Path $entryPath -Limit $MaximumEntries)) {
                [pscustomobject]@{
                    HiveName = $HiveName; RootPath = $root; KeyPath = $entryPath
                    StoreName = $store.Name; EntryName = $entry.Name; Status = $entry.Status
                }
            }
        }
    }
}

function Get-OfflineEnrollmentInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][scriptblock] $SubKeyReader,
        [ValidateRange(1, 4096)][int] $MaximumEntries = 256
    )

    # SOURCED MS-MDM-ENROLLMENT-DIAGNOSTICS-024: Microsoft documents stale MDM
    # enrollment entries under HKLM\Software\Microsoft\Enrollments as a possible
    # troubleshooting condition. Read-only presence/count metadata only: entry
    # names and values can contain tenant/device/user identifiers and are not
    # emitted. This is not cleanup and not proof that no enrollment state exists.
    $keyPath = 'Microsoft\Enrollments'
    try {
        $snapshots = @(& $SubKeyReader -HiveName $HiveName -KeyPath $keyPath -MaximumSubKeys $MaximumEntries)
    }
    catch {
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $keyPath; EntryCount = $null
            Status = 'ReadError'; Error = $_.Exception.Message
        }
    }

    if ($snapshots.Count -eq 0) {
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $keyPath; EntryCount = $null
            Status = 'NoSnapshot'; Error = 'Subkey reader returned no record.'
        }
    }

    $readCount = @($snapshots | Where-Object { $_.Status -eq 'Read' }).Count
    $limitRecord = @($snapshots | Where-Object { $_.Status -eq 'LimitReached' } | Select-Object -First 1)
    $errorRecord = @($snapshots | Where-Object { $_.Status -notin @('Read', 'LimitReached') } | Select-Object -First 1)

    if ($errorRecord.Count -gt 0 -and $readCount -eq 0) {
        $status = [string]$errorRecord[0].Status
        $count = $null
        if ($status -eq 'KeyEmpty') { $count = 0 }
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $keyPath; EntryCount = $count
            Status = $status; Error = [string]$errorRecord[0].Error
        }
    }

    if ($limitRecord.Count -gt 0) {
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $keyPath; EntryCount = $readCount
            Status = 'LimitReached'; Error = [string]$limitRecord[0].Error
        }
    }

    if ($errorRecord.Count -gt 0) {
        # Mixed read + error: report what was counted but flag the error.
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $keyPath; EntryCount = $readCount
            Status = [string]$errorRecord[0].Status; Error = [string]$errorRecord[0].Error
        }
    }

    return [pscustomobject]@{
        HiveName = $HiveName; KeyPath = $keyPath; EntryCount = $readCount
        Status = 'Read'; Error = ''
    }
}

function Get-OfflineAutoLogonInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader
    )

    # These documented names are reported as metadata only. Never return registry data.
    $keyPath = 'Microsoft\Windows NT\CurrentVersion\Winlogon'
    $valueNames = @('AutoAdminLogon', 'DefaultUserName', 'DefaultPassword', 'DefaultDomainName')
    try {
        $snapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $keyPath -MaximumValues 8192)
    }
    catch {
        $snapshots = @([pscustomobject]@{ ValueName = ''; Kind = ''; Status = 'ReadError' })
    }

    $globalStatus = ''
    if ($snapshots.Count -eq 0) { $globalStatus = 'NoSnapshot' }
    elseif (@($snapshots | Where-Object { $_.Status -eq 'ReadError' }).Count -gt 0) { $globalStatus = 'ReadError' }
    elseif (@($snapshots | Where-Object { $_.Status -eq 'MissingOrInaccessible' }).Count -gt 0) { $globalStatus = 'MissingOrInaccessible' }
    elseif (@($snapshots | Where-Object { $_.Status -eq 'KeyEmpty' }).Count -gt 0) { $globalStatus = 'KeyEmpty' }

    $limitReached = @($snapshots | Where-Object { $_.Status -eq 'LimitReached' }).Count -gt 0
    $results = New-Object 'System.Collections.Generic.List[object]'
    foreach ($valueName in $valueNames) {
        $match = @($snapshots | Where-Object { $_.Status -eq 'Read' -and $_.ValueName -ieq $valueName } | Select-Object -First 1)
        if ($match.Count -gt 0) {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; KeyPath = $keyPath; ValueName = $valueName
                Kind = $match[0].Kind; Status = 'Present'; Error = ''
            })
        }
        else {
            $status = $globalStatus
            if (-not $status) {
                if ($limitReached) { $status = 'LimitReached' }
                else { $status = 'Absent' }
            }
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; KeyPath = $keyPath; ValueName = $valueName
                Kind = ''; Status = $status; Error = ''
            })
        }
    }
    return $results.ToArray()
}

function Get-OfflineWinlogonPersistenceInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader
    )

    # Read-only persistence surface (B3/G3): Winlogon Shell/Userinit/Taskman.
    # Values are reported for operator review; this is not classification or cleanup.
    # KeyReader must return snapshot records with Data (e.g. Get-OfflineRegistryKeySnapshot).
    $keyPath = 'Microsoft\Windows NT\CurrentVersion\Winlogon'
    $valueNames = @('Shell', 'Userinit', 'Taskman')
    try {
        $snapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $keyPath -MaximumValues 8192)
    }
    catch {
        $snapshots = @([pscustomobject]@{ ValueName = ''; Kind = ''; Data = $null; Status = 'ReadError'; Error = $_.Exception.Message })
    }

    $globalStatus = ''
    if ($snapshots.Count -eq 0) { $globalStatus = 'NoSnapshot' }
    elseif (@($snapshots | Where-Object { $_.Status -eq 'ReadError' }).Count -gt 0) { $globalStatus = 'ReadError' }
    elseif (@($snapshots | Where-Object { $_.Status -eq 'MissingOrInaccessible' }).Count -gt 0) { $globalStatus = 'MissingOrInaccessible' }
    elseif (@($snapshots | Where-Object { $_.Status -eq 'KeyEmpty' }).Count -gt 0) { $globalStatus = 'KeyEmpty' }

    $limitReached = @($snapshots | Where-Object { $_.Status -eq 'LimitReached' }).Count -gt 0
    $results = New-Object 'System.Collections.Generic.List[object]'
    foreach ($valueName in $valueNames) {
        $match = @($snapshots | Where-Object { $_.Status -eq 'Read' -and $_.ValueName -ieq $valueName } | Select-Object -First 1)
        if ($match.Count -gt 0) {
            $data = $null
            if ($null -ne $match[0].PSObject.Properties['Data']) { $data = $match[0].Data }
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; KeyPath = $keyPath; ValueName = $valueName
                Kind = $match[0].Kind; Data = $data; Status = 'Present'; Error = ''
            })
        }
        else {
            $status = $globalStatus
            if (-not $status) {
                if ($limitReached) { $status = 'LimitReached' }
                else { $status = 'Absent' }
            }
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; KeyPath = $keyPath; ValueName = $valueName
                Kind = ''; Data = $null; Status = $status; Error = ''
            })
        }
    }
    return $results.ToArray()
}

function Get-OfflineLsaPersistenceInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $ControlSet,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader
    )

    if ($ControlSet -notmatch '^ControlSet(?!000)[0-9]{3}$') {
        throw "Invalid selected control-set name '$ControlSet'."
    }

    # Read-only persistence surface (B3/G3): LSA SSP/AP package lists.
    # Values are reported for operator review; this is not classification or cleanup.
    $keyPath = "$ControlSet\Control\Lsa"
    $valueNames = @('Authentication Packages', 'Notification Packages', 'Security Packages')
    try {
        $snapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $keyPath -MaximumValues 8192)
    }
    catch {
        $snapshots = @([pscustomobject]@{ ValueName = ''; Kind = ''; Data = $null; Status = 'ReadError'; Error = $_.Exception.Message })
    }

    $globalStatus = ''
    if ($snapshots.Count -eq 0) { $globalStatus = 'NoSnapshot' }
    elseif (@($snapshots | Where-Object { $_.Status -eq 'ReadError' }).Count -gt 0) { $globalStatus = 'ReadError' }
    elseif (@($snapshots | Where-Object { $_.Status -eq 'MissingOrInaccessible' }).Count -gt 0) { $globalStatus = 'MissingOrInaccessible' }
    elseif (@($snapshots | Where-Object { $_.Status -eq 'KeyEmpty' }).Count -gt 0) { $globalStatus = 'KeyEmpty' }

    $limitReached = @($snapshots | Where-Object { $_.Status -eq 'LimitReached' }).Count -gt 0
    $results = New-Object 'System.Collections.Generic.List[object]'
    foreach ($valueName in $valueNames) {
        $match = @($snapshots | Where-Object { $_.Status -eq 'Read' -and $_.ValueName -ieq $valueName } | Select-Object -First 1)
        if ($match.Count -gt 0) {
            $data = $null
            if ($null -ne $match[0].PSObject.Properties['Data']) { $data = $match[0].Data }
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $keyPath; ValueName = $valueName
                Kind = $match[0].Kind; Data = $data; Status = 'Present'; Error = ''
            })
        }
        else {
            $status = $globalStatus
            if (-not $status) {
                if ($limitReached) { $status = 'LimitReached' }
                else { $status = 'Absent' }
            }
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $keyPath; ValueName = $valueName
                Kind = ''; Data = $null; Status = $status; Error = ''
            })
        }
    }
    return $results.ToArray()
}

function Get-OfflinePrintMonitorInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $ControlSet,
        [Parameter(Mandatory = $true)][scriptblock] $SubKeyReader,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader,
        [ValidateRange(1, 256)][int] $MaximumMonitors = 64
    )

    if ($ControlSet -notmatch '^ControlSet(?!000)[0-9]{3}$') {
        throw "Invalid selected control-set name '$ControlSet'."
    }

    # Read-only persistence surface (B3/G3): print monitors.
    # Values are reported for operator review; this is not classification or cleanup.
    $rootPath = "$ControlSet\Control\Print\Monitors"
    $results = New-Object 'System.Collections.Generic.List[object]'
    try {
        $monitorSnapshots = @(& $SubKeyReader -HiveName $HiveName -KeyPath $rootPath -MaximumSubKeys $MaximumMonitors)
    }
    catch {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $rootPath
            MonitorName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = 'ReadError'; Error = $_.Exception.Message
        })
        return $results.ToArray()
    }

    if ($monitorSnapshots.Count -eq 0) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $rootPath
            MonitorName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = 'NoSnapshot'; Error = 'Subkey reader returned no record.'
        })
        return $results.ToArray()
    }

    foreach ($snapshot in @($monitorSnapshots | Where-Object { $_.Status -ne 'Read' })) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $rootPath
            MonitorName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = $snapshot.Status; Error = $snapshot.Error
        })
    }

    $monitorNames = @($monitorSnapshots | Where-Object { $_.Status -eq 'Read' } | ForEach-Object { [string]$_.SubKeyName })
    if ($monitorNames.Count -eq 0) {
        if ($results.Count -eq 0) {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $rootPath
                MonitorName = ''; ValueName = ''; Kind = ''; Data = $null
                Status = 'NoSnapshot'; Error = 'No monitor names were returned.'
            })
        }
        return $results.ToArray()
    }

    foreach ($monitorName in $monitorNames) {
        if ([string]::IsNullOrEmpty($monitorName) -or $monitorName.Contains('\')) {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $rootPath
                MonitorName = $monitorName; ValueName = ''; Kind = ''; Data = $null
                Status = 'InvalidMonitorName'; Error = 'Empty monitor name or path separator was returned.'
            })
            continue
        }

        $monitorPath = "$rootPath\$monitorName"
        try {
            $valueSnapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $monitorPath)
            if ($valueSnapshots.Count -eq 0) {
                $results.Add([pscustomobject]@{
                    HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $monitorPath
                    MonitorName = $monitorName; ValueName = ''; Kind = ''; Data = $null
                    Status = 'NoSnapshot'; Error = 'Key reader returned no record.'
                })
            }
            else {
                foreach ($snapshot in $valueSnapshots) {
                    $results.Add([pscustomobject]@{
                        HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $monitorPath
                        MonitorName = $monitorName; ValueName = $snapshot.ValueName
                        Kind = $snapshot.Kind; Data = $snapshot.Data; Status = $snapshot.Status; Error = $snapshot.Error
                    })
                }
            }
        }
        catch {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $monitorPath
                MonitorName = $monitorName; ValueName = ''; Kind = ''; Data = $null
                Status = 'ReadError'; Error = $_.Exception.Message
            })
        }
    }

    return $results.ToArray()
}

function Get-OfflineTimeProviderInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $ControlSet,
        [Parameter(Mandatory = $true)][scriptblock] $SubKeyReader,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader,
        [ValidateRange(1, 256)][int] $MaximumProviders = 64
    )

    if ($ControlSet -notmatch '^ControlSet(?!000)[0-9]{3}$') {
        throw "Invalid selected control-set name '$ControlSet'."
    }

    # Read-only persistence surface (B3/G3): W32Time time providers.
    # Values are reported for operator review; this is not classification or cleanup.
    $rootPath = "$ControlSet\Services\W32Time\TimeProviders"
    $results = New-Object 'System.Collections.Generic.List[object]'
    try {
        $providerSnapshots = @(& $SubKeyReader -HiveName $HiveName -KeyPath $rootPath -MaximumSubKeys $MaximumProviders)
    }
    catch {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $rootPath
            ProviderName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = 'ReadError'; Error = $_.Exception.Message
        })
        return $results.ToArray()
    }

    if ($providerSnapshots.Count -eq 0) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $rootPath
            ProviderName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = 'NoSnapshot'; Error = 'Subkey reader returned no record.'
        })
        return $results.ToArray()
    }

    foreach ($snapshot in @($providerSnapshots | Where-Object { $_.Status -ne 'Read' })) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $rootPath
            ProviderName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = $snapshot.Status; Error = $snapshot.Error
        })
    }

    $providerNames = @($providerSnapshots | Where-Object { $_.Status -eq 'Read' } | ForEach-Object { [string]$_.SubKeyName })
    if ($providerNames.Count -eq 0) {
        if ($results.Count -eq 0) {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $rootPath
                ProviderName = ''; ValueName = ''; Kind = ''; Data = $null
                Status = 'NoSnapshot'; Error = 'No time-provider names were returned.'
            })
        }
        return $results.ToArray()
    }

    foreach ($providerName in $providerNames) {
        if ([string]::IsNullOrEmpty($providerName) -or $providerName.Contains('\')) {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $rootPath
                ProviderName = $providerName; ValueName = ''; Kind = ''; Data = $null
                Status = 'InvalidProviderName'; Error = 'Empty time-provider name or path separator was returned.'
            })
            continue
        }

        $providerPath = "$rootPath\$providerName"
        try {
            $valueSnapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $providerPath)
            if ($valueSnapshots.Count -eq 0) {
                $results.Add([pscustomobject]@{
                    HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $providerPath
                    ProviderName = $providerName; ValueName = ''; Kind = ''; Data = $null
                    Status = 'NoSnapshot'; Error = 'Key reader returned no record.'
                })
            }
            else {
                foreach ($snapshot in $valueSnapshots) {
                    $results.Add([pscustomobject]@{
                        HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $providerPath
                        ProviderName = $providerName; ValueName = $snapshot.ValueName
                        Kind = $snapshot.Kind; Data = $snapshot.Data; Status = $snapshot.Status; Error = $snapshot.Error
                    })
                }
            }
        }
        catch {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $providerPath
                ProviderName = $providerName; ValueName = ''; Kind = ''; Data = $null
                Status = 'ReadError'; Error = $_.Exception.Message
            })
        }
    }

    return $results.ToArray()
}

function Get-OfflineRunKeyInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader
    )

    # Microsoft documents the native HKLM Run/RunOnce paths. Wow6432Node is
    # an offline physical-view probe; Microsoft notes this backing path is
    # reserved and may change. It is read-only and target validation is pending.
    $registryPaths = @(
        'Microsoft\Windows\CurrentVersion\Run',
        'Microsoft\Windows\CurrentVersion\RunOnce',
        'Wow6432Node\Microsoft\Windows\CurrentVersion\Run',
        'Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    $results = New-Object 'System.Collections.Generic.List[object]'

    foreach ($registryPath in $registryPaths) {
        try {
            $snapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $registryPath)
            if ($snapshots.Count -eq 0) {
                $results.Add([pscustomobject]@{
                    HiveName = $HiveName; KeyPath = $registryPath; ValueName = ''
                    Kind = ''; Data = $null; Status = 'NoSnapshot'; Error = 'Key reader returned no record.'
                })
                continue
            }
            foreach ($snapshot in $snapshots) {
                $results.Add([pscustomobject]@{
                    HiveName = $HiveName
                    KeyPath = $registryPath
                    ValueName = $snapshot.ValueName
                    Kind = $snapshot.Kind
                    Data = $snapshot.Data
                    Status = $snapshot.Status
                    Error = $snapshot.Error
                })
            }
        }
        catch {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; KeyPath = $registryPath; ValueName = ''
                Kind = ''; Data = $null; Status = 'ReadError'; Error = $_.Exception.Message
            })
        }
    }

    return $results.ToArray()
}

function Get-OfflineFirewallRuleInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $ControlSet,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader
    )

    if ($ControlSet -notmatch '^ControlSet(?!000)[0-9]{3}$') {
        throw "Invalid selected control-set name '$ControlSet'."
    }

    # Microsoft documents this FirewallRules registry path and its rule IDs.
    # Preserve values as raw inventory; do not interpret or author rules here.
    $keyPath = "$ControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
    $results = New-Object 'System.Collections.Generic.List[object]'
    try {
        $snapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $keyPath)
        if ($snapshots.Count -eq 0) {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $keyPath
                ValueName = ''; Kind = ''; Data = $null; Status = 'NoSnapshot'
                Error = 'Key reader returned no record.'
            })
        }
        else {
            foreach ($snapshot in $snapshots) {
                $results.Add([pscustomobject]@{
                    HiveName = $HiveName
                    ControlSet = $ControlSet
                    KeyPath = $keyPath
                    ValueName = $snapshot.ValueName
                    Kind = $snapshot.Kind
                    Data = $snapshot.Data
                    Status = $snapshot.Status
                    Error = $snapshot.Error
                })
            }
        }
    }
    catch {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $keyPath
            ValueName = ''; Kind = ''; Data = $null; Status = 'ReadError'
            Error = $_.Exception.Message
        })
    }

    return $results.ToArray()
}

function Get-OfflineDefaultHiveCandidate {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $ImageRoot)

    # INFERRED conventional candidate, not an exhaustive profile discovery API.
    # Metadata only; no hive load, byte read or transaction-log replay.
    $current = $ImageRoot
    $row = [ordered]@{ Path = $current; Status = ''; Length = $null }
    $components = @('', 'Users', 'Default', 'NTUSER.DAT')
    for ($index = 0; $index -lt $components.Count; $index++) {
        if ($index -gt 0) { $current = Join-Path $current $components[$index] }
        $row.Path = $current
        try {
            $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if ($item.PSProvider.Name -ne 'FileSystem') {
                $row.Status = 'UnexpectedType'
                return [pscustomobject]$row
            }
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                $row.Status = 'SkippedReparsePoint'
                return [pscustomobject]$row
            }
            $expectDirectory = $index -lt ($components.Count - 1)
            if ([bool]$item.PSIsContainer -ne $expectDirectory) {
                $row.Status = 'UnexpectedType'
                return [pscustomobject]$row
            }
        }
        catch {
            $row.Status = 'MissingOrInaccessible'
            return [pscustomobject]$row
        }
    }
    $row.Length = $item.Length
    $row.Status = 'CandidatePresent'
    return [pscustomobject]$row
}

function Get-OfflineStartupFolderInventory {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $ImageRoot)

    if (-not (Test-Path -LiteralPath $ImageRoot -PathType Container)) {
        throw "Mounted image root does not exist: '$ImageRoot'."
    }
    $imageItem = Get-Item -LiteralPath $ImageRoot -Force -ErrorAction Stop
    if (($imageItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Mounted image root must not be a reparse point: '$ImageRoot'."
    }

    $results = New-Object 'System.Collections.Generic.List[object]'
    $startupRoots = New-Object 'System.Collections.Generic.List[object]'
    $commonStartup = Join-Path $ImageRoot 'ProgramData\Microsoft\Windows\Start Menu\Programs\Startup'
    $startupRoots.Add([pscustomobject]@{ Profile = 'Common'; Path = $commonStartup })

    $usersRoot = Join-Path $ImageRoot 'Users'
    if (-not (Test-Path -LiteralPath $usersRoot -PathType Container)) {
        $results.Add([pscustomobject]@{
            Profile = ''; Path = $usersRoot; ItemType = 'Directory'; Length = $null
            Extension = ''; Status = 'ProfilesRootUnavailable'; Error = 'Not found or access could not be confirmed.'
        })
    }
    else {
        try {
            $usersItem = Get-Item -LiteralPath $usersRoot -Force -ErrorAction Stop
            if (($usersItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                $results.Add([pscustomobject]@{
                    Profile = ''; Path = $usersRoot; ItemType = 'Directory'; Length = $null
                    Extension = ''; Status = 'SkippedReparsePoint'; Error = 'Users root not traversed.'
                })
            }
            else {
                $profiles = @(Get-ChildItem -LiteralPath $usersRoot -Directory -Force -ErrorAction Stop | Select-Object -First 513)
                if ($profiles.Count -gt 512) {
                    $results.Add([pscustomobject]@{
                        Profile = ''; Path = $usersRoot; ItemType = 'Directory'; Length = $null
                        Extension = ''; Status = 'ProfileLimitReached'; Error = 'Only the first 512 profile directories are inspected.'
                    })
                    $profiles = @($profiles | Select-Object -First 512)
                }
                foreach ($profileDirectory in $profiles) {
                    $profileStartup = Join-Path $profileDirectory.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
                    if (($profileDirectory.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                        $results.Add([pscustomobject]@{
                            Profile = $profileDirectory.Name; Path = $profileStartup; ItemType = 'Directory'; Length = $null
                            Extension = ''; Status = 'SkippedReparsePoint'; Error = 'Profile root not traversed.'
                        })
                    }
                    else {
                        $startupRoots.Add([pscustomobject]@{ Profile = $profileDirectory.Name; Path = $profileStartup })
                    }
                }
            }
        }
        catch {
            $results.Add([pscustomobject]@{
                Profile = ''; Path = $usersRoot; ItemType = 'Directory'; Length = $null
                Extension = ''; Status = 'ProfilesEnumerationError'; Error = $_.Exception.Message
            })
        }
    }

    $maximumEntries = 10000
    $maximumDepth = 32
    $itemsInspected = 0
    $limitReached = $false
    foreach ($startupRoot in $startupRoots) {
        if ($limitReached) { break }
        try {
            # Walk one component at a time. Checking only the final folder can
            # follow a junction in AppData/ProgramData ancestry before detecting it.
            $rootPrefix = $ImageRoot
            if ($rootPrefix.Length -gt 3) { $rootPrefix = $rootPrefix.TrimEnd('\') }
            $relativePath = $startupRoot.Path.Substring($rootPrefix.Length).TrimStart('\')
            $currentPath = $rootPrefix
            $rootItem = Get-Item -LiteralPath $currentPath -Force -ErrorAction Stop
            $unsafePath = $false
            foreach ($component in $relativePath.Split([char]'\')) {
                $currentPath = Join-Path $currentPath $component
                if (-not (Test-Path -LiteralPath $currentPath -PathType Container)) {
                    $results.Add([pscustomobject]@{
                        Profile = $startupRoot.Profile; Path = $startupRoot.Path; ItemType = 'Directory'; Length = $null
                        Extension = ''; Status = 'MissingOrInaccessible'; Error = 'Not found or access could not be confirmed.'
                    })
                    $unsafePath = $true
                    break
                }
                $rootItem = Get-Item -LiteralPath $currentPath -Force -ErrorAction Stop
                if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                    $results.Add([pscustomobject]@{
                        Profile = $startupRoot.Profile; Path = $currentPath; ItemType = 'Directory'; Length = $null
                        Extension = ''; Status = 'SkippedReparsePoint'; Error = 'Path component not traversed.'
                    })
                    $unsafePath = $true
                    break
                }
            }
            if ($unsafePath) { continue }

            $results.Add([pscustomobject]@{
                Profile = $startupRoot.Profile; Path = $rootItem.FullName; ItemType = 'Directory'; Length = $null
                Extension = ''; Status = 'FolderPresent'; Error = ''
            })
            $pending = New-Object 'System.Collections.Generic.Stack[object]'
            $pending.Push([pscustomobject]@{ Path = $rootItem.FullName; Depth = 0 })
            while ($pending.Count -gt 0) {
                $directoryState = $pending.Pop()
                $directory = $directoryState.Path
                try {
                    $children = @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop | Select-Object -First ($maximumEntries + 1))
                }
                catch {
                    $results.Add([pscustomobject]@{
                        Profile = $startupRoot.Profile; Path = $directory; ItemType = 'Directory'; Length = $null
                        Extension = ''; Status = 'EnumerationError'; Error = $_.Exception.Message
                    })
                    continue
                }
                if ($children.Count -eq 0) {
                    $results.Add([pscustomobject]@{
                        Profile = $startupRoot.Profile; Path = $directory; ItemType = 'Directory'; Length = $null
                        Extension = ''; Status = 'EmptyDirectory'; Error = ''
                    })
                }
                foreach ($child in $children) {
                    if ($itemsInspected -ge $maximumEntries) {
                        $results.Add([pscustomobject]@{
                            Profile = $startupRoot.Profile; Path = $directory; ItemType = 'Directory'; Length = $null
                            Extension = ''; Status = 'EntryLimitReached'; Error = "Stopped after $maximumEntries entries across the Startup inventory."
                        })
                        $limitReached = $true
                        break
                    }
                    $itemsInspected++
                    if (($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                        $results.Add([pscustomobject]@{
                            Profile = $startupRoot.Profile; Path = $child.FullName
                            ItemType = if ($child.PSIsContainer) { 'Directory' } else { 'File' }
                            Length = if ($child.PSIsContainer) { $null } else { $child.Length }
                            Extension = if ($child.PSIsContainer) { '' } else { [System.IO.Path]::GetExtension($child.Name) }
                            Status = 'SkippedReparsePoint'; Error = 'Not traversed; inspect target separately.'
                        })
                        continue
                    }
                    if ($child.PSIsContainer) {
                        if ($directoryState.Depth -ge $maximumDepth) {
                            $results.Add([pscustomobject]@{
                                Profile = $startupRoot.Profile; Path = $child.FullName; ItemType = 'Directory'; Length = $null
                                Extension = ''; Status = 'DepthLimitReached'; Error = "Maximum traversal depth is $maximumDepth."
                            })
                        }
                        else {
                            $pending.Push([pscustomobject]@{ Path = $child.FullName; Depth = ($directoryState.Depth + 1) })
                        }
                        continue
                    }
                    $results.Add([pscustomobject]@{
                        Profile = $startupRoot.Profile; Path = $child.FullName; ItemType = 'File'
                        Length = $child.Length; Extension = [System.IO.Path]::GetExtension($child.Name)
                        Status = 'File'; Error = ''
                    })
                }
                if ($limitReached) { break }
            }
        }
        catch {
            $results.Add([pscustomobject]@{
                Profile = $startupRoot.Profile; Path = $startupRoot.Path; ItemType = 'Directory'; Length = $null
                Extension = ''; Status = 'RootError'; Error = $_.Exception.Message
            })
        }
    }

    return $results.ToArray()
}

function Test-OfflineHiveNamePresent {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $HiveName)

    # OpenSubKey can return null on failure, not just when a key is absent.
    # Enumerate the parent instead; a failure must stop cleanup rather than
    # permit unmounting with a potentially loaded hive. This is not atomic
    # against other processes changing HKLM and does not prove hive identity.
    if ($HiveName -ne $script:SystemHiveName -and $HiveName -ne $script:SoftwareHiveName) {
        throw 'Unexpected hive name.'
    }
    return @([Microsoft.Win32.Registry]::LocalMachine.GetSubKeyNames()) -contains $HiveName
}

function Mount-OfflineHive {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string] $HiveName,

        [Parameter(Mandatory = $true)]
        [string] $HiveFile
    )

    if (-not (Test-Path -LiteralPath $HiveFile -PathType Leaf)) {
        throw "Offline hive file not found: '$HiveFile'. The mounted image may be corrupt or the mount failed."
    }

    # Pre-check: hive must not already be loaded (stale load from an interrupted run).
    if (Test-OfflineHiveNamePresent -HiveName $HiveName) {
        throw "Registry key 'HKLM\$HiveName' already exists. Do not proceed or unload it automatically: inspect its ownership and state before recovery."
    }

    # Once LOAD starts, a failure may still leave this run's unique hive loaded.
    if ($HiveName -eq $script:SystemHiveName) { $script:SystemHiveLoaded = $true }
    elseif ($HiveName -eq $script:SoftwareHiveName) { $script:SoftwareHiveLoaded = $true }
    else { throw 'Unexpected hive name.' }
    Invoke-NativeCommand -FilePath $script:RegExe -ArgumentList @('LOAD', "HKLM\$HiveName", "`"$HiveFile`"") -Description "reg.exe LOAD HKLM\$HiveName"
    Write-StatusLog "Loaded offline hive HKLM\$HiveName from '$HiveFile'." -Level Success
}

function Dismount-OfflineHive {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string] $HiveName,

        [Parameter(Mandatory = $false)]
        [switch] $AllowMissing
    )

    # Only an observed absence permits AllowMissing. Enumeration errors throw,
    # preserving the loaded flag and leaving the mount for manual recovery.
    if (-not (Test-OfflineHiveNamePresent -HiveName $HiveName)) {
        if ($AllowMissing) {
            Write-StatusLog "No HKLM\$HiveName key was observed (nothing to unload)." -Level Verbose
            return
        }
        throw "Expected HKLM\$HiveName, but no key was observed. Refusing to continue."
    }
    $lastError = $null
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            Invoke-NativeCommand -FilePath $script:RegExe -ArgumentList @('UNLOAD', "HKLM\$HiveName") -Description "reg.exe UNLOAD HKLM\$HiveName"
            Write-StatusLog "Unloaded offline hive HKLM\$HiveName." -Level Success
            return
        }
        catch { $lastError = "reg.exe UNLOAD HKLM\$HiveName failed (attempt $attempt of 3): $($_.Exception.Message)" }
        if ($attempt -lt 3) {
            Write-StatusLog "$lastError Retrying after garbage collection ..." -Level Warning
            [System.GC]::Collect()
            [System.GC]::WaitForPendingFinalizers()
            Start-Sleep -Seconds 2
        }
    }

    throw "$lastError Hive handles may still be open (e.g. an open regedit/Explorer window on the hive). Close them and unload manually: reg.exe UNLOAD `"HKLM\$HiveName`"."
}

function Get-OfflineControlSet {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $HiveName)

    # Default is selected at the next normal startup; Current describes the last boot.
    $select = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$HiveName\Select")
    if ($null -eq $select) { throw 'Offline SYSTEM Select key is missing.' }
    try {
        $number = $select.GetValue('Default', $null)
        if ($null -eq $number -or $select.GetValueKind('Default') -ne [Microsoft.Win32.RegistryValueKind]::DWord -or $number -lt 1 -or $number -gt 999) {
            throw 'Offline SYSTEM Select\Default is missing or invalid.'
        }
    }
    finally { $select.Dispose() }
    $set = 'ControlSet{0:D3}' -f $number
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$HiveName\$set\Control\Session Manager")
    if ($null -eq $key) { throw "Offline SYSTEM $set\Control\Session Manager is missing." }
    $key.Dispose()
    Write-StatusLog "Next default control set: $set. Recovery boot may select a different set." -Level Success
    return $set
}

function Add-OfflinePolicyValue {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $HiveName,
          [Parameter(Mandatory = $true)][hashtable] $Policy)
    $path = "$HiveName\$($Policy.Path)"
    $key = $null
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($path)
        if ($null -eq $key) { throw "Cannot open HKLM\$path for writing." }
        if ($Policy.Type -eq 'REG_DWORD') {
            $key.SetValue($Policy.Name, [int]$Policy.Data, [Microsoft.Win32.RegistryValueKind]::DWord)
        }
        elseif ($Policy.Type -eq 'REG_SZ') {
            $key.SetValue($Policy.Name, [string]$Policy.Data, [Microsoft.Win32.RegistryValueKind]::String)
        }
        else { throw "Unsupported registry type $($Policy.Type)." }
        $script:WriteSuccess++
        Write-StatusLog "Set HKLM\$path\$($Policy.Name) = $($Policy.Data) ($($Policy.Type))" -Level Verbose
    }
    catch { $script:WriteFailed++; throw }
    finally { if ($null -ne $key) { $key.Dispose() } }
}

function Test-PolicyValueData {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $Type,
          [Parameter(Mandatory = $true)][Microsoft.Win32.RegistryValueKind] $ActualKind,
          [Parameter(Mandatory = $true)][AllowNull()][AllowEmptyString()][AllowEmptyCollection()][object] $Actual,
          [Parameter(Mandatory = $true)][AllowNull()][AllowEmptyString()][object] $Expected)
    # Match the same coercions used by SetValue, then compare scalar data
    # explicitly. A case-sensitive PowerShell comparison is not necessarily
    # an ordinal (exact code-unit) string comparison.
    if ($Type -eq 'REG_DWORD') {
        return ($ActualKind -eq [Microsoft.Win32.RegistryValueKind]::DWord -and $Actual -is [int] -and $Actual -eq [int]$Expected)
    }
    if ($Type -eq 'REG_SZ') {
        return ($ActualKind -eq [Microsoft.Win32.RegistryValueKind]::String -and $Actual -is [string] -and [string]::Equals($Actual, [string]$Expected, [System.StringComparison]::Ordinal))
    }
    throw "Unsupported registry type $Type."
}

function Test-OfflinePolicyValue {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $HiveName,
          [Parameter(Mandatory = $true)][hashtable] $Policy)
    if ($Policy.Type -notin @('REG_DWORD', 'REG_SZ')) { throw "Unsupported registry type $($Policy.Type)." }
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$HiveName\$($Policy.Path)")
    if ($null -eq $key) { return @{ Passed = $false; Actual = '<missing key>'; ActualKind = '<missing>' } }
    try {
        if ($key.GetValueNames() -notcontains $Policy.Name) {
            return @{ Passed = $false; Actual = '<missing value>'; ActualKind = '<missing>' }
        }
        $kind = $key.GetValueKind($Policy.Name)
        $actual = $key.GetValue($Policy.Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $passed = Test-PolicyValueData -Type $Policy.Type -ActualKind $kind -Actual $actual -Expected $Policy.Data
        return @{ Passed = $passed; Actual = $actual; ActualKind = $kind }
    }
    finally { $key.Dispose() }
}

function Get-DismMountedImageInfoText {
    [CmdletBinding()]
    param()

    $savedPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $mountedInfoLines = @(& $script:DismExe '/Get-MountedImageInfo' 2>&1 | ForEach-Object { $_.ToString() })
        $mountedInfoExitCode = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = $savedPreference }
    if ($null -eq $mountedInfoExitCode -or $mountedInfoExitCode -ne 0) {
        throw "DISM /Get-MountedImageInfo failed (exit $mountedInfoExitCode): $($mountedInfoLines -join "`n")"
    }
    return ($mountedInfoLines -join "`n")
}

function Assert-NoReparsePointPath {
    param([Parameter(Mandatory = $true)][string] $Path, [Parameter(Mandatory = $true)][string] $Label)

    $pathCursor = [System.IO.Path]::GetFullPath($Path)
    $pathRoot = [System.IO.Path]::GetPathRoot($pathCursor)
    while (-not [string]::IsNullOrEmpty($pathCursor)) {
        if (Test-Path -LiteralPath $pathCursor) {
            $pathItem = Get-Item -LiteralPath $pathCursor -Force -ErrorAction Stop
            if (($pathItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "$Label path contains a reparse-point directory: '$pathCursor'. Choose a normal directory path; redirected paths are refused."
            }
        }
        if ([string]::Equals($pathCursor, $pathRoot, [System.StringComparison]::OrdinalIgnoreCase)) { break }
        $nextPathCursor = Split-Path -Parent $pathCursor
        if ([string]::IsNullOrEmpty($nextPathCursor) -or [string]::Equals($nextPathCursor, $pathCursor, [System.StringComparison]::OrdinalIgnoreCase)) { break }
        $pathCursor = $nextPathCursor
    }
}

function Get-PolicyCatalog {
    [CmdletBinding()]
    param()

    # Structured catalog: static rows are data-driven (WIM-Servicer-Catalogue.json
    # alongside this script, schema_version 1); param-driven rows (AllowTelemetry /
    # DODownloadMode / DeferFeatureUpdatesPeriodInDays / DeferQualityUpdatesPeriodInDays)
    # and the optional TargetReleaseVersion pin remain code-side because their data
    # depends on operator-supplied parameters. WPBT (SYSTEM hive) is handled separately
    # in main; it is NOT part of this catalogue.
    # This function is called more than once per run (plan/preview, then the SOFTWARE-hive
    # section). Reset the accumulators first, otherwise the disclosure counts would double.
    $script:CatalogueUnverifiedRows.Clear()
    $script:CatalogueRowsRequiringBeforeFirstBoot = 0
    $script:CatalogueRowsWithRuntimeGate = 0
    $catalogueFile = Join-Path $PSScriptRoot 'WIM-Servicer-Catalogue.json'
    if (-not (Test-Path -LiteralPath $catalogueFile)) {
        throw "Offline-policy catalogue not found: $catalogueFile (expected next to WIM-Servicer-0.1.0.ps1). Refusing to apply a partially-populated catalogue."
    }
    $catalogueJson = Get-Content -LiteralPath $catalogueFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $catalogueRows = @($catalogueJson.settings)
    if ($catalogueRows.Count -lt 1) {
        throw "Offline-policy catalogue '$catalogueFile' has no 'settings' rows."
    }
    # Schema pin. The Python contract test asserts schema_version 1, but the product must
    # refuse an older/newer document at runtime too, otherwise a hand-edited catalogue
    # could be applied under semantics this script does not implement.
    if ($null -eq (Get-Member -InputObject $catalogueJson -Name 'schema_version' -MemberType Properties)) {
        throw "Offline-policy catalogue '$catalogueFile' is missing 'schema_version'."
    }
    if ([int]$catalogueJson.schema_version -ne 1) {
        throw "Offline-policy catalogue '$catalogueFile' declares schema_version $($catalogueJson.schema_version); this script implements schema_version 1 only."
    }

    # Param-driven rows, merged at their exact original positions (0-based original
    # index in the pre-refactor catalog array).
    # These rows stay in code because their value is a parameter, not catalogue data. They
    # still carry the same provenance shape as catalogue rows so the evidence manifest never
    # shows a written value with no reviewable origin: the label states that the VALUE is an
    # operator parameter and only the path/policy identity is the documented part.
    $paramProvenance = @{ Label = 'OPERATOR-PARAM'; Goal = 'G5'; Scope = 'machine'; DefaultState = 'on'; RequiresBeforeFirstBoot = $false }
    $paramByPosition = @{
        81  = @{ Name = 'AllowTelemetry'; Path = 'Policies\Microsoft\Windows\DataCollection'; Data = $AllowTelemetryValue; Category = 'Privacy'; OriginalLine = 135; CatalogueId = 'PARAM-ALLOWTELEMETRY'; Claims = @('WS1-CATALOGUE-PRIVACY-001'); RuntimeValidation = 'R7 human gate: confirm effective diagnostic level on a booted image; the OS may ignore 0.' }
        87  = @{ Name = 'DODownloadMode'; Path = 'Policies\Microsoft\Windows\DeliveryOptimization'; Data = $DODownloadMode; Category = 'Privacy'; OriginalLine = 141; CatalogueId = 'PARAM-DODOWNLOADMODE'; Claims = @('WS1-CATALOGUE-PRIVACY-001'); RuntimeValidation = 'R7 human gate: confirm Delivery Optimization behavior on a booted image.' }
        159 = @{ Name = 'DeferFeatureUpdatesPeriodInDays'; Path = 'Policies\Microsoft\Windows\WindowsUpdate'; Data = $DeferFeatureDays; Category = 'WindowsUpdate'; OriginalLine = 0; CatalogueId = 'PARAM-DEFERFEATURE'; Claims = @('WS1-CATALOGUE-WINDOWS-UPDATE-001'); RuntimeValidation = 'R7 human gate: confirm deferral behavior; the service enforces its own maximum.' }
        160 = @{ Name = 'DeferQualityUpdatesPeriodInDays'; Path = 'Policies\Microsoft\Windows\WindowsUpdate'; Data = $DeferQualityDays; Category = 'WindowsUpdate'; OriginalLine = 0; CatalogueId = 'PARAM-DEFERQUALITY'; Claims = @('WS1-CATALOGUE-WINDOWS-UPDATE-001'); RuntimeValidation = 'R7 human gate: confirm deferral behavior; the service enforces its own maximum.' }
    }

    # Static rows carry their original position; the merged catalog must be contiguous
    # (0..count-1) so the applied order matches the pre-refactor script.
    # Documented-row contract. Every row must state the goal it serves, the scope and
    # registry role it occupies, the mechanism, the impact, the paths it does NOT cover,
    # how it is validated offline and at runtime, whether it must land before first boot,
    # and its default. The Python schema test enforces the same shape, but the product must
    # refuse an under-documented row at runtime too: an undocumented row cannot be reviewed,
    # and silently applying it would make the catalogue the single unreviewable authority.
    $documentedFields = @('goal', 'scope', 'role', 'purpose', 'mechanism', 'skip_switch', 'default_state', 'impact', 'uncovered', 'offline_validation', 'runtime_validation', 'requires_before_first_boot')
    $documentedGoals = @('G1', 'G2', 'G3', 'G4', 'G5', 'G6', 'G7', 'G8', 'G9')
    $documentedDefaults = @('on', 'off', 'opt-in')
    # Longest prefixes are listed first so a specific label cannot be shadowed. OPERATOR-PARAM
    # is reserved for the code-side rows whose VALUE comes from a parameter (not catalogue data).
    $documentedLabels = @('SOURCED-THIRD-PARTY', 'VERIFIED-LOCAL', 'OPERATOR-PARAM', 'CONFIRMED', 'UNVERIFIED', 'SOURCED', 'INFERRED')
    $staticByPosition = @{}
    # Unique hive+path+value-name. The Python schema validator enforces this and the
    # operator runbook documents it, so the product must enforce it at runtime as well:
    # two rows targeting the same value would otherwise write it twice and make the
    # evidence manifest ambiguous about which desired value actually won.
    $seenTargets = @{}
    foreach ($setting in $catalogueRows) {
        if ($null -eq $setting.position) {
            throw "Offline-policy catalogue row '$([string]$setting.id)' is missing 'position'."
        }
        $pos = [int]$setting.position
        if ($staticByPosition.ContainsKey($pos)) {
            throw "Offline-policy catalogue has a duplicate position $pos."
        }
        $rowId = [string]$setting.id
        foreach ($field in $documentedFields) {
            if ($setting.PSObject.Properties.Name -notcontains $field) {
                throw "Offline-policy catalogue row '$rowId' is missing documented field '$field'. Every row must state its goal, scope, mechanism, impact, uncovered paths and validation so it can be reviewed."
            }
            if ($field -ne 'requires_before_first_boot' -and [string]::IsNullOrWhiteSpace([string]$setting.$field)) {
                throw "Offline-policy catalogue row '$rowId' has an empty documented field '$field'."
            }
        }
        $requiresFirstBoot = $setting.requires_before_first_boot
        if ($requiresFirstBoot -isnot [bool]) {
            throw "Offline-policy catalogue row '$rowId' has a non-boolean 'requires_before_first_boot'."
        }
        if ($documentedGoals -notcontains [string]$setting.goal) {
            throw "Offline-policy catalogue row '$rowId' declares goal '$([string]$setting.goal)'; expected G1-G9."
        }
        if ($documentedDefaults -notcontains [string]$setting.default_state) {
            throw "Offline-policy catalogue row '$rowId' declares default_state '$([string]$setting.default_state)'; expected on, off or opt-in."
        }
        $rowLabel = [string]$setting.label
        $labelRecognised = $false
        foreach ($knownLabel in $documentedLabels) {
            if ($rowLabel.StartsWith($knownLabel, [System.StringComparison]::Ordinal)) { $labelRecognised = $true; break }
        }
        if (-not $labelRecognised) {
            throw "Offline-policy catalogue row '$rowId' carries evidence label '$rowLabel'; expected one of $($documentedLabels -join ', ')."
        }
        # Every row must carry at least one claim anchor. The script cannot read
        # state/CLAIMS.csv at an operator site (the state directory is repository
        # documentation, not a shipped artifact), so it validates the SHAPE here; the
        # repository test suite proves each id actually resolves to a provenance row.
        $rowClaims = @($setting.claims)
        if ($rowClaims.Count -lt 1) {
            throw "Offline-policy catalogue row '$rowId' carries no claim anchor; every row must name at least one state/CLAIMS.csv id."
        }
        foreach ($claimId in $rowClaims) {
            if ([string]$claimId -notmatch '^[A-Z0-9][A-Za-z0-9-]+$') {
                throw "Offline-policy catalogue row '$rowId' carries a malformed claim id '$([string]$claimId)'."
            }
        }
        if ([string]::IsNullOrWhiteSpace([string]$setting.runtime_validation) -or [string]$setting.runtime_validation -notmatch 'R7|human gate|booted') {
            throw "Offline-policy catalogue row '$rowId' must state runtime validation (the R7 human gate); an offline write never proves enforced behaviour."
        }
        if ($requiresFirstBoot) { $script:CatalogueRowsRequiringBeforeFirstBoot++ }
        $script:CatalogueRowsWithRuntimeGate++
        $staticByPosition[$pos] = $setting
        $targetKey = ([string]$setting.hive) + '|' + ([string]$setting.path) + '|' + ([string]$setting.name)
        if ($seenTargets.ContainsKey($targetKey)) {
            throw "Offline-policy catalogue has a duplicate hive+path+name target: $targetKey (rows '$($seenTargets[$targetKey])' and '$([string]$setting.id)')."
        }
        $seenTargets[$targetKey] = [string]$setting.id
    }
    foreach ($key in $paramByPosition.Keys) {
        if ($staticByPosition.ContainsKey($key)) {
            throw "Offline-policy catalogue position $key is used by both a static row and a param-driven row."
        }
    }
    $allPositions = @()
    foreach ($key in $staticByPosition.Keys) { $allPositions += [int]$key }
    foreach ($key in $paramByPosition.Keys) { $allPositions += [int]$key }
    $sortedPositions = @($allPositions | Sort-Object)
    for ($i = 0; $i -lt $sortedPositions.Count; $i++) {
        if ($sortedPositions[$i] -ne $i) {
            throw "Offline-policy catalogue positions are not contiguous (expected $i at sorted position $i)."
        }
    }

    $catalog = [System.Collections.ArrayList]::new()
    foreach ($position in $sortedPositions) {
        if ($paramByPosition.ContainsKey($position)) {
            $row = $paramByPosition[$position]
            $null = $catalog.Add(@{
                Hive = 'SOFTWARE'
                Path = $row.Path
                Name = $row.Name
                Type = 'REG_DWORD'
                Data = $row.Data
                Category = $row.Category
                OriginalLine = $row.OriginalLine
                CatalogueId = $row.CatalogueId
                Claims = @($row.Claims)
                Label = $paramProvenance.Label
                Goal = $paramProvenance.Goal
                Scope = $paramProvenance.Scope
                DefaultState = $paramProvenance.DefaultState
                RuntimeValidation = $row.RuntimeValidation
                RequiresBeforeFirstBoot = $paramProvenance.RequiresBeforeFirstBoot
            })
            $script:CatalogueRowsWithRuntimeGate++
            continue
        }
        $setting = $staticByPosition[$position]
        $type = [string]$setting.type
        $path = [string]$setting.path
        $name = [string]$setting.name
        if ([string]::IsNullOrWhiteSpace($path) -or [string]::IsNullOrWhiteSpace($name)) {
            throw "Offline-policy catalogue row '$([string]$setting.id)' is missing path or name."
        }
        if ($path -match '(^|[\\/])\.\.([\\/]|$)' -or $path -match '^(?:[A-Za-z]:[\\/]|[\\/])' -or $path -match '^(?:HKLM|HKCU|HKCR|HKU|Registry|Registry::):' -or $path -notlike 'Microsoft\*') {
            throw "Offline-policy catalogue row '$([string]$setting.id)' has an unsafe registry path '$path'."
        }
        if ([string]$setting.hive -ne 'SOFTWARE') {
            throw "Offline-policy catalogue row '$([string]$setting.id)' targets unsupported hive '$([string]$setting.hive)'."
        }
        if ($type -notin @('REG_DWORD', 'REG_SZ')) {
            throw "Offline-policy catalogue row '$([string]$setting.id)' has unsupported type '$type'."
        }
        if ($type -eq 'REG_DWORD') {
            if ($setting.data -isnot [int] -and $setting.data -isnot [long]) {
                throw "Offline-policy catalogue row '$([string]$setting.id)' has non-integer REG_DWORD data."
            }
            $data = [int]$setting.data
        }
        else {
            if ($setting.data -isnot [string]) {
                throw "Offline-policy catalogue row '$([string]$setting.id)' has non-string REG_SZ data."
            }
            $data = [string]$setting.data
        }
        # Assign to $null so the Add() return value (the index int) is not emitted
        # into the function's output stream (PowerShell emits method return values).
        $null = $catalog.Add(@{
            Hive = [string]$setting.hive
            Path = $path
            Name = $name
            Type = $type
            Data = $data
            Category = [string]$setting.category
            OriginalLine = [int]$setting.original_line
            # Provenance travels with the value so every written byte can be traced to a
            # catalogue id, a CLAIMS.csv claim and an evidence label in the manifest.
            CatalogueId = [string]$setting.id
            Claims = @($setting.claims)
            Label = [string]$setting.label
            Goal = [string]$setting.goal
            Scope = [string]$setting.scope
            DefaultState = [string]$setting.default_state
            RuntimeValidation = [string]$setting.runtime_validation
            RequiresBeforeFirstBoot = [bool]$setting.requires_before_first_boot
        })
    }

    # Optional TargetReleaseVersion pin (opt-in only; never hardcode into a reference image blindly).
    if (-not [string]::IsNullOrEmpty($TargetReleaseVersionInfo)) {
        $releasePinProvenance = @{ Label = 'OPERATOR-PARAM'; Goal = 'G5'; Scope = 'machine'; DefaultState = 'opt-in'; RequiresBeforeFirstBoot = $false; Claims = @('WS1-CATALOGUE-WINDOWS-UPDATE-001'); RuntimeValidation = 'R7 human gate: confirm the pinned release is installed and the pin blocks an unwanted feature update.' }
        foreach ($releasePinRow in @(
            @{ Name = 'ProductVersion'; Type = 'REG_SZ'; Data = 'Windows 11'; CatalogueId = 'PARAM-TRV-PRODUCTVERSION' },
            @{ Name = 'TargetReleaseVersion'; Type = 'REG_DWORD'; Data = 1; CatalogueId = 'PARAM-TRV-TARGETRELEASEVERSION' },
            @{ Name = 'TargetReleaseVersionInfo'; Type = 'REG_SZ'; Data = $TargetReleaseVersionInfo; CatalogueId = 'PARAM-TRV-INFO' }
        )) {
            # $catalog is an ArrayList here; Add() keeps its element semantics (the +=
            # operator would rebind it to an Object[] and mix element containers).
            $null = $catalog.Add(@{
                Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WindowsUpdate'; OriginalLine = 0; Category = 'WindowsUpdate'
                Name = $releasePinRow.Name; Type = $releasePinRow.Type; Data = $releasePinRow.Data; CatalogueId = $releasePinRow.CatalogueId
                Claims = @($releasePinProvenance.Claims); Label = $releasePinProvenance.Label; Goal = $releasePinProvenance.Goal
                Scope = $releasePinProvenance.Scope; DefaultState = $releasePinProvenance.DefaultState
                RuntimeValidation = $releasePinProvenance.RuntimeValidation; RequiresBeforeFirstBoot = $releasePinProvenance.RequiresBeforeFirstBoot
            })
        }
    }

    # UNVERIFIED catalogue rows are never written by default. W1-0157 requires its
    # own explicit opt-in; this does not assert runtime effect.
    if (-not $EnableUnverifiedWorkplaceJoinValue) {
        $catalog = @($catalog | Where-Object { $_.CatalogueId -ne 'W1-0157' })
    }

    # Apply -Skip* filters (default: apply everything, preserving v3 behavior).
    $skip = @()
    if ($SkipEdge) { $skip += 'Edge' }
    if ($SkipWindowsAI) { $skip += 'WindowsAI' }
    if ($SkipPrivacy) { $skip += 'Privacy' }
    if ($SkipAntiMDM) { $skip += 'AntiMDM' }
    if ($SkipHardening) { $skip += 'Hardening' }
    if ($SkipWindowsUpdate) { $skip += 'WindowsUpdate' }

    if ($skip.Count -gt 0) {
        $catalog = @($catalog | Where-Object { $skip -notcontains $_.Category })
    }
    if ($SkipStoreAutoUpdate) {
        # Omission is not deletion: an existing AutoDownload policy survives.
        $catalog = @($catalog | Where-Object {
            -not ($_.Hive -eq 'SOFTWARE' -and $_.Path -eq 'Policies\Microsoft\WindowsStore' -and $_.Name -eq 'AutoDownload')
        })
    }

    # Record only UNVERIFIED entries that survived explicit opt-in and category
    # filters. Preview and manifests must describe the effective plan, not merely
    # rows present in the raw source catalogue.
    foreach ($effectiveRow in $catalog) {
        if ([string]$effectiveRow.Label -like 'UNVERIFIED*') {
            $null = $script:CatalogueUnverifiedRows.Add([pscustomobject]@{
                Id = [string]$effectiveRow.CatalogueId
                Category = [string]$effectiveRow.Category
                Path = [string]$effectiveRow.Path
                Name = [string]$effectiveRow.Name
                Uncovered = 'No runtime-effect claim; see catalogue row.'
            })
        }
    }

    return $catalog
}

# ---------------------------------------------------------------------------
# WS2 shared helper and registry adapter function bodies, staged in-file migration.
# The originals remain in src/ until call sites and Windows PowerShell 5.1 behavior
# have been migrated and verified; duplicate definitions are not a completion claim.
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
    [System.IO.File]::AppendAllText($Path, $Line + [char]10, $utf8NoBom)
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

# WS2 registry adapter allow-list. Writes remain restricted to researched policy values.
$script:AllowedPolicyValues = @{
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM' = @('AutoEnrollMDM', 'DisableRegistration')
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WorkplaceJoin' = @('BlockAADWorkplaceJoin')
}

function Assert-AllowListedPolicyValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Name
    )
    if (-not $script:AllowedPolicyValues.ContainsKey($Path) -or $Name -notin $script:AllowedPolicyValues[$Path]) {
        throw 'Registry adapter refused a path/value outside its WS2 policy allow-list.'
    }
}

function Resolve-RegistrySubPath {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $Path)
    if ($Path -notmatch '^HKLM:\\(.+)$') { throw 'Only HKLM policy paths are permitted.' }
    return $Matches[1].Replace('/', '\')
}

function Read-RegistryPolicyValueState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Name
    )
    Assert-AllowListedPolicyValue -Path $Path -Name $Name
    $subPath = Resolve-RegistrySubPath -Path $Path
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($subPath, $false)
    if ($null -eq $key) {
        return @{ key_existed = $false; value_existed = $false; kind = $null; data = $null }
    }
    try {
        $names = @($key.GetValueNames())
        if ($Name -notin $names) {
            return @{ key_existed = $true; value_existed = $false; kind = $null; data = $null }
        }
        $kind = $key.GetValueKind($Name).ToString()
        $data = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($kind -eq 'Binary') { $data = [Convert]::ToBase64String([byte[]]$data) }
        return @{ key_existed = $true; value_existed = $true; kind = $kind; data = $data }
    }
    finally { $key.Dispose() }
}

function Save-RegistryPolicyValueSnapshot {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Name,
        [Parameter(Mandatory = $true)][string] $SnapshotPath
    )
    Assert-AllowListedPolicyValue -Path $Path -Name $Name
    $parent = Split-Path -Parent $SnapshotPath
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw 'Snapshot parent directory must already exist.' }
    if (Test-Path -LiteralPath $SnapshotPath) { throw 'Snapshot destination already exists; refusing overwrite.' }
    $prior = Read-RegistryPolicyValueState -Path $Path -Name $Name
    if ($prior.value_existed -and $prior.kind -ne 'DWord') {
        throw 'Existing policy value is not REG_DWORD; refusing to snapshot or overwrite an unexpected type.'
    }
    $normalized = ConvertTo-RegistryValueSnapshot -KeyExisted ([bool]$prior.key_existed) `
        -ValueExisted ([bool]$prior.value_existed) -Kind $prior.kind -Data $prior.data
    $document = @{
        schema = 1
        path = $Path
        name = $Name
        state = $normalized
        generated_utc = [datetime]::UtcNow.ToString('o')
    }
    $json = ConvertTo-Json -InputObject $document -Depth 8
    if (-not $PSCmdlet.ShouldProcess($SnapshotPath, 'Create registry-value state snapshot')) {
        return @{ Outcome = 'WhatIf'; SnapshotPath = $SnapshotPath }
    }
    $encoding = New-Object System.Text.UTF8Encoding($false)
    $stream = [System.IO.File]::Open($SnapshotPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $bytes = $encoding.GetBytes($json)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    }
    finally { $stream.Dispose() }
    return @{ Outcome = 'Saved'; SnapshotPath = $SnapshotPath; Sha256 = Get-Sha256FileHex -Path $SnapshotPath }
}

function ConvertFrom-SnapshotDocument {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $SnapshotPath, [Parameter(Mandatory = $true)][string] $ExpectedSha256)
    if (-not (Test-Path -LiteralPath $SnapshotPath -PathType Leaf)) { throw 'Registry snapshot file is missing.' }
    $bytes = [System.IO.File]::ReadAllBytes($SnapshotPath)
    $algorithm = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = $algorithm.ComputeHash($bytes)
    }
    finally { $algorithm.Dispose() }
    $builder = New-Object System.Text.StringBuilder
    foreach ($byte in $digest) { [void]$builder.Append($byte.ToString('x2')) }
    if ($builder.ToString() -ne $ExpectedSha256.ToLowerInvariant()) { throw 'Registry snapshot hash mismatch; refusing restore.' }
    $encoding = New-Object System.Text.UTF8Encoding($false, $true)
    $json = $encoding.GetString($bytes)
    $doc = $json | ConvertFrom-Json
    if ($doc.schema -ne 1) { throw 'Unsupported registry snapshot schema.' }
    if ([string]::IsNullOrEmpty([string]$doc.path) -or [string]::IsNullOrEmpty([string]$doc.name) -or $null -eq $doc.state) {
        throw 'Registry snapshot document is missing required fields.'
    }
    Assert-AllowListedPolicyValue -Path ([string]$doc.path) -Name ([string]$doc.name)
    if ($doc.schema -isnot [int] -and $doc.schema -isnot [long]) { throw 'Registry snapshot schema must be an integer.' }
    if ($null -eq $doc.state.schema -or $null -eq $doc.state.key_existed -or $null -eq $doc.state.value_existed) {
        throw 'Registry snapshot state is missing required schema fields.'
    }
    if (($doc.state.key_existed -isnot [bool]) -or ($doc.state.value_existed -isnot [bool])) {
        throw 'Registry snapshot existence fields must be JSON booleans.'
    }
    $kind = if ($null -ne $doc.state.kind) { [string]$doc.state.kind } else { $null }
    $data = $doc.state.data
    if ([bool]$doc.state.value_existed -and $kind -ne 'DWord') {
        throw 'Registry snapshot contains an unsupported policy value kind.'
    }
    $state = ConvertTo-RegistryValueSnapshot -KeyExisted ([bool]$doc.state.key_existed) `
        -ValueExisted ([bool]$doc.state.value_existed) -Kind $kind -Data $data
    if ([int]$doc.state.schema -ne 1) { throw 'Unsupported registry value state schema.' }
    return @{ Document = $doc; State = $state }
}

function Set-RegistryPolicyValueState {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Name,
        [Parameter(Mandatory = $true)][string] $Kind,
        [Parameter(Mandatory = $true)][object] $Data
    )
    Assert-AllowListedPolicyValue -Path $Path -Name $Name
    if ($Kind -ne 'DWord') { throw 'Only REG_DWORD policy values are supported by this adapter.' }
    if (-not $PSCmdlet.ShouldProcess("$Path\$Name", 'Set allow-listed registry policy DWORD')) { return }
    $subPath = Resolve-RegistrySubPath -Path $Path
    $key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($subPath)
    if ($null -eq $key) { throw 'Unable to create or open the allow-listed policy key.' }
    try {
        $registryKind = [Microsoft.Win32.RegistryValueKind][System.Enum]::Parse([Microsoft.Win32.RegistryValueKind], $Kind)
        $value = $Data
        switch ($Kind) {
            'Binary' { $value = [Convert]::FromBase64String([string]$Data) }
            'MultiString' { $value = [string[]]@($Data) }
            'DWord' {
                $unsigned = [Convert]::ToUInt32($Data)
                $value = [BitConverter]::ToInt32([BitConverter]::GetBytes($unsigned), 0)
            }
            'QWord' { $value = [long]$Data }
        }
        $key.SetValue($Name, $value, $registryKind)
    }
    finally { $key.Dispose() }
}

function Remove-RegistryPolicyValueState {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([Parameter(Mandatory = $true)][string] $Path, [Parameter(Mandatory = $true)][string] $Name)
    Assert-AllowListedPolicyValue -Path $Path -Name $Name
    if (-not $PSCmdlet.ShouldProcess("$Path\\$Name", 'Remove allow-listed registry policy value')) { return }
    $subPath = Resolve-RegistrySubPath -Path $Path
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($subPath, $true)
    if ($null -eq $key) { return }
    try { $key.DeleteValue($Name, $false) }
    finally { $key.Dispose() }
}

function Remove-NewEmptyRegistryPolicyKey {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([Parameter(Mandatory = $true)][string] $Path)
    if (-not $script:AllowedPolicyValues.ContainsKey($Path)) { throw 'Key is not allow-listed.' }
    $subPath = Resolve-RegistrySubPath -Path $Path
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($subPath, $false)
    if ($null -eq $key) { return $false }
    try {
        if ($key.GetValueNames().Length -ne 0 -or $key.GetSubKeyNames().Length -ne 0) { return $false }
    }
    finally { $key.Dispose() }
    $separator = $subPath.LastIndexOf('\')
    if ($separator -lt 1) { return $false }
    $parentPath = $subPath.Substring(0, $separator)
    $leafName = $subPath.Substring($separator + 1)
    if (-not $PSCmdlet.ShouldProcess($Path, 'Remove newly created empty policy key')) { return $false }
    $parent = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($parentPath, $true)
    if ($null -eq $parent) { return $false }
    try { $parent.DeleteSubKey($leafName, $false); return $true }
    finally { $parent.Dispose() }
}

function Restore-RegistryPolicyValueSnapshot {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)][string] $SnapshotPath,
        [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string] $ExpectedSha256
    )
    $loaded = ConvertFrom-SnapshotDocument -SnapshotPath $SnapshotPath -ExpectedSha256 $ExpectedSha256
    $doc = $loaded.Document
    $prior = $loaded.State
    $current = Read-RegistryPolicyValueState -Path ([string]$doc.path) -Name ([string]$doc.name)
    $restorePlan = Get-RegistryValueRestorePlan -Snapshot $prior -CurrentState $current
    if ($restorePlan.operation -eq 'NoOp' -and -not $restorePlan.remove_key_if_empty) {
        return @{ Outcome = 'AlreadyRestored'; Path = $doc.path; Name = $doc.name }
    }
    if (-not $PSCmdlet.ShouldProcess("$($doc.path)\$($doc.name)", 'Restore captured registry policy value state')) {
        return @{ Outcome = 'WhatIf'; Path = $doc.path; Name = $doc.name; Plan = $restorePlan }
    }
    if ($restorePlan.operation -eq 'RestoreValue') {
        Set-RegistryPolicyValueState -Path ([string]$doc.path) -Name ([string]$doc.name) -Kind ([string]$restorePlan.kind) -Data $restorePlan.data -Confirm:$false
    }
    elseif ($restorePlan.operation -eq 'RemoveValue') {
        Remove-RegistryPolicyValueState -Path ([string]$doc.path) -Name ([string]$doc.name) -Confirm:$false
    }
    if ($restorePlan.remove_key_if_empty) {
        $removedKey = Remove-NewEmptyRegistryPolicyKey -Path ([string]$doc.path) -Confirm:$false
    }
    else { $removedKey = $false }
    return @{ Outcome = 'Restored'; Path = $doc.path; Name = $doc.name; Operation = $restorePlan.operation; RemovedEmptyKey = $removedKey }
}

# WS2 live-phase function bodies, staged in-file migration.
# The shared native-argument validator is Assert-NativeArgumentFragment above.
# Live dispatch and parameter-boundary migration are not complete yet.
function Assert-NotWs1Parameters {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [hashtable] $BoundParameters
    )
    $ws1Keys = @(
        'ImageFile', 'Index', 'MountDir', 'ScratchDir', 'Backup', 'Discard',
        'SkipEdge', 'SkipWindowsAI', 'SkipPrivacy', 'SkipAntiMDM', 'SkipHardening',
        'SkipWindowsUpdate', 'SkipStoreAutoUpdate', 'AllowTelemetryValue', 'DODownloadMode',
        'DeferFeatureDays', 'DeferQualityDays', 'TargetReleaseVersionInfo', 'SkipVerification', 'EnableUnverifiedWpbtValue'
    )
    foreach ($key in $ws1Keys) {
        if ($BoundParameters.ContainsKey($key)) {
            throw "WS2 refuses WS1 parameter '-$key'. Use WIM-Servicer-0.1.0.ps1 for offline image servicing."
        }
    }
}

# WS2 operates on a live endpoint only. Refuse a path that looks like a mounted
# offline Windows image or an image file, so the tool cannot be aimed at a WIM.
function Assert-NotMountedImagePath {
    [CmdletBinding()]
    param(
        [string] $Path
    )
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    $resolved = $null
    try {
        $resolved = Resolve-Path -LiteralPath $Path -ErrorAction Stop
    }
    catch {
        # Unresolvable path: nothing to refuse on structural grounds here.
        return
    }
    $full = $resolved.ProviderPath
    if ($full -match '\.wim$|\.esd$|\.swm$') {
        throw "WS2 refuses to operate on an image file path: $full"
    }
    if ($full -match '\\Windows\\servicing\\.*\.(wim|esd)$') {
        throw "WS2 refuses to operate on a mounted image servicing path: $full"
    }
    # A directory that contains Windows\System32 almost certainly is a mounted
    # offline image root; refuse rather than risk modifying it.
    try {
        if (Test-Path -LiteralPath (Join-Path $full 'Windows\System32') -ErrorAction SilentlyContinue) {
            throw "WS2 refuses to operate on a path that looks like a mounted Windows image: $full"
        }
    }
    catch [System.Management.Automation.RuntimeException] {
        # Re-throw only the intentional refusal; other errors are ignored.
        if ($_.Exception.Message -like 'WS2 refuses*') { throw }
    }
}

# ---------------------------------------------------------------------------
# IR warning banner (always shown; never blocks read-only Inventory)
# ---------------------------------------------------------------------------
function Show-IrWarning {
    [CmdletBinding()]
    param()
    $lines = @(
        '================================================================================'
        ' WS2 ENROLLMENT REMEDIATION - DEFENSIVE INCIDENT RESPONSE ONLY'
        ' This is NOT a complete APT response. Real IR must run under an authorized plan'
        ' with forensic preservation (memory/disk acquisition) BEFORE cleanup, out-of-band'
        ' communications, and credential/secret rotation. The local OS may be untrustworthy,'
        ' so inventory can be incomplete or deceived.'
        ' For suspected nation-state compromise, the default recommendation is professional'
        ' IR escalation and reimaging from trusted media (e.g. a WS1-serviced image).'
        ' This tool NEVER contacts, authenticates to, probes, or modifies tenant/attacker'
        ' infrastructure. No counter-actions. No collection beyond local defense needs.'
        '================================================================================'
    )
    foreach ($line in $lines) { Write-Host $line }
}

# ---------------------------------------------------------------------------
# Precondition checks (read-only; do not mutate system state)
# ---------------------------------------------------------------------------
function Assert-Preconditions {
    [CmdletBinding()]
    param()
    # Best-effort OS check. We deliberately avoid the PowerShell 7 automatic
    # IsWindows variable so this stays Windows PowerShell 5.1 compatible.
    if ($env:OS -and $env:OS -notlike '*Windows*') {
        throw "WS2 requires Windows. Current OS: $($env:OS)"
    }
    if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) {
        throw 'WS2 requires Windows. The Windows identity APIs are unavailable on this platform.'
    }
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    $elevated = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $elevated) {
        throw "WS2 requires elevation (Run as Administrator). Apply/Plan require it; Inventory is read-only but still expects admin for full coverage."
    }
}

function Get-ApplyRiskGateSummary {
    [CmdletBinding()]
    param(
        [switch] $BreakGlassLocalAdminAvailable,
        [switch] $BitLockerRecoveryKeyAvailable,
        [switch] $RiskGateOverride,
        [string] $RiskGateOverrideReason,
        [switch] $Enforce
    )

    if ($RiskGateOverride -and [string]::IsNullOrWhiteSpace($RiskGateOverrideReason)) {
        throw 'RiskGateOverride requires -RiskGateOverrideReason from the supported reason categories.'
    }
    $prerequisitesAcknowledged = [bool]$BreakGlassLocalAdminAvailable -and [bool]$BitLockerRecoveryKeyAvailable
    $overrideAcknowledged = [bool]$RiskGateOverride -and -not [string]::IsNullOrWhiteSpace($RiskGateOverrideReason)
    if ($Enforce -and -not ($prerequisitesAcknowledged -or $overrideAcknowledged)) {
        throw 'Apply blocked by risk gate: confirm -BreakGlassLocalAdminAvailable and -BitLockerRecoveryKeyAvailable, or use an explicit -RiskGateOverride with a reason category. Do not provide credentials or the recovery key itself.'
    }

    $state = 'preview-unacknowledged'
    if ($prerequisitesAcknowledged) { $state = 'prerequisites-acknowledged' }
    elseif ($overrideAcknowledged) { $state = 'operator-override' }
    return [ordered]@{
        state = $state
        break_glass_local_admin_available = [bool]$BreakGlassLocalAdminAvailable
        bitlocker_recovery_key_available = [bool]$BitLockerRecoveryKeyAvailable
        override_acknowledged = $overrideAcknowledged
        override_reason_category = if ($overrideAcknowledged) { $RiskGateOverrideReason } else { $null }
        operator_must_assess = @('account lockout', 'loss of legitimate management', 'Windows Update', 'sign-in', 'BitLocker recovery', 'VPN/network connectivity', 'EDR coverage')
        secret_material_collected = $false
    }
}

# ---------------------------------------------------------------------------
# INVENTORY (read-only)
# ---------------------------------------------------------------------------

function Get-RedactedIdentifierValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][AllowNull()][AllowEmptyString()][string] $Value,
        [Parameter(Mandatory = $false)][ValidateSet('Upn', 'Url')][string] $Kind = 'Upn'
    )

    # Deterministic, non-reversible display form for an incident identifier.
    # The goal is a stable correlation label that is useless off-host without a
    # dictionary: '<redacted upn>' plus a short hash of the normalized value.
    # Never embed the original value in the output.
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $normalized = $Value.Trim().ToLowerInvariant()
    $digest = Get-Sha256StringHex -Text $normalized
    $shortHash = $digest.Substring(0, 12)
    if ($Kind -eq 'Upn') { return "<redacted upn>#$shortHash" }
    # URL: keep nothing but a scheme marker; the host alone can identify a tenant.
    return "<redacted url>#$shortHash"
}

function Get-RegistryProviderSubPath {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $Path)

    # NATIVE-ARGUMENT SAFETY: inventory locators are PowerShell provider paths
    # (for example 'Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\SOFTWARE\...'
    # or 'HKEY_LOCAL_MACHINE\SOFTWARE\...' or 'HKLM:\SOFTWARE\...'). reg.exe does not
    # accept provider-qualified or PSDrive paths, so any reg.exe call must first
    # convert to a bare HKLM\... form. Returns $null when the path is not an HKLM
    # registry path, which callers must treat as a refusal.
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $candidate = $Path.Trim()
    $providerPrefix = 'Microsoft.PowerShell.Core\Registry::'
    if ($candidate.StartsWith($providerPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        $candidate = $candidate.Substring($providerPrefix.Length)
    }
    elseif ($candidate.StartsWith('Registry::', [System.StringComparison]::OrdinalIgnoreCase)) {
        $candidate = $candidate.Substring('Registry::'.Length)
    }
    if ($candidate.StartsWith('HKEY_LOCAL_MACHINE\', [System.StringComparison]::OrdinalIgnoreCase)) {
        return ('HKLM\' + $candidate.Substring('HKEY_LOCAL_MACHINE\'.Length))
    }
    if ($candidate.StartsWith('HKLM:\', [System.StringComparison]::OrdinalIgnoreCase)) {
        return ('HKLM\' + $candidate.Substring('HKLM:\'.Length))
    }
    if ($candidate.StartsWith('HKLM\', [System.StringComparison]::OrdinalIgnoreCase)) { return $candidate }
    return $null
}

function Get-EntraJoinState {
    [CmdletBinding()]
    param()
    # Privacy guard (G-INVENTORY-PRIVACY): dsregcmd /status emits DeviceId, TenantId,
    # TenantName, UserEmail/UPN, ExecutingAccountName and MDM service URLs. Those are
    # incident identifiers and must never reach a shareable artifact. Only an
    # allow-listed set of join-state booleans is retained; the raw text is hashed for
    # chain-of-custody and then discarded in memory. The hash still lets an operator
    # prove a specific local capture existed without shipping its contents.
    $retainedJoinKeys = @('AzureAdJoined', 'DomainJoined', 'EnterpriseJoined', 'DeviceAuthStatus')
    $result = @{ Category = 'EntraJoinState'; Source = 'dsregcmd /status'; Redaction = 'identifier-allowlist'; Parsed = @{}; Hash = $null; Attribution = 'unknown' }
    try {
        $tmpOut = [System.IO.Path]::GetTempFileName()
        $proc = Start-Process -FilePath 'dsregcmd.exe' -ArgumentList '/status' -NoNewWindow -PassThru -Wait -RedirectStandardOutput $tmpOut -ErrorAction Stop
        $raw = [System.IO.File]::ReadAllText($tmpOut)
        Remove-Item -LiteralPath $tmpOut -ErrorAction SilentlyContinue
        $result.Hash = Get-Sha256StringHex -Text $raw
        $parsed = @{}
        foreach ($line in $raw -split "`r?`n") {
            if ($line -match '^\s*(.+?)\s*:\s*(.+?)\s*$') {
                $key = $Matches[1].Trim()
                $value = $Matches[2].Trim()
                if ($retainedJoinKeys -contains $key) { $parsed[$key] = $value }
            }
        }
        $result.Parsed = $parsed
        if ($parsed.ContainsKey('AzureAdJoined') -and $parsed['AzureAdJoined'] -eq 'YES') {
            $result.Attribution = 'linked'
        }
    }
    catch {
        $result['Error'] = $_.Exception.Message
    }
    # Safety net: never return identifier-bearing keys even if the parse changes.
    $forbiddenValueKeys = @('DeviceId', 'TenantId', 'TenantName', 'UserEmail', 'UPN', 'ExecutingAccountName')
    foreach ($forbidden in $forbiddenValueKeys) {
        if ($result.Parsed.ContainsKey($forbidden)) { $result.Parsed.Remove($forbidden) }
    }
    return $result
}

function Get-MdmEnrollmentInventory {
    [CmdletBinding()]
    param()
    $items = @()
    $root = 'HKLM:\SOFTWARE\Microsoft\Enrollments'
    if (-not (Test-Path -LiteralPath $root)) { return $items }
    foreach ($child in Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue) {
        $guid = $child.PSChildName
        if ($guid -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { continue }
        $props = @{}
        try {
            $props = Get-ItemProperty -LiteralPath $child.PSPath -ErrorAction SilentlyContinue
        }
        catch { }
        $upn = $null
        $discovery = $null
        if ($props -and (Get-Member -InputObject $props -Name 'UPN' -MemberType Properties)) { $upn = $props.UPN }
        if ($props -and (Get-Member -InputObject $props -Name 'DiscoveryServiceFullURL' -MemberType Properties)) { $discovery = $props.DiscoveryServiceFullURL }
        # Privacy guard: a UPN and an MDM discovery URL can identify the tenant and the
        # user. Default behaviour stores a redacted display form so inventory.json and
        # inventory-report.txt are shareable; -IncludeIncidentIdentifiers keeps the raw
        # values and is only for operator-controlled evidence storage.
        $upnShown = if ($IncludeIncidentIdentifiers) { $upn } else { Get-RedactedIdentifierValue -Value $upn -Kind 'Upn' }
        $discoveryShown = if ($IncludeIncidentIdentifiers) { $discovery } else { Get-RedactedIdentifierValue -Value $discovery -Kind 'Url' }
        $items += @{
            Category    = 'MdmEnrollment'
            Locator     = $child.PSPath
            EnrollmentId = $guid
            Type        = 'RegistryKey'
            Observed    = @{ UPN = $upnShown; DiscoveryServiceFullURL = $discoveryShown; IdentifiersRedacted = (-not $IncludeIncidentIdentifiers) }
            Attribution = 'possibly-linked'
            ProposedAction = 'remove-key-with-backup'
        }
        # Enrollments\Status counterpart
        $statusPath = "HKLM:\SOFTWARE\Microsoft\Enrollments\Status\$guid"
        if (Test-Path -LiteralPath $statusPath) {
            $items += @{
                Category    = 'MdmEnrollmentStatus'
                Locator     = $statusPath
                EnrollmentId = $guid
                Type        = 'RegistryKey'
                Observed    = @{}
                Attribution = 'possibly-linked'
                ProposedAction = 'remove-key-with-backup'
            }
        }
    }
    return $items
}

function Get-OmadmAccountInventory {
    [CmdletBinding()]
    param()
    $items = @()
    $root = 'HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts'
    if (-not (Test-Path -LiteralPath $root)) { return $items }
    foreach ($child in Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue) {
        $guid = $child.PSChildName
        $items += @{
            Category    = 'OmadmAccount'
            Locator     = $child.PSPath
            EnrollmentId = $guid
            Type        = 'RegistryKey'
            Observed    = @{}
            Attribution = 'possibly-linked'
            ProposedAction = 'remove-key-with-backup'
        }
    }
    return $items
}

function Get-EnrollmentScheduledTaskInventory {
    [CmdletBinding()]
    param()
    $items = @()
    $taskRoot = '\Microsoft\Windows\EnterpriseMgmt\'
    try {
        $tasks = Get-ScheduledTask -TaskPath $taskRoot -ErrorAction SilentlyContinue
    }
    catch { return $items }
    foreach ($task in $tasks) {
        $guid = $null
        if ($task.TaskPath -match '\\EnterpriseMgmt\\([0-9a-fA-F-]{36})\\') { $guid = $Matches[1] }
        $items += @{
            Category     = 'EnrollmentScheduledTask'
            Locator      = ($task.TaskPath + $task.TaskName)
            EnrollmentId = $guid
            Type         = 'ScheduledTask'
            Observed     = @{ TaskName = $task.TaskName; State = $task.State }
            Attribution  = if ($guid) { 'possibly-linked' } else { 'unknown' }
            ProposedAction = 'unregister-task-with-backup'
        }
    }
    return $items
}

function Get-EnrollmentCertificateInventory {
    [CmdletBinding()]
    param()
    $items = @()
    # Name/issuer/thumbprint/template metadata only. Never read or export private keys.
    $stores = @('Cert:\LocalMachine\My', 'Cert:\LocalMachine\CA', 'Cert:\LocalMachine\Root', 'Cert:\CurrentUser\My')
    $flagKeywords = @('Intune', 'MDM', 'SC_Online', 'MS-Organization-Access', 'Microsoft Device Management')
    foreach ($store in $stores) {
        if (-not (Test-Path -LiteralPath $store)) { continue }
        foreach ($cert in Get-ChildItem -LiteralPath $store -ErrorAction SilentlyContinue) {
            $issuer = $cert.Issuer
            $subject = $cert.Subject
            $flagged = $false
            foreach ($kw in $flagKeywords) {
                if ($issuer -like "*$kw*" -or $subject -like "*$kw*") { $flagged = $true; break }
            }
            $items += @{
                Category     = 'Certificate'
                Locator      = ($store + '\' + $cert.Thumbprint)
                EnrollmentId = $null
                Type         = 'Certificate'
                Observed     = @{
                    Thumbprint = $cert.Thumbprint
                    Issuer     = $issuer
                    Subject    = $subject
                    NotAfter   = $cert.NotAfter.ToString('o')
                    Store      = $store
                }
                Attribution  = if ($flagged) { 'possibly-linked' } else { 'unrelated-unless-linked' }
                # MS-Organization-Access proves device identity to Entra; never delete it.
                ProposedAction = if ($issuer -like '*MS-Organization-Access*' -or $subject -like '*MS-Organization-Access*') { 'retain-flag' } else { 'remove-cert-with-backup-if-linked' }
            }
        }
    }
    return $items
}

function Get-ManagementAgentInventory {
    [CmdletBinding()]
    param()
    $items = @()
    # Intune Management Extension service + registry (community-consistent; verify per build).
    try {
        $svc = Get-Service -Name 'IntuneManagementExtension' -ErrorAction SilentlyContinue
    }
    catch { $svc = $null }
    if ($svc) {
        $items += @{
            Category     = 'ManagementAgent'
            Locator      = 'Service:IntuneManagementExtension'
            EnrollmentId = $null
            Type         = 'Service'
            Observed     = @{ DisplayName = $svc.DisplayName; Status = $svc.Status; StartType = $svc.StartType }
            Attribution  = 'possibly-linked'
            ProposedAction = 'stop-and-disable-with-backup'
        }
    }
    $imeReg = 'HKLM:\SOFTWARE\Microsoft\IntuneManagementExtension'
    if (Test-Path -LiteralPath $imeReg) {
        $items += @{
            Category     = 'ManagementAgentRegistry'
            Locator      = $imeReg
            EnrollmentId = $null
            Type         = 'RegistryKey'
            Observed     = @{}
            Attribution  = 'possibly-linked'
            ProposedAction = 'remove-key-with-backup'
        }
    }
    return $items
}

function Get-PushedPolicyInventory {
    [CmdletBinding()]
    param()
    $items = @()
    $providers = 'HKLM:\SOFTWARE\Microsoft\PolicyManager\Providers'
    if (Test-Path -LiteralPath $providers) {
        foreach ($child in Get-ChildItem -LiteralPath $providers -ErrorAction SilentlyContinue) {
            $guid = $child.PSChildName
            $items += @{
                Category     = 'PushedPolicyProvider'
                Locator      = $child.PSPath
                EnrollmentId = $guid
                Type         = 'RegistryKey'
                Observed     = @{}
                Attribution  = 'possibly-linked'
                ProposedAction = 'remove-key-with-backup-if-linked'
            }
        }
    }
    return $items
}

function Get-PerUserArtifactInventory {
    [CmdletBinding()]
    param()
    $items = @()
    # Metadata only. Never read or export token contents (WAM/IdentityCRL).
    $paths = @(
        'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\WorkplaceJoin',
        'HKCU:\Software\Microsoft\IdentityCRL',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\AAD'
    )
    foreach ($p in $paths) {
        if (Test-Path -LiteralPath $p) {
            $items += @{
                Category     = 'PerUserArtifact'
                Locator      = $p
                EnrollmentId = $null
                Type         = 'RegistryKey'
                Observed     = @{ Note = 'metadata-only; token contents not read or exported' }
                Attribution  = 'unknown'
                ProposedAction = 'retain-unless-explicitly-linked-by-operator'
            }
        }
    }
    return $items
}

function Get-ProvisioningPackageInventory {
    [CmdletBinding()]
    param()
    $items = @()
    $dir = 'C:\Windows\Provisioning\Packages'
    if (Test-Path -LiteralPath $dir) {
        foreach ($pkg in Get-ChildItem -LiteralPath $dir -Filter '*.ppkg' -ErrorAction SilentlyContinue) {
            $items += @{
                Category     = 'ProvisioningPackage'
                Locator      = $pkg.FullName
                EnrollmentId = $null
                Type         = 'File'
                Observed     = @{ Name = $pkg.Name; Size = $pkg.Length; Hash = (Get-Sha256FileHex -Path $pkg.FullName) }
                Attribution  = 'unknown'
                ProposedAction = 'retain-unless-explicitly-linked-by-operator'
            }
        }
    }
    return $items
}

function Get-EnrollmentEventLogInventory {
    [CmdletBinding()]
    param(
        [string] $OutputDirectory,
        [bool] $Export,
        [string] $LogPath
    )
    $channels = @(
        'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin',
        'Microsoft-Windows-AAD/Operational',
        'Microsoft-Windows-TaskScheduler/Operational'
    )
    $items = @()
    foreach ($channel in $channels) {
        $present = $false
        try { $present = [bool](Get-WinEvent -ListLog $channel -ErrorAction SilentlyContinue) } catch { }
        $exportedPath = $null
        if ($Export -and $present -and $OutputDirectory -and -not $WhatIfPreference) {
            $safe = ($channel -replace '[^\w\-]', '_')
            $exportedPath = Join-Path $OutputDirectory ("eventlog-$safe.evtx")
            try {
                # /ow:true is deliberately NOT used: an evidence export must never overwrite
                # an existing .evtx, and a silent overwrite would corrupt prior evidence.
                if (Test-Path -LiteralPath $exportedPath) {
                    throw "Event-log export destination already exists: '$exportedPath'."
                }
                $arguments = @('epl', $channel, ('"' + $exportedPath + '"'))
                Assert-NativeArgumentFragment -ArgumentList $arguments
                $wevtutil = Start-Process -FilePath 'wevtutil.exe' -ArgumentList $arguments -NoNewWindow -PassThru -Wait
                if ($wevtutil.ExitCode -ne 0) {
                    throw "wevtutil epl returned exit code $($wevtutil.ExitCode) for channel '$channel'."
                }
                if (-not (Test-Path -LiteralPath $exportedPath -PathType Leaf)) {
                    throw "wevtutil reported success but '$exportedPath' was not created."
                }
                $hash = Get-Sha256FileHex -Path $exportedPath
                Write-JsonEventLogLine -LogPath $LogPath -Event @{ event = 'eventlog-export'; channel = $channel; path = $exportedPath; hash = $hash }
            }
            catch {
                # Evidence-export failure must be visible, not swallowed.
                $exportedPath = $null
                Write-JsonEventLogLine -LogPath $LogPath -Event @{ event = 'eventlog-export-failed'; channel = $channel; error = $_.Exception.Message }
                Write-Host "WS2 event-log export failed for '$channel': $($_.Exception.Message)"
            }
        }
        $items += @{
            Category     = 'EventLogChannel'
            Locator      = $channel
            EnrollmentId = $null
            Type         = 'EventLog'
            Observed     = @{ Present = $present; ExportedPath = $exportedPath }
            Attribution  = 'unknown'
            ProposedAction = 'preserve-as-evidence'
        }
    }
    return $items
}

function Invoke-Inventory {
    [CmdletBinding()]
    param(
        [string] $OutputDirectory,
        [string] $LogPath
    )
    Write-Host 'WS2 Inventory (read-only discovery). No system state will be changed.'
    $inventory = @{
        RunId      = $script:RunId
        Phase      = 'Inventory'
        GeneratedUtc = [datetime]::UtcNow.ToString('o')
        Host       = [System.Environment]::MachineName
        Artifacts  = @()
    }
    $inventory.Artifacts += Get-EntraJoinState
    $inventory.Artifacts += Get-MdmEnrollmentInventory
    $inventory.Artifacts += Get-OmadmAccountInventory
    $inventory.Artifacts += Get-EnrollmentScheduledTaskInventory
    if (-not $SkipCertificateInventory) {
        $inventory.Artifacts += Get-EnrollmentCertificateInventory
    }
    $inventory.Artifacts += Get-ManagementAgentInventory
    $inventory.Artifacts += Get-PushedPolicyInventory
    $inventory.Artifacts += Get-PerUserArtifactInventory
    $inventory.Artifacts += Get-ProvisioningPackageInventory
    $inventory.Artifacts += Get-EnrollmentEventLogInventory -OutputDirectory $OutputDirectory -Export (-not $SkipEventLogExport) -LogPath $LogPath
    return $inventory
}

# ---------------------------------------------------------------------------
# PLAN (read-only)
# ---------------------------------------------------------------------------
function Invoke-Plan {
    [CmdletBinding()]
    param(
        [object] $Inventory,
        [string[]] $Selection,
        [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-f]{64}$')][string] $InventorySha256
    )
    $plan = @{
        RunId        = $script:RunId
        Phase        = 'Plan'
        GeneratedUtc = [datetime]::UtcNow.ToString('o')
        Selection    = $Selection
        SourceInventorySha256 = $InventorySha256
        Actions      = @()
    }
    $selectedSet = @{}
    if ($Selection) {
        foreach ($s in $Selection) { $selectedSet[$s] = $true }
    }
    foreach ($artifact in $Inventory.Artifacts) {
        if ($artifact.Category -eq 'EntraJoinState') { continue }
        $linked = $false
        if ($Selection) {
            if ($artifact.EnrollmentId -and $selectedSet.ContainsKey($artifact.EnrollmentId)) { $linked = $true }
            if ($artifact.Observed -and $artifact.Observed.UPN -and $selectedSet.ContainsKey($artifact.Observed.UPN)) { $linked = $true }
        }
        else {
            # No selection supplied: FAIL CLOSED. Only artifacts whose attribution is
            # 'linked' (positive linkage evidence) remain eligible. 'possibly-linked' is
            # the default attribution for most inventory rows and is only a hint, so
            # auto-planning removal for it would delete everything found. 'possibly-linked'
            # and 'unknown' are retained and reported; the operator must pass -Selection
            # with the locally discovered enrollment identifier to make them eligible.
            if ($artifact.Attribution -eq 'linked') { $linked = $true }
        }
        if (-not $linked) {
            $plan.Actions += @{
                Locator = $artifact.Locator
                Category = $artifact.Category
                Decision = 'retain'
                Reason = 'not linked to selected enrollment (or no selection and attribution not linked)'
            }
            continue
        }
        if ($artifact.Category -eq 'EnrollmentScheduledTask' -or $artifact.Category -eq 'ManagementAgent') {
            $plan.Actions += @{
                Locator = $artifact.Locator
                Category = $artifact.Category
                Decision = 'retain'
                Reason = 'Apply is blocked until this artifact type has a validated, durable rollback path.'
            }
            continue
        }
        if ($artifact.ProposedAction -like 'retain*' -or $artifact.ProposedAction -like 'preserve*') {
            $plan.Actions += @{
                Locator = $artifact.Locator
                Category = $artifact.Category
                Decision = 'retain'
                Reason = 'flagged retain/preserve (e.g. MS-Organization-Access identity cert)'
            }
            continue
        }
        $plan.Actions += @{
            Locator = $artifact.Locator
            Category = $artifact.Category
            Decision = 'remove'
            Action = $artifact.ProposedAction
            Backup = $true
            Risk = 'removes local enrollment artifact; may disable legitimate management if mislinked'
            Rollback = 're-import registry export / re-register task XML / re-import cert public metadata'
            SourceClaim = 'WS2-MDM-ENROLL-REG-002'
        }
    }
    return $plan
}

function Assert-WS2PlanActionTargets {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][object] $Plan)

    foreach ($action in @($Plan.Actions)) {
        if ($action.Decision -ne 'remove') { continue }
        $locator = [string]$action.Locator
        $actionName = [string]$action.Action
        $allowed = $false
        switch ([string]$action.Category) {
            'MdmEnrollment' {
                $native = Get-RegistryProviderSubPath -Path $locator
                $allowed = ($actionName -eq 'remove-key-with-backup' -and $native -match '^HKLM\SOFTWARE\Microsoft\Enrollments\[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')
            }
            'MdmEnrollmentStatus' {
                $native = Get-RegistryProviderSubPath -Path $locator
                $allowed = ($actionName -eq 'remove-key-with-backup' -and $native -match '^HKLM\SOFTWARE\Microsoft\Enrollments\Status\[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')
            }
            'OmadmAccount' {
                $native = Get-RegistryProviderSubPath -Path $locator
                $allowed = ($actionName -eq 'remove-key-with-backup' -and $native -match '^HKLM\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts\[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')
            }
            'ManagementAgentRegistry' {
                $native = Get-RegistryProviderSubPath -Path $locator
                $allowed = ($actionName -eq 'remove-key-with-backup' -and $native -eq 'HKLM\SOFTWARE\Microsoft\IntuneManagementExtension')
            }
            'PushedPolicyProvider' {
                $native = Get-RegistryProviderSubPath -Path $locator
                $allowed = ($actionName -eq 'remove-key-with-backup-if-linked' -and $native -match '^HKLM\SOFTWARE\Microsoft\PolicyManager\Providers\[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')
            }
            'EnrollmentScheduledTask' {
                throw 'Apply refused: scheduled-task rollback has not been validated; no task will be unregistered.'
            }
            'Certificate' {
                $allowed = ($actionName -eq 'remove-cert-with-backup-if-linked' -and $locator -match '^Cert:\(?:LocalMachine\(?:My|CA|Root)|CurrentUser\My)\[0-9a-fA-F]{40}$')
            }
            'ManagementAgent' {
                throw 'Apply refused: service rollback is not implemented; no management service will be stopped or disabled.'
            }
        }
        if (-not $allowed) {
            throw "Apply refused unsupported WS2 action/target pair for category '$($action.Category)'."
        }
    }
}


function Get-WS2ValidatedApplyPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $PlanPath,
        [Parameter(Mandatory = $true)][string] $ExpectedPlanSha256,
        [Parameter(Mandatory = $true)][string] $InventoryPath
    )

    if (-not (Test-Path -LiteralPath $PlanPath -PathType Leaf)) { throw 'Apply plan file is missing.' }
    if (-not (Test-Path -LiteralPath $InventoryPath -PathType Leaf)) { throw 'Apply source inventory is missing.' }

    # Hash and parse exactly the same snapshots; do not reopen either file after validation.
    $planBytes = [System.IO.File]::ReadAllBytes($PlanPath)
    $inventoryBytes = [System.IO.File]::ReadAllBytes($InventoryPath)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $actualPlanHash = ([System.BitConverter]::ToString($sha.ComputeHash($planBytes)) -replace '-', '').ToLowerInvariant()
        $sha.Initialize()
        $actualInventoryHash = ([System.BitConverter]::ToString($sha.ComputeHash($inventoryBytes)) -replace '-', '').ToLowerInvariant()
    }
    finally { $sha.Dispose() }

    if ($actualPlanHash -ne $ExpectedPlanSha256.ToLowerInvariant()) {
        throw "Plan hash mismatch (expected $ExpectedPlanSha256, got $actualPlanHash). Refusing Apply. ($ExitCode.PlanHashMismatch)"
    }

    $planText = [System.Text.Encoding]::UTF8.GetString($planBytes)
    $inventoryText = [System.Text.Encoding]::UTF8.GetString($inventoryBytes)
    if ($planText.Length -gt 0 -and $planText[0] -eq [char]0xFEFF) { $planText = $planText.Substring(1) }
    if ($inventoryText.Length -gt 0 -and $inventoryText[0] -eq [char]0xFEFF) { $inventoryText = $inventoryText.Substring(1) }
    $plan = $planText | ConvertFrom-Json -ErrorAction Stop
    $inventory = $inventoryText | ConvertFrom-Json -ErrorAction Stop

    if (-not $plan.SourceInventorySha256 -or [string]$plan.SourceInventorySha256 -ne $actualInventoryHash) {
        throw 'Plan source inventory hash mismatch. Refusing Apply.'
    }
    if ($plan.Phase -ne 'Plan') { throw 'Apply plan has an invalid phase marker.' }

    $selection = @()
    if ($null -ne $plan.Selection) { $selection = @($plan.Selection | ForEach-Object { [string]$_ }) }
    $expectedPlan = Invoke-Plan -Inventory $inventory -Selection $selection -InventorySha256 $actualInventoryHash
    Assert-WS2PlanActionTargets -Plan $expectedPlan
    $actualActions = @($plan.Actions)
    $expectedActions = @($expectedPlan.Actions)
    if ($actualActions.Count -ne $expectedActions.Count) { throw 'Apply plan action count does not match its source inventory; refusing Apply.' }

    for ($i = 0; $i -lt $expectedActions.Count; $i++) {
        $expectedAction = $expectedActions[$i]
        $actualAction = $actualActions[$i]
        $expectedNames = @($expectedAction.Keys | ForEach-Object { [string]$_ } | Sort-Object)
        $actualNames = @($actualAction.PSObject.Properties | ForEach-Object { $_.Name } | Sort-Object)
        if (($expectedNames -join '|') -cne ($actualNames -join '|')) {
            throw "Apply plan action $i has missing or unexpected fields; refusing Apply."
        }
        foreach ($name in $expectedNames) {
            $expectedValue = ConvertTo-Json -InputObject $expectedAction[$name] -Compress -Depth 20
            $actualValue = ConvertTo-Json -InputObject $actualAction.PSObject.Properties[$name].Value -Compress -Depth 20
            if ($expectedValue -cne $actualValue) {
                throw "Apply plan action $i field '$name' does not match the recomputed inventory plan; refusing Apply."
            }
        }
    }
    return $plan
}


# ---------------------------------------------------------------------------
# APPLY (gated, backed-up)
# ---------------------------------------------------------------------------
function Backup-RegistryKey {
    [CmdletBinding()]
    param([string] $KeyPath, [string] $BackupDir)

    # Convert the PowerShell provider locator used by inventory into the bare HKLM\...
    # form reg.exe requires. Refuse rather than pass an unusable path.
    $nativePath = Get-RegistryProviderSubPath -Path $KeyPath
    if ($null -eq $nativePath) {
        throw "Backup refused: '$KeyPath' is not a convertible HKLM registry path, so no reg.exe export is possible."
    }
    $safe = ($nativePath -replace '[^\w]', '_')
    $out = Join-Path $BackupDir ("reg-$safe.reg")
    # Backup destinations are never overwritten; a stale file from a previous run must
    # not be mistaken for this run's verified export.
    if (Test-Path -LiteralPath $out) {
        throw "Backup refused: destination already exists: '$out'. Preserve it and re-run with a fresh output directory."
    }
    # Quote every fragment: reg.exe re-splits the joined command line, so an evidence
    # path containing a space would otherwise truncate the export silently.
    $arguments = @('export', ('"' + $nativePath + '"'), ('"' + $out + '"'), '/y')
    Assert-NativeArgumentFragment -ArgumentList $arguments
    $proc = $null
    try {
        $proc = Start-Process -FilePath 'reg.exe' -ArgumentList $arguments -NoNewWindow -PassThru -Wait -ErrorAction Stop
    }
    catch {
        throw "Backup failed: could not start reg.exe for '$nativePath'. $($_.Exception.Message)"
    }
    if ($null -eq $proc) {
        throw 'Backup failed: reg.exe did not return a process handle.'
    }
    if ($proc.ExitCode -ne 0) {
        throw "Backup failed: reg.exe export returned exit code $($proc.ExitCode) for '$nativePath'."
    }
    if (-not (Test-Path -LiteralPath $out -PathType Leaf)) {
        throw "Backup failed: reg.exe reported success but '$out' was not created."
    }
    $expectedHash = Get-Sha256FileHex -Path $out
    if ([string]::IsNullOrWhiteSpace($expectedHash)) {
        throw "Backup failed: could not hash '$out'."
    }
    return @{ Path = $out; Sha256 = $expectedHash; Source = $nativePath }
}

function Invoke-Apply {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [object] $Plan,
        [string] $OutputDirectory,
        [string] $LogPath
    )
    Assert-WS2PlanActionTargets -Plan $Plan
    $backupDir = Join-Path $OutputDirectory 'backups'
    if (-not $WhatIfPreference) {
        New-Item -ItemType Directory -Path $backupDir -Force -ErrorAction Stop | Out-Null
    }
    $results = @()
    foreach ($action in $Plan.Actions) {
        if ($action.Decision -ne 'remove') {
            $results += @{ Locator = $action.Locator; Outcome = 'skipped'; Reason = $action.Reason }
            continue
        }
        $target = $action.Locator
        $shouldMsg = "Remove enrollment artifact: $target ($($action.Action))"
        if (-not $PSCmdlet.ShouldProcess($target, $shouldMsg)) {
            $results += @{ Locator = $target; Outcome = 'whatif' }
            continue
        }
        try {
            switch -Regex ($action.Action) {
                'remove-key-with-backup' {
                    # Backup-RegistryKey throws on any failure; the catch below records
                    # 'failed'. Removal never runs without a verified, hashed backup.
                    $backup = Backup-RegistryKey -KeyPath $target -BackupDir $backupDir
                    Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop
                    $results += @{ Locator = $target; Outcome = 'removed'; Backup = $backup.Path; BackupSha256 = $backup.Sha256; NativePath = $backup.Source }
                }
                'unregister-task-with-backup' {
                    $taskParent = Split-Path $target
                    if (-not $taskParent.EndsWith('\')) { $taskParent = $taskParent + '\' }
                    $task = Get-ScheduledTask -TaskPath $taskParent -TaskName (Split-Path $target -Leaf) -ErrorAction Stop
                    $xml = Export-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath
                    $xmlPath = Join-Path $backupDir ("task-$($task.TaskName).xml")
                    if (Test-Path -LiteralPath $xmlPath) { throw "Backup refused: task XML destination already exists: '$xmlPath'." }
                    [System.IO.File]::WriteAllText($xmlPath, $xml, (New-Object System.Text.UTF8Encoding($false)))
                    if (-not (Test-Path -LiteralPath $xmlPath -PathType Leaf)) { throw 'Backup failed: task XML was not written.' }
                    $xmlSha = Get-Sha256FileHex -Path $xmlPath
                    Unregister-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -Confirm:$false -ErrorAction Stop
                    $results += @{ Locator = $target; Outcome = 'removed'; Backup = $xmlPath; BackupSha256 = $xmlSha }
                }
                'remove-cert-with-backup-if-linked' {
                    $cert = Get-ChildItem -LiteralPath $target -ErrorAction Stop
                    $pubPath = Join-Path $backupDir ("cert-$($cert.Thumbprint).cer")
                    if (Test-Path -LiteralPath $pubPath) { throw "Backup refused: certificate export destination already exists: '$pubPath'." }
                    Export-Certificate -Cert $cert -FilePath $pubPath -ErrorAction Stop | Out-Null
                    if (-not (Test-Path -LiteralPath $pubPath -PathType Leaf)) { throw 'Backup failed: certificate export was not written.' }
                    $cerSha = Get-Sha256FileHex -Path $pubPath
                    Remove-Item -LiteralPath $target -ErrorAction Stop
                    # Honest rollback statement: only the PUBLIC certificate was captured, so
                    # the associated private key cannot be restored locally.
                    $results += @{
                        Locator = $target; Outcome = 'removed'; Backup = $pubPath; BackupSha256 = $cerSha
                        Rollback = 'irreversible-public-metadata-only: public certificate re-import is possible; private key is not recoverable locally'
                    }
                }
                'stop-and-disable-with-backup' {
                    if ($target -like 'Service:*') {
                        $name = $target.Substring('Service:'.Length)
                        $svc = Get-Service -Name $name -ErrorAction Stop
                        $priorStartType = [string]$svc.StartType
                        $priorStatus = [string]$svc.Status
                        if ($svc.Status -ne 'Stopped') { Stop-Service -Name $name -Force -ErrorAction Stop }
                        Set-Service -Name $name -StartupType Disabled -ErrorAction Stop
                        # Record the prior start type so rollback has something to restore.
                        $results += @{
                            Locator = $target; Outcome = 'stopped-disabled'
                            PriorStartType = $priorStartType; PriorStatus = $priorStatus
                            Backup = $null; Rollback = "Set-Service -Name $name -StartupType $priorStartType"
                        }
                    }
                    else {
                        $backup = Backup-RegistryKey -KeyPath $target -BackupDir $backupDir
                        Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop
                        $results += @{ Locator = $target; Outcome = 'removed'; Backup = $backup.Path; BackupSha256 = $backup.Sha256; NativePath = $backup.Source }
                    }
                }
                'remove-key-with-backup-if-linked' {
                    $backup = Backup-RegistryKey -KeyPath $target -BackupDir $backupDir
                    Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop
                    $results += @{ Locator = $target; Outcome = 'removed'; Backup = $backup.Path; BackupSha256 = $backup.Sha256; NativePath = $backup.Source }
                }
                default {
                    $results += @{ Locator = $target; Outcome = 'unsupported-action'; Action = $action.Action }
                }
            }
            $completedAction = $results[$results.Count - 1]
            $completedOutcome = [string]$completedAction.Outcome
            Write-JsonEventLogLine -LogPath $LogPath -Event @{ event = 'apply-action'; locator = $target; outcome = $completedOutcome; action = $action.Action }
        }
        catch {
            $results += @{ Locator = $target; Outcome = 'failed'; Error = $_.Exception.Message }
            Write-JsonEventLogLine -LogPath $LogPath -Event @{ event = 'apply-action'; locator = $target; outcome = 'failed'; error = $_.Exception.Message }
        }
    }
    return $results
}

# ---------------------------------------------------------------------------
# VERIFY (idempotence)
# ---------------------------------------------------------------------------
function Invoke-Verify {
    [CmdletBinding()]
    param(
        [object] $Plan,
        [object] $FreshInventory
    )
    $removed = 0; $retained = 0; $skipped = 0; $failed = 0; $unresolved = 0
    $remainingLocators = @{}
    foreach ($a in $FreshInventory.Artifacts) {
        if ($a.Category -ne 'EntraJoinState') { $remainingLocators[$a.Locator] = $true }
    }
    foreach ($action in $Plan.Actions) {
        switch ($action.Decision) {
            'remove' {
                if ($remainingLocators.ContainsKey($action.Locator)) { $unresolved++; $failed++ }
                else { $removed++ }
            }
            'retain' { $retained++ }
            default { $skipped++ }
        }
    }
    return @{
        Removed = $removed; Retained = $retained; Skipped = $skipped
        Failed = $failed; Unresolved = $unresolved
    }
}

# ---------------------------------------------------------------------------
# ROLLBACK
# ---------------------------------------------------------------------------
function Invoke-Rollback {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [string] $OutputDirectory,
        [string] $LogPath
    )
    $backupDir = Join-Path $OutputDirectory 'backups'
    $applyResultsPath = Join-Path $OutputDirectory 'apply-results.json'
    $restored = 0; $failed = 0; $unrestorable = @()
    if (-not (Test-Path -LiteralPath $backupDir -PathType Container)) {
        Write-Host 'No backup directory found; nothing to roll back.'
        return @{ Restored = 0; Failed = 0; Unrestorable = @() }
    }
    if (-not (Test-Path -LiteralPath $applyResultsPath -PathType Leaf)) {
        throw 'Rollback refused: apply-results.json is missing; backup files will not be imported by directory scan.'
    }
    $applyResults = [System.IO.File]::ReadAllText($applyResultsPath) | ConvertFrom-Json -ErrorAction Stop
    if ($null -eq $applyResults.Results) { throw 'Rollback refused: apply-results.json has no Results collection.' }
    $backupRoot = [System.IO.Path]::GetFullPath($backupDir).TrimEnd([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar) + [System.IO.Path]::DirectorySeparatorChar

    foreach ($result in @($applyResults.Results)) {
        if ($result.Outcome -eq 'stopped-disabled') {
            $unrestorable += @{ Artifact = $result.Locator; Reason = 'service state rollback is not implemented; service was not changed by current guarded Apply' }
            continue
        }
        if ($result.Outcome -ne 'removed') { continue }
        if ([string]::IsNullOrWhiteSpace([string]$result.Backup) -or [string]::IsNullOrWhiteSpace([string]$result.BackupSha256)) {
            $failed++
            continue
        }
        try {
            $backupPath = [System.IO.Path]::GetFullPath([string]$result.Backup)
            if (-not $backupPath.StartsWith($backupRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw 'Recorded backup path is outside this run backup directory.'
            }
            if (-not (Test-Path -LiteralPath $backupPath -PathType Leaf)) { throw 'Recorded backup file is missing.' }
            $actualBackupHash = Get-Sha256FileHex -Path $backupPath
            if ($actualBackupHash -ne ([string]$result.BackupSha256).ToLowerInvariant()) { throw 'Recorded backup SHA-256 mismatch; refusing restore.' }

            $extension = [System.IO.Path]::GetExtension($backupPath).ToLowerInvariant()
            if ($extension -eq '.reg') {
                if (-not $PSCmdlet.ShouldProcess($backupPath, 'Re-import verified registry backup')) { continue }
                $arguments = @('import', ('"' + $backupPath + '"'))
                Assert-NativeArgumentFragment -ArgumentList $arguments
                $proc = $null
                try {
                    $proc = Start-Process -FilePath 'reg.exe' -ArgumentList $arguments -NoNewWindow -PassThru -Wait -ErrorAction Stop
                }
                catch {
                    throw "Rollback failed: could not start reg.exe for '$backupPath'. $($_.Exception.Message)"
                }
                if ($null -eq $proc) { throw 'Rollback failed: reg.exe did not return a process handle.' }
                if ($proc.ExitCode -eq 0) { $restored++ } else { $failed++ }
            }
            elseif ($extension -eq '.xml' -and $result.Locator) {
                if (-not $PSCmdlet.ShouldProcess($backupPath, 'Re-register verified scheduled-task backup')) { continue }
                $taskName = Split-Path -Leaf ([string]$result.Locator)
                $taskPath = Split-Path -Parent ([string]$result.Locator)
                if (-not $taskPath.EndsWith('\')) { $taskPath += '\' }
                $xmlText = [System.IO.File]::ReadAllText($backupPath)
                if ($xmlText.Length -gt 0 -and $xmlText[0] -eq [char]0xFEFF) { $xmlText = $xmlText.Substring(1) }
                Register-ScheduledTask -TaskName $taskName -TaskPath $taskPath -Xml $xmlText -ErrorAction Stop | Out-Null
                $restored++
            }
            elseif ($extension -eq '.cer') {
                $unrestorable += @{
                    Artifact = $backupPath
                    Reason = 'verified public certificate only; re-import into correct store is a manual operator step and private key is not locally recoverable'
                }
            }
            else {
                throw "Unsupported backup artifact type '$extension'; refusing restore."
            }
        }
        catch {
            $failed++
            Write-JsonEventLogLine -LogPath $LogPath -Event @{ event = 'rollback-action'; locator = $result.Locator; outcome = 'failed'; error = $_.Exception.Message }
        }
    }
    $reportPath = Join-Path $OutputDirectory 'rollback.json'
    $report = @{ RunId = $script:RunId; Restored = $restored; Failed = $failed; Unrestorable = @($unrestorable) }
    [System.IO.File]::WriteAllText($reportPath, ($report | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "Rollback report written: $reportPath"
    if ($unrestorable.Count -gt 0) {
        Write-Host "Rollback: $($unrestorable.Count) artifact(s) require manual restore or remain unrestorable; see rollback.json."
    }
    Write-JsonEventLogLine -LogPath $LogPath -Event @{ event = 'rollback'; restored = $restored; failed = $failed; unrestorable = $unrestorable.Count }
    return @{ Restored = $restored; Failed = $failed; Unrestorable = $unrestorable }
}

# ---------------------------------------------------------------------------

function Get-WS2LiveReEnrollmentReductionDisposition {
    [CmdletBinding()]
    param()
    return [pscustomobject]@{
        phase = 'ReEnrollmentReduction'
        status = 'Blocked'
        reason = 'The live policy-write adapter is not implemented and validated. No registry policy value will be written; local enrollment reduction must not be inferred from WS1 image policy state.'
    }
}

function Invoke-WS2LiveRemediation {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([Parameter(Mandatory = $true)][hashtable] $BoundParameters)

    $ExitCode = @{
        Success          = 0
        ParamError       = 10
        NotElevated      = 11
        PhaseGate        = 12
        PlanHashMismatch = 13
        InventoryFailed  = 14
        ApplyFailed      = 15
        VerifyUnresolved = 16
        RollbackFailed   = 17
    }

$script:RunId = New-HardeningRunId
Show-IrWarning

# Guard: reject WS1 parameters (explicit, clear message).
Assert-NotWs1Parameters -BoundParameters $BoundParameters

# Guard: reject -Force (backups are never overwritten; Apply is gated).
if ($Force) {
    throw '-Force is no longer supported: backups are never overwritten. Apply is authorized by -PlanPath plus -PlanHash.'
}

# Guard: refuse mounted-image / image-file paths.
Assert-NotMountedImagePath -Path $OutputDirectory
Assert-NotMountedImagePath -Path $PlanPath
Assert-NotMountedImagePath -Path $InventoryPath

# Parameter-domain guards. These run before any output/log/manifest creation so a
# misuse costs nothing and returns the documented ParamError class.
if ($RiskGateOverrideReason -and -not $RiskGateOverride) {
    throw "WS2 refuses -RiskGateOverrideReason without -RiskGateOverride. ($ExitCode.ParamError)"
}
if (-not $SkipCertificateInventory) {
    # Scope statement: removing an MDM/WorkplaceJoin enrollment reliably requires the
    # certificate inventory to be present, because enrollment certificates are part of the
    # linkage evidence. Allow the skip, but never let it pass silently.
    Write-Host 'WS2 note: certificate inventory is enabled (default). Pass -SkipCertificateInventory only when the operator has separately captured certificate state.'
}

$script:RiskGateSummary = $null
if ($Phase -eq 'Apply') {
    $script:RiskGateSummary = Get-ApplyRiskGateSummary `
        -BreakGlassLocalAdminAvailable:$BreakGlassLocalAdminAvailable `
        -BitLockerRecoveryKeyAvailable:$BitLockerRecoveryKeyAvailable `
        -RiskGateOverride:$RiskGateOverride `
        -RiskGateOverrideReason $RiskGateOverrideReason `
        -Enforce:(-not $WhatIfPreference)
    Write-Host ("Apply risk gate: " + (ConvertTo-Json -InputObject $script:RiskGateSummary -Compress -Depth 5))
}

if ($Phase -eq 'Apply') {
    $liveReductionDisposition = Get-WS2LiveReEnrollmentReductionDisposition
    if ($WhatIfPreference) {
        Write-Host ("WS2 preview: phase={0}; status={1}; reason={2}" -f $liveReductionDisposition.phase, $liveReductionDisposition.status, $liveReductionDisposition.reason)
        return
    }
    throw ("WS2 Apply refused before artifact changes: re-enrollment reduction is {0}. {1}" -f $liveReductionDisposition.status, $liveReductionDisposition.reason)
}

if ($Phase -eq 'ReEnrollmentReduction') {
    $liveReductionDisposition = Get-WS2LiveReEnrollmentReductionDisposition
    if ($WhatIfPreference) {
        Write-Host ("WS2 preview: phase={0}; status={1}; reason={2}" -f $liveReductionDisposition.phase, $liveReductionDisposition.status, $liveReductionDisposition.reason)
        return
    }
    throw ("WS2 phase refused before output or system changes: {0} is {1}. {2}" -f $liveReductionDisposition.phase, $liveReductionDisposition.status, $liveReductionDisposition.reason)
}

if ($Phase -eq 'Apply') {
    try {
        $script:ValidatedApplyPlan = Get-WS2ValidatedApplyPlan -PlanPath $PlanPath -ExpectedPlanSha256 $PlanHash -InventoryPath $InventoryPath
    }
    catch {
        $preflightMessage = $_.Exception.Message
        $preflightCode = $ExitCode.ApplyFailed
        if ($preflightMessage -like '*Plan hash mismatch*') { $preflightCode = $ExitCode.PlanHashMismatch }
        Write-Error -Message $preflightMessage -ErrorAction Continue
        exit $preflightCode
    }
}

# -WhatIf performs no log, manifest, or system writes; only a plan goes to stdout.
if ($WhatIfPreference) {
    Write-Host 'WS2 preview: no log, manifest, or system writes performed.'
}

# Resolve output / log paths.
#
# -WhatIf must not create directories, logs, or manifests, but downstream phases still
# need a non-null directory for reporting and for Invoke-Apply's backup path. In preview
# mode we therefore compute the INTENDED paths without creating them, so Plan/Apply
# previews report a truthful plan instead of failing parameter binding. Only a real run
# creates the directory and the event log.
$resolvedOutput = $null
$resolvedLog = $null
$resolvedEventLog = $null
if (-not $WhatIfPreference) {
    if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
        $OutputDirectory = Join-Path $env:TEMP ("WS2-$($script:RunId)")
    }
    $rp = Resolve-Path -LiteralPath $OutputDirectory -ErrorAction SilentlyContinue
    if ($rp) { $resolvedOutput = $rp.ProviderPath }
    if (-not $resolvedOutput) {
        New-Item -ItemType Directory -Path $OutputDirectory -Force -ErrorAction Stop | Out-Null
        $resolvedOutput = (Resolve-Path -LiteralPath $OutputDirectory).ProviderPath
    }
    if ([string]::IsNullOrWhiteSpace($LogPath)) {
        $LogPath = Join-Path $resolvedOutput 'ws2-eventlog.jsonl'
    }
    $resolvedEventLog = $LogPath
    Write-JsonEventLogLine -LogPath $resolvedEventLog -Event @{ event = 'start'; phase = $Phase; runId = $script:RunId; riskGate = $script:RiskGateSummary }
}
else {
    # Preview: compute intended paths only. No filesystem access, no writes.
    if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
        $resolvedOutput = Join-Path $env:TEMP ("WS2-$($script:RunId)")
    }
    else {
        $resolvedOutput = $OutputDirectory
    }
    $resolvedEventLog = if ([string]::IsNullOrWhiteSpace($LogPath)) { Join-Path $resolvedOutput 'ws2-eventlog.jsonl' } else { $LogPath }
    Write-Host "WS2 preview: would use output directory '$resolvedOutput' (not created)."
}

try {
    switch ($Phase) {
        'Inventory' {
            Assert-Preconditions
            $inv = Invoke-Inventory -OutputDirectory $resolvedOutput -LogPath $resolvedEventLog
            if (-not $WhatIfPreference) {
                $invPath = Join-Path $resolvedOutput 'inventory.json'
                Export-EvidenceManifest -ManifestPath $invPath -Manifest $inv
                Write-Host "Inventory written: $invPath"
                $report = Join-Path $resolvedOutput 'inventory-report.txt'
                foreach ($a in $inv.Artifacts) {
                    Write-HumanTranscriptLine -Path $report -Message ("[{0}] {1} | {2} | attr={3} | action={4}" -f $a.Category, $a.Locator, $a.Type, $a.Attribution, $a.ProposedAction)
                }
                Write-Host "Readable report written: $report"
            }
            else {
                Write-Host 'WS2 preview Inventory: would enumerate Entra/MDM/OMADM/cert/task/agent/policy/per-user/ppkg/eventlog artifacts (read-only).'
            }
        }
        'Plan' {
            if (-not $InventoryPath -and $resolvedOutput) {
                $InventoryPath = Join-Path $resolvedOutput 'inventory.json'
            }
            if ([string]::IsNullOrWhiteSpace($InventoryPath)) {
                throw "Plan requires an inventory file (-InventoryPath). Run -Phase Inventory first. ($ExitCode.PhaseGate)"
            }
            if (-not (Test-Path -LiteralPath $InventoryPath -PathType Leaf)) {
                throw "Plan requires an inventory file (-InventoryPath). Run -Phase Inventory first. ($ExitCode.PhaseGate)"
            }
            # Parse and hash the same byte snapshot so a concurrent file replacement
            # cannot make the plan actions derive from bytes different from its binding.
            $inventoryBytes = [System.IO.File]::ReadAllBytes($InventoryPath)
            $inventorySha = [System.Security.Cryptography.SHA256]::Create()
            try {
                $inventoryDigest = ([System.BitConverter]::ToString($inventorySha.ComputeHash($inventoryBytes)) -replace '-', '').ToLowerInvariant()
            }
            finally { $inventorySha.Dispose() }
            $inventoryText = [System.Text.Encoding]::UTF8.GetString($inventoryBytes)
            if ($inventoryText.Length -gt 0 -and $inventoryText[0] -eq [char]0xFEFF) { $inventoryText = $inventoryText.Substring(1) }
            $inv = $inventoryText | ConvertFrom-Json
            $plan = Invoke-Plan -Inventory $inv -Selection $Selection -InventorySha256 $inventoryDigest
            if (-not $WhatIfPreference) {
                $planPath = Join-Path $resolvedOutput 'plan.json'
                Export-EvidenceManifest -ManifestPath $planPath -Manifest $plan
                $planHash = Get-Sha256FileHex -Path $planPath
                Write-Host "Plan written: $planPath (hash $planHash)"
            }
            else {
                $removeCount = (@($plan.Actions | Where-Object { $_.Decision -eq 'remove' })).Count
                Write-Host "WS2 preview Plan: would plan $removeCount removal action(s) from selection: $($Selection -join ',')."
            }
        }
        'Apply' {
            if (-not $PlanPath) { throw "Apply requires -PlanPath. ($ExitCode.PhaseGate)" }
            if (-not $PlanHash) { throw "Apply requires -PlanHash (SHA-256 of the plan file). ($ExitCode.PhaseGate)" }
            # Consumed from the pre-output validated plan snapshot; no second disk read.
            $plan = $script:ValidatedApplyPlan
            Assert-Preconditions
            $results = Invoke-Apply -Plan $plan -OutputDirectory $resolvedOutput -LogPath $resolvedEventLog
            $resPath = Join-Path $resolvedOutput 'apply-results.json'
            Export-EvidenceManifest -ManifestPath $resPath -Manifest @{ RunId = $script:RunId; RiskGate = $script:RiskGateSummary; Results = $results }
            Write-Host "Apply results written: $resPath"
            # An Apply that produced any 'failed' outcome must not report success. The
            # per-action causes are already in apply-results.json and the event log.
            $applyFailures = @($results | Where-Object { $_.Outcome -eq 'failed' -or $_.Outcome -eq 'unsupported-action' }).Count
            if ($applyFailures -gt 0) {
                throw "Apply failed for $applyFailures action(s); see apply-results.json. Manual review required before retry. ($ExitCode.ApplyFailed)"
            }
        }
        'Verify' {
            if (-not $PlanPath) { throw "Verify requires -PlanPath. ($ExitCode.PhaseGate)" }
            if (-not $PlanHash) { throw "Verify requires -PlanHash (SHA-256 of the plan file). ($ExitCode.PhaseGate)" }
            $planBytes = [System.IO.File]::ReadAllBytes($PlanPath)
            $planSha = [System.Security.Cryptography.SHA256]::Create()
            try {
                $actualPlanHash = ([System.BitConverter]::ToString($planSha.ComputeHash($planBytes)) -replace '-', '').ToLowerInvariant()
            }
            finally { $planSha.Dispose() }
            if ($actualPlanHash -ne $PlanHash.ToLowerInvariant()) {
                throw "Plan hash mismatch (expected $PlanHash, got $actualPlanHash). Refusing Verify. ($ExitCode.PlanHashMismatch)"
            }
            $planText = [System.Text.Encoding]::UTF8.GetString($planBytes)
            if ($planText.Length -gt 0 -and $planText[0] -eq [char]0xFEFF) { $planText = $planText.Substring(1) }
            $plan = $planText | ConvertFrom-Json -ErrorAction Stop
            $fresh = Invoke-Inventory -OutputDirectory $resolvedOutput -LogPath $resolvedEventLog
            $summary = Invoke-Verify -Plan $plan -FreshInventory $fresh
            if (-not $WhatIfPreference) {
                $vPath = Join-Path $resolvedOutput 'verify.json'
                Export-EvidenceManifest -ManifestPath $vPath -Manifest $summary
                Write-Host "Verify written: $vPath"
            }
            Write-Host ("WS2 Verify: removed={0} retained={1} skipped={2} failed={3} unresolved={4}" -f $summary.Removed, $summary.Retained, $summary.Skipped, $summary.Failed, $summary.Unresolved)
            if ($summary.Unresolved -gt 0) { exit $ExitCode.VerifyUnresolved }
        }
        'Rollback' {
            if (-not $OutputDirectory) { throw "Rollback requires -OutputDirectory (where backups were written). ($ExitCode.PhaseGate)" }
            Assert-Preconditions
            $rb = Invoke-Rollback -OutputDirectory $OutputDirectory -LogPath $resolvedEventLog
            Write-Host ("WS2 Rollback: restored={0} failed={1}" -f $rb.Restored, $rb.Failed)
            if ($rb.Failed -gt 0) { exit $ExitCode.RollbackFailed }
        }
    }
    if (-not $WhatIfPreference -and $resolvedEventLog) {
        Write-JsonEventLogLine -LogPath $resolvedEventLog -Event @{ event = 'done'; phase = $Phase; runId = $script:RunId }
    }
    exit $ExitCode.Success
}
catch {
    $failureMessage = $_.Exception.Message
    if ($resolvedEventLog) {
        try { Write-JsonEventLogLine -LogPath $resolvedEventLog -Event @{ event = 'error'; phase = $Phase; error = $failureMessage } } catch { }
    }
    # EXIT-CODE CONTRACT: map the documented class BEFORE emitting any diagnostic.
    # Emitting a terminating diagnostic first ($ErrorActionPreference is 'Stop' at script
    # scope, so Write-Error throws) would skip the mapping and return an undocumented 1.
    $code = $ExitCode.ApplyFailed
    if ($failureMessage -like '*PhaseGate*') { $code = $ExitCode.PhaseGate }
    elseif ($failureMessage -like '*Plan hash mismatch*') { $code = $ExitCode.PlanHashMismatch }
    elseif ($failureMessage -like '*requires elevation*') { $code = $ExitCode.NotElevated }
    elseif ($failureMessage -like '*InventoryFailed*') { $code = $ExitCode.InventoryFailed }
    # Non-terminating diagnostic so the mapped exit code below is always reached.
    Write-Error -Message $failureMessage -ErrorAction Continue
    exit $code
}
finally {
    # No mounted image in WS2; nothing to dismount. Flush handles by forcing GC.
    [System.GC]::Collect()
    [System.GC]::WaitForPendingFinalizers()
}
}

# Main
if ($PSCmdlet.ParameterSetName -eq 'LiveRemediation') {
    throw 'LiveRemediation is fail-closed: WS2 phase bodies are present, but the unified live dispatcher is not yet validated. No WS1 operation will run.'
}

# ---------------------------------------------------------------------------
# Dot-sourcing exposes the helper functions for tests and performs no operation.
# Keep dispatch and its exit statement out of the caller's session.
if ($MyInvocation.InvocationName -ne '.') {
try {
    if ([string]::IsNullOrEmpty($ImageFile)) { throw 'ImageFile is required when invoking offline servicing.' }
    Write-StatusLog 'Disable-WpbtExecution v4 — offline WIM servicing starting.' -Level Success
    Write-StatusLog "ImageFile : $ImageFile"
    Write-StatusLog "Index     : $Index (0 = prompt)"
    Write-StatusLog "Discard   : $Discard | Backup: $Backup | WhatIf: $WhatIfPreference"

    if (-not $SkipPrivacy) {
        if ($DODownloadMode -eq 99 -or $DODownloadMode -eq 100) {
            Write-StatusLog "DODownloadMode=$DODownloadMode is not recommended for internet-connected devices (99 = offline/Simple; 100 = deprecated Bypass). Prefer 0 (HTTP only)." -Level Warning
        }
        elseif ($DODownloadMode -in @(1, 2, 3)) {
            Write-StatusLog "DODownloadMode=$DODownloadMode permits peer-to-peer transfers (1 = LAN, 2 = group, 3 = Internet); review privacy and network requirements." -Level Warning
        }
        if ($AllowTelemetryValue -eq 0) {
            Write-StatusLog 'AllowTelemetry=0 is supported only on Enterprise/Education/Server; on other editions it may behave as 1 (Required). Microsoft recommends Required if relying on Windows Update.' -Level Warning
        }
        elseif ($AllowTelemetryValue -eq 3) {
            Write-StatusLog 'AllowTelemetry=3 permits optional Windows diagnostic data; other privacy policies may restrict specific data.' -Level Warning
        }
    }

    if (-not $SkipWindowsUpdate -and -not $SkipStoreAutoUpdate) {
        Write-StatusLog 'Store AutoDownload=2 is planned: automatic Store app updates can be disabled, including security fixes. Maintain an alternative patch plan; use -SkipStoreAutoUpdate to omit this write.' -Level Warning
    }
    elseif ($SkipStoreAutoUpdate) {
        Write-StatusLog '-SkipStoreAutoUpdate omits the Store auto-update write; it does not remove any existing AutoDownload value or guarantee updates.' -Level Warning
    }

    Assert-WindowsHost
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess) {
        throw 'Run in 64-bit Windows PowerShell 5.1 Desktop.'
    }
    Assert-Administrator
    if ($Force) { throw '-Force is no longer supported: backups are never overwritten. Preserve the existing backup and use a new WIM copy.' }

    # --- Validate image file ---
    $imageProviderPath = Get-FileSystemProviderPath -Path $ImageFile
    $resolvedImage = Resolve-Path -LiteralPath $imageProviderPath -ErrorAction Stop
    if ($resolvedImage.Provider.Name -ne 'FileSystem') { throw 'ImageFile must resolve to the FileSystem provider.' }
    $ImageFile = $resolvedImage.ProviderPath
    $script:SourceImageFile = $ImageFile
    if (-not [string]::IsNullOrEmpty($WorkingCopyPath)) {
        $workingCopyFull = Get-FileSystemProviderPath -Path $WorkingCopyPath
        if ([System.IO.Path]::GetExtension($workingCopyFull).ToLowerInvariant() -ne '.wim') {
            throw 'WorkingCopyPath must name a .wim output file.'
        }
        if ([string]::Equals($workingCopyFull, $ImageFile, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw 'WorkingCopyPath must differ from the source ImageFile.'
        }
        if (Test-Path -LiteralPath $workingCopyFull) {
            throw "WorkingCopyPath already exists: '$workingCopyFull'. The script never overwrites an existing destination."
        }
        $workingCopyParent = Split-Path -Parent $workingCopyFull
        if (-not (Test-Path -LiteralPath $workingCopyParent -PathType Container)) {
            throw "WorkingCopyPath parent directory does not exist: '$workingCopyParent'."
        }
        # Refuse redirected output locations. Check each existing ancestor,
        # including the parent, without creating directories or following links.
        $pathCursor = [System.IO.Path]::GetFullPath($workingCopyParent)
        $pathRoot = [System.IO.Path]::GetPathRoot($pathCursor)
        while (-not [string]::IsNullOrEmpty($pathCursor)) {
            $pathItem = Get-Item -LiteralPath $pathCursor -Force -ErrorAction Stop
            if (($pathItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "WorkingCopyPath parent contains a reparse-point directory: '$pathCursor'. Choose a normal directory path; redirected output locations are refused."
            }
            if ([string]::Equals($pathCursor, $pathRoot, [System.StringComparison]::OrdinalIgnoreCase)) { break }
            $nextPathCursor = Split-Path -Parent $pathCursor
            if ([string]::IsNullOrEmpty($nextPathCursor) -or [string]::Equals($nextPathCursor, $pathCursor, [System.StringComparison]::OrdinalIgnoreCase)) { break }
            $pathCursor = $nextPathCursor
        }
        $script:WorkingCopyPathResolved = $workingCopyFull
    }

    # Split WIM (.swm) is out of scope by default: detect and reject explicitly
    # (Part 11 step 2). The first .swm segment shares the WIM signature, so the
    # extension is the reliable signal for split media.
    if ([System.IO.Path]::GetExtension($ImageFile).ToLowerInvariant() -eq '.swm') {
        throw "Split WIM (.swm) images are out of scope for this script. Reassemble into a single .wim with Dism /Export-Image, or service the fully assembled image."
    }
    $ext = [System.IO.Path]::GetExtension($ImageFile).ToLowerInvariant()
    if ($ext -eq '.esd') {
        throw "ESD images are not supported directly. Export first: Dism /Export-Image /SourceImageFile:`"$ImageFile`" /SourceIndex:<N> /DestinationImageFile:install.wim /CheckIntegrity, then run this script on the .wim."
    }
    if ($ext -ne '.wim') {
        throw "ImageFile must have a .wim extension; '$ext' is outside this script's supported scope."
    }

    # By-inspection format validation (Part 11 step 2): confirm the file is a
    # WIM-family container via its 8-byte header signature, not the extension alone.
    $wimProbe = Test-WimContainer -LiteralPath $ImageFile
    if (-not $wimProbe.IsWimFamily) {
        throw "'$ImageFile' is not a recognized WIM-family image (header signature '$($wimProbe.MagicBytes)', expected 4D5357494D000000). Refusing to service a file that does not appear to be a Windows image, regardless of its extension."
    }
    Write-StatusLog "Format inspection: '$ImageFile' carries the WIM-family signature ($($wimProbe.MagicBytes)). ESD and the first split-WIM segment share this signature, so this confirms a WIM/ESD/SWM container, not a specific variant." -Level Verbose

    # --- Source SHA-256 (Part 11 step 1): always record for chain-of-custody ---
    $script:SourceSha256 = (Get-ServicerFileHash -Path $ImageFile)
    Write-StatusLog "Source image SHA-256: $($script:SourceSha256)"
    if (-not [string]::IsNullOrEmpty($ReferenceSha256)) {
        if ($script:SourceSha256 -cne $ReferenceSha256.ToUpperInvariant()) {
            throw "Source SHA-256 ($($script:SourceSha256)) does not match the supplied reference ($ReferenceSha256). Refusing to service an image whose hash differs from the expected value."
        }
        Write-StatusLog 'Source SHA-256 matches the supplied reference hash.' -Level Success
    }
    else {
        Write-StatusLog 'No -ReferenceSha256 supplied: source authenticity is not independently verified. Record this SHA-256 in your own chain-of-custody; the script does not claim the image is genuine.' -Level Warning
    }

    # --- Resolve index (lists + validates) ---
    $resolvedIndex = Resolve-ImageIndex -WimPath $ImageFile -RequestedIndex $Index
    Write-StatusLog "Selected index $resolvedIndex. Review the DISM details above: this script does not validate the target OS version, architecture, edition, intended role or policy applicability." -Level Warning
    if (-not $SkipHardening) {
        Write-StatusLog 'Hardening includes RestrictRemoteClients=2: do not apply it to a domain controller. Validate the intended deployment role and RPC compatibility before proceeding.' -Level Warning
    }

    # Preview is deliberately before every filesystem or registry write, including logging.
    $catalog = @(Get-PolicyCatalog)
    Write-StatusLog "Temporary hive names: HKLM\$($script:SystemHiveName) and HKLM\$($script:SoftwareHiveName)."
    $plannedImage = $ImageFile
    if (-not [string]::IsNullOrEmpty($script:WorkingCopyPathResolved)) { $plannedImage = $script:WorkingCopyPathResolved }
    $wpbtPlan = if ($EnableUnverifiedWpbtValue) { 'opt-in write of unverified DisableWpbtExecution value' } else { 'WPBT value unchanged (opt-in not selected)' }
    Write-StatusLog "Plan: source '$ImageFile'; servicing target '$plannedImage', index $resolvedIndex; $wpbtPlan; $($catalog.Count) SOFTWARE values; discard=$Discard; backup=$Backup; backup overwrite=never; verification=$(-not $SkipVerification)."
    $plannedMount = if ([string]::IsNullOrEmpty($MountDir)) { '<automatic path under system temporary directory, chosen after approval>' } else { $MountDir }
    $plannedScratch = if ([string]::IsNullOrEmpty($ScratchDir)) { '<DISM default>' } else { $ScratchDir }
    $plannedLog = if ([string]::IsNullOrEmpty($LogPath)) { '<none>' } else { $LogPath }
    Write-StatusLog "Requested paths: mount='$plannedMount'; scratch='$plannedScratch'; script log='$plannedLog'."
    Write-StatusLog 'Explicit paths above are caller inputs, not proof of locality, uniqueness, accessibility or validity. Scratch applies to DISM mount only; other DISM calls use their defaults.' -Level Warning
    Write-StatusLog 'Use a local WIM and an empty local NTFS mount directory; if specifying scratch, use a separate empty local directory. DISM may delete scratch contents. Physical locality, filesystem type and path aliases are not fully verified.' -Level Warning
    Write-StatusLog "Omissions: Edge=$SkipEdge; WindowsAI=$SkipWindowsAI; Privacy=$SkipPrivacy; AntiMDM=$SkipAntiMDM; Hardening=$SkipHardening; WindowsUpdate=$SkipWindowsUpdate; StoreAutoUpdate=$SkipStoreAutoUpdate. Existing values are not cleared."
    # Disclose, before any write, every row whose evidence label is UNVERIFIED and every row
    # whose effect must be confirmed on a booted image. This is what makes the documented
    # per-row fields operator-visible instead of schema decoration.
    if ($script:CatalogueUnverifiedRows.Count -gt 0) {
        Write-StatusLog "UNVERIFIED catalogue rows in this effective plan ($($script:CatalogueUnverifiedRows.Count)): the value is included only because its specific opt-in was selected; runtime behavior remains unproven." -Level Warning
        foreach ($unverifiedRow in $script:CatalogueUnverifiedRows) {
            Write-StatusLog ("  Unverified row: " + ($unverifiedRow | ConvertTo-Json -Compress -Depth 3)) -Level Warning
        }
    }
    Write-StatusLog "Catalogue rows requiring a write before first boot: $($script:CatalogueRowsRequiringBeforeFirstBoot). Every row carries an R7 runtime-validation gate; readback proves bytes, not enforced behaviour." -Level Warning
    if ($Backup) { Write-StatusLog "Planned backup: $plannedImage.bak" }
    Write-StatusLog 'Policy registry writes are not GPOs and may be ignored or overridden. Review README and catalog; restore the WIM backup to undo a commit.' -Level Warning
    if ($WhatIfPreference) {
        if ($EnableUnverifiedWpbtValue) {
            Write-StatusLog 'Would write DisableWpbtExecution=1 (UNVERIFIED/community-consistent; value presence only, not proof of WPBT suppression).'
        }
        else {
            Write-StatusLog 'Would leave DisableWpbtExecution unchanged; opt-in switch not selected.'
        }
        foreach ($item in $catalog) {
            $unverifiedSuffix = if ([string]$item.Label -like 'UNVERIFIED*') { ' [UNVERIFIED: ' + [string]$item.CatalogueId + ']' } else { '' }
            Write-StatusLog "Would set HKLM\SOFTWARE\$($item.Path)\$($item.Name) = $($item.Data) ($($item.Type)) [$($item.Category)]$unverifiedSuffix"
        }
        Write-StatusLog 'Preview only: no log, backup, directory, mount or registry writes.'
        return
    }
    # Source images are never valid commit targets. A non-discard run must name
    # a new, distinct working copy; this guard runs before backup, logging, copy,
    # mount, or registry writes. -WhatIf and -Discard remain available for
    # read-only preview / non-committing rehearsal without a working-copy path.
    if (-not $Discard -and [string]::IsNullOrEmpty($script:WorkingCopyPathResolved)) {
        throw 'Commit refused: -WorkingCopyPath is required so the source image remains unchanged. Select a new .wim destination; use -Discard for a non-committing rehearsal.'
    }
    # Require a verified backup before any stateful activity; discard and
    # WhatIf remain available without creating that backup.
    if (-not $Discard -and -not $Backup) {
        throw 'A commit-capable run requires -Backup. The servicing target will be modified; use -Backup to create and hash-verify a non-overwriting .bak copy, or use -Discard for a non-committing run.'
    }
    if ($Backup -and (Test-Path -LiteralPath "$plannedImage.bak")) {
        throw "Backup destination already exists: '$plannedImage.bak'. Refusing before creating a working copy, log, or manifest; select a new servicing target or preserve the existing backup."
    }
    if (-not [string]::IsNullOrEmpty($script:WorkingCopyPathResolved)) {
        $sourceBytes = (Get-Item -LiteralPath $script:SourceImageFile -Force -ErrorAction Stop).Length
        $workingCopyRoot = [System.IO.Path]::GetPathRoot($script:WorkingCopyPathResolved)
        $workingCopyDrive = New-Object -TypeName System.IO.DriveInfo -ArgumentList $workingCopyRoot
        if (-not $workingCopyDrive.IsReady) {
            throw "WorkingCopyPath volume is not ready: '$workingCopyRoot'. Refusing before any output creation."
        }
        if ($workingCopyDrive.AvailableFreeSpace -lt $sourceBytes) {
            throw "Insufficient free space for working-copy bytes: need at least $sourceBytes bytes at '$workingCopyRoot', have $($workingCopyDrive.AvailableFreeSpace). Refusing before any output creation."
        }
        Write-StatusLog "Working-copy volume preflight: $($workingCopyDrive.AvailableFreeSpace) bytes free; source size $sourceBytes bytes. This checks copy capacity only, not DISM mount/scratch space."
    }

    $operation = if ($Discard) { 'Mount, modify and discard image changes' } else { "Mount, modify and COMMIT to '$plannedImage'" }
    $operation += "; backup=$Backup; verification=$(-not $SkipVerification)"
    if (-not $PSCmdlet.ShouldProcess("source '$ImageFile'; target '$plannedImage' (index $resolvedIndex)", $operation)) {
        Write-StatusLog 'Operation declined; no script changes made. DISM may have written image-info diagnostic logs.' -Level Warning
        return
    }
    # Choose a unique mount path in memory and refuse a stale DISM mount before
    # creating any log, manifest, working copy, backup, or directory.
    if (-not [string]::IsNullOrEmpty($MountDir)) {
        $script:MountDirPath = (Get-FileSystemProviderPath -Path $MountDir).TrimEnd('\')
    }
    else {
        $tempRoot = [System.IO.Path]::GetTempPath()
        $script:MountDirPath = Join-Path $tempRoot ([System.Guid]::NewGuid().ToString())
    }
    Assert-NoReparsePointPath -Path $script:MountDirPath -Label 'MountDir'
    if ([string]::Equals($script:MountDirPath.TrimEnd('\'), [System.IO.Path]::GetPathRoot($script:MountDirPath).TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase)) { throw 'A filesystem root cannot be used as MountDir.' }
    if (Test-Path -LiteralPath $script:MountDirPath) {
        $preflightMountItem = Get-Item -LiteralPath $script:MountDirPath -Force -ErrorAction Stop
        if (-not $preflightMountItem.PSIsContainer -or ($preflightMountItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { throw 'MountDir must be a normal directory, not a file or reparse point.' }
        if (@(Get-ChildItem -LiteralPath $script:MountDirPath -Force -ErrorAction Stop).Count -gt 0) { throw "MountDir '$script:MountDirPath' is not empty (DISM requires an empty mount directory). Empty it or supply a different directory." }
    }
    $mountedInfoPreflight = Get-DismMountedImageInfoText
    if ($mountedInfoPreflight.IndexOf($script:MountDirPath, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        throw "MountDir '$($script:MountDirPath)' is already listed by DISM as mounted. Inspect and recover that specific mount before retrying; no script outputs were created."
    }
    Write-StatusLog 'DISM mounted-image preflight passed for the selected MountDir.' -Level Success

    # All remaining operations are part of the one approved transaction. Cleanup
    # must not prompt because leaving a hive or mount behind is unsafe.
    $ConfirmPreference = 'None'
    if (-not [string]::IsNullOrEmpty($LogPath)) {
        $logFull = (Get-FileSystemProviderPath -Path $LogPath)
        if (Test-Path -LiteralPath $logFull) { throw "LogPath already exists: '$logFull'. Choose a new log file." }
        if ([string]::Equals($logFull, $ImageFile, [System.StringComparison]::OrdinalIgnoreCase) -or
            [string]::Equals($logFull, $script:SourceImageFile, [System.StringComparison]::OrdinalIgnoreCase) -or
            [string]::Equals($logFull, "$ImageFile.bak", [System.StringComparison]::OrdinalIgnoreCase) -or
            [string]::Equals($logFull, "$($script:SourceImageFile).bak", [System.StringComparison]::OrdinalIgnoreCase) -or
            (-not [string]::IsNullOrEmpty($script:WorkingCopyPathResolved) -and ([string]::Equals($logFull, $script:WorkingCopyPathResolved, [System.StringComparison]::OrdinalIgnoreCase) -or [string]::Equals($logFull, "$($script:WorkingCopyPathResolved).bak", [System.StringComparison]::OrdinalIgnoreCase)))) {
            throw 'LogPath must not be the image or its backup.'
        }
        $logDir = Split-Path -Parent $logFull
        if (-not (Test-Path -LiteralPath $logDir -PathType Container)) { throw "Log directory does not exist: '$logDir'." }
        # CreateNew prevents accidental clobbering of an existing file.
        $stream = [System.IO.File]::Open($logFull, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
        $stream.Dispose()
        $script:LogPathResolved = $logFull
        Write-StatusLog 'Log started.'
    }

    # --- Evidence manifest path (Part 11 step 9): validate, never overwrite ---
    if (-not [string]::IsNullOrEmpty($EvidenceManifestPath)) {
        $manifestFull = (Get-FileSystemProviderPath -Path $EvidenceManifestPath)
        if (Test-Path -LiteralPath $manifestFull) { throw "EvidenceManifestPath already exists: '$manifestFull'. Choose a new path; the manifest is never overwritten." }
        if ([string]::Equals($manifestFull, $ImageFile, [System.StringComparison]::OrdinalIgnoreCase) -or
            [string]::Equals($manifestFull, $script:SourceImageFile, [System.StringComparison]::OrdinalIgnoreCase) -or
            [string]::Equals($manifestFull, "$ImageFile.bak", [System.StringComparison]::OrdinalIgnoreCase) -or
            [string]::Equals($manifestFull, "$($script:SourceImageFile).bak", [System.StringComparison]::OrdinalIgnoreCase) -or
            (-not [string]::IsNullOrEmpty($script:WorkingCopyPathResolved) -and ([string]::Equals($manifestFull, $script:WorkingCopyPathResolved, [System.StringComparison]::OrdinalIgnoreCase) -or [string]::Equals($manifestFull, "$($script:WorkingCopyPathResolved).bak", [System.StringComparison]::OrdinalIgnoreCase))) -or
            (-not [string]::IsNullOrEmpty($LogPath) -and [string]::Equals($manifestFull, (Get-FileSystemProviderPath -Path $LogPath), [System.StringComparison]::OrdinalIgnoreCase))) {
            throw 'EvidenceManifestPath must not be the image, its backup, or the log file.'
        }
        if (Test-Path -LiteralPath $manifestFull -PathType Container) { throw "EvidenceManifestPath is a directory: '$manifestFull'. Supply a file path." }
        $manifestDir = Split-Path -Parent $manifestFull
        if (-not (Test-Path -LiteralPath $manifestDir -PathType Container)) { throw "Evidence manifest directory does not exist: '$manifestDir'." }
        # Reserve the path now (CreateNew) so a later write cannot clobber an existing file.
        $mstream = [System.IO.File]::Open($manifestFull, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
        $mstream.Dispose()
        $script:ManifestPathResolved = $manifestFull
        Write-StatusLog "Evidence manifest reserved: $manifestFull (written at end of run)."
    }

    # Copy only after output/log/manifest paths have been validated and reserved.
    # CreateNew semantics are provided by File.Copy(..., false); never overwrite.
    if (-not [string]::IsNullOrEmpty($script:WorkingCopyPathResolved)) {
        [System.IO.File]::Copy($script:SourceImageFile, $script:WorkingCopyPathResolved, $false)
        $workingCopyHash = (Get-ServicerFileHash -Path $script:WorkingCopyPathResolved)
        if ($script:SourceSha256 -cne $workingCopyHash) {
            throw "Working-copy SHA-256 mismatch for '$($script:WorkingCopyPathResolved)'. Do not mount or use this copy; preserve it for investigation."
        }
        $script:WorkingCopyHashVerified = $true
        $ImageFile = $script:WorkingCopyPathResolved
        Write-StatusLog "Working copy created and hash-verified against source: '$ImageFile'."
    }

    # --- Backup (before any mount) ---
    if ($Backup) {
        $backupPath = "$ImageFile.bak"
        # File.Copy without overwrite fails if the destination exists, including
        # if it appears between a pre-check and the copy. Never truncate it.
        [System.IO.File]::Copy($ImageFile, $backupPath, $false)
        # Compare against the source SHA-256 computed at validation time (Part 11 step 1).
        $backupHash = (Get-ServicerFileHash -Path $backupPath)
        if ($script:SourceSha256 -cne $backupHash) { throw "Backup hash mismatch: '$backupPath'. Do not use it; investigate before retrying." }
        Write-StatusLog "Backup created and SHA-256 matched source: '$backupPath'." -Level Success
    }

    # --- Mount directory ---
    if (-not [string]::IsNullOrEmpty($MountDir)) {
        # Recheck ancestors immediately before directory use to narrow path races.
        Assert-NoReparsePointPath -Path $script:MountDirPath -Label 'MountDir'
        if ([string]::Equals($script:MountDirPath.TrimEnd('\'), [System.IO.Path]::GetPathRoot($script:MountDirPath).TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase)) { throw 'A filesystem root cannot be used as MountDir.' }
        if (Test-Path -LiteralPath $script:MountDirPath) {
            $mountItem = Get-Item -LiteralPath $script:MountDirPath -Force -ErrorAction Stop
            if (-not $mountItem.PSIsContainer -or ($mountItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { throw 'MountDir must be a normal directory, not a file or reparse point.' }
            $existing = @(Get-ChildItem -LiteralPath $script:MountDirPath -Force -ErrorAction Stop)
            if ($existing.Count -gt 0) {
                throw "MountDir '$script:MountDirPath' is not empty (DISM requires an empty mount directory). Empty it or supply a different directory."
            }
        }
        else {
            [System.IO.Directory]::CreateDirectory($script:MountDirPath) | Out-Null
            $script:MountDirCreatedByScript = $true
        }
    }
    else {
        if (Test-Path -LiteralPath $script:MountDirPath) { throw 'Generated mount directory already exists; retry.' }
        [System.IO.Directory]::CreateDirectory($script:MountDirPath) | Out-Null
        $script:MountDirCreatedByScript = $true
    }
    Write-StatusLog "MountDir: $($script:MountDirPath)"

    # --- Scratch directory (optional) ---
    if (-not [string]::IsNullOrEmpty($ScratchDir)) {
        $script:ScratchDirPath = (Get-FileSystemProviderPath -Path $ScratchDir).TrimEnd('\')
        Assert-NoReparsePointPath -Path $script:ScratchDirPath -Label 'ScratchDir'
        # DISM requires local scratch. Reject UNC/device paths and network/unknown
        # drive roots. DriveInfo checks the root only, not mounted-folder targets.
        $scratchRoot = [System.IO.Path]::GetPathRoot($script:ScratchDirPath)
        if ($scratchRoot -notmatch '^[A-Za-z]:\\$') { throw 'ScratchDir must use a local drive-letter path, not a UNC or device path.' }
        $scratchDrive = New-Object -TypeName System.IO.DriveInfo -ArgumentList $scratchRoot
        if ($scratchDrive.DriveType -notin @([System.IO.DriveType]::Fixed, [System.IO.DriveType]::Removable, [System.IO.DriveType]::Ram)) {
            throw "ScratchDir drive type '$($scratchDrive.DriveType)' is not a supported local drive."
        }
        if ([string]::Equals($script:ScratchDirPath.TrimEnd('\'), $scratchRoot.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase)) { throw 'A filesystem root cannot be used as ScratchDir.' }
        $mountPrefix = $script:MountDirPath.TrimEnd('\') + '\'
        $scratchPrefix = $script:ScratchDirPath.TrimEnd('\') + '\'
        if ($scratchPrefix.StartsWith($mountPrefix, [System.StringComparison]::OrdinalIgnoreCase) -or $mountPrefix.StartsWith($scratchPrefix, [System.StringComparison]::OrdinalIgnoreCase)) { throw 'ScratchDir and MountDir must not overlap.' }
        if (Test-Path -LiteralPath $script:ScratchDirPath) {
            $scratchItem = Get-Item -LiteralPath $script:ScratchDirPath -Force -ErrorAction Stop
            if (-not $scratchItem.PSIsContainer -or ($scratchItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { throw 'ScratchDir must be a normal directory, not a file or reparse point.' }
            if (@(Get-ChildItem -LiteralPath $script:ScratchDirPath -Force -ErrorAction Stop).Count -gt 0) { throw 'ScratchDir must be empty; DISM may delete scratch contents.' }
        }
        else {
            [System.IO.Directory]::CreateDirectory($script:ScratchDirPath) | Out-Null
        }
        Write-StatusLog "ScratchDir: $($script:ScratchDirPath)"
    }

    # --- Free-space observations (no universal threshold asserted) ---
    $spaceChecks = @(@{ Label = 'mount'; Path = $script:MountDirPath })
    if (-not [string]::IsNullOrEmpty($script:ScratchDirPath)) {
        $spaceChecks += @{ Label = 'scratch'; Path = $script:ScratchDirPath }
    }
    foreach ($spaceCheck in $spaceChecks) {
        try {
            $driveName = (Split-Path -Qualifier $spaceCheck.Path)
            if ([string]::IsNullOrEmpty($driveName)) {
                Write-StatusLog "Could not identify a drive for $($spaceCheck.Label) path '$($spaceCheck.Path)'; verify free space manually." -Level Warning
                continue
            }
            $drive = Get-PSDrive -Name ($driveName.TrimEnd(':')) -ErrorAction Stop
            if ($null -eq $drive.Free) {
                Write-StatusLog "Free space is not exposed for $($spaceCheck.Label) drive '$driveName'; verify capacity manually." -Level Warning
                continue
            }
            $freeGB = [math]::Round($drive.Free / 1GB, 1)
            Write-StatusLog "Available free space on $($spaceCheck.Label) drive '$driveName': $freeGB GB."
        }
        catch {
            Write-StatusLog "Could not check free space for $($spaceCheck.Label) path '$($spaceCheck.Path)': $($_.Exception.Message)" -Level Warning
        }
    }
    Write-StatusLog 'Microsoft documents that image servicing requires additional temporary storage, but the inspected guidance gives no general free-space threshold. No universal mount/scratch threshold is enforced; operator must assess capacity for the intended operation (see MS-DISM-TEMP-SPACE-087-CORR).' -Level Warning

    # --- Mount ---
    $mountArgs = @('/Mount-Image', "/ImageFile:`"$ImageFile`"", "/Index:$resolvedIndex", "/MountDir:`"$($script:MountDirPath)`"", '/Optimize', '/CheckIntegrity')
    if (-not [string]::IsNullOrEmpty($script:ScratchDirPath)) {
        $mountArgs += "/ScratchDir:`"$($script:ScratchDirPath)`""
    }
    $script:MountAttempted = $true
    Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList $mountArgs -Description 'DISM /Mount-Image'
    $script:Mounted = $true
    $script:MountAttempted = $false
    Write-StatusLog 'Image mounted successfully.' -Level Success

    if ($script:Mounted) {
        # --- Verify mount contents ---
        $systemHiveFile = Join-Path $script:MountDirPath 'Windows\System32\config\SYSTEM'
        $softwareHiveFile = Join-Path $script:MountDirPath 'Windows\System32\config\SOFTWARE'
        if (-not (Test-Path -LiteralPath $systemHiveFile -PathType Leaf)) {
            throw "Mounted image is missing '$systemHiveFile'. Mount may have failed or the index is not a Windows OS image."
        }
        if (-not (Test-Path -LiteralPath $softwareHiveFile -PathType Leaf)) {
            throw "Mounted image is missing '$softwareHiveFile'. Mount may have failed or the index is not a Windows OS image."
        }

        # --- Read-only task persistence inventory (not a malware verdict/removal) ---
        $taskRoot = Join-Path $script:MountDirPath 'Windows\System32\Tasks'
        if (Test-Path -LiteralPath $taskRoot -PathType Container) {
            try {
                $taskInventory = @(Get-OfflineScheduledTaskInventory -TaskRoot $taskRoot)
                $reviewItems = @($taskInventory | Where-Object { $_.Status -ne 'Parsed' })
                Write-StatusLog "Offline scheduled-task inventory: $($taskInventory.Count) item(s); $($reviewItems.Count) item(s) need review. This is not malware classification and no task was removed."
                foreach ($taskItem in $taskInventory) {
                    Write-StatusLog ("Task inventory record: " + ($taskItem | ConvertTo-Json -Compress))
                }
            }
            catch {
                Write-StatusLog "Scheduled-task inventory failed; no task was changed: $($_.Exception.Message)" -Level Warning
            }
        }
        else {
            Write-StatusLog "Scheduled-task directory not present: '$taskRoot'. Inventory unavailable; no task was changed." -Level Warning
        }

        # --- Read-only conventional common/per-profile Startup folder inventory ---
        try {
            $startupInventory = @(Get-OfflineStartupFolderInventory -ImageRoot $script:MountDirPath)
            $startupReview = @($startupInventory | Where-Object {
                $_.Status -notin @('File', 'FolderPresent', 'EmptyDirectory')
            })
            Write-StatusLog "Offline Startup-folder inventory: $($startupInventory.Count) record(s); $($startupReview.Count) need review. Files are metadata-only; no shortcut was resolved or launched, and no item was changed."
            foreach ($startupRecord in $startupInventory) {
                Write-StatusLog ("Startup inventory record: " + ($startupRecord | ConvertTo-Json -Compress -Depth 5))
            }
        }
        catch {
            Write-StatusLog "Startup-folder inventory failed; no files were changed: $($_.Exception.Message)" -Level Warning
        }

        # --- Default-profile hive candidate metadata only; never loaded ---
        $defaultHiveCandidate = Get-OfflineDefaultHiveCandidate -ImageRoot $script:MountDirPath
        Write-StatusLog ("Default-profile hive candidate (not loaded or validated): " + ($defaultHiveCandidate | ConvertTo-Json -Compress))

        # --- SYSTEM hive: WPBT (core goal) ---
        Write-StatusLog '--- SYSTEM hive: WPBT ---'
        Mount-OfflineHive -HiveName $script:SystemHiveName -HiveFile $systemHiveFile

        $controlSet = Get-OfflineControlSet -HiveName $script:SystemHiveName

        # --- Read-only SYSTEM firewall-rule inventory; this does not block traffic ---
        try {
            $firewallInventory = @(Get-OfflineFirewallRuleInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -KeyReader {
                param($HiveName, $KeyPath)
                Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath
            })
            $firewallReview = @($firewallInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty') })
            Write-StatusLog "Offline FirewallRules inventory: $($firewallInventory.Count) record(s); $($firewallReview.Count) need review. Raw values only; no rule was created, changed, or evaluated for containment."
            foreach ($firewallRecord in $firewallInventory) {
                Write-StatusLog ("FirewallRules inventory record: " + ($firewallRecord | ConvertTo-Json -Compress -Depth 5))
            }
        }
        catch {
            Write-StatusLog "FirewallRules inventory failed; no firewall setting was changed: $($_.Exception.Message)" -Level Warning
        }

        # --- Read-only service/driver inventory from the selected SYSTEM control set ---
        try {
            $serviceInventory = @(Get-OfflineServiceInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {
                param($HiveName, $KeyPath)
                $maximumSubKeys = 256
                if ($KeyPath -eq "$controlSet\Services") { $maximumSubKeys = 2049 }
                Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $maximumSubKeys
            } -KeyReader {
                param($HiveName, $KeyPath)
                Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath
            })
            $serviceReview = @($serviceInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty', 'SubKeyPresent') })
            Write-StatusLog "Offline service/driver inventory: $($serviceInventory.Count) record(s); $($serviceReview.Count) need review. Raw selected-control-set values only; no service was classified, changed, or removed."
            foreach ($serviceRecord in $serviceInventory) {
                Write-StatusLog ("Service inventory record: " + ($serviceRecord | ConvertTo-Json -Compress -Depth 5))
            }
        }
        catch {
            Write-StatusLog "Service/driver inventory failed; no service configuration was changed: $($_.Exception.Message)" -Level Warning
        }

        # --- Read-only LSA SSP/AP persistence inventory before any SYSTEM writes ---
        try {
            $lsaInventory = @(Get-OfflineLsaPersistenceInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -KeyReader {
                param($HiveName, $KeyPath, $MaximumValues)
                Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues
            })
            $lsaReview = @($lsaInventory | Where-Object { $_.Status -notin @('Present', 'Absent', 'KeyEmpty') })
            Write-StatusLog "Offline LSA persistence inventory: $($lsaInventory.Count) record(s); $($lsaReview.Count) need review. Read-only named-value probe (Authentication/Notification/Security Packages); no LSA configuration was changed or classified."
            foreach ($lsaRecord in $lsaInventory) {
                Write-StatusLog ("LSA persistence inventory record: " + ($lsaRecord | ConvertTo-Json -Compress -Depth 5))
            }
        }
        catch {
            Write-StatusLog "LSA persistence inventory failed; no LSA configuration was changed: $($_.Exception.Message)" -Level Warning
        }

        # --- Read-only print monitor inventory before any SYSTEM writes ---
        try {
            $printMonitorInventory = @(Get-OfflinePrintMonitorInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {
                param($HiveName, $KeyPath, $MaximumSubKeys)
                Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $MaximumSubKeys
            } -KeyReader {
                param($HiveName, $KeyPath)
                Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath
            })
            $printMonitorReview = @($printMonitorInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty', 'SubKeyPresent') })
            Write-StatusLog "Offline print-monitor inventory: $($printMonitorInventory.Count) record(s); $($printMonitorReview.Count) need review. Read-only monitor-name/value probe; no print configuration was changed or classified."
            foreach ($printMonitorRecord in $printMonitorInventory) {
                Write-StatusLog ("Print-monitor inventory record: " + ($printMonitorRecord | ConvertTo-Json -Compress -Depth 5))
            }
        }
        catch {
            Write-StatusLog "Print-monitor inventory failed; no print configuration was changed: $($_.Exception.Message)" -Level Warning
        }

        # --- Read-only W32Time time-provider inventory before any SYSTEM writes ---
        try {
            $timeProviderInventory = @(Get-OfflineTimeProviderInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {
                param($HiveName, $KeyPath, $MaximumSubKeys)
                Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $MaximumSubKeys
            } -KeyReader {
                param($HiveName, $KeyPath)
                Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath
            })
            $timeProviderReview = @($timeProviderInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty', 'SubKeyPresent') })
            Write-StatusLog "Offline time-provider inventory: $($timeProviderInventory.Count) record(s); $($timeProviderReview.Count) need review. Read-only provider-name/value probe; no time-provider configuration was changed or classified."
            foreach ($timeProviderRecord in $timeProviderInventory) {
                Write-StatusLog ("Time-provider inventory record: " + ($timeProviderRecord | ConvertTo-Json -Compress -Depth 5))
            }
        }
        catch {
            Write-StatusLog "Time-provider inventory failed; no time-provider configuration was changed: $($_.Exception.Message)" -Level Warning
        }

        # UNVERIFIED C-0012: community recipe, not a supported behavior contract.
        # See docs/live-lab-validation-plan.md and docs/antimdm-scope.md. Readback proves
        # bytes, not WPBT suppression;
        # this does not remediate firmware persistence or previously run payloads.
        $wpbtPolicy = @{ Hive = 'SYSTEM'; Path = "$controlSet\Control\Session Manager"; Name = 'DisableWpbtExecution'; Type = 'REG_DWORD'; Data = 1; Category = 'Core'; OriginalLine = 36 }
        $wpbtBefore = Test-OfflinePolicyValue -HiveName $script:SystemHiveName -Policy $wpbtPolicy
        if ($EnableUnverifiedWpbtValue) {
            Add-OfflinePolicyValue -HiveName $script:SystemHiveName -Policy $wpbtPolicy
        }
        else {
            Write-StatusLog 'WPBT value write skipped: opt-in switch not selected; existing value remains unchanged.'
        }

        if ($EnableUnverifiedWpbtValue -and -not $SkipVerification -and -not $WhatIfPreference) {
            $check = Test-OfflinePolicyValue -HiveName $script:SystemHiveName -Policy $wpbtPolicy
            if ($check.Passed) {
                $script:VerifyPassed++
                Write-StatusLog 'Registry readback confirmed DisableWpbtExecution=1 (value present only; WPBT suppression is UNVERIFIED/community-consistent, readback!=behavior).' -Level Success
            }
            else {
                $script:VerifyFailed++
                throw "Registry readback verification failed for DisableWpbtExecution (actual: $($check.Actual) [$($check.ActualKind)], expected: 1 [REG_DWORD]; value mismatch, not a behavior claim). Refusing to commit."
            }
            $script:WpbtEvidence = @{
                Hive = 'SYSTEM'; Path = $wpbtPolicy.Path; Name = $wpbtPolicy.Name; Type = $wpbtPolicy.Type
                Desired = $wpbtPolicy.Data; Before = $wpbtBefore.Actual; BeforeKind = $wpbtBefore.ActualKind
                After = $check.Actual; AfterKind = $check.ActualKind; Passed = $check.Passed
                Note = 'Opt-in requested; registry readback confirms value presence only, not WPBT behavior.'
            }
        }
        elseif ($EnableUnverifiedWpbtValue) {
            # SkipVerification: record the requested value and prior state without claiming behavior.
            $script:WpbtEvidence = @{
                Hive = 'SYSTEM'; Path = $wpbtPolicy.Path; Name = $wpbtPolicy.Name; Type = $wpbtPolicy.Type
                Desired = $wpbtPolicy.Data; Before = $wpbtBefore.Actual; BeforeKind = $wpbtBefore.ActualKind
                After = '<verification skipped>'; AfterKind = $null; Passed = $null
                Note = 'Opt-in requested; value write attempted. Verification skipped; WPBT behavior UNVERIFIED.'
            }
        }
        else {
            $script:WpbtEvidence = @{
                Hive = 'SYSTEM'; Path = $wpbtPolicy.Path; Name = $wpbtPolicy.Name; Type = $wpbtPolicy.Type
                Desired = $null; Before = $wpbtBefore.Actual; BeforeKind = $wpbtBefore.ActualKind
                After = $wpbtBefore.Actual; AfterKind = $wpbtBefore.ActualKind; Passed = $null
                Note = 'Not applied: opt-in switch not selected; existing value left unchanged. WPBT behavior UNVERIFIED.'
            }
        }

        Dismount-OfflineHive -HiveName $script:SystemHiveName
        $script:SystemHiveLoaded = $false

        # --- SOFTWARE hive: policy catalog ---
        Write-StatusLog '--- SOFTWARE hive: policy registry values ---'
        $catalog = @(Get-PolicyCatalog)
        Write-StatusLog "Policy catalog contains $($catalog.Count) values after -Skip* filtering."
        if ($catalog.Count -eq 0) {
            Write-StatusLog 'Catalog is empty after filtering (all categories skipped). Nothing to write to SOFTWARE hive.' -Level Warning
        }

        Mount-OfflineHive -HiveName $script:SoftwareHiveName -HiveFile $softwareHiveFile

        # --- Read-only Image File Execution Options inventory before policy writes ---
        $ifeoRoots = @('Microsoft\Windows NT\CurrentVersion\Image File Execution Options')
        $ifeoInventory = New-Object 'System.Collections.Generic.List[object]'
        foreach ($ifeoRoot in $ifeoRoots) {
            try {
                $ifeoRows = @(Get-OfflineRegistryPathInventory -HiveName $script:SoftwareHiveName -RootPath $ifeoRoot -SubKeyReader {
                    param($HiveName, $KeyPath)
                    Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys 256
                } -KeyReader {
                    param($HiveName, $KeyPath, $MaximumValues)
                    Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues
                } -MaximumEntries 256 -MaximumValues 64)
                foreach ($ifeoRow in $ifeoRows) { $ifeoInventory.Add($ifeoRow) }
            }
            catch {
                $ifeoInventory.Add([pscustomobject]@{
                    HiveName = $script:SoftwareHiveName; RootPath = $ifeoRoot; KeyPath = $ifeoRoot
                    ImageName = ''; ValueName = ''; Kind = ''; Data = $null
                    Status = 'ReadError'; Error = $_.Exception.Message
                })
            }
        }
        $ifeoReview = @($ifeoInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty', 'SubKeyPresent') })
        Write-StatusLog "Offline IFEO inventory: $($ifeoInventory.Count) record(s); $($ifeoReview.Count) need review. Raw SOFTWARE values only; no launch configuration was classified or changed."
        foreach ($ifeoRecord in $ifeoInventory) {
            Write-StatusLog ("IFEO inventory record: " + ($ifeoRecord | ConvertTo-Json -Compress -Depth 5))
        }

        # --- Read-only machine shell-folder values before policy writes ---
        $shellFolderInventory = @(Get-OfflineShellFolderInventory -HiveName $script:SoftwareHiveName -KeyReader {
            param($HiveName, $KeyPath, $MaximumValues)
            Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues
        })
        $shellFolderReview = @($shellFolderInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty') })
        Write-StatusLog "Offline machine shell-folder inventory: $($shellFolderInventory.Count) record(s); $($shellFolderReview.Count) need review. Raw values only; paths not expanded or followed; user hives excluded."
        foreach ($shellFolderRecord in $shellFolderInventory) {
            Write-StatusLog ("Shell-folder inventory record: " + ($shellFolderRecord | ConvertTo-Json -Compress -Depth 5))
        }

        # --- Read-only certificate-store entry-name inventory before policy writes ---
        $certificateInventory = @(Get-OfflineCertificateInventory -HiveName $script:SoftwareHiveName -SubKeyReader {
            param($HiveName, $KeyPath, $MaximumSubKeys)
            Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $MaximumSubKeys
        })
        $certificateReview = @($certificateInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty') })
        Write-StatusLog "Offline certificate-store inventory: $($certificateInventory.Count) record(s); $($certificateReview.Count) need review. Entry names only; no certificate data read, trust assessed, or entries changed."
        foreach ($certificateRecord in $certificateInventory) {
            Write-StatusLog ("Certificate-store inventory record: " + ($certificateRecord | ConvertTo-Json -Compress -Depth 5))
        }

        # --- Read-only MDM enrollment metadata inventory before policy writes ---
        $enrollmentInventory = @(Get-OfflineEnrollmentInventory -HiveName $script:SoftwareHiveName -SubKeyReader {
            param($HiveName, $KeyPath, $MaximumSubKeys)
            Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $MaximumSubKeys
        })
        $enrollmentReview = @($enrollmentInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty', 'MissingOrInaccessible') })
        Write-StatusLog "Offline MDM enrollment inventory: $($enrollmentInventory.Count) record(s); $($enrollmentReview.Count) need review. Presence/count metadata only; enrollment entry names/values are not emitted, no enrollment state was changed or removed."
        foreach ($enrollmentRecord in $enrollmentInventory) {
            Write-StatusLog ("Enrollment inventory record: " + ($enrollmentRecord | ConvertTo-Json -Compress -Depth 5))
        }

        # --- Read-only AppInit-related value inventory before policy writes ---
        $appInitKeyPath = 'Microsoft\Windows NT\CurrentVersion\Windows'
        $appInitInventory = @(Get-OfflineRegistryValueInventory -HiveName $script:SoftwareHiveName -KeyPath $appInitKeyPath -KeyReader {
            param($HiveName, $KeyPath, $MaximumValues)
            Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues
        } -MaximumValues 64)
        $appInitReview = @($appInitInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty') })
        Write-StatusLog "Offline AppInit-related key inventory: $($appInitInventory.Count) record(s); $($appInitReview.Count) need review. Raw SOFTWARE values only; no DLL or load setting was classified or changed."
        foreach ($appInitRecord in $appInitInventory) {
            Write-StatusLog ("AppInit-related inventory record: " + ($appInitRecord | ConvertTo-Json -Compress -Depth 5))
        }

        # --- Read-only machine SOFTWARE Run/RunOnce inventory before policy writes ---
        $runKeyInventory = @(Get-OfflineRunKeyInventory -HiveName $script:SoftwareHiveName -KeyReader {
            param($HiveName, $KeyPath)
            Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath
        })
        $runKeyReview = @($runKeyInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty', 'Missing') })
        Write-StatusLog "Offline machine Run/RunOnce inventory: $($runKeyInventory.Count) record(s); $($runKeyReview.Count) need review. Read-only inventory; no registry value was changed or classified."
        foreach ($runKeyRecord in $runKeyInventory) {
            Write-StatusLog ("Run/RunOnce inventory record: " + ($runKeyRecord | ConvertTo-Json -Compress -Depth 5))
        }

        # --- Read-only Winlogon autologon metadata inventory before policy writes ---
        $autoLogonInventory = @(Get-OfflineAutoLogonInventory -HiveName $script:SoftwareHiveName -KeyReader {
            param($HiveName, $KeyPath, $MaximumValues)
            Get-OfflineRegistryKeyMetadataSnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues
        })
        $autoLogonReview = @($autoLogonInventory | Where-Object { $_.Status -notin @('Present', 'Absent', 'KeyEmpty') })
        Write-StatusLog "Offline Winlogon AutoAdminLogon inventory: $($autoLogonInventory.Count) metadata record(s); $($autoLogonReview.Count) need review. Value data is deliberately omitted; no logon configuration was changed."
        foreach ($autoLogonRecord in $autoLogonInventory) {
            Write-StatusLog ("Winlogon AutoAdminLogon metadata: " + ($autoLogonRecord | ConvertTo-Json -Compress -Depth 5))
        }

        # --- Read-only Winlogon persistence-value inventory before policy writes ---
        $winlogonPersistenceInventory = @(Get-OfflineWinlogonPersistenceInventory -HiveName $script:SoftwareHiveName -KeyReader {
            param($HiveName, $KeyPath, $MaximumValues)
            Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues
        })
        $winlogonPersistenceReview = @($winlogonPersistenceInventory | Where-Object { $_.Status -notin @('Present', 'Absent', 'KeyEmpty') })
        Write-StatusLog "Offline Winlogon persistence inventory: $($winlogonPersistenceInventory.Count) record(s); $($winlogonPersistenceReview.Count) need review. Read-only named-value probe (Shell/Userinit/Taskman); no logon configuration was changed or classified."
        foreach ($winlogonPersistenceRecord in $winlogonPersistenceInventory) {
            Write-StatusLog ("Winlogon persistence inventory record: " + ($winlogonPersistenceRecord | ConvertTo-Json -Compress -Depth 5))
        }

        foreach ($policy in $catalog) {
            $before = Test-OfflinePolicyValue -HiveName $script:SoftwareHiveName -Policy $policy
            $row = @{
                Hive = 'SOFTWARE'; Path = $policy.Path; Name = $policy.Name; Type = $policy.Type
                Desired = $policy.Data; Before = $before.Actual; BeforeKind = $before.ActualKind
                After = $null; AfterKind = $null; Passed = $null
                CatalogueId = $policy.CatalogueId; Claims = @($policy.Claims); Label = $policy.Label
                Goal = $policy.Goal; RuntimeValidation = $policy.RuntimeValidation
            }
            $null = $script:EvidenceRows.Add($row)
            Add-OfflinePolicyValue -HiveName $script:SoftwareHiveName -Policy $policy
        }
        Write-StatusLog "Writes complete: $($script:WriteSuccess) succeeded, $($script:WriteFailed) failed." -Level Success

        # --- Verify every value before unload/commit ---
        if (-not $SkipVerification -and -not $WhatIfPreference) {
            Write-StatusLog 'Verifying all written values with typed registry readback ...'
            $verifyFailures = @()
            $idx = -1
            foreach ($policy in $catalog) {
                $idx++
                $check = Test-OfflinePolicyValue -HiveName $script:SoftwareHiveName -Policy $policy
                if ($check.Passed) {
                    $script:VerifyPassed++
                }
                else {
                    $script:VerifyFailed++
                    $verifyFailures += "$($policy.Path)\$($policy.Name) (expected $($policy.Data) [$($policy.Type)], actual $($check.Actual) [$($check.ActualKind)])"
                }
                $row = $script:EvidenceRows[$idx]
                $row.After = $check.Actual
                $row.AfterKind = $check.ActualKind
                $row.Passed = $check.Passed
            }
            if ($verifyFailures.Count -gt 0) {
                Write-StatusLog "Verification failures ($($verifyFailures.Count)):" -Level Error
                foreach ($failure in $verifyFailures) {
                    Write-StatusLog "  $failure" -Level Error
                }
                throw "Verification failed for $($verifyFailures.Count) value(s). Refusing to commit a partially-written image. Use -Discard to test, or investigate the failures above."
            }
            if ($EnableUnverifiedWpbtValue) {
                Write-StatusLog "Registry readback passed for all $($catalog.Count) SOFTWARE values and the opt-in DisableWpbtExecution value (presence only; WPBT behavior UNVERIFIED)." -Level Success
            }
            else {
                Write-StatusLog "Registry readback passed for all $($catalog.Count) SOFTWARE values; DisableWpbtExecution was not requested and was left unchanged." -Level Success
            }
        }
        elseif ($WhatIfPreference) {
            Write-StatusLog 'WhatIf: verification skipped (no writes performed).' -Level Warning
        }
        else {
            Write-StatusLog 'Verification skipped via -SkipVerification (not recommended).' -Level Warning
        }

        Dismount-OfflineHive -HiveName $script:SoftwareHiveName
        $script:SoftwareHiveLoaded = $false
    }

    # --- Unmount: Commit or Discard ---
    if ($script:Mounted) {
        $doCommit = (-not $Discard) -and (-not $WhatIfPreference)
        if ($doCommit) {
            $script:CommitAttempted = $true
            Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @('/Unmount-Image', "/MountDir:`"$($script:MountDirPath)`"", '/Commit', '/CheckIntegrity') -Description 'DISM /Unmount-Image /Commit'
            $script:Committed = $true
            $script:CommitAttempted = $false
            $script:Mounted = $false
            Write-StatusLog 'Changes committed to WIM.' -Level Success
        }
        else {
            $reason = if ($WhatIfPreference) { 'WhatIf' } else { '-Discard' }
            Write-StatusLog "Unmount reason: $reason (no commit in this path)." -Level Verbose
            $script:DiscardAttempted = $true
            Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @('/Unmount-Image', "/MountDir:`"$($script:MountDirPath)`"", '/Discard') -Description 'DISM /Unmount-Image /Discard'
            $script:Mounted = $false
            $script:DiscardAttempted = $false
            Write-StatusLog 'DISM reported successful discard; verify the WIM before use.' -Level Success
        }
    }

    # Verify DISM no longer lists this mount before removing its directory.
    # If the query fails or the path remains listed, preserve the directory for
    # manual recovery instead of treating an unmount exit code as sufficient.
    if (-not $script:Mounted -and ($script:Committed -or $Discard)) {
        try {
            $mountedInfo = Get-DismMountedImageInfoText
        }
        catch {
            $script:MountResidueDetected = $true
            throw "Could not verify DISM mount state after unmount: $($_.Exception.Message) Mount state is uncertain; preserving '$($script:MountDirPath)' for manual inspection."
        }
        if ($mountedInfo.IndexOf($script:MountDirPath, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $script:MountResidueDetected = $true
            throw "DISM still lists mount path '$($script:MountDirPath)' after unmount. Preserving it for manual recovery."
        }
        Write-StatusLog 'DISM /Get-MountedImageInfo confirms the servicing mount is no longer listed.' -Level Success
    }

    # Remove only an empty directory created by this script, after DISM confirms
    # it is no longer mounted.
    if ($script:MountDirCreatedByScript -and -not $script:MountResidueDetected -and (Test-Path -LiteralPath $script:MountDirPath)) {
        [System.IO.Directory]::Delete($script:MountDirPath, $false)
        Write-StatusLog "Removed temporary mount directory '$($script:MountDirPath)'."
    }

    # --- Final image hash (Part 11 step 9): report for every completed transaction ---
    if (-not $WhatIfPreference) {
        try {
            $script:FinalImageSha256 = (Get-ServicerFileHash -Path $ImageFile)
            Write-StatusLog "Final image SHA-256: $($script:FinalImageSha256)"
        }
        catch {
            Write-StatusLog "Could not compute final image SHA-256: $($_.Exception.Message)" -Level Warning
        }
    }

    $elapsed = (Get-Date) - $script:StartTime
    Write-StatusLog "Done in $($elapsed.ToString()) — writes: $($script:WriteSuccess) ok / $($script:WriteFailed) failed; verification: $($script:VerifyPassed) passed / $($script:VerifyFailed) failed; committed: $($script:Committed)." -Level Success
    $script:ExitCode = 0
}
catch {
    $script:ExitCode = 1
    Write-StatusLog "FAILED: $($_.Exception.Message)" -Level Error
    Write-StatusLog "Failure at: $($_.InvocationInfo.ScriptLineNumber) in $($_.InvocationInfo.ScriptName)" -Level Error
    # Full stack for troubleshooting (verbose log).
    if (-not [string]::IsNullOrEmpty($_.ScriptStackTrace)) { Write-StatusLog $_.ScriptStackTrace -Level Verbose }
}
finally {
    # Best-effort cleanup. Never throw from finally (would mask the original error).
    try {
        if ($script:SystemHiveLoaded) {
            Write-StatusLog 'Cleanup: unloading SYSTEM hive ...' -Level Warning
            try { Dismount-OfflineHive -HiveName $script:SystemHiveName -AllowMissing; $script:SystemHiveLoaded = $false } catch { $script:ExitCode = 1; Write-StatusLog "Cleanup warning (SYSTEM hive): $($_.Exception.Message)" -Level Warning }
        }
        if ($script:SoftwareHiveLoaded) {
            Write-StatusLog 'Cleanup: unloading SOFTWARE hive ...' -Level Warning
            try { Dismount-OfflineHive -HiveName $script:SoftwareHiveName -AllowMissing; $script:SoftwareHiveLoaded = $false } catch { $script:ExitCode = 1; Write-StatusLog "Cleanup warning (SOFTWARE hive): $($_.Exception.Message)" -Level Warning }
        }
        if ($script:Mounted -and -not $script:MountResidueDetected -and -not $script:CommitAttempted -and -not $script:DiscardAttempted -and -not ($script:SystemHiveLoaded -or $script:SoftwareHiveLoaded)) {
            Write-StatusLog 'Cleanup: image still mounted after failure — attempting DISCARD unmount (never commit partial work) ...' -Level Warning
            try {
                $script:DiscardAttempted = $true
                Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @('/Unmount-Image', "/MountDir:`"$($script:MountDirPath)`"", '/Discard') -Description 'DISM /Unmount-Image /Discard (cleanup)'
                $script:Mounted = $false
                $script:DiscardAttempted = $false
                Write-StatusLog 'Cleanup discard succeeded.' -Level Success
            }
            catch {
                $script:ExitCode = 1
                Write-StatusLog "Cleanup warning: discard unmount failed: $($_.Exception.Message)" -Level Warning
                Write-StatusLog 'Manual recovery: close handles, inspect DISM /Get-MountedImageInfo and follow DISM guidance for this specific mount. Do not delete it or run global cleanup blindly.' -Level Warning
            }
        }
        if ($script:Mounted -and ($script:SystemHiveLoaded -or $script:SoftwareHiveLoaded)) {
            $script:ExitCode = 1
            Write-StatusLog 'Cleanup: hive remains loaded; leaving image mounted for manual recovery.' -Level Warning
        }
        if ($script:CommitAttempted) {
            $script:ExitCode = 1
            Write-StatusLog "DISM commit failed or was interrupted; image state is uncertain. Leaving the mount for manual inspection: '$($script:MountDirPath)'. Restore the WIM backup if needed." -Level Warning
        }
        if ($script:DiscardAttempted) {
            $script:ExitCode = 1
            Write-StatusLog "DISM discard failed or was interrupted; mount state is uncertain. Do not retry blindly; inspect '$($script:MountDirPath)' and restore a known-good WIM if needed." -Level Warning
        }
        if ($script:MountAttempted) {
            $script:ExitCode = 1
            Write-StatusLog "Mount failed or was interrupted; DISM state is uncertain. Inspect DISM /Get-MountedImageInfo before removing '$($script:MountDirPath)'." -Level Warning
        }
        if (-not [string]::IsNullOrEmpty($script:MountDirPath) -and $script:MountDirCreatedByScript -and -not $script:MountResidueDetected -and -not $script:Mounted -and -not $script:MountAttempted) {
            if (Test-Path -LiteralPath $script:MountDirPath) {
                try {
                    [System.IO.Directory]::Delete($script:MountDirPath, $false)
                    Write-StatusLog 'Cleanup: removed temporary mount directory.'
                }
                catch {
                    Write-StatusLog "Cleanup warning: could not remove mount dir '$($script:MountDirPath)': $($_.Exception.Message)" -Level Warning
                }
            }
        }

        if (-not $WhatIfPreference -and $script:NestedWs2PhaseResults.Count -eq 0) {
            $discardCompleted = [bool]($Discard -and -not $script:Mounted -and -not $script:DiscardAttempted -and $script:ExitCode -eq 0)
            $sourceRecoveryVerified = $false
            if (-not [string]::IsNullOrEmpty($script:SourceImageFile) -and -not [string]::IsNullOrEmpty($script:SourceSha256)) {
                try { $sourceRecoveryVerified = ((Get-ServicerFileHash -Path $script:SourceImageFile) -ceq $script:SourceSha256) } catch { $sourceRecoveryVerified = $false }
            }
            $phaseResults = Get-OfflineNestedWs2PhaseResults -RunCompleted ([bool]($script:ExitCode -eq 0)) `
                -Committed ([bool]$script:Committed) -Discarded $discardCompleted `
                -VerificationEnabled ([bool](-not $SkipVerification)) `
                -VerificationPassed ([bool]($script:VerifyPassed -gt 0 -and $script:VerifyFailed -eq 0)) `
                -SourceHashRecorded ([bool](-not [string]::IsNullOrEmpty($script:SourceSha256))) `
                -WorkingCopyHashVerified ([bool]$script:WorkingCopyHashVerified) `
                -HivesUnloaded ([bool](-not $script:SystemHiveLoaded -and -not $script:SoftwareHiveLoaded)) `
                -MountClean ([bool](-not $script:Mounted -and -not $script:MountResidueDetected)) `
                -RecoverySourceAvailable ([bool]$sourceRecoveryVerified)
            foreach ($phaseResult in $phaseResults) {
                $null = $script:NestedWs2PhaseResults.Add($phaseResult)
                Write-StatusLog ("Nested WS2 offline phase: " + ($phaseResult | ConvertTo-Json -Compress -Depth 4))
            }
        }

        # --- Evidence manifest emission (Part 11 step 9) ---
        # Best-effort, non-throwing. Runs on every exit path (success or failure)
        # so the operator always gets a manifest when -EvidenceManifestPath was set.
        # Gated away from WhatIf (no writes) and from any path where the file was
        # not reserved. Only one write is ever attempted.
        if ($null -ne $script:ManifestPathResolved -and -not $script:EvidenceManifestWritten) {
            try {
                $catPath = Join-Path $PSScriptRoot 'WIM-Servicer-Catalogue.json'
                $catHash = $null; $catSchema = $null
                if (Test-Path -LiteralPath $catPath) {
                    $catHash = (Get-ServicerFileHash -Path $catPath)
                    try {
                        $catObj = Get-Content -LiteralPath $catPath -Raw -Encoding UTF8 | ConvertFrom-Json
                        $catSchema = [string]$catObj.schema_version
                    }
                    catch { $catSchema = '<unreadable>' }
                }
                $dismVer = '<unknown>'
                try { $dismVer = (Get-Item $script:DismExe).VersionInfo.FileVersion } catch { }
                $scriptHash = '<unknown>'
                try { $scriptHash = (Get-ServicerFileHash -Path $PSCommandPath) } catch { }
                $refSha = if ([string]::IsNullOrEmpty($ReferenceSha256)) { $null } else { $ReferenceSha256.ToUpperInvariant() }
                $operation = if ($script:ExitCode -ne 0) { 'interrupted' }
                             elseif ($WhatIfPreference) { 'whatif' }
                             elseif ($script:Committed) { 'commit' }
                             elseif ($Discard) { 'discard' }
                             else { 'unknown' }

                # Computed before the envelope so the array literal stays a plain list of
                # strings: an inline subexpression between array elements is easy to get
                # wrong and harder to review than a named variable.
                $unverifiedIds = @($script:CatalogueUnverifiedRows | ForEach-Object { $_.Id })
                $unverifiedLimitation = if ($unverifiedIds.Count -gt 0) {
                    'Catalogue rows applied with an UNVERIFIED evidence label: ' + ($unverifiedIds -join ', ')
                }
                else {
                    'No catalogue row with an UNVERIFIED evidence label was applied.'
                }
                $run = [ordered]@{
                    schema                    = 'ws1-evidence-manifest/1'
                    run_id                    = $runId
                    script_version            = '0.1.0'
                    script_path               = $PSCommandPath
                    script_sha256             = $scriptHash
                    started_utc               = $script:StartTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                    finished_utc              = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                    source_image_file         = $script:SourceImageFile
                    image_file                = $ImageFile
                    image_index               = $resolvedIndex
                    source_sha256             = $script:SourceSha256
                    reference_sha256          = $refSha
                    powershell_version        = "$($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor)"
                    os_version                = [System.Environment]::OSVersion.VersionString
                    dism_path                 = $script:DismExe
                    dism_version              = $dismVer
                    catalogue_path            = $catPath
                    catalogue_sha256          = $catHash
                    catalogue_schema_version  = $catSchema
                    settings_total            = $script:EvidenceRows.Count
                    catalogue_unverified_rows = $unverifiedIds
                    catalogue_unverified_detail = @($script:CatalogueUnverifiedRows)
                    catalogue_rows_requiring_runtime_validation = $script:CatalogueRowsWithRuntimeGate
                    catalogue_rows_requiring_before_first_boot = $script:CatalogueRowsRequiringBeforeFirstBoot
                    writes_ok                 = $script:WriteSuccess
                    writes_failed             = $script:WriteFailed
                    verify_pass               = $script:VerifyPassed
                    verify_fail               = $script:VerifyFailed
                    verification_enabled      = (-not $SkipVerification)
                    operation                 = $operation
                    final_image_sha256       = $script:FinalImageSha256
                    exit_code                 = $script:ExitCode
                    limitations               = @(
                        'WPBT DisableWpbtExecution value present only; WPBT suppression UNVERIFIED/readback!=behavior',
                        'MDM/Entra controls are local policy and do not guarantee enrollment prevention',
                        'Manifest records bytes written, not runtime/boot/firmware behavior (R7 human gate)'
                        $unverifiedLimitation
                    )
                }
                Write-EvidenceManifest -ManifestPath $script:ManifestPathResolved -Run $run
                $script:EvidenceManifestWritten = $true
                Write-StatusLog "Evidence manifest written: $($script:ManifestPathResolved)." -Level Success
            }
            catch {
                Write-StatusLog "Cleanup warning: evidence manifest could not be written: $($_.Exception.Message)" -Level Warning
            }
        }
    }
    catch {
        $script:ExitCode = 1
        Write-StatusLog "Cleanup warning: $($_.Exception.Message)" -Level Warning
    }
}
}

if ($MyInvocation.InvocationName -ne '.') { exit $script:ExitCode }
