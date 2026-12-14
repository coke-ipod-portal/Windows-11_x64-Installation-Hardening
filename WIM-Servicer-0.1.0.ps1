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
    Service one offline Windows installation WIM index or dispatch guarded live remediation.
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
    It invokes no native DISM command; supply a positive -Index (metadata is not validated).
    -Discard requires a distinct working copy, performs real servicing and discards mounted changes.
    -Phase selects live remediation; real Apply, policy reduction and Rollback require explicit authorization.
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

    [Parameter(Mandatory = $false, HelpMessage = 'Optional JSON catalogue path; defaults to the adjacent shipped catalogue.', ParameterSetName = 'OfflineImage')]
    [Alias('CatalogPath')]
    [ValidateNotNullOrEmpty()]
    [string] $CataloguePath,

    [Parameter(Mandatory = $false, Position = 1, HelpMessage = 'Image index to service (1-based). 0 = list and prompt on real runs; preview requires a positive index.', ParameterSetName = 'OfflineImage')]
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

    [Parameter(Mandatory = $false, HelpMessage = 'Explicitly opt in to catalogue rows whose exact value has no primary-source mapping; excluded rows remain blocked.', ParameterSetName = 'OfflineImage')]
    [switch] $EnableUnsourcedCatalogueRows,

    [Parameter(Mandatory = $false, HelpMessage = 'Explicitly opt in to Store AutoDownload=2; this may prevent Store app security updates.', ParameterSetName = 'OfflineImage')]
    [switch] $EnableStoreAutoUpdateRestriction,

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

    [Parameter(Mandatory = $false, HelpMessage = 'Skip post-write verification only in discard rehearsal; commit is refused.', ParameterSetName = 'OfflineImage')]
    [switch] $SkipVerification,

    [Parameter(Mandatory = $false, HelpMessage = 'No longer supported: backups are never overwritten.', ParameterSetName = 'OfflineImage')]
    [switch] $Force,

    [Parameter(Mandatory = $false, ParameterSetName = 'LiveRemediation', HelpMessage = 'Choose one live local-remediation phase; default Inventory is read-only.')]
    [ValidateSet('Inventory', 'Plan', 'Apply', 'ReEnrollmentReduction', 'Verify', 'Rollback')]
    [string] $Phase = 'Inventory',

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

    [Parameter(ParameterSetName = 'LiveRemediation', HelpMessage = 'Opt in to copying local event channels into operator-controlled evidence.')]
    [switch] $ExportEventLogs,

    [Parameter(ParameterSetName = 'LiveRemediation')]
    [switch] $IncludeIncidentIdentifiers,

    [Parameter(ParameterSetName = 'LiveRemediation', HelpMessage = 'Explicitly authorize local artifact Apply after plan/hash/risk review.')]
    [switch] $AuthorizeLiveApply,

    [Parameter(ParameterSetName = 'LiveRemediation', HelpMessage = 'Explicitly authorize only the three sourced live policy values.')]
    [switch] $AuthorizeLivePolicyWrite,

    [Parameter(ParameterSetName = 'LiveRemediation', HelpMessage = 'Explicitly authorize restoration from verified local backups recorded for this run.')]
    [switch] $AuthorizeLiveRollback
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
$script:DiscardCompleted = $false
$script:OperationCompleted = $false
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
$script:CatalogueSelectedCount = 0
$script:CatalogueSnapshot = $null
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
$script:RegExe = if ($env:SystemRoot) { Join-Path $env:SystemRoot 'System32\reg.exe' } else { $null }
$script:DismExe = if ($env:SystemRoot) { Join-Path $env:SystemRoot 'System32\dism.exe' } else { $null }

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
            Add-FileLine -Path $script:LogPathResolved -Line $line -Confirm:$false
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
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)]
        [string] $WimPath,

        [Parameter(Mandatory = $true)]
        [int] $RequestedIndex
    )

    # DISM writes its own diagnostics even for /Get-ImageInfo. Strict preview must
    # not launch it; real servicing below still lists and validates the chosen index.
    if ($WhatIfPreference) {
        if ($RequestedIndex -lt 1) { throw 'Preview requires -Index with a positive value; native DISM enumeration is suppressed.' }
        Write-StatusLog "Preview: requested index $RequestedIndex; native DISM index/metadata validation is deferred to real servicing." -Level Warning
        return $RequestedIndex
    }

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
    # Delegates to the shared WhatIf-safe implementation so the stream/crypto code exists once.
    # It returns upper-case hex, matching Get-FileHash -Algorithm SHA256 and downstream comparisons.
    return (Get-FileHashSha256Hex -Path $Path)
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
        [Parameter(Mandatory = $true)][bool] $RecoverySourceAvailable,
        [Parameter(Mandatory = $true)][bool] $ReductionAttempted,
        [Parameter(Mandatory = $true)][bool] $ValuesSelected
    )
    $inventoryStatus = if ($RunCompleted) { 'Inventoried' } else { 'Blocked' }
    $planStatus = if ($RunCompleted) { 'Planned' } else { 'Blocked' }
    $configurationStatus = if (-not $ReductionAttempted -and $RunCompleted) { 'NotApplicable' } elseif ($Committed -and $ReductionAttempted) { 'Applied' } elseif ($Discarded) { 'NotApplicable' } else { 'Blocked' }
    $verifyStatus = if (-not $VerificationEnabled -or -not $RunCompleted) { 'Blocked' } elseif (-not $ValuesSelected) { 'NotApplicable' } elseif ($VerificationPassed) { 'Applied' } else { 'Blocked' }
    $rollbackStatus = if ($Discarded) { 'Discarded' } elseif ($Committed) { 'NotApplicable' } else { 'Blocked' }
    $offlineRiskChecks = [ordered]@{
        source_hash_recorded = $SourceHashRecorded
        working_copy_hash_verified = $WorkingCopyHashVerified
        hive_cleanup_complete = $HivesUnloaded
        mount_cleanup_complete = $MountClean
        verification_passed = [bool]($VerificationEnabled -and $VerificationPassed)
        values_selected = $ValuesSelected
        commit_or_discard_resolved = [bool]($Committed -or $Discarded)
        recovery_source_available = $RecoverySourceAvailable
        reduction_attempted = $ReductionAttempted
    }
    $offlineRiskBlockers = @($offlineRiskChecks.GetEnumerator() | Where-Object { $_.Key -notin @('values_selected', 'reduction_attempted') -and -not $_.Value } | ForEach-Object { $_.Key })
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
        [pscustomobject]@{ phase = 'ReEnrollmentReduction'; status = $configurationStatus; reason = if (-not $ReductionAttempted -and $RunCompleted) { 'No enrollment-reduction catalogue rows were selected; nothing was applied.' } elseif ($Committed) { 'Only the configured offline policy catalogue was committed; it does not guarantee future enrollment prevention.' } elseif ($Discarded) { 'Policy writes were made only in the temporary mount and then discarded; no serviced-image policy state remains.' } else { 'No committed configuration result is available.' } },
        [pscustomobject]@{ phase = 'Verify'; status = $verifyStatus; reason = if (-not $VerificationEnabled) { 'Value verification was explicitly skipped.' } elseif (-not $RunCompleted) { 'Verification did not pass or the run did not complete.' } elseif (-not $ValuesSelected) { 'No catalogue values were selected; there was nothing to reread.' } elseif ($VerificationPassed) { 'Configured values were reread before unload; runtime/OOBE behavior remains unverified.' } else { 'Verification did not pass or the run did not complete.' } },
        [pscustomobject]@{ phase = 'Rollback'; status = $rollbackStatus; reason = if ($Discarded) { 'Mounted changes were discarded; this does not restore any live endpoint state.' } elseif ($Committed) { 'No rollback was performed; use the verified backup/working copy recovery procedure if needed.' } else { 'Rollback outcome is unknown because servicing did not complete.' } }
    )
}

function Write-EvidenceManifest {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)][string] $ManifestPath,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary] $Run
    )

    if ($WhatIfPreference) { return }
    if (-not $PSCmdlet.ShouldProcess($ManifestPath, 'Write the reserved offline evidence manifest')) { return }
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
            applicability = $row.Applicability
            blocked_reason = $row.BlockedReason
            provenance_role = if ($row.ContainsKey('ProvenanceRole')) { $row.ProvenanceRole } else { 'STATIC-CATALOGUE' }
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
        if ($phaseResult.PSObject.Properties.Name -contains 'checks') { $record['checks'] = $phaseResult.checks }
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
            # PowerShell 5.1 converts $null to an empty string for .NET string parameters.
            # File.Replace requires a real null when no backup path is requested.
            [System.IO.File]::Replace($tempPath, $ManifestPath, [NullString]::Value)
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

function Get-OfflineProvisioningPackageInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string] $ImageRoot,
        [ValidateRange(1, 4096)][int] $MaximumEntries = 256
    )

    # INFERRED from the existing live WS2 convention, not target-image verification.
    # Inspect immediate .ppkg entries only. Never traverse links, open package contents,
    # parse a package, execute it, or infer enrollment attribution from its presence.
    $components = @('Windows', 'Provisioning', 'Packages')
    $relative = $components -join '\'
    $results = New-Object 'System.Collections.Generic.List[object]'
    $current = $ImageRoot
    $relativeCursor = '.'
    try {
        $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
        if ($null -eq $item -or $item.PSProvider.Name -ne 'FileSystem' -or -not $item.PSIsContainer) {
            $results.Add([pscustomobject]@{ Locator = $relativeCursor; ItemType = ''; Extension = ''; Length = $null; Status = 'UnexpectedType'; Error = 'Mounted image root must be a normal FileSystem directory.'; Attribution = 'unknown'; ContentsRead = $false })
            return $results.ToArray()
        }
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            $results.Add([pscustomobject]@{ Locator = $relativeCursor; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'SkippedReparsePoint'; Error = 'Image root not traversed.'; Attribution = 'unknown'; ContentsRead = $false })
            return $results.ToArray()
        }
    }
    catch {
        $results.Add([pscustomobject]@{ Locator = $relativeCursor; ItemType = ''; Extension = ''; Length = $null; Status = 'MissingOrInaccessible'; Error = 'Not found or access could not be confirmed.'; Attribution = 'unknown'; ContentsRead = $false })
        return $results.ToArray()
    }

    foreach ($component in $components) {
        $current = Join-Path $current $component
        if ($relativeCursor -eq '.') { $relativeCursor = $component } else { $relativeCursor = "$relativeCursor\$component" }
        try { $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop }
        catch {
            $results.Add([pscustomobject]@{ Locator = $relativeCursor; ItemType = ''; Extension = ''; Length = $null; Status = 'MissingOrInaccessible'; Error = 'Not found or access could not be confirmed.'; Attribution = 'unknown'; ContentsRead = $false })
            return $results.ToArray()
        }
        if ($null -eq $item -or $item.PSProvider.Name -ne 'FileSystem' -or -not $item.PSIsContainer) {
            $results.Add([pscustomobject]@{ Locator = $relativeCursor; ItemType = ''; Extension = ''; Length = $null; Status = 'UnexpectedType'; Error = 'Expected a normal directory.'; Attribution = 'unknown'; ContentsRead = $false })
            return $results.ToArray()
        }
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            $results.Add([pscustomobject]@{ Locator = $relativeCursor; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'SkippedReparsePoint'; Error = 'Path component not traversed.'; Attribution = 'unknown'; ContentsRead = $false })
            return $results.ToArray()
        }
    }

    $results.Add([pscustomobject]@{ Locator = $relative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'FolderPresent'; Error = ''; Attribution = 'unknown'; ContentsRead = $false })
    try {
        $children = @(Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop | Select-Object -First ($MaximumEntries + 1))
    }
    catch {
        $results.Add([pscustomobject]@{ Locator = $relative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'EnumerationError'; Error = $_.Exception.GetType().FullName; Attribution = 'unknown'; ContentsRead = $false })
        return $results.ToArray()
    }
    if ($children.Count -eq 0) {
        $results.Add([pscustomobject]@{ Locator = $relative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'EmptyDirectory'; Error = ''; Attribution = 'unknown'; ContentsRead = $false })
        return $results.ToArray()
    }

    $inspected = 0
    $packageEntries = 0
    $limitReached = $false
    foreach ($child in $children) {
        if ($inspected -ge $MaximumEntries) {
            $limitReached = $true
            $results.Add([pscustomobject]@{ Locator = $relative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'LimitReached'; Error = "Stopped after $MaximumEntries directory entries; remaining entries were not inspected."; Attribution = 'unknown'; ContentsRead = $false; EntriesInspected = $MaximumEntries })
            break
        }
        $inspected++
        $extension = [System.IO.Path]::GetExtension($child.Name)
        if ($extension -ieq '.ppkg') {
            $packageEntries++
            $locator = $relative + '\' + (Get-RedactedIdentifierValue -Value $child.Name -Kind 'Id')
            if (($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                $results.Add([pscustomobject]@{ Locator = $locator; ItemType = if ($child.PSIsContainer) { 'Directory' } else { 'File' }; Extension = '.ppkg'; Length = $null; Status = 'SkippedReparsePoint'; Error = 'Package link not followed or opened.'; Attribution = 'unknown'; ContentsRead = $false })
                continue
            }
            if ($child.PSIsContainer) {
                $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'Directory'; Extension = '.ppkg'; Length = $null; Status = 'UnexpectedType'; Error = 'A directory named .ppkg is not traversed.'; Attribution = 'unknown'; ContentsRead = $false })
                continue
            }
            $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'File'; Extension = '.ppkg'; Length = $child.Length; Status = 'PackagePresent'; Error = ''; Attribution = 'unknown'; ContentsRead = $false })
        }
    }
    if (-not $limitReached -and $packageEntries -eq 0) {
        $results.Add([pscustomobject]@{ Locator = $relative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'NoPackageEntries'; Error = 'No immediate .ppkg entry was observed; this is not proof of absence elsewhere.'; Attribution = 'unknown'; ContentsRead = $false })
    }
    return $results.ToArray()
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
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)]
        [string] $HiveName,

        [Parameter(Mandatory = $true)]
        [string] $HiveFile
    )

    if (-not $PSCmdlet.ShouldProcess($HiveName, 'Load a script-owned offline hive')) { return }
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
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)]
        [string] $HiveName,

        [Parameter(Mandatory = $false)]
        [switch] $AllowMissing
    )

    if (-not $PSCmdlet.ShouldProcess($HiveName, 'Unload a script-owned offline hive')) { return }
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
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([Parameter(Mandatory = $true)][string] $HiveName,
          [Parameter(Mandatory = $true)][hashtable] $Policy)
    if ($HiveName -ne $script:SystemHiveName -and $HiveName -ne $script:SoftwareHiveName) { throw 'WS1 refuses live registry writes; only its unique offline hive aliases are permitted.' }
    if (-not $PSCmdlet.ShouldProcess("$HiveName\$($Policy.Path)\$($Policy.Name)", 'Write a policy into a script-owned offline hive')) { return }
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
                throw "$Label path contains a reparse-point directory or file: '$pathCursor'. Choose a normal path; redirected paths are refused."
            }
        }
        if ([string]::Equals($pathCursor, $pathRoot, [System.StringComparison]::OrdinalIgnoreCase)) { break }
        $nextPathCursor = Split-Path -Parent $pathCursor
        if ([string]::IsNullOrEmpty($nextPathCursor) -or [string]::Equals($nextPathCursor, $pathCursor, [System.StringComparison]::OrdinalIgnoreCase)) { break }
        $pathCursor = $nextPathCursor
    }
}

function Test-CatalogueRegistryPath {
    [CmdletBinding()]
    param([AllowEmptyString()][string] $Path)

    # Relative to the offline SOFTWARE hive; exact exception keys are deliberately
    # narrow (W1-0060..0062 Paint and W1-0155 Notepad). Never accept provider or
    # absolute paths, traversal segments or wildcard syntax.
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -cne $Path.Trim()) { return $false }
    if ($Path -notmatch '^[A-Za-z0-9_. -]+(?:\\[A-Za-z0-9_. -]+)*$') { return $false }
    $segments = $Path.Split([char]92)
    foreach ($segment in $segments) {
        if ($segment -eq '.' -or $segment -eq '..' -or $segment -cne $segment.Trim()) { return $false }
    }
    if ($Path -match '^Policies\\Microsoft(?:\\|$)') { return $true }
    if ($Path -eq 'Policies\WindowsNotepad') { return $true }
    if ($Path -eq 'Microsoft\Windows\CurrentVersion\Policies\Paint') { return $true }
    return $false
}

function Read-OfflineCatalogueSnapshot {
    [CmdletBinding()]
    param([AllowEmptyString()][string] $Path)

    # Default to the reviewed adjacent catalogue. An explicit path is operator input,
    # not a trust decision: every row still passes the same schema and path allow-list.
    if (-not [string]::IsNullOrEmpty($Path) -and [string]::IsNullOrWhiteSpace($Path)) { throw 'CataloguePath must not contain only whitespace.' }
    $catalogueFile = if ([string]::IsNullOrEmpty($Path)) { Join-Path $PSScriptRoot 'WIM-Servicer-Catalogue.json' } else { $Path }
    $catalogueFile = Get-FileSystemProviderPath -Path $catalogueFile
    $catalogueFile = [System.IO.Path]::GetFullPath($catalogueFile)
    if ([System.IO.Path]::GetExtension($catalogueFile) -ine '.json') { throw "CataloguePath must name a .json file: '$catalogueFile'." }
    if (-not (Test-Path -LiteralPath $catalogueFile -PathType Leaf)) { throw "Offline-policy catalogue not found: '$catalogueFile'. Supply an existing JSON catalogue; the default is adjacent to WIM-Servicer-0.1.0.ps1." }
    Assert-NoReparsePointPath -Path $catalogueFile -Label 'CataloguePath'
    $bytes = [System.IO.File]::ReadAllBytes($catalogueFile)
    if ($bytes.Length -eq 0) { throw "Offline-policy catalogue is empty: '$catalogueFile'." }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $digest = $sha.ComputeHash($bytes) }
    finally { $sha.Dispose() }
    $hash = ([System.BitConverter]::ToString($digest) -replace '-', '').ToUpperInvariant()
    $offset = 0
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { $offset = 3 }
    $utf8 = [System.Text.UTF8Encoding]::new($true, $true)
    try { $text = $utf8.GetString($bytes, $offset, $bytes.Length - $offset) }
    catch { throw "Offline-policy catalogue '$catalogueFile' is not valid UTF-8: $($_.Exception.Message)" }
    $trimmedText = $text.TrimStart()
    if ($trimmedText.Length -eq 0 -or $trimmedText[0] -ne '{') { throw "Offline-policy catalogue '$catalogueFile' must be a JSON object." }
    try { $catalogueJson = $text | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "Offline-policy catalogue '$catalogueFile' is not valid JSON: $($_.Exception.Message)" }
    if ($null -eq $catalogueJson -or $catalogueJson -isnot [pscustomobject]) { throw "Offline-policy catalogue '$catalogueFile' must be a JSON object." }
    $schema = if ($catalogueJson.PSObject.Properties.Name -contains 'schema_version') { [string]$catalogueJson.schema_version } else { $null }
    return [pscustomobject]@{ Path = $catalogueFile; Sha256 = $hash; SchemaVersion = $schema; Text = $text; Document = $catalogueJson }
}

function Get-PolicyCatalog {
    [CmdletBinding()]
    param(
        [object] $Snapshot,
        [AllowEmptyString()][string] $CataloguePath
    )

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
    if ($null -eq $Snapshot) {
        if ($null -ne $script:CatalogueSnapshot -and [string]::IsNullOrEmpty($CataloguePath)) { $Snapshot = $script:CatalogueSnapshot }
        else { $Snapshot = Read-OfflineCatalogueSnapshot -Path $CataloguePath }
    }
    $catalogueFile = $Snapshot.Path
    $catalogueJson = $Snapshot.Document
    # Schema pin. The Python contract test asserts schema_version 1, but the product must
    # refuse an older/newer document at runtime too, otherwise a hand-edited catalogue
    # could be applied under semantics this script does not implement.
    if ($catalogueJson.PSObject.Properties.Name -notcontains 'schema_version') {
        throw "Offline-policy catalogue '$catalogueFile' is missing 'schema_version'."
    }
    if ($catalogueJson.schema_version -isnot [int] -and $catalogueJson.schema_version -isnot [long]) {
        throw "Offline-policy catalogue '$catalogueFile' declares a non-integer schema_version."
    }
    if ([int]$catalogueJson.schema_version -ne 1) {
        throw "Offline-policy catalogue '$catalogueFile' declares schema_version $($catalogueJson.schema_version); this script implements schema_version 1 only."
    }
    if ($catalogueJson.PSObject.Properties.Name -notcontains 'settings') {
        throw "Offline-policy catalogue '$catalogueFile' is missing 'settings'."
    }
    if ($null -eq $catalogueJson.settings -or $catalogueJson.settings -isnot [array]) {
        throw "Offline-policy catalogue '$catalogueFile' 'settings' must be an array."
    }
    $catalogueRows = @($catalogueJson.settings)
    if ($catalogueRows.Count -lt 1) {
        throw "Offline-policy catalogue '$catalogueFile' has no 'settings' rows."
    }

    # Param-driven rows, merged at their exact original positions (0-based original
    # index in the pre-refactor catalog array).
    # These rows stay in code because their value is a parameter, not catalogue data. They
    # still carry the same provenance shape as catalogue rows so the evidence manifest never
    # shows a written value with no reviewable origin: the label states that the VALUE is an
    # operator parameter and only the path/policy identity is the documented part.
    $paramProvenance = @{ Label = 'SOURCED'; Role = 'OPERATOR-PARAM'; Goal = 'G5'; Scope = 'machine'; DefaultState = 'on'; RequiresBeforeFirstBoot = $false }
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
    $documentedFields = @('goal', 'scope', 'role', 'purpose', 'mechanism', 'skip_switch', 'default_state', 'impact', 'uncovered', 'offline_validation', 'runtime_validation', 'requires_before_first_boot', 'applicability')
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
        if ($rowLabel -eq 'SOURCED' -and ($setting.PSObject.Properties.Name -notcontains 'source_mapping' -or $null -eq $setting.source_mapping -or -not @($setting.source_mapping.PSObject.Properties.Name).Count)) {
            throw "Offline-policy catalogue row '$rowId' is SOURCED but has no source_mapping."
        }
        if ([string]$setting.default_state -eq 'on' -and $rowLabel -ne 'SOURCED') {
            throw "Offline-policy catalogue row '$rowId' is default-on but is not SOURCED; default writes require primary-source mapping."
        }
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
                Claims = @($row.Claims + @('WS1-PARAM-ADMX-MAPPING-001'))
                Label = $paramProvenance.Label
                ProvenanceRole = $paramProvenance.Role
                Goal = $paramProvenance.Goal
                Scope = $paramProvenance.Scope
                DefaultState = $paramProvenance.DefaultState
                Applicability = 'OPERATOR-PARAM: policy identity sourced; exact target and operator value require R7.'
                BlockedReason = ''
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
        if (-not (Test-CatalogueRegistryPath -Path $path)) {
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
            Applicability = [string]$setting.applicability
            ProvenanceRole = 'STATIC-CATALOGUE'
            BlockedReason = if ($setting.PSObject.Properties.Name -contains 'blocked_reason') { [string]$setting.blocked_reason } else { '' }
            RuntimeValidation = [string]$setting.runtime_validation
            RequiresBeforeFirstBoot = [bool]$setting.requires_before_first_boot
        })
    }

    # Optional TargetReleaseVersion pin (opt-in only; never hardcode into a reference image blindly).
    if (-not [string]::IsNullOrEmpty($TargetReleaseVersionInfo)) {
        $releasePinProvenance = @{ Label = 'SOURCED'; Role = 'OPERATOR-PARAM'; Goal = 'G5'; Scope = 'machine'; DefaultState = 'opt-in'; RequiresBeforeFirstBoot = $false; Claims = @('WS1-CATALOGUE-WINDOWS-UPDATE-001', 'WS1-PARAM-ADMX-MAPPING-001'); RuntimeValidation = 'R7 human gate: confirm the pinned release is installed and the pin blocks an unwanted feature update.' }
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
                Applicability = 'OPERATOR-PARAM: release pin requires target build and servicing validation (R7).'
                BlockedReason = ''
                ProvenanceRole = $releasePinProvenance.Role
                RuntimeValidation = $releasePinProvenance.RuntimeValidation; RequiresBeforeFirstBoot = $releasePinProvenance.RequiresBeforeFirstBoot
            })
        }
    }

    # UNVERIFIED catalogue rows are never written by default. W1-0157 requires its
    # own explicit opt-in; this does not assert runtime effect.
    if (-not $EnableUnverifiedWorkplaceJoinValue) {
        $catalog = @($catalog | Where-Object { $_.CatalogueId -ne 'W1-0157' })
    }

    # Honour catalogue defaults. Unsourced rows are opt-in, not implicitly written.
    $catalog = @($catalog | Where-Object {
        if ($_.CatalogueId -eq 'W1-0152') { $EnableStoreAutoUpdateRestriction }
        elseif ($_.BlockedReason) { $false }
        elseif ($_.DefaultState -eq 'on') { $true }
        elseif ($_.DefaultState -eq 'off' -and $_.Label -eq 'VERIFIED-LOCAL') { $EnableUnsourcedCatalogueRows }
        elseif ($_.DefaultState -eq 'opt-in' -and ($_.CatalogueId -eq 'W1-0157' -or $_.CatalogueId -like 'PARAM-TRV-*')) { $true }
        else { $false }
    })

    # Apply -Skip* filters; omission never deletes a prior value.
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

    # The second load (apply) must retain the effective selection count used by
    # offline verification; unlike disclosure accumulators, this is not additive.
    $script:CatalogueSelectedCount = $catalog.Count
    return $catalog
}

# ---------------------------------------------------------------------------
# WS2 shared helper and registry adapter: canonical production implementations.
# The separate src/ modules are compatibility/test forwarding shims only.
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
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Path,

        [Parameter(Mandatory = $true)]
        [string] $Line
    )
    if ($WhatIfPreference) { return }
    if (-not $PSCmdlet.ShouldProcess($Path, 'Append an operator-selected evidence line')) { return }
    # UTF-8 without BOM keeps JSON Lines and transcripts diff-friendly.
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::AppendAllText($Path, $Line + [char]10, $utf8NoBom)
}

function Write-JsonEventLogLine {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $LogPath,

        [Parameter(Mandatory = $true)]
        [hashtable] $Event
    )
    if ($WhatIfPreference) { return }
    if (-not $PSCmdlet.ShouldProcess($LogPath, 'Append a structured evidence event')) { return }
    $record = $Event.Clone()
    if (-not $record.ContainsKey('ts_utc')) {
        $record['ts_utc'] = [datetime]::UtcNow.ToString('o')
    }
    $line = $record | ConvertTo-Json -Compress -Depth 8
    Add-FileLine -Path $LogPath -Line $line -Confirm:$false
}

function Write-HumanTranscriptLine {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Path,

        [Parameter(Mandatory = $true)]
        [string] $Message
    )
    if ($WhatIfPreference) { return }
    if (-not $PSCmdlet.ShouldProcess($Path, 'Append a human-readable evidence line')) { return }
    $stamp = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    Add-FileLine -Path $Path -Line ("$stamp  $Message") -Confirm:$false
}

# ---------------------------------------------------------------------------
# Evidence manifest
# ---------------------------------------------------------------------------
function Export-EvidenceManifest {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $ManifestPath,

        [Parameter(Mandatory = $true)]
        [hashtable] $Manifest
    )
    if ($WhatIfPreference) { return }
    if (-not $PSCmdlet.ShouldProcess($ManifestPath, 'Create a new evidence manifest without overwriting')) { return }
    $Manifest['generated_utc'] = [datetime]::UtcNow.ToString('o')
    $json = $Manifest | ConvertTo-Json -Depth 10
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $bytes = $utf8NoBom.GetBytes($json)
    $stream = [System.IO.File]::Open($ManifestPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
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
    if ($doc.schema -isnot [int] -and $doc.schema -isnot [long]) { throw 'Registry snapshot schema must be an integer.' }
    if ($doc.schema -ne 1) { throw 'Unsupported registry snapshot schema.' }
    if ([string]::IsNullOrEmpty([string]$doc.path) -or [string]::IsNullOrEmpty([string]$doc.name) -or $null -eq $doc.state) {
        throw 'Registry snapshot document is missing required fields.'
    }
    Assert-AllowListedPolicyValue -Path ([string]$doc.path) -Name ([string]$doc.name)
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
        $unsigned = [Convert]::ToUInt32($Data)
        $value = [BitConverter]::ToInt32([BitConverter]::GetBytes($unsigned), 0)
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

# WS2 live-phase function bodies: canonical guarded implementation.
# The shared native-argument validator is Assert-NativeArgumentFragment above.
# Public live parameters are explicitly forwarded to the guarded orchestrator below.
function Assert-NotWs1Parameters {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary] $BoundParameters
    )
    $ws1Keys = @(
        'ImageFile', 'Index', 'MountDir', 'ScratchDir', 'Backup', 'Discard',
        'SkipEdge', 'SkipWindowsAI', 'SkipPrivacy', 'SkipAntiMDM', 'SkipHardening',
        'SkipWindowsUpdate', 'SkipStoreAutoUpdate', 'AllowTelemetryValue', 'DODownloadMode',
        'DeferFeatureDays', 'DeferQualityDays', 'TargetReleaseVersionInfo', 'SkipVerification', 'EnableUnverifiedWpbtValue', 'EnableUnverifiedWorkplaceJoinValue', 'EnableUnsourcedCatalogueRows', 'EnableStoreAutoUpdateRestriction', 'WorkingCopyPath', 'ReferenceSha256', 'EvidenceManifestPath', 'CataloguePath', 'CatalogPath'
    )
    foreach ($key in $ws1Keys) {
        if ($BoundParameters.ContainsKey($key)) {
            throw "WS2 refuses WS1 parameter '-$key'. Use WIM-Servicer-0.1.0.ps1 for offline image servicing. (ParamError)"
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
    if ($Path -match '\.(wim|esd|swm)$') { throw "WS2 refuses to operate on an image file path: $Path" }
    $resolved = $null
    try {
        $resolved = Resolve-Path -LiteralPath $Path -ErrorAction Stop
    }
    catch {
        # Resolve the syntax even when the operator-selected output does not exist yet.
        $provider = $null; $drive = $null
        $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$drive)
        if ($null -eq $provider -or $provider.Name -ne 'FileSystem') { throw 'WS2 evidence paths must use the FileSystem provider.' }
    }
    if ($resolved) {
        if ($resolved.Provider.Name -ne 'FileSystem') { throw 'WS2 evidence paths must use the FileSystem provider.' }
        $full = $resolved.ProviderPath
    }
    if ($full -match '\.wim$|\.esd$|\.swm$') {
        throw "WS2 refuses to operate on an image file path: $full"
    }
    if ($full -match '\\Windows\\servicing\\.*\.(wim|esd)$') {
        throw "WS2 refuses to operate on a mounted image servicing path: $full"
    }
    # Check the supplied directory/file and its ancestors: a mounted-image subdirectory
    # must not evade the root check. Refusing paths under a live Windows root is conservative.
    $cursor = if (Test-Path -LiteralPath $full -PathType Container) { $full } else { Split-Path -Parent $full }
    $pathRoot = [System.IO.Path]::GetPathRoot($full)
    while (-not [string]::IsNullOrWhiteSpace($cursor)) {
        if ([string]::Equals($cursor, $pathRoot, [System.StringComparison]::OrdinalIgnoreCase) -and -not [string]::Equals($full, $pathRoot, [System.StringComparison]::OrdinalIgnoreCase)) { break }
        if (Test-Path -LiteralPath (Join-Path $cursor 'Windows\System32') -ErrorAction SilentlyContinue) {
            throw "WS2 refuses to operate on a path that looks like a mounted Windows image: $full"
        }
        $parent = Split-Path -Parent $cursor
        if ([string]::Equals($parent, $cursor, [System.StringComparison]::OrdinalIgnoreCase)) { break }
        $cursor = $parent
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
        ' This is not a complete APT response. Use an authorized incident-response plan,'
        ' qualified forensic preservation before cleanup, out-of-band communications, and credential/secret rotation.'
        ' Local inventory may be incomplete or deceived because the endpoint OS may be untrustworthy.'
        ' For suspected nation-state compromise, professional IR escalation and reimaging from trusted media are the'
        ' default recommendation. In-place remediation is a containment stopgap.'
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
        [Parameter(Mandatory = $false)][ValidateSet('Upn', 'Url', 'Id', 'Device', 'Certificate')][string] $Kind = 'Upn'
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
    if ($Kind -eq 'Id') { return "<redacted id>#$shortHash" }
    if ($Kind -eq 'Device') { return "<redacted device>#$shortHash" }
    if ($Kind -eq 'Certificate') { return "<redacted certificate>#$shortHash" }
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
    # dsregcmd /status is intentionally NOT invoked. Microsoft documents that
    # DeviceAuthStatus can require network connectivity to Entra under system context.
    # Local registry/CIM indicators are hints only, never proof of join or tenant state.
    $result = @{
        Category = 'EntraJoinState'; Locator = 'local:EntraJoinState'
        Source = 'local registry and CIM only; dsregcmd not invoked'; Redaction = 'identifier-allowlist'
        Parsed = @{
            AzureAdJoined = 'unknown (local indicator only)'
            EnterpriseJoined = 'unknown (not assessed)'
            DomainJoined = 'unknown (not assessed)'
            WorkplaceJoined = 'unknown (per-user state; not assessed)'
            DeviceAuthStatus = 'not collected; network-capable diagnostic suppressed'
        }
        Attribution = 'unknown'; Hash = $null
    }
    $joinInfo = 'HKLM:\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo'
    try {
        if (Test-Path -LiteralPath $joinInfo) {
            $children = @(Get-ChildItem -LiteralPath $joinInfo -ErrorAction Stop)
            $result.Parsed.AzureAdJoined = if ($children.Count -gt 0) { 'possibly present (local registry indicator only)' } else { 'not observed (not definitive)' }
        }
        else { $result.Parsed.AzureAdJoined = 'not observed (not definitive)' }
    }
    catch { $result.Parsed.AzureAdJoined = 'unknown (local registry read failed)' }
    $workplace = 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\WorkplaceJoin'
    try {
        $result.Parsed.WorkplaceJoined = if (Test-Path -LiteralPath $workplace) { 'possibly present (current-user key only; not definitive)' } else { 'not observed in current user (not definitive)' }
    }
    catch { $result.Parsed.WorkplaceJoined = 'unknown (current-user registry read failed)' }
    try {
        $computer = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        if ($null -ne $computer -and $null -ne $computer.PartOfDomain) {
            $result.Parsed.DomainJoined = if ($computer.PartOfDomain) { 'YES (local CIM indicator)' } else { 'NO (local CIM indicator)' }
        }
    }
    catch { $result.Parsed.DomainJoined = 'unknown (local CIM read failed)' }
    return $result
}

function Get-MdmEnrollmentInventory {
    [CmdletBinding()]
    param([switch] $IncludeIncidentIdentifiers)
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
        $enrollmentShown = if ($IncludeIncidentIdentifiers) { $guid } else { Get-RedactedIdentifierValue -Value $guid -Kind 'Id' }
        $items += @{
            Category    = 'MdmEnrollment'
            Locator     = Get-WS2DisplayLocator -Locator $child.PSPath -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers
            EnrollmentId = $enrollmentShown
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
                Locator     = Get-WS2DisplayLocator -Locator $statusPath -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers
                EnrollmentId = $enrollmentShown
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
    param([switch] $IncludeIncidentIdentifiers)
    $items = @()
    $root = 'HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts'
    if (-not (Test-Path -LiteralPath $root)) { return $items }
    foreach ($child in Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue) {
        $guid = $child.PSChildName
        $items += @{
            Category    = 'OmadmAccount'
            Locator     = Get-WS2DisplayLocator -Locator $child.PSPath -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers
            EnrollmentId = if ($IncludeIncidentIdentifiers) { $guid } else { Get-RedactedIdentifierValue -Value $guid -Kind 'Id' }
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
    param([switch] $IncludeIncidentIdentifiers)
    $items = @()
    $taskRoot = '\Microsoft\Windows\EnterpriseMgmt\'
    $tasks = @()
    try {
        # Microsoft documents -TaskPath wildcard matching; enumerate GUID child paths
        # as well as direct tasks. De-duplicate because a provider may return both.
        $tasks = @(Get-ScheduledTask -TaskPath @($taskRoot, ($taskRoot + '*')) -ErrorAction Stop)
    }
    catch {
        return @(@{ Category = 'EnrollmentScheduledTaskInventoryError'; Locator = $taskRoot; EnrollmentId = $null; Type = 'ScheduledTask'; Observed = @{ Error = (Get-WS2DisplayLocator -Locator $_.Exception.Message -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers) }; Attribution = 'unknown'; ProposedAction = 'retain-unless-explicitly-linked-by-operator' })
    }
    $seen = @{}
    foreach ($task in $tasks) {
        $taskPath = [string]$task.TaskPath
        if (-not $taskPath.StartsWith($taskRoot, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        $locator = $taskPath + $task.TaskName
        if ($seen.ContainsKey($locator)) { continue }
        $seen[$locator] = $true
        $guid = $null
        if ($taskPath -match '\\EnterpriseMgmt\\([0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12})\\') { $guid = $Matches[1] }
        $items += @{
            Category = 'EnrollmentScheduledTask'; Locator = (Get-WS2DisplayLocator -Locator $locator -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers); EnrollmentId = if ($IncludeIncidentIdentifiers) { $guid } else { Get-RedactedIdentifierValue -Value $guid -Kind 'Id' }; Type = 'ScheduledTask'
            Observed = @{ TaskName = (Get-WS2DisplayLocator -Locator $task.TaskName -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers); State = $task.State }
            Attribution = if ($guid) { 'possibly-linked' } else { 'unknown' }
            ProposedAction = 'unregister-task-with-backup'
        }
    }
    return $items
}

function Get-EnrollmentCertificateInventory {
    [CmdletBinding()]
    param([switch] $IncludeIncidentIdentifiers)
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
            $certificateUpn = $null
            $certificateGuid = $null
            if ($IncludeIncidentIdentifiers -and $subject -match '(?i)(?:^|[,;]\s*)(?:CN|E|UPN|emailAddress|OID\.1\.2\.840\.113549\.1\.9\.1)=([^,;]+)') {
                $subjectIdentity = $Matches[1].Trim()
                if ($subjectIdentity -match '^[^@\s]+@[^@\s]+\.[^@\s]+$') { $certificateUpn = $subjectIdentity }
                elseif ($subjectIdentity -match '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { $certificateGuid = $subjectIdentity }
            }
            $items += @{
                Category     = 'Certificate'
                Locator      = Get-WS2DisplayLocator -Locator ($store + '\' + $cert.Thumbprint) -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers
                EnrollmentId = if ($IncludeIncidentIdentifiers) { $certificateGuid } else { Get-RedactedIdentifierValue -Value $certificateGuid -Kind 'Id' }
                Type         = 'Certificate'
                Observed     = @{
                    Thumbprint = if ($IncludeIncidentIdentifiers) { $cert.Thumbprint } else { Get-RedactedIdentifierValue -Value $cert.Thumbprint -Kind 'Certificate' }
                    UPN = if ($IncludeIncidentIdentifiers) { $certificateUpn } else { Get-RedactedIdentifierValue -Value $certificateUpn -Kind 'Upn' }
                    Issuer     = if ($IncludeIncidentIdentifiers) { $issuer } else { Get-RedactedIdentifierValue -Value $issuer -Kind 'Certificate' }
                    Subject    = if ($IncludeIncidentIdentifiers) { $subject } else { Get-RedactedIdentifierValue -Value $subject -Kind 'Certificate' }
                    IdentityCertificate = [bool]($issuer -like '*MS-Organization-Access*' -or $subject -like '*MS-Organization-Access*')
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
    param([switch] $IncludeIncidentIdentifiers)
    $items = @()
    $providers = 'HKLM:\SOFTWARE\Microsoft\PolicyManager\Providers'
    if (Test-Path -LiteralPath $providers) {
        foreach ($child in Get-ChildItem -LiteralPath $providers -ErrorAction SilentlyContinue) {
            $guid = $child.PSChildName
            $items += @{
                Category     = 'PushedPolicyProvider'
                Locator      = Get-WS2DisplayLocator -Locator $child.PSPath -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers
                EnrollmentId = if ($IncludeIncidentIdentifiers) { $guid } else { Get-RedactedIdentifierValue -Value $guid -Kind 'Id' }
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
    param([switch] $IncludeIncidentIdentifiers)
    $items = @()
    $dir = 'C:\Windows\Provisioning\Packages'
    if (Test-Path -LiteralPath $dir) {
        foreach ($pkg in Get-ChildItem -LiteralPath $dir -Filter '*.ppkg' -ErrorAction SilentlyContinue) {
            $items += @{
                Category     = 'ProvisioningPackage'
                Locator      = Get-WS2DisplayLocator -Locator $pkg.FullName -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers
                EnrollmentId = $null
                Type         = 'File'
                Observed     = @{ Name = (Get-WS2DisplayLocator -Locator $pkg.Name -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers); Size = $pkg.Length; Hash = (Get-Sha256FileHex -Path $pkg.FullName) }
                Attribution  = 'unknown'
                ProposedAction = 'retain-unless-explicitly-linked-by-operator'
            }
        }
    }
    return $items
}

function Get-EnrollmentEventLogInventory {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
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
                if (-not $PSCmdlet.ShouldProcess($exportedPath, 'Export a local event channel into operator-controlled evidence')) { continue }
                $wevtutilPath = if ($env:SystemRoot) { Join-Path $env:SystemRoot 'System32\wevtutil.exe' } else { throw 'WS2 event export requires Windows SystemRoot.' }
                $wevtutil = Start-Process -FilePath $wevtutilPath -ArgumentList $arguments -NoNewWindow -PassThru -Wait
                if ($wevtutil.ExitCode -ne 0) {
                    throw "wevtutil epl returned exit code $($wevtutil.ExitCode) for channel '$channel'."
                }
                if (-not (Test-Path -LiteralPath $exportedPath -PathType Leaf)) {
                    throw "wevtutil reported success but '$exportedPath' was not created."
                }
                $hash = Get-Sha256FileHex -Path $exportedPath
                Write-JsonEventLogLine -LogPath $LogPath -Confirm:$false -Event @{ event = 'eventlog-export'; channel = $channel; path = $exportedPath; hash = $hash }
            }
            catch {
                # Evidence-export failure must be visible, not swallowed.
                $exportedPath = $null
                Write-JsonEventLogLine -LogPath $LogPath -Confirm:$false -Event @{ event = 'eventlog-export-failed'; channel = $channel; error = $_.Exception.Message }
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
        [string] $OutputDirectory, [string] $LogPath, [switch] $SkipCertificateInventory,
        [switch] $SkipEventLogExport, [switch] $ExportEventLogs, [switch] $IncludeIncidentIdentifiers
    )
    Write-Host 'WS2 Inventory (read-only discovery). No system state will be changed.'
    $inventory = @{
        RunId      = $script:RunId
        Phase      = 'Inventory'
        GeneratedUtc = [datetime]::UtcNow.ToString('o')
        Host       = if ($IncludeIncidentIdentifiers) { [System.Environment]::MachineName } else { Get-RedactedIdentifierValue -Value ([System.Environment]::MachineName) -Kind 'Device' }
        IdentifiersRedacted = (-not $IncludeIncidentIdentifiers)
        Artifacts  = @()
    }
    $inventory.Artifacts += Get-EntraJoinState
    $inventory.Artifacts += Get-MdmEnrollmentInventory -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers
    $inventory.Artifacts += Get-OmadmAccountInventory -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers
    $inventory.Artifacts += Get-EnrollmentScheduledTaskInventory -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers
    if (-not $SkipCertificateInventory) {
        $inventory.Artifacts += Get-EnrollmentCertificateInventory -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers
    }
    $inventory.Artifacts += Get-ManagementAgentInventory
    $inventory.Artifacts += Get-PushedPolicyInventory -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers
    $inventory.Artifacts += Get-PerUserArtifactInventory
    $inventory.Artifacts += Get-ProvisioningPackageInventory -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers
    $inventory.Artifacts += Get-EnrollmentEventLogInventory -OutputDirectory $OutputDirectory -Export ([bool]($ExportEventLogs -and -not $SkipEventLogExport -and -not [string]::IsNullOrWhiteSpace($OutputDirectory))) -LogPath $LogPath -Confirm:$false
    return $inventory
}

# ---------------------------------------------------------------------------
# PLAN (read-only)
# ---------------------------------------------------------------------------
function Get-WS2SelectionToken {
    [CmdletBinding()]
    param([object] $Value)
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return $null }
    $raw = ([string]$Value).Trim().ToLowerInvariant()
    if ($raw -match '^<redacted (id|upn)>#[a-f0-9]{12}$') { return $raw }
    if ($raw -match '@') { return (Get-RedactedIdentifierValue -Value $raw -Kind 'Upn') }
    return (Get-RedactedIdentifierValue -Value $raw -Kind 'Id')
}

function Test-WS2SelectionMatch {
    [CmdletBinding()]
    param([object] $Value, [hashtable] $SelectionSet)
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return $false }
    $raw = [string]$Value
    if ($SelectionSet.ContainsKey($raw)) { return $true }
    $token = Get-WS2SelectionToken -Value $raw
    foreach ($entry in $SelectionSet.Keys) {
        if ($token -eq (Get-WS2SelectionToken -Value $entry)) { return $true }
    }
    return $false
}

function Get-WS2DisplayLocator {
    [CmdletBinding()]
    param([string] $Locator, [switch] $IncludeIncidentIdentifiers)
    if ($IncludeIncidentIdentifiers -or [string]::IsNullOrWhiteSpace($Locator)) { return $Locator }
    $display = $Locator
    foreach ($match in [regex]::Matches($Locator, '[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}')) {
        $display = $display.Replace($match.Value, (Get-RedactedIdentifierValue -Value $match.Value -Kind 'Id'))
    }
    foreach ($match in [regex]::Matches($display, '[A-Za-z0-9_.+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}')) {
        $display = $display.Replace($match.Value, (Get-RedactedIdentifierValue -Value $match.Value -Kind 'Upn'))
    }
    if ($display -match '^Cert:\\(?:LocalMachine\\(?:My|CA|Root)|CurrentUser\\My)\\([0-9a-fA-F]{40})$') {
        $display = $display.Replace($Matches[1], (Get-RedactedIdentifierValue -Value $Matches[1] -Kind 'Certificate'))
    }
    return $display
}

function Invoke-Plan {
    [CmdletBinding()]
    param(
        [object] $Inventory,
        [string[]] $Selection,
        [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-f]{64}$')][string] $InventorySha256,
        [switch] $IncludeIncidentIdentifiers
    )
    $plan = @{
        RunId        = $script:RunId
        Phase        = 'Plan'
        GeneratedUtc = [datetime]::UtcNow.ToString('o')
        Selection    = if ($IncludeIncidentIdentifiers -and @($Selection).Count -gt 0) { @($Selection) } elseif ($IncludeIncidentIdentifiers) { @() } elseif (@($Selection).Count -gt 0) { @($Selection | ForEach-Object { Get-WS2SelectionToken -Value $_ }) } else { @() }
        IdentifiersRedacted = (-not $IncludeIncidentIdentifiers)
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
            if ($artifact.Attribution -ne 'unknown' -and (Test-WS2SelectionMatch -Value $artifact.EnrollmentId -SelectionSet $selectedSet)) { $linked = $true }
            if ($artifact.Attribution -ne 'unknown' -and $artifact.Observed -and (($artifact.Observed -is [hashtable] -and $artifact.Observed.ContainsKey('UPN')) -or ($artifact.Observed -isnot [hashtable] -and $artifact.Observed.PSObject.Properties.Name -contains 'UPN')) -and (Test-WS2SelectionMatch -Value $artifact.Observed.UPN -SelectionSet $selectedSet)) { $linked = $true }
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
                Locator = (Get-WS2DisplayLocator -Locator $artifact.Locator -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers)
                Category = $artifact.Category
                Decision = 'retain'
                Reason = 'not linked to selected enrollment (or no selection and attribution not linked)'
            }
            continue
        }
        if ($artifact.Category -eq 'EnrollmentScheduledTask' -or $artifact.Category -eq 'ManagementAgent') {
            $plan.Actions += @{
                Locator = (Get-WS2DisplayLocator -Locator $artifact.Locator -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers)
                Category = $artifact.Category
                Decision = 'retain'
                Reason = 'Apply is blocked until this artifact type has a validated, durable rollback path.'
            }
            continue
        }
        if ($artifact.ProposedAction -like 'retain*' -or $artifact.ProposedAction -like 'preserve*') {
            $plan.Actions += @{
                Locator = (Get-WS2DisplayLocator -Locator $artifact.Locator -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers)
                Category = $artifact.Category
                Decision = 'retain'
                Reason = 'flagged retain/preserve (e.g. MS-Organization-Access identity cert)'
            }
            continue
        }
        $plan.Actions += @{
            Locator = (Get-WS2DisplayLocator -Locator $artifact.Locator -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers)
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
                $allowed = ($actionName -eq 'remove-key-with-backup' -and $native -match '^HKLM\\SOFTWARE\\Microsoft\\Enrollments\\(?:[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}|<redacted id>#[a-f0-9]{12})$')
            }
            'MdmEnrollmentStatus' {
                $native = Get-RegistryProviderSubPath -Path $locator
                $allowed = ($actionName -eq 'remove-key-with-backup' -and $native -match '^HKLM\\SOFTWARE\\Microsoft\\Enrollments\\Status\\(?:[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}|<redacted id>#[a-f0-9]{12})$')
            }
            'OmadmAccount' {
                $native = Get-RegistryProviderSubPath -Path $locator
                $allowed = ($actionName -eq 'remove-key-with-backup' -and $native -match '^HKLM\\SOFTWARE\\Microsoft\\Provisioning\\OMADM\\Accounts\\(?:[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}|<redacted id>#[a-f0-9]{12})$')
            }
            'ManagementAgentRegistry' {
                $native = Get-RegistryProviderSubPath -Path $locator
                $allowed = ($actionName -eq 'remove-key-with-backup' -and $native -eq 'HKLM\SOFTWARE\Microsoft\IntuneManagementExtension')
            }
            'PushedPolicyProvider' {
                $native = Get-RegistryProviderSubPath -Path $locator
                $allowed = ($actionName -eq 'remove-key-with-backup-if-linked' -and $native -match '^HKLM\\SOFTWARE\\Microsoft\\PolicyManager\\Providers\\(?:[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}|<redacted id>#[a-f0-9]{12})$')
            }
            'EnrollmentScheduledTask' {
                throw 'Apply refused: scheduled-task rollback has not been validated; no task will be unregistered.'
            }
            'Certificate' {
                $allowed = ($actionName -eq 'remove-cert-with-backup-if-linked' -and $locator -match '^Cert:\\(?:LocalMachine\\(?:My|CA|Root)|CurrentUser\\My)\\(?:[0-9a-fA-F]{40}|<redacted certificate>#[a-f0-9]{12})$')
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


function Resolve-WS2ActionLocator {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $Category, [Parameter(Mandatory = $true)][string] $Locator)
    if ($Locator -match '<redacted (id|certificate)>#[a-f0-9]{12}') { $token = $Matches[0] } else { return $Locator }
    switch ($Category) {
        'MdmEnrollment' { $root = 'HKLM:\SOFTWARE\Microsoft\Enrollments' }
        'MdmEnrollmentStatus' { $root = 'HKLM:\SOFTWARE\Microsoft\Enrollments\Status' }
        'OmadmAccount' { $root = 'HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts' }
        'PushedPolicyProvider' { $root = 'HKLM:\SOFTWARE\Microsoft\PolicyManager\Providers' }
        'Certificate' {
            $storePart = $Locator.Substring(6, $Locator.LastIndexOf([char]92) - 6)
            if ($storePart -notin @('LocalMachine\My','LocalMachine\CA','LocalMachine\Root','CurrentUser\My')) { throw 'Apply refused: invalid redacted certificate locator.' }
            $root = 'Cert:\' + $storePart
        }
        default { throw 'Apply refused: redacted locator is not supported for this category.' }
    }
    $native = $null
    $resolvedItems = @()
    if ($Category -eq 'Certificate') {
        if (Test-Path -LiteralPath $root) {
            $resolvedItems = @(Get-ChildItem -LiteralPath $root -ErrorAction Stop | Where-Object { (Get-RedactedIdentifierValue -Value $_.Thumbprint -Kind 'Certificate') -eq $token })
        }
        if ($resolvedItems.Count -ne 1) { throw 'Apply refused: certificate token does not resolve to exactly one local certificate.' }
        $native = $root + '\' + $resolvedItems[0].Thumbprint
    }
    else {
        if (Test-Path -LiteralPath $root) {
            $resolvedItems = @(Get-ChildItem -LiteralPath $root -ErrorAction Stop | Where-Object { (Get-RedactedIdentifierValue -Value $_.PSChildName -Kind 'Id') -eq $token })
        }
        if ($resolvedItems.Count -ne 1) { throw 'Apply refused: registry token does not resolve to exactly one local enrollment key.' }
        $native = $root + '\' + $resolvedItems[0].PSChildName
    }
    return $native
}


function Get-WS2ValidatedApplyPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $PlanPath,
        [Parameter(Mandatory = $true)][string] $ExpectedPlanSha256,
        [Parameter(Mandatory = $true)][string] $InventoryPath,
        [string[]] $Selection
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
        throw "Plan hash mismatch (expected $ExpectedPlanSha256, got $actualPlanHash). Refusing Apply. (13)"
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
    if (@($Selection).Count -gt 0) {
        $selectedNormalized = @($Selection | ForEach-Object { Get-WS2SelectionToken -Value $_ } | Sort-Object)
        $plannedNormalized = @($selection | ForEach-Object { Get-WS2SelectionToken -Value $_ } | Sort-Object)
        if (($selectedNormalized -join '|') -cne ($plannedNormalized -join '|')) { throw 'Apply selection does not match the selection bound in the plan; refusing Apply.' }
    }
    $includeRaw = $false
    if ($plan.PSObject.Properties.Name -contains 'IdentifiersRedacted') { $includeRaw = -not [bool]$plan.IdentifiersRedacted }
    $expectedPlan = Invoke-Plan -Inventory $inventory -Selection $selection -InventorySha256 $actualInventoryHash -IncludeIncidentIdentifiers:$includeRaw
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
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([string] $KeyPath, [string] $BackupDir)

    if (-not $PSCmdlet.ShouldProcess($KeyPath, 'Export a verified registry backup')) { return }
    # Convert the PowerShell provider locator used by inventory into the bare HKLM\...
    # form reg.exe requires. Refuse rather than pass an unusable path.
    $nativePath = Get-RegistryProviderSubPath -Path $KeyPath
    if ($null -eq $nativePath) {
        throw "Backup refused: '$KeyPath' is not a convertible HKLM registry path, so no reg.exe export is possible."
    }
    $safe = (Get-Sha256StringHex -Text $nativePath.ToLowerInvariant()).Substring(0, 16)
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
        if (-not $script:RegExe) { throw 'WS2 registry backup requires Windows SystemRoot.' }
        $proc = Start-Process -FilePath $script:RegExe -ArgumentList $arguments -NoNewWindow -PassThru -Wait -ErrorAction Stop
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
        [string] $LogPath, [switch] $IncludeIncidentIdentifiers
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
        $displayTarget = Get-WS2DisplayLocator -Locator $action.Locator -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers
        $shouldMsg = "Remove enrollment artifact: $displayTarget ($($action.Action))"
        if (-not $PSCmdlet.ShouldProcess($displayTarget, $shouldMsg)) {
            $results += @{ Locator = $displayTarget; Outcome = 'whatif' }
            continue
        }
        $target = $action.Locator
        try {
            $target = Resolve-WS2ActionLocator -Category $action.Category -Locator $target
            switch ($action.Action) {
                'remove-key-with-backup' {
                    # Backup-RegistryKey throws on any failure; the catch below records
                    # 'failed'. Removal never runs without a verified, hashed backup.
                    $backup = Backup-RegistryKey -KeyPath $target -BackupDir $backupDir -Confirm:$false
                    Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop
                    $results += @{ Locator = $displayTarget; Outcome = 'removed'; Backup = $backup.Path; BackupSha256 = $backup.Sha256; NativePath = (Get-WS2DisplayLocator -Locator $backup.Source -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers) }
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
                    $results += @{ Locator = $displayTarget; Outcome = 'removed'; Backup = $xmlPath; BackupSha256 = $xmlSha }
                }
                'remove-cert-with-backup-if-linked' {
                    $cert = Get-ChildItem -LiteralPath $target -ErrorAction Stop
                    $pubPath = Join-Path $backupDir ("cert-$((Get-RedactedIdentifierValue -Value $cert.Thumbprint -Kind Certificate).Split([char]35)[1]).cer")
                    if (Test-Path -LiteralPath $pubPath) { throw "Backup refused: certificate export destination already exists: '$pubPath'." }
                    Export-Certificate -Cert $cert -FilePath $pubPath -ErrorAction Stop | Out-Null
                    if (-not (Test-Path -LiteralPath $pubPath -PathType Leaf)) { throw 'Backup failed: certificate export was not written.' }
                    $cerSha = Get-Sha256FileHex -Path $pubPath
                    Remove-Item -LiteralPath $target -ErrorAction Stop
                    # Honest rollback statement: only the PUBLIC certificate was captured, so
                    # the associated private key cannot be restored locally.
                    $results += @{
                        Locator = $displayTarget; Outcome = 'removed'; Backup = $pubPath; BackupSha256 = $cerSha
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
                            Locator = $displayTarget; Outcome = 'stopped-disabled'
                            PriorStartType = $priorStartType; PriorStatus = $priorStatus
                            Backup = $null; Rollback = "Set-Service -Name $name -StartupType $priorStartType"
                        }
                    }
                    else {
                        $backup = Backup-RegistryKey -KeyPath $target -BackupDir $backupDir -Confirm:$false
                        Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop
                        $results += @{ Locator = $displayTarget; Outcome = 'removed'; Backup = $backup.Path; BackupSha256 = $backup.Sha256; NativePath = (Get-WS2DisplayLocator -Locator $backup.Source -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers) }
                    }
                }
                'remove-key-with-backup-if-linked' {
                    $backup = Backup-RegistryKey -KeyPath $target -BackupDir $backupDir -Confirm:$false
                    Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop
                    $results += @{ Locator = $displayTarget; Outcome = 'removed'; Backup = $backup.Path; BackupSha256 = $backup.Sha256; NativePath = (Get-WS2DisplayLocator -Locator $backup.Source -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers) }
                }
                default {
                    $results += @{ Locator = $displayTarget; Outcome = 'unsupported-action'; Action = $action.Action }
                }
            }
            $completedAction = $results[$results.Count - 1]
            $completedOutcome = [string]$completedAction.Outcome
            if (-not $WhatIfPreference) { Write-JsonEventLogLine -LogPath $LogPath -Confirm:$false -Event @{ event = 'apply-action'; locator = $displayTarget; outcome = $completedOutcome; action = $action.Action } }
        }
        catch {
            $results += @{ Locator = $displayTarget; Outcome = 'failed'; Error = (Get-WS2DisplayLocator -Locator $_.Exception.Message -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers) }
            if (-not $WhatIfPreference) { Write-JsonEventLogLine -LogPath $LogPath -Confirm:$false -Event @{ event = 'apply-action'; locator = $displayTarget; outcome = 'failed'; error = (Get-WS2DisplayLocator -Locator $_.Exception.Message -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers) } }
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
        if ($a.Category -ne 'EntraJoinState') { $remainingLocators[(Get-WS2DisplayLocator -Locator $a.Locator)] = $true }
    }
    foreach ($action in $Plan.Actions) {
        switch ($action.Decision) {
            'remove' {
                if ($remainingLocators.ContainsKey((Get-WS2DisplayLocator -Locator $action.Locator))) { $unresolved++; $failed++ }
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
function Get-WS2RegistryBackupTarget {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $Path)
    $content = [System.IO.File]::ReadAllText($Path)
    $headers = [regex]::Matches($content, '(?im)^[ \t]*\[(-{0,1}[^\r\n\]]*)\][ \t]*\r?$')
    if ($headers.Count -eq 0) { throw 'Rollback refused: registry backup has no HKLM target header.' }
    $native = $null
    foreach ($header in $headers) {
        $target = $header.Groups[1].Value.Trim()
        $entry = Get-RegistryProviderSubPath -Path $target
        if ($target.StartsWith('-', [System.StringComparison]::Ordinal) -or -not $entry) { throw 'Rollback refused: registry backup contains an unsupported or deletion target.' }
        if (-not $native) { $native = $entry; continue }
        if ($entry -ne $native -and -not $entry.StartsWith($native + '\', [System.StringComparison]::OrdinalIgnoreCase)) { throw 'Rollback refused: registry backup contains an unrelated target.' }
    }
    return $native
}

function Invoke-Rollback {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [string] $OutputDirectory,
        [string] $LogPath
    )
    if ($WhatIfPreference) { Write-Host 'WS2 preview Rollback: no backup evidence was read or written.'; return @{ Restored = 0; Failed = 0; Unrestorable = @() } }
    $backupDir = Join-Path $OutputDirectory 'backups'
    $applyResultsPath = Join-Path $OutputDirectory 'apply-results.json'
    $policyManifestPath = Join-Path $OutputDirectory 'policy-reduction.json'
    $hasPolicyManifest = Test-Path -LiteralPath $policyManifestPath -PathType Leaf
    $restored = 0; $failed = 0; $unrestorable = @()
    if (-not (Test-Path -LiteralPath $backupDir -PathType Container)) {
        throw 'Rollback refused: no backup directory or recorded evidence exists; nothing will be imported by directory scan.'
    }
    if (-not (Test-Path -LiteralPath $applyResultsPath -PathType Leaf) -and -not $hasPolicyManifest) {
        throw 'Rollback refused: apply-results.json is missing and no policy-reduction.json exists; backup files will not be imported by directory scan.'
    }
    $applyResults = @{ Results = @() }
    if (Test-Path -LiteralPath $applyResultsPath -PathType Leaf) {
        $applyResults = [System.IO.File]::ReadAllText($applyResultsPath) | ConvertFrom-Json -ErrorAction Stop
        if ($applyResults.PSObject.Properties.Name -notcontains 'Results' -or $null -eq $applyResults.Results) { throw 'Rollback refused: apply-results.json has no Results collection.' }
    }
    $backupRoot = [System.IO.Path]::GetFullPath($backupDir).TrimEnd([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar) + [System.IO.Path]::DirectorySeparatorChar

    foreach ($result in @($applyResults.Results)) {
        if ($result.PSObject.Properties.Name -notcontains 'Outcome') { throw 'Rollback refused: recorded action has no Outcome.' }
        if ($result.Outcome -eq 'stopped-disabled') {
            $unrestorable += @{ Artifact = $result.Locator; Reason = 'service state rollback is not implemented; service was not changed by current guarded Apply' }
            continue
        }
        if ($result.Outcome -ne 'removed') { continue }
        if ($result.PSObject.Properties.Name -notcontains 'Locator' -or [string]::IsNullOrWhiteSpace([string]$result.Locator)) { $failed++; continue }
        if ($result.PSObject.Properties.Name -notcontains 'Backup' -or $result.PSObject.Properties.Name -notcontains 'BackupSha256' -or [string]::IsNullOrWhiteSpace([string]$result.Backup) -or [string]::IsNullOrWhiteSpace([string]$result.BackupSha256)) {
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
                $recordedTarget = $null
                if ($result.PSObject.Properties.Name -contains 'NativePath') { $recordedTarget = Get-RegistryProviderSubPath -Path ([string]$result.NativePath) }
                if (-not $recordedTarget) { throw 'Rollback refused: registry backup has no recorded native target.' }
                $backupTarget = Get-WS2RegistryBackupTarget -Path $backupPath
                if ((Get-WS2DisplayLocator -Locator $backupTarget) -ne (Get-WS2DisplayLocator -Locator $recordedTarget)) { throw 'Rollback refused: registry backup target does not match recorded native target.' }
                if ($result.PSObject.Properties.Name -contains 'Locator') {
                    $locatorTarget = Get-RegistryProviderSubPath -Path ([string]$result.Locator)
                    if ((Get-WS2DisplayLocator -Locator $backupTarget) -ne (Get-WS2DisplayLocator -Locator $locatorTarget)) { throw 'Rollback refused: registry backup target does not match the action locator.' }
                }
                if (-not $PSCmdlet.ShouldProcess($backupPath, 'Re-import verified registry backup')) { continue }
                $arguments = @('import', ('"' + $backupPath + '"'))
                Assert-NativeArgumentFragment -ArgumentList $arguments
                $proc = $null
                try {
                    if (-not $script:RegExe) { throw 'WS2 registry rollback requires Windows SystemRoot.' }
                    $proc = Start-Process -FilePath $script:RegExe -ArgumentList $arguments -NoNewWindow -PassThru -Wait -ErrorAction Stop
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
            if (-not $WhatIfPreference) { Write-JsonEventLogLine -LogPath $LogPath -Confirm:$false -Event @{ event = 'rollback-action'; locator = (Get-WS2DisplayLocator -Locator ([string]$result.Locator)); outcome = 'failed'; error = (Get-WS2DisplayLocator -Locator $_.Exception.Message) } }
        }
    }
    if ($hasPolicyManifest) {
        $policyManifest = [System.IO.File]::ReadAllText($policyManifestPath) | ConvertFrom-Json -ErrorAction Stop
        if ($policyManifest.Phase -ne 'ReEnrollmentReduction' -or $null -eq $policyManifest.Results) { throw 'Rollback refused: invalid policy-reduction manifest.' }
        foreach ($entry in @($policyManifest.Results)) {
            $entryName = if ($entry.PSObject.Properties.Name -contains 'Name') { [string]$entry.Name } else { '<missing name>' }
            try {
                $snapshotPath = [System.IO.Path]::GetFullPath([string]$entry.SnapshotPath)
                if (-not $snapshotPath.StartsWith($backupRoot, [System.StringComparison]::OrdinalIgnoreCase)) { throw 'Recorded policy snapshot path is outside this run backup directory.' }
                if ([string]::IsNullOrWhiteSpace([string]$entry.SnapshotSha256)) { throw 'Recorded policy snapshot hash is missing.' }
                $loaded = ConvertFrom-SnapshotDocument -SnapshotPath $snapshotPath -ExpectedSha256 ([string]$entry.SnapshotSha256)
                if ($loaded.Document.path -ne $entry.Path -or $loaded.Document.name -ne $entry.Name) { throw 'Recorded policy snapshot target does not match its manifest.' }
                $restoredPolicy = Restore-RegistryPolicyValueSnapshot -SnapshotPath $snapshotPath -ExpectedSha256 ([string]$entry.SnapshotSha256) -Confirm:$false
                if ($restoredPolicy.Outcome -notin @('Restored', 'AlreadyRestored')) { throw 'Policy rollback did not complete.' }
                $restored++
            }
            catch { $failed++; if (-not $WhatIfPreference) { Write-JsonEventLogLine -LogPath $LogPath -Confirm:$false -Event @{ event = 'rollback-policy-action'; name = $entryName; outcome = 'failed'; error = (Get-WS2DisplayLocator -Locator $_.Exception.Message) } } }
        }
    }
    $reportPath = Join-Path $OutputDirectory 'rollback.json'
    if (Test-Path -LiteralPath $reportPath) { $reportPath = Join-Path $OutputDirectory ("rollback-$($script:RunId).json") }

    $report = @{ RunId = $script:RunId; Restored = $restored; Failed = $failed; Unrestorable = @($unrestorable) }
    if (-not $WhatIfPreference) {
        if ($PSCmdlet.ShouldProcess($reportPath, 'Write rollback report')) {
            $reportBytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes(($report | ConvertTo-Json -Depth 10))
            $reportStream = [System.IO.File]::Open($reportPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            try { $reportStream.Write($reportBytes, 0, $reportBytes.Length); $reportStream.Flush($true) } finally { $reportStream.Dispose() }
            Write-Host "Rollback report written: $reportPath"
        }
        Write-JsonEventLogLine -LogPath $LogPath -Confirm:$false -Event @{ event = 'rollback'; restored = $restored; failed = $failed; unrestorable = $unrestorable.Count }
    }
    if ($unrestorable.Count -gt 0) {
        Write-Host "Rollback: $($unrestorable.Count) artifact(s) require manual restore or remain unrestorable; see rollback.json."
    }
    return @{ Restored = $restored; Failed = $failed; Unrestorable = $unrestorable }
}

# ---------------------------------------------------------------------------

function Get-WS2LivePolicyRows {
    [CmdletBinding()]
    param()
    # Only these exact supported Policies values are eligible. No direct-path key,
    # tenant operation, firmware operation or blanket network block is implemented.
    return @(
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM'; Name = 'AutoEnrollMDM'; Data = 0; Claim = 'C-0014' },
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM'; Name = 'DisableRegistration'; Data = 1; Claim = 'C-0015' },
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WorkplaceJoin'; Name = 'BlockAADWorkplaceJoin'; Data = 1; Claim = 'C-0017' }
    )
}

function Get-WS2LiveReEnrollmentReductionDisposition {
    [CmdletBinding()]
    param([switch] $Authorized)
    return [pscustomobject]@{
        phase = 'ReEnrollmentReduction'
        status = if ($Authorized) { 'Planned' } else { 'Blocked' }
        reason = if ($Authorized) { 'Three sourced Policies values are eligible; snapshots and ShouldProcess are required before any live write.' } else { 'Explicit -AuthorizeLivePolicyWrite is required; no live policy value will be written.' }
    }
}

function Invoke-WS2LivePolicyReduction {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)][string] $OutputDirectory,
        [switch] $Authorized
    )
    if (-not $Authorized) { throw 'WS2 phase refused before output or system changes: ReEnrollmentReduction requires -AuthorizeLivePolicyWrite.' }
    $rows = @(Get-WS2LivePolicyRows)
    if ($WhatIfPreference) {
        foreach ($row in $rows) { Write-Host ("WS2 preview: would set {0}\{1}={2} (snapshot and readback required)." -f $row.Path, $row.Name, $row.Data) }
        return @($rows | ForEach-Object { @{ Path = $_.Path; Name = $_.Name; Data = $_.Data; Outcome = 'Planned' } })
    }
    if (-not $PSCmdlet.ShouldProcess('three allow-listed live Policies values', 'Apply sourced re-enrollment reduction values')) { return @() }
    $manifest = Join-Path $OutputDirectory 'policy-reduction.json'
    $completion = Join-Path $OutputDirectory 'policy-reduction-completed.json'
    if (Test-Path -LiteralPath $manifest) { throw 'Policy reduction manifest already exists; preserve it and use a fresh output directory.' }
    if (Test-Path -LiteralPath $completion) { throw 'Policy reduction completion report already exists; preserve it.' }
    $backupDir = Join-Path $OutputDirectory 'backups'
    if (-not (Test-Path -LiteralPath $backupDir -PathType Container)) { New-Item -ItemType Directory -Path $backupDir -ErrorAction Stop | Out-Null }
    $results = @()
    foreach ($row in $rows) {
        $snapshot = Join-Path $backupDir ("policy-$($row.Name).json")
        $saved = Save-RegistryPolicyValueSnapshot -Path $row.Path -Name $row.Name -SnapshotPath $snapshot -Confirm:$false
        if ($saved.Outcome -ne 'Saved') { throw "Policy snapshot did not complete for '$($row.Name)'." }
        $results += @{ Path = $row.Path; Name = $row.Name; Data = $row.Data; Claim = $row.Claim; SnapshotPath = $saved.SnapshotPath; SnapshotSha256 = $saved.Sha256; Outcome = 'snapshot-only' }
    }
    # Persist all snapshot records before the first registry mutation; an interrupted
    # run can still restore snapshots from the recorded manifest.
    Export-EvidenceManifest -ManifestPath $manifest -Confirm:$false -Manifest @{ Phase = 'ReEnrollmentReduction'; Results = $results }
    foreach ($row in $rows) {
        Set-RegistryPolicyValueState -Path $row.Path -Name $row.Name -Kind 'DWord' -Data $row.Data -Confirm:$false
        $after = Read-RegistryPolicyValueState -Path $row.Path -Name $row.Name
        if (-not $after.value_existed -or $after.kind -ne 'DWord' -or [long]$after.data -ne [long]$row.Data) { throw "Live policy readback mismatch for '$($row.Name)'; rollback from recorded snapshots is required." }
        foreach ($result in $results) { if ($result.Name -eq $row.Name) { $result.Outcome = 'Applied' } }
    }
    # Never overwrite the snapshot manifest; a separate completion report is written once.
    Export-EvidenceManifest -ManifestPath $completion -Confirm:$false -Manifest @{ Phase = 'ReEnrollmentReduction'; Results = $results }
    return $results
}

function Invoke-WS2LiveRemediation {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)][System.Collections.IDictionary] $BoundParameters,
        [string] $Phase = 'Inventory', [string] $OutputDirectory, [string] $PlanPath, [string] $PlanHash,
        [switch] $BreakGlassLocalAdminAvailable, [switch] $BitLockerRecoveryKeyAvailable, [switch] $RiskGateOverride,
        [string] $RiskGateOverrideReason, [string[]] $Selection, [string] $InventoryPath, [string] $LogPath,
        [switch] $SkipCertificateInventory, [switch] $SkipEventLogExport, [switch] $ExportEventLogs, [switch] $IncludeIncidentIdentifiers,
        [switch] $AuthorizeLiveApply, [switch] $AuthorizeLivePolicyWrite, [switch] $AuthorizeLiveRollback
    )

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
if ($BoundParameters.ContainsKey('Force')) {
    throw "-Force is no longer supported: backups are never overwritten. Apply is authorized by -PlanPath plus -PlanHash. (ParamError $($ExitCode.ParamError))"
}

# Guard: refuse mounted-image / image-file paths.
Assert-NotMountedImagePath -Path $OutputDirectory
Assert-NotMountedImagePath -Path $PlanPath
Assert-NotMountedImagePath -Path $InventoryPath
Assert-NotMountedImagePath -Path $LogPath

# Parameter-domain guards. These run before any output/log/manifest creation so a
# misuse costs nothing and returns the documented ParamError class.
if ($RiskGateOverrideReason -and -not $RiskGateOverride) {
    throw "WS2 refuses -RiskGateOverrideReason without -RiskGateOverride. (ParamError $($ExitCode.ParamError))"
}
if (-not $SkipCertificateInventory) {
    # Scope statement: removing an MDM/WorkplaceJoin enrollment reliably requires the
    # certificate inventory to be present, because enrollment certificates are part of the
    # linkage evidence. Allow the skip, but never let it pass silently.
    Write-Host 'WS2 note: certificate inventory is enabled (default). Pass -SkipCertificateInventory only when the operator has separately captured certificate state.'
}

if ($Phase -eq 'Apply' -and -not $WhatIfPreference -and -not $AuthorizeLiveApply) {
    throw 'WS2 Apply refused before artifact changes: -AuthorizeLiveApply is required after reviewing the plan, inventory hash and risk gate. (PhaseGate)'
}
if ($Phase -eq 'ReEnrollmentReduction' -and -not $WhatIfPreference -and -not $AuthorizeLivePolicyWrite) {
    throw 'WS2 phase refused before output or system changes: ReEnrollmentReduction is Blocked. Explicit -AuthorizeLivePolicyWrite is required; no live policy value will be written. (PhaseGate)'
}
if ($Phase -eq 'Rollback' -and -not $WhatIfPreference -and -not $AuthorizeLiveRollback) {
    throw 'WS2 Rollback refused before output or system changes: -AuthorizeLiveRollback is required. (PhaseGate)'
}

$script:RiskGateSummary = $null
if ($Phase -eq 'Apply' -or $Phase -eq 'ReEnrollmentReduction' -or $Phase -eq 'Rollback') {
    $script:RiskGateSummary = Get-ApplyRiskGateSummary `
        -BreakGlassLocalAdminAvailable:$BreakGlassLocalAdminAvailable `
        -BitLockerRecoveryKeyAvailable:$BitLockerRecoveryKeyAvailable `
        -RiskGateOverride:$RiskGateOverride `
        -RiskGateOverrideReason $RiskGateOverrideReason `
        -Enforce:(-not $WhatIfPreference)
    Write-Host ("Apply risk gate: " + (ConvertTo-Json -InputObject $script:RiskGateSummary -Compress -Depth 5))
}

if ($Phase -eq 'ReEnrollmentReduction') {
    $liveReductionDisposition = Get-WS2LiveReEnrollmentReductionDisposition -Authorized:$AuthorizeLivePolicyWrite
    if ($WhatIfPreference) {
        Write-Host ("WS2 preview: phase={0}; status={1}; reason={2}" -f $liveReductionDisposition.phase, $liveReductionDisposition.status, $liveReductionDisposition.reason)
        if ($AuthorizeLivePolicyWrite) { $null = Invoke-WS2LivePolicyReduction -OutputDirectory $env:TEMP -Authorized }
        return
    }
    if (-not $AuthorizeLivePolicyWrite) { throw ("WS2 phase refused before output or system changes: {0} is {1}. {2}" -f $liveReductionDisposition.phase, $liveReductionDisposition.status, $liveReductionDisposition.reason) }
}

if ($Phase -eq 'Apply' -and $WhatIfPreference -and (-not $PlanPath -or -not $PlanHash -or -not $InventoryPath)) {
    Write-Host 'WS2 preview Apply: would require -PlanPath, -PlanHash, -InventoryPath and -AuthorizeLiveApply; no artifacts were read or written.'
    return
}

if ($Phase -eq 'Apply') {
    try {
        $script:ValidatedApplyPlan = Get-WS2ValidatedApplyPlan -PlanPath $PlanPath -ExpectedPlanSha256 $PlanHash -InventoryPath $InventoryPath -Selection $Selection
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
    if ($Phase -in @('Apply', 'ReEnrollmentReduction', 'Rollback')) {
        if (-not $PSCmdlet.ShouldProcess("WS2 phase $Phase", 'Create operator-selected evidence output and run the explicitly authorized phase')) { return }
    }
    if ([string]::IsNullOrWhiteSpace($OutputDirectory) -and $Phase -eq 'Inventory') {
        $resolvedOutput = $null
    }
    elseif ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
        $OutputDirectory = Join-Path $env:TEMP ("WS2-$($script:RunId)")
    }
    if (-not [string]::IsNullOrWhiteSpace($OutputDirectory)) {
        $rp = Resolve-Path -LiteralPath $OutputDirectory -ErrorAction SilentlyContinue
        if ($rp) { $resolvedOutput = $rp.ProviderPath }
        if (-not $resolvedOutput) {
            New-Item -ItemType Directory -Path $OutputDirectory -Force -ErrorAction Stop | Out-Null
            $resolvedOutput = (Resolve-Path -LiteralPath $OutputDirectory).ProviderPath
        }
        if ([string]::IsNullOrWhiteSpace($LogPath)) { $LogPath = Join-Path $resolvedOutput 'ws2-eventlog.jsonl' }
        $resolvedEventLog = $LogPath
        Write-JsonEventLogLine -LogPath $resolvedEventLog -Confirm:$false -Event @{ event = 'start'; phase = $Phase; runId = $script:RunId; riskGate = $script:RiskGateSummary }
    }
    elseif (-not [string]::IsNullOrWhiteSpace($LogPath)) { throw 'WS2 Inventory with -LogPath requires -OutputDirectory; no implicit evidence directory is created.' }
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
            if ($WhatIfPreference) { Write-Host 'WS2 preview Inventory: would enumerate Entra/MDM/OMADM/cert/task/agent/policy/per-user/ppkg/eventlog metadata locally; no endpoint was accessed.'; break }
            Assert-Preconditions
            $inv = Invoke-Inventory -OutputDirectory $resolvedOutput -LogPath $resolvedEventLog -SkipCertificateInventory:$SkipCertificateInventory -SkipEventLogExport:$SkipEventLogExport -ExportEventLogs:$ExportEventLogs -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers
            if (-not [string]::IsNullOrWhiteSpace($resolvedOutput)) {
                $invPath = Join-Path $resolvedOutput 'inventory.json'
                Export-EvidenceManifest -ManifestPath $invPath -Confirm:$false -Manifest $inv
                Write-Host "Inventory written: $invPath"
                $report = Join-Path $resolvedOutput 'inventory-report.txt'
                foreach ($a in $inv.Artifacts) {
                    Write-HumanTranscriptLine -Path $report -Confirm:$false -Message ("[{0}] {1} | {2} | attr={3} | action={4}" -f $a.Category, (Get-WS2DisplayLocator -Locator $a.Locator -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers), $a.Type, $a.Attribution, $a.ProposedAction)
                }
                Write-Host "Readable report written: $report"
            }
            else {
                Write-Host 'WS2 Inventory: read-only stdout only; no evidence directory or log was created.'
                foreach ($artifact in $inv.Artifacts) { Write-Host ("[{0}] {1} | attr={2}" -f $artifact.Category, (Get-WS2DisplayLocator -Locator $artifact.Locator -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers), $artifact.Attribution) }
            }
        }
        'Plan' {
            if (-not $InventoryPath -and $resolvedOutput) {
                $InventoryPath = Join-Path $resolvedOutput 'inventory.json'
            }
            if ([string]::IsNullOrWhiteSpace($InventoryPath)) {
                throw "Plan requires an inventory file (-InventoryPath). Run -Phase Inventory first. (PhaseGate $($ExitCode.PhaseGate))"
            }
            if (-not (Test-Path -LiteralPath $InventoryPath -PathType Leaf)) {
                throw "Plan requires an inventory file (-InventoryPath). Run -Phase Inventory first. (PhaseGate $($ExitCode.PhaseGate))"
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
            $plan = Invoke-Plan -Inventory $inv -Selection $Selection -InventorySha256 $inventoryDigest -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers
            if (-not $WhatIfPreference) {
                $planPath = Join-Path $resolvedOutput 'plan.json'
                Export-EvidenceManifest -ManifestPath $planPath -Confirm:$false -Manifest $plan
                $planHash = Get-Sha256FileHex -Path $planPath
                Write-Host "Plan written: $planPath (hash $planHash)"
            }
            else {
                $removeCount = (@($plan.Actions | Where-Object { $_.Decision -eq 'remove' })).Count
                Write-Host "WS2 preview Plan: would plan $removeCount removal action(s) from $(@($Selection).Count) selected identifier(s); identifiers are not printed."
            }
        }
        'Apply' {
            if (-not $PlanPath) { throw "Apply requires -PlanPath. (PhaseGate $($ExitCode.PhaseGate))" }
            if (-not $PlanHash) { throw "Apply requires -PlanHash (SHA-256 of the plan file). (PhaseGate $($ExitCode.PhaseGate))" }
            # Consumed from the pre-output validated plan snapshot; no second disk read.
            $plan = $script:ValidatedApplyPlan
            Assert-Preconditions
            $results = Invoke-Apply -Plan $plan -OutputDirectory $resolvedOutput -LogPath $resolvedEventLog -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers
            $resPath = Join-Path $resolvedOutput 'apply-results.json'
            if (-not $WhatIfPreference) {
                Export-EvidenceManifest -ManifestPath $resPath -Confirm:$false -Manifest @{ RunId = $script:RunId; RiskGate = $script:RiskGateSummary; Results = $results }
                Write-Host "Apply results written: $resPath"
            }
            # An Apply that produced any 'failed' outcome must not report success. The
            # per-action causes are already in apply-results.json and the event log.
            $applyFailures = @($results | Where-Object { $_.Outcome -eq 'failed' -or $_.Outcome -eq 'unsupported-action' }).Count
            if ($applyFailures -gt 0) {
                throw "Apply failed for $applyFailures action(s); see apply-results.json. Manual review required before retry. (ApplyFailed $($ExitCode.ApplyFailed))"
            }
        }
        'ReEnrollmentReduction' {
            Assert-Preconditions
            $policyResults = Invoke-WS2LivePolicyReduction -OutputDirectory $resolvedOutput -Authorized:$AuthorizeLivePolicyWrite
            Write-Host ("WS2 re-enrollment reduction: {0} sourced policy value(s) processed. Local value state only; no enrollment prevention guarantee." -f @($policyResults).Count)
        }
        'Verify' {
            if (-not $PlanPath) { throw "Verify requires -PlanPath. (PhaseGate $($ExitCode.PhaseGate))" }
            if (-not $PlanHash) { throw "Verify requires -PlanHash (SHA-256 of the plan file). (PhaseGate $($ExitCode.PhaseGate))" }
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
            if ($WhatIfPreference) { Write-Host 'WS2 preview Verify: would re-inventory local artifacts; no endpoint was accessed.'; break }
            $fresh = Invoke-Inventory -OutputDirectory $resolvedOutput -LogPath $resolvedEventLog -SkipCertificateInventory:$SkipCertificateInventory -SkipEventLogExport:$SkipEventLogExport -ExportEventLogs:$ExportEventLogs -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers
            $summary = Invoke-Verify -Plan $plan -FreshInventory $fresh
            if (-not $WhatIfPreference) {
                $vPath = Join-Path $resolvedOutput 'verify.json'
                Export-EvidenceManifest -ManifestPath $vPath -Confirm:$false -Manifest $summary
                Write-Host "Verify written: $vPath"
            }
            Write-Host ("WS2 Verify: removed={0} retained={1} skipped={2} failed={3} unresolved={4}" -f $summary.Removed, $summary.Retained, $summary.Skipped, $summary.Failed, $summary.Unresolved)
            if ($summary.Unresolved -gt 0) { exit $ExitCode.VerifyUnresolved }
        }
        'Rollback' {
            if ($WhatIfPreference) { Write-Host 'WS2 preview Rollback: would require -OutputDirectory containing recorded backups; no files were read or written.'; break }
            if (-not $OutputDirectory) { throw "Rollback requires -OutputDirectory (where backups were written). (PhaseGate $($ExitCode.PhaseGate))" }
            Assert-Preconditions
            $rb = Invoke-Rollback -OutputDirectory $OutputDirectory -LogPath $resolvedEventLog
            Write-Host ("WS2 Rollback: restored={0} failed={1}" -f $rb.Restored, $rb.Failed)
            if ($rb.Failed -gt 0) { exit $ExitCode.RollbackFailed }
        }
    }
    if (-not $WhatIfPreference -and $resolvedEventLog) {
        Write-JsonEventLogLine -LogPath $resolvedEventLog -Confirm:$false -Event @{ event = 'done'; phase = $Phase; runId = $script:RunId }
    }
    exit $ExitCode.Success
}
catch {
    $failureMessage = $_.Exception.Message
    if ($resolvedEventLog -and -not $WhatIfPreference) {
        try { Write-JsonEventLogLine -LogPath $resolvedEventLog -Confirm:$false -Event @{ event = 'error'; phase = $Phase; error = $failureMessage } } catch { }
    }
    # EXIT-CODE CONTRACT: map the documented class BEFORE emitting any diagnostic.
    # Emitting a terminating diagnostic first ($ErrorActionPreference is 'Stop' at script
    # scope, so Write-Error throws) would skip the mapping and return an undocumented 1.
    $code = $ExitCode.ApplyFailed
    if ($failureMessage -like '*ParamError*') { $code = $ExitCode.ParamError }
    elseif ($failureMessage -like '*PhaseGate*') { $code = $ExitCode.PhaseGate }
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
# Dot-sourcing exposes definitions only, including when live parameters are supplied.
# No dispatch, native command, output or exit is permitted in that invocation mode.
if ($MyInvocation.InvocationName -ne '.') {
    if ($PSCmdlet.ParameterSetName -eq 'LiveRemediation') {
        $liveParameters = @{}
        foreach ($key in $PSBoundParameters.Keys) { $liveParameters[$key] = $PSBoundParameters[$key] }
        if (-not $liveParameters.ContainsKey('Phase')) { $liveParameters['Phase'] = $Phase }
        if (-not $liveParameters.ContainsKey('WhatIf')) { $liveParameters['WhatIf'] = $WhatIfPreference }
        Invoke-WS2LiveRemediation -BoundParameters $liveParameters @liveParameters
        return
    }
    if ([string]::IsNullOrEmpty($ImageFile)) {
        Write-Host 'No operation requested. Use -Phase Inventory -WhatIf for live preview or -ImageFile <path> -Index 1 -WhatIf for offline preview; no endpoint or image was accessed.'
        return
    }
try {
    if ([string]::IsNullOrEmpty($ImageFile)) { throw 'ImageFile is required when invoking offline servicing.' }
    Write-StatusLog 'Disable-WpbtExecution v4 — offline WIM servicing starting.' -Level Success
    Write-StatusLog "ImageFile : $ImageFile"
    Write-StatusLog "Index     : $Index (0 = prompt on real runs; preview requires a positive index)"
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

    if (-not $SkipWindowsUpdate -and -not $SkipStoreAutoUpdate -and $EnableStoreAutoUpdateRestriction) {
        Write-StatusLog 'Store AutoDownload=2 is planned: automatic Store app updates can be disabled, including security fixes. Maintain an alternative patch plan; use -SkipStoreAutoUpdate to omit this write.' -Level Warning
    }
    elseif ($SkipStoreAutoUpdate) {
        Write-StatusLog '-SkipStoreAutoUpdate omits the Store auto-update write; it does not remove any existing AutoDownload value or guarantee updates.' -Level Warning
    }
    else { Write-StatusLog 'Store AutoDownload restriction is default off; it does not disable Windows Update.' -Level Verbose }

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

    # --- Resolve index (real runs list + validate; strict preview only accepts a positive operator input) ---
    if ($WhatIfPreference) {
        Write-StatusLog 'Preview: no native DISM command is invoked; index metadata validation is deferred to a real servicing run.' -Level Warning
    }
    $resolvedIndex = Resolve-ImageIndex -WimPath $ImageFile -RequestedIndex $Index -WhatIf:$WhatIfPreference
    if ($WhatIfPreference) {
        Write-StatusLog "Preview index $resolvedIndex is operator-supplied, not DISM-validated. This script does not validate target OS version, architecture, edition, intended role or policy applicability." -Level Warning
    }
    else {
        Write-StatusLog "Selected index $resolvedIndex. Review the DISM details above: this script does not validate the target OS version, architecture, edition, intended role or policy applicability." -Level Warning
    }
    if (-not $SkipHardening) {
        Write-StatusLog 'Hardening includes RestrictRemoteClients=2: do not apply it to a domain controller. Validate the intended deployment role and RPC compatibility before proceeding.' -Level Warning
    }

    # Preview is deliberately before every filesystem or registry write, including logging.
    $script:CatalogueSnapshot = Read-OfflineCatalogueSnapshot -Path $CataloguePath
    Write-StatusLog "Catalogue: '$($script:CatalogueSnapshot.Path)' SHA-256 $($script:CatalogueSnapshot.Sha256) (schema $($script:CatalogueSnapshot.SchemaVersion))."
    $catalog = @(Get-PolicyCatalog -Snapshot $script:CatalogueSnapshot)
    $script:CatalogueSelectedCount = $catalog.Count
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
    # A source image is never a mount target, even with -Discard: DISM may mutate
    # mounted WIM metadata before discard. Every stateful run must name a distinct
    # copy; -WhatIf alone may omit it because it never mounts an image.
    if ([string]::IsNullOrEmpty($script:WorkingCopyPathResolved)) {
        throw 'Commit refused: -WorkingCopyPath is required for every mount, including -Discard, so the source image remains unchanged. Select a new .wim destination; -WhatIf may omit it for read-only preview.'
    }
    # Require a verified backup before any stateful activity; discard and
    # WhatIf remain available without creating that backup.
    if (-not $Discard -and $SkipVerification) { throw 'Commit refused: -SkipVerification is allowed only for discard rehearsal; commit requires typed verification.' }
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

        # --- Read-only conventional provisioning-package metadata; never opened or removed ---
        try {
            $provisioningInventory = @(Get-OfflineProvisioningPackageInventory -ImageRoot $script:MountDirPath)
            $provisioningReview = @($provisioningInventory | Where-Object { $_.Status -notin @('FolderPresent', 'EmptyDirectory', 'NoPackageEntries', 'PackagePresent') })
            Write-StatusLog "Offline provisioning-package inventory: $($provisioningInventory.Count) record(s); $($provisioningReview.Count) need review. Immediate .ppkg metadata only; no package contents were opened and no package was changed. Attribution remains unknown."
            foreach ($provisioningRecord in $provisioningInventory) {
                Write-StatusLog ("Provisioning-package inventory record: " + ($provisioningRecord | ConvertTo-Json -Compress -Depth 5))
            }
        }
        catch {
            Write-StatusLog "Provisioning-package inventory failed; no package was opened or changed: $($_.Exception.Message)" -Level Warning
        }

        # --- Default-profile hive candidate metadata only; never loaded ---
        $defaultHiveCandidate = Get-OfflineDefaultHiveCandidate -ImageRoot $script:MountDirPath
        Write-StatusLog ("Default-profile hive candidate (not loaded or validated): " + ($defaultHiveCandidate | ConvertTo-Json -Compress))

        # --- SYSTEM hive: WPBT (core goal) ---
        Write-StatusLog '--- SYSTEM hive: WPBT ---'
        Mount-OfflineHive -HiveName $script:SystemHiveName -HiveFile $systemHiveFile -Confirm:$false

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
            Add-OfflinePolicyValue -HiveName $script:SystemHiveName -Policy $wpbtPolicy -Confirm:$false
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

        Dismount-OfflineHive -HiveName $script:SystemHiveName -Confirm:$false
        $script:SystemHiveLoaded = $false

        # --- SOFTWARE hive: policy catalog ---
        Write-StatusLog '--- SOFTWARE hive: policy registry values ---'
        $catalog = @(Get-PolicyCatalog -Snapshot $script:CatalogueSnapshot)
        Write-StatusLog "Policy catalog contains $($catalog.Count) values after -Skip* filtering."
        if ($catalog.Count -eq 0) {
            Write-StatusLog 'Catalog is empty after filtering (all categories skipped). Nothing to write to SOFTWARE hive.' -Level Warning
        }

        Mount-OfflineHive -HiveName $script:SoftwareHiveName -HiveFile $softwareHiveFile -Confirm:$false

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
                Hive = 'SOFTWARE'; Path = $policy.Path; Name = $policy.Name; Type = $policy.Type; Category = $policy.Category
                Desired = $policy.Data; Before = $before.Actual; BeforeKind = $before.ActualKind
                After = $null; AfterKind = $null; Passed = $null
                CatalogueId = $policy.CatalogueId; Claims = @($policy.Claims); Label = $policy.Label
                Goal = $policy.Goal; RuntimeValidation = $policy.RuntimeValidation; Applicability = $policy.Applicability
            }
            $null = $script:EvidenceRows.Add($row)
            Add-OfflinePolicyValue -HiveName $script:SoftwareHiveName -Policy $policy -Confirm:$false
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

        Dismount-OfflineHive -HiveName $script:SoftwareHiveName -Confirm:$false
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
            $script:DiscardCompleted = $true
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
    $script:OperationCompleted = $true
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
            try { Dismount-OfflineHive -HiveName $script:SystemHiveName -AllowMissing -Confirm:$false; $script:SystemHiveLoaded = $false } catch { $script:ExitCode = 1; Write-StatusLog "Cleanup warning (SYSTEM hive): $($_.Exception.Message)" -Level Warning }
        }
        if ($script:SoftwareHiveLoaded) {
            Write-StatusLog 'Cleanup: unloading SOFTWARE hive ...' -Level Warning
            try { Dismount-OfflineHive -HiveName $script:SoftwareHiveName -AllowMissing -Confirm:$false; $script:SoftwareHiveLoaded = $false } catch { $script:ExitCode = 1; Write-StatusLog "Cleanup warning (SOFTWARE hive): $($_.Exception.Message)" -Level Warning }
        }
        if ($script:Mounted -and -not $script:MountResidueDetected -and -not $script:CommitAttempted -and -not $script:DiscardAttempted -and -not ($script:SystemHiveLoaded -or $script:SoftwareHiveLoaded)) {
            Write-StatusLog 'Cleanup: image still mounted after failure — attempting DISCARD unmount (never commit partial work) ...' -Level Warning
            try {
                $script:DiscardAttempted = $true
                Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @('/Unmount-Image', "/MountDir:`"$($script:MountDirPath)`"", '/Discard') -Description 'DISM /Unmount-Image /Discard (cleanup)'
                $script:Mounted = $false
                $script:DiscardAttempted = $false
                $script:DiscardCompleted = $true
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
            $discardCompleted = [bool]$script:DiscardCompleted
            $expectedVerificationCount = $script:CatalogueSelectedCount
            if ($EnableUnverifiedWpbtValue) { $expectedVerificationCount++ }
            $sourceRecoveryVerified = $false
            if (-not [string]::IsNullOrEmpty($script:SourceImageFile) -and -not [string]::IsNullOrEmpty($script:SourceSha256)) {
                try { $sourceRecoveryVerified = ((Get-ServicerFileHash -Path $script:SourceImageFile) -ceq $script:SourceSha256) } catch { $sourceRecoveryVerified = $false }
            }
            $phaseResults = Get-OfflineNestedWs2PhaseResults -RunCompleted ([bool]$script:OperationCompleted) `
                -Committed ([bool]$script:Committed) -Discarded $discardCompleted `
                -VerificationEnabled ([bool](-not $SkipVerification)) `
                -VerificationPassed ([bool]($script:OperationCompleted -and $script:VerifyFailed -eq 0 -and $script:VerifyPassed -ge $expectedVerificationCount)) `
                -SourceHashRecorded ([bool](-not [string]::IsNullOrEmpty($script:SourceSha256))) `
                -WorkingCopyHashVerified ([bool]$script:WorkingCopyHashVerified) `
                -HivesUnloaded ([bool](-not $script:SystemHiveLoaded -and -not $script:SoftwareHiveLoaded)) `
                -MountClean ([bool](-not $script:Mounted -and -not $script:MountResidueDetected)) `
                -RecoverySourceAvailable ([bool]$sourceRecoveryVerified) `
                -ReductionAttempted ([bool](@($script:EvidenceRows | Where-Object { $_.CatalogueId -in @('W1-0080', 'W1-0081', 'W1-0146', 'W1-0157') }).Count -gt 0)) `
                -ValuesSelected ([bool]($script:CatalogueSelectedCount -gt 0 -or $EnableUnverifiedWpbtValue))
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
                $catPath = $null; $catHash = $null; $catSchema = $null
                if ($null -ne $script:CatalogueSnapshot) {
                    $catPath = $script:CatalogueSnapshot.Path
                    $catHash = $script:CatalogueSnapshot.Sha256
                    $catSchema = $script:CatalogueSnapshot.SchemaVersion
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
                Write-EvidenceManifest -ManifestPath $script:ManifestPathResolved -Run $run -Confirm:$false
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
