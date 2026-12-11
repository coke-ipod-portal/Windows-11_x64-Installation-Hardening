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
    Writes the experimental DisableWpbtExecution value and a collection of
    machine policy registry values. This does not create local Group Policy
    objects, guarantee policy enforcement, or block every enrollment or AI path.
    Review README.md and the policy catalog before use. Test a disposable image.
    A commit modifies the source WIM; an independent backup is strongly advised.
    -WhatIf previews without creating a log, backup, mount, or registry changes.
    -Discard performs real servicing but discards the mounted changes.
.EXAMPLE
    .\Disable-WpbtExecution_via_WIM_MDM_v4.ps1 -ImageFile C:\images\install.wim -Index 1 -WhatIf
.EXAMPLE
    .\Disable-WpbtExecution_via_WIM_MDM_v4.ps1 -ImageFile C:\images\install.wim -Index 1 -Backup -Discard
.NOTES
    Windows PowerShell 5.1 Desktop x64 on Windows, elevated; DISM must support
    the target image. Registry readback verifies data, not feature effectiveness.
    A failed or interrupted DISM operation may require manual recovery; restore
    from an independent backup when in doubt. See README.md for risks and sources.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true, Position = 0, HelpMessage = 'Specify the .wim file to mount')]
    [ValidateNotNullOrEmpty()]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string] $ImageFile,

    [Parameter(Mandatory = $false, Position = 1, HelpMessage = 'Image index to service (1-based). 0 = list and prompt.')]
    [ValidateRange(0, 2147483647)]
    [int] $Index = 0,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional mount directory (must be empty).')]
    [string] $MountDir,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional empty local DISM scratch directory.')]
    [string] $ScratchDir,

    [Parameter(Mandatory = $false, HelpMessage = 'Copy WIM to .bak before modifying.')]
    [switch] $Backup,

    [Parameter(Mandatory = $false, HelpMessage = 'Discard changes instead of committing (test mode).')]
    [switch] $Discard,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip Edge policies.')]
    [switch] $SkipEdge,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip Windows AI policies.')]
    [switch] $SkipWindowsAI,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip privacy/telemetry policies.')]
    [switch] $SkipPrivacy,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip anti-MDM policies (WPBT unaffected).')]
    [switch] $SkipAntiMDM,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip hardening policies.')]
    [switch] $SkipHardening,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip Windows Update policies.')]
    [switch] $SkipWindowsUpdate,

    [Parameter(Mandatory = $false, HelpMessage = 'Omit the Store automatic app-update restriction; existing policy is not cleared.')]
    [switch] $SkipStoreAutoUpdate,

    [Parameter(Mandatory = $false, HelpMessage = 'AllowTelemetry value 0, 1, or 3 (default 0).')]
    [ValidateSet(0, 1, 3)]
    [int] $AllowTelemetryValue = 0,

    [Parameter(Mandatory = $false, HelpMessage = 'Delivery Optimization mode (default 0 = HTTP only).')]
    [ValidateSet(0, 1, 2, 3, 99, 100)]
    [int] $DODownloadMode = 0,

    [Parameter(Mandatory = $false, HelpMessage = 'Feature-update deferral in days (default 30).')]
    [ValidateRange(0, 365)]
    [int] $DeferFeatureDays = 30,

    [Parameter(Mandatory = $false, HelpMessage = 'Quality-update deferral in days (default 0).')]
    [ValidateRange(0, 30)]
    [int] $DeferQualityDays = 0,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional feature-update pin, e.g. 24H2.')]
    [ValidateScript({ [string]::IsNullOrEmpty($_) -or $_ -match '^\d{2}H[12]$' })]
    [string] $TargetReleaseVersionInfo,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional log file path.')]
    [string] $LogPath,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip post-write verification (not recommended).')]
    [switch] $SkipVerification,

    [Parameter(Mandatory = $false, HelpMessage = 'No longer supported: backups are never overwritten.')]
    [switch] $Force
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
$script:SystemHiveLoaded = $false
$script:SoftwareHiveLoaded = $false
$script:Committed = $false
$script:CommitAttempted = $false
$script:DiscardAttempted = $false
$script:ExitCode = 0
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
            Add-Content -LiteralPath $script:LogPathResolved -Value $line -Encoding UTF8 -ErrorAction Stop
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
    Write-StatusLog "  $FilePath $($ArgumentList -join ' ')" -Level Verbose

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
        throw "$Description failed with exit code $code ($FilePath $($ArgumentList -join ' ')). See DISM/reg output above and C:\Windows\Logs\Dism\dism.log."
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

    # SOURCED C-0019: machine and machine-policy store roots. See docs/certificate-inventory.md.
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

function Get-PolicyCatalog {
    [CmdletBinding()]
    param()

    # Structured catalog: selected v3 SOFTWARE-hive policies (OriginalLine = v3 line number),
    # plus researched additions (OriginalLine = 0). Some v3 entries were removed; see README.
    # WPBT (SYSTEM hive) is handled separately in main.
    # Data for AllowTelemetry / DODownloadMode / deferrals is param-driven (see .NOTES).
    $catalog = @(
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\AppV\Client'; Name = 'Enabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Hardening'; OriginalLine = 41 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Biometrics'; Name = 'Enabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Hardening'; OriginalLine = 42 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Dsh'; Name = 'AllowNewsAndInterests'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 43 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Dsh'; Name = 'DisableWidgetsBoard'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 44 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Dsh'; Name = 'DisableWidgetsOnLockScreen'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 45 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'HideFirstRunExperience'; Type = 'REG_DWORD'; Data = 1; Category = 'Edge'; OriginalLine = 46 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'ConfigureDoNotTrack'; Type = 'REG_DWORD'; Data = 1; Category = 'Edge'; OriginalLine = 47 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'DnsOverHttpsMode'; Type = 'REG_SZ'; Data = 'automatic'; Category = 'Edge'; OriginalLine = 48 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'PaymentMethodQueryEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 49 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'PersonalizationReportingEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 50 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'UserFeedbackAllowed'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 52 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'AutofillCreditCardEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 53 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'AutofillAddressEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 54 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'AutofillSettings'; Type = 'REG_SZ'; Data = '[{"url_pattern":"*","blocked_types":["contact_info","identity_docs","travel","payments"]}]'; Category = 'Edge'; OriginalLine = 0 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'LocalProvidersEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 55 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'SearchSuggestEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 56 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'EdgeShoppingAssistantEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 57 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'WebWidgetAllowed'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 58 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'HubsSidebarEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 59 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'MicrosoftEditorProofingEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 60 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'SpotlightExperiencesAndRecommendationsEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 61 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'WebToBrowserSignInEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 62 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'NewTabPageBingChatEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 63 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'CopilotNewTabPageEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 0 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'CopilotAddressBarSuggestionsEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 0 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'CopilotCoworkToolActionsEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 0 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'NewTabPageContentEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 64 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'AIGenThemesEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 65 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'BuiltInAIAPIsEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 66 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'ComposeInlineEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 67 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'CopilotPageContext'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 68 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'DefaultBrowserSettingsCampaignEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 70 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'DiagnosticData'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 71 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'Microsoft365CopilotChatIconEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 72 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'ShowMicrosoftRewards'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 73 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'ShowRecommendationsEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 74 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'TabServicesEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 75 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'TextPredictionEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 76 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'VisualSearchEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 77 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'EdgeHistoryAISearchEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 78 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'GenAILocalFoundationalModelSettings'; Type = 'REG_DWORD'; Data = 1; Category = 'Edge'; OriginalLine = 80 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'StartupBoostEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 81 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'PasswordManagerEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 82 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'NetworkPredictionOptions'; Type = 'REG_DWORD'; Data = 2; Category = 'Edge'; OriginalLine = 83 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'AlternateErrorPagesEnabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 84 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'ResolveNavigationErrorsUseWebService'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 85 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'EdgeEntraCopilotPageContext'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 87 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'ShareBrowsingHistoryWithCopilotSearchAllowed'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 89 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'NewTabPageHideDefaultTopSites'; Type = 'REG_DWORD'; Data = 1; Category = 'Edge'; OriginalLine = 90 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'ShowAcrobatSubscriptionButton'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 91 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'BrowserSignin'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 92 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'TyposquattingCheckerEnabled'; Type = 'REG_DWORD'; Data = 1; Category = 'Edge'; OriginalLine = 93 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'SearchbarAllowed'; Type = 'REG_DWORD'; Data = 0; Category = 'Edge'; OriginalLine = 94 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Edge'; Name = 'SmartScreenEnabled'; Type = 'REG_DWORD'; Data = 1; Category = 'Edge'; OriginalLine = 96 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\FindMyDevice'; Name = 'AllowFindMyDevice'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 97 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\InputPersonalization'; Name = 'AllowInputPersonalization'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 98 }
    # C-0013 SOURCED scope: consumer Microsoft accounts in apps/services; excludes browser and device sign-in; see docs/antimdm-scope.md.
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\MicrosoftAccount'; Name = 'DisableUserAuth'; Type = 'REG_DWORD'; Data = 1; Category = 'AntiMDM'; OriginalLine = 99 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\MRT'; Name = 'DontReportInfectionInformation'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 103 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\OneDrive'; Name = 'KFMBlockOptIn'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 104 }
    @{ Hive = 'SOFTWARE'; Path = 'Microsoft\Windows\CurrentVersion\Policies\Paint'; Name = 'DisableImageCreator'; Type = 'REG_DWORD'; Data = 1; Category = 'WindowsAI'; OriginalLine = 105 }
    @{ Hive = 'SOFTWARE'; Path = 'Microsoft\Windows\CurrentVersion\Policies\Paint'; Name = 'DisableCocreator'; Type = 'REG_DWORD'; Data = 1; Category = 'WindowsAI'; OriginalLine = 106 }
    @{ Hive = 'SOFTWARE'; Path = 'Microsoft\Windows\CurrentVersion\Policies\Paint'; Name = 'DisableGenerativeFill'; Type = 'REG_DWORD'; Data = 1; Category = 'WindowsAI'; OriginalLine = 107 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\PushToInstall'; Name = 'DisablePushToInstall'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 110 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Speech'; Name = 'AllowSpeechModelUpdate'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 111 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\TabletPC'; Name = 'DisableJournal'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 112 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\TabletPC'; Name = 'PreventFlicksLearningMode'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 113 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\TabletPC'; Name = 'PreventFlicks'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 114 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\AdvertisingInfo'; Name = 'DisabledByGroupPolicy'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 116 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\AppCompat'; Name = 'DisableInventory'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 117 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\AppCompat'; Name = 'DisableUAR'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 118 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\AppCompat'; Name = 'AITEnable'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 119 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\AppPrivacy'; Name = 'LetAppsAccessGenerativeAI'; Type = 'REG_DWORD'; Data = 2; Category = 'Privacy'; OriginalLine = 120 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\AppPrivacy'; Name = 'LetAppsAccessSystemAIModels'; Type = 'REG_DWORD'; Data = 2; Category = 'Privacy'; OriginalLine = 121 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\AppPrivacy'; Name = 'LetAppsRunInBackground'; Type = 'REG_DWORD'; Data = 2; Category = 'Privacy'; OriginalLine = 122 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\AppPrivacy'; Name = 'LetAppsAccessHumanPresence'; Type = 'REG_DWORD'; Data = 2; Category = 'Privacy'; OriginalLine = 123 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\CloudContent'; Name = 'DisableWindowsConsumerFeatures'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 125 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\CloudContent'; Name = 'DisableCloudOptimizedContent'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 126 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\CloudContent'; Name = 'DisableConsumerAccountStateContent'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 127 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\CredUI'; Name = 'DisablePasswordReveal'; Type = 'REG_DWORD'; Data = 1; Category = 'Hardening'; OriginalLine = 129 }
    # C-0014: Microsoft Learn supports domain-joined GPO scope; operator-identified MDM.admx maps enabled=1/disabled=0 (claims 026/027; package origin not independently authenticated); see docs/antimdm-scope.md.
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\CurrentVersion\MDM'; Name = 'AutoEnrollMDM'; Type = 'REG_DWORD'; Data = 0; Category = 'AntiMDM'; OriginalLine = 132 }
    # C-0015: Microsoft Learn supports Disable MDM Enrollment for domain-joined PCs; operator-identified MDM.admx maps enabled=1/disabled=0 (claims 026/027; package origin not independently authenticated); see docs/antimdm-scope.md.
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\CurrentVersion\MDM'; Name = 'DisableRegistration'; Type = 'REG_DWORD'; Data = 1; Category = 'AntiMDM'; OriginalLine = 133 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\DataCollection'; Name = 'AllowTelemetry'; Type = 'REG_DWORD'; Data = $AllowTelemetryValue; Category = 'Privacy'; OriginalLine = 135 }  # v4: param-driven (v3 hardcoded 0; 0 only honored on Enterprise/Education/Server — see .NOTES)
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\DataCollection'; Name = 'LimitDiagnosticLogCollection'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 136 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\DataCollection'; Name = 'DisableOneSettingsDownloads'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 137 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\DataCollection'; Name = 'DoNotShowFeedbackNotifications'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 138 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\DataCollection'; Name = 'AllowDeviceNameInTelemetry'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 139 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\DataCollection'; Name = 'LimitDumpCollection'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 140 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\DeliveryOptimization'; Name = 'DODownloadMode'; Type = 'REG_DWORD'; Data = $DODownloadMode; Category = 'Privacy'; OriginalLine = 141 }  # v4 FIX: v3 used 99 (Simple/offline). Default now 0 (HTTP only, no peering) — see .NOTES
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\Device Metadata'; Name = 'PreventDeviceMetadataFromNetwork'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 142 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\DeviceGuard'; Name = 'EnableVirtualizationBasedSecurity'; Type = 'REG_DWORD'; Data = 1; Category = 'Hardening'; OriginalLine = 143 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\Explorer'; Name = 'HideRecommendedSection'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 145 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\Explorer'; Name = 'DisableGraphRecentItems'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 148 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\GameDVR'; Name = 'AllowGameDVR'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 149 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\HandwritingErrorReports'; Name = 'PreventHandwritingErrorReports'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 150 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\HotspotAuthentication'; Name = 'Enabled'; Type = 'REG_DWORD'; Data = 0; Category = 'Hardening'; OriginalLine = 151 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\Kernel DMA Protection'; Name = 'DeviceEnumerationPolicy'; Type = 'REG_DWORD'; Data = 1; Category = 'Hardening'; OriginalLine = 152 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\LanmanWorkstation'; Name = 'BlockNTLM'; Type = 'REG_DWORD'; Data = 1; Category = 'Hardening'; OriginalLine = 153 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\LanmanWorkstation'; Name = 'AllowInsecureGuestAuth'; Type = 'REG_DWORD'; Data = 0; Category = 'Hardening'; OriginalLine = 154 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\LocationAndSensors'; Name = 'DisableLocation'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 155 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\LocationAndSensors'; Name = 'DisableWindowsLocationProvider'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 156 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\LocationAndSensors'; Name = 'DisableLocationScripting'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 157 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\LocationAndSensors'; Name = 'DisableSensors'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 158 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\Maps'; Name = 'AutoDownloadAndUpdateMapData'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 159 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\Maps'; Name = 'AllowUntriggeredNetworkTrafficOnSettingsPage'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 160 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\Messaging'; Name = 'AllowMessageSync'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 161 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\OneDrive'; Name = 'DisableFileSyncNGSC'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 163 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\Personalization'; Name = 'NoLockScreenCamera'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 164 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\SettingSync'; Name = 'EnableWindowsBackup'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 167 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\StorageSense'; Name = 'AllowStorageSenseGlobal'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 169 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\System'; Name = 'EnableMmx'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 170 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\System'; Name = 'AllowClipboardHistory'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 171 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\System'; Name = 'AllowCrossDeviceClipboard'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 172 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\System'; Name = 'PublishUserActivities'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 173 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\System'; Name = 'EnableActivityFeed'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 174 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\System'; Name = 'UploadUserActivities'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 175 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\System'; Name = 'EnableFontProviders'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 176 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\TabletPC'; Name = 'PreventHandwritingDataSharing'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 177 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\Windows Error Reporting'; Name = 'AutoApproveOSDumps'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 179 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\Windows Error Reporting'; Name = 'Disabled'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 180 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\Windows Error Reporting'; Name = 'DontSendAdditionalData'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 181 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\Windows Feeds'; Name = 'EnableFeeds'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 182 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\Windows Search'; Name = 'AllowSearchToUseLocation'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 183 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\Windows Search'; Name = 'DisableWebSearch'; Type = 'REG_DWORD'; Data = 1; Category = 'Privacy'; OriginalLine = 184 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\Windows Search'; Name = 'ConnectedSearchUseWeb'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 185 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\Windows Search'; Name = 'AllowCloudSearch'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 186 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\Windows Search'; Name = 'EnableDynamicContentInWSB'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 188 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\Windows Search'; Name = 'AllowCortana'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 189 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WindowsAI'; Name = 'AllowRecallEnablement'; Type = 'REG_DWORD'; Data = 0; Category = 'WindowsAI'; OriginalLine = 196 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WindowsAI'; Name = 'DisableAIDataAnalysis'; Type = 'REG_DWORD'; Data = 1; Category = 'WindowsAI'; OriginalLine = 197 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WindowsAI'; Name = 'DisableClickToDo'; Type = 'REG_DWORD'; Data = 1; Category = 'WindowsAI'; OriginalLine = 198 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WindowsAI'; Name = 'DisableSettingsAgent'; Type = 'REG_DWORD'; Data = 1; Category = 'WindowsAI'; OriginalLine = 199 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WindowsUpdate'; Name = 'SetAllowOptionalContent'; Type = 'REG_DWORD'; Data = 0; Category = 'WindowsUpdate'; OriginalLine = 208 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WindowsUpdate\AU'; Name = 'NoAutoRebootWithLoggedOnUsers'; Type = 'REG_DWORD'; Data = 1; Category = 'WindowsUpdate'; OriginalLine = 210 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WinRM\Client'; Name = 'AllowBasic'; Type = 'REG_DWORD'; Data = 0; Category = 'Hardening'; OriginalLine = 212 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WinRM\Client'; Name = 'AllowUnencryptedTraffic'; Type = 'REG_DWORD'; Data = 0; Category = 'Hardening'; OriginalLine = 213 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WinRM\Service'; Name = 'AllowAutoConfig'; Type = 'REG_DWORD'; Data = 0; Category = 'Hardening'; OriginalLine = 216 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WinRM\Service'; Name = 'AllowUnencryptedTraffic'; Type = 'REG_DWORD'; Data = 0; Category = 'Hardening'; OriginalLine = 217 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WinRM\Service'; Name = 'AllowKerberos'; Type = 'REG_DWORD'; Data = 0; Category = 'Hardening'; OriginalLine = 218 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WinRM\Service'; Name = 'AllowBasic'; Type = 'REG_DWORD'; Data = 0; Category = 'Hardening'; OriginalLine = 219 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WinRM\Service'; Name = 'AllowCredSSP'; Type = 'REG_DWORD'; Data = 0; Category = 'Hardening'; OriginalLine = 220 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WinRM\Service'; Name = 'CBTHardeningLevelStatus'; Type = 'REG_DWORD'; Data = 1; Category = 'Hardening'; OriginalLine = 221 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WinRM\Service'; Name = 'CbtHardeningLevel'; Type = 'REG_SZ'; Data = 'Strict'; Category = 'Hardening'; OriginalLine = 222 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WinRM\Service'; Name = 'AllowNegotiate'; Type = 'REG_DWORD'; Data = 0; Category = 'Hardening'; OriginalLine = 223 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WinRM\Service'; Name = 'HttpCompatibilityListener'; Type = 'REG_DWORD'; Data = 0; Category = 'Hardening'; OriginalLine = 224 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WinRM\Service'; Name = 'HttpsCompatibilityListener'; Type = 'REG_DWORD'; Data = 0; Category = 'Hardening'; OriginalLine = 225 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WinRM\Service\WinRS'; Name = 'AllowRemoteShellAccess'; Type = 'REG_DWORD'; Data = 0; Category = 'Hardening'; OriginalLine = 226 }
    # C-0016 SOURCED scope: Work Folders machine setup; user policy remains relevant; see docs/antimdm-scope.md.
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WorkFolders'; Name = 'AutoProvision'; Type = 'REG_DWORD'; Data = 0; Category = 'AntiMDM'; OriginalLine = 227 }
    # C-0017 SOURCED scope: additional work accounts on corporate domain/Entra/hybrid joined devices; see docs/antimdm-scope.md.
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WorkplaceJoin'; Name = 'BlockAADWorkplaceJoin'; Type = 'REG_DWORD'; Data = 1; Category = 'AntiMDM'; OriginalLine = 229 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WTDS\Components'; Name = 'CaptureThreatWindow'; Type = 'REG_DWORD'; Data = 0; Category = 'Hardening'; OriginalLine = 231 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows NT\DNSClient'; Name = 'EnableNetbios'; Type = 'REG_DWORD'; Data = 0; Category = 'Hardening'; OriginalLine = 236 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows NT\Rpc'; Name = 'RestrictRemoteClients'; Type = 'REG_DWORD'; Data = 2; Category = 'Hardening'; OriginalLine = 237 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows NT\Terminal Services'; Name = 'fAllowToGetHelp'; Type = 'REG_DWORD'; Data = 0; Category = 'Hardening'; OriginalLine = 238 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows NT\Terminal Services'; Name = 'fDenyTSConnections'; Type = 'REG_DWORD'; Data = 1; Category = 'Hardening'; OriginalLine = 239 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\WindowsStore'; Name = 'AutoDownload'; Type = 'REG_DWORD'; Data = 2; Category = 'WindowsUpdate'; OriginalLine = 241 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\WindowsStore'; Name = 'DisableOSUpgrade'; Type = 'REG_DWORD'; Data = 1; Category = 'WindowsUpdate'; OriginalLine = 242 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\WirelessDisplay'; Name = 'EnforcePinBasedPairing'; Type = 'REG_DWORD'; Data = 1; Category = 'Hardening'; OriginalLine = 243 }
    @{ Hive = 'SOFTWARE'; Path = 'Policies\WindowsNotepad'; Name = 'DisableAIFeatures'; Type = 'REG_DWORD'; Data = 1; Category = 'WindowsAI'; OriginalLine = 244 }

    # ---- v4 NEW entries (researched additions; OriginalLine = 0) ----
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\SQMClient\Windows'; Name = 'CEIPEnable'; Type = 'REG_DWORD'; Data = 0; Category = 'Privacy'; OriginalLine = 0 }  # v4 NEW: Turn off CEIP (completes AppCompat telemetry trio)
    # C-0018 UNVERIFIED current behavior; INFERRED legacy domain-joined registration mapping; see docs/antimdm-scope.md.
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WorkplaceJoin'; Name = 'autoWorkplaceJoin'; Type = 'REG_DWORD'; Data = 0; Category = 'AntiMDM'; OriginalLine = 0 }  # UNVERIFIED C-0018: legacy domain-joined registration policy; see docs/antimdm-scope.md
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WindowsUpdate'; Name = 'DeferFeatureUpdatesPeriodInDays'; Type = 'REG_DWORD'; Data = $DeferFeatureDays; Category = 'WindowsUpdate'; OriginalLine = 0 }  # v4 NEW: Feature deferral is legacy on Windows 11; verify effectiveness
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WindowsUpdate'; Name = 'DeferQualityUpdatesPeriodInDays'; Type = 'REG_DWORD'; Data = $DeferQualityDays; Category = 'WindowsUpdate'; OriginalLine = 0 }  # v4 NEW: Quality deferral (days, 0-30); verify effectiveness
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WindowsUpdate'; Name = 'DeferFeatureUpdates'; Type = 'REG_DWORD'; Data = 1; Category = 'WindowsUpdate'; OriginalLine = 0 }  # v4 NEW: Enable feature-update deferral policy (pairs with InDays values)
    @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WindowsUpdate'; Name = 'DeferQualityUpdates'; Type = 'REG_DWORD'; Data = 1; Category = 'WindowsUpdate'; OriginalLine = 0 }  # v4 NEW: Enable quality-update deferral policy (pairs with InDays values)
    )

    # Optional TargetReleaseVersion pin (opt-in only; never hardcode into a reference image blindly).
    if (-not [string]::IsNullOrEmpty($TargetReleaseVersionInfo)) {
        $catalog += @(
            @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WindowsUpdate'; Name = 'ProductVersion'; Type = 'REG_SZ'; Data = 'Windows 11'; Category = 'WindowsUpdate'; OriginalLine = 0 },
            @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WindowsUpdate'; Name = 'TargetReleaseVersion'; Type = 'REG_DWORD'; Data = 1; Category = 'WindowsUpdate'; OriginalLine = 0 },
            @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WindowsUpdate'; Name = 'TargetReleaseVersionInfo'; Type = 'REG_SZ'; Data = $TargetReleaseVersionInfo; Category = 'WindowsUpdate'; OriginalLine = 0 }
        )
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

    return $catalog
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
try {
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
    $ext = [System.IO.Path]::GetExtension($ImageFile).ToLowerInvariant()
    if ($ext -eq '.esd') {
        throw "ESD images are not supported directly. Export first: Dism /Export-Image /SourceImageFile:`"$ImageFile`" /SourceIndex:<N> /DestinationImageFile:install.wim /CheckIntegrity, then run this script on the .wim."
    }
    if ($ext -ne '.wim') {
        throw "ImageFile must have a .wim extension; '$ext' is outside this script's supported scope."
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
    Write-StatusLog "Plan: image '$ImageFile', index $resolvedIndex; WPBT in next default control set and $($catalog.Count) SOFTWARE values; discard=$Discard; backup=$Backup; backup overwrite=never; verification=$(-not $SkipVerification)."
    $plannedMount = if ([string]::IsNullOrEmpty($MountDir)) { '<automatic path under system temporary directory, chosen after approval>' } else { $MountDir }
    $plannedScratch = if ([string]::IsNullOrEmpty($ScratchDir)) { '<DISM default>' } else { $ScratchDir }
    $plannedLog = if ([string]::IsNullOrEmpty($LogPath)) { '<none>' } else { $LogPath }
    Write-StatusLog "Requested paths: mount='$plannedMount'; scratch='$plannedScratch'; script log='$plannedLog'."
    Write-StatusLog 'Explicit paths above are caller inputs, not proof of locality, uniqueness, accessibility or validity. Scratch applies to DISM mount only; other DISM calls use their defaults.' -Level Warning
    Write-StatusLog 'Use a local WIM and an empty local NTFS mount directory; if specifying scratch, use a separate empty local directory. DISM may delete scratch contents. Physical locality, filesystem type and path aliases are not fully verified.' -Level Warning
    Write-StatusLog "Omissions: Edge=$SkipEdge; WindowsAI=$SkipWindowsAI; Privacy=$SkipPrivacy; AntiMDM=$SkipAntiMDM; Hardening=$SkipHardening; WindowsUpdate=$SkipWindowsUpdate; StoreAutoUpdate=$SkipStoreAutoUpdate. Existing values are not cleared."
    if ($Backup) { Write-StatusLog "Planned backup: $ImageFile.bak" }
    Write-StatusLog 'Policy registry writes are not GPOs and may be ignored or overridden. Review README and catalog; restore the WIM backup to undo a commit.' -Level Warning
    if ($WhatIfPreference) {
        foreach ($item in $catalog) {
            Write-StatusLog "Would set HKLM\SOFTWARE\$($item.Path)\$($item.Name) = $($item.Data) ($($item.Type)) [$($item.Category)]"
        }
        Write-StatusLog 'Preview only: no log, backup, directory, mount or registry writes.'
        return
    }
    $operation = if ($Discard) { 'Mount, modify and discard image changes' } else { 'Mount, modify and COMMIT to source WIM' }
    $operation += "; backup=$Backup; verification=$(-not $SkipVerification)"
    if (-not $PSCmdlet.ShouldProcess("$ImageFile (index $resolvedIndex)", $operation)) {
        Write-StatusLog 'Operation declined; no script changes made. DISM may have written image-info diagnostic logs.' -Level Warning
        return
    }
    # All remaining operations are part of the one approved transaction. Cleanup
    # must not prompt because leaving a hive or mount behind is unsafe.
    $ConfirmPreference = 'None'
    if (-not [string]::IsNullOrEmpty($LogPath)) {
        $logFull = (Get-FileSystemProviderPath -Path $LogPath)
        if (Test-Path -LiteralPath $logFull) { throw "LogPath already exists: '$logFull'. Choose a new log file." }
        if ([string]::Equals($logFull, $ImageFile, [System.StringComparison]::OrdinalIgnoreCase) -or
            [string]::Equals($logFull, "$ImageFile.bak", [System.StringComparison]::OrdinalIgnoreCase)) {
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

    # --- Backup (before any mount) ---
    if ($Backup) {
        $backupPath = "$ImageFile.bak"
        # File.Copy without overwrite fails if the destination exists, including
        # if it appears between a pre-check and the copy. Never truncate it.
        [System.IO.File]::Copy($ImageFile, $backupPath, $false)
        $sourceHash = (Get-FileHash -LiteralPath $ImageFile -Algorithm SHA256 -ErrorAction Stop).Hash
        $backupHash = (Get-FileHash -LiteralPath $backupPath -Algorithm SHA256 -ErrorAction Stop).Hash
        if ($sourceHash -cne $backupHash) { throw "Backup hash mismatch: '$backupPath'. Do not use it; investigate before retrying." }
        Write-StatusLog "Backup created and SHA-256 matched source: '$backupPath'." -Level Success
    }

    # --- Mount directory ---
    if (-not [string]::IsNullOrEmpty($MountDir)) {
        $script:MountDirPath = (Get-FileSystemProviderPath -Path $MountDir).TrimEnd('\')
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
            if ($true) {
                [System.IO.Directory]::CreateDirectory($script:MountDirPath) | Out-Null
            }
        }
    }
    else {
        $tempRoot = [System.IO.Path]::GetTempPath()
        $script:MountDirPath = Join-Path $tempRoot ([System.Guid]::NewGuid().ToString())
        if (Test-Path -LiteralPath $script:MountDirPath) { throw 'Generated mount directory already exists; retry.' }
        [System.IO.Directory]::CreateDirectory($script:MountDirPath) | Out-Null
        $script:MountDirCreatedByScript = $true
    }
    Write-StatusLog "MountDir: $($script:MountDirPath)"

    # --- Scratch directory (optional) ---
    if (-not [string]::IsNullOrEmpty($ScratchDir)) {
        $script:ScratchDirPath = (Get-FileSystemProviderPath -Path $ScratchDir).TrimEnd('\')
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
            if ($true) {
                [System.IO.Directory]::CreateDirectory($script:ScratchDirPath) | Out-Null
            }
        }
        Write-StatusLog "ScratchDir: $($script:ScratchDirPath)"
    }

    # --- Free-space warning (mount needs ~10-25 GB expanded) ---
    try {
        $driveName = (Split-Path -Qualifier $script:MountDirPath)
        if (-not [string]::IsNullOrEmpty($driveName)) {
            $drive = Get-PSDrive -Name ($driveName.TrimEnd(':')) -ErrorAction Stop
            $freeGB = [math]::Round($drive.Free / 1GB, 1)
            Write-StatusLog "Free space on mount drive: $freeGB GB."
            if ($freeGB -lt 10) {
                Write-StatusLog 'Less than 10 GB free on the mount drive. Mounting a Windows image typically needs 10-25 GB. Free space or use a different drive.' -Level Warning
            }
        }
    }
    catch {
        Write-StatusLog "Could not check free space: $($_.Exception.Message)" -Level Warning
    }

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
        # See docs/wpbt-evidence.md. Readback proves bytes, not WPBT suppression;
        # this does not remediate firmware persistence or previously run payloads.
        $wpbtPolicy = @{ Hive = 'SYSTEM'; Path = "$controlSet\Control\Session Manager"; Name = 'DisableWpbtExecution'; Type = 'REG_DWORD'; Data = 1; Category = 'Core'; OriginalLine = 36 }
        Add-OfflinePolicyValue -HiveName $script:SystemHiveName -Policy $wpbtPolicy

        if (-not $SkipVerification -and -not $WhatIfPreference) {
            $check = Test-OfflinePolicyValue -HiveName $script:SystemHiveName -Policy $wpbtPolicy
            if ($check.Passed) {
                $script:VerifyPassed++
                Write-StatusLog 'Registry readback confirmed DisableWpbtExecution=1 (value present only; WPBT suppression is UNVERIFIED/community-consistent, readback!=behavior).' -Level Success
            }
            else {
                $script:VerifyFailed++
                throw "Registry readback verification failed for DisableWpbtExecution (actual: $($check.Actual) [$($check.ActualKind)], expected: 1 [REG_DWORD]; value mismatch, not a behavior claim). Refusing to commit."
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
            Add-OfflinePolicyValue -HiveName $script:SoftwareHiveName -Policy $policy
        }
        Write-StatusLog "Writes complete: $($script:WriteSuccess) succeeded, $($script:WriteFailed) failed." -Level Success

        # --- Verify every value before unload/commit ---
        if (-not $SkipVerification -and -not $WhatIfPreference) {
            Write-StatusLog 'Verifying all written values with typed registry readback ...'
            $verifyFailures = @()
            foreach ($policy in $catalog) {
                $check = Test-OfflinePolicyValue -HiveName $script:SoftwareHiveName -Policy $policy
                if ($check.Passed) {
                    $script:VerifyPassed++
                }
                else {
                    $script:VerifyFailed++
                    $verifyFailures += "$($policy.Path)\$($policy.Name) (expected $($policy.Data) [$($policy.Type)], actual $($check.Actual) [$($check.ActualKind)])"
                }
            }
            if ($verifyFailures.Count -gt 0) {
                Write-StatusLog "Verification failures ($($verifyFailures.Count)):" -Level Error
                foreach ($failure in $verifyFailures) {
                    Write-StatusLog "  $failure" -Level Error
                }
                throw "Verification failed for $($verifyFailures.Count) value(s). Refusing to commit a partially-written image. Use -Discard to test, or investigate the failures above."
            }
            Write-StatusLog "Registry readback passed for all $($catalog.Count) SOFTWARE values (+ DisableWpbtExecution value present; WPBT suppression UNVERIFIED/readback!=behavior)." -Level Success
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
            if ($true) {
                $script:CommitAttempted = $true
                Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @('/Unmount-Image', "/MountDir:`"$($script:MountDirPath)`"", '/Commit', '/CheckIntegrity') -Description 'DISM /Unmount-Image /Commit'
                $script:Committed = $true
                $script:CommitAttempted = $false
                $script:Mounted = $false
                Write-StatusLog 'Changes committed to WIM.' -Level Success
            }
        }
        else {
            $reason = if ($WhatIfPreference) { 'WhatIf' } else { '-Discard' }
            if ($true) {
                $script:DiscardAttempted = $true
                Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @('/Unmount-Image', "/MountDir:`"$($script:MountDirPath)`"", '/Discard') -Description 'DISM /Unmount-Image /Discard'
                $script:Mounted = $false
                $script:DiscardAttempted = $false
                Write-StatusLog 'DISM reported successful discard; verify the WIM before use.' -Level Success
            }
        }
    }

    # Remove only an empty directory created by this script.
    if ($script:MountDirCreatedByScript -and (Test-Path -LiteralPath $script:MountDirPath)) {
        [System.IO.Directory]::Delete($script:MountDirPath, $false)
        Write-StatusLog "Removed temporary mount directory '$($script:MountDirPath)'."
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
        if ($script:Mounted -and -not $script:CommitAttempted -and -not $script:DiscardAttempted -and -not ($script:SystemHiveLoaded -or $script:SoftwareHiveLoaded)) {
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
        if (-not [string]::IsNullOrEmpty($script:MountDirPath) -and $script:MountDirCreatedByScript -and -not $script:Mounted -and -not $script:MountAttempted) {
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
    }
    catch {
        $script:ExitCode = 1
        Write-StatusLog "Cleanup warning: $($_.Exception.Message)" -Level Warning
    }
}

exit $script:ExitCode
