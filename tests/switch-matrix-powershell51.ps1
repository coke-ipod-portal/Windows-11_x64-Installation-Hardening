$ErrorActionPreference = 'Stop'
# Switch-combination matrix (-WhatIf only). Every case runs the servicer in a child Windows
# PowerShell 5.1 process against a DISM-captured synthetic WIM. -WhatIf never mounts, writes,
# or touches firmware, so each case asserts: the expected exit code and marker text, the WIM
# hash unchanged, no new file under the work root, and no firmware pre-state line.
# Source-contract and preview checks only. Real mounts, commits and firmware writes are NOT
# covered here (UNEXECUTED; see docs/stress-test-round7.md).

$scriptPath = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\WIM-Servicer-2.0.0.ps1'))
if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) { throw "Product script not found: $scriptPath" }

$workRoot = Join-Path $env:TEMP ('WIM Servicer Matrix ' + [guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $workRoot) { throw "Refusing to reuse non-unique matrix directory: $workRoot" }
$sourceRoot = Join-Path $workRoot 'source files'
$wimPath = Join-Path $workRoot 'matrix image.wim'
$workingCopyPath = Join-Path $workRoot 'matrix working copy.wim'
$childPowerShell = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
$previewMarker = 'Preview only: no log, backup, directory, mount or registry writes.'

function Invoke-MatrixChild {
    param(
        [Parameter(Mandatory = $true)] [string] $Executable,
        [Parameter(Mandatory = $true)] [string[]] $Arguments
    )
    $savedPreference = $ErrorActionPreference
    try {
        # Windows PowerShell 5.1 turns native stderr into ErrorRecords; Continue lets refusals reach the assertions.
        $ErrorActionPreference = 'Continue'
        $captured = @(& $Executable @Arguments 2>&1 | ForEach-Object { $_.ToString() })
        $exitCode = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = $savedPreference }
    $output = $captured -join "`n"
    return [pscustomobject]@{ ExitCode = $exitCode; Output = $output; ComparableOutput = ($output -replace '\s+', ' ') }
}

function Invoke-MatrixCommand {
    # -Command lets a switch carry an explicit value (see tests/preview-powershell51.ps1).
    param(
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary] $Parameters
    )
    $scriptLiteral = "'" + $scriptPath.Replace("'", "''") + "'"
    $parts = @('&', $scriptLiteral, '-WhatIf')
    foreach ($key in $Parameters.Keys) {
        $value = $Parameters[$key]
        if ($value -is [bool]) {
            $parts += ('-{0}:${1}' -f $key, $value.ToString().ToLowerInvariant())
        }
        elseif ($value -is [array]) {
            $items = @($value | ForEach-Object { "'" + ([string]$_).Replace("'", "''") + "'" })
            $parts += ('-{0} {1}' -f $key, ($items -join ','))
        }
        else {
            $parts += ('-{0} {1}' -f $key, ("'" + ([string]$value).Replace("'", "''") + "'"))
        }
    }
    return Invoke-MatrixChild -Executable $childPowerShell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-Command', ($parts -join ' '))
}

function Get-MatrixTreeSnapshot {
    param([Parameter(Mandatory = $true)] [string] $Root)
    return @(Get-ChildItem -LiteralPath $Root -Recurse -Force -ErrorAction Stop |
        ForEach-Object { $_.FullName.Substring($Root.Length) + '|' + $(if ($_.PSIsContainer) { 'dir' } else { [string]$_.Length }) } |
        Sort-Object)
}

function Assert-MatrixCase {
    # Pure assertion: used by the cases and by the negative controls below.
    param(
        [Parameter(Mandatory = $true)] [string] $Name,
        [Parameter(Mandatory = $true)] [string] $Expect,
        [Parameter(Mandatory = $true)] [int] $ExitCode,
        [Parameter(Mandatory = $true)] [string] $ComparableOutput,
        [string] $Marker = '',
        [string] $BeforeWimHash,
        [string] $AfterWimHash,
        [string[]] $BeforeTree,
        [string[]] $AfterTree
    )
    if ($BeforeWimHash -cne $AfterWimHash) { throw "[$Name] preview changed the WIM hash." }
    if (@(Compare-Object -ReferenceObject @($BeforeTree) -DifferenceObject @($AfterTree)).Count -ne 0) {
        throw "[$Name] preview created or removed files under the work root."
    }
    if ($ComparableOutput.IndexOf('A-001 pre-state', [System.StringComparison]::Ordinal) -ge 0) {
        throw "[$Name] firmware was read on a preview path (A-001 pre-state line present)."
    }
    if ($Expect -eq 'Pass') {
        if ($ExitCode -ne 0) { throw "[$Name] expected success, got exit $ExitCode." }
        if ($ComparableOutput.IndexOf($previewMarker, [System.StringComparison]::Ordinal) -lt 0) { throw "[$Name] preview completion marker absent." }
    }
    elseif ($Expect -eq 'Refuse') {
        if ($ExitCode -eq 0) { throw "[$Name] expected refusal, got exit 0." }
    }
    else { throw "[$Name] unknown expectation '$Expect'." }
    if ($Marker -and ($ComparableOutput.IndexOf($Marker, [System.StringComparison]::Ordinal) -lt 0)) {
        throw "[$Name] expected marker not found: $Marker"
    }
}

# --- Negative controls: the assertion must reject a wrong exit code, a changed WIM, and a created file.
$controlsRejected = 0
$controls = @(
    @{ Expect = 'Pass'; ExitCode = 1; Output = $previewMarker; Hash = 'a'; Tree = @('x') },
    @{ Expect = 'Refuse'; ExitCode = 0; Output = ''; Hash = 'a'; Tree = @('x') },
    @{ Expect = 'Pass'; ExitCode = 0; Output = $previewMarker; Hash = 'b'; Tree = @('x') },
    @{ Expect = 'Pass'; ExitCode = 0; Output = $previewMarker; Hash = 'a'; Tree = @('y') }
)
foreach ($control in $controls) {
    try {
        Assert-MatrixCase -Name 'control' -Expect $control.Expect -ExitCode $control.ExitCode -ComparableOutput $control.Output `
            -BeforeWimHash 'a' -AfterWimHash $control.Hash -BeforeTree @('x') -AfterTree $control.Tree
    }
    catch { $controlsRejected++ }
}
if ($controlsRejected -ne $controls.Count) { throw "Matrix negative controls: only $controlsRejected of $($controls.Count) bad outcomes were rejected." }
Write-Host "Matrix negative controls passed: $controlsRejected of $($controls.Count) bad outcomes rejected."

try {
    New-Item -ItemType Directory -Path $workRoot -Force | Out-Null
    New-Item -ItemType Directory -Path $sourceRoot -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $sourceRoot 'fixture.txt'), 'synthetic disposable image fixture')
    $dismExe = Join-Path $env:WINDIR 'System32\dism.exe'
    & $dismExe '/Capture-Image' "/ImageFile:$wimPath" "/CaptureDir:$sourceRoot" '/Name:Disposable Matrix Fixture' '/Compress:fast' '/CheckIntegrity' 2>&1 | Out-Host
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $wimPath -PathType Leaf)) { throw "DISM fixture capture failed (exit $LASTEXITCODE)." }

    $wimHash = (Get-FileHash -LiteralPath $wimPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $treeBefore = Get-MatrixTreeSnapshot -Root $workRoot

    # Every switch the script declares, read from its own parameter metadata (never a hand list).
    # Parameter-set membership: only OfflineImage and set-less switches apply to a preview.
    $common = @('Verbose', 'Debug', 'ErrorAction', 'WarningAction', 'InformationAction', 'ErrorVariable', 'WarningVariable', 'InformationVariable', 'OutVariable', 'OutBuffer', 'PipelineVariable', 'WhatIf', 'Confirm')
    # Handled as named cases below, not as singles.
    $named = @('KitchenSink', 'DeleteDeviceLinkFirmware', 'AuthorizeFirmwareDelete', 'Force')
    $info = Get-Command -Name $scriptPath -ErrorAction Stop
    $switchNames = @($info.Parameters.Values |
        Where-Object { $_.ParameterType -eq [System.Management.Automation.SwitchParameter] -and ($common -notcontains $_.Name) -and ($named -notcontains $_.Name) -and (@($_.ParameterSets.Keys) -contains 'OfflineImage' -or @($_.ParameterSets.Keys) -contains '__AllParameterSets') } |
        ForEach-Object { $_.Name } | Sort-Object)
    if ($switchNames.Count -lt 20) { throw "Parameter metadata yielded only $($switchNames.Count) switches; expected the full opt-in set." }
    Write-Host "Matrix: $($switchNames.Count) single switches discovered from parameter metadata."

    $base = [ordered]@{ ImageFile = $wimPath; Index = '1'; WorkingCopyPath = $workingCopyPath; Confirm = $false }
    $cases = New-Object System.Collections.ArrayList
    function Add-Case([string] $Name, [string] $Expect, [System.Collections.IDictionary] $Extra, [string] $Marker = '', [bool] $NoWorkingCopy = $false) {
        $p = [ordered]@{}
        foreach ($k in $base.Keys) { if (-not ($NoWorkingCopy -and $k -eq 'WorkingCopyPath')) { $p[$k] = $base[$k] } }
        foreach ($k in $Extra.Keys) { $p[$k] = $Extra[$k] }
        [void]$cases.Add(@{ Name = $Name; Expect = $Expect; Parameters = $p; Marker = $Marker })
    }

    # 1. Each single switch previews cleanly.
    foreach ($switch in $switchNames) { Add-Case "single:$switch" 'Pass' ([ordered]@{ $switch = $true }) }

    # 2. -KitchenSink (expansion and its firmware component).
    Add-Case 'kitchen:alone' 'Pass' ([ordered]@{ KitchenSink = $true }) 'KitchenSink enabled maximum explicit opt-ins'
    Add-Case 'kitchen:skip-hardening' 'Pass' ([ordered]@{ KitchenSink = $true; SkipHardening = $true })
    Add-Case 'kitchen:discard' 'Pass' ([ordered]@{ KitchenSink = $true; Discard = $true })
    Add-Case 'kitchen:explicit-opt-out' 'Pass' ([ordered]@{ KitchenSink = $true; EnableWorkplacePageHide = $false })
    Add-Case 'kitchen:no-working-copy-preview' 'Pass' ([ordered]@{ KitchenSink = $true }) '' $true
    Add-Case 'kitchen:authority-without-scope' 'Refuse' ([ordered]@{ KitchenSink = $true; AuthorizeFirmwareDelete = $true }) 'requires -FirmwareDeleteScope'
    Add-Case 'kitchen:scope-without-authority' 'Pass' ([ordered]@{ KitchenSink = $true; FirmwareDeleteScope = @('DeviceLinkId') }) 'DeleteDeviceLinkFirmware component is skipped'
    Add-Case 'kitchen:authority-and-scope' 'Pass' ([ordered]@{ KitchenSink = $true; AuthorizeFirmwareDelete = $true; FirmwareDeleteScope = @('DeviceLinkId') }) 'Would stage the A-001 firmware deletion'

    # 3. Firmware component, explicit switches.
    Add-Case 'fw:delete-alone' 'Refuse' ([ordered]@{ DeleteDeviceLinkFirmware = $true }) 'requires -AuthorizeFirmwareDelete'
    Add-Case 'fw:delete-authority-no-scope' 'Refuse' ([ordered]@{ DeleteDeviceLinkFirmware = $true; AuthorizeFirmwareDelete = $true }) 'requires -FirmwareDeleteScope'
    Add-Case 'fw:delete-scope-no-authority' 'Refuse' ([ordered]@{ DeleteDeviceLinkFirmware = $true; FirmwareDeleteScope = @('DeviceLinkId') }) 'requires -AuthorizeFirmwareDelete'
    Add-Case 'fw:orphan-authority' 'Refuse' ([ordered]@{ AuthorizeFirmwareDelete = $true; FirmwareDeleteScope = @('DeviceLinkId') }) 'require -DeleteDeviceLinkFirmware'
    Add-Case 'fw:orphan-scope' 'Refuse' ([ordered]@{ FirmwareDeleteScope = @('DeviceLinkId') }) 'require -DeleteDeviceLinkFirmware'
    Add-Case 'fw:valid-single' 'Pass' ([ordered]@{ DeleteDeviceLinkFirmware = $true; AuthorizeFirmwareDelete = $true; StageFirstBootPayload = $true; FirmwareDeleteScope = @('DeviceLinkId') }) 'Would stage the A-001 firmware deletion'
    Add-Case 'fw:delete-without-stage' 'Refuse' ([ordered]@{ DeleteDeviceLinkFirmware = $true; AuthorizeFirmwareDelete = $true; FirmwareDeleteScope = @('DeviceLinkId') }) 'firmware deletion runs on the target device only'
    Add-Case 'fw:valid-forced-flag' 'Pass' ([ordered]@{ DeleteDeviceLinkFirmware = $true; AuthorizeFirmwareDelete = $true; StageFirstBootPayload = $true; FirmwareDeleteScope = @('FORCED_NETWORK_FLAG') }) 'Would stage the A-001 firmware deletion'
    Add-Case 'fw:unknown-name' 'Refuse' ([ordered]@{ DeleteDeviceLinkFirmware = $true; AuthorizeFirmwareDelete = $true; FirmwareDeleteScope = @('NotAVariable') }) 'not in the A-001 allow-list'
    Add-Case 'fw:mis-cased-name' 'Refuse' ([ordered]@{ DeleteDeviceLinkFirmware = $true; AuthorizeFirmwareDelete = $true; FirmwareDeleteScope = @('deviceLinkId') }) 'not in the A-001 allow-list'
    Add-Case 'fw:duplicate-name' 'Refuse' ([ordered]@{ DeleteDeviceLinkFirmware = $true; AuthorizeFirmwareDelete = $true; FirmwareDeleteScope = @('DeviceLinkId', 'DeviceLinkId') }) 'duplicate firmware variable'

    # 4. Other refusals reachable under -WhatIf.
    Add-Case 'force-refused' 'Refuse' ([ordered]@{ Force = $true }) '-Force is no longer supported'
    Add-Case 'index-zero-preview' 'Refuse' ([ordered]@{ Index = '0' }) 'Preview requires -Index with a positive value'
    Add-Case 'preview-no-working-copy' 'Pass' @{} '' $true

    $results = New-Object System.Collections.ArrayList
    foreach ($case in $cases) {
        $run = Invoke-MatrixCommand -Parameters $case.Parameters
        $treeAfter = Get-MatrixTreeSnapshot -Root $workRoot
        $wimAfter = (Get-FileHash -LiteralPath $wimPath -Algorithm SHA256 -ErrorAction Stop).Hash
        Assert-MatrixCase -Name $case.Name -Expect $case.Expect -ExitCode $run.ExitCode -ComparableOutput $run.ComparableOutput `
            -Marker $case.Marker -BeforeWimHash $wimHash -AfterWimHash $wimAfter -BeforeTree $treeBefore -AfterTree $treeAfter
        [void]$results.Add($case.Name)
    }
    Write-Host "Switch matrix passed: $($results.Count) cases (previews only; no mount, commit or firmware write)."
}
finally {
    if (Test-Path -LiteralPath $workRoot) { Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue }
}
