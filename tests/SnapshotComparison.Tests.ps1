<#
.SYNOPSIS
    Host-side firmware snapshot comparison on Windows PowerShell 5.1.

.DESCRIPTION
    Compares synthetic firmware-observation/1.0 documents; reads no firmware.
    Covers the function, the script entry point and its exit codes. Writes only
    under TestDrive.

    Invoke-Pester -Path tests/SnapshotComparison.Tests.ps1 -CI
#>
$ErrorActionPreference = 'Stop'

$global:ScRepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
$global:ScScript = Join-Path $global:ScRepoRoot 'WIM-Servicer-2.0.0.ps1'

Describe 'offline snapshot comparison' {
    BeforeAll {
        . $global:ScScript

        function New-ScSnapshot {
            param([string] $Name, [string] $Target, [object[]] $Observations, [string] $TimeUtc = '', [string[]] $Inaccessible = @(), [string] $Revision = 'r1')
            $document = [ordered]@{
                schema_version = 'firmware-observation/1.0'
                firmware_target = [ordered]@{ FirmwareTargetId = $Target; FirmwareRevision = $Revision; ObservationEpoch = 'InitialObservation' }
                observations = @($Observations)
            }
            if ($TimeUtc) { $document.firmware_target['ObservationTimeUtc'] = $TimeUtc }
            if ($Inaccessible.Count -gt 0) { $document['coverage_dimensions'] = [ordered]@{ InaccessibleScope = $Inaccessible } }
            $path = Join-Path $TestDrive $Name
            [System.IO.File]::WriteAllText($path, ($document | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
            return [pscustomobject]@{ Path = $path; Sha256 = (Get-ServicerFileHash -Path $path) }
        }
        function New-ScObservation {
            param([string] $VariableName, [string] $Presence)
            return [ordered]@{ VariableIdentity = [ordered]@{ NamespaceId = 'ns'; ExactVariableName = $VariableName }; PresenceObservation = $Presence; AccessResult = 'Success' }
        }

        $global:ScBaseline = New-ScSnapshot -Name 'baseline.json' -Target 'T1' -Observations @(
            (New-ScObservation -VariableName 'Kept' -Presence 'Present'),
            (New-ScObservation -VariableName 'Gone' -Presence 'Present'),
            (New-ScObservation -VariableName 'Flips' -Presence 'Present'),
            (New-ScObservation -VariableName 'case' -Presence 'Present'))
        $global:ScCurrent = New-ScSnapshot -Name 'current.json' -Target 'T1' -Observations @(
            (New-ScObservation -VariableName 'Kept' -Presence 'Present'),
            (New-ScObservation -VariableName 'Flips' -Presence 'NotObservedInProviderScope'),
            (New-ScObservation -VariableName 'Case' -Presence 'Present'))
        $global:ScOther = New-ScSnapshot -Name 'other.json' -Target 'T2' -Observations @()
    }

    It 'classifies each variable, comparing names case-sensitively' {
        $result = Invoke-OfflineSnapshotComparison -BaselinePath $global:ScBaseline.Path -BaselineSha256 $global:ScBaseline.Sha256 `
            -CurrentPath $global:ScCurrent.Path -CurrentSha256 $global:ScCurrent.Sha256
        $result.compatibility_status | Should -Be 'Compatible'
        $byName = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
        foreach ($diff in $result.variable_diffs) { $byName[$diff.ExactVariableName] = $diff.Classification }
        $byName.Count | Should -Be 5
        $byName['Kept'] | Should -Be 'Unchanged'
        $byName['Gone'] | Should -Be 'NoLongerObserved'
        $byName['Flips'] | Should -Be 'UnexpectedChange'
        $byName['case'] | Should -Be 'NoLongerObserved'
        $byName['Case'] | Should -Be 'NewlyObserved'
    }

    It 'reports changed data, attributes and access, and a consumed BootNext' {
        $guid = '{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}'
        function New-ScVariable {
            param([string] $VariableName, [string] $Presence = 'Present', [string] $Value = 'a', [int] $Length = 4, [int] $Attributes = 7)
            return [ordered]@{
                VariableIdentity = [ordered]@{ NamespaceId = '{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}'; ExactVariableName = $VariableName }
                PresenceObservation = $Presence; AccessResult = 'Success'; PermittedObservedValue = $Value
                ObservedDataLength = $Length; ObservedAttributes = [ordered]@{ raw = $Attributes }; Classification = 'boot-critical'
            }
        }
        $baseline = New-ScSnapshot -Name 'deep-base.json' -Target 'T1' -TimeUtc '2026-12-01T00:00:00Z' -Observations @(
            (New-ScVariable 'Same'), (New-ScVariable 'DataChanged'), (New-ScVariable 'SizeChanged'),
            (New-ScVariable 'FlagsChanged'), (New-ScVariable 'Unreadable'), (New-ScVariable 'BootNext'))
        $current = New-ScSnapshot -Name 'deep-curr.json' -Target 'T1' -TimeUtc '2026-12-02T00:00:00Z' -Inaccessible @("${guid}:Unreadable") -Observations @(
            (New-ScVariable 'Same'), (New-ScVariable 'DataChanged' -Value 'b'), (New-ScVariable 'SizeChanged' -Length 8),
            (New-ScVariable 'FlagsChanged' -Attributes 6), (New-ScVariable 'BootNext' -Presence 'NotObservedInProviderScope'))

        $result = Invoke-OfflineSnapshotComparison -BaselinePath $baseline.Path -BaselineSha256 $baseline.Sha256 `
            -CurrentPath $current.Path -CurrentSha256 $current.Sha256
        $result.compatibility_status | Should -Be 'Compatible'
        $byName = @{}
        foreach ($diff in $result.variable_diffs) { $byName[$diff.ExactVariableName] = $diff.Classification }
        $byName['Same'] | Should -Be 'Unchanged'
        $byName['DataChanged'] | Should -Be 'UnexpectedChange'
        $byName['SizeChanged'] | Should -Be 'UnexpectedChange'
        $byName['FlagsChanged'] | Should -Be 'UnexpectedChange'
        $byName['Unreadable'] | Should -Be 'AccessChanged'
        $byName['BootNext'] | Should -Be 'ExpectedChange'
        @($result.boot_integrity_assessment.UnexpectedChanges).Count | Should -Be 3
    }

    It 'classifies by presence when both queries succeeded, using the access results the inventory writes' {
        # GetFirmwareEnvironmentVariableEx error 203 is recorded as VariableNotObserved.
        function New-ScQuery {
            param([string] $VariableName, [bool] $Present)
            return [ordered]@{
                VariableIdentity = [ordered]@{ NamespaceId = '{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}'; ExactVariableName = $VariableName }
                PresenceObservation = $(if ($Present) { 'Present' } else { 'NotObservedInProviderScope' })
                AccessResult = $(if ($Present) { 'Success' } else { 'VariableNotObserved' })
            }
        }
        $baseline = New-ScSnapshot -Name 'q-base.json' -Target 'T1' -Observations @((New-ScQuery 'BootNext' $true), (New-ScQuery 'Timeout' $true))
        $current = New-ScSnapshot -Name 'q-curr.json' -Target 'T1' -Observations @((New-ScQuery 'BootNext' $false), (New-ScQuery 'Timeout' $false))
        $byName = @{}
        foreach ($diff in (Invoke-OfflineSnapshotComparison -BaselinePath $baseline.Path -BaselineSha256 $baseline.Sha256 `
                    -CurrentPath $current.Path -CurrentSha256 $current.Sha256).variable_diffs) { $byName[$diff.ExactVariableName] = $diff.Classification }
        $byName['BootNext'] | Should -Be 'ExpectedChange'
        $byName['Timeout'] | Should -Be 'UnexpectedChange'
    }

    It 'reports a variable that came back as Reappeared, only with a prior snapshot that had it' {
        $prior = New-ScSnapshot -Name 'r-prior.json' -Target 'T1' -TimeUtc '2026-12-01T00:00:00Z' -Observations @((New-ScObservation -VariableName 'Back' -Presence 'Present'))
        $baseline = New-ScSnapshot -Name 'r-base.json' -Target 'T1' -TimeUtc '2026-12-02T00:00:00Z' -Observations @(
            (New-ScObservation -VariableName 'Back' -Presence 'NotObservedInProviderScope'), (New-ScObservation -VariableName 'Fresh' -Presence 'NotObservedInProviderScope'))
        $current = New-ScSnapshot -Name 'r-curr.json' -Target 'T1' -TimeUtc '2026-12-03T00:00:00Z' -Observations @(
            (New-ScObservation -VariableName 'Back' -Presence 'Present'), (New-ScObservation -VariableName 'Fresh' -Presence 'Present'))
        $compare = @{ BaselinePath = $baseline.Path; BaselineSha256 = $baseline.Sha256; CurrentPath = $current.Path; CurrentSha256 = $current.Sha256 }

        $without = Invoke-OfflineSnapshotComparison @compare
        @($without.variable_diffs | Where-Object { $_.Classification -eq 'Reappeared' }).Count | Should -Be 0
        $without.Contains('prior_snapshot_sha256') | Should -BeFalse

        $with = Invoke-OfflineSnapshotComparison @compare -PriorPath $prior.Path -PriorSha256 $prior.Sha256
        $byName = @{}
        foreach ($diff in $with.variable_diffs) { $byName[$diff.ExactVariableName] = $diff.Classification }
        $byName['Back'] | Should -Be 'Reappeared'
        $byName['Fresh'] | Should -Be 'UnexpectedChange'
        @($with.boot_integrity_assessment.UnexpectedChanges) | Should -Contain 'ns:Back'
        $with.prior_snapshot_sha256 | Should -Be $prior.Sha256.ToLowerInvariant()

        { Invoke-OfflineSnapshotComparison @compare -PriorPath $global:ScOther.Path -PriorSha256 $global:ScOther.Sha256 } | Should -Throw '*IncompatibleTarget*'
        { Invoke-OfflineSnapshotComparison @compare -PriorPath $current.Path -PriorSha256 $current.Sha256 } | Should -Throw '*newer than the baseline*'
        { Invoke-OfflineSnapshotComparison @compare -PriorSha256 $prior.Sha256 } | Should -Throw '*without -PriorObservation*'
    }

    It 'calls a variable one side never queried CoverageChanged, not new or gone' {
        function New-ScScoped {
            param([string] $Name, [string[]] $Queried, [object[]] $Observations)
            $document = [ordered]@{
                schema_version = 'firmware-observation/1.0'
                firmware_target = [ordered]@{ FirmwareTargetId = 'T1'; FirmwareRevision = 'r1'; ObservationEpoch = 'PostRestart' }
                coverage_dimensions = [ordered]@{ SuccessfullyQueriedScope = $Queried; InaccessibleScope = @(); ExcludedSensitiveScope = @() }
                observations = @($Observations)
            }
            $path = Join-Path $TestDrive $Name
            [System.IO.File]::WriteAllText($path, ($document | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
            return [pscustomobject]@{ Path = $path; Sha256 = (Get-ServicerFileHash -Path $path) }
        }
        $baseline = New-ScScoped -Name 'c-base.json' -Queried @('ns:Kept', 'ns:Old') -Observations @(
            (New-ScObservation -VariableName 'Kept' -Presence 'Present'), (New-ScObservation -VariableName 'Old' -Presence 'Present'))
        $current = New-ScScoped -Name 'c-curr.json' -Queried @('ns:Kept', 'ns:Added') -Observations @(
            (New-ScObservation -VariableName 'Kept' -Presence 'Present'), (New-ScObservation -VariableName 'Added' -Presence 'Present'))
        $byName = @{}
        foreach ($diff in (Invoke-OfflineSnapshotComparison -BaselinePath $baseline.Path -BaselineSha256 $baseline.Sha256 `
                    -CurrentPath $current.Path -CurrentSha256 $current.Sha256).variable_diffs) { $byName[$diff.ExactVariableName] = $diff.Classification }
        $byName['Kept'] | Should -Be 'Unchanged'
        $byName['Old'] | Should -Be 'CoverageChanged'
        $byName['Added'] | Should -Be 'CoverageChanged'
    }

    It 'marks a current snapshot older than its baseline as stale (negative control)' {
        $older = New-ScSnapshot -Name 'older.json' -Target 'T1' -TimeUtc '2026-12-01T00:00:00Z' -Observations @()
        $newer = New-ScSnapshot -Name 'newer.json' -Target 'T1' -TimeUtc '2026-12-02T00:00:00Z' -Observations @()
        (Invoke-OfflineSnapshotComparison -BaselinePath $newer.Path -BaselineSha256 $newer.Sha256 `
                -CurrentPath $older.Path -CurrentSha256 $older.Sha256).compatibility_status | Should -Be 'StaleObservation'
        (Invoke-OfflineSnapshotComparison -BaselinePath $older.Path -BaselineSha256 $older.Sha256 `
                -CurrentPath $newer.Path -CurrentSha256 $newer.Sha256).compatibility_status | Should -Be 'Compatible'
    }

    It 'keeps equal names in different namespaces apart and reports a firmware revision change' {
        function New-ScNamed {
            param([string] $Namespace, [string] $Presence)
            return [ordered]@{ VariableIdentity = [ordered]@{ NamespaceId = $Namespace; ExactVariableName = 'Dup' }; PresenceObservation = $Presence; AccessResult = 'Success' }
        }
        $baseline = New-ScSnapshot -Name 'ns-base.json' -Target 'T1' -Observations @((New-ScNamed 'ns-a' 'Present'), (New-ScNamed 'ns-b' 'Present'))
        $current = New-ScSnapshot -Name 'ns-curr.json' -Target 'T1' -Revision 'r2' -Observations @((New-ScNamed 'ns-a' 'Present'), (New-ScNamed 'ns-b' 'NotObservedInProviderScope'))
        $result = Invoke-OfflineSnapshotComparison -BaselinePath $baseline.Path -BaselineSha256 $baseline.Sha256 `
            -CurrentPath $current.Path -CurrentSha256 $current.Sha256
        $result.compatibility_status | Should -Be 'RevisionChanged'
        $byNamespace = @{}
        foreach ($diff in $result.variable_diffs) { $byNamespace[$diff.NamespaceId] = $diff.Classification }
        $byNamespace.Count | Should -Be 2
        $byNamespace['ns-a'] | Should -Be 'Unchanged'
        $byNamespace['ns-b'] | Should -Be 'UnexpectedChange'
    }

    It 'refuses a snapshot that does not match its SHA-256' {
        { Invoke-OfflineSnapshotComparison -BaselinePath $global:ScBaseline.Path -BaselineSha256 ('0' * 64) `
                -CurrentPath $global:ScCurrent.Path -CurrentSha256 $global:ScCurrent.Sha256 } | Should -Throw '*SnapshotHashMismatch*'
    }

    It 'refuses a different firmware target unless labelled cross-platform' {
        { Invoke-OfflineSnapshotComparison -BaselinePath $global:ScBaseline.Path -BaselineSha256 $global:ScBaseline.Sha256 `
                -CurrentPath $global:ScOther.Path -CurrentSha256 $global:ScOther.Sha256 } | Should -Throw '*IncompatibleTarget*'
        $labelled = Invoke-OfflineSnapshotComparison -BaselinePath $global:ScBaseline.Path -BaselineSha256 $global:ScBaseline.Sha256 `
            -CurrentPath $global:ScOther.Path -CurrentSha256 $global:ScOther.Sha256 -CrossPlatformComparison
        $labelled.compatibility_status | Should -Be 'IncompatibleTarget'
        $labelled.cross_platform_comparison | Should -BeTrue
    }

    It 'creates report files only once' {
        $path = Join-Path $TestDrive 'once.json'
        Write-NewReportFile -Path $path -Json '{}' | Should -Be $path
        { Write-NewReportFile -Path $path -Json '[]' } | Should -Throw '*ParamError*'
        [System.IO.File]::ReadAllText($path) | Should -Be '{}'
    }

    It 'the script entry point writes a report once and exits 10 on refusal' {
        $report = Join-Path $TestDrive 'comparison.json'
        $arguments = '-NoProfile -NonInteractive -File "{0}" -BaselineObservation "{1}" -BaselineObservationHash {2} -CurrentObservation "{3}" -CurrentObservationHash {4} -ComparisonReportPath "{5}"' -f `
            $global:ScScript, $global:ScBaseline.Path, $global:ScBaseline.Sha256, $global:ScCurrent.Path, $global:ScCurrent.Sha256, $report
        $run = Start-Process -FilePath 'powershell.exe' -ArgumentList $arguments -Wait -PassThru -NoNewWindow
        $run.ExitCode | Should -Be 0
        $document = [System.IO.File]::ReadAllText($report) | ConvertFrom-Json
        $document.schema_version | Should -Be 'firmware-comparison/1.0'
        @($document.variable_diffs).Count | Should -Be 5
        $python = @(Get-Command -Name python -CommandType Application -ErrorAction SilentlyContinue)
        if ($env:GITHUB_ACTIONS) { $python.Count | Should -BeGreaterThan 0 -Because 'CI must check the report schema' }
        if ($python.Count -gt 0) {
            $check = & $python[0].Source (Join-Path $global:ScRepoRoot 'tools\schema_check.py') (Join-Path $global:ScRepoRoot 'schemas\firmware-comparison.schema.json') $report 2>&1 | Out-String
            $LASTEXITCODE | Should -Be 0 -Because $check
        }
        $again = Start-Process -FilePath 'powershell.exe' -ArgumentList $arguments -Wait -PassThru -NoNewWindow
        $again.ExitCode | Should -Be 10
    }
}
