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
            param([string] $Name, [string] $Target, [object[]] $Observations)
            $document = [ordered]@{
                schema_version = 'firmware-observation/1.0'
                firmware_target = [ordered]@{ FirmwareTargetId = $Target; FirmwareRevision = 'r1'; ObservationEpoch = 'InitialObservation' }
                observations = @($Observations)
            }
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
