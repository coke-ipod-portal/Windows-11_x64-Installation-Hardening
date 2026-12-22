<#
.SYNOPSIS
    Runtime contracts for the post-setup verification kit on Windows PowerShell 5.1.

.DESCRIPTION
    Stages the kit into a TestDrive image root, runs the emitted
    Verify-AfterSetup.cmd against real registry values on this machine, and
    judges its output with the servicer. Creates and removes only the
    WimServicerCiTest keys under HKLM (SOFTWARE and SYSTEM\CurrentControlSet\Control)
    and HKCU. Requires an elevated host.

    Invoke-Pester -Path tests/VerificationKit.Tests.ps1 -CI
#>
$ErrorActionPreference = 'Stop'

$global:VkRepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
$global:VkScript = Join-Path $global:VkRepoRoot 'WIM-Servicer-2.0.0.ps1'

Describe 'post-setup verification kit (live registry, emitted collector)' {
    BeforeAll {
        . $global:VkScript
        $global:VkMachineKey = 'HKLM:\SOFTWARE\Policies\Microsoft\WimServicerCiTest'
        $global:VkUserKey = 'HKCU:\Software\Policies\Microsoft\WimServicerCiTest'
        $global:VkSystemKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\WimServicerCiTest'
        New-Item -Path $global:VkMachineKey -Force | Out-Null
        New-Item -Path $global:VkUserKey -Force | Out-Null
        New-Item -Path $global:VkSystemKey -Force | Out-Null
        New-ItemProperty -Path $global:VkSystemKey -Name Start -PropertyType DWord -Value 2 -Force | Out-Null
        New-ItemProperty -Path $global:VkMachineKey -Name Flag -PropertyType DWord -Value 1 -Force | Out-Null
        New-ItemProperty -Path $global:VkMachineKey -Name Wrong -PropertyType DWord -Value 6 -Force | Out-Null
        New-ItemProperty -Path $global:VkMachineKey -Name Text -PropertyType String -Value 'a\b "c"' -Force | Out-Null
        New-ItemProperty -Path $global:VkUserKey -Name UserFlag -PropertyType DWord -Value 0 -Force | Out-Null
        # Offline SYSTEM writes name ControlSet001; the running system is judged on CurrentControlSet.
        $values = @(
            @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\WimServicerCiTest'; Name = 'Flag'; Type = 'REG_DWORD'; Desired = 1 },
            @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\WimServicerCiTest'; Name = 'Text'; Type = 'REG_SZ'; Desired = 'a\b "c"' },
            @{ Hive = 'HKCU'; Path = 'Software\Policies\Microsoft\WimServicerCiTest'; Name = 'UserFlag'; Type = 'REG_DWORD'; Desired = 0 },
            @{ Hive = 'SYSTEM'; Path = 'ControlSet001\Control\WimServicerCiTest'; Name = 'Start'; Type = 'REG_DWORD'; Desired = 2 },
            @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\WimServicerCiTest'; Name = 'Wrong'; Type = 'REG_DWORD'; Desired = 5 },
            @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\WimServicerCiTest'; Name = 'Absent'; Type = 'REG_DWORD'; Desired = 1 },
            @{ Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\WimServicerCiAbsentKey'; Name = 'X'; Type = 'REG_DWORD'; Desired = 1 }
        )
        $root = Join-Path $TestDrive 'image'
        New-Item -ItemType Directory -Path (Join-Path $root 'Windows') -Force | Out-Null
        $global:VkStaged = New-WimServicerFirstBootPayload -ImageRoot $root -ServicerSha256 ('ab' * 32) -VerifyValues $values -Confirm:$false
        $global:VkEvidence = Join-Path $TestDrive 'evidence'
        $global:VkAuditOut = Join-Path $TestDrive 'audit-only'
        $run = Start-Process -FilePath $env:ComSpec -ArgumentList ('/d /c call "{0}" "{1}"' -f $global:VkStaged.VerifyCmdPath, $global:VkEvidence) -Wait -PassThru -NoNewWindow
        $global:VkCollectorExit = $run.ExitCode
    }

    AfterAll {
        foreach ($key in @($global:VkMachineKey, $global:VkUserKey, $global:VkSystemKey)) {
            if ($key -and (Test-Path -LiteralPath $key)) { Remove-Item -LiteralPath $key -Recurse -Force }
        }
    }

    It '/audit prints the commands and writes nothing' {
        $run = Start-Process -FilePath $env:ComSpec -ArgumentList ('/d /c call "{0}" /audit "{1}"' -f $global:VkStaged.VerifyCmdPath, $global:VkAuditOut) -Wait -PassThru -NoNewWindow
        $run.ExitCode | Should -Be 0
        Test-Path -LiteralPath $global:VkAuditOut | Should -BeFalse
    }

    It 'collector exits 2 when one key cannot be exported and still completes' {
        $global:VkStaged.VerifyValueCount | Should -Be 7
        $global:VkCollectorExit | Should -Be 2
        foreach ($name in @('complete.txt', 'results.txt', 'bcdedit.txt', 'ver.txt', 'WimServicer-Config.json')) {
            Test-Path -LiteralPath (Join-Path $global:VkEvidence $name) | Should -BeTrue -Because $name
        }
    }

    It 'collector refuses to reuse an output folder' {
        $run = Start-Process -FilePath $env:ComSpec -ArgumentList ('/d /c call "{0}" "{1}"' -f $global:VkStaged.VerifyCmdPath, $global:VkEvidence) -Wait -PassThru -NoNewWindow
        $run.ExitCode | Should -Be 1
    }

    It 'judges every value from the real reg.exe export' {
        $report = Test-VerificationEvidence -EvidencePath $global:VkEvidence
        $byName = @{}
        foreach ($value in $report.values) { $byName[$value.name] = $value.status }
        foreach ($name in @('Flag', 'Text', 'UserFlag', 'Start')) { $byName[$name] | Should -Be 'Match' -Because $name }
        $byName['Wrong'] | Should -Be 'Mismatch'
        $byName['Absent'] | Should -Be 'Missing'
        $byName['X'] | Should -Be 'KeyNotExported'
        $report.overall | Should -Be 'Failed'
        $report.matched | Should -Be 4
        $report.mismatched | Should -Be 3
    }

    It 'the script entry point writes a report, exits 1 and never overwrites it' {
        $reportPath = Join-Path $TestDrive 'report.json'
        $arguments = '-NoProfile -NonInteractive -File "{0}" -VerificationEvidencePath "{1}" -VerificationReportPath "{2}"' -f $global:VkScript, $global:VkEvidence, $reportPath
        $run = Start-Process -FilePath 'powershell.exe' -ArgumentList $arguments -Wait -PassThru -NoNewWindow
        $run.ExitCode | Should -Be 1
        ([System.IO.File]::ReadAllText($reportPath) | ConvertFrom-Json).overall | Should -Be 'Failed'
        $again = Start-Process -FilePath 'powershell.exe' -ArgumentList $arguments -Wait -PassThru -NoNewWindow
        $again.ExitCode | Should -Be 10
    }

    It 'never reports a pass when nothing was collected' {
        $empty = Join-Path $TestDrive 'uncollected'
        New-Item -ItemType Directory -Path $empty -Force | Out-Null
        Copy-Item -LiteralPath $global:VkStaged.ConfigPath -Destination $empty
        $report = Test-VerificationEvidence -EvidencePath $empty
        $report.overall | Should -Be 'Incomplete'
        $report.matched | Should -Be 0
        $report.not_collected | Should -Be 7
    }
}
