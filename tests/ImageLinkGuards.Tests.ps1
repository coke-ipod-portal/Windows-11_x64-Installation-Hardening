<#
.SYNOPSIS
    Real NTFS links inside an image are never followed (Windows PowerShell 5.1).

.DESCRIPTION
    Builds an image-shaped tree under TestDrive with a junction, a directory
    symbolic link and a file symbolic link pointing outside it, then runs the
    servicer's link guards, scheduled-task inventory and task editor on it.
    WIM-tagged image content is covered by ws2-transaction-e2e.ps1 on a real
    DISM mount. Creating symbolic links needs an elevated host.

    Invoke-Pester -Path tests/ImageLinkGuards.Tests.ps1 -CI
#>
$ErrorActionPreference = 'Stop'

$global:IlRepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
$global:IlScript = Join-Path $global:IlRepoRoot 'WIM-Servicer-2.0.0.ps1'

Describe 'image link guards on real NTFS links' {
    BeforeAll {
        . $global:IlScript
        $global:IlRoot = Join-Path $TestDrive 'image'
        $global:IlTasks = Join-Path $global:IlRoot 'Windows\System32\Tasks'
        $outside = Join-Path $TestDrive 'outside'
        $global:IlSecret = Join-Path $outside 'secret.xml'
        New-Item -ItemType Directory -Path (Join-Path $global:IlTasks 'Real'), $outside -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $global:IlTasks 'Real\Task') -Value '<Task/>' -Encoding ASCII
        Set-Content -LiteralPath $global:IlSecret -Value '<Task><Settings><Enabled>true</Enabled></Settings></Task>' -Encoding ASCII
        foreach ($link in @(
                @('/J', (Join-Path $global:IlTasks 'Junction'), $outside),
                @('/D', (Join-Path $global:IlTasks 'DirectoryLink'), $outside),
                @('', (Join-Path $global:IlTasks 'FileLink'), $global:IlSecret))) {
            $switch = if ($link[0]) { $link[0] + ' ' } else { '' }
            & $env:ComSpec /c ('mklink {0}"{1}" "{2}"' -f $switch, $link[1], $link[2]) | Out-Null
            if ($LASTEXITCODE -ne 0) { throw ('mklink failed for ' + $link[1]) }
        }
    }

    AfterAll {
        # Remove the links themselves so TestDrive cleanup never walks them.
        foreach ($name in @('Junction', 'DirectoryLink')) {
            & $env:ComSpec /c ('rmdir "{0}"' -f (Join-Path $global:IlTasks $name)) | Out-Null
        }
        & $env:ComSpec /c ('del "{0}"' -f (Join-Path $global:IlTasks 'FileLink')) | Out-Null
    }

    It 'classifies every link as a link and ordinary items as image content' {
        foreach ($name in @('Junction', 'DirectoryLink', 'FileLink')) {
            Test-LinkReparsePoint -Item (Get-Item -LiteralPath (Join-Path $global:IlTasks $name) -Force) | Should -BeTrue -Because $name
        }
        Test-LinkReparsePoint -Item (Get-Item -LiteralPath (Join-Path $global:IlTasks 'Real\Task')) | Should -BeFalse
    }

    It 'refuses a path through a link and accepts a real or absent one' {
        foreach ($relative in @('Windows\System32\Tasks\Junction\secret.xml', 'Windows\System32\Tasks\DirectoryLink\secret.xml', 'Windows\System32\Tasks\FileLink')) {
            { Assert-NoImageLinkPath -ImageRoot $global:IlRoot -RelativePath $relative } | Should -Throw '*never followed*'
        }
        { Assert-NoImageLinkPath -ImageRoot $global:IlRoot -RelativePath 'Windows\System32\Tasks\Real\Task' } | Should -Not -Throw
        { Assert-NoImageLinkPath -ImageRoot $global:IlRoot -RelativePath 'Windows\System32\config\SYSTEM' } | Should -Not -Throw
    }

    It 'inventories scheduled tasks without following links' {
        $rows = @(Get-OfflineScheduledTaskInventory -TaskRoot $global:IlTasks)
        @($rows | Where-Object { $_.TaskFile -like '*secret.xml' }).Count | Should -Be 0
        @($rows | Where-Object { $_.Status -eq 'SkippedReparsePoint' }).Count | Should -Be 3
        @($rows | Where-Object { $_.TaskFile -like '*\Real\Task' }).Count | Should -Be 1
    }

    It 'allows a recursive delete only when the whole tree holds no link' {
        $clean = Join-Path $TestDrive 'clean'
        New-Item -ItemType Directory -Path (Join-Path $clean 'a\b') -Force | Out-Null
        foreach ($file in @('a\b\file.bin', 'a\file.bin', 'file.bin')) { Set-Content -LiteralPath (Join-Path $clean $file) -Value 'x' }
        Get-ImageTreeDeleteBlocker -Path $clean | Should -BeExactly ''
        Get-ImageTreeDeleteBlocker -Path $global:IlTasks | Should -Match 'is a link'
        Get-ImageTreeDeleteBlocker -Path $clean -MaximumDirectories 2 | Should -Match 'more than 2 directories'
    }

    It 'will not edit a task through a link' {
        $before = Get-Content -LiteralPath $global:IlSecret -Raw
        $result = Disable-OfflineEnrollmentTask -ImageRoot $global:IlRoot -RunId 'il' -EvidenceDirectory (Join-Path $TestDrive 'evidence') -TaskRelativePath 'Windows\System32\Tasks\Junction\secret.xml' -Confirm:$false
        $result.result | Should -Be 'Blocked'
        Get-Content -LiteralPath $global:IlSecret -Raw | Should -BeExactly $before
    }
}
