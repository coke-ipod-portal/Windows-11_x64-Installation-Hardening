<#
.SYNOPSIS
    Pester tests for the read-only class sweep (spec 11-12, 14.3).

.DESCRIPTION
    Runs Invoke-OfflineClassSweep against a fake registry and a synthetic image
    tree under TestDrive. No hive is loaded and DISM is not run; the transaction
    end-to-end test covers those on a real mount.
#>
$ErrorActionPreference = 'Stop'

$global:SweepTestRepoRoot = $null
if ($PSScriptRoot) { $global:SweepTestRepoRoot = Split-Path -Parent $PSScriptRoot }
elseif ($PSCommandPath) { $global:SweepTestRepoRoot = Split-Path -Parent (Split-Path -Parent $PSCommandPath) }
else { $global:SweepTestRepoRoot = (Get-Location).Path }
$global:SweepProductScript = Join-Path $global:SweepTestRepoRoot 'WIM-Servicer-2.0.0.ps1'

Describe 'Offline class sweep' {
    BeforeAll {
        . $global:SweepProductScript

        $script:enrollment = '0e2e0e2e-0000-4000-8000-000000000001'
        $script:otherProvider = '3f3f3f3f-0000-4000-8000-000000000003'
        $script:noProvider = '4a4a4a4a-0000-4000-8000-000000000004'
        $script:tenant = '7a7a7a7a-1111-4222-8333-944444444444'

        # Registry: "hive\key" -> values. A key exists if it or a descendant is listed.
        # Global, not GetNewClosure: that re-validates the dot-sourced product's
        # parameter variables and fails.
        $registry = @{}
        $global:SweepRegistry = $registry
        $global:SweepBroken = @{}
        $enrollments = 'SOFT\Microsoft\Enrollments'
        $registry["$enrollments\$($script:enrollment)"] = [ordered]@{ ProviderID = 'MS DM Server'; EnrollmentState = 1; UPN = 'user@contoso.example'; AADTenantID = $script:tenant }
        $registry["$enrollments\$($script:otherProvider)"] = [ordered]@{ ProviderID = 'Contoso MDM'; EnrollmentState = 1 }
        $registry["$enrollments\$($script:noProvider)"] = [ordered]@{ EnrollmentType = 6 }
        $registry["$enrollments\Status\$($script:enrollment)"] = [ordered]@{}
        $registry["SOFT\Microsoft\PolicyManager\providers\$($script:enrollment)"] = [ordered]@{}
        $registry['SOFT\Microsoft\Provisioning\Diagnostics\AutoPilot'] = [ordered]@{ CloudAssignedTenantId = $script:tenant }
        $registry['SOFT\Microsoft\Windows\CurrentVersion\Uninstall\App1'] = [ordered]@{ DisplayName = 'App One'; Publisher = 'Fabrikam'; InstallLocation = 'C:\Program Files\App1' }
        $registry['SOFT\Policies\Microsoft\Windows\WindowsUpdate'] = [ordered]@{ WUServer = 'https://wsus.contoso.example:8531'; TargetReleaseVersion = 1 }
        $registry['SOFT\Microsoft\Policies\LAPS'] = [ordered]@{ BackupDirectory = 1 }
        $registry['SOFT\Policies\Microsoft Services\AdmPwd'] = [ordered]@{ AdmPwdEnabled = 1 }
        $registry['SOFT\Classes\contoso'] = [ordered]@{ 'URL Protocol' = '' }
        $registry['SOFT\Classes\contoso\shell\open\command'] = [ordered]@{ '' = '"C:\Program Files\Contoso\handler.exe" "%1"' }
        $registry['SYS\ControlSet001\Services\bootdrv'] = [ordered]@{ Type = 1; Start = 0; ImagePath = 'System32\drivers\bootdrv.sys' }
        $registry['SYS\ControlSet001\Services\agent'] = [ordered]@{ Type = 16; Start = 2; ImagePath = '"C:\Program Files\Agent\agent.exe" -token SECRETVALUE' }
        $registry['SYS\ControlSet001\Services\agent\Parameters'] = [ordered]@{ ServiceDll = '%SystemRoot%\System32\agent.dll' }
        $registry["SYS\ControlSet001\Control\CloudDomainJoin\TenantInfo\$($script:tenant)"] = [ordered]@{ DisplayName = 'Contoso' }

        $global:SweepKeyExists = {
            param([string] $Key)
            if ($global:SweepRegistry.ContainsKey($Key)) { return $true }
            foreach ($candidate in $global:SweepRegistry.Keys) { if (([string]$candidate).StartsWith("$Key\", [System.StringComparison]::OrdinalIgnoreCase)) { return $true } }
            return $false
        }
        $script:subKeyReader = {
            param([string] $HiveName, [string] $KeyPath, [int] $MaximumSubKeys = 256)
            $full = "$HiveName\$KeyPath"
            if ($global:SweepBroken.ContainsKey($full)) { return [pscustomobject]@{ SubKeyName = ''; Status = 'ReadError' } }
            if (-not (& $global:SweepKeyExists $full)) { return [pscustomobject]@{ SubKeyName = ''; Status = 'MissingOrInaccessible' } }
            $children = @{}
            foreach ($candidate in $global:SweepRegistry.Keys) {
                if (([string]$candidate).StartsWith("$full\", [System.StringComparison]::OrdinalIgnoreCase)) {
                    $children[(([string]$candidate).Substring($full.Length + 1) -split '\\')[0]] = $true
                }
            }
            if ($children.Count -eq 0) { return [pscustomobject]@{ SubKeyName = ''; Status = 'KeyEmpty' } }
            $names = @($children.Keys | Sort-Object)
            $names | Select-Object -First $MaximumSubKeys | ForEach-Object { [pscustomobject]@{ SubKeyName = $_; Status = 'Read' } }
            if ($names.Count -gt $MaximumSubKeys) { [pscustomobject]@{ SubKeyName = ''; Status = 'LimitReached' } }
        }
        $script:keyReader = {
            param([string] $HiveName, [string] $KeyPath, [int] $MaximumValues = 8192)
            $full = "$HiveName\$KeyPath"
            if ($global:SweepBroken.ContainsKey($full)) { return [pscustomobject]@{ ValueName = ''; Status = 'ReadError' } }
            if (-not (& $global:SweepKeyExists $full)) { return [pscustomobject]@{ ValueName = ''; Status = 'MissingOrInaccessible' } }
            if (-not $global:SweepRegistry.ContainsKey($full) -or $global:SweepRegistry[$full].Count -eq 0) { return [pscustomobject]@{ ValueName = ''; Status = 'KeyEmpty' } }
            foreach ($name in @($global:SweepRegistry[$full].Keys)) {
                $data = $global:SweepRegistry[$full][$name]
                $kind = if ($data -is [int]) { 'DWord' } else { 'String' }
                [pscustomobject]@{ ValueName = $name; Kind = $kind; Data = $data; Status = 'Read' }
            }
        }
        $script:dismReader = {
            param([string[]] $Arguments)
            if ($Arguments[0] -eq '/Get-ProvisionedAppxPackages') {
                'PackageName : Microsoft.VCLibs.140.00_14.0.0.0_x64__8wekyb3d8bbwe'
                'PackageName : Contoso.Portal_1.0.0.0_neutral_~_abcdefgh'
            }
            else {
                'Feature Name : SMB1Protocol'
                'State : Disabled'
            }
        }
        $script:failingDism = { param([string[]] $Arguments) throw 'dism-failed' }

        # Image tree.
        $script:image = Join-Path $TestDrive 'image'
        $task = '<?xml version="1.0"?><Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Principals><Principal><UserId>S-1-5-18</UserId></Principal></Principals><Actions><Exec><Command>C:\Windows\System32\deviceenroller.exe</Command><Arguments>/c SECRETARGUMENT</Arguments></Exec></Actions></Task>'
        $unattend = '<?xml version="1.0"?><unattend xmlns="urn:schemas-microsoft-com:unattend"><settings pass="specialize"><component name="x"><RunSynchronous><RunSynchronousCommand><Order>1</Order><Path>cmd /c SECRETCOMMAND</Path></RunSynchronousCommand></RunSynchronous></component></settings><settings pass="oobeSystem"><component name="y"><FirstLogonCommands><SynchronousCommand><Order>1</Order><CommandLine>powershell SECRETLOGON</CommandLine></SynchronousCommand></FirstLogonCommands></component></settings></unattend>'
        $files = [ordered]@{
            "Windows\System32\Tasks\Microsoft\Windows\EnterpriseMgmt\{$($script:enrollment)}\Schedule" = $task
            'Windows\System32\Tasks\OEM\Updater' = $task
            'Windows\System32\drivers\etc\hosts' = "127.0.0.1 login.live.com`r`n"
            'Windows\Panther\unattend.xml' = $unattend
            'ProgramData\Microsoft\Provisioning\contoso-corp.ppkg' = 'x'
            'Users\alice\AppData\Local\Microsoft\TokenBroker\Cache\a.tbres' = 'x'
            'Program Files\App1\app.exe' = 'x'
            'Program Files\WindowsApps\Microsoft.VCLibs.140.00_14.0.0.0_x64__8wekyb3d8bbwe\AppxManifest.xml' = '<Package><Properties><Framework>true</Framework></Properties></Package>'
        }
        foreach ($relative in $files.Keys) {
            $full = Join-Path $script:image $relative
            $null = New-Item -ItemType Directory -Path (Split-Path -Parent $full) -Force
            [System.IO.File]::WriteAllText($full, $files[$relative])
        }

        $script:classRegistry = Read-ClassRegistrySnapshot -Path (Join-Path $global:SweepTestRepoRoot 'catalog\classes.json')
        $script:probes = Read-ClassProbeCatalog -Registry $script:classRegistry -Path (Join-Path $global:SweepTestRepoRoot 'catalog\probes.json')
        $script:invoke = {
            param([scriptblock] $Dism = $script:dismReader, [int] $Maximum = 32768, [switch] $SkipCertificates)
            Invoke-OfflineClassSweep -Registry $script:classRegistry -Probes $script:probes -ImageRoot $script:image `
                -SoftwareHiveName 'SOFT' -SystemHiveName 'SYS' -ControlSet 'ControlSet001' `
                -SubKeyReader $script:subKeyReader -KeyReader $script:keyReader -DismReader $Dism `
                -TargetId 'sha256:test/index:1' -ImageShape 'Test' -MaximumMembersPerProbe $Maximum -SkipCertificates:$SkipCertificates
        }
        $script:sweep = & $script:invoke
        $script:memberJson = ConvertTo-Json -InputObject @($script:sweep.Members) -Depth 8
        $script:byClass = @{}
        foreach ($entry in $script:sweep.Coverage) { $script:byClass[$entry.ClassId] = $entry }
        $script:memberAt = {
            param([string] $ClassId, [string] $Pattern)
            @($script:sweep.Members | Where-Object { $_.ClassId -eq $ClassId -and $_.Locator -like $Pattern })
        }
    }

    AfterAll {
        Remove-Variable -Name SweepRegistry, SweepBroken, SweepKeyExists -Scope Global -ErrorAction SilentlyContinue
    }

    It 'covers all 36 classes and keeps unobserved apart from zero' {
        @($script:sweep.Coverage).Count | Should -Be 36
        $script:sweep.Summary.RegisteredClasses | Should -Be 36
        foreach ($id in @('C29', 'C32', 'C33')) {
            $script:byClass[$id].EnumerationStatus | Should -Be 'not-enumerable'
            $script:byClass[$id].MemberCount | Should -BeNullOrEmpty
        }
        $script:byClass['C35'].EnumerationStatus | Should -Be 'enumerated'
        $script:byClass['C35'].MemberCount | Should -Be 0
        foreach ($entry in $script:sweep.Coverage) { $entry.RegistryIdentity['classes'] | Should -Be $script:classRegistry.Sha256 }
    }

    It 'links from organizational identity records only' {
        $primary = @($script:sweep.Members | Where-Object { $_.ClassId -eq 'C02' -and $_.ObservedMetadata['HasUPN'] })
        $primary.Count | Should -Be 1
        $primary[0].AttributionStatus | Should -Be 'linked'
        $third = @($script:sweep.Members | Where-Object { $_.ClassId -eq 'C02' -and $_.ObservedMetadata['EnrollmentState'] -eq '1' -and -not $_.ObservedMetadata['HasUPN'] })
        $third[0].AttributionStatus | Should -Be 'possibly-linked'
        $none = @($script:sweep.Members | Where-Object { $_.ClassId -eq 'C02' -and $_.ObservedMetadata['EnrollmentType'] -eq '6' })
        $none[0].AttributionStatus | Should -Be 'unknown'
        $none[0].ProposedAction | Should -Be 'Retain'
        @(& $script:memberAt 'C03' 'SOFTWARE\Microsoft\PolicyManager\providers\*')[0].AttributionStatus | Should -Be 'linked'
        @(& $script:memberAt 'C04' '*CloudAssignedTenantId')[0].AttributionStatus | Should -Be 'linked'
        $enrollmentTask = @(& $script:memberAt 'C06' 'Windows\System32\Tasks\*Schedule')[0]
        $enrollmentTask.AttributionStatus | Should -Be 'linked'
        $enrollmentTask.ProposedAction | Should -Be 'ReviewForRemoval'
        @(& $script:memberAt 'C07' 'Windows\System32\Tasks\OEM\Updater')[0].AttributionStatus | Should -Be 'unknown'
        @($script:sweep.Relationships).Count | Should -BeGreaterThan 0
        $script:byClass['C06'].AttributionStatus | Should -Be 'linked'
    }

    It 'reads the image edition, architecture and build, and says when it is outside the target' {
        $current = 'SOFT\Microsoft\Windows NT\CurrentVersion'
        $environment = 'SYS\ControlSet001\Control\Session Manager\Environment'
        $reader = @{ SoftwareHiveName = 'SOFT'; SystemHiveName = 'SYS'; ControlSet = 'ControlSet001'; KeyReader = $script:keyReader }
        try {
            $global:SweepRegistry[$current] = [ordered]@{ ProductName = 'Windows 10 IoT Enterprise LTSC 2024'; EditionID = 'IoTEnterpriseS'; InstallationType = 'Client'; CurrentBuild = '26100'; UBR = 1742 }
            $global:SweepRegistry[$environment] = [ordered]@{ PROCESSOR_ARCHITECTURE = 'AMD64' }
            $metadata = Get-WS2ImageMetadata @reader
            $metadata.Edition | Should -Be 'IoTEnterpriseS'
            $metadata.Architecture | Should -Be 'x64'
            $metadata.Ubr | Should -Be '1742'
            $metadata.DisplayVersion | Should -Be 'unknown'
            $metadata.WithinSupportedTarget | Should -BeTrue

            $global:SweepRegistry[$environment] = [ordered]@{ PROCESSOR_ARCHITECTURE = 'ARM64' }
            (Get-WS2ImageMetadata @reader).WithinSupportedTarget | Should -BeFalse
            $global:SweepRegistry[$environment] = [ordered]@{ PROCESSOR_ARCHITECTURE = 'AMD64' }
            $global:SweepRegistry[$current]['InstallationType'] = 'Server'
            (Get-WS2ImageMetadata @reader).WithinSupportedTarget | Should -BeFalse
        }
        finally {
            $global:SweepRegistry.Remove($current)
            $global:SweepRegistry.Remove($environment)
        }
    }

    It 'reads tenant identifiers only from tenant-named values' {
        @(Get-SweepTenant -ValueName 'AADTenantID' -Data $script:tenant.ToUpperInvariant()) | Should -Be $script:tenant
        @(Get-SweepTenant -ValueName 'CloudAssignedTenantId' -Data $script:tenant) | Should -Be $script:tenant
        @(Get-SweepTenant -ValueName 'DeviceId' -Data $script:tenant).Count | Should -Be 0
        @(Get-SweepTenant -ValueName 'TenantId' -Data 'contoso.onmicrosoft.com').Count | Should -Be 0
    }

    It 'records conflicting attribution evidence beside the linkage, never instead of it' {
        # One tenant and an unrelated second provider: nothing is contested.
        $script:sweep.Summary.ContestedMembers | Should -Be 0
        @($script:sweep.Members | Where-Object { @($_.ConflictingEvidence).Count -gt 0 }).Count | Should -Be 0

        $join = 'SYS\ControlSet001\Control\CloudDomainJoin\JoinInfo\0123456789ABCDEF0123456789ABCDEF01234567'
        $other = "SOFT\Microsoft\Enrollments\$($script:otherProvider)"
        $provider = "SOFT\Microsoft\PolicyManager\providers\$($script:otherProvider)"
        $original = $global:SweepRegistry[$other]
        try {
            # A second tenant: every record naming a tenant, and what links through it.
            $global:SweepRegistry[$join] = [ordered]@{ TenantId = '8b8b8b8b-2222-4333-8444-955555555555' }
            $conflict = & $script:invoke
            $primary = @($conflict.Members | Where-Object { $_.ClassId -eq 'C02' -and $_.ObservedMetadata['HasUPN'] })[0]
            $primary.AttributionStatus | Should -Be 'linked'
            $primary.Flags | Should -Contain 'conflicting-attribution'
            @($primary.ConflictingEvidence)[0] | Should -Match '^conflicting: names tenant <redacted id>#[0-9a-f]{12}, one of 2 tenants'
            $task = @($conflict.Members | Where-Object { $_.ClassId -eq 'C06' -and $_.Locator -like '*Schedule' })[0]
            $task.AttributionStatus | Should -Be 'linked'
            @($task.ConflictingEvidence) -join ' ' | Should -Match 'linked through .+ contested'
            $report = ConvertTo-ClassSweepReport -Sweep $conflict -InventorySha256 ('e' * 64) -ObservationTimeUtc '2026-12-22T00:00:00Z'
            $report | Should -Match 'linked, ReviewForRemoval, conflicting evidence\]'
            $report | Should -Match 'Conflicting attribution evidence[^\n]*: [1-9]'
            $global:SweepRegistry.Remove($join)

            # Another provider's enrollment reached through the same tenant.
            $global:SweepRegistry[$other] = [ordered]@{ ProviderID = 'Contoso MDM'; EnrollmentState = 1; AADTenantID = $script:tenant }
            $global:SweepRegistry[$provider] = [ordered]@{}
            $shared = & $script:invoke
            $third = @($shared.Members | Where-Object { $_.ClassId -eq 'C02' -and $_.ObservedMetadata['EnrollmentState'] -eq '1' -and -not $_.ObservedMetadata['HasUPN'] })[0]
            @($third.ConflictingEvidence) -join ' ' | Should -Match 'another management provider'
            @($shared.Members | Where-Object { $_.ClassId -eq 'C03' -and (@($_.ConflictingEvidence) -join ' ') -match 'also shares a local identifier' }).Count | Should -Be 1
            @($shared.Members | Where-Object { $_.ClassId -eq 'C02' -and $_.ObservedMetadata['HasUPN'] })[0].Flags | Should -Not -Contain 'conflicting-attribution'
        }
        finally {
            $global:SweepRegistry[$other] = $original
            $global:SweepRegistry.Remove($join)
            $global:SweepRegistry.Remove($provider)
        }
    }

    It 'pseudonymizes identifiers, accounts and profile names and never records arguments' {
        foreach ($secret in @($script:enrollment, $script:tenant, 'alice', 'contoso.example', 'contoso-corp', 'SECRET')) {
            $script:memberJson | Should -Not -Match ([regex]::Escape($secret))
        }
        @(& $script:memberAt 'C08' 'SYSTEM\ControlSet001\Services\agent')[0].ObservedMetadata['ImagePath'] | Should -Be 'C:\Program Files\Agent\agent.exe'
        @(& $script:memberAt 'C07' '*Updater')[0].ObservedMetadata['Programs'] | Should -Contain 'deviceenroller.exe'
        @(& $script:memberAt 'C14' 'SOFTWARE\Classes\contoso')[0].ObservedMetadata['Program'] | Should -Be 'handler.exe'
    }

    It 'records presence-only evidence for hosts and unattend' {
        $hosts = @(& $script:memberAt 'C18' 'Windows\System32\drivers\etc\hosts')[0]
        $hosts.ObservedMetadata['WatchedHostFlags']['login.live.com'] | Should -Be 1
        $hosts.ObservedMetadata['WatchedHostFlags']['ztd.dds.microsoft.com'] | Should -Be 0
        $commands = @($script:sweep.Members | Where-Object { $_.ArtifactType -eq 'UnattendCommand' })
        $commands.Count | Should -Be 2
        @($commands | Where-Object { $_.ObservedMetadata['HasCommand'] }).Count | Should -Be 2
    }

    It 'retains protected members and flags recovery and conflicting policy' {
        $driver = @(& $script:memberAt 'C09' 'SYSTEM\ControlSet001\Services\bootdrv')[0]
        $driver.ProposedAction | Should -Be 'Retain'
        $driver.ObservedMetadata['Protected'] | Should -Be 'boot-start service or driver'
        $framework = @($script:sweep.Members | Where-Object { $_.ClassId -eq 'C12' -and $_.ObservedMetadata['PackageType'] -eq 'framework' })
        $framework.Count | Should -Be 1
        $framework[0].ProposedAction | Should -Be 'Retain'
        $laps = @($script:sweep.Members | Where-Object { $_.Flags -contains 'recovery-escrow' })
        $laps.Count | Should -Be 2
        foreach ($member in $laps) { $member.Flags | Should -Contain 'policy-conflict' }
        @(& $script:memberAt 'C36' '*!WUServer')[0].ObservedMetadata['Data'] | Should -Match '^<redacted id>#'
    }

    It 'gives the same inventory for the same image' {
        $again = & $script:invoke
        (ConvertTo-Json -InputObject @($again.Members) -Depth 8) | Should -Be $script:memberJson
        (ConvertTo-Json -InputObject @($again.Coverage) -Depth 8) | Should -Be (ConvertTo-Json -InputObject @($script:sweep.Coverage) -Depth 8)
    }

    It 'turns unreadable keys, truncation and failed DISM listings into residuals' {
        $global:SweepBroken['SOFT\Microsoft\IdentityCRL'] = $true
        try { $unreadable = & $script:invoke }
        finally { $global:SweepBroken.Remove('SOFT\Microsoft\IdentityCRL') }
        $entry = @($unreadable.Coverage | Where-Object { $_.ClassId -eq 'C35' })[0]
        $entry.EnumerationStatus | Should -Be 'enumerated-partial'
        ($entry.Residuals -join ';') | Should -Match 'IdentityCRL.*unreadable'

        $truncated = & $script:invoke -Maximum 1
        (@($truncated.Coverage | Where-Object { $_.ClassId -eq 'C02' })[0].Residuals -join ';') | Should -Match 'truncated'

        $failed = & $script:invoke -Dism $script:failingDism
        (@($failed.Coverage | Where-Object { $_.ClassId -eq 'C10' })[0].Residuals -join ';') | Should -Match 'dism-failed'
        @($failed.Coverage | Where-Object { $_.ClassId -eq 'C25' })[0].EnumerationStatus | Should -Be 'not-enumerable'
    }

    It 'reduces reader errors to fixed residual codes, never exception text' {
        Get-SweepReasonCode -Message 'unreadable' | Should -Be 'unreadable'
        Get-SweepReasonCode -Message 'UNREADABLE C:\Users\someone' | Should -Be 'probe-error'
        Get-SweepReasonCode -Message "'Windows\Tasks' goes through a link; it was not followed." | Should -Be 'link'
    }

    It 'skips certificate stores only on request, as a residual' {
        $skipped = & $script:invoke -SkipCertificates
        (@($skipped.Coverage | Where-Object { $_.ClassId -eq 'C23' })[0].Residuals -join ';') | Should -Match 'SkipCertificateInventory'
    }

    It 'writes a readable report with the coverage table and residuals' {
        $report = ConvertTo-ClassSweepReport -Sweep $script:sweep -InventorySha256 ('0' * 64) -ObservationTimeUtc '2026-01-01T00:00:00Z' -TargetId 'sha256:test/index:1' -ImageShape 'Test'
        $report | Should -Match '## Coverage table'
        $report | Should -Match '\| C32 \|[^\r\n]*\| unobserved \|'
        $report | Should -Match 'Review scopes'
        $report | Should -Match 'C33: .*NVRAM'
    }

    It 'refuses a probe map that does not match the registry' {
        $document = Get-Content -LiteralPath (Join-Path $global:SweepTestRepoRoot 'catalog\probes.json') -Raw | ConvertFrom-Json
        $document.classes[0].Locators = @($document.classes[0].Locators | Select-Object -Skip 1)
        $path = Join-Path $TestDrive 'mismatched-probes.json'
        [System.IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $document -Depth 10))
        { Read-ClassProbeCatalog -Registry $script:classRegistry -Path $path } | Should -Throw '*does not map the declared locators*'
    }

    It 'never takes a failed DISM listing as an empty one' {
        Mock Invoke-NativeCommand { throw 'DISM failed with exit code 50.' }
        $results = Get-WS2ImageDismQuery -MountPath 'C:\mount'
        $results['/Get-ProvisionedAppxPackages'].Succeeded | Should -BeFalse
        $results['/Get-Features'].Succeeded | Should -BeFalse
    }

    # Helpers used above: Get-SweepSetting, Get-SweepKeyValueMap, Get-SweepChildMap,
    # Get-SweepSubKeyName, Get-SweepIdentifier, Get-SweepRecord, Invoke-SweepProbe,
    # Invoke-SweepRegistryProbe, Invoke-SweepFileProbe, ConvertTo-SweepValueText.
    It 'redacts identifiers consistently and keeps only program names' {
        Protect-SweepName -Name "{$($script:enrollment.ToUpperInvariant())}" | Should -Be "{$(Protect-SweepName -Name $script:enrollment)}"
        Protect-SweepText -Text 'C:\Users\bob\AppData\x.exe' | Should -Not -Match 'bob'
        Protect-SweepText -Text 'C:\Users\Public\x.exe' | Should -Be 'C:\Users\Public\x.exe'
        Protect-SweepPrincipal -Principal 'NT AUTHORITY\SYSTEM' | Should -Be 'NT AUTHORITY\SYSTEM'
        Protect-SweepPrincipal -Principal 'CONTOSO\bob' | Should -Not -Match 'bob'
        Get-SweepCommandLeaf -CommandLine 'C:\Program Files\A B\tool.exe /key SECRET' | Should -Be 'tool.exe'
        Get-SweepCommandPath -CommandLine '"C:\Program Files\A B\tool.exe" /key SECRET' | Should -Be 'C:\Program Files\A B\tool.exe'
    }
}
