<#
.SYNOPSIS
    Pester tests for the WS2 approval chain (spec 2.2, 14.4-14.6).

.DESCRIPTION
    Builds approvals from a hand-made PlanCore in TestDrive and checks each
    refusal. No image is mounted; the transaction end-to-end test covers a real
    Plan and Apply.
#>
$ErrorActionPreference = 'Stop'

$global:ApprovalTestRepoRoot = $null
if ($PSScriptRoot) { $global:ApprovalTestRepoRoot = Split-Path -Parent $PSScriptRoot }
elseif ($PSCommandPath) { $global:ApprovalTestRepoRoot = Split-Path -Parent (Split-Path -Parent $PSCommandPath) }
else { $global:ApprovalTestRepoRoot = (Get-Location).Path }
$global:ApprovalProductScript = Join-Path $global:ApprovalTestRepoRoot 'WIM-Servicer-2.0.0.ps1'

Describe 'WS2 approval chain' {
    BeforeAll {
        . $global:ApprovalProductScript

        $script:now = [datetime]::SpecifyKind([datetime]'2026-12-22T10:00:00', [System.DateTimeKind]::Utc)
        $script:taskPath = 'Windows\System32\Tasks\Microsoft\Windows\Workplace Join\Automatic-Device-Join'
        $rule = [ordered]@{ id = 't1'; remote_addresses = @('198.51.100.1'); evidence = 'pester'; description = '' }
        $policy = @{ Hive = 'SOFTWARE'; Path = 'Policies\X'; Name = 'Block'; Type = 'REG_DWORD'; Data = 1; CatalogueId = 'WS2-OFFLINE-C-0014'; Claims = @('C-0014') }
        $task = [pscustomobject]@{ relative_path = $script:taskPath; action = 'Disable'; claim = 'C-0019' }
        $before = @{
            'policy:Policies\X\Block' = 'absent'
            "egress:$(Get-EgressFirewallValueName -Rule $rule)" = 'absent'
            "task:$($script:taskPath)" = 'missing'
        }
        $actions = @(New-WS2PlanActionSet -Policies @($policy) -EgressRules @($rule) -TaskActions @($task) -Before $before)
        $binding = [pscustomobject]@{ ClassRegistrySha256 = ('1' * 64); CatalogueSha256 = ('2' * 64); FirmwareCatalogueSha256 = ('3' * 64); CoverageSha256 = ('4' * 64) }
        $claims = @([ordered]@{ ClaimId = 'C-0014'; Revision = '2026-12-13'; Label = 'SOURCED'; RecheckBy = '2027-03-13' })
        $script:core = New-WS2PlanCore -SourceSha256 ('a' * 64) -Index 1 -InventoryHash ('5' * 64) -CoverageHash ('6' * 64) `
            -Binding $binding -ProbeCatalogSha256 ('7' * 64) -ClaimRevisions $claims -Actions $actions
        # The plan file form, as Apply reads it.
        $script:planned = [pscustomobject]@{ RunId = 'run-1'; IssuedAtUtc = $script:now.ToString('o'); PlanCore = $script:core; PlanCoreDigest = (Get-WS2RecordDigest -Record $script:core); ExpiresAtUtc = $script:now.AddDays(30).ToString('o') }
        $script:planned = (ConvertTo-Json -InputObject $script:planned -Depth 12) | ConvertFrom-Json

        function New-TestEnvelope {
            param([switch] $Unacknowledged, [string] $PlanSha = ('b' * 64))
            $gate = Get-WS2OfflineRiskGateSummary -OfflineRecoverySourceAvailable:(-not $Unacknowledged)
            return New-WS2ApprovedPlanEnvelope -ReviewedPlan $script:planned -PlanSha256 $PlanSha -ConfigurationDigest ('c' * 64) -Gate $gate -IssuedAtUtc $script:now
        }
        function Test-TestEnvelope {
            param($Envelope, [string] $PlanSha = ('b' * 64), [string] $Configuration = ('c' * 64), [datetime] $At = $script:now.AddMinutes(1), [string[]] $Consumption)
            if (-not $Consumption) { $Consumption = @(Join-Path $TestDrive ([guid]::NewGuid().ToString('N') + '.consumed.json')) }
            return Assert-WS2ApprovedPlanEnvelope -Envelope $Envelope -PlanSha256 $PlanSha -ConfigurationDigest $Configuration -NowUtc $At -ConsumptionPath $Consumption
        }
    }

    It 'refuses a plan made from a different source image or index (negative controls)' {
        $path = Join-Path $TestDrive 'other-source.json'
        [System.IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject @{ Phase = 'Plan'; Target = 'mounted-image'; SourceImageSha256 = ('a' * 64); ImageIndex = 1 }))
        $hash = Get-Sha256FileHex -Path $path
        { Read-WS2ReviewedPlan -PlanPath $path -PlanHash $hash -SourceSha256 ('b' * 64) -Index 1 } |
            Should -Throw '*different source image or index*'
        { Read-WS2ReviewedPlan -PlanPath $path -PlanHash $hash -SourceSha256 ('a' * 64) -Index 2 } |
            Should -Throw '*different source image or index*'
    }

    It 'lists one action per change with unique ids and the state before and after' {
        $script:core.Actions.Count | Should -Be 3
        @($script:core.Actions | ForEach-Object { $_.ActionId } | Sort-Object -Unique).Count | Should -Be 3
        $task = @($script:core.Actions | Where-Object { $_.ActionId -like 'ACT-05:task:*' })[0]
        $task.ExpectedBefore | Should -Be 'missing'
        $task.ExpectedAfter | Should -Be 'not-applicable'
        @($script:core.Actions)[0].ExpectedAfter | Should -Be 'DWord 1'
    }

    It 'gives a plan read back from a file the same digest as the built PlanCore' {
        Get-WS2RecordDigest -Record $script:planned.PlanCore | Should -Be (Get-WS2RecordDigest -Record $script:core)
        $changed = (ConvertTo-Json -InputObject $script:core -Depth 12) | ConvertFrom-Json
        $changed.Actions[0].ExpectedBefore = 'DWord 0'
        Get-WS2RecordDigest -Record $changed | Should -Not -Be (Get-WS2RecordDigest -Record $script:core)
    }

    It 'issues one OfflineWorkingCopy authorization bound to the PlanCore and refuses nothing valid' {
        $envelope = New-TestEnvelope
        $authorization = Test-TestEnvelope -Envelope $envelope
        $authorization.Domain | Should -Be 'OfflineWorkingCopy'
        $authorization.PlanCoreDigest | Should -Be (Get-WS2RecordDigest -Record $script:core)
        @($authorization.Scope).Count | Should -Be 3
        $authorization.ExpiresAtUtc | Should -Be $script:now.AddHours(12).ToString('o')
        $envelope.RiskDecision.Decision | Should -Be 'Approved'
        @($envelope.RiskDecision.Checks | Where-Object { $_.Name -eq 'NetworkAvailability' })[0].Status | Should -Be 'deferred-runtime'
        (New-TestEnvelope).AuthorizationReferences[0] | Should -Be $authorization.AuthorizationId
        (New-TestEnvelope -PlanSha ('d' * 64)).AuthorizationReferences[0] | Should -Not -Be $authorization.AuthorizationId
    }

    It 'refuses a changed PlanCore, plan file or configuration (negative controls)' {
        $envelope = New-TestEnvelope
        $changed = (ConvertTo-Json -InputObject $script:core -Depth 12) | ConvertFrom-Json
        $changed.InventoryHash = '9' * 64
        $envelope['PlanCore'] = $changed
        { Test-TestEnvelope -Envelope $envelope } | Should -Throw '*does not match its digest*'
        { Test-TestEnvelope -Envelope (New-TestEnvelope) -PlanSha ('d' * 64) } | Should -Throw '*reviewed plan file changed*'
        { Test-TestEnvelope -Envelope (New-TestEnvelope) -Configuration ('d' * 64) } | Should -Throw '*ConfigurationDigest does not match*'
    }

    It 'refuses a blocked, missing or narrower authorization (negative controls)' {
        { Test-TestEnvelope -Envelope (New-TestEnvelope -Unacknowledged) } | Should -Throw '*risk decision is not Approved*'
        $other = New-TestEnvelope
        $other.Authorizations[0]['Domain'] = 'LiveHost'
        { Test-TestEnvelope -Envelope $other } | Should -Throw '*no authorization for OfflineWorkingCopy*'
        $narrow = New-TestEnvelope
        $narrow.Authorizations[0]['Scope'] = @($narrow.Authorizations[0]['Scope'] | Select-Object -Skip 1)
        { Test-TestEnvelope -Envelope $narrow } | Should -Throw '*outside the authorized scope*'
    }

    It 'refuses an expired or not yet valid authorization (negative controls)' {
        { Test-TestEnvelope -Envelope (New-TestEnvelope) -At $script:now.AddHours(13) } | Should -Throw '*is not valid at*'
        { Test-TestEnvelope -Envelope (New-TestEnvelope) -At $script:now.AddMinutes(-1) } | Should -Throw '*is not valid at*'
    }

    It 'allows one commit per authorization (replay negative control)' {
        $consumption = Join-Path $TestDrive 'plan.json.consumed.json'
        $envelope = New-TestEnvelope
        { Test-TestEnvelope -Envelope $envelope -Consumption $consumption } | Should -Not -Throw
        Write-WS2AuthorizationConsumption -Path $consumption -Record ([ordered]@{ AuthorizationId = $envelope.AuthorizationReferences[0] })
        { Test-TestEnvelope -Envelope $envelope -Consumption $consumption } | Should -Throw '*already used to commit*'
        { Write-WS2AuthorizationConsumption -Path $consumption -Record ([ordered]@{ AuthorizationId = 'x' }) } | Should -Throw '*nothing was committed*'
    }

    It 'refuses a copy of a used plan through the host record (replay negative control)' {
        $ledger = Join-Path $TestDrive 'ledger'
        $original = Join-Path $TestDrive 'original'
        $null = New-Item -ItemType Directory -Path $original -Force
        $envelope = New-TestEnvelope
        $first = @(Get-WS2ConsumptionRecordPath -ReviewedPlan $script:planned -PlanFile (Join-Path $original 'plan.json') -LedgerDirectory $ledger)
        $first.Count | Should -Be 2
        Write-WS2AuthorizationConsumption -Path $first -Record ([ordered]@{ AuthorizationId = $envelope.AuthorizationReferences[0] })
        @(Get-ChildItem -LiteralPath $ledger -Filter '*.consumed.json').Count | Should -Be 1
        # A copy elsewhere has no record beside it; the host record is what refuses it.
        $copy = @(Get-WS2ConsumptionRecordPath -ReviewedPlan $script:planned -PlanFile (Join-Path $TestDrive 'copy\plan.json') -LedgerDirectory $ledger)
        Test-Path -LiteralPath $copy[0] | Should -BeFalse
        { Test-TestEnvelope -Envelope $envelope -Consumption $copy } | Should -Throw '*already used to commit*'
        { Write-WS2AuthorizationConsumption -Path $copy -Record ([ordered]@{ AuthorizationId = 'x' }) } | Should -Throw '*nothing was committed*'
        # A new Plan run of the same image is a different plan.
        $replanned = [pscustomobject]@{ PlanCoreDigest = $script:planned.PlanCoreDigest; RunId = 'run-2'; IssuedAtUtc = $script:now.AddMinutes(5).ToString('o') }
        $fresh = @(Get-WS2ConsumptionRecordPath -ReviewedPlan $replanned -PlanFile (Join-Path $TestDrive 'replanned\plan.json') -LedgerDirectory $ledger)
        { Test-TestEnvelope -Envelope $envelope -Consumption $fresh } | Should -Not -Throw
    }

    It 'refuses an expired or unrecorded claim (negative controls)' {
        $csv = Join-Path $TestDrive 'claims.csv'
        Set-Content -LiteralPath $csv -Encoding UTF8 -Value @('id,date,label,recheck_by', 'T-1,2026-01-01,SOURCED,2026-12-22', 'T-2,2026-01-01,SOURCED,2026-12-21')
        @(Get-WS2ClaimRevisions -ClaimId 'T-1' -AsOfUtc $script:now -Path $csv)[0].Revision | Should -Be '2026-01-01'
        { Get-WS2ClaimRevisions -ClaimId 'T-1', 'T-2' -AsOfUtc $script:now -Path $csv } | Should -Throw '*T-2 expired on 2026-12-21*'
        { Get-WS2ClaimRevisions -ClaimId 'T-3' -AsOfUtc $script:now -Path $csv } | Should -Throw '*T-3 is not recorded*'
    }

    It 'finds every claim of the planned WS2 changes in the repository claims record' {
        $ids = @(Get-WS2ReEnrollmentPolicyRows | ForEach-Object { $_.Claim }) + @('C-0019', 'C-0022')
        @(Get-WS2ClaimRevisions -ClaimId $ids -AsOfUtc $script:now).Count | Should -Be 5
    }
}

Describe 'WS2 image transaction refusals before anything is copied' {
    BeforeAll {
        . $global:ApprovalProductScript
    }

    BeforeEach {
        $id = [guid]::NewGuid().ToString('N')
        $source = Join-Path $TestDrive "source-$id.wim"
        [System.IO.File]::WriteAllText($source, ('x' * 4096))
        $script:working = Join-Path $TestDrive "working-$id.wim"
        $script:mount = Join-Path $TestDrive "mount-$id"
        $script:request = @{ ImageFile = $source; Index = 1; WorkingCopyPath = $script:working; Phase = 'Inventory' }

        Mock Assert-Administrator { }
        Mock Assert-WindowsHost { }
        Mock Get-DismMountedImageInfoText { 'No mounted images found.' }
        # Reached only when every space and mount check above it passed.
        Mock Resolve-ImageIndex { throw 'reached the image index check' }
        Mock Invoke-NativeCommand { throw 'no native tool may run' }
    }

    It 'passes the space and mount checks for a usable volume and an unused mount directory (control)' {
        $script:request['MountDir'] = $script:mount
        { Invoke-WS2ImageTransaction -BoundParameters $script:request } | Should -Throw '*reached the image index check*'
    }

    It 'refuses when the working-copy volume has less free space than the source' {
        Mock New-Object { [pscustomobject]@{ IsReady = $true; AvailableFreeSpace = [long]100 } } -ParameterFilter { $TypeName -eq 'System.IO.DriveInfo' }
        { Invoke-WS2ImageTransaction -BoundParameters $script:request } | Should -Throw '*Not enough free space for the working copy*'
        Test-Path -LiteralPath $script:working | Should -BeFalse
        Test-Path -LiteralPath ($script:working + '.TRANSACTIONS.jsonl') | Should -BeFalse
    }

    It 'refuses a mount directory DISM still lists, and never unmounts it' {
        [void][System.IO.Directory]::CreateDirectory($script:mount)
        $script:request['MountDir'] = $script:mount
        Mock Get-DismMountedImageInfoText { "Mount Dir : $([System.IO.Path]::GetFullPath($script:mount))`r`nStatus : Needs Remount" }
        { Invoke-WS2ImageTransaction -BoundParameters $script:request } | Should -Throw '*already listed by DISM as mounted*'
        Should -Invoke Invoke-NativeCommand -Times 0 -Exactly
        Test-Path -LiteralPath $script:working | Should -BeFalse
        Test-Path -LiteralPath $script:mount | Should -BeTrue
    }

    It 'refuses a mount directory that holds files this run did not create, and leaves them' {
        [void][System.IO.Directory]::CreateDirectory($script:mount)
        $foreign = Join-Path $script:mount 'another-owner.txt'
        [System.IO.File]::WriteAllText($foreign, 'x')
        $script:request['MountDir'] = $script:mount
        { Invoke-WS2ImageTransaction -BoundParameters $script:request } | Should -Throw '*is not empty*'
        Should -Invoke Invoke-NativeCommand -Times 0 -Exactly
        Test-Path -LiteralPath $foreign | Should -BeTrue
    }
}
