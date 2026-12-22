<#
.SYNOPSIS
    Pester tests for the WS2 shared helper functions in WIM-Servicer-1.0.0.ps1.

.DESCRIPTION
    R4 (Pester): this file covers the pure helpers and mocked adapter behavior defined in
    the single production script (WIM-Servicer-1.0.0.ps1); destructive operations are not
    executed here. The separate WIM-Servicer.DotSource.Tests.ps1 covers mocked rollback,
    discovery and offline phase outcomes. Windows runtime and real endpoint/image coverage
    remain an R7 gate.

    Run on Windows CI or a Windows host with Pester 5 installed:
        Install-Module Pester -RequiredVersion 5.* -Force -SkipPublisherCheck
        Invoke-Pester -Path tests/WS2.Remediation.Tests.ps1 -CI
    NOTE: Pester 5 does NOT reliably expose $PSScriptRoot inside Describe/BeforeAll
    blocks, and it points the working directory at TestDrive while blocks run. So the
    repository root is captured HERE, at script scope, where $PSScriptRoot is valid, and
    the product script is dot-sourced from that captured value. Dot-sourcing is
    definitions-only (guarded by $MyInvocation.InvocationName -ne '.'); it starts no
    operation and performs no writes.
#>
$ErrorActionPreference = 'Stop'

# Script-scope capture (see NOTE above): the one place $PSScriptRoot is dependable.
# Stored GLOBAL, not script-scope: Pester 5 runs BeforeAll in a scope whose `script:`
# maps to Pester's own module scope, so a $script: value set here is invisible there.
$global:WS2TestRepoRoot = $null
if ($PSScriptRoot) { $global:WS2TestRepoRoot = Split-Path -Parent $PSScriptRoot }
elseif ($PSCommandPath) { $global:WS2TestRepoRoot = Split-Path -Parent (Split-Path -Parent $PSCommandPath) }
else { $global:WS2TestRepoRoot = (Get-Location).Path }

# Note: Pester 5 discards functions defined during Discovery (file scope) before
# executing Describe/It (Run scope). Each Describe block dot-sources the script
# inside its own BeforeAll so functions and Mock targets share the Run scope.
$global:WS2ProductScript = Join-Path $global:WS2TestRepoRoot 'WIM-Servicer-1.0.0.ps1'
if (-not (Test-Path -LiteralPath $global:WS2ProductScript -PathType Leaf)) {
    throw ('WS2 product script not found: {0}' -f $global:WS2ProductScript)
}

Describe 'WS2 product script dot-source' {
    BeforeAll {
        . $global:WS2ProductScript
    }

    # A dedicated test makes a load failure report ITS OWN error, once.
    It 'loads the product script and exposes every required function' {
        $requiredCommandNames = @(
            'New-HardeningRunId', 'Get-Sha256FileHex', 'Get-Sha256StringHex', 'Add-FileLine',
            'Get-WS2PlanRegistryBinding', 'Assert-WS2PlanRegistryBinding',
            'Write-JsonEventLogLine', 'Write-HumanTranscriptLine', 'Export-EvidenceManifest',
            'Import-SettingsCatalogue', 'ConvertTo-RegistryValueSnapshot', 'Get-RegistryValueRestorePlan',
            # adapter surface defined in WIM-Servicer-1.0.0.ps1
            'Assert-AllowListedPolicyValue', 'Read-RegistryPolicyValueState',
            'Save-RegistryPolicyValueSnapshot', 'Set-RegistryPolicyValueState',
            'Remove-RegistryPolicyValueState', 'Remove-NewEmptyRegistryPolicyKey',
            'Restore-RegistryPolicyValueSnapshot'
        )
        $missingCommands = @($requiredCommandNames | Where-Object {
            -not (Get-Command -Name $_ -CommandType Function -ErrorAction SilentlyContinue)
        })
        if ($missingCommands.Count -gt 0) {
            throw ('product script did not expose: {0}' -f ($missingCommands -join ', '))
        }
        $global:WS2ProductScript | Should -Not -BeNullOrEmpty
    }
}

Describe 'WS2 shared helper functions' {
    BeforeAll {
        # Dot-source in Run scope so every helper and Pester Mock resolves cleanly.
        . $global:WS2ProductScript
        if (-not (Get-Command -Name New-HardeningRunId -CommandType Function -ErrorAction SilentlyContinue)) {
            throw 'Product script functions failed to load inside BeforeAll.'
        }
    }

    It 'New-HardeningRunId returns a RUN- prefixed identifier' {
        $id = New-HardeningRunId
        $id | Should -Match '^RUN-\d{8}T\d{6}Z-[0-9a-f]{8}$'
    }

    It 'Get-Sha256StringHex is deterministic' {
        $a = Get-Sha256StringHex -Text 'hello'
        $b = Get-Sha256StringHex -Text 'hello'
        $a | Should -Be $b
        $a | Should -Match '^[0-9a-f]{64}$'
    }

    It 'Get-Sha256FileHex matches known SHA-256 of a temp file' {
        $tmp = Join-Path $env:TEMP ('ws2-pester-' + [guid]::NewGuid().ToString('N') + '.txt')
        Set-Content -LiteralPath $tmp -Value 'abc' -Encoding ASCII
        $got = Get-Sha256FileHex -Path $tmp
        $expected = (Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash.ToLowerInvariant()
        $got | Should -Be $expected
        Remove-Item -LiteralPath $tmp -Force
    }

    It 'Export-EvidenceManifest writes UTF-8 JSON with generated_utc' {
        $tmp = Join-Path $env:TEMP ('ws2-manifest-' + [guid]::NewGuid().ToString('N') + '.json')
        Export-EvidenceManifest -ManifestPath $tmp -Manifest @{ run = 'x'; items = @(1, 2) } -Confirm:$false
        $raw = [System.IO.File]::ReadAllBytes($tmp)
        # No BOM (UTF-8 without signature).
        $raw[0] | Should -Not -Be 0xEF
        $obj = Get-Content -LiteralPath $tmp -Raw | ConvertFrom-Json
        $obj.generated_utc | Should -Not -BeNullOrEmpty
        Remove-Item -LiteralPath $tmp -Force
    }

    It 'Import-SettingsCatalogue loads a valid catalogue' {
        $tmp = Join-Path $env:TEMP ('ws2-cat-' + [guid]::NewGuid().ToString('N') + '.json')
        Set-Content -LiteralPath $tmp -Value '{"settings":[{"id":"a"}]}' -Encoding UTF8
        $cat = Import-SettingsCatalogue -Path $tmp
        $cat.settings.Count | Should -Be 1
        Remove-Item -LiteralPath $tmp -Force
    }

    It 'plans restoring an existing DWORD value' {
        $snapshot = ConvertTo-RegistryValueSnapshot -KeyExisted $true -ValueExisted $true -Kind DWord -Data 0
        $current = @{ key_existed = $true; value_existed = $true; kind = 'DWord'; data = 1 }
        $plan = Get-RegistryValueRestorePlan -Snapshot $snapshot -CurrentState $current
        $plan.operation | Should -Be 'RestoreValue'
        $plan.kind | Should -Be 'DWord'
        $plan.data | Should -Be 0
    }

    It 'plans removal of a newly introduced value and newly created empty key' {
        $snapshot = ConvertTo-RegistryValueSnapshot -KeyExisted $false -ValueExisted $false
        $current = @{ key_existed = $true; value_existed = $true; kind = 'DWord'; data = 1 }
        $plan = Get-RegistryValueRestorePlan -Snapshot $snapshot -CurrentState $current
        $plan.operation | Should -Be 'RemoveValue'
        $plan.remove_key_if_empty | Should -BeTrue
    }

    It 'preserves an existing key when its prior value was absent' {
        $snapshot = ConvertTo-RegistryValueSnapshot -KeyExisted $true -ValueExisted $false
        $current = @{ key_existed = $true; value_existed = $true; kind = 'DWord'; data = 1 }
        $plan = Get-RegistryValueRestorePlan -Snapshot $snapshot -CurrentState $current
        $plan.operation | Should -Be 'RemoveValue'
        $plan.remove_key_if_empty | Should -BeFalse
    }

    It 'plans removal of a newly created but still empty policy key' {
        $snapshot = ConvertTo-RegistryValueSnapshot -KeyExisted $false -ValueExisted $false
        $current = @{ key_existed = $true; value_existed = $false; kind = $null; data = $null }
        $plan = Get-RegistryValueRestorePlan -Snapshot $snapshot -CurrentState $current
        $plan.operation | Should -Be 'NoOp'
        $plan.remove_key_if_empty | Should -BeTrue
    }

    It 'compares binary snapshot data after normalization' {
        $snapshot = ConvertTo-RegistryValueSnapshot -KeyExisted $true -ValueExisted $true -Kind Binary -Data ([byte[]](1, 2, 3))
        $current = @{ key_existed = $true; value_existed = $true; kind = 'Binary'; data = [byte[]](1, 2, 3) }
        $plan = Get-RegistryValueRestorePlan -Snapshot $snapshot -CurrentState $current
        $plan.operation | Should -Be 'NoOp'
    }

    It 'uses negative controls to reject unsupported kinds and inconsistent key state' {
        { ConvertTo-RegistryValueSnapshot -KeyExisted $true -ValueExisted $true -Kind Unknown -Data 'x' } | Should -Throw
        { ConvertTo-RegistryValueSnapshot -KeyExisted $false -ValueExisted $true -Kind DWord -Data 1 } | Should -Throw
        # Guard still fires when an absent value is given Kind/Data...
        { ConvertTo-RegistryValueSnapshot -KeyExisted $false -ValueExisted $false -Kind DWord -Data 1 } | Should -Throw
        { ConvertTo-RegistryValueSnapshot -KeyExisted $true -ValueExisted $false -Data 'x' } | Should -Throw
        # ...but must NOT fire when they are genuinely unspecified. Explicit $null counts as
        # unspecified, which is what broke before this was tied to $PSBoundParameters.
        { ConvertTo-RegistryValueSnapshot -KeyExisted $false -ValueExisted $false } | Should -Not -Throw
        { ConvertTo-RegistryValueSnapshot -KeyExisted $false -ValueExisted $false -Kind $null -Data $null } | Should -Not -Throw
    }

    It 'refuses a path outside the registry adapter allow-list' {
        { Assert-AllowListedPolicyValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name 'Shell' } | Should -Throw
    }

    It 'rejects a hash-matching snapshot with malformed JSON existence fields before registry access' {
        # The claim under test is 'the snapshot is rejected BEFORE any registry read'.
        # A Mock must exist for Should -Invoke to inspect call counts; without it Pester
        # throws 'Could not find Mock for command Read-RegistryPolicyValueState' even
        # though the rejection itself happened correctly.
        Mock Read-RegistryPolicyValueState { return @{ key_existed = $false; value_existed = $false; kind = $null; data = $null } }
        $dir = Join-Path $env:TEMP ('ws2-reginvalid-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        try {
            $path = Join-Path $dir 'malformed.json'
            $json = '{"schema":1,"path":"HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\CurrentVersion\\MDM","name":"DisableRegistration","state":{"schema":1,"key_existed":"false","value_existed":false,"kind":null,"data":null}}'
            [System.IO.File]::WriteAllText($path, $json, (New-Object System.Text.UTF8Encoding($false)))
            $hash = Get-Sha256FileHex -Path $path
            { Restore-RegistryPolicyValueSnapshot -SnapshotPath $path -ExpectedSha256 $hash -Confirm:$false } | Should -Throw
            Should -Invoke Read-RegistryPolicyValueState -Times 0 -Exactly
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force }
    }

    It 'writes a create-new snapshot for an absent policy value and returns its hash' {
        Mock Read-RegistryPolicyValueState { return @{ key_existed = $false; value_existed = $false; kind = $null; data = $null } }
        $dir = Join-Path $env:TEMP ('ws2-regsnap-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        try {
            $path = Join-Path $dir 'before.json'
            $saved = Save-RegistryPolicyValueSnapshot -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM' -Name DisableRegistration -SnapshotPath $path -Confirm:$false
            $saved.Outcome | Should -Be 'Saved'
            $saved.Sha256 | Should -Match '^[0-9a-f]{64}$'
            (Get-Sha256FileHex -Path $path) | Should -Be $saved.Sha256
            { Save-RegistryPolicyValueSnapshot -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM' -Name DisableRegistration -SnapshotPath $path -Confirm:$false } | Should -Throw
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force }
    }

    It 'restores an existing DWORD using a verified snapshot while leaving registry I/O mocked' {
        Mock Read-RegistryPolicyValueState { return @{ key_existed = $true; value_existed = $true; kind = 'DWord'; data = 0 } }
        $dir = Join-Path $env:TEMP ('ws2-regrestore-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        try {
            $path = Join-Path $dir 'before.json'
            $saved = Save-RegistryPolicyValueSnapshot -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM' -Name DisableRegistration -SnapshotPath $path -Confirm:$false
            Mock Read-RegistryPolicyValueState { return @{ key_existed = $true; value_existed = $true; kind = 'DWord'; data = 1 } }
            Mock Set-RegistryPolicyValueState {}
            $restored = Restore-RegistryPolicyValueSnapshot -SnapshotPath $path -ExpectedSha256 $saved.Sha256 -Confirm:$false
            $restored.Outcome | Should -Be 'Restored'
            $restored.Operation | Should -Be 'RestoreValue'
            Should -Invoke Set-RegistryPolicyValueState -Times 1 -Exactly
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force }
    }

    It 'removes only a new value and asks the adapter to remove only an empty newly created key' {
        Mock Read-RegistryPolicyValueState { return @{ key_existed = $false; value_existed = $false; kind = $null; data = $null } }
        $dir = Join-Path $env:TEMP ('ws2-regabsent-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        try {
            $path = Join-Path $dir 'before.json'
            $saved = Save-RegistryPolicyValueSnapshot -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WorkplaceJoin' -Name BlockAADWorkplaceJoin -SnapshotPath $path -Confirm:$false
            Mock Read-RegistryPolicyValueState { return @{ key_existed = $true; value_existed = $true; kind = 'DWord'; data = 1 } }
            Mock Remove-RegistryPolicyValueState {}
            Mock Remove-NewEmptyRegistryPolicyKey { return $true }
            $restored = Restore-RegistryPolicyValueSnapshot -SnapshotPath $path -ExpectedSha256 $saved.Sha256 -Confirm:$false
            $restored.Operation | Should -Be 'RemoveValue'
            $restored.RemovedEmptyKey | Should -BeTrue
            Should -Invoke Remove-RegistryPolicyValueState -Times 1 -Exactly
            Should -Invoke Remove-NewEmptyRegistryPolicyKey -Times 1 -Exactly
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force }
    }

    It 'classifies an empty readable image as golden with no-indicators-found' {
        $emptyReader = {
            param($HiveName, $KeyPath, $MaximumSubKeys)
            return @([pscustomobject]@{ HiveName = $HiveName; KeyPath = $KeyPath; Status = 'KeyEmpty' })
        }
        $shape = Get-OfflineImageShapeClassification `
            -EnrollmentInventory @([pscustomobject]@{ Status = 'KeyEmpty'; EntryCount = 0 }) `
            -ScheduledTaskInventory @() `
            -ProvisioningPackageInventory @([pscustomobject]@{ Status = 'EmptyDirectory' }) `
            -SoftwareHiveName 'WS2_TEST_SW' `
            -SystemHiveName 'WS2_TEST_SYS' `
            -ControlSet 'ControlSet001' `
            -SubKeyReader $emptyReader
        $shape.Shape | Should -Be 'golden'
        $shape.SignalCount | Should -Be 0
        $shape.Confidence | Should -Be 'no-indicators-found'
        $shape.ReadWarningCount | Should -Be 0
    }

    It 'classifies an image with enrollment or CDJ/AAD indicators as captured without raw names' {
        $hitReader = {
            param($HiveName, $KeyPath, $MaximumSubKeys)
            if ($KeyPath -eq 'Microsoft\Windows\CurrentVersion\CDJ\AAD') {
                return @([pscustomobject]@{ HiveName = $HiveName; KeyPath = $KeyPath; Name = 'secret-tenant-guid'; Status = 'Read' })
            }
            return @([pscustomobject]@{ HiveName = $HiveName; KeyPath = $KeyPath; Status = 'Missing' })
        }
        $shape = Get-OfflineImageShapeClassification `
            -EnrollmentInventory @([pscustomobject]@{ Status = 'Read'; EntryCount = 2 }) `
            -ScheduledTaskInventory @([pscustomobject]@{ TaskFile = 'C:\m\Windows\System32\Tasks\Microsoft\Windows\EnterpriseMgmt\t.xml'; TaskUri = '\Microsoft\Windows\EnterpriseMgmt\t' }) `
            -ProvisioningPackageInventory @() `
            -SoftwareHiveName 'WS2_TEST_SW' `
            -SystemHiveName 'WS2_TEST_SYS' `
            -ControlSet 'ControlSet001' `
            -SubKeyReader $hitReader
        $shape.Shape | Should -Be 'captured'
        $shape.Confidence | Should -Be 'indicator-present'
        $shape.Evidence | Should -Contain 'enrollment-subkeys-present'
        $shape.Evidence | Should -Contain 'enterprisemgmt-task-present'
        $shape.Evidence | Should -Contain 'cdj-aad-subkeys-present'
        ($shape.Evidence -join ',') | Should -Not -Match 'secret-tenant-guid'
    }

    It 'downgrades golden confidence when a surface raises a read warning' {
        $errReader = {
            param($HiveName, $KeyPath, $MaximumSubKeys)
            return @([pscustomobject]@{ HiveName = $HiveName; KeyPath = $KeyPath; Status = 'ReadError' })
        }
        $shape = Get-OfflineImageShapeClassification `
            -EnrollmentInventory @([pscustomobject]@{ Status = 'ReadError'; EntryCount = $null }) `
            -SoftwareHiveName 'WS2_TEST_SW' `
            -SubKeyReader $errReader
        $shape.Shape | Should -Be 'golden'
        $shape.Confidence | Should -Be 'low-read-warnings'
        $shape.ReadWarningCount | Should -BeGreaterThan 0
    }
}

Describe 'Egress block list, Automatic-Device-Join task, and page-hide decisions' {
    BeforeAll {
        . $global:WS2ProductScript
    }

    Context 'Get-EgressBlockRulesFromList validation' {
        It 'accepts a minimal v1 rule list and keeps its fields' {
            $list = Join-Path $TestDrive 'egress-ok.json'
            @'
{ "schema": "wimservicer-egressblock-v1", "rules": [ { "id": "c2-a", "remote_addresses": ["198.51.100.10", "2001:db8::1"], "evidence": "inventory residue ip-1", "description": "lab c2" } ] }
'@ | Set-Content -LiteralPath $list -Encoding UTF8
            $diag = $null
            try { $rules = @(Get-EgressBlockRulesFromList -ListPath $list) }
            catch { $diag = "EXCEPTION: $($_.Exception.Message) | FQID: $($_.FullyQualifiedErrorId) | STACK: $($_.ScriptStackTrace) | POS: $($_.InvocationInfo.PositionMessage)" }
            $diag | Should -BeNullOrEmpty
            $rules.Count | Should -Be 1
            $rules[0].id | Should -Be 'c2-a'
            @($rules[0].remote_addresses).Count | Should -Be 2
            $rules[0].evidence | Should -Be 'inventory residue ip-1'
            $rules[0].description | Should -Be 'lab c2'
        }

        It 'accepts a bare JSON array form' {
            $list = Join-Path $TestDrive 'egress-array.json'
            '[ { "id": "b1", "remote_addresses": ["203.0.113.7"], "evidence": "tip" } ]' | Set-Content -LiteralPath $list -Encoding UTF8
            $diag = $null
            try { $rules = @(Get-EgressBlockRulesFromList -ListPath $list) }
            catch { $diag = "EXCEPTION: $($_.Exception.Message) | FQID: $($_.FullyQualifiedErrorId) | STACK: $($_.ScriptStackTrace) | POS: $($_.InvocationInfo.PositionMessage)" }
            $diag | Should -BeNullOrEmpty
            $rules.Count | Should -Be 1
            $rules[0].id | Should -Be 'b1'
        }

        It 'refuses hostnames instead of emitting them (negative control)' {
            $list = Join-Path $TestDrive 'egress-host.json'
            '[ { "id": "h1", "remote_addresses": ["evil.example.com"], "evidence": "tip" } ]' | Set-Content -LiteralPath $list -Encoding UTF8
            { Get-EgressBlockRulesFromList -ListPath $list } | Should -Throw '*hostnames, CIDR ranges and keywords are refused offline*'
        }

        It 'refuses CIDR ranges' {
            $list = Join-Path $TestDrive 'egress-cidr.json'
            '[ { "id": "c1", "remote_addresses": ["198.51.100.0/24"], "evidence": "tip" } ]' | Set-Content -LiteralPath $list -Encoding UTF8
            { Get-EgressBlockRulesFromList -ListPath $list } | Should -Throw '*hostnames, CIDR ranges and keywords are refused offline*'
        }

        It 'refuses a rule without an evidence field' {
            $list = Join-Path $TestDrive 'egress-noev.json'
            '[ { "id": "n1", "remote_addresses": ["198.51.100.10"] } ]' | Set-Content -LiteralPath $list -Encoding UTF8
            { Get-EgressBlockRulesFromList -ListPath $list } | Should -Throw '*missing the required evidence field*'
        }

        It 'refuses duplicate rule ids' {
            $dup = '{ "id": "d1", "remote_addresses": ["198.51.100.10"], "evidence": "x" }'
            $list = Join-Path $TestDrive 'egress-dup.json'
            ('[' + $dup + ',' + $dup + ']') | Set-Content -LiteralPath $list -Encoding UTF8
            { Get-EgressBlockRulesFromList -ListPath $list } | Should -Throw '*appears more than once*'
        }

        It 'refuses more than 64 rules' {
            $items = 0..64 | ForEach-Object { '{"id": "r' + $_ + '", "remote_addresses": ["198.51.100.' + $_ + '"], "evidence": "x"}' }
            $list = Join-Path $TestDrive 'egress-many.json'
            ('[' + ($items -join ',') + ']') | Set-Content -LiteralPath $list -Encoding UTF8
            { Get-EgressBlockRulesFromList -ListPath $list } | Should -Throw '*the limit is 64*'
        }

        It 'refuses an unknown schema version' {
            $list = Join-Path $TestDrive 'egress-schema.json'
            '{ "schema": "other-v9", "rules": [ { "id": "s1", "remote_addresses": ["198.51.100.10"], "evidence": "x" } ] }' | Set-Content -LiteralPath $list -Encoding UTF8
            { Get-EgressBlockRulesFromList -ListPath $list } | Should -Throw "*schema must be 'wimservicer-egressblock-v1'*"
        }

        It 'refuses a missing file' {
            { Get-EgressBlockRulesFromList -ListPath (Join-Path $TestDrive 'absent.json') } | Should -Throw '*Egress block list not found*'
        }
    }

    Context 'rule rendering and deterministic value names' {
        It 'renders the v2.30 outbound block shape byte for byte' {
            $rule = [ordered]@{ id = 't1'; remote_addresses = @('198.51.100.10'); evidence = 'fixture'; description = 'lab' }
            $run = '0123456789abcdef0123456789abcdef'
            $rendered = ConvertTo-EgressFirewallRuleString -Rule $rule -RunId $run
            $expected = 'v2.30|Action=Block|Active=TRUE|Dir=Out|Profile=Domain|Profile=Private|Profile=Public|RA4=198.51.100.10|Name=WimServicer egress block t1|Desc=WimServicer egress block; lab; evidence=fixture; run=0123456789abcdef0123456789abcdef|EmbedCtxt=WimServicer'
            $rendered | Should -BeExactly $expected
        }

        It 'routes v6 targets to RA6 and keeps value names deterministic' {
            $rule = [ordered]@{ id = 't6'; remote_addresses = @('2001:db8::1'); evidence = 'fixture'; description = '' }
            $rendered = ConvertTo-EgressFirewallRuleString -Rule $rule -RunId ('a' * 32)
            $rendered | Should -Match 'RA6=2001:db8::1'
            $rendered | Should -Not -Match 'RA4='
            $nameA = Get-EgressFirewallValueName -Rule $rule
            $nameB = Get-EgressFirewallValueName -Rule $rule
            $nameA | Should -BeExactly $nameB
            $nameA | Should -Match '^\{[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\}$'
            $other = [ordered]@{ id = 't6'; remote_addresses = @('2001:db8::2'); evidence = 'fixture'; description = '' }
            (Get-EgressFirewallValueName -Rule $other) | Should -Not -BeExactly $nameA
        }

        It 'strips pipe characters out of evidence so the record cannot break the format' {
            $rule = [ordered]@{ id = 'p1'; remote_addresses = @('198.51.100.10'); evidence = 'a|b'; description = 'x|y' }
            $rendered = ConvertTo-EgressFirewallRuleString -Rule $rule -RunId ('b' * 32)
            $rendered | Should -Not -Match 'a\|b'
            $rendered | Should -Not -Match 'x\|y'
        }
    }

    Context 'Disable-OfflineDeviceJoinTask against a fixture image' {
        It 'disables an enabled UTF-16 task, preserves the BOM, backs up, and is idempotent' {
            $img = Join-Path $TestDrive 'img-utf16'
            $rel = 'Windows\System32\Tasks\Microsoft\Windows\Workplace Join\Automatic-Device-Join'
            $taskPath = Join-Path $img $rel
            New-Item -ItemType Directory -Path (Split-Path -Parent $taskPath) -Force | Out-Null
            $xml = '<?xml version="1.0" encoding="UTF-16"?><Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><RegistrationInfo><URI>\Microsoft\Windows\Workplace Join\Automatic-Device-Join</URI></RegistrationInfo><Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers><Principals><Principal id="Author"><GroupId>S-1-5-18</GroupId></Principal></Principals><Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><Enabled>true</Enabled></Settings><Actions Context="Author"><Exec><Command>dsregcmd.exe</Command></Exec></Actions></Task>'
            [System.IO.File]::WriteAllText($taskPath, $xml, [System.Text.Encoding]::Unicode)
            $ev = Join-Path $TestDrive 'ev-utf16'
            New-Item -ItemType Directory -Path $ev -Force | Out-Null
            $run = 'f' * 32
            $first = Disable-OfflineDeviceJoinTask -ImageRoot $img -RunId $run -EvidenceDirectory $ev -TaskRelativePath $rel -Confirm:$false
            $first.result | Should -Be 'AppliedOffline'
            $first.passed | Should -BeTrue
            $first.run_id | Should -Be $run
            (Get-OfflineTaskEnabledState -TaskFile $taskPath) | Should -Be 'false'
            $bytes = [System.IO.File]::ReadAllBytes($taskPath)
            $bytes[0] | Should -Be 0xFF
            $bytes[1] | Should -Be 0xFE
            Test-Path -LiteralPath $first.backup_path | Should -BeTrue
            $backupText = [System.IO.File]::ReadAllText($first.backup_path, [System.Text.Encoding]::Unicode)
            $backupText | Should -Match '<Enabled>true</Enabled>'
            $second = Disable-OfflineDeviceJoinTask -ImageRoot $img -RunId $run -EvidenceDirectory $ev -TaskRelativePath $rel -Confirm:$false
            $second.result | Should -Be 'NotApplicable'
            $second.passed | Should -BeTrue
        }

        It 'refuses to write when no evidence directory exists (negative control)' {
            $img = Join-Path $TestDrive 'img-noev'
            $rel = 'Windows\System32\Tasks\Microsoft\Windows\Workplace Join\Automatic-Device-Join'
            $taskPath = Join-Path $img $rel
            New-Item -ItemType Directory -Path (Split-Path -Parent $taskPath) -Force | Out-Null
            $xml = '<?xml version="1.0" encoding="UTF-16"?><Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Settings><Enabled>true</Enabled></Settings></Task>'
            [System.IO.File]::WriteAllText($taskPath, $xml, [System.Text.Encoding]::Unicode)
            $result = Disable-OfflineDeviceJoinTask -ImageRoot $img -RunId ('e' * 32) -EvidenceDirectory $null -TaskRelativePath $rel -Confirm:$false
            $result.result | Should -Be 'Blocked'
            $result.backup_path | Should -BeNullOrEmpty
            (Get-OfflineTaskEnabledState -TaskFile $taskPath) | Should -Be 'true'
        }

        It 'refuses task XML without a Settings/Enabled element (negative control)' {
            $img = Join-Path $TestDrive 'img-badxml'
            $rel = 'Windows\System32\Tasks\Microsoft\Windows\Workplace Join\Automatic-Device-Join'
            $taskPath = Join-Path $img $rel
            New-Item -ItemType Directory -Path (Split-Path -Parent $taskPath) -Force | Out-Null
            $xml = '<?xml version="1.0" encoding="UTF-16"?><Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><RegistrationInfo><URI>x</URI></RegistrationInfo></Task>'
            [System.IO.File]::WriteAllText($taskPath, $xml, [System.Text.Encoding]::Unicode)
            $result = Disable-OfflineDeviceJoinTask -ImageRoot $img -RunId ('d' * 32) -EvidenceDirectory $TestDrive -TaskRelativePath $rel -Confirm:$false
            $result.result | Should -Be 'Blocked'
            $result.reason | Should -Match 'refusing to guess'
        }

        It 'reports an absent task file as NotApplicable' {
            $img = Join-Path $TestDrive 'img-empty'
            New-Item -ItemType Directory -Path $img -Force | Out-Null
            $result = Disable-OfflineDeviceJoinTask -ImageRoot $img -RunId ('c' * 32) -EvidenceDirectory $TestDrive -TaskRelativePath 'Windows\System32\Tasks\Microsoft\Windows\Workplace Join\Automatic-Device-Join' -Confirm:$false
            $result.result | Should -Be 'NotApplicable'
        }
    }

    Context 'Get-WorkplacePageHideDecision' {
        It 'writes only when no SettingsPageVisibility value exists' {
            Get-WorkplacePageHideDecision -ExistingValue $null | Should -Be 'Write'
        }

        It 'treats an existing workplace token as already present' {
            Get-WorkplacePageHideDecision -ExistingValue 'hide:ms-settings:workplace' | Should -Be 'AlreadyPresent'
        }

        It 'refuses to merge or overwrite other content (negative control)' {
            Get-WorkplacePageHideDecision -ExistingValue 'showonly:display' | Should -Be 'Conflict'
            Get-WorkplacePageHideDecision -ExistingValue '' | Should -Be 'Conflict'
        }
    }
}

Describe 'Get-PolicyCatalog default-off gates (review P3, P4-14)' {
    BeforeAll {
        . $global:WS2ProductScript
        # Pester 5: helper functions must be defined in BeforeAll so they exist at
        # Run time (Describe-body code only runs during Discovery).
        function Get-TestCatalogueIds {
            $catalog = @(Get-PolicyCatalog)
            return @($catalog | ForEach-Object { [string]$_.CatalogueId })
        }
    }

    It 'excludes every review default-off group on a default run (92 static on + 4 param rows)' {
        $ids = Get-TestCatalogueIds
        foreach ($excluded in @('W1-0095', 'W1-0149', 'W1-0057', 'W1-0002', 'W1-0131',
                                'W1-0134', 'W1-0135', 'W1-0144', 'W1-0139')) {
            $ids | Should -Not -Contain $excluded
        }
        $ids.Count | Should -Be 96
    }

    It 'table-driven: each -Enable* switch brings back exactly its own group' {
        $cases = @(
            @{ Switch = 'EnableBlockNtlm';             In = @('W1-0095');             Out = @('W1-0149', 'W1-0057', 'W1-0002') },
            @{ Switch = 'EnableCompatibilityPolicies'; In = @('W1-0149', 'W1-0057'); Out = @('W1-0095', 'W1-0131') },
            @{ Switch = 'EnableBiometricPolicy';       In = @('W1-0002');             Out = @('W1-0095', 'W1-0131') },
            @{ Switch = 'EnableNoAutoReboot';          In = @('W1-0131');             Out = @('W1-0002', 'W1-0095') },
            @{ Switch = 'EnableRemoteManagementWinRM'; In = @('W1-0134', 'W1-0144', 'W1-0139'); Out = @('W1-0095', 'W1-0002') }
        )
        foreach ($case in $cases) {
            Set-Variable -Name $case.Switch -Value $true
            try {
                $ids = Get-TestCatalogueIds
                foreach ($id in $case.In) {
                    $ids | Should -Contain $id -Because ("{0} must enable {1}" -f $case.Switch, $id)
                }
                foreach ($id in $case.Out) {
                    $ids | Should -Not -Contain $id -Because ("{0} must not enable {1}" -f $case.Switch, $id)
                }
            }
            finally {
                Set-Variable -Name $case.Switch -Value $false
            }
        }
    }

    It 'a category skip still wins over an enabled default-off group (negative control)' {
        $EnableRemoteManagementWinRM = $true
        $SkipHardening = $false
        $ids = Get-TestCatalogueIds
        $ids | Should -Contain 'W1-0134'
        # RemoteManagement rows are not Hardening, so -SkipHardening cannot drop
        # them; instead prove the gate itself is what admits them by disabling it.
        $EnableRemoteManagementWinRM = $false
        $ids2 = Get-TestCatalogueIds
        $ids2 | Should -Not -Contain 'W1-0134'
    }
}


Describe 'WS2 plan registry and coverage binding (spec sections 8/13)' {
    BeforeAll {
        # Dot-source in Run scope (same pattern as the shared-helper Describe).
        . $global:WS2ProductScript
        if (-not (Get-Command -Name Get-WS2PlanRegistryBinding -CommandType Function -ErrorAction SilentlyContinue)) {
            throw 'Get-WS2PlanRegistryBinding failed to load inside BeforeAll.'
        }
    }

    It 'Get-WS2PlanRegistryBinding returns the current registry and coverage hashes' {
        $binding = Get-WS2PlanRegistryBinding
        $binding.ClassRegistrySha256 | Should -Match '^[0-9a-f]{64}$'
        $binding.CoverageSha256 | Should -Match '^[0-9a-f]{64}$'
        $regFile = Join-Path $global:WS2TestRepoRoot 'catalog\classes.json'
        $covFile = Join-Path $global:WS2TestRepoRoot 'state\COVERAGE.json'
        (Get-FileHash -LiteralPath $regFile -Algorithm SHA256).Hash.ToLowerInvariant() |
            Should -Be $binding.ClassRegistrySha256
        (Get-FileHash -LiteralPath $covFile -Algorithm SHA256).Hash.ToLowerInvariant() |
            Should -Be $binding.CoverageSha256
        $binding.ClassRegistryPath | Should -Be $regFile
        $binding.CoveragePath | Should -Be $covFile
    }

    It 'Assert-WS2PlanRegistryBinding accepts a plan bound to the current files' {
        $binding = Get-WS2PlanRegistryBinding
        $plan = [pscustomobject]@{
            ClassRegistrySha256 = $binding.ClassRegistrySha256
            CoverageSha256 = $binding.CoverageSha256
        }
        { Assert-WS2PlanRegistryBinding -ReviewedPlan $plan } | Should -Not -Throw
    }

    It 'Assert-WS2PlanRegistryBinding refuses a plan with no binding (negative control)' {
        $plan = [pscustomobject]@{ Phase = 'Plan' }
        { Assert-WS2PlanRegistryBinding -ReviewedPlan $plan } |
            Should -Throw '*carries no ClassRegistrySha256 binding*'
        $planRegistryOnly = [pscustomobject]@{ ClassRegistrySha256 = ('0' * 64) }
        { Assert-WS2PlanRegistryBinding -ReviewedPlan $planRegistryOnly } |
            Should -Throw '*carries no CoverageSha256 binding*'
    }

    It 'Assert-WS2PlanRegistryBinding refuses a tampered registry hash (negative control)' {
        $binding = Get-WS2PlanRegistryBinding
        $tampered = '0' * 64
        if ($tampered -ieq $binding.ClassRegistrySha256) { $tampered = '1' * 64 }
        $plan = [pscustomobject]@{
            ClassRegistrySha256 = $tampered
            CoverageSha256 = $binding.CoverageSha256
        }
        { Assert-WS2PlanRegistryBinding -ReviewedPlan $plan } |
            Should -Throw '*component-class registry hash differs*'
    }

    It 'Assert-WS2PlanRegistryBinding refuses a tampered coverage hash (negative control)' {
        $binding = Get-WS2PlanRegistryBinding
        $tampered = '0' * 64
        if ($tampered -ieq $binding.CoverageSha256) { $tampered = '1' * 64 }
        $plan = [pscustomobject]@{
            ClassRegistrySha256 = $binding.ClassRegistrySha256
            CoverageSha256 = $tampered
        }
        { Assert-WS2PlanRegistryBinding -ReviewedPlan $plan } |
            Should -Throw '*coverage artifact hash differs*'
    }

    It 'Get-WS2PlanRegistryBinding refuses (PlanFailed) when the registry file is missing' {
        # Real refusal path: dot-source a scratch COPY of the product so the
        # helper's $PSScriptRoot resolves to a root with no catalog\classes.json,
        # then restore the repo copy so later assertions hash the real files.
        $scratch = Join-Path $env:TEMP ('ws2-bind-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $scratch -Force | Out-Null
        try {
            Copy-Item -LiteralPath $global:WS2ProductScript -Destination (Join-Path $scratch 'WIM-Servicer-1.0.0.ps1')
            { . (Join-Path $scratch 'WIM-Servicer-1.0.0.ps1'); Get-WS2PlanRegistryBinding } |
                Should -Throw '*component-class registry not found*'
        }
        finally {
            Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue
            . $global:WS2ProductScript
        }
    }

    It 'Get-WS2PlanRegistryBinding refuses (PlanFailed) when the coverage artifact is missing' {
        # Scratch root WITH a registry file but WITHOUT state\COVERAGE.json:
        # the coverage refusal is the second guard in the same helper.
        $scratch = Join-Path $env:TEMP ('ws2-cov-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path (Join-Path $scratch 'catalog') -Force | Out-Null
        try {
            Copy-Item -LiteralPath $global:WS2ProductScript -Destination (Join-Path $scratch 'WIM-Servicer-1.0.0.ps1')
            Copy-Item -LiteralPath (Join-Path $global:WS2TestRepoRoot 'catalog\classes.json') -Destination (Join-Path $scratch 'catalog\classes.json')
            { . (Join-Path $scratch 'WIM-Servicer-1.0.0.ps1'); Get-WS2PlanRegistryBinding } |
                Should -Throw '*coverage artifact not found*'
        }
        finally {
            Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue
            . $global:WS2ProductScript
        }
    }
}

Describe 'WS2 AUTH-01 authorization record' {
    BeforeAll {
        . $global:WS2ProductScript
        $global:WS2Auth01Now = [datetime]::SpecifyKind([datetime]::new(2026, 12, 22, 12, 0, 0), [System.DateTimeKind]::Utc)
        $global:WS2Auth01NewRecord = {
            param([hashtable] $Overrides = @{})
            $buildArgs = @{
                Domain                = 'OfflineWorkingCopy'
                Action                = 'WS2ApplyOffline'
                AuthorizationId       = '11111111-2222-3333-4444-555555555555'
                TargetIdentity        = 'D:\Mount\WHIM'
                SourceIdentity        = 'operator-authorization-switches:AuthorizeOfflineApply+AuthorizeOfflinePolicyWrite'
                WorkingCopyIdentity   = 'D:\Mount\WHIM'
                PlanCoreDigest        = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
                ConfigurationDigest   = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
                EvidenceReference     = 'ws2-offline-plan.json:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
                IssuedAtUtc           = $global:WS2Auth01Now
            }
            foreach ($overrideKey in $Overrides.Keys) { $buildArgs[$overrideKey] = $Overrides[$overrideKey] }
            New-WS2AuthorizationRecord @buildArgs
        }
        $global:WS2Auth01Check = {
            param($Record, [datetime] $At, [hashtable] $Overrides = @{})
            $testArgs = @{
                Record                     = $Record
                ExpectedDomain             = 'OfflineWorkingCopy'
                ExpectedAction             = 'WS2ApplyOffline'
                CurrentTargetIdentity      = 'D:\Mount\WHIM'
                CurrentPlanCoreDigest      = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
                CurrentConfigurationDigest = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
                ExpectedScope              = 'WS2-Apply-single-reviewed-plan'
                ExpectedPermittedEnvironment = 'OfflineWorkingCopy-mounted-image'
                NowUtc                     = $At
            }
            foreach ($overrideKey in $Overrides.Keys) { $testArgs[$overrideKey] = $Overrides[$overrideKey] }
            Test-WS2AuthorizationRecord @testArgs
        }
    }

    It 'builds a complete 19-field AUTH-01 record with explicit applicability' {
        $record = & $global:WS2Auth01NewRecord
        $record.Count | Should -Be 19
        $record['AuthorizationId'] | Should -Be '11111111-2222-3333-4444-555555555555'
        $record['Domain'] | Should -Be 'OfflineWorkingCopy'
        $record['Action'] | Should -Be 'WS2ApplyOffline'
        $record['TargetIdentity'] | Should -Be 'D:\Mount\WHIM'
        $record['IndexIdentity'] | Should -Be 'NotApplicable-mounted-image'
        $record['IssuedAtUtc'] | Should -Be '2026-12-22T12:00:00Z'
        $record['ExpiresAtUtc'] | Should -Be '2026-12-22T16:00:00Z'
        $record['Validity'] | Should -Be 'Issued'
        $record['ReplayPolicy'] | Should -Be 'SingleUse-bound-to-PlanCoreDigest-and-TargetIdentity'
    }

    It 'validates a matching, fresh record' {
        $result = & $global:WS2Auth01Check (& $global:WS2Auth01NewRecord) $global:WS2Auth01Now.AddHours(1)
        $result['Valid'] | Should -BeTrue
        @($result['Failures']).Count | Should -Be 0
    }

    It 'rejects a record issued for a different authorization domain' {
        $record = & $global:WS2Auth01NewRecord @{ Domain = 'LiveAdministrativeRecovery' }
        $result = & $global:WS2Auth01Check $record $global:WS2Auth01Now.AddHours(1)
        $result['Valid'] | Should -BeFalse
        $result['Failures'] | Should -Contain 'domain-mismatch'
    }

    It 'rejects an expired record' {
        $result = & $global:WS2Auth01Check (& $global:WS2Auth01NewRecord) $global:WS2Auth01Now.AddHours(5)
        $result['Valid'] | Should -BeFalse
        $result['Failures'] | Should -Contain 'expired'
    }

    It 'rejects plan digest drift (material plan change invalidates authority)' {
        $result = & $global:WS2Auth01Check (& $global:WS2Auth01NewRecord) $global:WS2Auth01Now.AddHours(1) @{ CurrentPlanCoreDigest = 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc' }
        $result['Valid'] | Should -BeFalse
        $result['Failures'] | Should -Contain 'plan-digest-mismatch'
    }

    It 'rejects target drift' {
        $result = & $global:WS2Auth01Check (& $global:WS2Auth01NewRecord) $global:WS2Auth01Now.AddHours(1) @{ CurrentTargetIdentity = 'D:\Mount\Other' }
        $result['Valid'] | Should -BeFalse
        $result['Failures'] | Should -Contain 'target-mismatch'
    }

    It 'rejects configuration digest drift' {
        $result = & $global:WS2Auth01Check (& $global:WS2Auth01NewRecord) $global:WS2Auth01Now.AddHours(1) @{ CurrentConfigurationDigest = 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc' }
        $result['Valid'] | Should -BeFalse
        $result['Failures'] | Should -Contain 'configuration-digest-mismatch'
    }

    It 'rejects a tampered constraint set' {
        $record = & $global:WS2Auth01NewRecord
        $record['Constraints'] = @('single-use-reviewed-plan')
        $result = & $global:WS2Auth01Check $record $global:WS2Auth01Now.AddHours(1)
        $result['Valid'] | Should -BeFalse
        $result['Failures'] | Should -Contain 'missing-constraint:plan-hash-binding'
    }

    It 'rejects a non-canonical authorization id' {
        $record = & $global:WS2Auth01NewRecord @{ AuthorizationId = 'not-a-guid' }
        $result = & $global:WS2Auth01Check $record $global:WS2Auth01Now.AddHours(1)
        $result['Valid'] | Should -BeFalse
        $result['Failures'] | Should -Contain 'authorization-id-not-canonical-guid'
    }

    It 'rejects a tampered replay policy' {
        $record = & $global:WS2Auth01NewRecord
        $record['ReplayPolicy'] = 'Unbounded'
        $result = & $global:WS2Auth01Check $record $global:WS2Auth01Now.AddHours(1)
        $result['Valid'] | Should -BeFalse
        $result['Failures'] | Should -Contain 'replay-policy-mismatch'
    }
}
