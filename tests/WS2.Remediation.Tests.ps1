<#
.SYNOPSIS
    Pester tests for the WS2 shared helper functions in WIM-Servicer-0.1.0.ps1.

.DESCRIPTION
    R4 (Pester): this file covers the pure helpers and mocked adapter behavior defined in
    the single production script (WIM-Servicer-0.1.0.ps1); destructive operations are not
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

# Dot-source the single production script so its functions are available to every
# Describe block in this file. The script's entry dispatch is guarded by
# `if ($MyInvocation.InvocationName -ne '.')`, so this performs no operation.
$global:WS2ProductScript = Join-Path $global:WS2TestRepoRoot 'WIM-Servicer-0.1.0.ps1'
if (-not (Test-Path -LiteralPath $global:WS2ProductScript -PathType Leaf)) {
    throw ('WS2 product script not found: {0}' -f $global:WS2ProductScript)
}
. $global:WS2ProductScript

Describe 'WS2 product script dot-source' {
    # A dedicated test makes a load failure report ITS OWN error, once. If the
    # dot-source lived in the shared BeforeAll, Pester marks every other test failed
    # with an empty ErrorRecord and 'Executed : False', which hides the real cause.
    It 'loads the product script and exposes every required function' {
        $requiredCommandNames = @(
            'New-HardeningRunId', 'Get-Sha256FileHex', 'Get-Sha256StringHex', 'Add-FileLine',
            'Write-JsonEventLogLine', 'Write-HumanTranscriptLine', 'Export-EvidenceManifest',
            'Import-SettingsCatalogue', 'ConvertTo-RegistryValueSnapshot', 'Get-RegistryValueRestorePlan',
            # adapter surface defined in WIM-Servicer-0.1.0.ps1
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
        # Ensure the dot-source test ran first (Pester runs Describe blocks in file order)
        # and re-assert, so a missing load fails here with a clear message rather than
        # cascading into assertion failures.
        if (-not (Get-Command -Name New-HardeningRunId -CommandType Function -ErrorAction SilentlyContinue)) {
            throw 'Product script functions are not loaded; the dot-source Describe block must pass first.'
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
}
