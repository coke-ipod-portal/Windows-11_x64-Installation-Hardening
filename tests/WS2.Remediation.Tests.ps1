<#
.SYNOPSIS
    Pester tests for the WS2 shared helper module (HardeningHelpers.psm1).

.DESCRIPTION
    R4 (Pester) with destructive operations NOT exercised here: these tests cover the
    PURE helpers only. The main script's phase functions (live registry/cert/task inventory
    and removal) require a Windows host and are covered structurally by
    tests/parse-ws2-powershell51.ps1 + the Python source-contract tests; full runtime
    coverage is a human/Windows gate (R7).

    Run on windows-latest CI (green, R4) or a Windows host with Pester 5 installed:
        Install-Module Pester -RequiredVersion 5.* -Force -SkipPublisherCheck
        Invoke-Pester -Path tests/WS2.Remediation.Tests.ps1 -CI
    NOTE: Pester 5 does NOT reliably expose $PSScriptRoot inside Describe/BeforeAll
    blocks, and it points the working directory at TestDrive while blocks run. So the
    repository root is captured HERE, at script scope, where $PSScriptRoot is valid, and
    module resolution inside BeforeAll starts from that captured value.
#>
$ErrorActionPreference = 'Stop'

# Script-scope capture (see NOTE above): the one place $PSScriptRoot is dependable.
# Stored GLOBAL, not script-scope: Pester 5 runs BeforeAll in a scope whose `script:`
# maps to Pester's own module scope, so a $script: value set here is invisible there.
$global:WS2TestRepoRoot = $null
if ($PSScriptRoot) { $global:WS2TestRepoRoot = $PSScriptRoot }
elseif ($PSCommandPath) { $global:WS2TestRepoRoot = Split-Path -Parent $PSCommandPath }
else { $global:WS2TestRepoRoot = (Get-Location).Path }

Describe 'WS2 HardeningHelpers module import' {
    # A dedicated test makes an import failure report ITS OWN error, once. If the
    # import lives in the shared BeforeAll, Pester marks every other test failed with
    # an empty ErrorRecord and 'Executed : False', which hides the real cause (exactly
    # what CI showed before this split).
    It 'loads both modules and exposes every required function' {
        $resolvedModule = $null
        $probeRoots = @()
        if ($global:WS2TestRepoRoot) { $probeRoots += $global:WS2TestRepoRoot }
        if ($env:GITHUB_WORKSPACE) { $probeRoots += $env:GITHUB_WORKSPACE }
        $walk = (Get-Location).Path
        for ($depth = 0; $depth -lt 5; $depth++) {
            if (-not $walk) { break }
            $probeRoots += $walk
            $walk = Split-Path -Parent $walk
        }
        $candidates = @()
        foreach ($root in $probeRoots) {
            $candidates += (Join-Path $root 'src\HardeningHelpers.psm1')
            $candidates += (Join-Path $root '..\src\HardeningHelpers.psm1')
        }
        $candidates = @($candidates | Select-Object -Unique)
        foreach ($candidate in $candidates) {
            try {
                $full = [System.IO.Path]::GetFullPath($candidate)
                if (Test-Path -LiteralPath $full -PathType Leaf) { $resolvedModule = $full; break }
            } catch { <# ignore candidate resolution errors #> }
        }
        if (-not $resolvedModule) {
            throw ('WS2 helper module not found. Probed: {0}' -f ($candidates -join '; '))
        }

        # -Global is required, not stylistic: Pester 5 runs It bodies in a scope where a
        # module imported into the current block's scope is not visible.
        Import-Module -Name $resolvedModule -Force -Global
        $resolvedAdapter = Join-Path (Split-Path -Parent $resolvedModule) 'RegistryStateAdapter.psm1'
        if (-not (Test-Path -LiteralPath $resolvedAdapter -PathType Leaf)) { throw 'WS2 registry adapter module not found' }
        Import-Module -Name $resolvedAdapter -Global

        $requiredCommandNames = @(
            'New-HardeningRunId', 'Get-Sha256FileHex', 'Get-Sha256StringHex', 'Add-FileLine',
            'Write-JsonEventLogLine', 'Write-HumanTranscriptLine', 'Export-EvidenceManifest',
            'Import-SettingsCatalogue', 'ConvertTo-RegistryValueSnapshot', 'Get-RegistryValueRestorePlan',
            # A re-import with -Force would unload and reload the module, discarding the
            # -Global import above and emptying the session of these functions. Loading
            # without -Force keeps a single instance per session.
            # adapter surface actually exported by src/RegistryStateAdapter.psm1
            'Assert-AllowListedPolicyValue', 'Read-RegistryPolicyValueState',
            'Save-RegistryPolicyValueSnapshot', 'Set-RegistryPolicyValueState',
            'Remove-RegistryPolicyValueState', 'Remove-NewEmptyRegistryPolicyKey',
            'Restore-RegistryPolicyValueSnapshot'
        )
        $missingCommands = @($requiredCommandNames | Where-Object {
            -not (Get-Command -Name $_ -CommandType Function -ErrorAction SilentlyContinue)
        })
        if ($missingCommands.Count -gt 0) {
            throw ('modules did not expose: {0}' -f ($missingCommands -join ', '))
        }
        $resolvedModule | Should -Not -BeNullOrEmpty
    }
}

Describe 'WS2 HardeningHelpers pure helpers' {
    BeforeAll {
        # Ensure the import test ran first (Pester runs Describe blocks in file order) and
        # re-assert, so a missing import fails here with a clear message rather than
        # cascading into 16 assertion failures.
        if (-not (Get-Command -Name New-HardeningRunId -CommandType Function -ErrorAction SilentlyContinue)) {
            throw 'HardeningHelpers is not imported; the import Describe block must pass first.'
        }
    }
    AfterAll {
        Remove-Module -Name RegistryStateAdapter -ErrorAction SilentlyContinue
        Remove-Module -Name HardeningHelpers -ErrorAction SilentlyContinue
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
        Export-EvidenceManifest -ManifestPath $tmp -Manifest @{ run = 'x'; items = @(1, 2) }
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
        Mock Read-RegistryPolicyValueState { return @{ key_existed = $false; value_existed = $false; kind = $null; data = $null } } -ModuleName RegistryStateAdapter
        $dir = Join-Path $env:TEMP ('ws2-reginvalid-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        try {
            $path = Join-Path $dir 'malformed.json'
            $json = '{"schema":1,"path":"HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\CurrentVersion\\MDM","name":"DisableRegistration","state":{"schema":1,"key_existed":"false","value_existed":false,"kind":null,"data":null}}'
            [System.IO.File]::WriteAllText($path, $json, (New-Object System.Text.UTF8Encoding($false)))
            $hash = Get-Sha256FileHex -Path $path
            { Restore-RegistryPolicyValueSnapshot -SnapshotPath $path -ExpectedSha256 $hash -Confirm:$false } | Should -Throw
            Should -Invoke Read-RegistryPolicyValueState -Times 0 -Exactly -ModuleName RegistryStateAdapter
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force }
    }

    It 'writes a create-new snapshot for an absent policy value and returns its hash' {
        Mock Read-RegistryPolicyValueState { return @{ key_existed = $false; value_existed = $false; kind = $null; data = $null } } -ModuleName RegistryStateAdapter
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
        Mock Read-RegistryPolicyValueState { return @{ key_existed = $true; value_existed = $true; kind = 'DWord'; data = 0 } } -ModuleName RegistryStateAdapter
        $dir = Join-Path $env:TEMP ('ws2-regrestore-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        try {
            $path = Join-Path $dir 'before.json'
            $saved = Save-RegistryPolicyValueSnapshot -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM' -Name DisableRegistration -SnapshotPath $path -Confirm:$false
            Mock Read-RegistryPolicyValueState { return @{ key_existed = $true; value_existed = $true; kind = 'DWord'; data = 1 } } -ModuleName RegistryStateAdapter
            Mock Set-RegistryPolicyValueState {} -ModuleName RegistryStateAdapter
            $restored = Restore-RegistryPolicyValueSnapshot -SnapshotPath $path -ExpectedSha256 $saved.Sha256 -Confirm:$false
            $restored.Outcome | Should -Be 'Restored'
            $restored.Operation | Should -Be 'RestoreValue'
            Should -Invoke Set-RegistryPolicyValueState -Times 1 -Exactly -ModuleName RegistryStateAdapter
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force }
    }

    It 'removes only a new value and asks the adapter to remove only an empty newly created key' {
        Mock Read-RegistryPolicyValueState { return @{ key_existed = $false; value_existed = $false; kind = $null; data = $null } } -ModuleName RegistryStateAdapter
        $dir = Join-Path $env:TEMP ('ws2-regabsent-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        try {
            $path = Join-Path $dir 'before.json'
            $saved = Save-RegistryPolicyValueSnapshot -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WorkplaceJoin' -Name BlockAADWorkplaceJoin -SnapshotPath $path -Confirm:$false
            Mock Read-RegistryPolicyValueState { return @{ key_existed = $true; value_existed = $true; kind = 'DWord'; data = 1 } } -ModuleName RegistryStateAdapter
            Mock Remove-RegistryPolicyValueState {} -ModuleName RegistryStateAdapter
            Mock Remove-NewEmptyRegistryPolicyKey { return $true } -ModuleName RegistryStateAdapter
            $restored = Restore-RegistryPolicyValueSnapshot -SnapshotPath $path -ExpectedSha256 $saved.Sha256 -Confirm:$false
            $restored.Operation | Should -Be 'RemoveValue'
            $restored.RemovedEmptyKey | Should -BeTrue
            Should -Invoke Remove-RegistryPolicyValueState -Times 1 -Exactly -ModuleName RegistryStateAdapter
            Should -Invoke Remove-NewEmptyRegistryPolicyKey -Times 1 -Exactly -ModuleName RegistryStateAdapter
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}
