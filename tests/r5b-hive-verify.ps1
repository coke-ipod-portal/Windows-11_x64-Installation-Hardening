# R5b: independent byte-level hive verification (Part 7 R5b).
#
# On the Windows runner this creates a disposable HKLM fixture key mirroring the
# servicer's two write types (REG_DWORD + REG_SZ), exports it with reg.exe SAVE,
# and then parses the .hiv with an INDEPENDENT different-stack parser (regipy)
# to assert targeted values. It never touches real image/servicing artifacts and
# never writes outside a uniquely-named disposable key that it deletes in finally.
#
# Exit codes: 0 = all assertions + negative controls passed; nonzero = failure.
$ErrorActionPreference = 'Stop'

$guid = [guid]::NewGuid().ToString('N')
$fixtureKeyName = "OWH-R5B-FIXTURE-$guid"
$tempDir = Join-Path $env:TEMP ('r5b-hive-' + $guid)
$hivePath = Join-Path $tempDir 'fixture.hiv'
$manifestPath = Join-Path $tempDir 'expect.json'

$regExe = Join-Path $env:SystemRoot 'System32\reg.exe'
$pythonExe = 'python'
$verifierPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'tools\r5b_hive_verify.py'

function Invoke-HelperChild {
    param([Parameter(Mandatory = $true)][string] $Executable,
          [Parameter(Mandatory = $true)][string[]] $Arguments)
    # Native stderr normalization: PowerShell 5.1 converts native stderr into
    # ErrorRecords; 2>&1 would pollute the output stream with phantom objects.
    $savedPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $captured = @(& $Executable @Arguments 2>&1 | ForEach-Object { $_.ToString() })
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $savedPreference
    }
    return [pscustomobject]@{ ExitCode = $exitCode; Output = ($captured -join "`n") }
}

function Write-Manifest {
    param([string] $Path, [object[]] $Entries)
    # ConvertTo-Json -InputObject serializes the whole array (pipeline unrolls
    # single-element arrays into a bare object in PS 5.1).
    $json = ConvertTo-Json -InputObject $Entries -Depth 4 -Compress
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
    [System.IO.File]::WriteAllBytes($Path, $bytes)
}

function Assert-Reject {
    param([string] $Name, [string[]] $Arguments, [string] $ExpectedReason)
    $result = Invoke-HelperChild -Executable $pythonExe -Arguments (@($verifierPath) + $Arguments)
    if ($result.ExitCode -eq 0) {
        throw "Negative control '$Name' must NOT pass (verifier returned 0). Output: $($result.Output)"
    }
    if ($ExpectedReason -and ($result.Output -notmatch [regex]::Escape($ExpectedReason))) {
        throw "Negative control '$Name' rejected with an unexpected reason. Output: $($result.Output)"
    }
    Write-Host "Negative control passed: '$Name' rejected with exit $($result.ExitCode)."
}

try {
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

    # 1. Create the disposable fixture key + values (mirror the servicer's two write types).
    $addDWORD = Invoke-HelperChild -Executable $regExe -Arguments @('add', "HKLM\Software\$fixtureKeyName", '/v', 'R5BProbeDWORD', '/t', 'REG_DWORD', '/d', '0x1234', '/f')
    if ($addDWORD.ExitCode -ne 0) { throw "reg.exe add HKLM\Software\$fixtureKeyName\R5BProbeDWORD failed (exit $($addDWORD.ExitCode)): $($addDWORD.Output)" }
    $addSZ = Invoke-HelperChild -Executable $regExe -Arguments @('add', "HKLM\Software\$fixtureKeyName", '/v', 'R5BProbeString', '/t', 'REG_SZ', '/d', 'owh-r5b-probe', '/f')
    if ($addSZ.ExitCode -ne 0) { throw "reg.exe add HKLM\Software\$fixtureKeyName\R5BProbeString failed (exit $($addSZ.ExitCode)): $($addSZ.Output)" }

    # 2. Export the fixture hive and prove it is a real file.
    $save = Invoke-HelperChild -Executable $regExe -Arguments @('save', "HKLM\Software\$fixtureKeyName", $hivePath, '/y')
    if ($save.ExitCode -ne 0) { throw "reg.exe save failed (exit $($save.ExitCode)): $($save.Output)" }
    if (-not (Test-Path -LiteralPath $hivePath -PathType Leaf)) { throw "reg.exe save did not produce a hive file: $hivePath" }

    # 3. Install regipy (pinned) so the verifier gets its independent parser.
    & $pythonExe -m pip install --quiet --disable-pip-version-check 'regipy==6.5.0'
    if ($LASTEXITCODE -ne 0) { throw "pip install regipy failed (exit $LASTEXITCODE)" }

    # 4. Build the expect manifest. reg.exe save writes a PARTIAL hive: its root
    # NK record is the saved key, so the values live at the hive root (path "\\").
    Write-Manifest -Path $manifestPath -Entries @(
        @{ path = '\'; name = 'R5BProbeDWORD'; type = 'REG_DWORD'; data = 0x1234 },
        @{ path = '\'; name = 'R5BProbeString'; type = 'REG_SZ'; data = 'owh-r5b-probe' }
    )

    # 5. POSITIVE: the verifier must prove both values in the reg.exe-exported hive.
    $positive = Invoke-HelperChild -Executable $pythonExe -Arguments @($verifierPath, '--hive', $hivePath, '--expect', $manifestPath)
    if ($positive.ExitCode -ne 0) { throw "R5b positive verification failed (exit $($positive.ExitCode)): $($positive.Output)" }
    if ($positive.Output -notmatch '"result"\s*:\s*"pass"') { throw "R5b positive verification did not report pass. Output: $($positive.Output)" }
    Write-Host "R5b positive verification passed."

    # 6. NEGATIVE CONTROLS.
    # 6a. Truncated hive (header only) must be rejected.
    $truncatedHive = Join-Path $tempDir 'truncated.hiv'
    $bytes = [System.IO.File]::ReadAllBytes($hivePath)
    [System.IO.File]::WriteAllBytes($truncatedHive, $bytes[0..([Math]::Min(1024, $bytes.Length - 1))])
    Assert-Reject -Name 'truncated hive' -Arguments @('--hive', $truncatedHive, '--expect', $manifestPath) -ExpectedReason 'parse'

    # 6b. Magic-corrupted file must be rejected by the pre-check.
    $badMagicHive = Join-Path $tempDir 'bad-magic.hiv'
    $badMagic = [System.IO.File]::ReadAllBytes($hivePath)
    $badMagic[0] = [byte]0x58
    [System.IO.File]::WriteAllBytes($badMagicHive, $badMagic)
    Assert-Reject -Name 'corrupt magic' -Arguments @('--hive', $badMagicHive, '--expect', $manifestPath) -ExpectedReason 'not a registry hive'

    # 6c. Wrong expected data must be rejected (verifier must not rubber-stamp).
    $wrongManifestPath = Join-Path $tempDir 'wrong.json'
    Write-Manifest -Path $wrongManifestPath -Entries @(
        @{ path = '\'; name = 'R5BProbeDWORD'; type = 'REG_DWORD'; data = 0x9999 }
    )
    Assert-Reject -Name 'mismatched expected data' -Arguments @('--hive', $hivePath, '--expect', $wrongManifestPath) -ExpectedReason 'data mismatch'

    # 6d. Missing subkey must be rejected.
    $missingSubkeyManifest = Join-Path $tempDir 'missing-subkey.json'
    Write-Manifest -Path $missingSubkeyManifest -Entries @(
        @{ path = "OWH-R5B-DOES-NOT-EXIST"; name = 'R5BProbeDWORD'; type = 'REG_DWORD'; data = 0x1234 }
    )
    Assert-Reject -Name 'missing subkey' -Arguments @('--hive', $hivePath, '--expect', $missingSubkeyManifest) -ExpectedReason 'subkey not found'

    # 6e. Missing value name must be rejected.
    $missingValueManifest = Join-Path $tempDir 'missing-value.json'
    Write-Manifest -Path $missingValueManifest -Entries @(
        @{ path = '\'; name = 'R5BDoesNotExist'; type = 'REG_DWORD'; data = 0x1234 }
    )
    Assert-Reject -Name 'missing value' -Arguments @('--hive', $hivePath, '--expect', $missingValueManifest) -ExpectedReason 'value not found'

    Write-Host 'R5b: independent hive verification PASS (positive + 5 negative controls).'
}
finally {
    # Always clean up the disposable fixture key + temp directory.
    & $regExe delete "HKLM\Software\$fixtureKeyName" /f 2>&1 | Out-Null
    try { Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue } catch {}
}

# The GitHub `shell: powershell` wrapper exits with $LASTEXITCODE if it is set, and the
# cleanup above (reg.exe delete, which fails when the key is already gone) leaves a nonzero
# value behind. A fully passing verification then reported exit 1 with no message
# (run 49128436211). Reset it explicitly.
$global:LASTEXITCODE = 0
Write-Host 'R5b hive verification completed successfully.'
