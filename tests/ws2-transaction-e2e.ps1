#Requires -Version 5.1
<#
.SYNOPSIS
    WS2 servicing transaction end to end on a synthetic image, with real DISM and
    reg.exe (elevated; CI runner).

.DESCRIPTION
    Builds a small WIM holding hand-made SYSTEM and SOFTWARE hives and an
    Automatic-Device-Join task, then runs Inventory, Plan, Apply (commit and
    discard), Verify and Rollback as child processes, reads the committed image
    back independently, and exercises the refusal and cleanup paths. After every
    run there must be no mounted image and no loaded script hive.

    This proves the transaction mechanics only. The image is not Windows, so no
    result here is evidence that a policy takes effect. The real-image and boot
    gates stay unexecuted.
#>
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$product = Join-Path $repoRoot 'WIM-Servicer-2.0.0.ps1'
$dism = Join-Path $env:SystemRoot 'System32\dism.exe'
$reg = Join-Path $env:SystemRoot 'System32\reg.exe'
$work = Join-Path $env:TEMP ('ws2e2e-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$failures = New-Object System.Collections.Generic.List[string]

function Invoke-Tool {
    param([string] $FilePath, [string[]] $Arguments)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $output = & $FilePath @Arguments 2>&1 | Out-String }
    finally { $ErrorActionPreference = $previous }
    if ($LASTEXITCODE -ne 0) { throw ('{0} {1} failed ({2}): {3}' -f $FilePath, ($Arguments -join ' '), $LASTEXITCODE, $output) }
    return $output
}

function Get-Sha256 {
    param([string] $Path)
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { return ([System.BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '').ToLowerInvariant() }
        finally { $sha.Dispose() }
    }
    finally { $stream.Dispose() }
}

function Assert-True {
    param([string] $Name, [bool] $Condition, [string] $Detail = '')
    if ($Condition) { Write-Host "E2E OK   $Name" }
    else {
        $script:failures.Add("$Name $Detail")
        Write-Host "E2E FAIL $Name $Detail" -ForegroundColor Red
    }
}

function Assert-NoResidue {
    param([string] $Name)
    $mounted = Invoke-Tool $dism @('/English', '/Get-MountedImageInfo')
    if ($mounted -match 'Mount Dir') { Assert-True "$Name leaves no mounted image" $false ($mounted -replace '\s+', ' ') }
    $hives = @((Invoke-Tool $reg @('query', 'HKLM')) -split "`r?`n" | Where-Object { $_ -match '\\OWH_' })
    if ($hives.Count -gt 0) { Assert-True "$Name leaves no loaded hive" $false ($hives -join ', ') }
}

# A child Windows PowerShell with standard input closed and a time limit, so a
# prompt or hang is reported instead of holding the CI step.
function Invoke-Child {
    param([string] $Command, [int] $Seconds)
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $info.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text -EncodedCommand ' + [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($Command))
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::Start($info)
    $process.StandardInput.Close()
    $reads = @($process.StandardOutput.ReadToEndAsync(), $process.StandardError.ReadToEndAsync())
    $finished = $process.WaitForExit($Seconds * 1000)
    if (-not $finished) {
        $null = & (Join-Path $env:SystemRoot 'System32\taskkill.exe') /T /F /PID $process.Id
        $null = $process.WaitForExit(30000)
    }
    $captured = ''
    foreach ($read in $reads) { if ($read.Wait(30000)) { $captured += $read.Result } }
    $code = if ($finished) { $process.ExitCode } else { 'none: stopped after ' + $Seconds + ' seconds' }
    return @{ Finished = $finished; Code = $code; Output = $captured }
}

# One child per run, so the process exit code is what is checked.
function Invoke-Phase {
    param([string] $Name, [int] $Expected, [string[]] $Arguments)
    $words = @($Arguments | ForEach-Object { if ($_ -match '^-[A-Za-z]') { $_ } else { "'" + ($_ -replace "'", "''") + "'" } })
    $command = "`$ProgressPreference = 'SilentlyContinue'; try { & '" + $product + "' " + ($words -join ' ') + '; exit $LASTEXITCODE } catch { Write-Host $_; exit 97 }'
    $run = Invoke-Child -Command $command -Seconds 600
    $script:lastOutput = $run.Output -replace '\s+', ' '
    $tail = $run.Output -replace '\s+', ' '
    if ($tail.Length -gt 1500) { $tail = $tail.Substring($tail.Length - 1500) }
    Assert-True "$Name exits $Expected" ($run.Finished -and $run.Code -eq $Expected) "(got $($run.Code)): $tail"
    Assert-NoResidue $Name
}

function Test-RegPresent {
    param([string] $Key, [string] $Value)
    $arguments = @('query', $Key)
    if ($Value) { $arguments += @('/v', $Value) }
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $null = & $reg @arguments 2>&1 }
    finally { $ErrorActionPreference = $previous }
    return $LASTEXITCODE -eq 0
}

function Get-JournalRecords {
    param([string] $WorkingCopy)
    $path = $WorkingCopy + '.TRANSACTIONS.jsonl'
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return @() }
    return @(Get-Content -LiteralPath $path | ForEach-Object { $_ | ConvertFrom-Json })
}

# One target for every WS1 opt-in removal that needs no DISM package operation.
$enrollGuid = '0e2e0e2e-0000-4000-8000-000000000001'
$taskCacheId = '{1D1D1D1D-0000-4000-8000-000000000002}'
function New-CertificateHex {
    param([string] $Subject)
    $cert = New-SelfSignedCertificate -Subject $Subject -CertStoreLocation 'Cert:\CurrentUser\My'
    try {
        # Serialized store element: property 0x20 (the DER certificate), reserved 1, length.
        $blob = [byte[]](@(0x20, 0, 0, 0, 1, 0, 0, 0) + [System.BitConverter]::GetBytes([uint32]$cert.RawData.Length) + $cert.RawData)
        return @{ Thumbprint = $cert.Thumbprint; Hex = ([System.BitConverter]::ToString($blob) -replace '-', '') }
    }
    finally { Remove-Item -LiteralPath ('Cert:\CurrentUser\My\' + $cert.Thumbprint) -ErrorAction SilentlyContinue }
}
# Stage markers reach the check-run annotations even if the step is stopped.
function Write-Stage {
    param([string] $Text)
    Write-Host ('::notice title=e2e stage::{0:HH:mm:ss} {1}' -f [datetime]::UtcNow, $Text)
}
Write-Stage 'certificates'
$mdmCert = New-CertificateHex 'CN=Microsoft Intune MDM Device CA'
$otherCert = New-CertificateHex 'CN=WIM-Servicer e2e unrelated root'
$residueKeys = @(
    "Microsoft\Enrollments\$enrollGuid",
    "Microsoft\Enrollments\Status\$enrollGuid",
    "Microsoft\Provisioning\OMADM\Accounts\$enrollGuid",
    'Microsoft\OnlineManagement',
    'Microsoft\Windows\CurrentVersion\CDJ\AAD\e2e',
    'Microsoft\Windows NT\CurrentVersion\WorkplaceJoin',
    'Microsoft\IntuneManagementExtension',
    'Microsoft\PolicyManager\current\device\e2e',
    'Microsoft\WLansvc\Interfaces\e2e',
    'Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\e2e',
    'Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Microsoft\Windows\EnterpriseMgmt\e2e',
    "Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\$taskCacheId",
    "Microsoft\SystemCertificates\My\Certificates\$($mdmCert.Thumbprint)",
    'Classes\ms-device-enrollment')

function Set-TaskKeyAccess {
    param([string] $Path, [System.Security.AccessControl.RegistryRights] $Administrators)
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($Path, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]'ReadKey, ChangePermissions')
    $acl = New-Object System.Security.AccessControl.RegistrySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @(@('S-1-5-18', [System.Security.AccessControl.RegistryRights]::FullControl), @('S-1-5-32-544', $Administrators))) {
        $identity = New-Object System.Security.Principal.SecurityIdentifier $rule[0]
        $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule($identity, $rule[1], 'ContainerInherit', 'None', 'Allow')))
    }
    $key.SetAccessControl($acl)
    $key.Close()
}

function New-Hives {
    param([string] $ConfigDirectory, [string] $DefaultUserHive)
    $key = 'HKCU\Software\WimServicerE2E-' + [guid]::NewGuid().ToString('N')
    $taskKeys = @()
    try {
        $null = Invoke-Tool $reg @('add', "$key\SYSTEM\Select", '/v', 'Default', '/t', 'REG_DWORD', '/d', '1', '/f')
        $null = Invoke-Tool $reg @('add', "$key\SYSTEM\ControlSet001\Control\Session Manager", '/f')
        $null = Invoke-Tool $reg @('add', "$key\SYSTEM\ControlSet001\Services", '/f')
        $null = Invoke-Tool $reg @('add', "$key\SOFTWARE\Microsoft\Windows NT\CurrentVersion", '/v', 'ProductName', '/t', 'REG_SZ', '/d', 'WIM-Servicer synthetic', '/f')
        foreach ($identity in @(@('EditionID', 'IoTEnterpriseS'), @('InstallationType', 'Client'), @('CurrentBuild', '26100'))) {
            $null = Invoke-Tool $reg @('add', "$key\SOFTWARE\Microsoft\Windows NT\CurrentVersion", '/v', $identity[0], '/t', 'REG_SZ', '/d', $identity[1], '/f')
        }
        $null = Invoke-Tool $reg @('add', "$key\SYSTEM\ControlSet001\Control\Session Manager\Environment", '/v', 'PROCESSOR_ARCHITECTURE', '/t', 'REG_SZ', '/d', 'AMD64', '/f')
        foreach ($relative in $script:residueKeys) { $null = Invoke-Tool $reg @('add', "$key\SOFTWARE\$relative", '/f') }
        $null = Invoke-Tool $reg @('add', "$key\SOFTWARE\Microsoft\Provisioning\OMADM\Logger", '/v', 'CurrentEnrollmentId', '/t', 'REG_SZ', '/d', $script:enrollGuid, '/f')
        $null = Invoke-Tool $reg @('add', "$key\SOFTWARE\Microsoft\Enrollments", '/v', 'MmpcEnrollmentFlag', '/t', 'REG_DWORD', '/d', '1', '/f')
        $null = Invoke-Tool $reg @('add', "$key\SOFTWARE\Microsoft\Provisioning\Diagnostics\AutoPilot", '/v', 'CloudAssignedTenantDomain', '/t', 'REG_SZ', '/d', 'e2e.invalid', '/f')
        $tree = "$key\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Microsoft\Windows"
        $null = Invoke-Tool $reg @('add', "$tree\EnterpriseMgmt\e2e", '/v', 'Id', '/t', 'REG_SZ', '/d', $script:taskCacheId, '/f')
        foreach ($n in 1..70) { $null = Invoke-Tool $reg @('add', "$tree\E2eSibling$n", '/f') }
        $taskKeys = @("$tree\EnterpriseMgmt", "$tree\EnterpriseMgmt\e2e", "$key\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\$($script:taskCacheId)")
        foreach ($taskKey in $taskKeys) { Set-TaskKeyAccess -Path $taskKey.Substring(5) -Administrators 'ReadKey, Delete' }
        $null = Invoke-Tool $reg @('add', "$key\SOFTWARE\Classes\ms-device-enrollment", '/ve', '/t', 'REG_SZ', '/d', 'URL:ms-device-enrollment', '/f')
        foreach ($entry in @($script:mdmCert, $script:otherCert)) {
            $null = Invoke-Tool $reg @('add', "$key\SOFTWARE\Microsoft\SystemCertificates\My\Certificates\$($entry.Thumbprint)", '/v', 'Blob', '/t', 'REG_BINARY', '/d', $entry.Hex, '/f')
        }
        $null = Invoke-Tool $reg @('add', "$key\SYSTEM\ControlSet001\Control\CloudDomainJoin\JoinInfo\e2e", '/f')
        $null = Invoke-Tool $reg @('add', "$key\SYSTEM\ControlSet001\Services\dmwappushservice", '/v', 'Start', '/t', 'REG_DWORD', '/d', '3', '/f')
        $null = Invoke-Tool $reg @('save', "$key\SYSTEM", (Join-Path $ConfigDirectory 'SYSTEM'), '/y')
        $null = Invoke-Tool $reg @('save', "$key\SOFTWARE", (Join-Path $ConfigDirectory 'SOFTWARE'), '/y')
        $null = Invoke-Tool $reg @('add', "$key\DefaultUser\Software", '/f')
        $null = Invoke-Tool $reg @('save', "$key\DefaultUser", $DefaultUserHive, '/y')
    }
    finally {
        foreach ($taskKey in @($taskKeys)) { if ($taskKey) { Set-TaskKeyAccess -Path $taskKey.Substring(5) -Administrators FullControl } }
        $null = Invoke-Tool $reg @('delete', $key, '/f')
    }
}

# Real task cache Ids and ACLs, so the synthetic target matches Windows. Reads
# the runner's registry and deletes only in a saved copy of the TaskCache
# subtree, through the product's own helper. Bounded: an earlier version hung.
function Test-RealTaskCache {
    param([string] $HiveFile)
    $probe = @'
$ProgressPreference = 'SilentlyContinue'
. '__PRODUCT__'
function Get-Access($path) {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($path)
    if ($null -eq $key) { return "$path : absent" }
    try {
        $acl = $key.GetAccessControl('Access, Owner')
        $admins = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
            Where-Object { $_.IdentityReference.Value -eq 'S-1-5-32-544' -and $_.PropagationFlags -ne 'InheritOnly' } |
            ForEach-Object { "$($_.AccessControlType) $($_.RegistryRights)" })
        return "$path : owner=$($acl.GetOwner([System.Security.Principal.NTAccount]).Value) admins=$($admins -join '; ')"
    }
    finally { $key.Close() }
}
$taskCache = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache'
$queue = New-Object System.Collections.Queue
$queue.Enqueue('Tree\Microsoft\Windows')
$relative = ''
$rawId = ''
while ($queue.Count -gt 0 -and -not $rawId) {
    $path = [string]$queue.Dequeue()
    try { $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$taskCache\$path") } catch { continue }
    if ($null -eq $key) { continue }
    $value = [string]$key.GetValue('Id')
    if ($value) { $relative = $path; $rawId = $value }
    else { foreach ($name in $key.GetSubKeyNames()) { $queue.Enqueue("$path\$name") } }
    $key.Close()
}
$id = $rawId.TrimEnd([char]0)
Write-Host "task=$relative id=$id trailing-NULs=$($rawId.Length - $id.Length)"
$tasks = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$taskCache\Tasks\$id")
if ($id -match '^\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$' -and $null -ne $tasks) { Write-Host 'BRACED-ID-OK' }
if ($null -ne $tasks) { $tasks.Close() }
foreach ($root in @("$taskCache\Tree\Microsoft\Windows", "$taskCache\$relative", "$taskCache\Tasks\$id",
        'SOFTWARE\Microsoft\Enrollments', 'SOFTWARE\Microsoft\EnterpriseResourceManager\Tracked',
        'SOFTWARE\Microsoft\PolicyManager\current\device', 'SOFTWARE\Microsoft\PolicyManager\Providers', 'SOFTWARE\Microsoft\PolicyManager\AdmxInstalled',
        'SOFTWARE\Microsoft\Provisioning\OMADM\Accounts', 'SOFTWARE\Microsoft\Provisioning\OMADM\Logger', 'SOFTWARE\Microsoft\Provisioning\Diagnostics\AutoPilot',
        'SOFTWARE\Microsoft\SystemCertificates\My\Certificates', 'SOFTWARE\Policies\Microsoft\SystemCertificates', 'SOFTWARE\Microsoft\OnlineManagement',
        'SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles', 'SOFTWARE\Microsoft\WlanSvc\Interfaces',
        'SOFTWARE\Microsoft\Windows\CurrentVersion\CDJ', 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\WorkplaceJoin',
        'SYSTEM\CurrentControlSet\Control\CloudDomainJoin', 'SOFTWARE\Classes\ms-device-enrollment', 'SOFTWARE\Classes\Installer\Products',
        'SOFTWARE\Microsoft\IntuneManagementExtension', 'SYSTEM\CurrentControlSet\Services\dmwappushservice',
        'SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules')) {
    try { Write-Host (Get-Access $root) } catch { Write-Host "$root : $($_.Exception.Message)" }
}
$ErrorActionPreference = 'Continue'
$saved = (& $script:RegExe save "HKLM\$taskCache" '__HIVE__' /y 2>&1 | Out-String).Trim()
Write-Host "reg save exit $LASTEXITCODE $saved"
$script:SoftwareHiveName = 'OWH_SOFT_e2eprobe'
$loaded = (& $script:RegExe load "HKLM\$script:SoftwareHiveName" '__HIVE__' 2>&1 | Out-String).Trim()
Write-Host "reg load exit $LASTEXITCODE $loaded"
try {
    # /f: without it reg.exe waits for a confirmation that never comes.
    $plain = (& $script:RegExe delete "HKLM\$script:SoftwareHiveName\$relative" /f 2>&1 | Out-String).Trim() -replace '\s+', ' '
    Write-Host "plain reg delete exit $LASTEXITCODE $plain"
    $ErrorActionPreference = 'Stop'
    foreach ($target in @($relative, "Tasks\$id")) {
        Remove-OfflineRegistrySubtree -HiveName $script:SoftwareHiveName -KeyPath $target -Description "probe delete $target" -Confirm:$false
        $left = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$script:SoftwareHiveName\$target")
        if ($null -eq $left) { Write-Host "GONE $target" } else { $left.Close(); Write-Host "SURVIVED $target" }
    }
}
catch { Write-Host "helper failed: $($_.Exception.Message)" }
finally {
    $ErrorActionPreference = 'Continue'
    [gc]::Collect()
    [gc]::WaitForPendingFinalizers()
    $unloaded = (& $script:RegExe unload "HKLM\$script:SoftwareHiveName" 2>&1 | Out-String).Trim()
    Write-Host "reg unload exit $LASTEXITCODE $unloaded"
}
'@
    $command = $probe.Replace('__PRODUCT__', ($product -replace "'", "''")).Replace('__HIVE__', ($HiveFile -replace "'", "''"))
    $run = Invoke-Child -Command $command -Seconds 180
    # One annotation: GitHub keeps only ten notices per step.
    Write-Host ('::notice title=TaskCache probe::' + (@($run.Output -split "`r?`n" | Where-Object { $_ }) -join '%0A'))
    Assert-True 'Real TaskCache probe finished' $run.Finished "($($run.Code))"
    Assert-True 'Runner TaskCache Id is a braced GUID naming its Tasks key' ($run.Output -match 'BRACED-ID-OK')
    Assert-True 'Product deletes a real TaskCache entry from an offline copy' ($run.Output -match '(?m)^GONE Tree\\' -and $run.Output -match '(?m)^GONE Tasks\\' -and $run.Output -match 'reg unload exit 0')
    if ((Invoke-Tool $reg @('query', 'HKLM')) -match 'OWH_SOFT_e2eprobe') {
        [gc]::Collect()
        $null = Invoke-Tool $reg @('unload', 'HKLM\OWH_SOFT_e2eprobe')
    }
}

try {
    Write-Stage 'real TaskCache probe'
    try { Test-RealTaskCache -HiveFile (Join-Path $work 'taskcache.hiv') }
    catch { Assert-True 'Real TaskCache probe ran' $false $_.Exception.Message }
    Write-Stage 'synthetic images and WS2 phases'
    # --- synthetic images ---------------------------------------------------
    $root = Join-Path $work 'image'
    $config = Join-Path $root 'Windows\System32\config'
    $taskDirectory = Join-Path $root 'Windows\System32\Tasks\Microsoft\Windows\Workplace Join'
    New-Item -ItemType Directory -Path $config, $taskDirectory, (Join-Path $root 'Users\Default') | Out-Null
    New-Hives -ConfigDirectory $config -DefaultUserHive (Join-Path $root 'Users\Default\NTUSER.DAT')
    $taskRelative = 'Windows\System32\Tasks\Microsoft\Windows\Workplace Join\Automatic-Device-Join'
    Set-Content -LiteralPath (Join-Path $root $taskRelative) -Encoding Unicode -Value @'
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.6" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <URI>\Microsoft\Windows\Workplace Join\Automatic-Device-Join</URI>
  </RegistrationInfo>
  <Settings>
    <Enabled>true</Enabled>
  </Settings>
  <Actions>
    <Exec>
      <Command>%SystemRoot%\System32\dsregcmd.exe</Command>
    </Exec>
  </Actions>
</Task>
'@
    $enrollRelative = 'Windows\System32\Tasks\Microsoft\Windows\EnterpriseMgmt\{0e2e0e2e-0000-4000-8000-000000000001}\Schedule #1 created by enrollment client'
    New-Item -ItemType Directory -Path (Split-Path -Parent (Join-Path $root $enrollRelative)) | Out-Null
    Copy-Item -LiteralPath (Join-Path $root $taskRelative) -Destination (Join-Path $root $enrollRelative)
    # Token-cache directories that hold files, for WS1 -RemoveTokenCache.
    $identity = 'Users\Tester\AppData\Local\Microsoft\IdentityCache'
    $tbres = 'Users\Tester\AppData\Local\Microsoft\TokenBroker\Cache\e2e.tbres'
    $brokerCache = 'Users\Tester\AppData\Local\Packages\Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy\AC\TokenBroker'
    foreach ($file in @((Join-Path $identity 'sub\entry.bin'), $tbres, (Join-Path $brokerCache 'Accounts\entry.json'))) {
        New-Item -ItemType Directory -Path (Split-Path -Parent (Join-Path $root $file)) -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $root $file) -Value 'synthetic' -Encoding ASCII
    }
    $removedFiles = @(
        'Program Files (x86)\Microsoft Intune Management Extension\Content\agent.bin',
        'ProgramData\Microsoft\Wlansvc\Profiles\Interfaces\{2e2e2e2e-0000-4000-8000-000000000003}\profile.xml',
        'ProgramData\Microsoft\Network\Connections\Pbk\rasphone.pbk',
        'Users\e2e-pbk\AppData\Roaming\Microsoft\Network\Connections\Pbk\rasphone.pbk',
        'Recovery\Customizations\e2e.ppkg',
        'Windows\Provisioning\Autopilot\AutopilotConfigurationFile.json')
    foreach ($file in $removedFiles) {
        New-Item -ItemType Directory -Path (Split-Path -Parent (Join-Path $root $file)) -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $root $file) -Value '{}' -Encoding ASCII
    }
    # Links that point outside the image. A plain DISM mount presents them; the
    # /Optimize mount the product uses was observed not to (2026-12-22), so this run
    # only proves nothing outside was read or changed. ImageLinkGuards.Tests.ps1
    # covers how the product treats a link it can see.
    $outside = Join-Path $work 'outside'
    New-Item -ItemType Directory -Path $outside | Out-Null
    Set-Content -LiteralPath (Join-Path $outside 'secret.xml') -Value '<Task/>' -Encoding ASCII
    $null = Invoke-Tool $env:ComSpec @('/c', 'mklink', '/J', (Join-Path $root 'Windows\System32\Tasks\Escape'), $outside)
    $null = Invoke-Tool $env:ComSpec @('/c', 'mklink', (Join-Path $root 'Windows\System32\Tasks\linked.xml'), (Join-Path $outside 'secret.xml'))
    $source = Join-Path $work 'source.wim'
    $null = Invoke-Tool $dism @('/English', '/Capture-Image', "/ImageFile:$source", "/CaptureDir:$root", '/Name:ws2-e2e', '/CheckIntegrity')
    $sourceSha = Get-Sha256 $source
    $bareRoot = Join-Path $work 'bare'
    New-Item -ItemType Directory -Path (Join-Path $bareRoot 'Windows') | Out-Null
    Set-Content -LiteralPath (Join-Path $bareRoot 'Windows\readme.txt') -Value 'no hives'
    $bare = Join-Path $work 'bare.wim'
    $null = Invoke-Tool $dism @('/English', '/Capture-Image', "/ImageFile:$bare", "/CaptureDir:$bareRoot", '/Name:bare', '/CheckIntegrity')

    $egress = Join-Path $work 'egress.json'
    Set-Content -LiteralPath $egress -Encoding ASCII -Value '[{"id":"e2e1","remote_addresses":["198.51.100.1"],"evidence":"ws2 e2e fixture"}]'
    $common = @('-ImageFile', $source, '-Index', '1', '-Confirm:$false')
    $gates = @('-OfflineRecoverySourceAvailable', '-AuthorizeOfflineApply', '-AuthorizeOfflinePolicyWrite')

    # --- Inventory and Plan ------------------------------------------------
    $inventoryCopy = Join-Path $work 'inventory.wim'
    Invoke-Phase 'Inventory' 0 (@('-Phase', 'Inventory', '-WorkingCopyPath', $inventoryCopy, '-OutputDirectory', (Join-Path $work 'inventory')) + $common)
    $inventoryJson = Join-Path $work 'inventory\ws2-offline-inventory.json'
    Assert-True 'Inventory writes its evidence' (Test-Path -LiteralPath $inventoryJson)
    Assert-True 'Inventory followed no link out of the image' (-not ((Get-Content -LiteralPath $inventoryJson -Raw) -match 'secret\.xml'))
    # The class sweep on a real mount. Apply below must reproduce its hash.
    $swept = Get-Content -LiteralPath $inventoryJson -Raw | ConvertFrom-Json
    $byClass = @{}
    foreach ($entry in @($swept.ClassCoverage)) { $byClass[$entry.ClassId] = $entry }
    $members = @($swept.ClassMembers)
    $status = @($swept.ClassCoverage | ForEach-Object { "$($_.ClassId)=$($_.EnumerationStatus):$($_.MemberCount)" }) -join ' '
    Write-Stage "class sweep: $($members.Count) members; $status"
    Assert-True 'Class sweep covers all 37 classes' ($byClass.Count -eq 37)
    Assert-True 'Inventory records the image edition, architecture and build' ($swept.ImageMetadata.Edition -eq 'IoTEnterpriseS' -and $swept.ImageMetadata.Architecture -eq 'x64' -and $swept.ImageMetadata.Build -eq '26100' -and $swept.ImageMetadata.WithinSupportedTarget -eq $true)
    Assert-True 'Firmware classes are unobserved, not zero' ($byClass['C32'].EnumerationStatus -eq 'not-enumerable' -and $null -eq $byClass['C32'].MemberCount)
    Assert-True 'Enrollment records sharing the account identifier are linked' (@($members | Where-Object { $_.ClassId -eq 'C02' -and $_.AttributionStatus -eq 'linked' }).Count -ge 2)
    Assert-True 'The enrollment task is linked' (@($members | Where-Object { $_.ClassId -eq 'C06' -and $_.ArtifactType -eq 'ScheduledTask' -and $_.AttributionStatus -eq 'linked' }).Count -ge 1)
    Assert-True 'Certificates and services are listed' (@($members | Where-Object { $_.ClassId -eq 'C23' }).Count -ge 2 -and @($members | Where-Object { $_.Locator -like '*\dmwappushservice' }).Count -ge 1)
    $memberJson = ConvertTo-Json -InputObject $members -Depth 6
    Assert-True 'Class members carry no raw enrollment identifier or profile name' (-not ($memberJson -match $enrollGuid) -and -not ($memberJson -match 'e2e-pbk|Tester'))
    Assert-True 'Coverage table and report are written' ((Test-Path -LiteralPath (Join-Path $work 'inventory\ws2-class-coverage.json')) -and (Test-Path -LiteralPath (Join-Path $work 'inventory\ws2-class-report.md')))
    $last = @(Get-JournalRecords $inventoryCopy) | Select-Object -Last 1
    Assert-True 'Inventory journal ends with the image discarded' ($last.RecordType -eq 'OutcomeCommitted' -and $last.ObservedState -eq 'Discarded') ($last | ConvertTo-Json -Compress)

    $planDirectory = Join-Path $work 'plan'
    Invoke-Phase 'Plan' 0 (@('-Phase', 'Plan', '-WorkingCopyPath', (Join-Path $work 'plan.wim'), '-OutputDirectory', $planDirectory, '-EgressBlockListPath', $egress) + $common)
    $planPath = Join-Path $planDirectory 'ws2-offline-plan.json'
    Assert-True 'Plan writes a plan' (Test-Path -LiteralPath $planPath)
    $planHash = Get-Sha256 $planPath
    $planned = Get-Content -LiteralPath $planPath -Raw | ConvertFrom-Json
    $actionIds = @($planned.PlanCore.Actions | ForEach-Object { [string]$_.ActionId }) -join ' '
    Assert-True 'PlanCore lists every change with its digest' ($planned.PlanCoreDigest -match '^[0-9a-f]{64}$' -and @($planned.PlanCore.Actions).Count -eq 5 -and $actionIds -match 'ACT-05:egress:e2e1' -and $actionIds -match 'ACT-05:task:Automatic-Device-Join') $actionIds
    # Plans changed after review are refused before anything is copied.
    $expiredPlan = Join-Path $work 'expired-plan.json'
    [System.IO.File]::WriteAllText($expiredPlan, ((Get-Content -LiteralPath $planPath -Raw) -replace '("ExpiresAtUtc":\s*")[^"]+(")', '${1}2000-01-01T00:00:00.0000000Z${2}'))
    $editedPlan = Join-Path $work 'edited-plan.json'
    [System.IO.File]::WriteAllText($editedPlan, ((Get-Content -LiteralPath $planPath -Raw) -replace 'DWord 1', 'DWord 0'))
    foreach ($case in @(@('expired', $expiredPlan, 'expired at'), @('edited', $editedPlan, 'does not match its PlanCoreDigest'))) {
        $copy = Join-Path $work ($case[0] + '.wim')
        Invoke-Phase "Apply with an $($case[0]) plan" 12 (@('-Phase', 'Apply', '-WorkingCopyPath', $copy, '-OutputDirectory', (Join-Path $work $case[0]), '-PlanPath', $case[1], '-PlanHash', (Get-Sha256 $case[1]), '-EgressBlockListPath', $egress) + $gates + $common)
        Assert-True "The $($case[0]) plan is refused for that reason and nothing is copied" ($script:lastOutput -match [regex]::Escape($case[2]) -and -not (Test-Path -LiteralPath $copy)) $script:lastOutput
    }

    # --- refusals before anything is copied -------------------------------
    $refused = Join-Path $work 'refused.wim'
    $applyArguments = @('-Phase', 'Apply', '-WorkingCopyPath', $refused, '-OutputDirectory', (Join-Path $work 'refused'), '-PlanPath', $planPath, '-EgressBlockListPath', $egress) + $common
    Invoke-Phase 'Apply without authorization' 12 ($applyArguments + @('-PlanHash', $planHash, '-OfflineRecoverySourceAvailable'))
    Invoke-Phase 'Apply with a wrong plan hash' 13 ($applyArguments + @('-PlanHash', ('0' * 64)) + $gates)
    Assert-True 'Refused Apply runs create nothing' (-not (Test-Path -LiteralPath $refused) -and -not (Test-Path -LiteralPath ($refused + '.TRANSACTIONS.jsonl')) -and -not (Test-Path -LiteralPath (Join-Path $work 'refused')))

    # --- Apply and commit --------------------------------------------------
    $serviced = Join-Path $work 'serviced.wim'
    $applyDirectory = Join-Path $work 'apply'
    $log = Join-Path $work 'apply.log'
    Invoke-Phase 'Apply' 0 (@('-Phase', 'Apply', '-WorkingCopyPath', $serviced, '-OutputDirectory', $applyDirectory, '-PlanPath', $planPath, '-PlanHash', $planHash, '-EgressBlockListPath', $egress, '-LogPath', $log) + $gates + $common)
    $record = Get-Content -LiteralPath (Join-Path $applyDirectory 'ws2-offline-transaction.json') -Raw | ConvertFrom-Json
    Assert-True 'Apply records a commit of this source' ($record.disposition -eq 'Committed' -and $record.source_image_sha256 -eq $sourceSha) ($record | ConvertTo-Json -Compress)
    Assert-True 'Apply records the committed image hash' ($record.committed_image_sha256 -eq (Get-Sha256 $serviced))
    $applied = Get-Content -LiteralPath (Join-Path $applyDirectory 'ws2-offline-apply.json') -Raw | ConvertFrom-Json
    Assert-True 'Apply policy readbacks pass' (@($applied.policies).Count -gt 0 -and @($applied.policies | Where-Object { -not $_.Passed }).Count -eq 0)
    Assert-True 'Apply egress readback passes' (@($applied.egress_block).Count -eq 1 -and [bool]$applied.egress_block[0].passed)
    Assert-True 'Apply disables the join task' ($applied.device_join_task.result -eq 'AppliedOffline') ([string]$applied.device_join_task.reason)
    Assert-True 'Apply writes its log' ((Test-Path -LiteralPath $log) -and (Get-Item -LiteralPath $log).Length -gt 0)
    $approval = Get-Content -LiteralPath (Join-Path $applyDirectory 'ws2-offline-approval.json') -Raw | ConvertFrom-Json
    $authorization = @($approval.Authorizations)[0]
    Assert-True 'Apply records the approval it used' ($approval.PlanCoreDigest -eq $planned.PlanCoreDigest -and $record.plan_core_digest -eq $planned.PlanCoreDigest -and @($approval.AuthorizationReferences)[0] -eq $record.authorization_id -and $authorization.Domain -eq 'OfflineWorkingCopy' -and $approval.RiskDecision.Decision -eq 'Approved') ($approval | ConvertTo-Json -Compress -Depth 4)
    Assert-True 'The commit consumes the authorization' (Test-Path -LiteralPath ($planPath + '.consumed.json'))
    $operations = @(Get-JournalRecords $serviced | Where-Object { $_.RecordType -eq 'OutcomeObserved' } | ForEach-Object { $_.ObservedState })
    Assert-True 'Apply journal observes unload before commit' (($operations -join ',') -match 'HiveUnloaded,HiveUnloaded,Committed') ($operations -join ',')
    $records = @(Get-JournalRecords $serviced)
    $unloaded = @($records | Where-Object { $_.ObservedState -eq 'HiveUnloaded' } | ForEach-Object { $_.Detail })
    Assert-True 'Journal records each hive released and unloaded' ((@($unloaded | Where-Object { $_.HandleStatus -eq 'Released' -and $_.UnloadStatus -eq 'Unloaded' } | ForEach-Object { $_.HiveId } | Sort-Object) -join ',') -eq 'SOFTWARE,SYSTEM') ($unloaded | ConvertTo-Json -Compress)
    $mountIntent = @($records | Where-Object { $_.OperationIdentity -eq 'MountImage' -and $_.RecordType -eq 'IntentRecorded' })[0]
    Assert-True 'Journal records mount ownership and cleanup' ($mountIntent.OwningRunId -and $mountIntent.Detail.MountIdentity -and $mountIntent.Detail.CleanupContract) ($mountIntent | ConvertTo-Json -Compress)

    # --- independent readback of the committed image ------------------------
    $check = Join-Path $work 'check'
    New-Item -ItemType Directory -Path $check | Out-Null
    $null = Invoke-Tool $dism @('/English', '/Mount-Image', "/ImageFile:$serviced", '/Index:1', "/MountDir:$check")
    try {
        $task = Get-Content -LiteralPath (Join-Path $check $taskRelative) -Raw
        Assert-True 'Committed image has the task disabled' ($task -match '<Enabled>false</Enabled>')
        $null = Invoke-Tool $reg @('load', 'HKLM\WSE2E_SOFTWARE', (Join-Path $check 'Windows\System32\config\SOFTWARE'))
        try {
            $plan = Get-Content -LiteralPath $planPath -Raw | ConvertFrom-Json
            foreach ($row in @($plan.ApplicableReEnrollmentReduction)) {
                $relative = [string]$row.Path -replace '^HKLM:\\(SOFTWARE\\)?', ''
                $value = Invoke-Tool $reg @('query', "HKLM\WSE2E_SOFTWARE\$relative", '/v', [string]$row.Name)
                $match = [regex]::Match($value, 'REG_DWORD\s+0x([0-9a-fA-F]+)')
                Assert-True "Committed image holds $relative\$($row.Name)" ($match.Success -and [Convert]::ToInt64($match.Groups[1].Value, 16) -eq [int64]$row.Data) $value
            }
        }
        finally { $null = Invoke-Tool $reg @('unload', 'HKLM\WSE2E_SOFTWARE') }
        $null = Invoke-Tool $reg @('load', 'HKLM\WSE2E_SYSTEM', (Join-Path $check 'Windows\System32\config\SYSTEM'))
        try {
            $rules = Invoke-Tool $reg @('query', 'HKLM\WSE2E_SYSTEM\ControlSet001\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules')
            Assert-True 'Committed image holds the egress rule' ($rules -match '198\.51\.100\.1') $rules
        }
        finally { $null = Invoke-Tool $reg @('unload', 'HKLM\WSE2E_SYSTEM') }
    }
    finally { $null = Invoke-Tool $dism @('/English', '/Unmount-Image', "/MountDir:$check", '/Discard') }

    # --- Verify and Rollback bound to the record ----------------------------
    Invoke-Phase 'Verify the committed image' 0 @('-Phase', 'Verify', '-ImageFile', $serviced, '-Index', '1', '-WorkingCopyPath', (Join-Path $work 'verify.wim'), '-OutputDirectory', $applyDirectory, '-Confirm:$false')
    Invoke-Phase 'Verify the source image' 12 @('-Phase', 'Verify', '-ImageFile', $source, '-Index', '1', '-WorkingCopyPath', (Join-Path $work 'verify-source.wim'), '-OutputDirectory', $applyDirectory, '-Confirm:$false')
    Invoke-Phase 'Rollback to the source' 0 (@('-Phase', 'Rollback', '-OutputDirectory', $applyDirectory) + $common)
    Invoke-Phase 'Rollback from the serviced image' 12 @('-Phase', 'Rollback', '-ImageFile', $serviced, '-Index', '1', '-OutputDirectory', $applyDirectory, '-Confirm:$false')

    # --- discard paths ------------------------------------------------------
    $discardDirectory = Join-Path $work 'discard'
    $replayCopy = Join-Path $work 'replay.wim'
    Invoke-Phase 'Apply the used plan again' 12 (@('-Phase', 'Apply', '-WorkingCopyPath', $replayCopy, '-OutputDirectory', (Join-Path $work 'replay'), '-PlanPath', $planPath, '-PlanHash', $planHash, '-EgressBlockListPath', $egress, '-Discard') + $gates + $common)
    Assert-True 'A used authorization is refused before anything is copied' ($script:lastOutput -match 'already used to commit' -and -not (Test-Path -LiteralPath $replayCopy)) $script:lastOutput
    # A copy of the used plan has no record beside it; the host record still refuses it.
    $copiedPlan = Join-Path $work 'copied\ws2-offline-plan.json'
    New-Item -ItemType Directory -Path (Split-Path -Parent $copiedPlan) | Out-Null
    Copy-Item -LiteralPath $planPath -Destination $copiedPlan
    $copiedRun = Join-Path $work 'copied.wim'
    Invoke-Phase 'Apply a copy of the used plan' 12 (@('-Phase', 'Apply', '-WorkingCopyPath', $copiedRun, '-OutputDirectory', (Join-Path $work 'copied-apply'), '-PlanPath', $copiedPlan, '-PlanHash', $planHash, '-EgressBlockListPath', $egress) + $gates + $common)
    Assert-True 'A copy of a used plan is refused before anything is copied' ($script:lastOutput -match 'already used to commit' -and -not (Test-Path -LiteralPath $copiedRun)) $script:lastOutput
    # The same image planned again gives the same PlanCore under a new plan.
    Invoke-Phase 'Plan again' 0 (@('-Phase', 'Plan', '-WorkingCopyPath', (Join-Path $work 'plan2.wim'), '-OutputDirectory', (Join-Path $work 'plan2'), '-EgressBlockListPath', $egress) + $common)
    $secondPlan = Join-Path $work 'plan2\ws2-offline-plan.json'
    Assert-True 'PlanCore is deterministic' ((Get-Content -LiteralPath $secondPlan -Raw | ConvertFrom-Json).PlanCoreDigest -eq $planned.PlanCoreDigest)
    Invoke-Phase 'Apply with -Discard' 0 (@('-Phase', 'Apply', '-WorkingCopyPath', (Join-Path $work 'discarded.wim'), '-OutputDirectory', $discardDirectory, '-PlanPath', $secondPlan, '-PlanHash', (Get-Sha256 $secondPlan), '-EgressBlockListPath', $egress, '-Discard') + $gates + $common)
    Assert-True 'A discarded Apply does not consume the authorization' (-not (Test-Path -LiteralPath ($secondPlan + '.consumed.json')))
    $record = Get-Content -LiteralPath (Join-Path $discardDirectory 'ws2-offline-transaction.json') -Raw | ConvertFrom-Json
    Assert-True 'Discarded Apply records no committed image' ($record.disposition -eq 'Discarded' -and $null -eq $record.committed_image_sha256)
    $bareCopy = Join-Path $work 'bare-copy.wim'
    Invoke-Phase 'Image without hives' 10 @('-Phase', 'Inventory', '-ImageFile', $bare, '-Index', '1', '-WorkingCopyPath', $bareCopy, '-Confirm:$false')
    $last = @(Get-JournalRecords $bareCopy) | Select-Object -Last 1
    Assert-True 'Failed run discards its mount' ($last.OperationIdentity -eq 'DiscardImage (cleanup)' -and $last.ObservedState -eq 'Discarded') ($last | ConvertTo-Json -Compress)

    # --- WS1 servicing commits through the same link guards -----------------
    $ws1Copy = Join-Path $work 'ws1.wim'
    $ws1Evidence = Join-Path $work 'ws1'
    New-Item -ItemType Directory -Path $ws1Evidence | Out-Null
    $ws1Log = Join-Path $ws1Evidence 'ws1.log'
    $ws1Manifest = Join-Path $ws1Evidence 'manifest.json'
    $before = $failures.Count
    Write-Stage 'WS1 servicing commit'
    Invoke-Phase 'WS1 servicing commit' 0 (@('-WorkingCopyPath', $ws1Copy, '-Backup', '-DisableEnrollmentTasks', '-SetOobeUnattendAnswers', '-RemoveTokenCache', '-RemoveEnrollmentResidue', '-RemoveMdmEnrollmentCertificates', '-RemoveLegacyMdmResidue', '-RemoveDeviceJoinIdentity', '-RemoveAutopilotProfileResidue', '-RemoveIntuneManagementExtension', '-RemoveNetworkResidue', '-RemoveProvisioningPackages', '-RemovePolicyTattoo', '-RemoveEnrollmentTaskCache', '-DisableMdmPlatformServices', '-DisableEnrollmentUriHandler', '-ExportCompressedCopy', '-MountDir', (Join-Path $work 'ws1 mount'), '-EvidenceManifestPath', $ws1Manifest, '-LogPath', $ws1Log) + $common)
    $compressed = Join-Path $work 'ws1-compressed.wim'
    Assert-True 'WS1 exported a compressed copy' (Test-Path -LiteralPath $compressed -PathType Leaf)
    if (Test-Path -LiteralPath $compressed -PathType Leaf) {
        $exported = Invoke-Tool $dism @('/English', '/Get-ImageInfo', "/ImageFile:$compressed", '/Index:1')
        Assert-True 'Compressed copy holds the serviced image' ($exported -match 'ws2-e2e') $exported
    }
    if ($failures.Count -gt $before -and (Test-Path -LiteralPath $ws1Log)) {
        $errors = @(Get-Content -LiteralPath $ws1Log | Where-Object { $_ -match '\[(Error|Warning)\]' } | Select-Object -First 40)
        Write-Host ('::error title=WS1 log errors and warnings::' + ($errors -join '%0A'))
    }
    Assert-True 'WS1 manifest lists the written settings' (@(Select-String -LiteralPath $ws1Manifest -SimpleMatch '"kind":"setting"').Count -gt 0)
    Write-Stage 'WS1 committed image checks'
    $last = @(Get-JournalRecords $ws1Copy) | Select-Object -Last 1
    Assert-True 'WS1 journal ends with the image committed' ($last.RecordType -eq 'OutcomeCommitted' -and $last.ObservedState -eq 'Committed') ($last | ConvertTo-Json -Compress)
    $ws1Check = Join-Path $work 'ws1-check'
    New-Item -ItemType Directory -Path $ws1Check | Out-Null
    $null = Invoke-Tool $dism @('/English', '/Mount-Image', "/ImageFile:$ws1Copy", '/Index:1', "/MountDir:$ws1Check", '/ReadOnly')
    try {
        foreach ($relative in @($taskRelative, $enrollRelative)) {
            $text = Get-Content -LiteralPath (Join-Path $ws1Check $relative) -Raw
            Assert-True "WS1 disabled $relative" ($text -match '<Enabled>false</Enabled>') $text
        }
        Assert-True 'WS1 wrote the OOBE answer file' (Test-Path -LiteralPath (Join-Path $ws1Check 'Windows\Panther\unattend.xml'))
        foreach ($gone in (@($identity, $tbres, $brokerCache, 'Program Files (x86)\Microsoft Intune Management Extension') + $removedFiles)) {
            Assert-True "WS1 removed $gone" (-not (Test-Path -LiteralPath (Join-Path $ws1Check $gone)))
        }
        $hiveCopy = Join-Path $work 'ws1-hives'
        New-Item -ItemType Directory -Path $hiveCopy | Out-Null
        foreach ($name in @('SYSTEM', 'SOFTWARE')) { Copy-Item -LiteralPath (Join-Path $ws1Check "Windows\System32\config\$name") -Destination $hiveCopy }
    }
    finally { $null = Invoke-Tool $dism @('/English', '/Unmount-Image', "/MountDir:$ws1Check", '/Discard') }
    $null = Invoke-Tool $reg @('load', 'HKLM\WSE2E_SOFTWARE', (Join-Path $work 'ws1-hives\SOFTWARE'))
    $null = Invoke-Tool $reg @('load', 'HKLM\WSE2E_SYSTEM', (Join-Path $work 'ws1-hives\SYSTEM'))
    try {
        foreach ($relative in $residueKeys) {
            Assert-True "WS1 removed SOFTWARE\$relative" (-not (Test-RegPresent "HKLM\WSE2E_SOFTWARE\$relative"))
        }
        foreach ($value in @(@('Microsoft\Provisioning\OMADM\Logger', 'CurrentEnrollmentId'), @('Microsoft\Provisioning\Diagnostics\AutoPilot', 'CloudAssignedTenantDomain'))) {
            Assert-True "WS1 removed $($value[1])" (-not (Test-RegPresent ('HKLM\WSE2E_SOFTWARE\' + $value[0]) $value[1]))
        }
        Assert-True 'WS1 reset MmpcEnrollmentFlag to 0' ((Invoke-Tool $reg @('query', 'HKLM\WSE2E_SOFTWARE\Microsoft\Enrollments', '/v', 'MmpcEnrollmentFlag')) -match '0x0\b')
        Assert-True 'WS1 removed the join info' (-not (Test-RegPresent 'HKLM\WSE2E_SYSTEM\ControlSet001\Control\CloudDomainJoin\JoinInfo\e2e'))
        Assert-True 'WS1 disabled the MDM platform service' ((Invoke-Tool $reg @('query', 'HKLM\WSE2E_SYSTEM\ControlSet001\Services\dmwappushservice', '/v', 'Start')) -match '0x4')
        Assert-True 'WS1 kept the unrelated certificate' (Test-RegPresent "HKLM\WSE2E_SOFTWARE\Microsoft\SystemCertificates\My\Certificates\$($otherCert.Thumbprint)")
    }
    finally {
        $null = Invoke-Tool $reg @('unload', 'HKLM\WSE2E_SYSTEM')
        $null = Invoke-Tool $reg @('unload', 'HKLM\WSE2E_SOFTWARE')
    }

    Assert-True 'Source image is unchanged' ((Get-Sha256 $source) -eq $sourceSha)
    $outsideFiles = @(Get-ChildItem -LiteralPath $outside -Force)
    Assert-True 'Nothing outside the images was changed' ($outsideFiles.Count -eq 1 -and (Get-Content -LiteralPath (Join-Path $outside 'secret.xml') -Raw).Trim() -eq '<Task/>')
}
catch {
    # Job logs are not readable through the API; keep every recorded failure.
    $failures.Add(('harness stopped at line {0}: {1}' -f $_.InvocationInfo.ScriptLineNumber, $_.Exception.Message))
}
finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures.Count -gt 0) { throw ('WS2 transaction end-to-end FAILED: ' + ($failures -join ' | ')) }
Write-Host '::notice title=WS2 transaction end-to-end::synthetic image: inventory, plan, apply/commit, readback, verify, rollback, discard and cleanup paths, plus a WS1 commit with the opt-in removals, passed'
