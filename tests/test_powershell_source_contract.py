"""Portable text-level checks for the Windows PowerShell parse harness.

These checks validate source markers and order only. They do not execute the
servicer, PowerShell, DISM, or Windows registry operations.
"""
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-2.0.0.ps1"
POWERSHELL_HARNESS = ROOT / "tests" / "parse-powershell51.ps1"


def source_contract_order_is_valid(source: str) -> bool:
    markers = (
        "if ($WhatIfPreference) {",
        "Write-StatusLog 'Preview only: no log, backup, directory, mount or registry writes.'",
        "$PSCmdlet.ShouldProcess(",
        "[System.IO.File]::Copy($ImageFile, $backupPath, $false)",
    )
    # Scope this WS1 operational-order assertion to its dispatch block. Shared WS2
    # helpers may contain their own ShouldProcess call before the WS1 operation.
    main_at = source.find("# Main\n")
    if main_at < 0:
        return False
    source = source[main_at:]
    positions = [source.find(marker) for marker in markers]
    return all(position >= 0 for position in positions) and positions == sorted(positions)


def enrollment_inventory_contract_is_valid(source: str) -> bool:
    required = (
        "function Get-OfflineEnrollmentInventory {",
        "$keyPath = 'Microsoft\\Enrollments'",
        "& $SubKeyReader -HiveName $HiveName -KeyPath $keyPath -MaximumSubKeys $MaximumEntries",
        "EntryCount = $readCount",
        "SOURCED MS-MDM-ENROLLMENT-DIAGNOSTICS-024",
        "no enrollment state was changed or removed",
        "$enrollmentInventory = @(Get-OfflineEnrollmentInventory -HiveName $script:SoftwareHiveName -SubKeyReader {",
        "Enrollment inventory record: ",
    )
    if not all(marker in source for marker in required):
        return False
    # Must not emit raw enrollment entry names/values.
    forbidden = (
        "SubKeyName = $snapshot.SubKeyName",
        "EntryName = $snapshot.SubKeyName",
        "ValueName = $snapshot.ValueName",
        "Data = $data",
    )
    # Scope the forbidden-name check to the function body only.
    start = source.find("function Get-OfflineEnrollmentInventory {")
    end = source.find("function Get-OfflineAutoLogonInventory {")
    if start < 0 or end <= start:
        return False
    body = source[start:end]
    if any(token in body for token in forbidden):
        return False
    # Wiring must appear before policy writes and must use the read-only subkey snapshot reader.
    wiring = source.find("$enrollmentInventory = @(Get-OfflineEnrollmentInventory")
    writes = source.find("foreach ($policy in $catalog) {")
    subkey_reader = source.find("Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $MaximumSubKeys", wiring)
    return wiring >= 0 and writes >= 0 and subkey_reader >= 0 and wiring < subkey_reader < writes


def winlogon_persistence_contract_is_valid(source: str) -> bool:
    required = (
        "function Get-OfflineWinlogonPersistenceInventory {",
        "$valueNames = @('Shell', 'Userinit', 'Taskman')",
        "$keyPath = 'Microsoft\\Windows NT\\CurrentVersion\\Winlogon'",
        "$winlogonPersistenceInventory = @(Get-OfflineWinlogonPersistenceInventory -HiveName $script:SoftwareHiveName -KeyReader {",
        "Winlogon persistence inventory record: ",
        "no logon configuration was changed or classified",
    )
    if not all(marker in source for marker in required):
        return False
    start = source.find("function Get-OfflineWinlogonPersistenceInventory {")
    end = source.find("function Get-OfflineLsaPersistenceInventory {")
    if start < 0 or end <= start:
        return False
    body = source[start:end]
    # Must read data (persistence values need operator review), not metadata-only.
    if "Get-OfflineRegistryKeyMetadataSnapshot" in body:
        return False
    if "Data = $data" not in body and "Data = $null" not in body:
        return False
    wiring = source.find("$winlogonPersistenceInventory = @(Get-OfflineWinlogonPersistenceInventory")
    writes = source.find("foreach ($policy in $catalog) {")
    if not (wiring >= 0 and writes >= 0 and wiring < writes):
        return False
    wiring_block = source[wiring:writes]
    if "Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues" not in wiring_block:
        return False
    if "Get-OfflineRegistryKeyMetadataSnapshot" in wiring_block:
        return False
    return True


def lsa_persistence_contract_is_valid(source: str) -> bool:
    required = (
        "function Get-OfflineLsaPersistenceInventory {",
        "$valueNames = @('Authentication Packages', 'Notification Packages', 'Security Packages')",
        "$keyPath = \"$ControlSet\\Control\\Lsa\"",
        "$lsaInventory = @(Get-OfflineLsaPersistenceInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -KeyReader {",
        "LSA persistence inventory record: ",
        "no LSA configuration was changed or classified",
    )
    if not all(marker in source for marker in required):
        return False
    start = source.find("function Get-OfflineLsaPersistenceInventory {")
    end = source.find("function Get-OfflinePrintMonitorInventory {")
    if start < 0 or end <= start:
        return False
    body = source[start:end]
    if "Get-OfflineRegistryKeyMetadataSnapshot" in body:
        return False
    if "Data = $data" not in body and "Data = $null" not in body:
        return False
    # Wiring must be in SYSTEM section before WPBT write.
    wiring = source.find("$lsaInventory = @(Get-OfflineLsaPersistenceInventory")
    wpbt = source.find("$wpbtPolicy = @{ Hive = 'SYSTEM'; Path = \"$controlSet\\Control\\Session Manager\"; Name = 'DisableWpbtExecution'")
    if not (wiring >= 0 and wpbt >= 0 and wiring < wpbt):
        return False
    wiring_block = source[wiring:wpbt]
    if "Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues" not in wiring_block:
        return False
    if "Get-OfflineRegistryKeyMetadataSnapshot" in wiring_block:
        return False
    return True


def print_monitor_contract_is_valid(source: str) -> bool:
    required = (
        "function Get-OfflinePrintMonitorInventory {",
        "$rootPath = \"$ControlSet\\Control\\Print\\Monitors\"",
        "$printMonitorInventory = @(Get-OfflinePrintMonitorInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {",
        "Print-monitor inventory record: ",
        "no print configuration was changed or classified",
    )
    if not all(marker in source for marker in required):
        return False
    start = source.find("function Get-OfflinePrintMonitorInventory {")
    end = source.find("function Get-OfflineTimeProviderInventory {")
    if start < 0 or end <= start:
        return False
    body = source[start:end]
    if "Get-OfflineRegistryKeyMetadataSnapshot" in body:
        return False
    wiring = source.find("$printMonitorInventory = @(Get-OfflinePrintMonitorInventory")
    wpbt = source.find("$wpbtPolicy = @{ Hive = 'SYSTEM'; Path = \"$controlSet\\Control\\Session Manager\"; Name = 'DisableWpbtExecution'")
    if not (wiring >= 0 and wpbt >= 0 and wiring < wpbt):
        return False
    wiring_block = source[wiring:wpbt]
    if "Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $MaximumSubKeys" not in wiring_block:
        return False
    if "Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath" not in wiring_block:
        return False
    return True


def time_provider_contract_is_valid(source: str) -> bool:
    required = (
        "function Get-OfflineTimeProviderInventory {",
        "$rootPath = \"$ControlSet\\Services\\W32Time\\TimeProviders\"",
        "$timeProviderInventory = @(Get-OfflineTimeProviderInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {",
        "Time-provider inventory record: ",
        "no time-provider configuration was changed or classified",
    )
    if not all(marker in source for marker in required):
        return False
    start = source.find("function Get-OfflineTimeProviderInventory {")
    end = source.find("function Get-OfflineRunKeyInventory {")
    if start < 0 or end <= start:
        return False
    body = source[start:end]
    if "Get-OfflineRegistryKeyMetadataSnapshot" in body:
        return False
    wiring = source.find("$timeProviderInventory = @(Get-OfflineTimeProviderInventory")
    wpbt = source.find("$wpbtPolicy = @{ Hive = 'SYSTEM'; Path = \"$controlSet\\Control\\Session Manager\"; Name = 'DisableWpbtExecution'")
    if not (wiring >= 0 and wpbt >= 0 and wiring < wpbt):
        return False
    wiring_block = source[wiring:wpbt]
    if "Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $MaximumSubKeys" not in wiring_block:
        return False
    if "Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath" not in wiring_block:
        return False
    return True

def runkey_inventory_contract_is_valid(source: str) -> bool:
    required = (
        "function Get-OfflineRunKeyInventory {",
        "'Microsoft\\Windows\\CurrentVersion\\Run',",
        "'Microsoft\\Windows\\CurrentVersion\\RunOnce',",
        "$runKeyInventory = @(Get-OfflineRunKeyInventory -HiveName $script:SoftwareHiveName -KeyReader {",
        "Run/RunOnce inventory record: ",
        "no registry value was changed or classified",
    )
    if not all(marker in source for marker in required):
        return False
    start = source.find("function Get-OfflineRunKeyInventory {")
    end = source.find("function Get-OfflineFirewallRuleInventory {")
    if start < 0 or end <= start:
        return False
    body = source[start:end]
    if "Get-OfflineRegistryKeyMetadataSnapshot" in body:
        return False
    wiring = source.find("$runKeyInventory = @(Get-OfflineRunKeyInventory")
    writes = source.find("foreach ($policy in $catalog) {")
    log_after = source.find("Write-StatusLog", wiring)
    if not (wiring >= 0 and writes >= 0 and log_after > wiring and wiring < writes):
        return False
    local_block = source[wiring:log_after]
    if "Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath" not in local_block:
        return False
    if "Get-OfflineRegistryKeyMetadataSnapshot" in local_block:
        return False
    return True


def shell_folder_inventory_contract_is_valid(source: str) -> bool:
    required = (
        "function Get-OfflineShellFolderInventory {",
        "'Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders',",
        "'Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders'",
        "$shellFolderInventory = @(Get-OfflineShellFolderInventory -HiveName $script:SoftwareHiveName -KeyReader {",
        "Shell-folder inventory record: ",
        "paths not expanded or followed",
    )
    if not all(marker in source for marker in required):
        return False
    start = source.find("function Get-OfflineShellFolderInventory {")
    end = source.find("function Get-OfflineCertificateInventory {")
    if start < 0 or end <= start:
        return False
    body = source[start:end]
    if "Get-OfflineRegistryKeyMetadataSnapshot" in body:
        return False
    wiring = source.find("$shellFolderInventory = @(Get-OfflineShellFolderInventory")
    writes = source.find("foreach ($policy in $catalog) {")
    log_after = source.find("Write-StatusLog", wiring)
    if not (wiring >= 0 and writes >= 0 and log_after > wiring and wiring < writes):
        return False
    local_block = source[wiring:log_after]
    if "Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues" not in local_block:
        return False
    if "Get-OfflineRegistryKeyMetadataSnapshot" in local_block:
        return False
    return True


def certificate_inventory_contract_is_valid(source: str) -> bool:
    required = (
        "function Get-OfflineCertificateInventory {",
        "'Microsoft\\SystemCertificates'",
        "'Policies\\Microsoft\\SystemCertificates'",
        "$certificateInventory = @(Get-OfflineCertificateInventory -HiveName $script:SoftwareHiveName -SubKeyReader {",
        "Certificate-store inventory record: ",
        "no certificate data read, trust assessed, or entries changed",
    )
    if not all(marker in source for marker in required):
        return False
    start = source.find("function Get-OfflineCertificateInventory {")
    end = source.find("function Get-OfflineEnrollmentInventory {")
    if start < 0 or end <= start:
        return False
    body = source[start:end]
    # Certificate inventory is name-only: no value/blob reads.
    if "Get-OfflineRegistryKeySnapshot" in body:
        return False
    wiring = source.find("$certificateInventory = @(Get-OfflineCertificateInventory")
    writes = source.find("foreach ($policy in $catalog) {")
    log_after = source.find("Write-StatusLog", wiring)
    if not (wiring >= 0 and writes >= 0 and log_after > wiring and wiring < writes):
        return False
    local_block = source[wiring:log_after]
    if "Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $MaximumSubKeys" not in local_block:
        return False
    if "Get-OfflineRegistryKeySnapshot" in local_block:
        return False
    return True


def appinit_inventory_contract_is_valid(source: str) -> bool:
    # AppInit inventory is an inline RegistryValueInventory probe (no dedicated
    # function) over the documented Windows key. Contract asserts read-only
    # wiring, data-reader use, and ordering before catalog writes.
    required = (
        "$appInitKeyPath = 'Microsoft\\Windows NT\\CurrentVersion\\Windows'",
        "$appInitInventory = @(Get-OfflineRegistryValueInventory -HiveName $script:SoftwareHiveName -KeyPath $appInitKeyPath -KeyReader {",
        "AppInit-related inventory record: ",
        "no DLL or load setting was classified or changed",
    )
    if not all(marker in source for marker in required):
        return False
    wiring = source.find("$appInitInventory = @(Get-OfflineRegistryValueInventory -HiveName $script:SoftwareHiveName -KeyPath $appInitKeyPath -KeyReader {")
    writes = source.find("foreach ($policy in $catalog) {")
    log_after = source.find("Write-StatusLog", wiring)
    if not (wiring >= 0 and writes >= 0 and log_after > wiring and wiring < writes):
        return False
    local_block = source[wiring:log_after]
    if "Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues" not in local_block:
        return False
    if "Get-OfflineRegistryKeyMetadataSnapshot" in local_block:
        return False
    return True

def autologon_inventory_contract_is_valid(source: str) -> bool:
    required = (
        "function Get-OfflineAutoLogonInventory {",
        "'AutoAdminLogon', 'DefaultUserName', 'DefaultPassword', 'DefaultDomainName'",
        "Never return registry data.",
        "$autoLogonInventory = @(Get-OfflineAutoLogonInventory -HiveName $script:SoftwareHiveName -KeyReader {",
        "Winlogon AutoAdminLogon metadata: ",
        "Value data is deliberately omitted; no logon configuration was changed.",
    )
    if not all(marker in source for marker in required):
        return False
    start = source.find("function Get-OfflineAutoLogonInventory {")
    end = source.find("function Get-OfflineWinlogonPersistenceInventory {")
    if start < 0 or end <= start:
        return False
    body = source[start:end]
    # AutoLogon inventory must stay metadata-only (no value data / no data reader).
    if "Get-OfflineRegistryKeySnapshot" in body:
        return False
    if "Data = $data" in body:
        return False
    wiring = source.find("$autoLogonInventory = @(Get-OfflineAutoLogonInventory")
    writes = source.find("foreach ($policy in $catalog) {")
    log_after = source.find("Write-StatusLog", wiring)
    if not (wiring >= 0 and writes >= 0 and log_after > wiring and wiring < writes):
        return False
    local_block = source[wiring:log_after]
    if "Get-OfflineRegistryKeyMetadataSnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues" not in local_block:
        return False
    # Must not use the data-returning snapshot reader in the wiring.
    if "Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath" in local_block:
        return False
    return True


def ifeo_inventory_contract_is_valid(source: str) -> bool:
    # IFEO inventory is an inline RegistryPathInventory probe (no dedicated
    # function). Contract asserts read-only path/value reader wiring and
    # ordering before catalog writes.
    required = (
        "$ifeoRoots = @('Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options')",
        "$ifeoRows = @(Get-OfflineRegistryPathInventory -HiveName $script:SoftwareHiveName -RootPath $ifeoRoot -SubKeyReader {",
        "IFEO inventory record: ",
        "no launch configuration was classified or changed.",
    )
    if not all(marker in source for marker in required):
        return False
    wiring = source.find("$ifeoRows = @(Get-OfflineRegistryPathInventory -HiveName $script:SoftwareHiveName -RootPath $ifeoRoot -SubKeyReader {")
    writes = source.find("foreach ($policy in $catalog) {")
    log_after = source.find("Write-StatusLog", wiring)
    if not (wiring >= 0 and writes >= 0 and log_after > wiring and wiring < writes):
        return False
    local_block = source[wiring:log_after]
    if "Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys 256" not in local_block:
        return False
    if "Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues" not in local_block:
        return False
    if "Get-OfflineRegistryKeyMetadataSnapshot" in local_block:
        return False
    return True

def firewall_inventory_contract_is_valid(source: str) -> bool:
    required = (
        "function Get-OfflineFirewallRuleInventory {",
        "$keyPath = \"$ControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules\"",
        "$firewallInventory = @(Get-OfflineFirewallRuleInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -KeyReader {",
        "FirewallRules inventory record: ",
        "no rule was created, changed, or evaluated for containment.",
    )
    if not all(marker in source for marker in required):
        return False
    start = source.find("function Get-OfflineFirewallRuleInventory {")
    end = source.find("function Get-OfflineDefaultHiveCandidate {")
    if start < 0 or end <= start:
        return False
    body = source[start:end]
    if "Get-OfflineRegistryKeyMetadataSnapshot" in body:
        return False
    wiring = source.find("$firewallInventory = @(Get-OfflineFirewallRuleInventory")
    wpbt = source.find("$wpbtPolicy = @{ Hive = 'SYSTEM'; Path = \"$controlSet\\Control\\Session Manager\"; Name = 'DisableWpbtExecution'")
    log_after = source.find("Write-StatusLog", wiring)
    if not (wiring >= 0 and wpbt >= 0 and log_after > wiring and wiring < wpbt):
        return False
    local_block = source[wiring:log_after]
    if "Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath" not in local_block:
        return False
    if "Get-OfflineRegistryKeyMetadataSnapshot" in local_block:
        return False
    return True


def service_inventory_contract_is_valid(source: str) -> bool:
    required = (
        "function Get-OfflineServiceInventory {",
        "$serviceRoot = \"$ControlSet\\Services\"",
        "$serviceInventory = @(Get-OfflineServiceInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {",
        "Service inventory record: ",
        "no service was classified, changed, or removed.",
    )
    if not all(marker in source for marker in required):
        return False
    start = source.find("function Get-OfflineServiceInventory {")
    end = source.find("function Get-OfflineRegistryPathInventory {")
    if start < 0 or end <= start:
        return False
    body = source[start:end]
    if "Get-OfflineRegistryKeyMetadataSnapshot" in body:
        return False
    wiring = source.find("$serviceInventory = @(Get-OfflineServiceInventory")
    wpbt = source.find("$wpbtPolicy = @{ Hive = 'SYSTEM'; Path = \"$controlSet\\Control\\Session Manager\"; Name = 'DisableWpbtExecution'")
    log_after = source.find("Write-StatusLog", wiring)
    if not (wiring >= 0 and wpbt >= 0 and log_after > wiring and wiring < wpbt):
        return False
    local_block = source[wiring:log_after]
    if "Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $maximumSubKeys" not in local_block:
        return False
    if "Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath" not in local_block:
        return False
    if "Get-OfflineRegistryKeyMetadataSnapshot" in local_block:
        return False
    return True

def default_hive_candidate_contract_is_valid(source: str) -> bool:
    required = (
        "function Get-OfflineDefaultHiveCandidate {",
        "Metadata only; no hive load, byte read or transaction-log replay.",
        "SkippedReparsePoint",
        "$defaultHiveCandidate = Get-OfflineDefaultHiveCandidate -ImageRoot $script:MountDirPath",
        "Default-profile hive candidate (not loaded or validated): ",
    )
    if not all(marker in source for marker in required):
        return False
    start = source.find("function Get-OfflineDefaultHiveCandidate {")
    end = source.find("function Get-OfflineStartupFolderInventory {")
    if start < 0 or end <= start:
        return False
    body = source[start:end]
    # Must not load/read the hive.
    forbidden = ("reg.exe load", "Registry::Load", "OpenSubKey", "Get-Content", "[System.IO.File]::Read")
    if any(token in body for token in forbidden):
        return False
    wiring = source.find("$defaultHiveCandidate = Get-OfflineDefaultHiveCandidate -ImageRoot $script:MountDirPath")
    wpbt = source.find("$wpbtPolicy = @{ Hive = 'SYSTEM'; Path = \"$controlSet\\Control\\Session Manager\"; Name = 'DisableWpbtExecution'")
    if not (wiring >= 0 and wpbt >= 0 and wiring < wpbt):
        return False
    return True


def startup_folder_inventory_contract_is_valid(source: str) -> bool:
    required = (
        "function Get-OfflineStartupFolderInventory {",
        "SkippedReparsePoint",
        "$startupInventory = @(Get-OfflineStartupFolderInventory -ImageRoot $script:MountDirPath)",
        "Startup inventory record: ",
        "no shortcut was resolved or launched, and no item was changed.",
    )
    if not all(marker in source for marker in required):
        return False
    start = source.find("function Get-OfflineStartupFolderInventory {")
    end = source.find("function Get-OfflineControlSet {")
    if start < 0 or end <= start:
        return False
    body = source[start:end]
    # Metadata-only inventory; must not execute/resolve startup payloads.
    forbidden = ("Start-Process", "Invoke-Item", ".lnk", "WScript.Shell")
    if any(token.lower() in body.lower() for token in forbidden):
        return False
    wiring = source.find("$startupInventory = @(Get-OfflineStartupFolderInventory -ImageRoot $script:MountDirPath)")
    wpbt = source.find("$wpbtPolicy = @{ Hive = 'SYSTEM'; Path = \"$controlSet\\Control\\Session Manager\"; Name = 'DisableWpbtExecution'")
    if not (wiring >= 0 and wpbt >= 0 and wiring < wpbt):
        return False
    return True

def unload_before_commit_contract_is_valid(source: str) -> bool:
    # Safety contract (B4): hives must be unloaded before DISM /Commit; a failed
    # unload must throw so the image is not committed with a dirty/locked hive.
    required = (
        "function Dismount-OfflineHive {",
        "throw \"$lastError Hive handles may still be open",
        "Dismount-OfflineHive -HiveName $script:SystemHiveName",
        "Dismount-OfflineHive -HiveName $script:SoftwareHiveName",
        "$script:SoftwareHiveLoaded = $false",
        "'/Commit', '/CheckIntegrity'",
    )
    if not all(marker in source for marker in required):
        return False
    # Scoped to the WS1 main flow; the WS2 owner has its own contract in
    # test_servicing_transaction.py. Dismounts must happen before DISM commit.
    source = source[source.find("\n# Main\n"):]
    system_dismount = source.find("Dismount-OfflineHive -HiveName $script:SystemHiveName")
    software_dismount = source.find("Dismount-OfflineHive -HiveName $script:SoftwareHiveName")
    commit = source.find("'/Commit', '/CheckIntegrity'")
    if not (system_dismount >= 0 and software_dismount >= 0 and commit >= 0):
        return False
    if not (system_dismount < commit and software_dismount < commit):
        return False
    # The normal (non-cleanup) SOFTWARE dismount must clear the loaded flag before commit.
    software_flag_clear = source.find("$script:SoftwareHiveLoaded = $false", software_dismount)
    if not (software_dismount < software_flag_clear < commit):
        return False
    # Cleanup path must still be best-effort (AllowMissing) and must not be the main-path guard.
    cleanup_system = source.find("Dismount-OfflineHive -HiveName $script:SystemHiveName -AllowMissing")
    cleanup_software = source.find("Dismount-OfflineHive -HiveName $script:SoftwareHiveName -AllowMissing")
    if cleanup_system < 0 or cleanup_software < 0:
        return False
    if not (commit < cleanup_system and commit < cleanup_software):
        return False
    return True

def backup_before_mount_contract_is_valid(source: str) -> bool:
    # Safety contract (B4): apply copies/hashes backup before any mount/write.
    backup = "[System.IO.File]::Copy($ImageFile, $backupPath, $false)"
    mount = "Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList $mountArgs -Description 'DISM /Mount-Image'"
    # T111: hashing goes through the servicer's WhatIf-safe helper. Get-FileHash is a
    # ShouldProcess cmdlet, so under -WhatIf it emits nothing and `.Hash` throws - which
    # killed the preview gate on a real run. Hashing is a read, so it must always work.
    helper_definition = "function Get-ServicerFileHash {"
    backup_hash = "(Get-ServicerFileHash -Path $ImageFile)"
    backup_hash_dst = "(Get-ServicerFileHash -Path $backupPath)"
    markers = (backup, mount, backup_hash, backup_hash_dst)
    if not all(marker in source for marker in markers):
        return False
    b = source.find(backup)
    h1 = source.find(backup_hash)
    h2 = source.find(backup_hash_dst)
    m = source.find(mount)
    if -1 in (b, h1, h2, m):
        return False
    # Hard invariants (safety, B4): the backup copy and the source SHA-256 both
    # precede the backup-vs-source comparison, and everything precedes the mount.
    # The source SHA-256 may legitimately be recorded during validation time
    # (before the backup copy) as well as in the backup block, so h1 is not
    # required to follow b.
    return b < h2 < m and h1 < h2 < m


def docommit_gate_contract_is_valid(source: str) -> bool:
    # Safety contract (B4/B6): Discard/WhatIf must not take the commit path.
    gate = "$doCommit = (-not $Discard) -and (-not $WhatIfPreference)"
    gate_if = "if ($doCommit) {"
    commit = "'/Commit', '/CheckIntegrity'"
    discard = "Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @('/Unmount-Image', \"/MountDir:`\"$($script:MountDirPath)`\"\", '/Discard') -Description 'DISM /Unmount-Image /Discard'"
    markers = (gate, gate_if, commit, discard)
    source = source[source.find("\n# Main\n"):]  # WS1 main flow.
    if not all(marker in source for marker in markers):
        return False
    g = source.find(gate)
    gi = source.find(gate_if)
    c = source.find(commit)
    d = source.find(discard)
    return -1 not in (g, gi, c, d) and g < gi < c < d

def force_and_preview_gate_contract_is_valid(source: str) -> bool:
    # Safety contract (B4): -Force never overwrites backup; preview/WhatIf is
    # no-write and returns before approval/backup/mount; ShouldProcess gates apply.
    required = (
        "if ($Force) { throw '-Force is no longer supported: backups are never overwritten. Preserve the existing backup and use a new WIM copy.' }",
        "if ($WhatIfPreference) {",
        "Write-StatusLog 'Preview only: no log, backup, directory, mount or registry writes.'",
        "$PSCmdlet.ShouldProcess(",
        "Write-StatusLog 'Operation declined; no script changes made. DISM may have written image-info diagnostic logs.' -Level Warning",
    )
    # WS2's in-file adapter functions can contain independent ShouldProcess
    # calls; assess the WS1 operational gate only in the main dispatch block.
    if "[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]" not in source:
        return False
    main_at = source.find("# Main\n")
    if main_at < 0:
        return False
    source = source[main_at:]
    if not all(marker in source for marker in required):
        return False
    force = source.find("if ($Force) { throw '-Force is no longer supported")
    whatif = source.find("if ($WhatIfPreference) {")
    preview_msg = source.find("Write-StatusLog 'Preview only: no log, backup, directory, mount or registry writes.'")
    should = source.find("$PSCmdlet.ShouldProcess(")
    declined = source.find("Write-StatusLog 'Operation declined; no script changes made. DISM may have written image-info diagnostic logs.' -Level Warning")
    backup = source.find("[System.IO.File]::Copy($ImageFile, $backupPath, $false)")
    return -1 not in (force, whatif, preview_msg, should, declined, backup) and force < whatif < preview_msg < should < declined < backup


class PowerShellSourceContractTests(unittest.TestCase):
    def test_harness_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        product_markers = (
            "[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]",
            "if ($Force) { throw '-Force is no longer supported:",
            "if ($WhatIfPreference) {",
            "$PSCmdlet.ShouldProcess(",
            "[System.IO.File]::Copy($ImageFile, $backupPath, $false)",
            "Write-StatusLog 'Preview only: no log, backup, directory, mount or registry writes.'",
        )
        harness_markers = (
            "[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = ''High'')]",
            "if ($Force) { throw ''-Force is no longer supported:",
            "if ($WhatIfPreference) {",
            "$PSCmdlet.ShouldProcess(",
            "`$ImageFile, `$backupPath, `$false)",
            "Write-StatusLog 'Preview only: no log, backup, directory, mount or registry writes.'",
        )
        for product_marker, harness_marker in zip(product_markers, harness_markers):
            with self.subTest(marker=product_marker):
                self.assertIn(product_marker, product)
                self.assertIn(harness_marker, harness)
        self.assertTrue(source_contract_order_is_valid(product))

    def test_windows_harness_scopes_order_to_ws1_main_dispatch(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        # The harness's original whole-file first-match search selected a WS2
        # helper's ShouldProcess before the WS1 preview marker and failed CI.
        self.assertIn("$mainMarker = '# Main'", harness)
        self.assertIn("$mainIndex = $SourceText.IndexOf($mainMarker, [System.StringComparison]::Ordinal)", harness)
        self.assertIn("if ($mainIndex -lt 0) { return $false }", harness)
        self.assertIn("$mainText = $SourceText.Substring($mainIndex)", harness)
        for variable in ("previewIndex", "previewReturnIndex", "approvalIndex", "backupIndex"):
            self.assertIn(f"${variable} = $mainText.IndexOf(", harness)
        main_at = product.find("# Main\n")
        preview = "Write-StatusLog 'Preview only: no log, backup, directory, mount or registry writes.'"
        self.assertLess(product.find("$PSCmdlet.ShouldProcess("), product.find(preview))
        self.assertGreater(product.find("$PSCmdlet.ShouldProcess(", main_at), product.find(preview, main_at))
        self.assertTrue(source_contract_order_is_valid(product))
        mutated = product[:main_at] + product[main_at:].replace("$PSCmdlet.ShouldProcess(", "", 1)
        self.assertNotEqual(mutated, product)
        self.assertFalse(source_contract_order_is_valid(mutated))

    def test_product_code_avoids_smart_quotes_in_parameter_strings(self):
        product = PRODUCT.read_text(encoding="utf-8")
        # PowerShell treats U+2019 as a closing quote, even inside an ASCII
        # single-quoted parameter HelpMessage. The resulting parse errors cascade.
        smart_quotes = "\u2018\u2019\u201c\u201d"
        def smart_quote_lines(source):
            return [i for i, line in enumerate(source.splitlines(), 1)
                    if not line.lstrip().startswith('#') and any(c in line for c in smart_quotes)]
        self.assertEqual(smart_quote_lines(product), [])
        marker = 'Authorize the offline Apply of selected re-enrollment-reduction policy values to the mounted image.'
        self.assertIn(marker, product)
        mutated = product.replace(marker, 'Explicitly authorize restoration from this run\u2019s verified local backups.', 1)
        self.assertNotEqual(mutated, product)
        self.assertEqual(len(smart_quote_lines(mutated)), 1)

    def test_pester_child_capture_preserves_expected_native_stderr(self):
        pester = (ROOT / 'tests/WIM-Servicer.DotSource.Tests.ps1').read_text(encoding='utf-8-sig')
        self.assertIn('function global:Invoke-WimPesterChild {', pester)
        self.assertIn('$savedPreference = $ErrorActionPreference', pester)
        self.assertIn("$ErrorActionPreference = 'Continue'", pester)
        self.assertIn('$global:LASTEXITCODE = $LASTEXITCODE', pester)
        self.assertIn('finally { $ErrorActionPreference = $savedPreference }', pester)
        self.assertNotIn('& $powershell -NoLogo', pester)
        self.assertIn('Invoke-WimPesterChild -Executable $powershell -Arguments', pester)

    def test_missing_backup_call_is_rejected_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        backup_call = "[System.IO.File]::Copy($ImageFile, $backupPath, $false)"
        mutated = product.replace(backup_call, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(source_contract_order_is_valid(mutated))

    def test_product_ps1_preserves_utf8_bom(self):
        raw = PRODUCT.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), "WIM-Servicer-2.0.0.ps1 must retain UTF-8 BOM (edit tools may strip it)")

    def test_product_ps1_bom_guard_rejects_stripped_bom_negative_control(self):
        raw = PRODUCT.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
        mutated = raw.lstrip(b"\xef\xbb\xbf")
        self.assertNotEqual(mutated, raw, "negative control must mutate its fixture")
        self.assertFalse(mutated.startswith(b"\xef\xbb\xbf"))

    def test_enrollment_inventory_is_read_only_metadata_and_wired_before_writes(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(enrollment_inventory_contract_is_valid(product))
        doc = (ROOT / "docs/offline-inventory-coverage.md").read_text(encoding="utf-8")
        self.assertIn("MDM enrollment entries", doc)
        self.assertIn("Microsoft\\Enrollments", doc)
        self.assertIn("MS-MDM-ENROLLMENT-DIAGNOSTICS-024", doc)
        self.assertNotIn("is not currently inventoried by this pass", doc)

    def test_enrollment_inventory_contract_rejects_removed_wiring_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$enrollmentInventory = @(Get-OfflineEnrollmentInventory -HiveName $script:SoftwareHiveName -SubKeyReader {"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(enrollment_inventory_contract_is_valid(mutated))

    def test_enrollment_inventory_contract_rejects_leaked_entry_name_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        # Simulate a regression that emits enrollment entry names (tenant/device identifiers).
        start = product.find("function Get-OfflineEnrollmentInventory {")
        end = product.find("function Get-OfflineAutoLogonInventory {")
        self.assertGreater(start, -1)
        self.assertGreater(end, start)
        body = product[start:end]
        mutated_body = body.replace(
            "EntryCount = $readCount",
            "EntryCount = $readCount; SubKeyName = $snapshot.SubKeyName",
            1,
        )
        self.assertNotEqual(mutated_body, body, "negative control must mutate its fixture")
        mutated = product[:start] + mutated_body + product[end:]
        self.assertFalse(enrollment_inventory_contract_is_valid(mutated))

    def test_harness_enrollment_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "function Get-OfflineEnrollmentInventory {",
            "SOURCED MS-MDM-ENROLLMENT-DIAGNOSTICS-024",
            "$enrollmentInventory = @(Get-OfflineEnrollmentInventory -HiveName $script:SoftwareHiveName -SubKeyReader {",
            "no enrollment state was changed or removed",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        # Harness must include its own negative control for the wiring guard.
        self.assertIn("Static source-contract negative control failed: missing enrollment wiring was accepted.", harness)
        self.assertIn("$mutatedEnrollmentText = $productText.Replace($enrollmentWiringMarker, '')", harness)

    def test_winlogon_persistence_inventory_is_read_only_and_wired_before_writes(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(winlogon_persistence_contract_is_valid(product))
        doc = (ROOT / "docs/offline-inventory-coverage.md").read_text(encoding="utf-8")
        self.assertIn("Winlogon persistence values", doc)
        self.assertIn("Shell", doc)
        self.assertIn("Userinit", doc)
        self.assertIn("Taskman", doc)

    def test_winlogon_persistence_contract_rejects_removed_wiring_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$winlogonPersistenceInventory = @(Get-OfflineWinlogonPersistenceInventory -HiveName $script:SoftwareHiveName -KeyReader {"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(winlogon_persistence_contract_is_valid(mutated))

    def test_winlogon_persistence_contract_rejects_metadata_only_reader_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        wiring = product.find("$winlogonPersistenceInventory = @(Get-OfflineWinlogonPersistenceInventory")
        writes = product.find("foreach ($policy in $catalog) {")
        self.assertGreater(wiring, -1)
        self.assertGreater(writes, wiring)
        wiring_block = product[wiring:writes]
        mutated_block = wiring_block.replace(
            "Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues",
            "Get-OfflineRegistryKeyMetadataSnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues",
            1,
        )
        self.assertNotEqual(mutated_block, wiring_block, "negative control must mutate its fixture")
        mutated = product[:wiring] + mutated_block + product[writes:]
        self.assertFalse(winlogon_persistence_contract_is_valid(mutated))

    def test_harness_winlogon_persistence_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "function Get-OfflineWinlogonPersistenceInventory {",
            "Winlogon Shell/Userinit/Taskman",
            "$winlogonPersistenceInventory = @(Get-OfflineWinlogonPersistenceInventory -HiveName $script:SoftwareHiveName -KeyReader {",
            "no logon configuration was changed or classified",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing Winlogon persistence wiring was accepted.", harness)
        self.assertIn("$mutatedWinlogonPersistenceText = $productText.Replace($winlogonPersistenceWiringMarker, '')", harness)

    def test_lsa_persistence_inventory_is_read_only_and_wired_before_wpbt_write(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(lsa_persistence_contract_is_valid(product))
        doc = (ROOT / "docs/offline-inventory-coverage.md").read_text(encoding="utf-8")
        self.assertIn("LSA SSP/AP packages", doc)
        self.assertIn("Authentication Packages", doc)
        self.assertIn("Security Packages", doc)

    def test_lsa_persistence_contract_rejects_removed_wiring_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$lsaInventory = @(Get-OfflineLsaPersistenceInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -KeyReader {"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(lsa_persistence_contract_is_valid(mutated))

    def test_lsa_persistence_contract_rejects_metadata_only_reader_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        wiring = product.find("$lsaInventory = @(Get-OfflineLsaPersistenceInventory")
        wpbt = product.find("$wpbtPolicy = @{ Hive = 'SYSTEM'; Path = \"$controlSet\\Control\\Session Manager\"; Name = 'DisableWpbtExecution'")
        self.assertGreater(wiring, -1)
        self.assertGreater(wpbt, wiring)
        wiring_block = product[wiring:wpbt]
        mutated_block = wiring_block.replace(
            "Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues",
            "Get-OfflineRegistryKeyMetadataSnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues",
            1,
        )
        self.assertNotEqual(mutated_block, wiring_block, "negative control must mutate its fixture")
        mutated = product[:wiring] + mutated_block + product[wpbt:]
        self.assertFalse(lsa_persistence_contract_is_valid(mutated))

    def test_harness_lsa_persistence_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "function Get-OfflineLsaPersistenceInventory {",
            "LSA SSP/AP package lists",
            "$lsaInventory = @(Get-OfflineLsaPersistenceInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -KeyReader {",
            "no LSA configuration was changed or classified",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing LSA persistence wiring was accepted.", harness)
        self.assertIn("$mutatedLsaText = $productText.Replace($lsaWiringMarker, '')", harness)

    def test_print_monitor_inventory_is_read_only_and_wired_before_wpbt_write(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(print_monitor_contract_is_valid(product))
        doc = (ROOT / "docs/offline-inventory-coverage.md").read_text(encoding="utf-8")
        self.assertIn("Print monitors", doc)
        self.assertIn("ControlSet\\Control\\Print\\Monitors", doc)

    def test_print_monitor_contract_rejects_removed_wiring_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$printMonitorInventory = @(Get-OfflinePrintMonitorInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(print_monitor_contract_is_valid(mutated))

    def test_harness_print_monitor_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "function Get-OfflinePrintMonitorInventory {",
            "print monitors",
            "$printMonitorInventory = @(Get-OfflinePrintMonitorInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {",
            "no print configuration was changed or classified",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing print-monitor wiring was accepted.", harness)
        self.assertIn("$mutatedPrintMonitorText = $productText.Replace($printMonitorWiringMarker, '')", harness)

    def test_time_provider_inventory_is_read_only_and_wired_before_wpbt_write(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(time_provider_contract_is_valid(product))
        doc = (ROOT / "docs/offline-inventory-coverage.md").read_text(encoding="utf-8")
        self.assertIn("Time providers", doc)
        self.assertIn("W32Time\\TimeProviders", doc)

    def test_time_provider_contract_rejects_removed_wiring_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$timeProviderInventory = @(Get-OfflineTimeProviderInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(time_provider_contract_is_valid(mutated))

    def test_harness_time_provider_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "function Get-OfflineTimeProviderInventory {",
            "W32Time time providers",
            "$timeProviderInventory = @(Get-OfflineTimeProviderInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {",
            "no time-provider configuration was changed or classified",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing time-provider wiring was accepted.", harness)
        self.assertIn("$mutatedTimeProviderText = $productText.Replace($timeProviderWiringMarker, '')", harness)

    def test_runkey_inventory_is_read_only_and_wired_before_policy_writes(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(runkey_inventory_contract_is_valid(product))

    def test_runkey_contract_rejects_removed_wiring_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$runKeyInventory = @(Get-OfflineRunKeyInventory -HiveName $script:SoftwareHiveName -KeyReader {"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(runkey_inventory_contract_is_valid(mutated))

    def test_harness_runkey_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "function Get-OfflineRunKeyInventory {",
            "$runKeyInventory = @(Get-OfflineRunKeyInventory -HiveName $script:SoftwareHiveName -KeyReader {",
            "no registry value was changed or classified",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing Run/RunOnce wiring was accepted.", harness)
        self.assertIn("$mutatedRunKeyText = $productText.Replace($runKeyWiringMarker, '')", harness)

    def test_shell_folder_inventory_is_read_only_and_wired_before_policy_writes(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(shell_folder_inventory_contract_is_valid(product))

    def test_shell_folder_contract_rejects_removed_wiring_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$shellFolderInventory = @(Get-OfflineShellFolderInventory -HiveName $script:SoftwareHiveName -KeyReader {"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(shell_folder_inventory_contract_is_valid(mutated))

    def test_harness_shell_folder_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "function Get-OfflineShellFolderInventory {",
            "$shellFolderInventory = @(Get-OfflineShellFolderInventory -HiveName $script:SoftwareHiveName -KeyReader {",
            "paths not expanded or followed",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing shell-folder wiring was accepted.", harness)
        self.assertIn("$mutatedShellFolderText = $productText.Replace($shellFolderWiringMarker, '')", harness)

    def test_certificate_inventory_is_read_only_name_only_and_wired_before_policy_writes(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(certificate_inventory_contract_is_valid(product))

    def test_certificate_contract_rejects_removed_wiring_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$certificateInventory = @(Get-OfflineCertificateInventory -HiveName $script:SoftwareHiveName -SubKeyReader {"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(certificate_inventory_contract_is_valid(mutated))

    def test_harness_certificate_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "function Get-OfflineCertificateInventory {",
            "$certificateInventory = @(Get-OfflineCertificateInventory -HiveName $script:SoftwareHiveName -SubKeyReader {",
            "no certificate data read, trust assessed, or entries changed",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing certificate-inventory wiring was accepted.", harness)
        self.assertIn("$mutatedCertificateText = $productText.Replace($certificateWiringMarker, '')", harness)

    def test_appinit_inventory_is_read_only_and_wired_before_policy_writes(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(appinit_inventory_contract_is_valid(product))

    def test_appinit_contract_rejects_removed_wiring_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$appInitInventory = @(Get-OfflineRegistryValueInventory -HiveName $script:SoftwareHiveName -KeyPath $appInitKeyPath -KeyReader {"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(appinit_inventory_contract_is_valid(mutated))

    def test_harness_appinit_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        # The key-path literal appears in the harness as a PS-escaped single-quoted
        # string; check the product contract directly and cross-check the remaining
        # markers/harness wiring literally.
        self.assertIn("$appInitKeyPath = 'Microsoft\\Windows NT\\CurrentVersion\\Windows'", product)
        markers = (
            "$appInitInventory = @(Get-OfflineRegistryValueInventory -HiveName $script:SoftwareHiveName -KeyPath $appInitKeyPath -KeyReader {",
            "no DLL or load setting was classified or changed",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing AppInit wiring was accepted.", harness)
        self.assertIn("$mutatedAppInitText = $productText.Replace($appInitWiringMarker, '')", harness)

    def test_autologon_inventory_is_metadata_only_and_wired_before_policy_writes(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(autologon_inventory_contract_is_valid(product))

    def test_autologon_contract_rejects_removed_wiring_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$autoLogonInventory = @(Get-OfflineAutoLogonInventory -HiveName $script:SoftwareHiveName -KeyReader {"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(autologon_inventory_contract_is_valid(mutated))

    def test_harness_autologon_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "function Get-OfflineAutoLogonInventory {",
            "$autoLogonInventory = @(Get-OfflineAutoLogonInventory -HiveName $script:SoftwareHiveName -KeyReader {",
            "Value data is deliberately omitted; no logon configuration was changed.",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing AutoLogon wiring was accepted.", harness)
        self.assertIn("$mutatedAutoLogonText = $productText.Replace($autoLogonWiringMarker, '')", harness)

    def test_ifeo_inventory_is_read_only_and_wired_before_policy_writes(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(ifeo_inventory_contract_is_valid(product))

    def test_ifeo_contract_rejects_removed_wiring_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$ifeoRows = @(Get-OfflineRegistryPathInventory -HiveName $script:SoftwareHiveName -RootPath $ifeoRoot -SubKeyReader {"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(ifeo_inventory_contract_is_valid(mutated))

    def test_harness_ifeo_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "$ifeoRows = @(Get-OfflineRegistryPathInventory -HiveName $script:SoftwareHiveName -RootPath $ifeoRoot -SubKeyReader {",
            "no launch configuration was classified or changed.",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing IFEO wiring was accepted.", harness)
        self.assertIn("$mutatedIfeoText = $productText.Replace($ifeoWiringMarker, '')", harness)

    def test_firewall_inventory_is_read_only_and_wired_before_wpbt_write(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(firewall_inventory_contract_is_valid(product))

    def test_firewall_contract_rejects_removed_wiring_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$firewallInventory = @(Get-OfflineFirewallRuleInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -KeyReader {"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(firewall_inventory_contract_is_valid(mutated))

    def test_harness_firewall_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "function Get-OfflineFirewallRuleInventory {",
            "$firewallInventory = @(Get-OfflineFirewallRuleInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -KeyReader {",
            "no rule was created, changed, or evaluated for containment.",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing FirewallRules wiring was accepted.", harness)
        self.assertIn("$mutatedFirewallText = $productText.Replace($firewallWiringMarker, '')", harness)

    def test_service_inventory_is_read_only_and_wired_before_wpbt_write(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(service_inventory_contract_is_valid(product))

    def test_service_contract_rejects_removed_wiring_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$serviceInventory = @(Get-OfflineServiceInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(service_inventory_contract_is_valid(mutated))

    def test_harness_service_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "function Get-OfflineServiceInventory {",
            "$serviceInventory = @(Get-OfflineServiceInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {",
            "no service was classified, changed, or removed.",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing service/driver wiring was accepted.", harness)
        self.assertIn("$mutatedServiceText = $productText.Replace($serviceWiringMarker, '')", harness)

    def test_default_hive_candidate_is_metadata_only_and_wired_before_wpbt_write(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(default_hive_candidate_contract_is_valid(product))

    def test_default_hive_candidate_contract_rejects_removed_wiring_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$defaultHiveCandidate = Get-OfflineDefaultHiveCandidate -ImageRoot $script:MountDirPath"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(default_hive_candidate_contract_is_valid(mutated))

    def test_harness_default_hive_candidate_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "function Get-OfflineDefaultHiveCandidate {",
            "$defaultHiveCandidate = Get-OfflineDefaultHiveCandidate -ImageRoot $script:MountDirPath",
            "Default-profile hive candidate (not loaded or validated): ",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing default-hive-candidate wiring was accepted.", harness)
        self.assertIn("$mutatedDefaultHiveText = $productText.Replace($defaultHiveWiringMarker, '')", harness)

    def test_startup_folder_inventory_is_read_only_and_wired_before_wpbt_write(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(startup_folder_inventory_contract_is_valid(product))

    def test_startup_folder_contract_rejects_removed_wiring_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$startupInventory = @(Get-OfflineStartupFolderInventory -ImageRoot $script:MountDirPath)"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(startup_folder_inventory_contract_is_valid(mutated))

    def test_harness_startup_folder_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "function Get-OfflineStartupFolderInventory {",
            "$startupInventory = @(Get-OfflineStartupFolderInventory -ImageRoot $script:MountDirPath)",
            "no shortcut was resolved or launched, and no item was changed.",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing startup-folder wiring was accepted.", harness)
        self.assertIn("$mutatedStartupText = $productText.Replace($startupWiringMarker, '')", harness)

    def test_unload_hives_before_commit_and_failed_unload_rejects_commit(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(unload_before_commit_contract_is_valid(product))

    def test_unload_before_commit_contract_rejects_removed_software_dismount_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        # Remove the main-flow SOFTWARE dismount (first occurrence); cleanup dismount
        # remains after commit, so the contract must reject.
        marker = "Dismount-OfflineHive -HiveName $script:SoftwareHiveName"
        main_at = product.index("\n# Main\n")
        mutated = product[:main_at] + product[main_at:].replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(unload_before_commit_contract_is_valid(mutated))

    def test_harness_unload_before_commit_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "function Dismount-OfflineHive {",
            "Dismount-OfflineHive -HiveName $script:SoftwareHiveName",
            "'/Commit', '/CheckIntegrity'",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing main-flow SOFTWARE dismount was accepted.", harness)
        self.assertIn("$mutatedUnloadText = $mainText.Remove($softwareDismountIndex, $softwareDismountMarker.Length)", harness)

    def test_backup_copy_happens_before_mount(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(backup_before_mount_contract_is_valid(product))

    def test_backup_before_mount_contract_rejects_removed_backup_copy_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "[System.IO.File]::Copy($ImageFile, $backupPath, $false)"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(backup_before_mount_contract_is_valid(mutated))

    def test_harness_backup_before_mount_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        # mountMarker appears in the harness as a PS single-quoted string with
        # doubled internal quotes; check it in product and cross-check the rest literally.
        self.assertIn("Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList $mountArgs -Description 'DISM /Mount-Image'", product)
        markers = (
            "[System.IO.File]::Copy($ImageFile, $backupPath, $false)",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing backup copy before mount was accepted.", harness)
        self.assertIn("$mutatedBackupMountText = $productText.Replace($backupCopyMarker, '')", harness)

    def test_docommit_gate_prevents_commit_for_discard_or_whatif(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(docommit_gate_contract_is_valid(product))

    def test_docommit_gate_contract_rejects_removed_gate_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$doCommit = (-not $Discard) -and (-not $WhatIfPreference)"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(docommit_gate_contract_is_valid(mutated))

    def test_harness_docommit_gate_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "$doCommit = (-not $Discard) -and (-not $WhatIfPreference)",
            "if ($doCommit) {",
            "'/Commit', '/CheckIntegrity'",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing doCommit gate was accepted.", harness)
        self.assertIn("$mutatedDoCommitText = $mainText.Replace($doCommitGateMarker, '')", harness)

    def test_force_rejected_and_preview_shouldprocess_gate_contract(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(force_and_preview_gate_contract_is_valid(product))

    def test_force_and_preview_gate_rejects_removed_force_rejection_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "if ($Force) { throw '-Force is no longer supported: backups are never overwritten. Preserve the existing backup and use a new WIM copy.' }"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(force_and_preview_gate_contract_is_valid(mutated))

    def test_force_and_preview_gate_rejects_removed_shouldprocess_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$PSCmdlet.ShouldProcess("
        main_at = product.find("# Main\n")
        self.assertGreaterEqual(main_at, 0)
        mutated = product[:main_at] + product[main_at:].replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(force_and_preview_gate_contract_is_valid(mutated))

    def test_harness_force_rejection_negative_control_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        # Force/CmdletBinding markers contain single quotes; harness stores them as PS-escaped literals.
        self.assertIn("if ($Force) { throw '-Force is no longer supported: backups are never overwritten. Preserve the existing backup and use a new WIM copy.' }", product)
        self.assertIn("[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]", product)
        markers = (
            "if ($WhatIfPreference) {",
            "Preview only: no log, backup, directory, mount or registry writes.",
            "$PSCmdlet.ShouldProcess(",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing -Force rejection was accepted.", harness)
        self.assertIn("$mutatedForceText = $productText.Replace($forceRejectionMarker, '')", harness)

    def test_wpbt_readback_messages_state_value_only_not_behavior_verification(self):
        # Domain rule: DisableWpbtExecution is UNVERIFIED (community-consistent);
        # registry readback proves bytes, not WPBT suppression/behavior.
        # This pins operator-visible wording so it cannot regress to a behavior claim.
        text = PRODUCT.read_text(encoding="utf-8")
        required = (
            "Registry readback confirmed DisableWpbtExecution=1 (value present only; WPBT suppression is UNVERIFIED/community-consistent, readback!=behavior).",
            "Registry readback verification failed for DisableWpbtExecution (actual: $($check.Actual) [$($check.ActualKind)], expected: 1 [REG_DWORD]; value mismatch, not a behavior claim). Refusing to commit.",
            "Registry readback passed for all $($catalog.Count) SOFTWARE values and the opt-in DisableWpbtExecution value (presence only; WPBT behavior UNVERIFIED).",
            "Registry readback passed for all $($catalog.Count) SOFTWARE values; DisableWpbtExecution was not requested and was left unchanged.",
        )
        for marker in required:
            with self.subTest(marker=marker[:80]):
                self.assertIn(marker, text)
        forbidden_misleading = (
            "Write-StatusLog 'Verified DisableWpbtExecution=1.' -Level Success",
            'Write-StatusLog "Verification passed for all $($catalog.Count) SOFTWARE values (+ WPBT)." -Level Success',
        )
        for marker in forbidden_misleading:
            with self.subTest(forbidden=marker[:80]):
                self.assertNotIn(marker, text)

    def test_harness_markers_do_not_use_double_quoted_strings_with_dollar_vars(self):
        # Guard for fp b74bb9433611: PS double-quoted strings interpolate $vars,
        # mangling literal markers so the harness throws "token not found" on CI.
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        bad = []
        for i, line in enumerate(harness.splitlines(), 1):
            stripped = line.strip()
            if not stripped.startswith('$') or 'Marker' not in stripped.split('=')[0]:
                continue
            # assignment like $fooMarker = "..." containing $
            if '= "' in stripped and '$' in stripped.split('= "', 1)[1]:
                bad.append(f"line {i}: {stripped}")
        self.assertEqual(bad, [], "Harness marker uses double-quoted PS string with $ (interpolation risk):\n" + "\n".join(bad))


if __name__ == "__main__":
    unittest.main()
