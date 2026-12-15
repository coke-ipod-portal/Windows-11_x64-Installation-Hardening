# Offline persistence inventory coverage

> **STATUS — CODE-AUDITED, NOT RUNTIME-VERIFIED.** This is a source-code coverage map. The probes
> listed below are **aspirational until executed**: they describe what `WIM-Servicer-0.1.0.ps1`
> *attempts* to enumerate against a mounted WIM, not behavior that has been validated against a real
> image. Windows PowerShell 5.1 runtime and fixture coverage require Windows CI this repository does
> not perform.

**Review basis:** direct inspection of `WIM-Servicer-0.1.0.ps1` on 2026-12-14 (inventory functions and mounted-image orchestration). This is a source-code coverage map, not a claim of complete persistence detection or runtime validation.

## What the current pass inspects

| Surface | Current enumeration | Important limit |
|---|---|---|
| Scheduled tasks | Walks `Windows\System32\Tasks`, parses bounded task XML, and records task URI, selected principal, action type, command, arguments, working directory, and trigger count. | Reparse points are skipped; files over 1 MiB and XML parse failures are reported, not inspected. Extracted command arguments may contain sensitive values; protect logs as system evidence. No task is classified or removed. |
| Startup folders | Recursively inventories the common Startup folder and conventional per-profile `Users\*\AppData\Roaming\...\Startup` folders as file/directory metadata. | Reparse points skipped; capped at 512 profile folders, 10,000 inspected entries and depth 32. Shortcuts are not resolved or launched. It does not inspect all shell startup mechanisms. |
| Default profile | Checks metadata for the conventional `Users\Default\NTUSER.DAT` candidate. | Candidate presence only; no hive load, byte read, profile enumeration guarantee, or user-hive inventory. |
| Provisioning packages | At `Windows\Provisioning\Packages`, inspects immediate `.ppkg` entries (redacted filename, extension, length and status); bounded to 256 directory entries by default, no recursion. | Conventional path is INFERRED from the existing live WS2 helper; no primary target-build contract was opened. Reparse points are skipped; no package contents are opened, parsed, hashed or executed; attribution remains unknown and no deletion occurs. Missing/limit is not clean. |
| Services/drivers | Reads raw values at each service child under the selected SYSTEM control set's `Services`, and reports immediate subkey presence; reads values under `Parameters` only. | Bounded service/subkey/value reads; does not recursively inspect arbitrary subkeys, classify drivers/services, or inspect every control set. |
| LSA SSP/AP packages | Reads named SYSTEM `ControlSet\Control\Lsa` values (`Authentication Packages`, `Notification Packages`, `Security Packages`) for operator review. | Read-only, bounded to these names only; no package loading, no classification, no cleanup, no other LSA settings. |
| Print monitors | Reads SYSTEM `ControlSet\Control\Print\Monitors` monitor subkeys and their values for operator review. | Read-only, bounded; no print spooler interaction, no driver loading, no classification or cleanup. |
| Time providers | Reads SYSTEM `ControlSet\Services\W32Time\TimeProviders` provider subkeys and their values for operator review. | Read-only, bounded; no service interaction, no DLL loading, no classification or cleanup. |
| Firewall rules | Reads raw values from selected-control-set `Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`. | No parsing, semantic evaluation, containment claim, or rule modification. |
| IFEO | Reads the IFEO root and immediate image-name child keys/values through the bounded path helper. | Does not recurse further or evaluate debugger/mitigation semantics. |
| Shell folders | Reads machine SOFTWARE `Shell Folders` and `User Shell Folders` values. | Raw values only; not expanded or followed. User hives are excluded. The target layout is explicitly marked unverified in code. |
| Certificate stores | Lists store names and certificate-entry subkey names under machine and machine-policy `SystemCertificates` roots. | Certificate blobs, subjects, issuers, EKUs, private keys and trust are not read/evaluated. This is not a focused MDM/SCEP/DEP enrollment-certificate detector. |
| MDM enrollment entries | Reads presence/count metadata for immediate subkeys under machine SOFTWARE `Microsoft\Enrollments` (SOURCED: Microsoft enrollment-diagnostics troubleshooting context, claim `MS-MDM-ENROLLMENT-DIAGNOSTICS-024`). | Read-only metadata only: entry names and values can contain tenant/device/user identifiers and are not emitted. No enrollment entry is opened, classified, or removed. A missing key is reported as missing/inaccessible, not as proof no enrollment state exists elsewhere. |
| AppInit-related values | Reads values in the machine SOFTWARE `Windows NT\CurrentVersion\Windows` key. | Values are raw and not semantically classified; no DLL is followed or loaded. |
| Run/RunOnce | Reads native machine Run/RunOnce paths and physical `Wow6432Node` probes. | Wow6432Node layout is noted in code as a reserved physical-view probe with target validation pending. This is machine SOFTWARE only; user Run keys are not inspected. |
| Winlogon auto-logon | Reports presence/type metadata for selected Winlogon value names, omitting their data. | Does not validate credential state or inspect user hives. |
| Winlogon persistence values | Reads named SOFTWARE Winlogon values (`Shell`, `Userinit`, `Taskman`) with raw data for operator review. | Read-only, bounded to these names only; no classification, no remediation, no user-hive coverage. Values are command/path strings (not credential metadata like DefaultPassword). |

## Explicit exclusions and interpretation

This is a finite set of probes, not a recursive filesystem/registry scan. It does not cover all user `NTUSER.DAT`/`UsrClass.dat` hives, arbitrary `%ProgramData%` content, WMI event subscriptions, browser/app persistence, every service/task registry detail, certificates beyond the named machine stores, provisioning-package contents or alternate package locations, or tenant-side enrollment state. The SOFTWARE-hive `Microsoft\Enrollments` probe reports presence/count metadata only (no entry names or values, no cleanup) because Microsoft documents stale enrollment entries there as a troubleshooting condition (claim `MS-MDM-ENROLLMENT-DIAGNOSTICS-024`); it does not enumerate every enrollment artifact or prove absence of tenant-side state.

Records are leads for human review, not malware verdicts. Missing, inaccessible, parse-error, limit-reached, and skipped-reparse-point statuses must not be interpreted as clean. The servicing pass makes no persistence cleanup; inventories are read-only. Logs contain some raw values and task command-line fields, so retain them with appropriate confidentiality and avoid sharing them indiscriminately. The enrollment inventory deliberately omits entry names/values because they can contain tenant/device/user identifiers. Provisioning filenames are also redacted by a deterministic ID hash; package contents are never opened.

## Runtime evidence boundary

This map establishes only what the current source code attempts to enumerate. It does not demonstrate that the Windows PowerShell 5.1 implementation runs correctly against a target WIM, that every record is returned, or that any persistence is detected. Target-runtime and fixture coverage require Windows CI; live device behavior remains separate.
