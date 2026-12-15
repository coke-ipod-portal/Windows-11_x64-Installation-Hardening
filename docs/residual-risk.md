# Residual risk and limitations

This file consolidates the limitations that are easy to lose between the README,
the runbook, and the research matrix. It does not certify production readiness.

## WS1 image servicing

- **No real Windows image runtime proof.** Automated checks run on `windows-latest` CI
  with synthetic fixtures (`R1` parse, `R2` PSScriptAnalyzer, `R4` Pester, `R5` preview,
  `R5b` regipy fixture) plus portable Python checks (`R0`/`R3`). They do not execute
  DISM or `reg.exe` against a licensed Windows 11 image. Static checks and synthetic CI
  fixtures do not prove mount, hive-load, commit, discard, or boot behavior.
- **Strict offline preview defers index metadata.** `-WhatIf` invokes no native DISM and
  requires a positive explicit index. That index is not proof it exists or matches the
  target; real servicing retains native index listing/validation.
- **Target metadata and Default-User hive code exist offline but remain human-gated.**
  Slice 5 added offline `SOFTWARE` `CurrentVersion` reads and bounds-checked `ntdll.dll`
  PE machine-architecture capture into manifest `target_metadata`, plus Default-User
  `Users\Default\NTUSER.DAT` load/read-only summary/unload under a unique alias into
  `default_user_profile` (`DefaultUserHiveLoaded` is wired into `Dismount-OfflineHive`
  and `finally -HivesUnloaded`). Neither path has been executed against a real Windows
  image or hive fixture in this sandbox; both remain `gate:human` (R7).
- **WPBT is opt-in and unverified.** `DisableWpbtExecution=1` (via `-EnableUnverifiedWpbtValue`)
  is a community-consistent recipe. Readback proves only that the DWORD was written; it
  does not prove WPBT suppression, and it cannot remove firmware, ESP, SPI, or
  already-executed payloads. Default runs leave the value unchanged.
- **Policy presence is not policy enforcement.** A registry value can be ignored,
  overridden by higher-precedence configuration, or differ by build/SKU/role. The
  manifest records bytes and typed readback, not runtime effectiveness.
- **The catalogue is data-driven and reviewable, not infallible.** The 159 static rows
  are validated against the schema and the pre-refactor golden snapshot. The WindowsAI
  rows retain a non-`Policies\...` path convention; that asymmetry is preserved rather
  than silently normalized and remains opt-in because the exact mapping is unverified.
  Unsourced rows default off; RDP disabling and Defender-adjacent/OS-upgrade rows are
  blocked. Store automatic app-update restriction is separately opt-in. An optional
  offline `-CataloguePath` is resolved as a normal FileSystem JSON leaf and captured once;
  the plan/apply/manifest share its path, SHA-256 and schema. A custom file is not
  trusted merely because it was supplied and is still subject to runtime validation.
- **The direct non-Policies `AutoEnrollMDM` path is not implemented.** Evidence for a
  direct `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MDM` contract and its numeric
  encoding was exhausted; only the documented GPO `Policies` mapping is written.
  Offline writes cannot guarantee future enrollment prevention or unenroll an existing
  device.

## WS2 mounted-image-only remediation

- **Single-file mounted-image architecture; live-endpoint path retired.** All production
  PowerShell logic lives in `WIM-Servicer-0.1.0.ps1`. Legacy forwarding shims
  (`Invoke-EnrollmentRemediation.ps1` and `src/*.psm1`) were deleted in Slice 2, and the
  former live-endpoint parameter set, dispatcher, and setter were removed. WS2 operates
  only against an already-mounted image (`-ImageRoot`).
- **Apply/Verify/Rollback are not runtime-validated against a real image.** They are
  gated (`-PlanPath`, `-PlanHash`, current inventory digest, `-AuthorizeOfflineApply`,
  `-AuthorizeOfflinePolicyWrite`, `-OfflineRecoverySourceAvailable` or categorized
  override, and `ShouldProcess`), backed up where applicable, and write only the three
  sourced machine Policies rows (`AutoEnrollMDM=0`, `DisableRegistration=1`,
  `BlockAADWorkplaceJoin=1`). Generic artifact deletion, task unregistration, and service
  stop/disable remain refused (`Blocked`).
- **Inventory is finite and context-limited.** It covers documented local surfaces,
  not every user hive, WAM/token store, provisioning-package location or content, event
  channel, or firmware mechanism. Offline WS1 inventories only immediate `.ppkg` metadata
  at the conventional `Windows\Provisioning\Packages` root (INFERRED from the prior
  convention); names are redacted, reparse points are skipped, and package contents are
  never opened or deleted. Image-shape classification (`golden` vs `captured`) reflects
  only indicators visible across the finite inspected offline surfaces; absence is not
  proven where read warnings occur or surfaces are uninspected.

## Tier B first-boot payload and UEFI NVRAM limits

- **`SetupComplete.cmd` OEM-key restriction (`SETUPCOMPLETE-RUNTIME-004`, SOURCED).**
  `SetupComplete.cmd` runs as `SYSTEM` after Windows Setup and before first logon, does
  not verify exit codes (chain ends unconditionally with `exit /b 0`), and is disabled on
  OEM-keyed images except Enterprise/Server editions. Applicability to a target edition
  must be confirmed at runtime (R7).
- **W3 first-logon task is opt-in and unverified (`OFFLINE-TASK-REGISTRATION-UNVERIFIED`).**
  `-StageFirstLogonTask` places a plain task XML file and standalone marker script
  without calling `Register-ScheduledTask`; `TaskCache` registration and first-logon
  execution remain unverified until observed on a real boot. Specialize `RunSynchronous`
  merge validation is not implemented (`DeferredBlocked`).
- **NVRAM enumeration uses an undocumented API (`NVRAM-ENUM-NT-001`, SOURCED-THIRD-PARTY).**
  `NtEnumerateSystemEnvironmentValuesEx` (plural `ValuesEx`; prompt text references
  singular `NtEnumerateSystemEnvironmentValueEx`) is undocumented and gated behind a
  curated candidate-list + `bcdedit /enum firmware` fallback. Absence claims require
  successful enumeration or a per-name probe; otherwise absence is
  `blocked(unfalsifiable-by-available-artifacts)`.
- **Zero-length NVRAM deletion is `UNVERIFIED (community-consistent)` (`NVRAM-DELETE-ZERO-005`).**
  `SetFirmwareEnvironmentVariableEx` with `nSize=0` and a null buffer has no located
  primary Microsoft documentation for deletion semantics. It ships only inside the
  first-boot payload after mandatory dump-before-delete; success is reported only after
  readback returns `ERROR_ENVVAR_NOT_FOUND`. Firmware-locked variables are reported
  `Blocked` verbatim. Server-side enrollment records, TPM state, and tenant device
  objects are never changed.
- **Signing vs pinned hash.** The emitted first-boot payload is **not** Authenticode-signed
  by this repository. Its integrity is pinned by SHA-256 in `WimServicer-Emission.json`
  and logged in the WS1 evidence manifest and every payload evidence record (`self_hash`).

## Scope boundaries

- No automatic network blocks. Attacker and legitimate tenant traffic may share
  Microsoft multi-tenant endpoints; blocking shared infrastructure would break Update,
  Entra, or M365 connectivity. G4 (network containment) is a deliberate non-goal
  deferred to operator decision with tenant-owned infrastructure.
- No production endpoint, tenant infrastructure, firmware, or external destructive
  testing is authorized by this repository. Human lab validation remains a separate gate.
