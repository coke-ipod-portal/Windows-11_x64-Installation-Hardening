# Operator runbook: WIM-Servicer-2.0.0.ps1 (offline WIM servicing)

**Status:** operator guidance tied to the current script (`WIM-Servicer-2.0.0.ps1`) as of 2026-12-14. Reconciled against the script this date (exit-code contract, `-Force` rejection, backup/log-existence refusals, preview no-write, discard cleanup). This is a runbook, not proof of runtime/boot/firmware/tenant behavior. Rungs not executed remains not run.

## 1) Scope (binding, unless explicitly changed)

- Target (reference only; confirm before relying): Windows 11 IoT Enterprise LTSC 2024, x64, build 26100.1742.
- Scope: **one index of one installation `.wim`**. Script operates on the path you pass as `-ImageFile`; it never commits to that path. A commit-capable run and `-Discard` require a distinct `-WorkingCopyPath`; only `-WhatIf` may omit it. The commit applies to the working copy.
- Out of scope: `.esd` (script rejects; export to WIM first), `.vhd`/`.vhdx`, `.ffu`, split media, `boot.wim`, firmware, installed/running PCs, all-index servicing, direct `Registry.pol` editing.
- Safety contracts (source-guarded in tests/CI): `-Force` is rejected (backups are never overwritten); `-WhatIf` previews with no log/backup/directory/mount/registry writes; backup copy + SHA-256 match happens before DISM mount when `-Backup` is used; offline hives are unloaded before DISM `/Commit`; a failed unload rejects commit; Discard/WhatIf do not take the commit path.

## 2) What the script does / does not prove

- Writes: only the catalogued SOFTWARE-hive policy registry values selected by scope/skip flags. The default catalogue writes three documented MDM/Workplace Join Policies rows; unsourced settings are opt-in. The UNVERIFIED `DisableWpbtExecution=1` (`REG_DWORD`) SYSTEM-hive write is available only with `-EnableUnverifiedWpbtValue`; default behavior leaves the value unchanged.
- **WPBT (C-0012, UNVERIFIED / community-consistent):** explicit opt-in writes a value under `HKLM\SYSTEM\<resolved ControlSet>\Control\Session Manager`. Registry readback confirms bytes/value presence, **not** WPBT suppression/behavior. It does not remediate firmware persistence or previously run payloads. Do not treat as proven hardening.
- **MDM/enrollment boundary (G2):** the default catalogue **does** write `AutoEnrollMDM=0` and
  `DisableRegistration=1` under `SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM`, and
  `BlockAADWorkplaceJoin=1` under `SOFTWARE\Policies\Microsoft\Windows\WorkplaceJoin` (category
  `AntiMDM`, applied unless `-SkipAntiMDM` is passed). These use the documented GPO *Policies*
  path only (see `docs/antimdm-scope.md`); the direct non-`Policies` path stays out of scope.
  Offline registry work cannot make a device unenrollable by a determined tenant (Autopilot
  v1/v2, tenant policy, bulk provisioning, remnant/certificate paths remain outside this
  script's control) and does not unenroll an already-enrolled device.
- Read-only inventories (no cleanup/removal): scheduled tasks, enrollment keys, enrollment `EnrollmentState`/`ProviderID` aggregate detection (`Get-OfflineEnrollmentStateInventory`, counts only - no entry names or identity/provider text emitted), Winlogon, LSA, print monitors, time providers, Run/RunOnce, shell folders, certificates, AppInit DLLs, IFEO, firewall rules, services/drivers, startup folders, default-hive candidates, Autopilot diagnostics (`IsAutopilotDisabled` 0/1 only) plus exact-name `AutopilotConfigurationFile.json` presence, MDM policy value-name presence (`AutoEnrollMDM`, `DisableRegistration`, `UseAADCredentialType`, `MDMApplicationId` - names only, element data never emitted), hosts-file watchlist flags (four researched service hostnames; other content never emitted), and local `GroupPolicy\Machine|User\Registry.pol` presence/metadata (content never parsed). Inventory is not an exhaustive malware/persistence verdict, and detection is never removal.
- Policy registry writes are **not** GPOs and may be ignored or overridden by policy refresh. Readback verifies data, not feature effectiveness.

## 2a) Offline-policy catalogue (data-driven)

The 177 static catalogue rows live in `WIM-Servicer-Catalogue.json` alongside the script (schema_version 1); the 22nd increment added eight default-user rows (hive `HKCU`, written to the default-user `NTUSER.DAT` template) plus machine rows `W1-0168` (OOBE privacy screen) and `W1-0169` (Share-sheet promotions). WS1 optionally accepts `-CataloguePath C:\work\catalogue.json` (`-CatalogPath` alias); it defaults to that adjacent file only when omitted. Relative explicit paths resolve against the current PowerShell location. An explicit path must resolve through FileSystem to an existing normal `.json` leaf; directories, reparse points/ancestors, non-filesystem providers, invalid JSON/UTF-8 and missing files refuse, never fall back. The script captures raw bytes once, computes SHA-256 from those bytes and parses the same UTF-8 snapshot. Plan, apply and manifest reuse it, so a file changed after capture does not silently replace the selected data. The manifest envelope reports `catalogue_path`, `catalogue_sha256` and `catalogue_schema_version`; a custom file is still subject to all row/path/evidence guards and is not an evidence override. WS2 rejects this offline-only parameter; preview reads it but writes no output. Each row carries its original v3 `original_line` provenance, a source label (`VERIFIED-LOCAL` / `SOURCED` / `UNVERIFIED`) and a `claims` array that resolves to `state/CLAIMS.csv` (e.g. C-0013..C-0018 for the six AntiMDM rows). The four parameter-driven rows (`AllowTelemetry`, `DODownloadMode`, `DeferFeatureUpdatesPeriodInDays`, `DeferQualityUpdatesPeriodInDays`) and the opt-in `TargetReleaseVersion` pin remain code-side in `Get-PolicyCatalog` because their data depends on operator-supplied parameters. WPBT stays in main (Core category, SYSTEM hive), intentionally outside the catalogue, and its write is disabled unless `-EnableUnverifiedWpbtValue` is supplied.

- Every row must carry the documented decision fields (`goal`, `scope`, `role`, `purpose`, `mechanism`, `skip_switch`, `default_state`, `impact`, `uncovered`, `offline_validation`, `runtime_validation`, `requires_before_first_boot`, `applicability`), at least one claim anchor, and a runtime-validation statement naming the R7 human gate. `Get-PolicyCatalog` **throws** on a row that breaks any of those rules, so an undocumented row cannot be applied. The code-side parameter rows and the opt-in `TargetReleaseVersion` pin carry the same provenance under the `OPERATOR-PARAM` label.
- Before any write, the plan names every row whose evidence label is `UNVERIFIED` and counts the rows that still need runtime validation; `-WhatIf` marks those values `[UNVERIFIED: <catalogue id>]`. The evidence manifest repeats the same information per setting (`catalogue_id`, `claims`, `evidence_label`, `goal`, `runtime_validation`, `still_needs_runtime_validation`). Disclosure is not a fix: only explicitly opted-in `UNVERIFIED` rows are selected; decide deliberately.
- The applied order, paths, types and values are byte-identical to the pre-refactor inline catalogue (proven by `tests/test_ws1_catalogue_contract.py` against `tests/ws1-catalogue-golden.json`, the pre-refactor snapshot).
- The three WindowsAI rows (`DisableImageCreator` / `DisableCocreator` / `DisableGenerativeFill`) inherit a non-`Policies\...` path convention (`Microsoft\Windows\CurrentVersion\Policies\Paint`) from the pre-refactor script and are preserved verbatim, not silently normalized. **Confirm the intended path with the operator before production use** (see claim `WS1-CATALOGUE-PAINT-001`).
- Adding/editing rows: edit `WIM-Servicer-Catalogue.json` or an explicitly reviewed custom file (never the inline globals). The loader re-validates the captured snapshot on every run (schema, contiguous positions, path/name non-empty, type/data consistency, unique hive+path+name, contiguous position slots 0..162) and **throws** on any violation rather than applying a partially-populated catalogue. Always re-run `python3 verify.py` (or, for a narrower rerun, `python3 tools/turn_check.py --fast`) after editing the catalogue.

The component-class registry (`catalog/classes.json`, schema `classes/1`, classes
C01..C36) is read on every offline run; WS1 accepts `-ClassRegistryPath <path>` (defaults
to `catalog\classes.json` next to the script) with the same path discipline as
`-CataloguePath`: FileSystem provider, existing normal `.json` leaf, no reparse points,
strict UTF-8, and a schema/row-shape validation (`classes/1`, unique `Cnn` IDs, required
fields and enum values) that refuses the run before any write. The manifest envelope
records `class_registry_path`, `class_registry_sha256`, `class_registry_schema` and
`class_registry_rows`, so a later plan can detect that the registry changed since this
run was reviewed. WS2 rejects this offline-only parameter; it reads the adjacent
registry and `catalog\probes.json` (which maps each declared locator to read-only
probes or a gap reason). WS2 Inventory and Plan write `ws2-class-coverage.json` and
`ws2-class-report.md` for that run; `state/COVERAGE.json` records no real-image run.
Review the report: `not-enumerable` or `enumerated-partial` classes name what was not
observed, and only `linked`/`possibly-linked` members rest on local identity evidence.
Resolve any `conflicting evidence` mark (two tenants, or another management provider)
before relying on that linkage.

## 3) Prerequisites (operator/human gate)

- Windows host, elevated PowerShell ("Run as administrator"), **Windows PowerShell 5.1 Desktop x64** (script enforces). DISM available (`$env:SystemRoot\System32\dism.exe`) and must support the target image.
- Work on a **disposable copy** of the WIM on local NTFS. Keep an independent backup outside the working path (the script's `-Backup` creates `<WorkingCopyPath>.bak` next to the servicing copy, not next to the original input; it never overwrites an existing backup and fails if the destination exists).
- Mount directory must be empty/local/normal directory (not a root, not a reparse point). If specifying `-ScratchDir`, use a separate empty local directory (DISM may delete scratch contents). The script creates/removes a temp mount dir only when it created it.
- Check mount and optional scratch drive free-space observations in the log. Microsoft documents that image servicing requires additional temporary storage, but the inspected guidance gives no general free-space threshold. The script does not enforce a universal threshold; the operator must assess capacity for the intended operation (claim `MS-DISM-TEMP-SPACE-087-CORR`).
- Confirm the selected image index matches the intended OS/version/architecture/edition/role before apply. The script does **not** validate target OS version/edition/role/policy applicability.
- Hardening note: `RestrictRemoteClients` (`W1-0149`) is **default off** since the repository review; `-EnableCompatibilityPolicies` writes value `1` (milder than the old default `2`). **Do not apply it to a domain controller**; validate role/RPC compatibility first.
- Store auto-update note: `AutoDownload=2` is off by default; only `-EnableStoreAutoUpdateRestriction` selects it (and `-SkipStoreAutoUpdate` still omits it). It can disable Store app security updates; Windows Update is separate and remains enabled.
- Network protection note: `EnableNetworkProtection=1` (block mode) is off by default; only `-EnableNetworkProtection` selects it (and `-SkipHardening` still omits it). Block mode can block legitimate destinations - trial audit mode (2) first; it requires Defender active with real-time protection.
- No secrets, tenant IDs, device IDs, or private data in command lines/log paths you retain.

## 4) Preflight checklist (complete before apply)

- [ ] Independent backup of the source WIM exists (separate location) and its SHA-256 recorded.
- [ ] Working WIM is a disposable copy; you accept that **commit modifies the working copy**, never the source path.
- [ ] Image index independently confirmed (`dism /Get-ImageInfo /ImageFile:<wim>` reviewed; real script runs also list/validate, but preview does not).
- [ ] Target role confirmed (not a domain controller if hardening RPC restriction applies; not a scenario requiring Store auto-update unless planned).
- [ ] Disk space adequate; mount/scratch paths are local empty directories.
- [ ] Operator understands: `-WhatIf` = no script-owned or native writes (native DISM suppressed; positive index required); `-Discard` = real servicing but no commit; default (no `-Discard`, no `-WhatIf`) = commit to the working copy after confirmation.
- [ ] Human gate items acknowledged (Section 8).

## 5) Preview (no-write), run this first

```powershell
# Preview only: no log, backup, directory, mount, or registry writes.
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install-copy.wim -Index 1 -WhatIf
```

Expected: script validates host/admin/args, accepts the positive operator-supplied index without native DISM enumeration/metadata validation, prints plan (including omissions and planned paths), lists "Would set ..." entries, prints `Preview only: no log, backup, directory, mount or registry writes.` and exits without creating script-owned log/backup/working-copy/mount/registry changes. It emits `Preview: no native DISM command is invoked`. An omitted/zero index is refused before prompting; a positive index is not evidence of validity. If you pass `-LogPath` with `-WhatIf`, preview still performs no script-owned writes. For maximum scope in one flag, add `-KitchenSink`: the run log discloses `-KitchenSink enabled maximum explicit opt-ins: ...` listing every expanded switch (reversible capability switches, default-off catalogue gates, unverified options, and the runtime staging switches `-StageFirstBootPayload`/`-StageFirstLogonTask`/`-NvramMode Inventory` under v8.0.0 `SAFE-03` read-only policy), and the plan shows each resulting line (WPBT opt-in write, first-boot emission plan, gated catalogue rows). Every expanded flag can be opted back out with an explicit `-<name>:$false`, and an explicit `-NvramMode:<value>` keeps your mode; `Skip*`, `-Discard`, `-Force`, `-SkipVerification`, WS2-set parameters, and operator-supplied values such as `-EgressBlockListPath` are never set.

## 6) Discard rehearsal (real servicing, no commit), recommended before commit

```powershell
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install-copy.wim -Index 1 -WorkingCopyPath C:\work\rehearsal.wim -Backup -Discard -LogPath C:\logs\wim-servicer-discard.log
```

Expected: confirms via `ShouldProcess` prompt (unless suppressed by your PowerShell preference; script sets confirm behavior only after approval for cleanup safety), creates `<WorkingCopyPath>.bak` (fails if it exists) and verifies SHA-256 match before mount, mounts image, performs read-only inventories, loads/unloads hives, applies registry writes to mounted offline hives, verifies readback (unless `-SkipVerification`), unloads hives before unmount, then DISM unmounts with `/Discard`. Source WIM content should remain unchanged; verify by comparing source hash before/after. Treat "DISM reported successful discard" as requiring your own hash/check before use.

## 7) Apply (commit), only after preview, discard rehearsal and backups check out

```powershell
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install-copy.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -LogPath C:\logs\wim-servicer-apply.log -Confirm
```

Expected: same flow as discard rehearsal, but ends with `DISM /Unmount-Image /Commit /CheckIntegrity` (only when not `-Discard` and not `-WhatIf`). The commit is applied to `C:\work\serviced.wim`; the source `install-copy.wim` remains unchanged. `-Confirm` (or `-WhatIf`) is required by the confirmation contract for commit-capable runs; without an approved `ShouldProcess` decision the script exits without mounting or writing. The log reports writes/verification counts and `committed: True`. A failed verification refuses commit (`throw` before commit path). A failed hive unload is treated as error and commit is not taken.

**Do not use `-Force`.** The script rejects it: backups are never overwritten.

**Optional anti-MDM service disable (opt-in).** Add `-DisableRemoteManagementServices`

**Optional OOBE answers, enrollment-task disable and compressed export (opt-in, 21st increment).**
Add `-SetOobeUnattendAnswers` to write the documented OOBE answer children into
`Windows\Panther\unattend.xml` (create-or-merge, backup, hash readback; existing values
never overwritten), `-DisableEnrollmentTasks` to disable every task XML under
`Windows\System32\Tasks\Microsoft\Windows\EnterpriseMgmt` (presence-guarded, per-file
backup + readback, any `Blocked` file refuses the commit), and `-ExportCompressedCopy`
to export the committed result to a sibling `*-compressed.wim` with
`/Compress:Max /CheckIntegrity` plus SHA-256 (additive; existing destination refused).
All three are included by `-KitchenSink`, disclosed under `-WhatIf`, and default off.
Every non-WhatIf run also logs read-only provisioned-Appx and capability inventories;
the per-artifact dispositions live in `docs/antimdm-artifact-dossier.md`.
to the apply command to set `Start=4` for `WinRM`, `RemoteRegistry`,
`PushToInstall`, `CcmExec` and `IntuneManagementExtension` (presence-guarded;
absent services are `NotApplicable`). Preview first: `-WhatIf` prints
`Would disable remote management services ...` and writes nothing. Restore = set
each recorded service `Start` back to its before-value (from the log/manifest) or
restore the pre-run backup; see `docs/antimdm-scope.md`.

## 7a) WS2 re-enrollment reduction (Plan, review, Apply)

Run from the repository folder. Plan and Apply read the catalogue, the `catalog\`
files, `state\COVERAGE.json` and `state\CLAIMS.csv` beside the script.

1. `-Phase Plan` writes `ws2-offline-plan.json` and `ws2-class-report.md`. Read
   each entry in `PlanCore.Actions` (current value, planned value, what it affects)
   and record the plan's SHA-256.
2. Rehearse: `-Phase Apply` with `-Discard` and the same authorization switches.
3. Commit: `-Phase Apply` without `-Discard`. Keep the evidence folder
   (`ws2-offline-approval.json`, `ws2-offline-apply.json`,
   `ws2-offline-transaction.json`) and the working copy's `.TRANSACTIONS.jsonl`.
4. `-Phase Verify` on the committed image with the same `-OutputDirectory`.
   `-Phase Rollback` names the source to rebuild from; it mounts nothing.

Exit 12 from Apply usually means run Plan again: the plan is over 30 days old, the
image no longer gives the reviewed PlanCore, or the plan already had a commit
attempt, even a failed one. That is recorded in `ws2-offline-plan.json.consumed.json`
next to the plan and under `%ProgramData%\WimServicer\ws2-consumed` on the servicing host.
A claim past its recheck date in `state\CLAIMS.csv` blocks Plan and Apply until
the claim is rechecked. The approval records are unsigned.

## 8) Abort / failure conditions (stop and recover)

Stop and do not retry blindly if you see:
- `-Force` rejection, existing backup/log destination, mount dir not empty/not a normal dir, missing SYSTEM/SOFTWARE hive, image/index validation failure, backup hash mismatch.
- `Verification failed for ... Refusing to commit.` (registry readback mismatch). The image should not be committed; inspect the log and mounted-state messages.
- `Cleanup: hive remains loaded; leaving image mounted for manual recovery.` Do **not** delete the mount dir or run global DISM cleanup blindly.
- `DISM commit failed or was interrupted; image state is uncertain...`. Treat the WIM as suspect and restore the backup.
- `DISM discard failed or was interrupted...` or `Mount failed or was interrupted...`. Inspect `DISM /Get-MountedImageInfo`, follow DISM guidance for that specific mount, and restore the known-good WIM if needed.
- Any uncertainty about which WIM was modified: compare SHA-256 against recorded pre-change hash.

Manual recovery (conservative): close open handles; run `DISM /Get-MountedImageInfo`; follow Microsoft DISM guidance for the specific mount; only discard/remount when you understand the state. Prefer restoring the independent backup / known-good WIM copy over repairing an uncertain image.

## 9) Evidence to capture per run (minimum)

- Operator, date/time (UTC/local), machine name (if appropriate), script version/commit hash.
- Exact command line (redact secrets; there should be none).
- Source WIM path, size, SHA-256 (before), selected index, DISM image info output.
- Backup path and SHA-256 (must match source when `-Backup` used).
- Script log (`-LogPath`) and console transcript.
- Whether run was `-WhatIf`, `-Discard`, or commit; verification on/off; skip flags used.
- Script summary line (`writes/verification/committed`) and exit code.
- Post-run WIM SHA-256 (and compare to pre-run for discard/no-commit expectations).
- Any DISM errors and `C:\Windows\Logs\Dism\dism.log` excerpt if relevant.

## 10) Human-gate / not-proven items (must remain explicit)

- **No runtime proof in this sandbox:** no Windows PowerShell 5.1 Desktop execution against a real WIM, no DISM mount/commit, no boot/first-boot/OOBE, no firmware/TPM/Secure Boot behavior, no live tenant/enrollment test. CI covers parse/contract/fixture tests only.
- **WPBT:** UNVERIFIED/community-consistent; readback != behavior; firmware payload/remediation out of scope.
- **Enrollment:** offline writes cannot prove device is unenrollable; Autopilot v1/v2, tenant-side controls, bulk provisioning, and remnant surfaces require separate evidence/handling.
- **Policy effect:** registry value present != policy honored != behavior enforced on target build/SKU/role.
- **Rollback proof:** restoring a backup copy is the rollback mechanism; demonstrate on a disposable copy before trusting an operational image.
- **Service disable:** readback proves `Start` bytes only (`C-0024`..`C-0027`
  `UNVERIFIED`); runtime non-start and dependent-service behavior are R7;
  Microsoft server guidance diverges ("do not disable") and the switch stays
  opt-in/default-off.

## 11) Rollback

- If commit was taken and result is unwanted/suspect: stop using the modified WIM; restore the independent backup (or the `<WorkingCopyPath>.bak` created by `-Backup`, after verifying its hash matches the recorded pre-change source hash).
- If no commit was taken (preview/discard or failed before commit): verify source WIM hash is unchanged before reuse.
- Do not "fix forward" an uncertain partially serviced image for deployment.
- **23rd-increment opt-ins (per-action restore, offline or from evidence):**
  - `-DisableMdmPlatformServices`: set each recorded service's `Start` back to
    its before-value from the run evidence (offline `reg add
    "HKLM\SYSTEM\CurrentControlSet\Services\<name>" /v Start /t REG_DWORD
    /d <before> /f`, or on a live endpoint `sc config <name> start= <type>`),
    or restore the pre-run image copy. Watch for the documented Windows
    reversion of `dmwappushservice` to `Manual (Triggered)` on some builds.
  - `-RemoveCompanyPortalAppx`: restore the working copy, or re-provision with
    `dism.exe /Image:<mount> /Add-ProvisionedAppxPackage
    /PackagePath:<retained CompanyPortal appxbundle>` (the package source must
    be operator-retained; the script never downloads it).
  - `-DisableEnrollmentUriHandler`: re-create the key tree from the
    `enrollment-uri-handler-prestate-*.json` snapshot (values only; security
    descriptors are not in the snapshot), or restore the working copy.
- **28th-increment opt-in (per-action restore, offline or from evidence):**
  - `-RemoveTokenCache`: per-user cached WAM/token-broker sign-in state is
    **not restorable** - the bounded
    `token-cache-prestate-<runid>.json` records only redacted profile
    surface/kind/length/last-write metadata (token file contents are never
    opened, read, hashed or copied, so the bytes were never captured), and
    Windows regenerates the caches on the next sign-in (users re-authenticate;
    `C-0069`/`C-0070` document the recreation). To restore a prior state,
    restore the working copy and re-run, or re-populate the profile through
    normal sign-in. Nothing outside the four inventoried surfaces
    (`TokenBroker\Cache`, `OneAuth`, `IdentityCache`, bounded
    `Microsoft.AAD.BrokerPlugin_*\AC\TokenBroker`) was deleted; the machine
    `CloudAPCache`, the BrokerPlugin package root and Credential Manager were
    never touched.
- **27th-increment opt-ins (per-action restore, offline or from evidence):**
  - `-RemoveNetworkResidue`: restore each deleted WLAN XML file and `rasphone.pbk`
    from the `network-residue-prestate-<runid>.json` snapshot (path, length,
    sha256 - byte-identical restore comes from the working copy) and re-create
    the `WLansvc\Interfaces\<GUID>\Profiles` and `NetworkList\Profiles\<GUID>`
    subtrees with `reg.exe ADD` using the recorded value/subkey data, or restore
    the working copy. Machine proxy values were never written.
  - `-RemoveProvisioningPackages`: restore each deleted `*.ppkg` byte-for-byte
    from the working copy (the snapshot records path/length/sha256 for
    verification), or restore the working copy. Non-ppkg files were never
    touched.
  - `-RemovePolicyTattoo`: restore the `PolicyManager\current\device` subtree
    from the `policy-tattoo-prestate-<runid>.json` snapshot (values and subkey
    names), or restore the working copy. The `current` parent, `providers`,
    `AdmxInstalled`, `AdmxDefault` and `SOFTWARE\Policies` were never written.
  - `-RemoveEnrollmentTaskCache`: rebuild from the source image. TaskCache keys
    give Administrators no write access, so `reg.exe ADD` cannot recreate the
    deleted Tree and `Tasks\{GUID}` keys from the
    `enrollment-task-cache-prestate-<runid>.json` snapshot. Task XML files were
    never written by this switch.
- **26th-increment opt-ins (per-action restore, offline or from evidence):**
  - `-RemoveDeviceJoinIdentity`: restore the four deleted subtrees
    (`CDJ\AAD`, `WorkplaceJoin\TenantInfo\<GUID>`, `CloudDomainJoin\JoinInfo\<Guid>`
    and `TenantInfo\<TenantId>`) from the
    `device-join-identity-prestate-<runid>.json` snapshot (subkey names and values;
    no security descriptors), or restore the working copy.
  - `-RemoveAutopilotProfileResidue`: restore the five deleted
    `Diagnostics\AutoPilot` values with `reg.exe ADD` using the recorded
    before-data (`autopilot-profile-residue-prestate-<runid>.json`; values only -
    the key and `IsAutopilotDisabled` were never written), re-create the staged
    `AutopilotConfigurationFile.json` from the snapshot's recorded length/sha256
    via the working copy, or restore the working copy.
  - `-RemoveIntuneManagementExtension`: restore the `SOFTWARE\Microsoft\IntuneManagementExtension`
    subtree from the `intune-management-extension-prestate-<runid>.json` snapshot
    (values and subkey names), re-create the agent directories from the snapshot's
    file sample/working copy, or restore the working copy. The service key and
    `IMECache` were never written by this switch.
- **25th-increment opt-ins (per-action restore, offline or from evidence):**
  - `-RemoveMdmEnrollmentCertificates`: restore each deleted certificate entry
    from the `mdm-enrollment-certificates-prestate-<runid>.json` snapshot
    (re-create the thumbprint subkey and write `Blob` = the recorded base64
    DER via `reg.exe ADD ... /t REG_BINARY`), or restore the working copy.
    The snapshot holds public certificate material only (no private key).
  - `-RemoveLegacyMdmResidue`: restore the `Microsoft\OnlineManagement` tree
    and the legacy MSI product key from the
    `legacy-mdm-residue-prestate-<runid>.json` snapshot (values and subkey
    names; no security descriptors), restore `MmpcEnrollmentFlag` to its
    recorded before-data with `reg.exe ADD ... /t REG_DWORD`, or restore the
    working copy.
- **24th-increment opt-ins (per-action restore, offline or from evidence):**
  - `-RemoveEnrollmentResidue`: restore each deleted GUID key (and the
    `CurrentEnrollmentId` value when it was removed) from the
    `enrollment-residue-prestate-*.json` snapshot via `reg.exe IMPORT`/manual
    re-creation, or restore the working copy. The snapshot records values and
    subkey names only (no security descriptors).
  - `-DisableEnrollmentTasks` (second root): restore per-task XML backups
    (`EnrollmentTask-*.xml.bak-*`) for `EnterpriseMgmtNonCritical` exactly as
    for the primary root.
  - `-DisableMdmPlatformServices` (fourth target): set `OMADMClient` `Start`
    back to its recorded before-value (`reg add` offline / `sc config
    OMADMClient start= <type>` live) when the run evidence recorded a write.


## 12) Endpoint procedures & diagnostics (operator-run, never automated)

These follow the operator research note (QuickNote). None of them is executed by the script or its emitted payload; the staging-block contract keeps live join tooling out of the image artifact.

- **OOBE emergency policy (manual, derived):** if a device reaches OOBE and auto-enrollment must be stopped before first sign-in completes, press `Shift+F10` in the OOBE command prompt and apply the same documented values the catalogue writes: `reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM" /v AutoEnrollMDM /t REG_DWORD /d 0 /f` and `reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM" /v DisableRegistration /t REG_DWORD /d 1 /f`. This is derived from the section 1 registry values; no single source documents the OOBE sequence itself (UNVERIFIED for persistence across later OOBE phases - re-verify on the target build).
- **`dsregcmd /leave` (manual, endpoint):** run `dsregcmd /status` first and retain the output as prior-state evidence (it contains tenant/device identifiers - store it as operator evidence, never in shareable logs), then `dsregcmd /leave` to remove local device-registration state. Local leave is not reversible on that machine (re-joining is a deliberate operator/tenant action), and `/leave` does **not** deregister the device from Intune or delete the Entra device object - server-side records remain Tier C (claims `QN-DSREGCMD-LEAVE-074`).
- **Settings path:** `Settings > Accounts > Access work or school > Disconnect` is the UI equivalent for an enrolled account; `Enroll only in device management` is the separate no-Entra-join enrollment path to know about when reviewing options.
- **Diagnostics for the R7 gate:** `mdmdiagnosticstool.exe` collects MDM/enrollment diagnostics (Settings > Accounts > Access work or school path also surfaces blocked-policy reports when `ControlPolicyConflict/MDMWinsOverGP` is set); `Get-AutopilotDiagnostics` (PowerShell Gallery) reports Autopilot deployment context on a live endpoint. Both are read/collect tools run by the operator - they change no state by themselves.
- **Staged provisioning packages:** a `.ppkg` in the image forces enrollment regardless of the policy writes while its bulk-enrollment token is unexpired (180-day window). The offline inventory flags package presence with attribution unknown; deciding to remove a package is a human, linkage-reviewed action (claim `QN-PPKG-FORCE-068`).
- **Local policy store:** `Registry.pol` clearing stays out of scope (section 1). The file-store presence inventory tells you whether local Group Policy residue exists; the engine re-applies it at boot, Reset removes it, and in-place upgrade preserves it (claims `QN-REGISTRY-POL-073`, `QN-ACCOUNT-SURFACE-070`).
