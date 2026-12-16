# Progress

> **Status note (2026-12-15):** this file is the historical M1 environment
> probe from the first session — a point-in-time workspace snapshot, not a
> running log. Current progress, receipts, and next steps live in
> `state/TURNLOG.md` and `state/HANDOFF.md` (start every session with
> `python3 tools/resume_brief.py`).

## M1 — environment probe
=== Environment probe ===
Mon Dec 14 02:00:38 UTC 2026
Linux e2b.local 6.1.158+ #1 SMP PREEMPT_DYNAMIC Mon May 11 18:48:24 UTC 2026 x86_64 GNU/Linux
Python 3.11.2
regipy unavailable: ModuleNotFoundError
hivex unavailable: ModuleNotFoundError
git version 2.39.5
Filesystem      Size  Used Avail Use% Mounted on
/dev/root        21G  825M   20G   5% /
=== Workspace/spec files ===
./.git/COMMIT_EDITMSG
./.git/FETCH_HEAD
./.git/HEAD
./.git/config
./.git/description
./.git/index
./.git/packed-refs
./.git/shallow
./.gitattributes
./.gitignore
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_AVSValidationGP.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_AccountNotifications.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_ActiveXInstallService.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_AddRemovePrograms.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_AllowBuildPreview.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_AppCompat.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_AppDeviceInventory.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_AppPrivacy.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_AppXRuntime.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_AppxPackageManager.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_AttachmentManager.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_AuditSettings.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_AutoPlay.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Biometrics.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Bits.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_CAM_AI.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_CEIPEnable.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_COM.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Camera.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_CipherSuiteOrder.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_CloudContent.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Conf.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_ControlPanel.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_ControlPanelDisplay.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Cpls.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_CredSsp.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_CredUI.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_CredentialProviders.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_CtrlAltDel.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_DCOM.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_DFS.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_DPAPI.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_DWM.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_DataCollection.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_DeliveryOptimization.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Desktop.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_DesktopAppInstaller.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_DeviceCompat.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_DeviceCredential.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_DeviceGuard.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_DeviceInstallation.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_DeviceSetup.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_DigitalLocker.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_DiskDiagnostic.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_DiskNVCache.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_DiskQuota.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Display.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_DistributedLinkTracking.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_DmaGuard.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_DnsClient.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_EAIME.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_EarlyLaunchAM.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_EdgeUI.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_EncryptFilesonMove.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_EnhancedStorage.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_ErrorReporting.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_EventForwarding.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_EventLog.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_EventLogging.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_EventViewer.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_ExploitGuard.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Explorer.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_ExternalBoot.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_FeedbackNotifications.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_FileHistory.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_FileRecovery.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_FileRevocation.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_FileServerVSSProvider.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_FileSys.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_FindMy.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_FolderRedirection.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_FramePanes.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_GameDVR.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Globalization.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_GroupPolicy.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_GroupPolicyPreferencesLogging.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Handwriting.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Help.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_HelpAndSupport.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_ICM.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_IIS.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Kerberos.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_KeyboardFilterPolicy.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_LAPS.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_LanmanServer.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_LanmanWorkstation.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_LeakDiagnostic.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_LinkLayerTopologyDiscovery.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_LocalSecurityAuthority.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_LocationProviderAdm.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Logon.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_MDM.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_MMC.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_MMCSnapins.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_MSAPolicy.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_MSDT.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_MSI.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_MicrosoftEdge.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_MobilePCMobilityCenter.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_MobilePCPresentationSettings.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Msi_FileRecovery.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Multitasking.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_NCSI.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Netlogon.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_NetworkConnections.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_NetworkIsolation.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_NetworkProvider.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_NewsAndInterests.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Ntlm.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_OOBE.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_OSPolicy.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_OfflineFiles.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Passport.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_PeerToPeerCaching.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_PenTraining.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_PerformanceDiagnostics.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Power.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_PowerShellExecutionPolicy.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_PreviousVersions.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Printing.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Printing2.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Programs.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_PushToInstall.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_QOS.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_RPC.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_RacWmiProv.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Radar.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_ReAgent.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Reliability.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_RemoteAssistance.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_RemovableStorage.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Scripts.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Search.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_SecureBoot.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Securitycenter.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Sensors.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_ServerManager.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_ServiceControlManager.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Servicing.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_SettingSync.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Setup.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_SharedFolders.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Sharing.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_ShellWelcomeCenter.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Shell_CommandPrompt_RegEditTools.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Sidebar.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_SkyDrive.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_SmartScreen.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Smartcard.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Snmp.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_SoundRec.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Speech.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_StartMenu.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_StorageHealth.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_StorageSense.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Sudo.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_SystemRestore.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_TPM.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_TabletPCInputPanel.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_TabletShell.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_TaskScheduler.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Taskbar.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_TenantRestrictions.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_TerminalServer.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_TextInput.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_Thumbnails.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_TouchInput.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_UserExperienceVirtualization.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_UserProfiles.admx.txt
./Administrative Templates (.admx) for Windows 11 Sep 2026 Update/staging_VolumeEncryption.admx.txt

## M1 — intake disposition
- No `SPEC_WS1.md`, `SPEC_WS2.md`, or `SPEC_STANDARDS.md` exists anywhere under the checkout, and no `CLAIMS.csv` or `catalogue.json` is present. `pwsh` is unavailable; `regipy` and `hivex` are unavailable.
- Existing WS1/WS2 production scripts and portable tests exist. The active branch already contains pending defensive WS2 plan/Apply/Rollback changes; preserve them.
- Assumption: do not invent G1–G9 controls, source claims, or rewrite production behavior without the cited specs. External research is excluded by the standing task constraint. Continue only with portable checks against the current repository; report this as a blocked input, not a passed spec-driven M1–M6 run.

## M2–M6 — current disposition (2026-12-14)

Correction: the M1 disposition above is historical. `SPEC_WS1.md`, `SPEC_WS2.md`, and `SPEC_STANDARDS.md` are now present (added after the 02:00 probe), as is `state/CLAIMS.csv`; the earlier "no SPEC/CLAIMS" conclusion no longer describes the current tree. The runtime facts remain unchanged: no `pwsh`, `regipy`, `hivex`, DISM, or `reg.exe` is available in this Linux sandbox.

- **M2 — catalogue/claims:** `WIM-Servicer-Catalogue.json` contains 159 schema-validated static rows; the four parameter-driven rows remain in code. `state/CLAIMS.csv` contains 84 claim records (including the T112 correction row). Catalogue, schema, and claim-resolution tests pass. This driver did not re-perform external research; the existing catalogue was not regenerated.
- **M3 — production logic:** `WIM-Servicer-0.1.0.ps1` and `Invoke-EnrollmentRemediation.ps1` remain the existing production surfaces. No placeholder/stub bodies were found; the live WS2 route remains intentionally fail-closed. This driver did not rewrite production behavior.
- **M3 follow-up — hash helper consolidation:** `Get-ServicerFileHash` now delegates to the shared `Get-FileHashSha256Hex` instead of carrying a second copy of the stream/SHA-256 block; its distinct `path not found` label and upper-case hex output are preserved. A portable guard rejects reintroducing the duplicated `File.Open`/`ComputeHash` code in that function.
- **M3 update (2026-12-15):** the compatibility shims named above (`Invoke-EnrollmentRemediation.ps1`, `src/HardeningHelpers.psm1`, `src/RegistryStateAdapter.psm1`) were retired; `WIM-Servicer-0.1.0.ps1` is now the only production file. Pester, parse, analyzer, Python contract tests and `verify.py` were repointed to the canonical script; retired-shim-existence guards were added.
- **M4 — tests/verifier:** `verify.py` runs the local-invariant checks, the portable contract suite, and mutation/guard negative controls (banned syntax, required deliverables, docs links). PowerShell-only rungs are reported as skipped when no interpreter is installed; they are not relabeled as passed.
- **M5 — documentation:** README, research/coverage matrix, WS2 artifact matrix, residual-risk statement, human-validation checklist, and operator runbook are present. `docs/residual-risk.md` consolidates the runtime and scope limitations.
- **M6 — final gate:** `python3 verify.py` exits 0 (16 checks passed; 1 explicit skip for R1/R2/R4); the required-deliverable check covers the three `SPEC_*.md` files and `state/LEDGER.jsonl`, and the verifier includes negative controls for missing deliverables and broken docs links. `tools/turn_check.py --fast` reports 353 tests OK; `tools/validate_state.py` reports valid state and claims.
- **M6 verification record (2026-12-14):** `python3 verify.py` → exit 0, 16 checks passed, 1 explicit skip (no PowerShell runtime). Independently re-run: `python3 -m unittest discover -s tests -v` → 353 tests OK; `python3 tools/turn_check.py --fast` → 353 tests OK; `--strict` → 353 tests OK; `--mutate` → both controls rejected; `python3 tools/validate_state.py` → valid; `git diff --check` → clean. `state/QUEUE.json` holds 5 records, all `blocked` (evidence-exhausted or `gate:human`), 0 `in_progress`; no finishable milestone remains, so the remaining work is human/Windows-lab validation rather than another code change.
- **M6 correction — catalogue counters:** the counter previously incremented only for `requires_before_first_boot` rows was emitted as `catalogue_rows_requiring_runtime_validation`, which misstated what the number meant. It now emits `catalogue_rows_requiring_before_first_boot` (3 static rows) and a separate `catalogue_rows_requiring_runtime_validation` counter covering every catalogue/parameter row that carries an R7 runtime-validation gate; the pre-write log states both facts. Guarded by `tests/test_review_fixes.py`.

Remaining gates are human/Windows-only: PowerShell 5.1 parsing, PSScriptAnalyzer, Pester, real WIM mount/commit/boot testing, WPBT runtime behavior, and live WS2 endpoint validation.
