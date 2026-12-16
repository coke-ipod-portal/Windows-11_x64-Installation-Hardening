# Vendored ADMX corpus — inventory and use

## What these files are

`vendor/` holds **236 Microsoft Administrative Template (ADMX) policy-definition
files** stored with a `.txt` extension so git treats them as text. Each file is
a `policyDefinitions` XML document (PolicyDefinitions schema, namespace
`http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions`): policy
names, `class` (Machine/User/Both), registry `key`/`valueName`, and the
`enabledValue`/`disabledValue`/`enum`/`enabledList` elements that state exactly
which registry value a policy writes when enabled. They are evidence artifacts
only — nothing in this repository executes or installs them.

- `vendor/admx/` — 184 files, 2078 policies (current-generation templates).
- `vendor/admx-archive/` — 52 files, 1491 policies (older-generation templates,
  including the large `inetres` Internet Explorer set; 4 declare
  `supersededAdm`).
- Encoding: UTF-8 (some with BOM) except `staging_Search.admx.txt`, which is
  UTF-16LE with a BOM (`encoding='unicode'` declaration — a PowerShell
  `Out-File` artifact). The verifier's loader is BOM-aware.
- Provenance: `CONFIRMED` by the operator as the official Microsoft ADMX corpus
  for the Windows 11 September 2026 Update, 236 files (claim
  `OPERATOR-ADMX-OFFICIAL-VERIFIED-055`, `state/CLAIMS.csv`).
- Schema semantics used by the verifier are `SOURCED` from Microsoft Learn:
  [MS-GPREG: ADMX Policy Definition Schema](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpreg/81a89003-5121-4216-b788-fde8daa71c78)
  and the
  [PolicyDefinitions schema element reference](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/policy/schema-root)
  (both accessed 2026-12-15): `class` selects the hive side, `decimal` values
  are unsigned 32-bit (`REG_DWORD`), `string` values are `REG_SZ`, and
  `enabledList` items each carry their own key and valueName.

## How the repository uses them

1. **Catalogue evidence (94 rows across 48 files).** Each `SOURCED` catalogue
   row with an ADMX mapping records `source_mapping.file` + `policy` +
   `supported_on` + `mapping` + `registry_type` + `value` in
   `WIM-Servicer-Catalogue.json`.
2. **Presence contract** — `tests/test_ws1_catalogue_admx_present.py` fails if a
   referenced file is renamed or deleted.
3. **Semantic contract** — `tests/test_catalogue_admx_semantics.py` re-derives
   every mapped row from the XML itself: policy exists, class matches the
   mapping and the row's scope (`Both` accepted for either side), registry key
   and valueName match case-insensitively, ADMX value type maps to the row's
   `REG_*` type, value/data agree with `source_mapping.value` and row `data`,
   and `supportedOn` matches. Includes four negative controls that doctor a
   known-good row and prove the checker rejects it, a 236-file count pin, and
   a parse check over all 236 files (encoding contract).
4. **Direct claim inspection** — `staging_MDM.admx.txt` (defines
   `AutoEnrollMDM`, `DisableRegistration`) and `staging_WorkplaceJoin.admx.txt`
   (defines `autoWorkplaceJoin` only) were inspected for the enrollment claims
   (`WS2-OFFLINE-ADMX-001`; correction `WS2-OFFLINE-ADMX-001-CORR` records that
   `BlockAADWorkplaceJoin` is **absent from all 236 files** — its evidence is
   the Entra FAQ claims `WS2-WPJ-005`/`C-0017`, not this corpus).

Limits: the corpus proves template mappings, not target-build applicability,
not runtime behavior, and not registry-value absence outside these files
(`docs/antimdm-scope.md` states the bounded-scan rules).

## Full enumeration

Catalogue-row counts appear in parentheses after a file name.

### vendor/admx/ (184 files)

| File | Policies | Classes | Categories | Target prefix | Legacy |
|---|---:|---|---:|---|---|
| `vendor/admx/staging_AVSValidationGP.admx.txt` | 2 | Machine:2 | 1 | SoftwareProtectionPlatform |  |
| `vendor/admx/staging_AccountNotifications.admx.txt` | 1 | User:1 | 1 | accountnotifications |  |
| `vendor/admx/staging_ActiveXInstallService.admx.txt` | 2 | Machine:2 | 1 | AxInstSv |  |
| `vendor/admx/staging_AddRemovePrograms.admx.txt` | 11 | User:11 | 1 | addremoveprograms |  |
| `vendor/admx/staging_AllowBuildPreview.admx.txt` | 1 | Machine:1 | 0 | AllowBuildPreview |  |
| `vendor/admx/staging_AppCompat.admx.txt` (2 rows) | 9 | Machine:8/User:1 | 1 | appcompat |  |
| `vendor/admx/staging_AppDeviceInventory.admx.txt` | 5 | Machine:5 | 1 | appdeviceinventory |  |
| `vendor/admx/staging_AppPrivacy.admx.txt` (3 rows) | 29 | Machine:29 | 1 | appprivacy |  |
| `vendor/admx/staging_AppXRuntime.admx.txt` | 5 | Both:2/Machine:3 | 1 | appxruntime |  |
| `vendor/admx/staging_AppxPackageManager.admx.txt` | 16 | Machine:16 | 1 | appx |  |
| `vendor/admx/staging_AttachmentManager.admx.txt` | 8 | User:8 | 1 | attachmentmanager |  |
| `vendor/admx/staging_AuditSettings.admx.txt` | 1 | Machine:1 | 1 | auditing |  |
| `vendor/admx/staging_AutoPlay.admx.txt` | 4 | Both:4 | 1 | autoplay |  |
| `vendor/admx/staging_Biometrics.admx.txt` (1 row) | 5 | Machine:5 | 2 | biometrics |  |
| `vendor/admx/staging_Bits.admx.txt` | 17 | Machine:17 | 1 | bits |  |
| `vendor/admx/staging_CAM_AI.admx.txt` | 3 | Machine:3 | 1 | windowsai |  |
| `vendor/admx/staging_CEIPEnable.admx.txt` | 2 | Machine:2 | 1 | ceipenable |  |
| `vendor/admx/staging_COM.admx.txt` | 2 | Machine:1/User:1 | 0 | com |  |
| `vendor/admx/staging_Camera.admx.txt` | 0 |  | 0 | - |  |
| `vendor/admx/staging_CipherSuiteOrder.admx.txt` | 2 | Machine:2 | 1 | cypherstrength |  |
| `vendor/admx/staging_CloudContent.admx.txt` (3 rows) | 15 | Machine:6/User:9 | 1 | cloudcontent |  |
| `vendor/admx/staging_Conf.admx.txt` | 34 | Machine:1/User:33 | 4 | conf | yes |
| `vendor/admx/staging_ControlPanel.admx.txt` | 7 | Both:1/Machine:2/User:4 | 0 | controlpanel |  |
| `vendor/admx/staging_ControlPanelDisplay.admx.txt` | 27 | Both:1/Machine:9/User:17 | 2 | controlpaneldisplay |  |
| `vendor/admx/staging_Cpls.admx.txt` | 1 | Machine:1 | 1 | cpls |  |
| `vendor/admx/staging_CredSsp.admx.txt` | 12 | Machine:12 | 1 | credssp |  |
| `vendor/admx/staging_CredUI.admx.txt` (1 row) | 4 | Both:1/Machine:3 | 1 | credui |  |
| `vendor/admx/staging_CredentialProviders.admx.txt` | 8 | Machine:8 | 1 | credentialproviders |  |
| `vendor/admx/staging_CtrlAltDel.admx.txt` | 4 | User:4 | 1 | ctrlaltdel |  |
| `vendor/admx/staging_DCOM.admx.txt` | 2 | Machine:2 | 2 | dcom |  |
| `vendor/admx/staging_DFS.admx.txt` | 1 | Machine:1 | 0 | dfs |  |
| `vendor/admx/staging_DPAPI.admx.txt` | 1 | Machine:1 | 1 | dpapi |  |
| `vendor/admx/staging_DWM.admx.txt` | 9 | Machine:5/User:4 | 2 | dwm |  |
| `vendor/admx/staging_DataCollection.admx.txt` (4 rows) | 19 | Both:1/Machine:18 | 0 | DataCollection |  |
| `vendor/admx/staging_DeliveryOptimization.admx.txt` | 0 |  | 0 | - |  |
| `vendor/admx/staging_Desktop.admx.txt` | 31 | Both:1/Machine:1/User:29 | 2 | desktop |  |
| `vendor/admx/staging_DesktopAppInstaller.admx.txt` | 15 | Machine:15 | 1 | appinstaller |  |
| `vendor/admx/staging_DeviceCompat.admx.txt` | 2 | Machine:2 | 1 | devicecompat |  |
| `vendor/admx/staging_DeviceCredential.admx.txt` | 1 | Machine:1 | 1 | msSecondaryAuthFactor |  |
| `vendor/admx/staging_DeviceGuard.admx.txt` (1 row) | 2 | Machine:2 | 1 | DeviceGuard |  |
| `vendor/admx/staging_DeviceInstallation.admx.txt` | 19 | Machine:18/User:1 | 3 | devinst |  |
| `vendor/admx/staging_DeviceSetup.admx.txt` (1 row) | 9 | Machine:7/User:2 | 0 | dsm |  |
| `vendor/admx/staging_DigitalLocker.admx.txt` | 2 | Machine:1/User:1 | 1 | digitallocker |  |
| `vendor/admx/staging_DiskDiagnostic.admx.txt` | 2 | Machine:2 | 1 | diskdiagnostic |  |
| `vendor/admx/staging_DiskNVCache.admx.txt` | 4 | Machine:4 | 1 | disknvcache |  |
| `vendor/admx/staging_DiskQuota.admx.txt` | 6 | Machine:6 | 1 | diskquota |  |
| `vendor/admx/staging_Display.admx.txt` | 5 | Both:1/Machine:4 | 1 | display |  |
| `vendor/admx/staging_DistributedLinkTracking.admx.txt` | 1 | Machine:1 | 0 | distributedlinktracking |  |
| `vendor/admx/staging_DmaGuard.admx.txt` | 0 |  | 0 | - |  |
| `vendor/admx/staging_DnsClient.admx.txt` (1 row) | 27 | Machine:27 | 1 | dnsclient |  |
| `vendor/admx/staging_EAIME.admx.txt` | 14 | User:14 | 1 | ime |  |
| `vendor/admx/staging_EarlyLaunchAM.admx.txt` | 0 |  | 0 | - |  |
| `vendor/admx/staging_EdgeUI.admx.txt` | 7 | Both:2/User:5 | 1 | edgeui |  |
| `vendor/admx/staging_EncryptFilesonMove.admx.txt` | 1 | Machine:1 | 0 | encryptfilesonmove |  |
| `vendor/admx/staging_EnhancedStorage.admx.txt` | 7 | Machine:7 | 1 | enhancedstorage |  |
| `vendor/admx/staging_ErrorReporting.admx.txt` (3 rows) | 34 | Machine:21/User:13 | 3 | wer |  |
| `vendor/admx/staging_EventForwarding.admx.txt` | 2 | Machine:2 | 1 | eventforwarding | yes |
| `vendor/admx/staging_EventLog.admx.txt` | 26 | Machine:26 | 5 | eventlog |  |
| `vendor/admx/staging_EventLogging.admx.txt` | 0 |  | 0 | - |  |
| `vendor/admx/staging_EventViewer.admx.txt` | 3 | Machine:3 | 1 | eventviewer |  |
| `vendor/admx/staging_ExploitGuard.admx.txt` | 1 | Machine:1 | 2 | expguard |  |
| `vendor/admx/staging_Explorer.admx.txt` (1 row) | 11 | Machine:8/User:3 | 0 | explorer |  |
| `vendor/admx/staging_ExternalBoot.admx.txt` | 3 | Machine:3 | 1 | portableoperatingsystem |  |
| `vendor/admx/staging_FeedbackNotifications.admx.txt` (1 row) | 1 | Machine:1 | 0 | FeedbackNotifications |  |
| `vendor/admx/staging_FileHistory.admx.txt` | 1 | Machine:1 | 1 | FileHistory |  |
| `vendor/admx/staging_FileRecovery.admx.txt` | 1 | Machine:1 | 1 | filerecovery |  |
| `vendor/admx/staging_FileRevocation.admx.txt` | 1 | User:1 | 1 | filerevocation |  |
| `vendor/admx/staging_FileServerVSSProvider.admx.txt` | 1 | Machine:1 | 1 | Provider |  |
| `vendor/admx/staging_FileSys.admx.txt` | 13 | Machine:13 | 2 | filesys |  |
| `vendor/admx/staging_FindMy.admx.txt` (1 row) | 1 | Machine:1 | 1 | findMyDevice |  |
| `vendor/admx/staging_FolderRedirection.admx.txt` | 7 | Machine:2/User:5 | 1 | folderredirection |  |
| `vendor/admx/staging_FramePanes.admx.txt` | 2 | User:2 | 1 | framepanes |  |
| `vendor/admx/staging_GameDVR.admx.txt` | 0 |  | 0 | - |  |
| `vendor/admx/staging_Globalization.admx.txt` (1 row) | 29 | Machine:12/User:17 | 3 | intl |  |
| `vendor/admx/staging_GroupPolicy.admx.txt` (2 rows) | 45 | Both:1/Machine:36/User:8 | 3 | grouppolicy |  |
| `vendor/admx/staging_GroupPolicyPreferencesLogging.admx.txt` | 21 | Machine:21 | 1 | pref | yes |
| `vendor/admx/staging_Handwriting.admx.txt` | 1 | Machine:1 | 1 | Handwriting |  |
| `vendor/admx/staging_Help.admx.txt` | 4 | Machine:3/User:1 | 0 | help |  |
| `vendor/admx/staging_HelpAndSupport.admx.txt` | 4 | Machine:1/User:3 | 1 | helppane |  |
| `vendor/admx/staging_ICM.admx.txt` (3 rows) | 30 | Machine:21/User:9 | 0 | icm |  |
| `vendor/admx/staging_IIS.admx.txt` | 1 | Machine:1 | 1 | iis |  |
| `vendor/admx/staging_Kerberos.admx.txt` | 17 | Machine:17 | 1 | kerberos |  |
| `vendor/admx/staging_KeyboardFilterPolicy.admx.txt` | 1 | Both:1 | 1 | kbfilter |  |
| `vendor/admx/staging_LAPS.admx.txt` | 0 |  | 0 | - |  |
| `vendor/admx/staging_LanmanServer.admx.txt` | 16 | Machine:16 | 1 | LanmanServer |  |
| `vendor/admx/staging_LanmanWorkstation.admx.txt` (2 rows) | 19 | Machine:19 | 1 | LanmanWorkstation |  |
| `vendor/admx/staging_LeakDiagnostic.admx.txt` | 1 | Machine:1 | 1 | leakdiagnostic |  |
| `vendor/admx/staging_LinkLayerTopologyDiscovery.admx.txt` | 2 | Machine:2 | 1 | linklayertopologydiscovery |  |
| `vendor/admx/staging_LocalSecurityAuthority.admx.txt` | 2 | Machine:2 | 1 | localsecurityauthority |  |
| `vendor/admx/staging_LocationProviderAdm.admx.txt` (1 row) | 1 | Machine:1 | 1 | windowslocationprovider |  |
| `vendor/admx/staging_Logon.admx.txt` | 22 | Machine:18/User:4 | 1 | logon |  |
| `vendor/admx/staging_MDM.admx.txt` (2 rows) | 2 | Machine:2 | 1 | mdm |  |
| `vendor/admx/staging_MMC.admx.txt` | 5 | User:5 | 3 | mmc |  |
| `vendor/admx/staging_MMCSnapins.admx.txt` | 104 | User:104 | 3 | mmcsnapins |  |
| `vendor/admx/staging_MSAPolicy.admx.txt` (1 row) | 2 | Machine:2 | 1 | MicrosoftAccount |  |
| `vendor/admx/staging_MSDT.admx.txt` | 4 | Machine:4 | 1 | MSDT |  |
| `vendor/admx/staging_MSI.admx.txt` | 26 | Both:1/Machine:22/User:3 | 1 | msi |  |
| `vendor/admx/staging_MicrosoftEdge.admx.txt` | 57 | Both:57 | 1 | MicrosoftEdge |  |
| `vendor/admx/staging_MobilePCMobilityCenter.admx.txt` | 2 | Machine:1/User:1 | 1 | mobilepcmobilitycenter |  |
| `vendor/admx/staging_MobilePCPresentationSettings.admx.txt` | 2 | Machine:1/User:1 | 1 | mobilepcpresentationsettings |  |
| `vendor/admx/staging_Msi_FileRecovery.admx.txt` | 1 | Machine:1 | 1 | msifilerecovery |  |
| `vendor/admx/staging_Multitasking.admx.txt` | 0 |  | 0 | - |  |
| `vendor/admx/staging_NCSI.admx.txt` | 7 | Machine:7 | 1 | ncsi |  |
| `vendor/admx/staging_Netlogon.admx.txt` | 37 | Machine:37 | 2 | netlogon |  |
| `vendor/admx/staging_NetworkConnections.admx.txt` | 28 | Machine:6/User:22 | 1 | networkconnections |  |
| `vendor/admx/staging_NetworkIsolation.admx.txt` | 7 | Machine:7 | 1 | networkisolation |  |
| `vendor/admx/staging_NetworkProvider.admx.txt` | 1 | Machine:1 | 1 | NetworkProvider |  |
| `vendor/admx/staging_NewsAndInterests.admx.txt` (3 rows) | 3 | Machine:3 | 1 | newsandinterests |  |
| `vendor/admx/staging_Ntlm.admx.txt` | 2 | Machine:2 | 1 | NTLM |  |
| `vendor/admx/staging_OOBE.admx.txt` | 2 | Both:1/Machine:1 | 1 | OOBE |  |
| `vendor/admx/staging_OSPolicy.admx.txt` (5 rows) | 5 | Machine:5 | 1 | ospolicy |  |
| `vendor/admx/staging_OfflineFiles.admx.txt` | 46 | Machine:30/User:16 | 1 | offlinefiles |  |
| `vendor/admx/staging_Passport.admx.txt` | 20 | Both:2/Machine:18 | 2 | msPassportForWork |  |
| `vendor/admx/staging_PeerToPeerCaching.admx.txt` | 9 | Machine:9 | 1 | WindowsBranchCache |  |
| `vendor/admx/staging_PenTraining.admx.txt` | 2 | Machine:1/User:1 | 1 | pentraining |  |
| `vendor/admx/staging_PerformanceDiagnostics.admx.txt` | 4 | Machine:4 | 4 | performancediagnostics |  |
| `vendor/admx/staging_Power.admx.txt` | 54 | Machine:53/User:1 | 8 | power |  |
| `vendor/admx/staging_PowerShellExecutionPolicy.admx.txt` | 0 |  | 0 | - |  |
| `vendor/admx/staging_PreviousVersions.admx.txt` | 12 | Machine:6/User:6 | 1 | previousversions |  |
| `vendor/admx/staging_Printing.admx.txt` | 47 | Machine:36/User:11 | 1 | printing |  |
| `vendor/admx/staging_Printing2.admx.txt` | 10 | Machine:10 | 0 | printing2 |  |
| `vendor/admx/staging_Programs.admx.txt` | 9 | User:9 | 3 | programs |  |
| `vendor/admx/staging_PushToInstall.admx.txt` (1 row) | 1 | Machine:1 | 1 | PushToInstall |  |
| `vendor/admx/staging_QOS.admx.txt` | 19 | Machine:19 | 4 | qos |  |
| `vendor/admx/staging_RPC.admx.txt` (1 row) | 6 | Machine:6 | 1 | rpc |  |
| `vendor/admx/staging_RacWmiProv.admx.txt` | 1 | Machine:1 | 1 | ReliabilityAnalysis |  |
| `vendor/admx/staging_Radar.admx.txt` | 1 | Machine:1 | 1 | radar |  |
| `vendor/admx/staging_ReAgent.admx.txt` | 2 | Machine:2 | 1 | WinRE |  |
| `vendor/admx/staging_Reliability.admx.txt` | 4 | Machine:4 | 0 | reliability |  |
| `vendor/admx/staging_RemoteAssistance.admx.txt` (1 row) | 6 | Machine:6 | 1 | remoteassistance |  |
| `vendor/admx/staging_RemovableStorage.admx.txt` | 33 | Machine:19/User:14 | 1 | removablestorage |  |
| `vendor/admx/staging_Scripts.admx.txt` | 12 | Both:1/Machine:7/User:4 | 1 | scripts |  |
| `vendor/admx/staging_Search.admx.txt` | 0 |  | 0 | - |  |
| `vendor/admx/staging_SecureBoot.admx.txt` | 4 | Machine:4 | 1 | secureboot |  |
| `vendor/admx/staging_Securitycenter.admx.txt` | 1 | Machine:1 | 1 | securitycenter |  |
| `vendor/admx/staging_Sensors.admx.txt` (3 rows) | 16 | Machine:13/User:3 | 2 | sensors |  |
| `vendor/admx/staging_ServerManager.admx.txt` | 4 | Machine:4 | 1 | servermanager |  |
| `vendor/admx/staging_ServiceControlManager.admx.txt` | 1 | Machine:1 | 2 | ServiceControlManager |  |
| `vendor/admx/staging_Servicing.admx.txt` | 1 | Machine:1 | 0 | servicing |  |
| `vendor/admx/staging_SettingSync.admx.txt` (1 row) | 14 | Machine:14 | 1 | settingsync |  |
| `vendor/admx/staging_Setup.admx.txt` | 2 | Machine:2 | 0 | setup |  |
| `vendor/admx/staging_SharedFolders.admx.txt` | 2 | User:2 | 0 | sharedfolders |  |
| `vendor/admx/staging_Sharing.admx.txt` | 4 | Machine:3/User:1 | 2 | sharing |  |
| `vendor/admx/staging_ShellWelcomeCenter.admx.txt` | 1 | User:1 | 0 | shellwelcomecenter |  |
| `vendor/admx/staging_Shell_CommandPrompt_RegEditTools.admx.txt` | 4 | User:4 | 0 | shell-commandprompt-regedittools |  |
| `vendor/admx/staging_Sidebar.admx.txt` | 6 | Machine:3/User:3 | 1 | sidebar |  |
| `vendor/admx/staging_SkyDrive.admx.txt` (1 row) | 5 | Machine:5 | 1 | onedrive |  |
| `vendor/admx/staging_SmartScreen.admx.txt` (1 row) | 4 | Both:2/Machine:2 | 3 | smartscreen |  |
| `vendor/admx/staging_Smartcard.admx.txt` | 16 | Machine:16 | 1 | smartcard |  |
| `vendor/admx/staging_Snmp.admx.txt` | 3 | Machine:3 | 1 | snmp |  |
| `vendor/admx/staging_SoundRec.admx.txt` | 2 | Machine:1/User:1 | 1 | soundrec |  |
| `vendor/admx/staging_Speech.admx.txt` (1 row) | 1 | Machine:1 | 1 | speech |  |
| `vendor/admx/staging_StartMenu.admx.txt` | 82 | Both:18/Machine:3/User:61 | 0 | startmenu |  |
| `vendor/admx/staging_StorageHealth.admx.txt` | 1 | Machine:1 | 1 | storagehealth |  |
| `vendor/admx/staging_StorageSense.admx.txt` (1 row) | 6 | Machine:6 | 1 | storagesense |  |
| `vendor/admx/staging_Sudo.admx.txt` | 1 | Machine:1 | 0 | sudo |  |
| `vendor/admx/staging_SystemRestore.admx.txt` | 2 | Machine:2 | 1 | systemrestore |  |
| `vendor/admx/staging_TPM.admx.txt` | 10 | Machine:10 | 2 | tpm |  |
| `vendor/admx/staging_TabletPCInputPanel.admx.txt` | 16 | Machine:8/User:8 | 1 | tabletpcinputpanel |  |
| `vendor/admx/staging_TabletShell.admx.txt` (3 rows) | 22 | Machine:11/User:11 | 5 | tabletshell |  |
| `vendor/admx/staging_TaskScheduler.admx.txt` | 14 | Machine:7/User:7 | 1 | taskscheduler |  |
| `vendor/admx/staging_Taskbar.admx.txt` | 31 | Both:6/Machine:1/User:24 | 1 | taskbar |  |
| `vendor/admx/staging_TenantRestrictions.admx.txt` | 0 |  | 0 | - |  |
| `vendor/admx/staging_TerminalServer.admx.txt` (1 row) | 106 | Both:2/Machine:88/User:16 | 18 | terminalserver |  |
| `vendor/admx/staging_TextInput.admx.txt` | 2 | Machine:2 | 1 | textinput |  |
| `vendor/admx/staging_Thumbnails.admx.txt` | 3 | User:3 | 0 | thumbnails |  |
| `vendor/admx/staging_TouchInput.admx.txt` | 4 | Machine:2/User:2 | 1 | touchinput |  |
| `vendor/admx/staging_UserExperienceVirtualization.admx.txt` | 126 | Both:119/Machine:7 | 3 | UEV |  |
| `vendor/admx/staging_UserProfiles.admx.txt` (1 row) | 27 | Machine:23/User:4 | 1 | userprofiles |  |
| `vendor/admx/staging_VolumeEncryption.admx.txt` | 45 | Machine:45 | 4 | volumeencryption |  |
| `vendor/admx/staging_WebThreatDefense.admx.txt` (1 row) | 5 | Machine:5 | 1 | WebThreatDefense |  |
| `vendor/admx/staging_WinMaps.admx.txt` (2 rows) | 2 | Machine:2 | 1 | winmaps |  |
| `vendor/admx/staging_WindowsCopilot.admx.txt` (7 rows) | 17 | Both:8/Machine:7/User:2 | 3 | windowscopilot |  |
| `vendor/admx/staging_WindowsRemoteManagement.admx.txt` (11 rows) | 17 | Machine:17 | 3 | windowsremotemanagement |  |
| `vendor/admx/staging_WindowsRemoteShell.admx.txt` (1 row) | 7 | Machine:7 | 1 | winrs |  |
| `vendor/admx/staging_WindowsStore.admx.txt` (2 rows) | 8 | Both:1/Machine:5/User:2 | 1 | WindowsStore |  |
| `vendor/admx/staging_WindowsUpdate.admx.txt` (4 rows) | 48 | Both:1/Machine:44/User:3 | 5 | wuau | yes |
| `vendor/admx/staging_WorkFolders_Client.admx.txt` (1 row) | 3 | Machine:1/User:2 | 1 | WorkFolders |  |
| `vendor/admx/staging_WorkplaceJoin.admx.txt` (1 row) | 1 | Machine:1 | 1 | WJ |  |
| `vendor/admx/staging_appv.admx.txt` (1 row) | 31 | Machine:31 | 11 | appv |  |
| `vendor/admx/staging_feeds.admx.txt` (1 row) | 1 | Machine:1 | 1 | feeds |  |
| `vendor/admx/staging_hotspotauth.admx.txt` (1 row) | 1 | Machine:1 | 1 | hotspotauth |  |
| `vendor/admx/staging_messaging.admx.txt` (1 row) | 1 | Machine:1 | 1 | messaging |  |
| `vendor/admx/staging_wlansvc.admx.txt` (1 row) | 4 | Machine:4 | 4 | wlansvc |  |

### vendor/admx-archive/ (52 files)

| File | Policies | Classes | Categories | Target prefix | Legacy |
|---|---:|---|---:|---|---|
| `vendor/admx-archive/staging_W32Time.admx.txt` | 4 | Machine:4 | 2 | w32time |  |
| `vendor/admx-archive/staging_WCM.admx.txt` | 5 | Machine:5 | 1 | windowsconnectionmanager |  |
| `vendor/admx-archive/staging_WDI.admx.txt` | 2 | Machine:2 | 0 | wdi |  |
| `vendor/admx-archive/staging_WPN.admx.txt` | 11 | Both:1/Machine:2/User:8 | 1 | startmenu |  |
| `vendor/admx-archive/staging_WinCal.admx.txt` | 2 | Machine:1/User:1 | 1 | wincal |  |
| `vendor/admx-archive/staging_WinInit.admx.txt` | 3 | Machine:3 | 2 | wininit |  |
| `vendor/admx-archive/staging_WinLogon.admx.txt` | 9 | Both:1/Machine:5/User:3 | 1 | winlogon |  |
| `vendor/admx-archive/staging_Windows.admx.txt` | 0 |  | 14 | windows | yes |
| `vendor/admx-archive/staging_WindowsAnytimeUpgrade.admx.txt` | 1 | Both:1 | 1 | WAU |  |
| `vendor/admx-archive/staging_WindowsBackup.admx.txt` | 5 | Machine:5 | 2 | windowsbackup |  |
| `vendor/admx-archive/staging_WindowsColorSystem.admx.txt` | 2 | Machine:1/User:1 | 1 | windowscolorsystem |  |
| `vendor/admx-archive/staging_WindowsConnectNow.admx.txt` | 3 | Machine:2/User:1 | 1 | windowsconnectnow |  |
| `vendor/admx-archive/staging_WindowsDefender.admx.txt` | 153 | Machine:153 | 23 | windef |  |
| `vendor/admx-archive/staging_WindowsDefenderSecurityCenter.admx.txt` | 22 | Machine:22 | 11 | wdsc |  |
| `vendor/admx-archive/staging_WindowsExplorer.admx.txt` | 75 | Both:24/Machine:11/User:40 | 1 | windowsexplorer |  |
| `vendor/admx-archive/staging_WindowsFileProtection.admx.txt` | 4 | Machine:4 | 1 | windowsfileprotection |  |
| `vendor/admx-archive/staging_WindowsFirewall.admx.txt` | 29 | Machine:29 | 3 | windowsfirewall |  |
| `vendor/admx-archive/staging_WindowsInkWorkspace.admx.txt` | 2 | Machine:2 | 1 | windowsinkworkspace |  |
| `vendor/admx-archive/staging_WindowsMessenger.admx.txt` | 4 | Machine:2/User:2 | 1 | windowsmessenger |  |
| `vendor/admx-archive/staging_WindowsProducts.admx.txt` | 0 |  | 0 | products |  |
| `vendor/admx-archive/staging_WindowsSandbox.admx.txt` | 0 |  | 0 | - |  |
| `vendor/admx-archive/staging_Winsrv.admx.txt` | 1 | Machine:1 | 1 | blockedshutdownresolver |  |
| `vendor/admx-archive/staging_WirelessDisplay.admx.txt` | 2 | Machine:2 | 1 | connect |  |
| `vendor/admx-archive/staging_WordWheel.admx.txt` | 1 | User:1 | 1 | wordwheel |  |
| `vendor/admx-archive/staging_apphvsi.admx.txt` | 10 | Machine:10 | 1 | appHVSI |  |
| `vendor/admx-archive/staging_filtermanager.admx.txt` | 1 | Machine:1 | 1 | fltmgr |  |
| `vendor/admx-archive/staging_fthsvc.admx.txt` | 1 | Machine:1 | 1 | fth |  |
| `vendor/admx-archive/staging_grouppolicy_server.admx.txt` | 1 | Machine:1 | 1 | grouppolicy2 |  |
| `vendor/admx-archive/staging_grouppolicypreferences.admx.txt` | 67 | Machine:42/User:25 | 2 | pref | yes |
| `vendor/admx-archive/staging_iSCSI.admx.txt` | 10 | Machine:10 | 4 | iscsi |  |
| `vendor/admx-archive/staging_inetres.admx.txt` | 939 | Both:816/Machine:18/User:105 | 73 | inetres | yes |
| `vendor/admx-archive/staging_inkwatson.admx.txt` | 2 | Machine:1/User:1 | 0 | inkwatson |  |
| `vendor/admx-archive/staging_kdc.admx.txt` | 8 | Machine:8 | 1 | KDC |  |
| `vendor/admx-archive/staging_mmcsnapins2.admx.txt` | 11 | User:11 | 0 | mmcsnapins2 |  |
| `vendor/admx-archive/staging_msched.admx.txt` | 3 | Machine:3 | 1 | msched |  |
| `vendor/admx-archive/staging_nca.admx.txt` | 0 |  | 0 | - |  |
| `vendor/admx-archive/staging_p2p_pnrp.admx.txt` | 14 | Machine:14 | 5 | p2p-pnrp |  |
| `vendor/admx-archive/staging_pca.admx.txt` | 7 | Machine:7 | 1 | pca |  |
| `vendor/admx-archive/staging_performanceperftrack.admx.txt` | 1 | Machine:1 | 1 | performanceperftrack |  |
| `vendor/admx-archive/staging_refs.admx.txt` | 3 | Machine:3 | 1 | refs |  |
| `vendor/admx-archive/staging_sam.admx.txt` | 2 | Machine:2 | 1 | SAM |  |
| `vendor/admx-archive/staging_sdiageng.admx.txt` | 3 | Machine:3 | 1 | scripteddiagnostics |  |
| `vendor/admx-archive/staging_sdiagschd.admx.txt` | 1 | Machine:1 | 1 | schdeduleddiagnostics |  |
| `vendor/admx-archive/staging_searchocr.admx.txt` | 3 | Machine:3 | 1 | ocr |  |
| `vendor/admx-archive/staging_shapecollector.admx.txt` | 1 | Both:1 | 0 | shapeCollector |  |
| `vendor/admx-archive/staging_srm_fci.admx.txt` | 4 | Machine:4 | 2 | fci |  |
| `vendor/admx-archive/staging_tcpip.admx.txt` | 16 | Machine:16 | 3 | tcpip |  |
| `vendor/admx-archive/staging_terminalserver_server.admx.txt` | 17 | Machine:11/User:6 | 2 | terminalserver-Server |  |
| `vendor/admx-archive/staging_windowsmediadrm.admx.txt` | 1 | Machine:1 | 1 | windowsmediadrm |  |
| `vendor/admx-archive/staging_windowsmediaplayer.admx.txt` | 21 | Machine:6/User:15 | 4 | wmplayer | yes |
| `vendor/admx-archive/staging_windowsserver.admx.txt` | 0 |  | 1 | server |  |
| `vendor/admx-archive/staging_wwansvc.admx.txt` | 4 | Machine:4 | 4 | wwansvc |  |
