# Anti-MDM artifact dossier (WS1 offline image)

Generated 2026-12-15 for `WIM-Servicer-0.3.0.ps1` against a Windows 11 x64 offline image (build scope: WS1 mounted index).
One record per artifact class from the specification section 0/2 enumeration: **REMOVE/DISABLE/SET/LEAVE**
dispositions with mechanism, risk, confidence, functional loss, revert path, source and date.
Absence of a row is not coverage: every enumerated class appears here. JSON: `antimdm-artifact-dossier.json`;
CSV: `antimdm-artifact-dossier.csv` (same records).

## Summary

| Disposition | Count |
|---|---|
| REMOVE | 0 |
| DISABLE | 3 |
| SET | 18 |
| LEAVE | 47 |
| **Total** | **68** |

Statuses: `implemented` (script performs it), `manual` (operator step, documented), `runtime-gate` (R7 first-boot observation), `recorded` (deliberate retention).

## Claims and sources

| Claim | Source | Access |
|---|---|---|
| C-0028 | https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/microsoft-windows-shell-setup-oobe | 2026-12-15 |
| C-0029 | https://learn.microsoft.com/en-us/windows/client-management/mdm/configuration/policy-based-inbox-app-removal | 2026-12-15 |
| C-0030 | https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-auto-enrollment | 2026-12-15 |
| C-0031 | https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/dism-app-package--appx-or-appxbundle--servicing-command-line-options | 2026-12-15 |
| C-0032 | https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-experience | 2026-12-15 |
| C-0033 | https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-privacy | 2026-12-15 |
| C-0034 | https://learn.microsoft.com/en-us/windows/client-management/manage-windows-copilot | 2026-12-15 |
| row mappings | vendored ADMX corpus `vendor/admx` (per-row `source_mapping`) | 2026-12-15 |
| mechanics | repository implementation + contract tests | 2026-12-15 |

## Records

| ID | Class | Artifact | Disposition | Mechanism / key | Risk | Confidence | Functional loss | Revert | Status |
|---|---|---|---|---|---|---|---|---|---|
| AM-001 | cloud-identity-enrollment | dsregcmd end state (AzureAdJoined/DomainJoined/MDMUrl) | **LEAVE** | no offline write can set runtime join state; prevention via policy layer + task disable + no provisioning / runtime `dsregcmd /status` after first boot (R7) | low | high (goal statement) | none (observation) | n/a (observation) | runtime-gate |
| AM-002 | cloud-identity-enrollment | Active enrollment registry keys | **LEAVE** | policy layer prevents new enrollment; existing-key cleanup is runtime-only / catalogue rows W1-0080 AutoEnrollMDM=0, W1-0081 DisableRegistration=1, W1-0146 BlockAADWorkplaceJoin=1 (default-on) | low | medium | n/a (absent on fresh image) | delete enrollment subkeys manually if present (runtime) | implemented |
| AM-003 | cloud-identity-enrollment | MDM auto-enrollment scheduled tasks | **DISABLE** | opt-in per-file Settings/Enabled=false with backup + readback; presence-guarded / -DisableEnrollmentTasks (claim C-0030) | low | high (sourced task path) | re-enrollment repair/diagnostic flows affected | restore per-task XML backup (EnrollmentTask-*.xml.bak-*) | implemented |
| AM-004 | cloud-identity-enrollment | OMADM account/session state | **LEAVE** | runtime-only; no supported offline edit; fresh images carry none / none (runtime check) | low | high | none | runtime manual cleanup if present (reg delete after backup) | runtime-gate |
| AM-005 | cloud-identity-enrollment | Provisioning packages | **LEAVE** | offline removal unsupported; bounded metadata inventory only / existing provisioning-package inventory (read-only) | low | high | none | remove package files manually if present | implemented |
| AM-006 | cloud-identity-enrollment | Post-logon provisioning policy | **SET** | ADMX-exact value=1; element-level boolean of MSPassport_UsePassportForWork (not row-expressible under the exact-mapping contract) / manual: set DisablePostLogonProvisioning=1 (decimal 1) under SOFTWARE\Policies\Microsoft\PassportForWork | low | medium (ADMX element evidence) | enterprise post-logon provisioning (e.g. WHfB-style flows) will not run | delete value | manual |
| AM-007 | cloud-identity-enrollment | SCOOBE nag (Set-ChainedAutoLaunch) | **LEAVE** | no supported offline toggle found; runtime/operator observation / none | low | low | possible post-OOBE nag | operator runtime settings change | runtime-gate |
| AM-008 | cloud-identity-enrollment | OMA-DM / enrollment-state / PolicyManager provider keys | **LEAVE** | runtime-only cleanup; policy layer blocks new enrollment / policy rows (AM-002) | low | medium | none | runtime manual cleanup | runtime-gate |
| AM-009 | cloud-identity-enrollment | MDMWinsOverGP / UseAADCredentialType / MDMApplicationId values | **LEAVE** | no defensible supported write (evidence-exhausted dead end recorded) / none | low | high (deliberate) | none | n/a | recorded |
| AM-010 | oobe-local-account | OOBE unattend answers | **SET** | opt-in create-or-merge: HideEULAPage/HideOEMRegistrationScreen/HideOnlineAccountScreens/HideWirelessSetupInOOBE=true, ProtectYourPC=3; backup + validation + hash readback; existing values never overwritten / -SetOobeUnattendAnswers (claim C-0028) | low | high (sourced element docs) | OOBE skips those pages including online-account prompt; local account still created normally | delete unattend.xml or restore unattend.xml.bak-* | implemented |
| AM-011 | oobe-local-account | Local account creation in OOBE | **SET** | operator adds LocalAccounts block when a baked local account is desired (credentials are operator-supplied; never invented) / manual unattend UserAccounts edit (documented operator step) | medium | medium | account password handling is operator responsibility | remove UserAccounts block | manual |
| AM-012 | oobe-local-account | bypassnro local-account path (25H2+) | **LEAVE** | no offline equivalent required when unattend answers suppress online-account screens; runtime fallback is an operator step / none (documented operator note in docs/antimdm-scope.md) | low | medium | none if unattend answers applied | n/a | recorded |
| AM-013 | oobe-local-account | HideLocalAccountScreen | **LEAVE** | documented Server-only; deliberately never written by the script / none | low | high (documented) | none | n/a | recorded |
| AM-014 | appx-store | Provisioned Appx/MSIX packages | **LEAVE** | read-only inventory records package names; never removes; installed-user packages never touched offline / DISM /Get-ProvisionedAppxPackages (claim C-0031) | low | high (sourced command) | none (inventory only) | n/a | implemented |
| AM-015 | appx-store | Policy-based inbox app removal | **SET** | opt-in policy: Enabled=1 plus operator-curated app list; removal at OOBE/sign-in/policy update; EDU/ENT 24H2+ only / manual policy write + curated list (claim C-0029); pairs with feature-update re-add risk | medium | high (sourced policy) | selected preinstalled Store apps removed for all users; reinstall blocked while selected | delete policy values; apps reinstallable after removal | manual |
| AM-016 | appx-store | RemoveMicrosoftCopilotApp policy | **LEAVE** | policy exists but carries no derivable exact enabledValue mapping; Copilot uninstall is operator-scope curated DISM / none (dossier-only) | low | medium | none | n/a | recorded |
| AM-017 | appx-store | Consumer Chat/Teams and Spotlight-delivered apps | **LEAVE** | removal operator-scope via curated DISM /Remove-ProvisionedAppxPackage list (never automated: shared deps risk) / operator curated list (AM-014 inventory feeds selection) | medium | medium | app loss per curated list | re-add via /Add-ProvisionedAppxPackage from vendor package | manual |
| AM-018 | appx-store | Shared framework dependencies (VCLibs, UI.Xaml, .NET Native, WindowsAppRuntime, WebView2, Store, App Installer, LicenseManager) | **LEAVE** | spec section 2 tie-breaker: shared dependencies are never removed / none | low | high (deliberate) | host apps depending on them would break | n/a | recorded |
| AM-019 | capabilities-fod | Windows capabilities and FOD packages | **LEAVE** | read-only inventory records capability identity + state; no add/remove / DISM /Get-Capabilities (claim C-0031) | low | high (sourced command) | none (inventory only) | n/a | implemented |
| AM-020 | capabilities-fod | Curated capability/FOD removals | **LEAVE** | no default removal list: FOD/servicing-critical capabilities must not be removed without per-image review / operator curated DISM /Remove-Capability list | medium | medium | feature loss per capability | /Add-Capability restore from FOD source | recorded |
| AM-021 | services | Remote-management services (WinRM, RemoteRegistry, PushToInstall, CcmExec, IME) | **DISABLE** | opt-in offline SYSTEM-hive Start=4 with readback + never-disable guard / -DisableRemoteManagementServices (claims C-0024..C-0027) | medium | medium (CIS mirrors + MS server guidance recorded) | remote mgmt/repair flows unavailable; ConfigMgr/Intune client repair affected | set Start back to recorded original (backup in evidence dir) | implemented |
| AM-022 | services | Discovery responder services (SSDP, UPnP host) | **LEAVE** | no supported offline service write without the SYSTEM-hive machinery in scope; runtime/operator action recorded / none (operator runtime: Set-Service SSDPSRV/UPnPHost Disabled) | medium | medium | device discovery features lost if operator disables | Set-Service reverse | recorded |
| AM-023 | tasks | Automatic-Device-Join task | **DISABLE** | presence-guarded Settings/Enabled=false with backup + readback (existing implementation) / existing opt-in path (claim C-0019) | low | high (sourced path) | domain-join task no longer runs | restore Automatic-Device-Join.xml.bak-* | implemented |
| AM-024 | tasks | Other scheduled tasks (RunKey/Task inventories) | **LEAVE** | inventory only; no default-off removal list without per-task evidence / none | low | medium | none | n/a | implemented |
| AM-025 | registry-policy | WS1 anti-MDM/privacy/hardening catalogue | **SET** | data-driven default-on writes with ADMX exact mapping, evidence labels and claims / catalogue rows (skip switches per group) | low | high (ADMX-exact + contract tests) | per-row impact column; default-off groups opt-in | -Skip* / per-row opt-out; values revert by deleting keys | implemented |
| AM-026 | registry-policy | WPBT DisableWpbtExecution | **SET** | opt-in UNVERIFIED value write; readback proves bytes only / -EnableUnverifiedWpbtValue (W1-0157) | medium | low (UNVERIFIED label) | unknown firmware interaction (labelled) | delete value | implemented |
| AM-027 | network-discovery | LLMNR fallback resolution | **SET** | catalogue row (W1-0164) / W1-0164 | low | high (ADMX-exact) | single-label names stop resolving unless in DNS | set 1 or delete | implemented |
| AM-028 | network-discovery | SSDP/UPnP discovery protocol exposure | **LEAVE** | no supported offline protocol-disable write with evidence; operator runtime action recorded / none | low | medium | discovery features lost if disabled | runtime re-enable | recorded |
| AM-029 | uri-handlers | URI scheme handlers (ms-*, etc.) | **LEAVE** | no curated offline removal list; breaking handlers risks app contracts / none | low | medium | none (untouched) | n/a | recorded |
| AM-030 | shell-explorer-extensions | Shell/Explorer extensions and ShellFolder keys | **LEAVE** | inventory only; removal without per-extension evidence risks Explorer instability / none | low | medium | none (untouched) | n/a | implemented |
| AM-031 | ifeo-appinit | IFEO/Image File Execution Options and AppInit_DLLs | **LEAVE** | inventory only; no default-off writes (AppInit empty by default) / none | low | high | none (untouched) | n/a | implemented |
| AM-032 | credential-network-print-providers | Credential providers / PrintMonitor / Print Providers | **LEAVE** | inventory only; print provider removal risks printing (spec section 4 protected) / none | low | high | none | n/a | implemented |
| AM-033 | com-winlogon-hooks | Winlogon/Shell/Notify hooks and COM registrations | **LEAVE** | inventory only; no evidenced default-off list / none | low | high | none | n/a | implemented |
| AM-034 | wmi-providers | WMI providers incl. mdm\dmmap MDM_Enrollment classes | **LEAVE** | offline WMI class removal unsupported; runtime check is R7 / policy layer prevents enrollment (AM-002/003) | low | high (goal) | none | n/a | runtime-gate |
| AM-035 | autoplay-handlers | AutoPlay/AutoRun handlers | **LEAVE** | no curated offline handler list; Autorun policy defaults restrictive on modern Windows / none (operator runtime AutoPlay settings if desired) | low | medium | none (untouched) | n/a | recorded |
| AM-036 | update-telemetry | Telemetry/diagnostic-data policy group | **SET** | catalogue rows (LimitDiagnosticLogCollection, DoNotShowFeedbackNotifications, AllowDeviceNameInTelemetry=0, ...) / catalogue Privacy rows (skip -SkipPrivacy) | low | high (ADMX-exact) | less diagnostic data for support | opt-out switches / value revert | implemented |
| AM-037 | update-telemetry | Windows Update deferral and metering rows | **SET** | catalogue default-off rows (DeferFeatureUpdates, DeferQualityUpdates, DODownloadMode=2 ...) / -Enable* catalogue gates | medium | high (ADMX-exact) | update timing changes | opt-in only; revert values | implemented |
| AM-038 | update-telemetry | Component cleanup /StartComponentCleanup | **SET** | operator runs DISM /Online /Cleanup-Image /StartComponentCleanup after servicing/deployment; /ResetBase trade (permanent cleanup, blocks update uninstall) stated / operator command (spec section 3 step 11) | medium | high (MS DISM docs) | /ResetBase removes uninstall ability for superseded components | n/a (one-way with ResetBase) | manual |
| AM-039 | ai-copilot-recall | CloudContent consumer/AI policy group (21st rows) | **SET** | catalogue rows W1-0165..W1-0167 (ADMX-exact, default-on, -SkipPrivacy) / W1-0165, W1-0166, W1-0167 | low | high (ADMX-exact) | promo/Get Started tips/Copilot pin suppressed | delete values | implemented |
| AM-040 | ai-copilot-recall | Recall export policy (AllowRecallExport) | **LEAVE** | enabling export would be an anti-goal (data exfil surface); no default write / none | low | high (deliberate) | none | n/a | recorded |
| AM-041 | ai-copilot-recall | Recall/on-device registry logging, DLP, TPM-1.2 compat, MsixAllowedZones | **LEAVE** | no derivable exact mapping or compatibility trade; recorded / none | low | medium | none | n/a | recorded |
| AM-042 | ai-copilot-recall | Paint/WindowsAI creator policies | **SET** | catalogue rows W1-0060..W1-0062 / WindowsAI rows | low | high (ADMX-exact) | image-creator/co-creator/generative fill disabled | opt-out | implemented |
| AM-043 | export-integrity | Compressed export of the serviced image | **SET** | opt-in post-commit DISM /Export-Image /SourceIndex /Compress:Max /CheckIntegrity + SHA-256/size log; destination collision refused / -ExportCompressedCopy (spec section 3 step 12) | low | high (MS DISM command) | extra disk use; export failure leaves committed copy intact | delete the -compressed.wim | implemented |
| AM-044 | export-integrity | Image integrity and final hash | **SET** | existing implementation / mount/unmount flags + FinalImageSha256 log/manifest | low | high | none | n/a | implemented |
| AM-045 | export-integrity | Post-servicing count diff (packages/tasks/services) | **SET** | verification counts + new inventory record lines provide the before/after evidence surface / evidence manifest fields | low | medium | none | n/a | implemented |
| AM-046 | protected-surface | OOBE local account creation | **LEAVE** | unattend answers + operator LocalAccounts step (AM-010/011) / n/a | low | high | none | n/a | recorded |
| AM-047 | protected-surface | Sysprep generalize | **LEAVE** | no generalize-affecting writes; oobeSystem answers are generalize-safe / n/a | low | high | none | n/a | recorded |
| AM-048 | protected-surface | Windows Update / servicing | **LEAVE** | no update-stack writes beyond opt-in deferral rows; StartComponentCleanup is operator-run / n/a | low | high | none | n/a | recorded |
| AM-049 | protected-surface | Store + winget | **LEAVE** | Store policies are opt-in; no Store removal; winget untouched / n/a | low | high | none | n/a | recorded |
| AM-050 | protected-surface | WebView2 hosts | **LEAVE** | WebView2 runtime package is a shared dep (LEAVE AM-018) / n/a | low | high | none | n/a | recorded |
| AM-051 | protected-surface | Explorer | **LEAVE** | shell inventories are read-only (AM-030) / n/a | low | high | none | n/a | recorded |
| AM-052 | protected-surface | Settings search | **LEAVE** | SettingsPageVisibility only opt-in workplace hide (existing) / n/a | low | high | none | n/a | recorded |
| AM-053 | protected-surface | Windows activation | **LEAVE** | activation stack untouched / n/a | low | high | none | n/a | recorded |
| AM-054 | protected-surface | BitLocker / Defender / printing / audio / VPN / WiFi | **LEAVE** | never-disable services guard + print provider LEAVE (AM-021/032) / n/a | low | high | none | n/a | recorded |
| AM-055 | registry-policy | Windows Spotlight family, tailored experiences, third-party suggestions and organizational messages (8 user-scope policies) | **SET** | catalogue rows W1-0170..W1-0177 written by the new default-user (NTUSER.DAT) user-scope write path: mount under run-unique alias, typed readback, unload | low | high (ADMX-exact + C-0032) | Spotlight/tips/promo surfaces absent for profiles created after servicing; existing profiles unchanged | delete the eight values from the default-user template | implemented |
| AM-056 | registry-policy | OOBE privacy-choice screen suppression (DisablePrivacyExperience) | **SET** | catalogue row W1-0168 written to the mounted offline SOFTWARE hive with typed readback | low | high (ADMX-exact + C-0033) | First sign-in skips the choose-privacy-settings screen; users can still change privacy settings in Settings | delete the value (restore default behaviour) | implemented |
| AM-057 | registry-policy | Share-sheet promotional apps (DisableShareAppPromotions) | **SET** | catalogue row W1-0169 written to the mounted offline SOFTWARE hive with typed readback | low | high (ADMX-exact + C-0032) | No promotional app suggestions in the Share sheet; sharing unaffected | delete the value (restore default behaviour) | implemented |
| AM-058 | registry-policy | ConfigureWindowsSpotlight lock-screen policy (value-space conflict) | **LEAVE** | no row written: the vendored ADMX disabledValue is 2 while the Microsoft Experience CSP documents 0=disabled/2=always-enabled for the same valueName, so either mapping risks forcing spotlight ON; the granular off rows (W1-0170..0176) cover the class | medium (if mapped wrongly) | high (conflict documented) | none (no write) | n/a (observation) | recorded |
| AM-059 | ai-copilot-recall | TurnOffWindowsCopilot legacy policy + SetCopilotHardwareKey remap | **LEAVE** | no row written: Microsoft documents TurnOffWindowsCopilot as subject to near-term deprecation with AppLocker as the supported control (claim C-0034); spec section 7 forbids deprecated catalogue rows; the hardware-key policy remaps rather than disables | low | high (C-0034) | none (no write); Copilot surfaces covered by W1-0167 pin screen + DisableWindowsConsumerFeatures + Spotlight rows | n/a (observation) | recorded |
| AM-060 | registry-policy | Chat/Teams taskbar icon policy (ConfigureChatIcon) | **LEAVE** | no row written: policy is deprecated per Microsoft Experience CSP and element-mapped (State enum -> valueName ChatIcon, no policy-level enabledValue), outside the exact-mapping contract; Chat/Teams app removal stays operator-curated (AM-017) | low | high (CSP deprecation note + ADMX element) | none (no write) | n/a (observation) | recorded |
| AM-061 | registry-policy | AllowOnlineTips (Control Panel online tips) | **LEAVE** | no row written: ADMX key is outside the reviewed Policies\Microsoft allow-list (spec section 10 bans non-Policies writes without primary evidence) and the value is element-mapped (boolean element, no policy-level enabledValue) | low | medium (path/element contract) | none (no write) | n/a (observation) | recorded |
| AM-062 | appx-store | Windows Store removal/disabling family (RemoveWindowsStore, DisableStoreApps, RequirePrivateStoreOnly) | **LEAVE** | no row written: Store + winget are spec section 4 protected surfaces; AutoDownload auto-update restriction stays opt-in (W1-0152); inbox-app removal policy stays operator SET-manual (C-0029) | medium if written (breaks Store) | high (protected surface) | none (no write) | n/a (observation) | recorded |
| AM-063 | update-telemetry | DataCollection policy leftovers (AllowTelemetry element-enum, ConfigureTelemetryOptInSettingsUx/ChangeNotification, LimitEnhancedDiagnosticDataWindowsAnalytics, DisableDiagnosticDataViewer, TelemetryProxy) | **LEAVE** | no new rows: telemetry level is already the operator parameter row; the remaining policies are element-mapped (enum/text), UX-only, proxy-value-without-defensible-data, or transparency trades outside the exact-mapping contract | low | medium | none (no write) | n/a (observation) | recorded |
| AM-064 | appx-store | AppX runtime/appx-manager security and update policies (BlockFileElevation, BlockProtocolElevation, BlockNonAdminUserInstall, DisableBackgroundAutoUpdates, DisableMeteredNetworkBackgroundAutoUpdates, deployment/volume restrictions) | **LEAVE** | no rows written: elevation/install restrictions are appx security hardening outside the six anti-MDM candidate classes; background Store updates are covered by the opt-in AutoDownload restriction (W1-0152) | low | high (scope decision) | none (no write) | n/a (observation) | recorded |
| AM-065 | network-discovery | WiFi Sense policy (WiFiSense) | **LEAVE** | no row written: no effect to claim on the target build; absence of a write is recorded per spec (absence is not a finding) | low | medium (inert-policy judgement) | none (no write) | n/a (observation) | recorded |
| AM-066 | registry-policy | Start/Taskbar user-UI preference family (Start search links, NoSystraySystemPromotion, Store pinning, HideRecommendedPersonalizedSites) | **LEAVE** | no rows: UI-preference class outside the six anti-MDM candidate classes; HideRecommendedPersonalizedSites additionally has no enabledValue/disabledValue/elements (AM-041 exact-mapping rule); promo surfaces covered class-wise by W1-0170..0177 and DisableWindowsConsumerFeatures | low | high (scope decision) | none (no write) | n/a (observation) | recorded |
| AM-067 | appx-store | Windows Package Manager / DesktopAppInstaller policies (EnableMicrosoftStoreSource, EnableWindowsPackageManagerCommandLineInterfaces, EnableWindowsPackageManagerConfiguration, EnableBypassCertificatePinningForMicrosoftStore) | **LEAVE** | no rows written: winget + Store are spec section 4 protected surfaces; certificate-pinning bypass would weaken transport verification | medium if written (weakens pinning / changes winget) | high (protected surface) | none (no write) | n/a (observation) | recorded |
| AM-068 | registry-policy | OOBE servicing/update policy (AllowOOBEUpdates) and MSDT guidance policies (TroubleshootingAllowRecommendations, MsdtSupportProvider) | **LEAVE** | no rows: AllowOOBEUpdates governs OOBE update behaviour (servicing class, not a consumer/enrollment trigger); MSDT policies only control guidance/recommendation surfacing of a deprecated troubleshooting tool - neither is in the six anti-MDM candidate classes | low | high (scope decision) | none (no write) | n/a (observation) | recorded |

## Recursive closure (dependents of dependents)

- Enrollment task disable (AM-003) depends on task XML inventory; the script enumerates the `EnterpriseMgmt` tree recursively and refuses Blocked files before commit (hop recorded in `tests/test_anti_mdm_gap_closure.py`).
- Appx removal (AM-015) depends on provisioned inventory (AM-014); shared frameworks (AM-018) are the dependents that must survive any curated removal list (hop: removal-list review must exclude AM-018 entries).
- OOBE answers (AM-010) depend on unattend parse safety; merge refusal on foreign component children is the recorded hop that prevents clobbering specialize entries.
- Policy layer (AM-002/025) depends on the catalogue exact-mapping contract; User-class policies are excluded hops (no default-user write machinery) recorded in the catalogue notes.
- Export (AM-043) depends on commit success; the `if (-not $script:Committed)` gate is the recorded hop.

## Deliberately retained artifacts (spec section 2 requirement)

- **AM-009 MDMWinsOverGP / UseAADCredentialType / MDMApplicationId values** - Deliberately retained: no primary-source mapping for a supported value.
- **AM-012 bypassnro local-account path (25H2+)** - Documented as operator fallback for images without bypassnro.
- **AM-013 HideLocalAccountScreen** - Negative control in tests/test_anti_mdm_gap_closure.py.
- **AM-016 RemoveMicrosoftCopilotApp policy** - No evidence for an exact row write; curated removal documented as operator action.
- **AM-017 Consumer Chat/Teams and Spotlight-delivered apps** - App-level removal stays operator-curated DISM; the user-class Spotlight *policy* gap closed in the 22nd increment via the new default-user write path (AM-055, rows W1-0170..W1-0177).
- **AM-018 Shared framework dependencies (VCLibs, UI.Xaml, .NET Native, WindowsAppRuntime, WebView2, Store, App Installer, LicenseManager)** - Deliberately retained; recorded per spec.
- **AM-020 Curated capability/FOD removals** - Script asserts absence of /Remove-Capability invocation (test contract).
- **AM-022 Discovery responder services (SSDP, UPnP host)** - No default disable: avoids unreviewed service-surface change.
- **AM-028 SSDP/UPnP discovery protocol exposure** - Class covered by disposition record per spec section 2.
- **AM-029 URI scheme handlers (ms-*, etc.)** - Absence of mention recorded as deliberate LEAVE.
- **AM-035 AutoPlay/AutoRun handlers** - Class covered by disposition record.
- **AM-040 Recall export policy (AllowRecallExport)** - Deliberately retained (spec section 2).
- **AM-041 Recall/on-device registry logging, DLP, TPM-1.2 compat, MsixAllowedZones** - Element-mapped rows are outside the exact-mapping contract (0 precedent).
- **AM-046 OOBE local account creation** - Protected-surface record: absence of a write here is the guarantee.
- **AM-047 Sysprep generalize** - Protected-surface record: absence of a write here is the guarantee.
- **AM-048 Windows Update / servicing** - Protected-surface record: absence of a write here is the guarantee.
- **AM-049 Store + winget** - Protected-surface record: absence of a write here is the guarantee.
- **AM-050 WebView2 hosts** - Protected-surface record: absence of a write here is the guarantee.
- **AM-051 Explorer** - Protected-surface record: absence of a write here is the guarantee.
- **AM-052 Settings search** - Protected-surface record: absence of a write here is the guarantee.
- **AM-053 Windows activation** - Protected-surface record: absence of a write here is the guarantee.
- **AM-054 BitLocker / Defender / printing / audio / VPN / WiFi** - Protected-surface record: absence of a write here is the guarantee.
- **AM-055 Default-user Spotlight/consumer policy group (W1-0170..W1-0177)** - 22nd increment: first default-user (NTUSER.DAT) catalogue write path; existing profiles unchanged.
- **AM-056 DisablePrivacyExperience (W1-0168)** - 22nd increment: OOBE privacy-screen suppression, complements -SetOobeUnattendAnswers.
- **AM-057 DisableShareAppPromotions (W1-0169)** - 22nd increment: Share-sheet promotional apps off on 24H2+.
- **AM-058 ConfigureWindowsSpotlight** - Value-space conflict (ADMX disabledValue=2 vs CSP 0=disabled) recorded; granular rows cover the class.
- **AM-059 TurnOffWindowsCopilot** - Deprecated per Microsoft (C-0034); AppLocker is the supported control and stays operator-scope.
- **AM-060 ConfigureChatIcon** - Deprecated + element-mapped; Chat/Teams app removal remains AM-017 operator-curated.
- **AM-064 AppX security/update policy family** - Outside the six anti-MDM candidate classes; Store background updates covered by opt-in W1-0152.
