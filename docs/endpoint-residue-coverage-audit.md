# Endpoint residue coverage audit (updated 2026-12-22, after spec amendment 007)

Scope: the operator's master list of local MDM, Entra, Autopilot v1/v2, UEFI, IME and event-log artifacts,
checked against `WIM-Servicer-2.0.0.ps1`. Method: grep for each artifact, then read the removal code that
acts on it. The `locators` arrays in `catalog/classes.json` are documentation only and were not treated as
evidence of coverage.

Status key: COVERED (opt-in removal, snapshot and readback in code), COVERED-NEW (added under amendment 007),
PARTIAL, GAP, DECLINED (not implemented, reason given), RUNTIME (not possible from an offline image).
All code paths are UNEXECUTED here: no PowerShell 5.1, no DISM mount, no offline hive, no firmware.

| # | Artifact (master list) | Status | Where / switch |
|---|---|---|---|
| 1 | EnterpriseMgmt tasks (Tree and task cache) | COVERED | `-RemoveEnrollmentTaskCache`, `-DisableEnrollmentTasks` (C06). Raw task files are not deleted, as the list asks. |
| 1 | Workplace Join\Automatic-Device-Join | COVERED | `Disable-OfflineDeviceJoinTask` |
| 2 | HKLM Enrollments\{GUID}, Enrollments\Status, EnterpriseResourceManager\Tracked, OMADM Accounts/Sessions/Logger, PolicyManager Providers/AdmxInstalled | COVERED | `-RemoveEnrollmentResidue` (C02); `-RemovePolicyTattoo` (C03). Logger\CurrentEnrollmentId is removed only when its GUID key exists. |
| 3 | CloudDomainJoin JoinInfo/TenantInfo, HKLM/HKCU WorkplaceJoin | COVERED (per-user partly) | `-RemoveDeviceJoinIdentity` (C01). Per-user hive coverage is limited; see C01 notes. |
| 3 | IdentityCRL, TokenBroker/OneAuth/IdentityCache caches | COVERED | `-RemoveTokenCache` (C28); `-RemoveWorkAccountResidue` path (C35). |
| 3 | Cert MS-Organization-Access / P2P (machine My, AAD Token Issuer) | COVERED-NEW | `-RemoveMdmEnrollmentCertificates` (claim C-0072, amendment 007 item 3). |
| 3 | Cert MS-Organization-Access in CurrentUser My | GAP | Per-user certificate stores in loaded hives are not touched. Recorded in amendment 007, section 3. |
| 3 | TPM/KSP keys via certutil -delkey; NGC / Hello container | RUNTIME | Not possible offline. Operator runtime step only. |
| 4 | Certs issued by CN=Microsoft Intune MDM Device CA, CN=SC_Online_Issuing | COVERED | `-RemoveMdmEnrollmentCertificates` (C23) |
| 4 | Certs issued by CN=Microsoft Device Management Device CA | COVERED-NEW | Same switch, issuer family (claim C-0072, amendment 007 item 5). |
| 4 | LocalMachine\CA intermediates carrying the MDM CA names | COVERED-NEW | Same switch, matched by subject in the CA root (claim C-0072). |
| 5 | Autopilot v1 ServiceState\wmansvc\AutopilotDDSZTDFile.json (and legacy Autopilot folder) | COVERED-NEW | `-RemoveAutopilotProfileResidue` (C04), claim C-0071 |
| 5 | ServiceState\wmansvc\CachedHash.txt, CachedTpmEkPub.txt | COVERED-NEW | Same switch, claim C-0071 |
| 5 | Provisioning\Autopilot offline JSON (AutopilotConfigurationFile.json) | COVERED | Same switch, claim C-0060 (exact name only) |
| 5 | HKLM Provisioning\AutopilotPolicyCache, Provisioning\AutopilotPolicy | COVERED-NEW | Whole-subtree removal under `-RemoveAutopilotProfileResidue` (claim C-0073, amendment 007 item 1). |
| 5 | HKLM Provisioning\Diagnostics\AutoPilot values | COVERED | Same switch (key and IsAutopilotDisabled kept) |
| 5 | HKLM Windows\Autopilot\EnrollmentStatusTracking | COVERED | C04 |
| 6 | ServiceState\wmansvc\AutopilotTagPoliciesFile.json | COVERED-NEW | Same switch, claim C-0071 |
| 6 | HKLM Provisioning\AutopilotSettings (DevicePrepHint, DeviceLinkID values, TSM) | COVERED-NEW | Whole-subtree removal (claim C-0073, amendment 007 item 1). |
| 6 | UEFI {B3DE75DA...} DeviceLinkId, DeviceLinkJwtCompressed, DeviceLinkJwtLastWrite, DeviceLinkCreationTimeUtc | COVERED (A-001 scope) | Deletion only in `-StageFirstBootPayload`, with `-AuthorizeFirmwareDelete` and `-FirmwareDeleteScope`. Default NVRAM mode is Off. |
| 6 | UEFI DeviceLinkBlob, DeviceLinkUtc | COVERED (A-001 scope, since round 6) | In the same allow-list; selectable by name in `-FirmwareDeleteScope`. Amendment 007 item 4 recorded; no new code. The earlier "inventory-only" audit wording referred to the C32 class and was wrong. |
| 7 | HKLM SOFTWARE\Microsoft\IntuneManagementExtension subtree | COVERED | `-RemoveIntuneManagementExtension` (C24) |
| 7 | ProgramData\Microsoft\IntuneManagementExtension; Program Files (x86) and Program Files IME agent dirs | COVERED | C24 |
| 7 | Program Files (x86) IME Content\Incoming | COVERED | Inside the IME agent directory, removed recursively (queue walk, `Get-ImageTreeDeleteBlocker`). |
| 7 | Windows\IMECache (incl. HealthScripts) | COVERED-NEW | Added to the IME directory set (claim C-0074, amendment 007 item 2). |
| 7 | IME agent uninstall (binary) | PARTIAL | Agent directories and service-related keys are removed; MSI uninstall is not done offline. |
| 8 | Event logs: wevtutil cl on DeviceManagement-Enterprise-Diagnostics, User Device Registration, AAD/Operational, Bootstrapper | DECLINED | C30 is inventory-only by design. Clearing management-history logs is not implemented. |

## Open items
- Per-user certificate stores (CurrentUser My) in loaded hives.
- IME MSI uninstall (offline).
- Runtime-only: TPM/KSP key deletion and NGC/Hello container removal.

## Not verified here
Every deletion above is UNEXECUTED. The PS 5.1 parse job in CI checks syntax only. Runtime effects are R7 physical-test gates.
