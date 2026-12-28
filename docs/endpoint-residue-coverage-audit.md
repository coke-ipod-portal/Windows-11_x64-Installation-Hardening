# Endpoint residue coverage audit (2026-12-22)

Scope: the operator's master list of local MDM, Entra, Autopilot v1/v2, UEFI, IME and event-log artifacts,
checked against `WIM-Servicer-2.0.0.ps1`. Method: grep for each artifact, then read the removal function
that acts on it. The `locators` arrays in `catalog/classes.json` are documentation only; the script
hard-codes its targets, so the catalogue was not treated as evidence of coverage.

Status key: COVERED (opt-in removal exists, snapshot and readback), PARTIAL, GAP-ADDED (added this round),
DECISION (a documented repo decision keeps it out; needs operator direction), DECLINED (not implemented,
reason given), RUNTIME (cannot be done from an offline image), UNEXECUTED (code exists; no runtime proof here).

| # | Artifact (master list) | Status | Where / switch |
|---|---|---|---|
| 1 | EnterpriseMgmt tasks (Tree and task files) | COVERED (UNEXECUTED runtime) | `-RemoveEnrollmentTaskCache`, `-DisableEnrollmentTasks` (C06). Raw task files not deleted, per the list. |
| 1 | Workplace Join\Automatic-Device-Join | COVERED | `Disable-OfflineDeviceJoinTask` |
| 2 | HKLM Enrollments\{GUID}, Enrollments\Status, EnterpriseResourceManager\Tracked, OMADM Accounts/Sessions/Logger, PolicyManager Providers/AdmxInstalled | COVERED | `-RemoveEnrollmentResidue` (C02); `-RemovePolicyTattoo` (C03). Logger\CurrentEnrollmentId removed only when its GUID key exists. |
| 3 | CloudDomainJoin JoinInfo/TenantInfo, HKLM/HKCU WorkplaceJoin | COVERED (per-user partly) | `-RemoveDeviceJoinIdentity` (C01). Per-user hives: see limitations in C01. |
| 3 | IdentityCRL, TokenBroker/OneAuth/IdentityCache caches | COVERED | `-RemoveTokenCache` (C28), `-RemoveWorkAccountResidue` path (C35). Machine TokenBroker\Accounts files are not targets. |
| 3 | Cert MS-Organization-Access / P2P (LocalMachine My, AAD Token Issuer, CurrentUser My) | DECISION | The device-identity certificate is preserved by design (issuer-family guard in `-RemoveMdmEnrollmentCertificates`). Needs operator direction. |
| 3 | TPM/KSP keys via certutil -delkey; NGC / Hello container | RUNTIME | Not offline. Operator runtime step only. |
| 4 | Certs CN=Microsoft Intune MDM Device CA, CN=SC_Online_Issuing | COVERED | `-RemoveMdmEnrollmentCertificates` (C23) |
| 4 | Certs issued by Microsoft Device Management Device CA | GAP | Not in the issuer-family guard. Not added this round; needs a claim row and a pin update. |
| 4 | LocalMachine\CA intermediate matching a removed cert | GAP | Not implemented this round. |
| 5 | Autopilot v1 ServiceState\wmansvc\AutopilotDDSZTDFile.json (and legacy Autopilot folder) | GAP-ADDED | `-RemoveAutopilotProfileResidue` (C04), claim C-0071 |
| 5 | ServiceState\wmansvc\CachedHash.txt, CachedTpmEkPub.txt | GAP-ADDED | Same switch, claim C-0071 |
| 5 | Provisioning\Autopilot offline JSON (AutopilotConfigurationFile.json) | COVERED | Same switch, claim C-0060 (exact name only) |
| 5 | HKLM Provisioning\AutopilotPolicyCache, Provisioning\AutopilotPolicy | DECISION | `docs/residual-risk.md` and `docs/antimdm-artifact-dossier.json` state these community surfaces are "never deleted". Needs operator direction. |
| 5 | HKLM Provisioning\Diagnostics\AutoPilot values | COVERED | Same switch as C04 (key and IsAutopilotDisabled kept) |
| 5 | HKLM Windows\Autopilot\EnrollmentStatusTracking | COVERED | C04 |
| 6 | ServiceState\wmansvc\AutopilotTagPoliciesFile.json | GAP-ADDED | Same switch, claim C-0071 |
| 6 | HKLM Provisioning\AutopilotSettings (DevicePrepHint, DeviceLinkID values, TSM) | DECISION | Same documented decision as AutopilotSettings above. |
| 6 | UEFI {B3DE75DA...} DeviceLinkId, DeviceLinkJwtCompressed, DeviceLinkJwtLastWrite, DeviceLinkCreationTimeUtc | COVERED in the A-001 scope | Deletion runs only in `-StageFirstBootPayload` with `-AuthorizeFirmwareDelete` and the approved scope. The default NVRAM mode is Off. |
| 6 | UEFI DeviceLinkBlob, DeviceLinkUtc | DECISION | Classified as UNVERIFIED (community-consistent). Currently inventory-only (C32). Needs operator direction before any deletion. |
| 7 | HKLM SOFTWARE\Microsoft\IntuneManagementExtension subtree | COVERED | `-RemoveIntuneManagementExtension` (C24) |
| 7 | ProgramData\Microsoft\IntuneManagementExtension, Program Files (x86) IME agent dirs | COVERED | C24 |
| 7 | Program Files (x86) IME Content\Incoming | COVERED | Inside the Program Files (x86) IME agent directory, which `-RemoveIntuneManagementExtension` removes recursively (queue walk with `Get-ImageTreeDeleteBlocker`). Corrected from GAP in the 2026-12-22 re-check. |
| 7 | Windows\IMECache (incl. HealthScripts) | DECISION | `-RemoveIntuneManagementExtension` leaves IMECache untouched by design. Needs operator direction. |
| 7 | IME agent uninstall (binary) | COVERED (as directories and service) | C24 (uninstall through MSI is not done offline) |
| 8 | Event logs: wevtutil cl on DeviceManagement-Enterprise-Diagnostics, User Device Registration, AAD/Operational, Bootstrapper | DECLINED | C30 is inventory-only by design: channel configuration is never changed offline. Clearing logs to remove evidence of management history is not implemented. The operator can still inspect them. |

## Changes made this round
- Added exact-name Autopilot cache deletion under `Windows\ServiceState` (4 wmansvc names, 1 legacy name) to the C04 opt-in block. Each file is reparse-guarded, hashed before delete, snapshotted, deleted and read back; a target that cannot be hashed blocks the scan.
- Claim C-0071 (SOURCED-THIRD-PARTY) added to `state/CLAIMS.csv`. The page was not fetched in this session; the excerpt is not recorded.
- Pins: `tests/test_round19_servicestate_cache.py`.

## Open decisions for the operator
1. AutopilotSettings / AutopilotPolicyCache / AutopilotPolicy registry keys (documented "never deleted").
2. Windows\IMECache and IME Content\Incoming (IMECache documented as untouched).
3. Device-identity certificates MS-Organization-Access / P2P (documented as preserved).
4. DeviceLinkBlob / DeviceLinkUtc firmware deletion (currently inventory-only).
5. Microsoft Device Management Device CA issuer and LocalMachine\CA intermediates (not yet added).

## Not verified here
Every deletion above is UNEXECUTED: no PowerShell, no DISM mount, no registry hive, no firmware. The PS 5.1 parse job in CI checks syntax only. Runtime effects are R7 physical-test gates.
