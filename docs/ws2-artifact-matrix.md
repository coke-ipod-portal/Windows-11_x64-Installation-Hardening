# WS2 artifact-category matrix (live enrollment remediation)

Discovery is **read-only** during Inventory. Each artifact is recorded with: locator, type,
observed data (redacted where sensitive), linkage to a selected enrollment, attribution, and
proposed action. Only artifacts with recorded linkage evidence to a selected enrollment are
eligible for removal in Apply. `unknown` attribution means **retained and reported**.

Source labels: SOURCED = primary Microsoft source; UNVERIFIED (community-consistent) = community
write-up, not a primary Microsoft contract.

| # | Category | Locator (live) | Type | Linkage evidence | Proposed action | Source / CLAIMS id | Limits |
|---|----------|----------------|------|------------------|-----------------|--------------------|-------|
| 1 | Entra join / registration state | `dsregcmd /status` (Device State, Tenant Details, User State) | Diagnostic | TenantId/TenantName/DeviceId in output | Inventory only; no local delete (tenant object not local) | SOURCED / WS2-DSREGCMD-001 | Read-only; does not deregister. |
| 2 | MDM enrollment | `HKLM\SOFTWARE\Microsoft\Enrollments\{GUID}` (+ `...\Status\{GUID}`) | Registry key | GUID matches selected enrollment | remove-key-with-backup | UNVERIFIED (community-consistent) / WS2-MDM-REG-002 | Only delete the selected GUID key; never parent keys. |
| 3 | OMADM account | `HKLM\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts\{GUID}` | Registry key | GUID matches | remove-key-with-backup | UNVERIFIED (community-consistent) / WS2-MDM-REG-002 | Subkeys Logger/Sessions likewise. |
| 4 | Enrollment scheduled tasks | `\Microsoft\Windows\EnterpriseMgmt\{GUID}\*` | Scheduled task | Task path GUID matches | unregister-task-with-backup | SOURCED / WS2-MDM-ENT-002 | Export XML before unregister. |
| 5 | MDM device certificate | `Cert:\LocalMachine\My` issuer `Microsoft Intune MDM Device CA` / `SC_Online_Issuing` | Certificate (public metadata only) | Issuer + correlation to enrollment | remove-cert-with-backup-if-linked | UNVERIFIED (community-consistent) / WS2-MDM-CERT-003 | Flag a malicious **trusted root** prominently; never export private keys. |
| 6 | Rogue trusted root / CA | `Cert:\LocalMachine\Root`, `...\CA` | Certificate | Independent investigation | retain-flag / operator decision | INFERRED | TLS-interception risk; do not auto-remove. |
| 7 | Management agent (IME) | Service `IntuneManagementExtension`; `HKLM\SOFTWARE\Microsoft\IntuneManagementExtension` | Service + reg | Correlation to enrollment | stop-and-disable-with-backup | UNVERIFIED (community-consistent) / WS2-IME-005 | Verify per build; prefer console unenroll. |
| 8 | Pushed policies | `HKLM\SOFTWARE\Microsoft\PolicyManager\Providers\{GUID}`, `...\AdmxInstalled\{GUID}` | Registry key | GUID matches | remove-key-with-backup-if-linked | UNVERIFIED (community-consistent) / WS2-MDM-REG-002 | Tattooing: settings may persist after unenroll. |
| 9 | Per-user WAM / Workplace Join | `HKCU\...\WorkplaceJoin`, `HKCU\Software\Microsoft\IdentityCRL`, `...\AAD` | Registry key | User context required | retain-unless-explicitly-linked | UNVERIFIED (community-consistent) / WS2-PERUSER-007 | Metadata only; never read/export token contents. |
| 10 | Provisioning packages | `C:\Windows\Provisioning\Packages\*.ppkg` | File | Operator decision | retain-unless-linked | INFERRED | Re-enrollment trigger if left. |
| 11 | Event logs (evidence) | `DeviceManagement-Enterprise-Diagnostics-Provider/Admin`, `AAD/Operational`, `TaskScheduler/Operational` | Event log | n/a | preserve-as-evidence (export + hash) | SOURCED / WS2-EVT-006 | Channel names vary by build. |

## IR boundaries (mandatory)

- This is **not** a complete APT response. Forensic preservation (memory/disk) must precede
  cleanup. Suspected nation-state compromise -> professional IR + reimage from trusted media.
- Never contact, authenticate to, probe, or modify tenant/attacker infrastructure.
- Local OS may be untrustworthy; inventory can be incomplete or deceived.
- `MS-Organization-Access` (Entra device identity cert) must never be deleted.
- Unrelated accounts, certificates, management components, and configuration are never touched.
