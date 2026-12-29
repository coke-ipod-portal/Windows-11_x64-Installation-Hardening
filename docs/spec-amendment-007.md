# Spec amendment 007: endpoint residue scope extension (operator-approved, 2026-12-22)

Status: operator-directed. Amends the removal scope of `WIM-Servicer-2.0.0.ps1` as recorded in
`docs/residual-risk.md` (Autopilot and Intune residue sections) and
`docs/antimdm-artifact-dossier.json` / `.csv`. Where those documents say an item is "never deleted",
or "untouched by design", or "preserved by design", this amendment supersedes that statement for the
items below. Amendments 001 to 006 otherwise stand. The firmware deletion boundary (amendment 004,
A-001) is unchanged: firmware variables are deleted only inside `-StageFirstBootPayload`.

## 1. Approvals (verbatim decisions, operator, 2026-12-22)

| Item | Decision | Implementation |
| --- | --- | --- |
| 1. `HKLM\SOFTWARE\Microsoft\Provisioning\AutopilotPolicyCache`, `AutopilotPolicy`, `AutopilotSettings` | APPROVED FOR DELETION | Whole subtrees, removed under `-RemoveAutopilotProfileResidue`. Snapshot (value level, JSON) before delete, `Remove-OfflineRegistrySubtree`, readback. Claim C-0073. |
| 2. `Windows\IMECache` | APPROVED FOR REMOVAL | Added to the `-RemoveIntuneManagementExtension` directory set (recursive, tree-blocker guarded, snapshot and readback). Claim C-0074. |
| 3. `MS-Organization-Access` and `MS-Organization-P2P-Access` certificates | APPROVED FOR REMOVAL | Issuer-family match under `-RemoveMdmEnrollmentCertificates`, in machine My, CA, policy roots and the machine `AAD Token Issuer` store. Claim C-0072. CurrentUser My is NOT covered (see section 3). |
| 4. `DeviceLinkBlob`, `DeviceLinkUtc` firmware deletion | APPROVED DELETION EXTENSION | Already present. Both names have been in the A-001 allow-list (round 6) and are selectable by name in `-FirmwareDeleteScope`. No code change this round. The earlier audit row calling them "inventory-only" referred to the C32 class disposition and was wrong about the deletion path. |
| 5. `CN=Microsoft Device Management Device CA` issuer and `LocalMachine\CA` intermediates | APPROVED FOR CA REMOVAL | Issuer-family match for the Device Management CA; CA-store intermediates removed when their SUBJECT carries one of the three MDM CA names (an intermediate's own name is in its subject, not its issuer). Claim C-0072. |

Confirmation: decisions 3 and 5 were re-confirmed by the operator on 2026-12-22 (answer: CONFIRMED). The implemented wording and scope in the table above are final for this release.

## 2. Guards that still apply
- Every deletion is presence-guarded, reparse-point guarded, and snapshotted before any write.
- Any unreadable, capped or unparsable entry blocks the run; nothing is deleted from a partial enumeration.
- Each block re-enumerates after delete; any survivor refuses the commit.
- Unparsable certificate blobs are preserved, never deleted.
- Default off: every item above is behind an existing opt-in switch. None is enabled by default.

## 3. Not covered by this amendment (gaps, recorded)
- Per-user certificate stores (`Cert:\CurrentUser\My`, MS-Organization-Access) in loaded user hives are not touched.
- TPM/KSP keys (`certutil -delkey`) and NGC/Hello containers are runtime-only; not possible from an offline image.
- Event-log clearing is declined. The event-channel class (C30) stays inventory-only.
- The `IntuneManagementExtension` service and `Microsoft Intune Management Extension` MSI uninstall are not changed (the service disable remains under `-DisableRemoteManagementServices`).

## 4. Verification status
- All new PowerShell paths are UNEXECUTED here (no PowerShell 5.1, no DISM mount, no offline hive). CI's parse job checks syntax only.
- Runtime effect of each item is an R7 physical-test gate (see the `runtime_validation` field of each manifest record).
- Claims C-0072 to C-0074 cite operator-supplied sources that were NOT fetched in this session; their excerpts are not recorded.

- IME pre-delete manifest walk is capped at 256 directories. At the cap the manifest is partial and the run does not block (deletion still covers the whole tree). Recorded as a gap for R7 review.
