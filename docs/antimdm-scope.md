# Anti-MDM policy scope and evidence

**Reviewed:** 2026-12-14<br>
**Target context:** offline Windows 11 IoT Enterprise LTSC 2024 image servicing; the script does not validate exact image build, edition, or policy applicability.

## Microsoft-documented Group Policy paths

Microsoft's official Windows 11 24H2 Group Policy Settings Reference workbook lists the machine policy **Enable automatic MDM enrollment using default Azure AD credentials** under **Computer Configuration > Administrative Templates > Windows Components > MDM**. Its registry-information column lists:

- `HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM!AutoEnrollMDM`
- `HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM!UseAADCredentialType`
- `HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM!MDMApplicationId`

The workbook says enabling the policy creates a task to initiate enrollment, disabling the policy means MDM will be unenrolled, and leaving it unconfigured does not initiate automatic enrollment. This documents the GPO policy and its policy metadata. It does **not** document a direct non-`Policies` registry path.

Microsoft separately documents **Disable MDM Enrollment** at the same MDM GPO location, using `DisableRegistration`; the article says this policy disables enrollment for domain-joined PCs and does not unenroll existing MDM enrollments. This is a distinct setting from `AutoEnrollMDM`.

## Workplace Join and live-policy boundary

The Microsoft Entra FAQ documents `BlockAADWorkplaceJoin=1` under `HKLM\SOFTWARE\Policies\Microsoft\Windows\WorkplaceJoin` to prevent additional corporate work accounts on corporate joined devices. The catalogue W1-0146 is `SOURCED` (`C-0017`/`WS2-WPJ-005`) and is default-on; it is not a universal enrollment block. W1-0157 (`autoWorkplaceJoin=0`) is a separate `UNVERIFIED` opt-in: the supplied template establishes an exact legacy mapping but not current behavior or target applicability. The mounted-image `OfflineRemediation` path (and the guarded live reduction helper) writes the three sourced local Policies values with explicit authorization, snapshots and readback; it does not leave a tenant or delete `MS-Organization-Access`.

## Built-in task and Settings-page provisions (added 2026-12-15)

Two further local provisions ship beside those policy rows.

**Automatic-Device-Join task disable (default-on, `-SkipAntiMDM` skips it).** Microsoft Learn documents that the scheduled task under `Task Scheduler Library > Microsoft > Windows > Workplace Join > Automatic-Device-Join` is what reinitiates device registration after a leave (`C-0019`), and the schtasks documentation states that a disabled task cannot run (`C-0020`, corroborated by `SCHED_S_TASK_DISABLED`). The servicer flips exactly the first `Settings/Enabled` element to `false` in the mounted task XML, after copying the original bytes to `Automatic-Device-Join.xml.bak-<hash12>` beside the evidence manifest or log. Readback proves `Enabled=false` bytes plus a reparse; runtime non-execution on the target build is an R7 observation. A missing file is `NotApplicable`, an XML without a `Settings/Enabled` element is `Blocked` rather than a guess, and no evidence directory means `Blocked` with the reason recorded. Community reports of disabled tasks still running exist; the traced Microsoft Q&A case was a re-enablement, so the doubt is noted here rather than buried.

**Settings page hide (opt-in, `-EnableWorkplacePageHide`).** Community answers on Microsoft Q&A list `hide:ms-settings:workplace` for the Access work or school page through the `Settings Page Visibility` policy string under `Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer` (`C-0023`, `SOURCED-THIRD-PARTY`). The token is not first-party documented, so the write happens only when no `SettingsPageVisibility` value exists at all; existing content is never merged or overwritten, and a conflict is recorded as `Conflict` without a write. This is UI-only: it hides the page, it does not disable any enrollment mechanism, and the underlying paths stay covered by the policy rows above.


## Numeric mapping and non-GPO path limits

The 24H2 reference workbook identifies registry value names and policy semantics, but its MDM rows do not state numeric enabled/disabled DWORD data. The operator has explicitly confirmed that all 236 supplied `.admx.txt` files are the official and verified Microsoft Administrative Templates for the Windows 11 September 2026 Update; this corpus provenance is recorded as `CONFIRMED` in claim `OPERATOR-ADMX-OFFICIAL-VERIFIED-055`. We inspected all 236 files. The `staging_MDM.admx.txt` definition declares the machine `AutoEnrollMDM` policy at `Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\MDM`, enabled decimal `1` and disabled decimal `0`; `DisableRegistration` at that key is also enabled `1`/disabled `0`. The source file retains a 2016 Microsoft copyright header. The templates establish these GPO mappings; they do not establish the separate direct non-`Policies` path or target-image applicability. See `LOCAL-MDM-SEP2026-ADMX-SCAN-026` and `LOCAL-MDM-ADMX-COVERAGE-051`.

The exact direct path `Software\\Microsoft\\Windows\\CurrentVersion\\MDM` does not appear in any of the 236 supplied, operator-confirmed official ADMX files. This is a bounded template-corpus finding, not proof that the direct path is unsupported or absent from other Windows components or sources. Do not add it to the servicing catalogue without authoritative exact path/value semantics and target applicability evidence.

The project requirement also names `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MDM\AutoEnrollMDM = DWORD 0` as a separate direct path. That path is **operator-confirmed scope only**; the Microsoft references opened so far do not establish its supported status, behavior, or applicability. Do not add this path to the servicing catalogue based only on search snippets or third-party mirrors.

The official 24H2 ADMX MSI was listed by Microsoft Download Center but could not be opened through the page-fetch tool (HTTP 500). The official workbook itself was fetched and inspected. See `state/CLAIMS.csv` for URLs and claim limits.

## Enrollment diagnostics and stale enrollment metadata

Microsoft's MDM enrollment troubleshooting guide says Group Policy auto-enrollment creates a scheduled task under `Microsoft > Windows > EnterpriseMgmt` and identifies stale entries under `HKLM\Software\Microsoft\Enrollments` as a possible reason the task does not start. It notes that enrollment entries are normally removed on unenrollment but may remain, and describes manual key removal as a troubleshooting action. This is endpoint troubleshooting guidance, not evidence for the separate `AutoEnrollMDM` direct path or a supported offline-WIM control. The servicing inventory must remain read-only; do not turn the troubleshooting procedure into automatic cleanup.

## Windows Autopilot and device preparation boundary

Microsoft documents classic Windows Autopilot as requiring service-side registration: a device hardware identity is uploaded and associated with the tenant, and registration creates a Microsoft Entra object used to identify the device before sign-in. Microsoft distinguishes Windows Autopilot device preparation: it does not require Windows Autopilot device registration, supports Microsoft Entra join (not hybrid join), and depends on tenant-side policy/configuration and internet-based services. Device preparation also permits tenant association before enrollment. These are distinct provisioning paths; absence of classic Autopilot registration alone does not establish that device preparation or other enrollment methods are unavailable.

An offline WIM registry edit cannot be treated as deregistration, deletion of a tenant/device object, removal of a tenant association, or a universal enrollment block. The opened Microsoft sources do not identify an offline registry control that disables either service-side Autopilot registration or device preparation. Do not add such a write or claim those effects without a supported, authoritative contract. See `state/CLAIMS.csv` claims `MS-AUTOPILOT-REG-018` and `MS-AUTOPILOT-PREP-019` for source scope and limits.

Terminology note: the operator directive's "Autopilot v2" is treated as Windows Autopilot
device preparation and its device-association feature (INFERRED mapping; community and IME
research call this mode APv2). Device association stores tenant affinity in the Device Link
UEFI namespace `{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}` — exactly `DeviceLinkId`,
`DeviceLinkJwtCompressed`, `DeviceLinkJwtLastWrite`, `DeviceLinkCreationTimeUtc` — and
Microsoft documents that the affinity persists across a Windows reset, OS reinstallation,
and removal of enrollment; an associated device then runs device preparation in preference
to classic Autopilot registration; clearing the four variables removes only the local
association (no TPM reset, no unenrollment, no Entra/Intune record deletion), and a device
that remains MDM-enrolled can be re-associated on the provider's next check-in (claim
`APDP-ASSOC-PERSIST-009`). The payload classifies all four as `enrollment-candidate`,
dumps their raw contents before any delete, and removes them at `EnrollmentOnly` with
readback proof; Intune device-record deletion stays Tier C. Locally, device preparation
records state under `SOFTWARE\Microsoft\Windows\Autopilot\EnrollmentStatusTracking`
(claim `APDP-LOCAL-ARTIFACTS-010`) and under `SOFTWARE\Microsoft\Provisioning\AutopilotSettings`
including the third-party-observed APv2 marker value `AutopilotDevicePrepHint` (claim
`APDP-LOCAL-THIRD-PARTY-011`); `Get-OfflineAutopilotInventory` reads all of these
presence/count only and never emits subkey names or value data.

## Operational boundary

Offline registry writes do not establish that every MDM enrollment route is blocked, that an already enrolled device is unenrolled, or that tenant-side Autopilot or enrollment configuration is changed. The `AutoEnrollMDM` setting is scoped to the documented Group Policy auto-enrollment mechanism. Do not describe it as universal enrollment prevention.

## WPBT evidence boundary (R3 exception)

`DisableWpbtExecution` (under `SYSTEM\ControlSet00N\Control\Session Manager`) is written inline as an opt-in UNVERIFIED value (claim `C-0012`); it is intentionally NOT a catalogue row. The servicing catalogue is a SOFTWARE-hive-only data set (`EXPECTED_HIVE = "SOFTWARE"` in `tests/ws1_catalogue_schema.py`), so a SYSTEM-hive WPBT entry cannot satisfy the rule that every registry setting in code has a matrix row. This is the documented **R3 exception**: the WPBT control is handled separately in code (behind `-EnableUnverifiedWpbtValue`), readback proves only the DWORD's presence, and no firmware/ESP/SPI persistence or previously run payload is remediated. Do not add a WPBT row to the catalogue; document it here instead.

## Sources

- Microsoft, [Windows Autopilot registration overview](https://learn.microsoft.com/en-us/autopilot/registration-overview), opened 2026-12-10.
- Microsoft, [Compare Windows Autopilot device preparation and Windows Autopilot](https://learn.microsoft.com/en-us/autopilot/device-preparation/compare) and [device preparation requirements](https://learn.microsoft.com/en-us/autopilot/device-preparation/requirements?tabs=software), opened 2026-12-10.
- Microsoft, [Group Policy Settings Reference Spreadsheet for Windows 11 2024 Update (24H2)](https://www.microsoft.com/en-us/download/details.aspx?id=106255), official XLSX linked at the Microsoft Download Center page and opened this review.
- Microsoft, [Mobile device enrollment](https://learn.microsoft.com/en-us/windows/client-management/mobile-device-enrollment), opened previously on 2026-12-10; documents the separate Disable MDM Enrollment GPO and `DisableRegistration` key.
- Microsoft, [Enroll a Windows device automatically using Group Policy](https://learn.microsoft.com/en-us/windows/client-management/enroll-a-windows-10-device-automatically-using-group-policy), opened previously on 2026-12-10; documents GPO name/location, scope, requirements, and scheduled enrollment task.

- Operator-confirmed official and verified Microsoft ADMX corpus: [Windows 11 Sep 2026 Update templates](https://github.com/coke-ipod-portal/Windows-11_x64-Installation-Hardening/tree/24d4e7ab154d80e6710c8ef3133c61462c559f34/Administrative%20Templates%20%28.admx%29%20for%20Windows%2011%20Sep%202026%20Update), 236 files, inspected 2026-12-10. Provenance is `CONFIRMED` by the operator (claim `OPERATOR-ADMX-OFFICIAL-VERIFIED-055`); template contents remain distinct from target-build applicability and the separate direct non-Policies registry path.
- Microsoft, [Diagnose MDM enrollment](https://learn.microsoft.com/en-us/windows/client-management/mdm-diagnose-enrollment), opened 2026-12-10; documents the EnterpriseMgmt auto-enrollment task and stale `HKLM\Software\Microsoft\Enrollments` troubleshooting context, not the direct `AutoEnrollMDM` path.
