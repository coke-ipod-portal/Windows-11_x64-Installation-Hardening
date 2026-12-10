# Anti-MDM policy scope and evidence

**Reviewed:** 2026-12-10<br>
**Target context:** offline Windows 11 IoT Enterprise LTSC 2024 image servicing; the script does not validate exact image build, edition, or policy applicability.

## Microsoft-documented Group Policy paths

Microsoft's official Windows 11 24H2 Group Policy Settings Reference workbook lists the machine policy **Enable automatic MDM enrollment using default Azure AD credentials** under **Computer Configuration > Administrative Templates > Windows Components > MDM**. Its registry-information column lists:

- `HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM!AutoEnrollMDM`
- `HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM!UseAADCredentialType`
- `HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM!MDMApplicationId`

The workbook says enabling the policy creates a task to initiate enrollment, disabling the policy means MDM will be unenrolled, and leaving it unconfigured does not initiate automatic enrollment. This documents the GPO policy and its policy metadata. It does **not** document a direct non-`Policies` registry path.

Microsoft separately documents **Disable MDM Enrollment** at the same MDM GPO location, using `DisableRegistration`; the article says this policy disables enrollment for domain-joined PCs and does not unenroll existing MDM enrollments. This is a distinct setting from `AutoEnrollMDM`.

## Numeric mapping and non-GPO path limits

The 24H2 reference workbook identifies registry value names and policy semantics, but its MDM rows do not state numeric enabled/disabled DWORD data. The script currently declares `AutoEnrollMDM = DWORD 0` and `DisableRegistration = DWORD 1`; until the actual Microsoft-published `MDM.admx` or another authoritative source is inspected, the numeric mappings remain **INFERRED**, not proven by the workbook alone. The existing script comments make the same qualification.

The project requirement also names `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MDM\AutoEnrollMDM = DWORD 0` as a separate direct path. That path is **operator-confirmed scope only**; the Microsoft references opened so far do not establish its supported status, behavior, or applicability. Do not add this path to the servicing catalogue based only on search snippets or third-party mirrors.

The official 24H2 ADMX MSI was listed by Microsoft Download Center but could not be opened through the page-fetch tool (HTTP 500). The official workbook itself was fetched and inspected. See `state/CLAIMS.csv` for URLs and claim limits.

## Operational boundary

Offline registry writes do not establish that every MDM enrollment route is blocked, that an already enrolled device is unenrolled, or that tenant-side Autopilot or enrollment configuration is changed. The `AutoEnrollMDM` setting is scoped to the documented Group Policy auto-enrollment mechanism. Do not describe it as universal enrollment prevention.

## Sources

- Microsoft, [Group Policy Settings Reference Spreadsheet for Windows 11 2024 Update (24H2)](https://www.microsoft.com/en-us/download/details.aspx?id=106255), official XLSX linked at the Microsoft Download Center page and opened this review.
- Microsoft, [Mobile device enrollment](https://learn.microsoft.com/en-us/windows/client-management/mobile-device-enrollment), opened previously on 2026-12-10; documents the separate Disable MDM Enrollment GPO and `DisableRegistration` key.
- Microsoft, [Enroll a Windows device automatically using Group Policy](https://learn.microsoft.com/en-us/windows/client-management/enroll-a-windows-10-device-automatically-using-group-policy), opened previously on 2026-12-10; documents GPO name/location, scope, requirements, and scheduled enrollment task.
