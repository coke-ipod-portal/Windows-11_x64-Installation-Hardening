# Spec amendment A-001: guarded firmware-variable deletion

Status: **approved by the operator (round 6, "approved"); implemented on the working branch.**
Execution on real firmware is UNEXECUTED (section 5). Session date: 2026-12-22. Authority: operator selections
recorded in this session (scope: four Device Link variables plus `FORCED_NETWORK_FLAG`;
authority form: command-line switch only; FBR-01 text not supplied, so this amendment is
used instead).

This amendment changes the merged v9.0.1 engineering prompt only where listed. Every other
prohibition in that prompt stays in force, including automatic reboot, boot repair, TPM
clearing, Secure Boot key deletion, EFI System Partition modification, raw NVRAM dumps and
replay, and firmware flashing.

## 1. Changes to the merged prompt

1. **SAFE-03 (§2.6).** The prohibition on firmware-variable writes or deletion no longer
   applies to the operations defined in section 2 of this amendment, and only when every
   precondition in section 3 holds. It still applies to every other firmware write.
2. **Organisational-controls rule (§2.5).** One express exception: clearing
   `FORCED_NETWORK_FLAG` as defined in section 2. It is an operator-authorised exception,
   not a general permission to circumvent management controls.
3. **C32 (Autopilot v2 UEFI variables).** Action becomes Tier B, opt-in, with a guarded
   delete action defined in section 3. Presence and payload rules are unchanged: payloads
   are never collected, dumped, logged or stored.
4. **§34.25 (historical-only mechanisms).** Remove "firmware-variable writes" from the list
   of historical-only mechanisms **only** for the scope in section 2. All other items on
   that list stay historical-only.

## 2. Scope (exhaustive)

Deletion is permitted for exactly these seven variables. No other names may be deleted.

| Namespace | Variable | Evidence grade |
|---|---|---|
| `{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}` | `DeviceLinkId` | Microsoft Learn, "Remove association from a device" (current EN and ES revisions) |
| `{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}` | `DeviceLinkJwtCompressed` | same |
| `{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}` | `DeviceLinkJwtLastWrite` | same |
| `{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}` | `DeviceLinkCreationTimeUtc` | same |
| `{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}` | `DeviceLinkBlob` | **UNVERIFIED.** Operator decision (round 6). Not named in the current Microsoft Learn pages (EN 09/11/2026, ES 12/09/2026). Named only by third-party tooling. |
| `{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}` | `DeviceLinkUtc` | **UNVERIFIED.** Same as `DeviceLinkBlob`. |
| `{616e2ea6-af89-7eb3-f2ef-4e47368a657b}` | `FORCED_NETWORK_FLAG` | **No Microsoft primary source.** Community sources (TechEvangs 2022; oofhours; OSDCloud script) and Linux `efivarfs` listings show the namespace. Recorded as residual UNVERIFIED. |

`DeviceLinkBlob` and `DeviceLinkUtc` were excluded in round 3 and included in round 6 by the operator's decision. The evidence is weaker than for the four Microsoft names: the current Microsoft Learn pages (English, updated 09/11/2026; Spanish, updated 12/09/2026; both fetched 2026-12-22) name only `DeviceLinkId`, `DeviceLinkJwtCompressed`, `DeviceLinkJwtLastWrite` and `DeviceLinkCreationTimeUtc`. Third-party tooling names the two extra variables. An earlier Microsoft revision naming them was not found, so an earlier draft of this amendment was wrong to rely on one. The grade is UNVERIFIED (section 5).

Microsoft's API semantics (`SetFirmwareEnvironmentVariableExW`, Learn): a write needs
`SE_SYSTEM_ENVIRONMENT_NAME`; a size of zero deletes the variable, except for variables
written with the append, authenticated-write or time-based-authenticated-write attributes;
attributes change only by delete and recreate; the call fails with `ERROR_INVALID_FUNCTION`
on legacy BIOS. Deletion uses the non-authenticated form only; any variable with an
authenticated-write attribute is refused.

## 3. Preconditions for every delete (all required)

1. Run elevated with `SE_SYSTEM_ENVIRONMENT_NAME` enabled. Refuse otherwise.
2. Firmware is UEFI. Refuse on legacy BIOS (probe with the empty-name check; namespace per amendment 005, which replaces the zero GUID).
3. **Authority:** both switches are present on the command line: `-AuthorizeFirmwareDelete`
   and `-FirmwareDeleteScope` naming the exact variables to delete (a comma-separated list
   taken from section 2). Missing or extra names: refuse, nothing changes.
4. **Device not MDM-enrolled.** Use the existing enrolment probe. If enrolment is present or
   the probe fails, refuse. The Microsoft procedure requires unenrolment first, and an
   enrolled device would re-associate or re-apply the policy.
5. **Read before write.** Read every named variable and record presence, byte count,
   attributes and SHA-256 only. Refuse if any read fails in a way that is not "not found".
   Never store values.
6. Delete only variables that are present. Each delete is a single call with size zero.
7. **Read back** every deleted variable. Fail the run if any variable is still present or
   a call returned an error.
8. `ShouldProcess` before the first write. Every run writes a log line per variable, with
   the pre- and post-state, and no payload.

Without all eight conditions the operation does nothing and exits non-zero.

## 3A. Implementation decisions (operator-approved, round 6)

- **Scope.** The round 6 decision adds `DeviceLinkBlob` and `DeviceLinkUtc` (section 2). Both are UNVERIFIED.
- **Offline sweep.** The operator asked for `FORCED_NETWORK_FLAG` in the offline sweep. That cannot be done honestly: UEFI variables are not in image hives, so an offline probe would invent an observation. `catalog/probes.json` records the offline Gap for C32 and C37. The probe runs on the endpoint instead, through the read-only `-NvramMode Inventory` candidate list, and records presence and size only.
- **New class C37** for `FORCED_NETWORK_FLAG` (operator accepted a new class rather than nesting it under C32). C32 keeps its presence checks and now names the guarded delete.
- **-KitchenSink includes the component.** `-DeleteDeviceLinkFirmware` is armed by `-KitchenSink`. KitchenSink never supplies `-AuthorizeFirmwareDelete` or `-FirmwareDeleteScope`. Without the authority switch, KitchenSink **skips** the component with a warning, and the rest of the run continues. An explicit `-DeleteDeviceLinkFirmware` without authority **refuses** with a non-zero exit. Supplying `-AuthorizeFirmwareDelete` without a scope always refuses.
- **Live enrolment check (replaces the offline probe in 3.4).** The offline enrolment probe reads mounted hives, so it cannot speak for the running device. The live check refuses if `HKLM:\SOFTWARE\Microsoft\Enrollments` or `HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts` contains any entry, or if either key cannot be read.
- **Refused under -Audit.** Any run with `-Audit` refuses this component, because -Audit is zero-write.
- **Write path.** One native write (`SetFirmwareEnvironmentVariableExW`, size 0, attributes masked to NON_VOLATILE | BOOTSERVICE | RUNTIME) in `Invoke-FirmwareVariableDeletion`, reached only after preconditions 1 to 5 and `ShouldProcess`. Each named variable is read before any delete. If any delete fails, the run stops and the remaining variables are not attempted. Every named variable is read back afterward.
- **Logging.** The log records presence, byte count, attributes and SHA-256 only. Value bytes are never logged or stored.

## 4. Recovery and residual risk

- **Device Link payload:** irrecoverable locally. Recovery is an administrative
  re-association through Intune (Tier C, external dependency). Recorded as residual.
- **`FORCED_NETWORK_FLAG`:** recovery is the supported MDM policy
  `./Vendor/MSFT/TenantLockdown/RequireNetworkInOOBE` set to `true` again (Microsoft
  TenantLockdown CSP). The flag's absence after deletion is not verified on real hardware.
- The switch-only authority is **weaker** than a signed record: the tool keeps no record of
  who authorised a run beyond the operator's log. Recorded as residual.

## 5. Evidence and verification status

| Item | Status |
|---|---|
| Microsoft variable names and namespace for the four Device Link variables | Sourced (Learn, EN 09/11/2026 and ES 12/09/2026 revisions) |
| `SetFirmwareEnvironmentVariableExW` semantics | Sourced (Learn) |
| `FORCED_NETWORK_FLAG` name and namespace | Community-corroborated, UNVERIFIED |
| `DeviceLinkBlob` / `DeviceLinkUtc` name and namespace | **UNVERIFIED.** Third-party only; not in the current Microsoft pages. Claim `A001-DLBLOB-LOCATOR`. |
| Delete on real firmware | **UNEXECUTED.** Not run here, not run in CI. |
| Read-back on real firmware | **UNEXECUTED.** |
| Behaviour after `FORCED_NETWORK_FLAG` deletion (OOBE) | **UNEXECUTED.** |
| Entry point, switch parsing, authority gate, KitchenSink component | Source-contract tests (`tests/test_firmware_delete_gate.py`, 16 tests, run locally) |
| Pester behavioural checks of the allow-list and resolver | `tests/FirmwareDeleteGate.Tests.ps1`: Windows CI only (child PowerShell probe) |
| Live refusal paths (elevation, UEFI probe, MDM check) and the write | **UNEXECUTED.** No Windows host, no firmware, no CI path calls the write. |

No CI job calls the real delete path, and no test mocks the native calls. Behaviour on firmware is unverified until a human-gated Windows run.
