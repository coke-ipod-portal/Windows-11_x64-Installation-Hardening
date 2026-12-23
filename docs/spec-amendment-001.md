# Spec amendment A-001: guarded firmware-variable deletion

Status: **proposed by the operator for review; not yet in force** until merged into the
branch that carries this file. Session date: 2026-12-22. Authority: operator selections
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

Deletion is permitted for exactly these five variables. No other names may be deleted.

| Namespace | Variable | Evidence grade |
|---|---|---|
| `{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}` | `DeviceLinkId` | Microsoft Learn, "Remove association from a device" (current EN and ES revisions) |
| `{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}` | `DeviceLinkJwtCompressed` | same |
| `{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}` | `DeviceLinkJwtLastWrite` | same |
| `{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}` | `DeviceLinkCreationTimeUtc` | same |
| `{616e2ea6-af89-7eb3-f2ef-4e47368a657b}` | `FORCED_NETWORK_FLAG` | **No Microsoft primary source.** Community sources (TechEvangs 2022; oofhours; OSDCloud script) and Linux `efivarfs` listings show the namespace. Recorded as residual UNVERIFIED. |

`DeviceLinkBlob` and `DeviceLinkUtc` are **not** deletable under this amendment. They appear
only in an older Microsoft revision and in third-party tooling. They stay presence-only
research leads until primary evidence exists.

Microsoft's API semantics (`SetFirmwareEnvironmentVariableExW`, Learn): a write needs
`SE_SYSTEM_ENVIRONMENT_NAME`; a size of zero deletes the variable, except for variables
written with the append, authenticated-write or time-based-authenticated-write attributes;
attributes change only by delete and recreate; the call fails with `ERROR_INVALID_FUNCTION`
on legacy BIOS. Deletion uses the non-authenticated form only; any variable with an
authenticated-write attribute is refused.

## 3. Preconditions for every delete (all required)

1. Run elevated with `SE_SYSTEM_ENVIRONMENT_NAME` enabled. Refuse otherwise.
2. Firmware is UEFI. Refuse on legacy BIOS (probe with the empty-name dummy-GUID check).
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
| Delete on real firmware | **UNEXECUTED.** Not run here, not run in CI. |
| Read-back on real firmware | **UNEXECUTED.** |
| Behaviour after `FORCED_NETWORK_FLAG` deletion (OOBE) | **UNEXECUTED.** |

CI uses mocked native calls only. No CI runner may call the real delete path.
