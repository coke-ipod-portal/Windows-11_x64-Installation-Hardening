# Firmware (UEFI/NVRAM) and Autopilot device-link scope review

Status: evidence review, no code change. Operator decision required before any firmware rewrite.

## 1. What the code does today (read from source, not executed)

- `-StageFirstBootPayload` does **not** delete firmware. The staged payload uses read-only
  `GetFirmwareEnvironmentVariableEx` only. The payload says "NO SetFirmwareEnvironmentVariableEx".
  Its `-NvramMode` values (Off, Inventory, RecoveryAssessment, Compare, VerifyLifecycle) are observation modes.
- Firmware deletion is a separate component, `-DeleteDeviceLinkFirmware`. It needs all of:
  `-AuthorizeFirmwareDelete`, `-FirmwareDeleteScope` naming exact variables, and the commit path.
  `-KitchenSink` does not supply the authority (F-R2-08 / A-001).
- Allow-list (`Get-FirmwareDeleteAllowList`, the only deletable names):
  - Namespace `{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}`: `DeviceLinkId`, `DeviceLinkJwtCompressed`,
    `DeviceLinkJwtLastWrite`, `DeviceLinkCreationTimeUtc`, `DeviceLinkBlob`, `DeviceLinkUtc`.
  - `FORCED_NETWORK_FLAG` in `{616e2ea6-af89-7eb3-f2ef-4e47368a657b}` and `{8be4df61-93ca-11d2-aa0d-00e098032b8c}`.

## 2. Primary-source comparison (Autopilot device link)

| Name (namespace {B3DE75DA-…}) | Microsoft Learn removal page | Third-party lab script | In allow-list |
|---|---|---|---|
| DeviceLinkId | listed | listed | yes |
| DeviceLinkJwtCompressed | listed | listed | yes |
| DeviceLinkJwtLastWrite | listed | listed | yes |
| DeviceLinkCreationTimeUtc | listed | not listed | yes |
| DeviceLinkBlob | not listed | listed (read/remove) | yes |
| DeviceLinkUtc | not listed | listed (read/remove) | yes |

Sources:
- Microsoft Learn, Remove a Windows Autopilot device association:
  https://learn.microsoft.com/en-us/autopilot/device-preparation/device-association/remove-association
  (lists the four variables above; says clearing them removes the association but does not reset the TPM,
  unenroll the device, or delete Entra/Intune records; says to unenroll MDM first.)
- Third-party lab script (SOURCED-THIRD-PARTY, not a vendor contract):
  https://github.com/call4cloud-code/Autopilot-Device-Association-Script
- Patch My PC (third-party, SOURCED-THIRD-PARTY): warns that published variable names differ between
  examples and "avoid turning an old screenshot's variable names into a universal firmware-removal script".

Finding: `DeviceLinkBlob` and `DeviceLinkUtc` have no primary-source support in the repo. The spec
says unknown and vendor-specific variables default to protected retention (FW-08) and that naming
alone does not establish ownership (FW-05). These two entries are deletable only when named explicitly,
but they should not be on a deletable allow-list without a primary citation.

## 3. Spec constraints that bound any rewrite

- SAFE-03 (spec L437–L450): do not automatically perform or stage firmware-variable writes or deletion.
- FW-17/FW-18: removal is a supported administrative path with verification; initial absence is not a result.
- FW-16: modes are Off, Inventory, RecoveryAssessment, Compare, VerifyLifecycle. Reject unsupported modes.
- FW-08: unknown and vendor-specific variables default to protected retention.
- L2604: firmware observation is not administrative removal.

A holistic enumeration-and-deletion rewrite that adds names or a delete mode to `-StageFirstBootPayload`
would conflict with SAFE-03. It needs an operator-approved spec amendment first.

## 4. What is not verified here (human gates)

- No firmware was read or written in this sandbox. Every firmware observation and deletion is UNEXECUTED.
- The Microsoft page does not state the full variable table for every Autopilot v2 build. A complete
  list needs per-build observation on physical hardware (FW-19 evidence, FW-21 epochs).
- Physical-presence, vendor, and recovery prerequisites (FW-20) are not established.

## 5. Open decisions for the operator

1. Remove `DeviceLinkBlob` and `DeviceLinkUtc` from the deletable allow-list until a primary source is found?
   (Recommended: yes, keep them as observation-only presence checks.)
2. Approve a spec amendment, or keep firmware deletion to the four Microsoft-listed names with the existing authority gates?
3. Confirm that deletion stays out of `-StageFirstBootPayload` (current behaviour, SAFE-03).
