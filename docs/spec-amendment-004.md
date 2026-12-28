# Spec amendment 004 — firmware deletion staged into first-boot payload

Status: operator-approved (2026-12, operator message: "spec amendment to widen firmware approved";
"deletion goes INTO -StageFirstBootPayload"; "enable removal" for DeviceLinkBlob and DeviceLinkUtc).
Implementation status: the on-target executor (`Invoke-FirmwareDeviceLinkDeleteStep`, payload) is implemented
in source. Its runtime behaviour is UNEXECUTED/Blocked (human gate: physical hardware validation). Source pins:
`tests/test_amendment004_executor.py`, `tests/test_amendment004_firmware_staging.py`.

Unverified against a primary source (recorded as gaps, not assumed):
- Namespace `{616e2ea6-af89-7eb3-f2ef-4e47368a657b}` for FORCED_NETWORK_FLAG: no primary source in this repo. The
  scope notes (`docs/nvram-autopilot-scope-review.md`) cite it as the endpoint OOBE flag. A wrong GUID finds nothing
  (the probe reports Absent), so it cannot delete another variable.
- Delete by `SetFirmwareEnvironmentVariableEx` with size 0 and non-authenticated attributes: the same semantics as
  the existing A-001 host helper. Confirm on the physical machine (read-back is the check).
- MDM-absence check: conservative. It reads `SOFTWARE\Microsoft\Enrollments` and `SOFTWARE\Microsoft\Provisioning\OMADM\Accounts`
  and blocks when either holds any subkey or value, or when either cannot be read (A-001 3A). A missing key counts as empty.
  Unenrol first (Microsoft Learn), then confirm the check passes on the target.

## Amended rule

SAFE-03 (merged spec section 2.6) says: do not automatically perform or stage firmware-variable writes
or deletion. Under this amendment, firmware-variable deletion MAY be staged into the first-boot
verification payload, but only when all of the following hold:

1. The operator passes `-StageFirstBootPayload`, `-DeleteDeviceLinkFirmware`, `-AuthorizeFirmwareDelete`
   and `-FirmwareDeleteScope` naming exact entries from the allow-list.
2. The deletion runs on the target device (the machine that boots the image), never on the servicing host.
   FW-02 ("do not substitute servicing-host observations") applies to deletion as it does to observation.
3. The payload step is never auto-run. The payload's `auto_run` remains `DeferredBlocked`; the operator
   runs `Verify-AfterSetup.cmd` manually.
4. The step records a pre-observation, performs the delete only for variables that are present and
   non-authenticated, reads back every named variable (A-001 3A), and fails the run if any is not absent.
5. Preconditions on the target (elevation, UEFI, MDM enrolment absent) are checked on the target. A
   failed precondition refuses before the first write.

Allow-list (operator decision: all entries deletable, no change to the list in this amendment):
- `{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}`: DeviceLinkId, DeviceLinkJwtCompressed, DeviceLinkJwtLastWrite,
  DeviceLinkCreationTimeUtc (Microsoft Learn remove-association page), DeviceLinkBlob and DeviceLinkUtc
  (third-party lab support only; operator approved removal).
- `FORCED_NETWORK_FLAG` in `{616e2ea6-af89-7eb3-f2ef-4e47368a657b}` and `{8be4df61-93ca-11d2-aa0d-00e098032b8c}`.

## Host-side deletion (FW-02 correction)

The previous host-side `-DeleteDeviceLinkFirmware` path ran against the firmware of the servicing host.
It is refused unless `-StageFirstBootPayload` is also set. The refusal happens before any work.

## Not in this amendment

- Widening the allow-list beyond the names above. Further Autopilot v2 names need primary-source research.
- Any firmware write outside the staged first-boot step (the write is confined to `Invoke-FirmwareDeviceLinkDeleteStep`).
- Auto-run of the payload, or any firmware write during servicing.

## Gates

- UNEXECUTED: all firmware reads and writes. No firmware was touched in this sandbox.
- Human gate: physical Windows 11 test on a TPM 2.0 machine, with recorded pre/post observation and
  a documented recovery path, before any real deletion is run.

## Reconciliation with A-001 (round 2, this turn)

Source review of the committed executor found four places where it was weaker than A-001 section 3 / 3A. Each is now
corrected in `WIM-Servicer-2.0.0.ps1`. These changes tighten the executor and widen nothing.

| Item | Before | After | Source |
|---|---|---|---|
| UEFI probe | `Timeout` in the global namespace | empty name, dummy GUID `{00000000-...}`; only `Absent` (203) passes | A-001 3.2 |
| MDM check | `Enrollments` subkeys only | `Enrollments` and `OMADM\Accounts`; any subkey or value refuses; unreadable refuses | A-001 3A |
| Read-back | variables that were present | every named variable in the pre-run population | A-001 3A |
| `-Audit` | not refused by the step | the step returns `blocked` / `refused-under-audit` before any read | A-001 3A |

- Template baseline re-pinned (`tests/test_round11_firmware_scope.py`) to `8c3691fc...`. Only the reverted template is hashed.
- Identities repinned (`tools/release_status.py --repin`); `state/DELIVERABLES.json` and `state/DISTRIBUTION.json` refreshed.
  Every PASS gate that was bound to the old artifact became STALE, as the repin rule requires.
- `Prerelease/WIM-Servicer-2.0.0.ps1` re-synced byte-identical to the canonical file.

Open after this reconciliation (all UNEXECUTED, Blocked on physical hardware):

- The 203 mapping for the dummy-GUID probe is taken from A-001 3.2 and is not confirmed on real firmware. If a UEFI
  machine returns another code, the step refuses and nothing is written. That is the fail-closed direction.
- A device with any leftover entry under `Enrollments` or `OMADM\Accounts` is refused. This is intended.
- `{616e2ea6-...}` and `DeviceLinkBlob`/`DeviceLinkUtc` remain UNVERIFIED (see A-001 section 2). A search this turn
  found the `{616e2ea6-...}` namespace only in community sources (a 2022 blog, a Reddit thread, a GitHub script and an
  Ubuntu `efivarfs` listing). None is a Microsoft primary source. That listing also shows a sibling variable
  `AUTOPILOT_MARKER` in the same namespace. The exact-name allow-list is therefore kept, and the namespace stays UNVERIFIED.
