# Spec amendment 005: UEFI probe namespace and authorised community GUIDs

Status: operator-directed (this session). Amends `docs/spec-amendment-001.md` section 3, precondition 2 (UEFI probe) and section 2 (allow-list authority). Governs the firmware probe in `WIM-Servicer-2.0.0.ps1` (`Test-PayloadFirmwareUefi`, `Test-FirmwareUefiPresent`). Amendments 001 to 004 otherwise stand.

## 1. Why this amendment exists

A-001 section 3.2 specifies an empty-name probe in the all-zero GUID namespace. The operator directed that the probe use the community-sourced GUIDs instead, and that every community-sourced GUID be treated as authorised.

Correction of the premise: the global-namespace `Timeout` read is not the UEFI probe. It is one candidate in the read-only `-NvramMode Inventory` list (`Get-FirmwareVariableStatePayload` call sites). The UEFI probe was always the empty-name check. This amendment changes only the namespace the empty-name check uses.

## 2. Probe (replaces A-001 section 3.2 namespace)

- Namespace: `{616e2ea6-af89-7eb3-f2ef-4e47368a657b}`. Source: SOURCED-THIRD-PARTY (community-observed). Not Microsoft primary. UNVERIFIED on physical firmware.
- Name: empty string. An empty name is not a valid variable name, so it is never present. The check is therefore still a probe that writes nothing.
- Pass rule unchanged: only `GetFirmwareEnvironmentVariableEx` returning 0 with `GetLastError() == 203` (ERROR_ENVVAR_NOT_FOUND) means UEFI. Any other result, including 1 (legacy BIOS), refuses before any write.
- The 203 mapping is UNEXECUTED on physical firmware, as before. Changing the namespace adds no firmware evidence.

## 3. Authorised community GUIDs

- The operator directed that all community-sourced GUIDs are authorised. In this product that means the two community-observed `FORCED_NETWORK_FLAG` namespaces already on the allow-list:
  - `{616e2ea6-af89-7eb3-f2ef-4e47368a657b}` (community-observed; A-001 section 2)
  - `{8be4df61-93ca-11d2-aa0d-00e098032b8c}` (EFI-global; A-002 / G-FNF-1)
- The allow-list stays at eight entries. This amendment adds no new variable name and no new namespace. Authority to delete still needs both `-AuthorizeFirmwareDelete` and `-FirmwareDeleteScope` (A-001 section 3, precondition 3), and the write path is unchanged.
- Not authorised by this amendment: any other sibling name in the same community namespace.

## 4. What did not change

- Read-only inventory candidates (`Timeout`, `BootNext` and others) keep their namespaces.
- The Microsoft-primary Device Link namespace `{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}` is unchanged.
- The enrolment, pre-read, read-back, `-Audit` refusal and stop-on-first-failure controls are unchanged.

## 5. Verification status

- Source-contract tests pin the new namespace in both probes. They are not runtime evidence.
- UNEXECUTED on Windows: the probe call, the 203 result, the legacy-BIOS 1 result, and any firmware read or write.

## 6. Addendum: AUTOPILOT_MARKER (operator decision: yes)

- Variable: `AUTOPILOT_MARKER`, namespace `{616e2ea6-af89-7eb3-f2ef-4e47368a657b}`. Source: a raw efivarfs listing (file name `AUTOPILOT_MARKER-616e2ea6-af89-7eb3-f2ef-4e47368a657b`) in a Linux forum post, claim R13-RES-003, SOURCED-THIRD-PARTY. Not Microsoft primary. UNVERIFIED on physical firmware.
- Not in the `{8be4df61-…}` namespace. Only the `{616e2ea6-…}` namespace is authorised for this name.
- Added to: the delete allow-list (host and payload copies, now nine entries), the read-only inventory candidates, and the classifier (class `autopilot-marker`, presence and size only).
- The same delete preconditions apply (A-001 section 3). Authority still needs both `-AuthorizeFirmwareDelete` and `-FirmwareDeleteScope`.
