# Spec amendment 002: FORCED_NETWORK_FLAG in a second namespace (G-FNF-1)

Status: APPROVED by the operator for destructive writes (message: "G-FNF-1: approve all destructive writes"). Applies only to the A-001 FORCED_NETWORK_FLAG entry. It does not change the other seven-name scope items in amendment 001.

## Change
- Allow-list (`Get-FirmwareDeleteAllowList`): `FORCED_NETWORK_FLAG` is now allow-listed in two namespaces:
  - `{616e2ea6-af89-7eb3-f2ef-4e47368a657b}` (the namespace already in scope);
  - `{8be4df61-93ca-11d2-aa0d-00e098032b8c}` (EFI global namespace; source: one 2024 user tool listing, R13-RES-002, UNVERIFIED).
- Scope resolution: a name may map to several allow-listed namespace entries. Unknown, case-variant, empty and duplicate names are still refused.
- Inventory (read-only, presence and size only): the EFI-global copy is probed in the first-boot payload with the same classification as the original.
- Delete: each present copy is deleted under the existing A-001 preconditions. Read-back covers every planned copy.

## Why
Gap G-FNF-1 (`docs/research-fnf-round13.md`): if the flag exists under the EFI-global namespace, the earlier script would report it absent and leave the OOBE network requirement in place.

## Not approved here
- Any other variable or namespace.
- Any write that does not pass the A-001 gate.

## Gates still open (human)
- Physical-machine inventory showing which namespace is real on the target firmware.
- Behaviour of delete and read-back on real firmware (UNEXECUTED here, Blocked on hardware).
- Microsoft primary source for either GUID (not found; see state/CLAIMS.csv).
