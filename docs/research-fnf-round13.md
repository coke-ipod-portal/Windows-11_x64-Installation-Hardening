# FORCED_NETWORK_FLAG: focused research and open gap (round 13)

Status: research recorded; NO code change made. One gap needs a decision (G-FNF-1).
Method: web search (snippets). No firmware was read; execution on a physical Windows 11 machine is UNEXECUTED.

## What is established (by the sources cited in state/CLAIMS.csv)
- Variable name FORCED_NETWORK_FLAG, first byte 1 means the OOBE network requirement is on, clearing it means setting the value null (R11-RES-008, R13-RES-001; third-party).
- The policy node RequireNetworkInOOBE is a boolean in the TenantLockdown CSP (Microsoft Learn DDF, R12-RES-002; primary for the policy, not for the variable).
- Sysprep /generalize /oobe /reboot was needed on Windows 11 for the OS-side effect to clear (R11-RES-008; one blog's observation).
- Dell Command | PowerShell Provider documents ForcedNetworkFlag (UEFI only, persists through reimage until initial setup) (R11-RES-006; vendor).

## Namespace: the conflict
- {616e2ea6-af89-7eb3-f2ef-4e47368a657b}: a community OSDCloud script writes FORCED_NETWORK_FLAG here (R13-RES-001). Raw efivarfs listings show the sibling variable AUTOPILOT_MARKER under this GUID (R13-RES-003). No Microsoft primary source.
- {8be4df61-93ca-11d2-aa0d-00e098032b8c} (EFI global): one Reddit user's tool listing shows FORCED_NETWORK_FLAG here (R13-RES-002). Self-reported; conflicts with the above.
- Result: the namespace is NOT settled. The script's current namespace is the one best supported, but that is not a primary source.

## Gap G-FNF-1 (safety)
In `WIM-Servicer-2.0.0.ps1`, FORCED_NETWORK_FLAG is handled only under {616e2ea6-…}:
- the inventory candidate list and the classifier (around L10673, L10838) cover only that namespace;
- the delete plan (around L11816) targets only that namespace;
- the post-delete read-back observes only that namespace.
If a copy existed under {8be4df61-…}, the run would delete nothing there and still report the variable absent. That is a false success, and the flag would still force the OOBE network requirement.

## Options (decision needed; none applied)
1. Read-only probe: add {8be4df61-…}:FORCED_NETWORK_FLAG to the inventory candidates (presence and size only). Lowest risk. Consistent with the round-3 approval for read-only FORCED_NETWORK_FLAG probes.
2. Fail closed: if the flag is present under any probed namespace other than the one in scope, refuse the delete and report the conflict.
3. Keep the current behaviour and record the gap as accepted until a physical-machine inventory shows which namespace is real.

## Still needed (human gate)
- Raw inventory from one device that has the flag set (namespace, size, attributes, no payload), obtained with the read-only probe on a test machine.
- A Microsoft primary source for the namespace GUID, or an OEM document.
