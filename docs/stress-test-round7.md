# Stress test, round 7 (WIM-Servicer 2.0.0)

Scope: a two-layer stress review of `WIM-Servicer-2.0.0.ps1`, then the Prerelease kit (`Prerelease/`).

- **Layer 1, section by section:** 5.1 compatibility scan, StrictMode undefined-variable scan, output-pollution scan, native-call and exit-code review, the parameter block, the KitchenSink expansion, the A-001 firmware path, and write-gating under `-WhatIf`.
- **Layer 2, end to end:** the switch-combination review was limited to the static gates (the authority, refusal and dispatch order). A full combinatorial run was **not** possible here (see Gaps).

## Execution status

**UNEXECUTED here.** This sandbox has no PowerShell runtime (the PowerShell 7 download is blocked). Every behavioural claim below is a source-level finding. Windows PowerShell 5.1, Pester and PSScriptAnalyzer run only in CI.

## Findings and fixes

| # | Severity | Finding | Fix |
|---|---|---|---|
| 1 | Fatal (A-001) | The authority gate read `$script:AuditMode`, which is assigned only inside the payload here-string. Under `Set-StrictMode -Version Latest` every real `-DeleteDeviceLinkFirmware` run threw before any write. A Python source test had pinned the bad reference. | Removed the reference; the dispatch no longer depends on it. Pin corrected. |
| 2 | High (A-001 ordering) | The firmware write was dispatched before image validation, catalogue and egress preflight, and the operator confirmation. A later refusal would leave firmware already changed. | Dispatch moved to after the `ShouldProcess` confirmation and every preflight, immediately before the mount. The authority gate still runs first. |
| 3 | Medium | The NVRAM privilege enabled for the firmware path was never released. | Dispatch wrapped in `try`/`finally { Disable-NvramPrivilege }`. |
| 4 | Medium | `-AuthorizeFirmwareDelete` or `-FirmwareDeleteScope` without `-DeleteDeviceLinkFirmware` was silently ignored. | Refused (unless `-KitchenSink`, which arms the component). |
| 5 | High (fail-open) | `$phaseOutput[-1]` on an empty WS2 phase output cast to `0`, which reads as success and allows a commit. | Empty output now throws (fail closed). |
| 6 | None (reverted) | Suspected backup-path mismatch: pre-check tests `<working copy>.bak`, copy writes `"$ImageFile.bak"`. Re-reading showed `$ImageFile` is reassigned to the working copy before the backup block, so the original pair is correct. My change to the source `.bak` broke the preview-discard collision test (CI run 51480482883). Reverted; test pins corrected to the real contract. | Reverted to the original lines. |
| 7 | Info (preview) | `-WhatIf` gave no sign that the firmware component would run. | WhatIf preview line added. The component is not executed under `-WhatIf`. |

## Checked and found sound (static)

- No PowerShell 7-only syntax or parameters (`??`, `?.`, ternary, `&&`/`||`, `-Parallel`, `ConvertFrom-Json -AsHashtable`/`-Depth`, `utf8NoBOM`, `-AsByteStream`, `GetRelativePath`).
- No unscoped variable is read without an assignment, and every `$script:` read has an assignment outside the payload template (after the fix in #1).
- Every `.Add()` on a collection either uses a generic list (void return) or is voided with `$null =`. DISM output in value-returning functions is routed to `Out-Host`.
- Every `Invoke-NativeCommand` call is either captured or non-output-bearing, and the function throws on a non-zero exit code.
- Write operations in the main flow sit behind `ShouldProcess`, the `-WhatIf` return, or the `-Discard` branch.

## Gaps (recorded, not closed)

- **Behavioural / combinatorial run:** UNEXECUTED. The full switch matrix (including `-KitchenSink` with each opt-in, `-Discard`, `-WhatIf`, `-Audit`-free runs) needs a Windows PowerShell 5.1 host. Proposed: a CI Pester matrix that runs `-WhatIf` for each combination and asserts only the documented refusals.
- DISM mount and commit, hive load and unload, registry read-back, firmware delete and read-back, first boot, reboot: UNEXECUTED on hardware. See `Prerelease/README.md`.
- `-KitchenSink` with `-AuthorizeFirmwareDelete` and `-FirmwareDeleteScope` still needs both (by design); a KitchenSink run that supplies authority without a scope is refused, not armed.

## Follow-up after CI (recorded 2026-12-24)

- **Finding 6 (E6) reverted in `93bf506`.** `ca23212` moved the backup pre-check to `"$ImageFile.bak"`. At the pre-check `$ImageFile` is still the source image, so the check looked at the source's `.bak`, which does not exist. CI run `51480482883` failed at `parse` (`preview-powershell51` backup-collision block: "Existing backup destination was not refused by preflight"; the copy then threw "already exists"). `93bf506` restored `"$plannedImage.bak"` (working copy `.bak`). CI on `93bf506`: push run `51481902684` and pull_request run `51481913162` both success.
- **E7 (new): authority gate validates scope.** `Resolve-FirmwareDeleteScope` now runs inside the `-DeleteDeviceLinkFirmware` gate (pure, no I/O), so an unknown, mis-cased or duplicate name refuses under `-WhatIf` as it would for a real run. Local: unit tests pass; the Windows behaviour is UNEXECUTED until CI.
- **Switch matrix (new): `tests/switch-matrix-powershell51.ps1`.** Runs from the `parse` job's preview step. Covers each single switch (discovered from parameter metadata), `-KitchenSink` with and without authority and scope, the firmware component's refusals, and `-Force`/`-Index 0`. Each case asserts exit code, marker text, unchanged WIM hash, no new files, and no `A-001 pre-state` line. Negative controls prove the assertion rejects bad outcomes. UNEXECUTED locally (no PowerShell 5.1 in the sandbox); status is whatever the CI run reports.
- Python 1047 tests OK (5 skipped). `verify.py` PASS. README count and pins refreshed. The optimizer ran through the unit suite (`test_crsi_optimizer`); its `evolve` CLI was not re-run this round.
