# Stress test, round 1 (section by section), commit/discard ordering and orchestration

Scope: the offline servicing transaction path in `WIM-Servicer-2.0.0.ps1`.
Status: round 1 is PARTIAL. Parameter block, mount step, and the commit/discard path are reviewed. The remaining orchestration sections are listed as open.
Execution: UNEXECUTED. All checks below are static reads of the source. No PowerShell 5.1 or DISM run happened in this sandbox.

## Reviewed, no defect found
- Variable initialisation (L9070–L9075): `$mountAttempted`, `$mounted`, `$mountCreated`, `$unmountAttempted`, `$mountResidue` and `$committed` are all set before the `try`, so the `finally` block cannot read an unset value.
- Hive ordering (L9159–L9160): the SOFTWARE and SYSTEM hives are unloaded before DISM commits or discards.
- Commit gate (L9164): a commit runs only when `$commits` is true and the phase exit code is 0. `Verify` and `Rollback` never commit (`$commits` is false for them).
- Discard path (L9176–L9179): `$unmountAttempted` is set before the DISM call. A failed discard therefore reaches the "state uncertain" branch in `finally` and is not retried blindly.
- Hive helper (`Dismount-OfflineHive`, L4538): loaded flags are cleared only after a successful `reg.exe UNLOAD`. A failed unload keeps the flag set, so the `finally` cleanup retries it.
- Return path (L9260): the function returns the phase exit code. A discard after a failed phase therefore cannot report success.

## Findings
- F-R1-01 (FIXED in source, runtime UNEXECUTED; fix directed by the user): after a successful `/Unmount-Image /Commit`, the post-check at L9180 calls `Get-DismMountedImageInfoText`. If that call throws, the image is already committed, but the run reports an error, no transaction record is published, and the `OutcomeCommitted` journal row is not written. Fix applied: a failed post-unmount read is journaled as `MountStateUnknown`; the transaction record is published; the run then fails with the marker `ApplyFailed` (`RollbackFailed` or `PhaseGate` for other phases). The mount directory is not removed when the state is unknown. Pinned by `tests/test_round12_commit_postcheck.py`.
- F-R1-02 (QUESTION, not a defect): the authorization is consumed (L9171) before the DISM commit runs. If the commit then fails, the authorization is spent. This fails closed, because an uncertain commit cannot be retried with the same authority. The spec text found by search does not state an ordering for this, so it is recorded for review.

## Still open in round 1
- Orchestration in `Invoke-WS2OfflineRemediation` (L8318–L8789), beyond the commit/discard path.
- The end-to-end `try`/`catch` mapping of failure classes (around L12091).
- The `-WhatIf` path through the transaction (ShouldProcess gate, L12404).

## Gaps
- All checks above are UNEXECUTED on Windows PowerShell 5.1. No DISM run, no hive load, no commit.
