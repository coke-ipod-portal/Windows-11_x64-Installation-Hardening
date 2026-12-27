# Spec amendment 003: bounded wait for the first-boot bcdedit step (F-R2-06)

Status: APPROVED by the operator (question "F-R2-06", answer "Approve amendment and apply fix"). Applies only to the `Invoke-BcdEditEnumStep` block inside the first-boot payload template.

## Change
- Non-audit path of `Invoke-BcdEditEnumStep`: `Start-Process ... -Wait` is replaced by `-PassThru` plus `WaitForExit(60000)`. On timeout the process is killed and the exit state is `timeout`, which the step reports as a failure. The audit path already used a 60 s bound.

## Why
Gap F-R2-06 (`docs/stress-test-round1-r12.md`, round 2 thirteenth increment): `-Wait` has no timeout, so a hung `bcdedit.exe` would block first boot.

## Template pin
`tests/test_round11_firmware_scope.py` pins the template by SHA-256 after reverting the approved edits. That test now also reverts this amendment's edit, so the pinned baseline hash is unchanged. Every template difference from the baseline is an approved amendment (002 and 003).

## Not approved here
- Any other template edit.
- Any change to firmware write behaviour.

## Gates still open (human)
- PowerShell 5.1 runtime execution of the payload: UNEXECUTED / Blocked.
