# Consolidated human validation checklist (last documentation gate)
- [ ] Obtain written action-specific authorization; preserve source media, vendor hash/reference and independent recovery copy.
- [ ] On trusted Windows host use approved signed execution policy (never bypass); run PowerShell 5.1 parser, pinned Pester tests and PSScriptAnalyzer settings.
- [ ] Verify DISM version, target edition/build/architecture/index and free space; use disposable WIM and isolated mount.
- [ ] Run -WhatIf and confirm zero files, mounts, hives, registry/log writes; then test discard, failure cleanup and backup restore.
- [ ] Independently read resulting hives, verify manifest/hashes, mount cleanup, intended setting diffs; validate OOBE and functionality on disposable VM.
- [ ] For WS2 live work, use authorized IR plan and break-glass/BitLocker recovery gate; never infer server-side unenrollment from local evidence.

## Exact non-destructive Windows gate commands
From the repository root in an approved Windows PowerShell 5.1 session on a trusted test host (not the suspect endpoint):

```powershell
$PSVersionTable.PSVersion
.\tests\parse-powershell51.ps1
.\tests\parse-ws2-powershell51.ps1
.\tests\ps-analyzer-check.ps1
$result = Invoke-Pester -Path @('.\tests\WS2.Remediation.Tests.ps1', '.\tests\WIM-Servicer.DotSource.Tests.ps1') -PassThru
if ($result.FailedCount -ne 0) { throw "Pester failures: $($result.FailedCount)" }
```

Use the repo's pinned CI analyzer/Pester module versions and approved installation method; do not bypass execution policy. On a trusted disposable image, verify that a commit-capable invocation with `-SkipVerification` refuses *before* creating files/mounts/hives; do not use a production image to test this refusal. Only proceed to commit after the readback, rollback and independent hive-validation gates above pass. The commands here have **not** been run in this Linux workspace.
