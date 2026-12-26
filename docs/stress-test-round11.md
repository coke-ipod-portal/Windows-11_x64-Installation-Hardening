# Stress test round 11 — PowerShell 5.1 section sweep (partial round 1)

Status: **partial**. This record covers the spec completion read, a PS 5.1 compatibility sweep,
and targeted checks of serialisation and parsing. It is not a complete section-by-section round,
not a second round, and not an end-to-end switch-combination pass. Those remain open.

## Spec read (kickoff rule)
- `merged-windows-engineering-prompt.md` (6,615 lines, SHA-256 `f9410a18…c1dc02`) read in full.
  Lines 4901–6615 were the last unread range; they were read this round.

## Checks run (static; no PowerShell runtime in the sandbox)
| Check | Method | Result |
|---|---|---|
| PS 7-only operators `??`, `?.`, `&&`, `\|\|`, ternary | grep and pattern scan of executable lines | 0 hits in executable code |
| `ForEach-Object -Parallel`, `ConvertFrom-Json -AsHashtable`, `-SkipCertificateCheck`, `-AsArray`, `$IsWindows`/`$IsLinux`/`$IsMacOS`, `clean{}`, `utf8NoBOM`, `Get-Error`, `$PSStyle`, `Test-Json`, `-ProgressAction` | grep | 0 hits |
| `Join-Path` argument forms | grep of 151 call sites | Two-argument forms only; none uses an unsupported form |
| `ConvertTo-Json` without `-Depth` | grep | 3 call sites without `-Depth`; in one, the inspected object is flat (no truncation). Not changed |
| `ConvertFrom-Json` input shape | traced each of 19 call sites to its source | All inputs are single strings (`-Raw` or `ReadAllText`); no multi-line pipeline input |

## Findings
- No PS 5.1 compatibility defect found in these categories.
- Earlier in this session, a static review flagged the `.bak` target as B-1. It is **not** a defect:
  `$ImageFile` is reassigned to the working-copy path before the backup write. Pinned by
  `tests/test_round11_firmware_scope.py::BackupTargetConsistency`.
- Real defect fixed earlier in this round (commit `76c55ca`): the NVRAM read and privilege helpers
  existed only inside the first-boot payload template, so product-scope firmware code called
  undefined commands. Regression tests: `tests/test_round11_firmware_scope.py`.

## Not done (open)
- Section-by-section round 1 across all 15,916 lines (only the compatibility sweep above).
- Round 2 of the section sweep.
- End-to-end pass over every switch combination.
- Prerelease cut: deferred until the two section rounds and the end-to-end pass complete.

## Unexecuted (human or CI gates)
- All PowerShell 5.1 runtime behaviour, including the firmware fix and the `.bak` ordering test
  (static only here).
- DISM, hive, registry, firmware, first-boot and reboot behaviour on real Windows hardware.
