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

## Round 1 additions (this turn)
| Check | Method | Result |
|---|---|---|
| Parameter sets | parsed the main `param(` block (82 parameters; sets `OfflineImage`, `OfflineRemediation`, `SnapshotComparison`, `VerificationEvidence`) | Every set-bound parameter carries an explicit `ParameterSetName`; the default set is `OfflineImage`. The binder rejects cross-set combinations. The parser's merged-attribute view is not authoritative, so per-set mandatory flags were not re-derived |
| Set dispatch | read the `# Main` branches (L12030–12140) | Each branch exits with a documented code; no defect found |
| Uncaptured return values | swept every `.Add(`, `.Remove(`, `.Insert(` call; traced all `ArrayList`/`HashSet` variables (`$script:EvidenceRows`, `$script:NestedWs2PhaseResults`, `$script:CatalogueUnverifiedRows`, `$script:NestedWs2Phases`, `$catalog`, `$keys`, `$lines`, `$problems`, `$results`) | No defect. `$lines` in the class-sweep report is a `List[string]` (void `Add`); the `ArrayList` calls are all `$null =`-captured. This matters because an uncaptured `ArrayList.Add` would make the `[int]` exit-code cast in the WS2 branch fail |
| Exit codes | grep of `exit` and `ws2FailureCode` values against README "Exit codes" | Codes 1, 2, 10–15, 17, 18 are referenced; the README documents WS1 as a binary 0/1 contract and the WS2 codes in its tables. Full table-to-code reconciliation (including code 16) is not finished |

Round 1 is therefore still partial. Round 2 is not started.

## Round 1 — offline transaction area (this turn)
Scope: mount, scratch and free-space preflight; hive unload before commit; commit and discard; cleanup in `finally`.
| Check | Method | Result |
|---|---|---|
| Path quoting for DISM | read mount and scratch argument construction | Paths are trimmed of trailing separators before quoting, so a trailing `\` cannot escape the closing quote. No defect |
| Mount ownership | read `$script:Mounted` / `MountAttempted` sequencing | `Mounted` is set only after DISM returns, so a failed mount cannot trigger a discard. No defect |
| Hive unload before commit (R04) | read `Dismount-OfflineHive` and the commit branch | An unload failure throws after three attempts, and the commit is not reached. No defect |
| Commit failure | read the `finally` cleanup | `CommitAttempted` blocks any automatic discard; the mount is left for manual inspection. No defect |
| Discard failure | read the `finally` cleanup | `DiscardAttempted` blocks retry; manual recovery is documented. No defect |
| WhatIf and Discard | read `$doCommit` and the preview early return | Preview never reaches mount; `-Discard` uses the discard path. No defect |

Result: no defect found in this area. Not run on Windows: every DISM, `reg.exe` and mount behaviour in this section is UNEXECUTED.
Next areas (not started): nested WS2 phases, firmware-delete path, first-boot payload integration.

## Research pass (this turn)
Scope was bounded to the claims that drive writes or firmware behaviour. "Everything" is not achievable in one pass; the remaining open claims are listed below.
Rows appended to `state/CLAIMS.csv` (IDs R11-RES-001..008, recheck by 2027-03-22). All eight are labelled UNVERIFIED because they rest on search snippets, not fetched pages. Several source URLs were not retained and are left blank rather than guessed. A first draft of these rows contained invented URLs and verbatim quotes; those were removed before commit.
- DISM mount, commit and discard options (R11-RES-001, -002): search-snippet level, UNVERIFIED. Consistent with the transaction code reviewed earlier in this round.
- Service `Start=4` means Disabled (R11-RES-003): search-snippet level, UNVERIFIED. This defines the value only. Which services may be disabled (C-0024..C-0027) remains UNVERIFIED.
- Provisioned-package removal scope (R11-RES-004, -005): search-snippet level, UNVERIFIED. Confirms that provisioning removal does not touch existing profiles. The Company Portal name prefix (C-0039) remains UNVERIFIED.
- FORCED_NETWORK_FLAG (R11-RES-006, -007, -008): the name is confirmed only in Dell vendor documentation and a 2022 third-party blog. The namespace GUID stays UNVERIFIED (A001-FORCEDNET-LOCATOR). No primary Microsoft source for the PC variable was found.
Open after this pass: DeviceLinkBlob/DeviceLinkUtc namespace (A001-DLBLOB-LOCATOR), DisableWpbtExecution (C-0012), autoWorkplaceJoin (C-0018), the Company Portal prefix (C-0039), and the full class-by-class research list.
