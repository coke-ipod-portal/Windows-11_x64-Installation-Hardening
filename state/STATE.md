# State (2026-12-10)

- Repository classification: partial; substantial Windows PowerShell 5.1 WIM servicing script, state tooling, fixture harness, and CI.
- Active branch: `arena/5f76d922-windows-11-x64-installation-ha`; turn 23 began at `e0438dd` with a clean tree.
- Turn 23 completed research-only recheck of `SEC-MDM-AUTOENROLL-DIRECTPATH-004`: newly opened Microsoft Learn pages confirm GPO policy/workflow context but not numeric AutoEnrollMDM DWORD mapping or direct non-Policies path. Claim `MS-MDM-GPO-RECHECK-014`; no product changes. Queue item remains todo pending actual official template contents.
- G6 evidence: run `48638586283` passed on commit `6d381ba`: Windows 5.1 parsing plus preview, unsupported-Force rejection, synthetic missing-hive discard cleanup, WIM/backup hash equality, empty/unregistered mount assertions; Ubuntu portable job passed. Run `48638739474` passed after state closeout on `e0438dd`. Fixture-scoped evidence only; general apply/rollback remains unverified.
- Verification: intake `--fast` passed (10 tests); final `--strict` passed all 10 tests, `--mutate` passed malformed-row and multiple-active-item controls, and `git diff --check` passed. Current research-only changes do not alter runtime code.
- Platform: Python 3.11.2, GitHub CLI, Node/npm present; PowerShell/`pwsh`/dotnet/mono unavailable locally; `/tmp` has 20G free. Windows parse/runtime evidence requires CI.
- Open claim debt: `SEC-MDM-AUTOENROLL-DIRECTPATH-004`: official source for numeric `AutoEnrollMDM` mapping and proposed direct non-Policies key not yet established. Keep direct-path write out of scope pending evidence. WPBT registry semantics also remain undocumented/unverified; DFCI is a separate tenant-managed setting.
- Next: inspect an accessible authoritative copy of Microsoft-published `MDM.admx` (or equivalent numeric policy data); do not add direct-path writes until path/type/value/applicability are explicit. Hardware/tenant validation remains separate.
