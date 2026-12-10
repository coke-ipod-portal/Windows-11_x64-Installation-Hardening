# State (2026-12-10)

- Repository classification: partial; substantial Windows PowerShell 5.1 WIM servicing script, state tooling, fixture harness, and CI.
- Active branch: `arena/5f76d922-windows-11-x64-installation-ha`; turn 23 began at `e0438dd` with a clean tree.
- Turn 23 completed research-only recheck of `SEC-MDM-AUTOENROLL-DIRECTPATH-004`: newly opened Microsoft Learn pages confirm GPO policy/workflow context but not numeric AutoEnrollMDM DWORD mapping or direct non-Policies path. Claim `MS-MDM-GPO-RECHECK-014`; no product changes. Queue item remains todo pending actual official template contents.
- G6 evidence: run `48638586283` passed on commit `6d381ba`: Windows 5.1 parsing plus preview, unsupported-Force rejection, synthetic missing-hive discard cleanup, WIM/backup hash equality, empty/unregistered mount assertions; Ubuntu portable job passed. Run `48638739474` passed after state closeout on `e0438dd`. Fixture-scoped evidence only; general apply/rollback remains unverified.
- Verification: turn-24 `--strict` passed 10 tests; `--mutate` passed malformed-row and multiple-active controls; `git diff --check` passed. No PowerShell runtime available locally.
- Platform: Python 3.11.2, GitHub CLI, Node/npm present; PowerShell/`pwsh`/dotnet/mono unavailable locally; `/tmp` has 20G free. Windows parse/runtime evidence requires CI.
- Open claim debt: `SEC-MDM-AUTOENROLL-DIRECTPATH-004`: official source for numeric `AutoEnrollMDM` mapping and proposed direct non-Policies key not established. Keep direct-path write out of scope pending evidence. The third-party mirror is not accepted as authority. WPBT registry semantics also remain undocumented/unverified; DFCI is a separate tenant-managed setting.
- Turn 24 bounded search did not locate an accessible official Microsoft `MDM.admx` or equivalent numeric policy artifact. A third-party 2019 mirror is recorded as unverified (`MS-MDM-ADMX-MIRROR-015`) and does not authorize writes. Direct path remains excluded; hardware/tenant validation remains separate.
- Turn 25 G8/G9: opened Microsoft DFCI and Surface DFCI pages; generic DFCI docs describe WPBT UEFI execution control, while Surface docs explicitly list WPBT as unsupported there. Claim `MS-WPBT-DFCI-SURFACE-017`; live-lab caveat updated. Still no primary contract for offline `DisableWpbtExecution`; no product changes.
- Latest CI run `48640431641` succeeded on `011225c`; current changes are docs/state-only.

- Turn 24 completed: bounded GitHub search and third-party mirrored file review did not yield an authoritative Microsoft `MDM.admx`; no implementation change. See claim `MS-MDM-ADMX-MIRROR-015` and queue evidence.

- Turn 25 completed: no source for the offline WPBT registry behavior was found; DFCI remains a separate, model-dependent tenant/firmware control.
