# Human validation checklist (Part 15)

Defer to humans only what genuinely needs them: a real Windows host/VM or hardware, firmware,
OOBE/first boot, live tenant interaction, credentials, and production endpoints. Everything
automatable (parse, analyzer, unit/contract tests, fixture checks, byte-level checks, failure
injection) has been run or is honestly reported as not run. "Ready for human" = every remaining
queue item is blocked with reason `gate:human`.

## Preflight (operator, before any run)

- [ ] Sandbox/CI: `python3 -m unittest discover -s tests -v` GREEN; `.\tests\parse-powershell51.ps1`
      and `.\tests\parse-ws2-powershell51.ps1` parse clean on **Windows PowerShell 5.1** (not pwsh 7).
- [ ] Target is disposable: a throwaway VM or test hardware you can reimage. No production endpoints.
- [ ] You control the tenant for ANY enrollment test (a lab Entra/Intune tenant you own). Never test
      against a real attacker tenant.
- [ ] Independent backup / hash of the source ISO and any endpoint you touch.
- [ ] Break-glass: a known local administrator account and the BitLocker recovery key are available.
- [ ] IR plan authorized; forensic preservation done BEFORE WS2 cleanup; out-of-band comms; secrets rotated.

## WS1 — offline image servicing (disposable VM, Windows PowerShell 5.1)

| # | Step | Expected observation | Pass/Fail | Timeout | Abort if | Evidence | Recovery |
|---|------|----------------------|-----------|---------|----------|----------|----------|
| 1 | Parse + Pester (Windows) | No parser/analyzer/Pester errors | Pester green | 15m | Red CI | CI run id | Fix + re-run |
| 2 | Service a COPY of install.wim index | Mount/commit succeeds; source ISO untouched | Committed WIM + SHA-256 | 30m | Mount fails / dirty | `inventory.json`, `ws2-eventlog.jsonl` equivalent | `DISM /Cleanup-Mountpoints`; restore backup |
| 3 | Verify each catalogue value at runtime | `DisableWpbtExecution=1`, `AutoEnrollMDM=0`, `DisableRegistration=1` present in serviced hive via `reg load` + readback | Values present | 10m | Missing | Readback transcript | Re-apply; see runbook |
| 4 | Boot + OOBE | Image boots; OOBE reachable | Boots | 30m | Boot failure | Screenshot/log | Reimage |
| 5 | Confirm GPO/Policies take effect | `rsop.msc` / `gpresult` shows the policies | Applied | 10m | Not applied | GP report | N/A |
| 6 | WPBT | Document firmware/platform limits; test ONLY on hardware known to carry a WPBT payload, if available & authorized | Value present; suppression UNVERIFIED | hw-dependent | No HW | Notes | N/A |

## Enrollment-path attempts (lab tenant you own)

| Path | Blocked? | Honest note |
|------|----------|-------------|
| MDM auto-enroll (GPO) | Expect reduced | Local GPO path only; tenant can still enroll. |
| Settings > Access work or school | Record | WS2 does not block the UI; re-enroll reduction is local-policy only. |
| Company Portal | Record | App-level; out of offline scope. |
| Workplace Join | Expect reduced via `BlockAADWorkplaceJoin=1` | Local trigger only. |
| Autopilot / device preparation | Record | Offline/WS2 cannot change tenant registration. |

## Functionality regression per catalogue category

- [ ] Windows Update works; Store auto-update behavior per `-SkipStoreAutoUpdate`.
- [ ] Sign-in (local + Entra if intended) works; no lockout.
- [ ] Printing, networking, shell folders, scheduled tasks intact.
- [ ] Each `-Skip*` switch leaves its category untouched.

## WS2 — live remediation (lab VM enrolled to YOUR test tenant)

| # | Step | Expected | Pass/Fail | Timeout | Abort if | Evidence | Recovery |
|---|------|----------|-----------|---------|----------|----------|----------|
| 1 | `-Phase Inventory -WhatIf` | Plan to stdout, no writes | No system change | 5m | Writes occur | stdout | Bug; stop |
| 2 | `-Phase Inventory -OutputDirectory` | `inventory.json` + `inventory-report.txt` + eventlog export | Artifacts enumerated | 10m | Throws | Evidence dir | Fix |
| 3 | `-Phase Plan` | `plan.json` + hash; only linked/selected actions `remove` | Correct plan | 5m | Over-broad plan | plan hash | Re-plan |
| 4 | `-Phase Apply -PlanPath -PlanHash -Confirm` | Backups written; selected artifacts removed; `apply-results.json` | Removed set == plan | 15m | Hash mismatch (exit 13) | backups/, results | Rollback |
| 5 | `-Phase Verify` | `removed` count > 0, `unresolved` == 0 (exit 0) | Idempotent on rerun | 10m | unresolved>0 (exit 16) | verify.json | Re-investigate |
| 6 | Idempotence | Re-run Inventory+Plan shows no pending actions | Stable | 10m | New pending | diff | Investigate |
| 7 | Unrelated retained | Unrelated certs/accounts/services untouched | Untouched | 5m | Collateral removal | diff | Restore from backup |
| 8 | `-Phase Rollback` | Re-imported registry/task backups; `restored`>0 (exit 0) | Restored | 10m | failed>0 (exit 17) | rollback log | Manual restore |

## Recovery scenarios (operator drill)

- [ ] Stale DISM mount: `DISM /Cleanup-Mountpoints`; verify no `HKLM\OFFLINE_*` left loaded.
- [ ] Hive unload failure: `reg unload` manually; confirm not loaded before commit.
- [ ] Failed commit: discard; restore from independent `.bak`/`.wim` copy.
- [ ] Firewall rollback (if ever added): `netsh advfirewall import <backup>`.
- [ ] Break-glass access: local admin; BitLocker recovery key.
- [ ] WS2 Apply mistake: run `-Phase Rollback -OutputDirectory <evidence>`; server-side state not restorable locally.
