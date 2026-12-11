# STATE (digest, overwrite each turn)

- Repo: single-script offline WIM servicer (`WIM-Servicer-0.1.0.ps1`, PS 5.1/Desktop x64) + docs/tests/tools/state. Branch `arena/05c30420-windows-11-x64-installation-ha`.
- Mission (B1): offline servicing PoC for Win11 IoT Enterprise LTSC 2024 x64 (26100.1742 ref) — write documented settings, prevent enrollment paths reachable offline, apply sourced privacy/hardening catalogue; one WIM index; copy+hash+backup+discard+rollback preserved; `-Force` rejected.
- Verified local (T62): `python3 tools/turn_check.py --fast` PASS; `python3 -m unittest discover -s tests -v` PASS (42). `git diff --check` clean.
- CI (latest): 48702901620 (a978793, T62 tests) SUCCESS; 48701050312 (7ec5944, T61 state) SUCCESS.
- MDM (G2): only evidenced writes GPO/Policies `AutoEnrollMDM=0` + `DisableRegistration=1` (SOURCED). Direct non-Policies path BLOCKED(evidence-exhausted, 3 classes). WPBT `DisableWpbtExecution` UNVERIFIED (community-consistent), readback≠behavior.
- Read-only inventory surfaces present (PS1): startup/service/firewall/IFEO/shell-folder/certificate/enrollment/AppInit/RunKey/AutoLogon/Winlogon/LSA/print-monitor/time-provider (+ default-hive candidate metadata). Harness+Python contract coverage now includes enrollment, Winlogon, LSA, print monitor, time provider, RunKey, ShellFolder, Certificate, AppInit.
- Guards/tests: PS harness + Python contract validators + negative controls; BOM guard active (G-BOM).
- State: QUEUE 1 blocked (`SEC-MDM-AUTOENROLL-DIRECTPATH-004`); 37 done archived.
- Anti-thrash: no MDM-path research. No-progress streak reset (T61/T62 produced verified changes).
- Open blockers (human/authority): no Windows PS/DISM/WIM on sandbox; no real image/boot/firmware/tenant evidence (rung 7).
- Next concrete action: next G3/G6/G7 increment — add harness+negative-control coverage for remaining inventory surfaces lacking parity (AutoLogon, IFEO, firewall, service, startup folder, default-hive candidate) OR add a bounded read-only NetSh helper inventory (confirm offline key path evidence before wiring); push+observe CI.
