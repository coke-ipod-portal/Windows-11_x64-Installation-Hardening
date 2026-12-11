# STATE (digest, overwrite each turn)

- Repo: single-script offline WIM servicer (`WIM-Servicer-0.1.0.ps1`, PS 5.1/Desktop x64) + docs/tests/tools/state. Branch `arena/05c30420-windows-11-x64-installation-ha`.
- Mission (B1): offline servicing PoC for Win11 IoT Enterprise LTSC 2024 x64 (26100.1742 ref) — write documented settings, prevent enrollment paths reachable offline, apply sourced privacy/hardening catalogue; one WIM index; copy+hash+backup+discard+rollback preserved; `-Force` rejected.
- Verified local (T63): `python3 tools/turn_check.py --fast` PASS; `python3 -m unittest discover -s tests -v` PASS (48). `git diff --check` clean.
- CI (latest): 48708136404 (9cf579f, T63 tests) SUCCESS; 48703050112 (2520817, T62 state) SUCCESS.
- MDM (G2): only evidenced writes GPO/Policies `AutoEnrollMDM=0` + `DisableRegistration=1` (SOURCED). Direct non-Policies path BLOCKED(evidence-exhausted, 3 classes). WPBT `DisableWpbtExecution` UNVERIFIED (community-consistent), readback≠behavior.
- Read-only inventory surfaces present (PS1): startup/service/firewall/IFEO/shell-folder/certificate/enrollment/AppInit/RunKey/AutoLogon/Winlogon/LSA/print-monitor/time-provider (+ default-hive candidate metadata). Harness+Python contract coverage now includes enrollment, Winlogon, LSA, print monitor, time provider, RunKey, ShellFolder, Certificate, AppInit, AutoLogon, IFEO.
- Guards/tests: PS harness + Python contract validators + negative controls; BOM guard active (G-BOM).
- State: QUEUE 1 blocked (`SEC-MDM-AUTOENROLL-DIRECTPATH-004`); 38 done archived.
- Anti-thrash: no MDM-path research. No-progress streak reset (T61-T63 produced verified changes).
- Open blockers (human/authority): no Windows PS/DISM/WIM on sandbox; no real image/boot/firmware/tenant evidence (rung 7).
- Next concrete action: add harness+Python contract coverage for remaining uncovered inventory surfaces (firewall rule, service/driver, startup folder, default-hive candidate) as a bounded pair; push+observe CI.
