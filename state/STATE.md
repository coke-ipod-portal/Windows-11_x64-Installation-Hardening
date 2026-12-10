# STATE (digest, overwrite each turn)

- Repo: single-script offline WIM servicer (`WIM-Servicer-0.1.0.ps1`, PS 5.1/Desktop x64) + docs/tests/tools/state. Branch `arena/05c30420-windows-11-x64-installation-ha` @ 797ba0c at T59 intake.
- Mission (B1): offline servicing PoC for Win11 IoT Enterprise LTSC 2024 x64 (build 26100.1742 reference, confirm before relying) — write documented settings, prevent enrollment paths reachable offline, apply sourced privacy/hardening catalogue, preserve functionality; one WIM index; copy+hash+backup+discard+rollback preserved; `-Force` rejected.
- Verified local (T59): `python3 tools/turn_check.py --fast` PASS; `python3 -m unittest discover -s tests -v` PASS (24 tests). `git diff --check` clean. BOM preserved.
- CI on this branch (pre-T59): 48669797137 (797ba0c) SUCCESS; 48669601935 (28cf191) SUCCESS. T59 CI pending push.
- MDM (G2): only evidenced writes are GPO/Policies `AutoEnrollMDM=0` and `DisableRegistration=1` (SOURCED). Direct non-Policies `AutoEnrollMDM` remains BLOCKED(evidence-exhausted, 3 classes). WPBT `DisableWpbtExecution` remains UNVERIFIED (community-consistent), readback≠behavior.
- T58: read-only Winlogon persistence inventory (Shell/Userinit/Taskman) wired before policy writes. T59 (PS1): added read-only LSA SSP/AP persistence inventory (`Get-OfflineLsaPersistenceInventory`, SYSTEM `ControlSet\Control\Lsa` named values Authentication/Notification/Security Packages, data reader, no writes/classification) wired before WPBT write; doc updated.
- Guards/tests added T59: PS harness LSA marker/order+missing-wiring negative control; Python contract validator + positive + removed-wiring negative + metadata-reader negative + harness-marker match. BOM restored after edit_file strip (G-BOM).
- State: QUEUE has 1 blocked item (`SEC-MDM-AUTOENROLL-DIRECTPATH-004`); 34 done archived.
- Anti-thrash: no MDM-path research. T58/T59 are verified PS1 product increments.
- Open blockers (human/authority): no Windows PS/DISM/WIM on sandbox (rungs 1/2/4/5/5b/6 need CI/Windows); no real image/boot/firmware/tenant evidence (rung 7). Direct-path AutoEnrollMDM needs new authoritative Microsoft artifact class.
- Next concrete action: push T59, observe CI on this branch, record result; then pick next G3/G6/G7 increment (e.g. harness+negative-control coverage for RunKey/AppInit/ShellFolder/Certificate inventory lacking harness markers, or another bounded read-only persistence surface).
