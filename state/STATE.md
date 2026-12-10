# STATE (digest, overwrite each turn)

- Repo: single-script offline WIM servicer (`WIM-Servicer-0.1.0.ps1`, PS 5.1/Desktop x64) + docs/tests/tools/state. Branch `arena/05c30420-windows-11-x64-installation-ha` @ 22d2912 at T58 intake.
- Mission (B1): offline servicing PoC for Win11 IoT Enterprise LTSC 2024 x64 (build 26100.1742 reference, confirm before relying) — write documented settings, prevent enrollment paths reachable offline, apply sourced privacy/hardening catalogue, preserve functionality; one WIM index; copy+hash+backup+discard+rollback preserved; `-Force` rejected.
- Verified local (T58): `python3 tools/turn_check.py --fast` PASS; `python3 -m unittest discover -s tests -v` PASS (20 tests). `git diff --check` clean. BOM preserved.
- CI on this branch (pre-T58): 48668413132 (22d2912) SUCCESS; 48668212982 (88956bf) SUCCESS; 48667306550 (822452f) SUCCESS. T58 CI pending push.
- MDM (G2): only evidenced writes are GPO/Policies `AutoEnrollMDM=0` and `DisableRegistration=1` (SOURCED). Direct non-Policies `AutoEnrollMDM` remains BLOCKED(evidence-exhausted, 3 classes). WPBT `DisableWpbtExecution` remains UNVERIFIED (community-consistent), readback≠behavior.
- T58 product change (PS1): added read-only Winlogon persistence inventory (`Get-OfflineWinlogonPersistenceInventory`, SOFTWARE `Microsoft\Windows NT\CurrentVersion\Winlogon` named values Shell/Userinit/Taskman, data reader, no writes/classification) wired before policy writes. Doc updated.
- Guards/tests added T58: PS harness marker/order+missing-wiring negative control; Python contract validator + positive + removed-wiring negative + metadata-reader negative + harness-marker match; BOM-presence test + stripped-BOM negative control. Ledger TOOL-BOM-STRIP-001 (fp b69a800c19e7, recurrence_count=1).
- State: QUEUE has 1 blocked item (`SEC-MDM-AUTOENROLL-DIRECTPATH-004`); 32 done items archived in `state/QUEUE-ARCHIVE.jsonl` (+T58 pending archive on closeout).
- Anti-thrash: no MDM-path research. T58 is verified product increment on PS1.
- Open blockers (human/authority): no Windows PS/DISM/WIM on sandbox (rungs 1/2/4/5/5b/6 need CI/Windows); no real image/boot/firmware/tenant evidence (rung 7). Direct-path AutoEnrollMDM needs new authoritative Microsoft artifact class.
- Next concrete action: push T58, observe CI on this branch, record result; then pick next G3/G6/G7 increment (e.g. add RunKey/AppInit inventory harness contract+negative control, or another bounded read-only inventory surface with clear safety value).
