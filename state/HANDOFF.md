# HANDOFF (overwrite each turn, <=25 lines)

- Branch: `arena/05c30420-windows-11-x64-installation-ha` @ 28cf191. CI run 48669601935 SUCCESS (portable-tests + parse/malformed-negative-control + Windows fixture green; checkout@v4 Node 20 deprecation warning only).
- Last verified (local, T58): `python3 tools/turn_check.py --fast` PASS; `python3 -m unittest discover -s tests -v` PASS (20). `git diff --check` clean. BOM present.
- T58 slice (PS1 product change): added read-only `Get-OfflineWinlogonPersistenceInventory` (SOFTWARE Winlogon named values Shell/Userinit/Taskman, data reader, no writes/classification) wired before policy writes; doc row added in `docs/offline-inventory-coverage.md`.
- T58 guards: PS harness marker/order + missing-wiring negative control; Python contract validator + positive + removed-wiring negative + metadata-reader negative + harness-marker match; BOM-presence test + stripped-BOM negative control. Ledger TOOL-BOM-STRIP-001 (b69a800c19e7).
- MDM blocker CLOSED (evidence-exhausted): `SEC-MDM-AUTOENROLL-DIRECTPATH-004` blocked (3 source classes). Only evidenced writes: GPO/Policies `AutoEnrollMDM=0` + `DisableRegistration=1`. Do NOT re-search ADMX/templates for direct path without new authoritative artifact class.
- WPBT remains UNVERIFIED (community-consistent) — do not gate destructive default on it; readback!=behavior.
- Active guards: see `state/GUARDS.md` (includes G-BOM: verify BOM after PS1 edits).
- State: QUEUE has 1 blocked item (`SEC-MDM-AUTOENROLL-DIRECTPATH-004`); 33 done archived.
- Next concrete action (first): pick next G3/G6/G7 increment in PS1 (e.g. add read-only Scheduled-Task/RunKey/IFEO hardening or harness+negative-control coverage for another inventory function lacking markers — choose by safety/privacy value). Push+observe CI.
