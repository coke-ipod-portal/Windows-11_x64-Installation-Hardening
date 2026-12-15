# HANDOFF (<=25 lines) — current slice
Branch: arena/303c6ee7-windows-11-x64-installation-ha; base c00ac71c9ee1c4f475d17576c0df2692cc74c906.
Scope: full prompt — single-file WIM-Servicer-0.1.0.ps1 (WS1 outer + nested WS2), Tier B payload
here-string, NVRAM staging, SetupComplete chaining, W3 first-logon opt-in, Default-User hive.
Sandbox Linux x86_64: no powershell/pwsh/Pester/PSScriptAnalyzer/DISM/reg.exe. R0/R3 local (python3
unittest + verify.py); R1/R2/R4/R5/R5b = windows-latest CI only; R7 = human gate. No runtime claims.

DONE Slice 2: shims deleted; tests/docs/verify repointed to canonical script.
DONE Slice 3 (Tier B): New-WimServicerFirstBootPayload + in-file here-string (audit mode,
state.json marker, budget/timeout/1-retry, JSONL+transcript, SetupComplete chain with
.oem.<hash12> preservation + exit /b 0, NVRAM dump-before-delete/readback proof + RestoreNvram);
W3/specialize DeferredBlocked→manifest; 5 claims appended; README payload section + checklist
B9/B10; research/artifact matrices updated; FirstBootPayload.Tests.ps1 wired into CI.
DONE Slice 4 (outer stream): Invoke-Ws1NestedWs2Phases while mount live; 8 phases with the
prompt's 7-code ValidateSet + Rollback after commit/discard; manifest nested_ws2_phases; params
-StageFirstBootPayload/-NvramMode refused by WS2 guard; tests/test_ws1_nesting.py.
DONE Slice 5: target metadata (CurrentVersion values + ntdll PE arch) + Default-User NTUSER.DAT
load/read/unload (flag wired into Mount + cleanup gates), manifest keys target_metadata/
default_user_profile; W3 opt-in -StageFirstLogonTask (task XML UTF-16 + ProgramData marker,
OFFLINE-TASK-REGISTRATION-UNVERIFIED, default NotApplicable/no write); fixed emit splat bug
(emission has no OfflineRecoverySourceAvailable); tests test_target_metadata.py (9) +
test_w3_first_logon.py (10).
Verified local: unittest 346 passed; verify.py 16/1; validate_state OK; diff --check clean.
Backlog closed: -Force = intentional WS1 compat-refusal (kept, WS2 refuses it explicitly);
runtime-gate counter recounts post-filter (+2 tests; 348 green). NOT YET: payload/nesting Pester
UNEXECUTED locally (Windows CI only); R7 = human gates. Next: final review + R7 checklist pass.
