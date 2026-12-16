# SPEC_WS1: Offline Image Servicing (WS1)

## Architecture

All production PowerShell logic for WS1+WS2 MUST be in WIM-Servicer-0.1.0.ps1. No separate production entry points. Shared helpers are functions inside this file. Tests, catalogues, schemas, docs, CI, fixtures, state files allowed separately. Distinct parameter sets for offline vs live. Tests must prove contexts cannot cross and dot-sourcing does not start an operation or perform writes.

## Scope

Use a trusted servicing host and service ONE operator-selected index of a legitimate Windows 11 x64 install image before first boot. Implement only researched controls for: WPBT execution where target build supports OS-side control; automatic MDM enrollment and Entra ID/Workplace Join via supported local policy; justified privacy/hardening/re-enrollment-reduction catalogue; finite read-only persistence inventory; evidence preservation, verification, commit/discard, rollback, documentation. Never modify source ISO/image. Preserve ordinary functionality where feasible. Never service an image on the suspect endpoint.

## Reference Target

Windows 11 IoT Enterprise LTSC 2024, x64, build 26100.x is an operator assumption (CONFIRMED operator assumption). Read edition/arch/build/UBR/languages/index from actual image via image inspection and offline SOFTWARE hive. Never generalize to another image. Default scope one index; all-index requires explicit expansion. VHD(X)/FFU/firmware/split-WIM/bootable ISO out of scope unless explicitly added.

## Required Pipeline

1. Source validation: record ISO/image path + SHA-256 in operator-controlled evidence. Compare to vendor hash only if operator-supplied or from primary source; otherwise record `no reference hash`, no authenticity claim. Never modify source.

2. Format detection: detect WIM/ESD/split WIM by inspection, not extension. Research supported ESD path. Exporting ESD index to new WIM via DISM is unverified lead until confirmed. Never service ESD in place. Stop with clear error if conversion unsupported/fails. Reject split WIM by default.

3. Working copy: copy/export to dedicated work dir, check free space first, hash source+copy, keep independent backup if requested.

4. Mount: detect/refuse stale mounts, mount only selected index into dedicated empty dir.

5. Offline hives: load SYSTEM, SOFTWARE, Default User NTUSER.DAT under unique temp names. Resolve active ControlSet00N from SYSTEM\Select. Do not assume CurrentControlSet exists offline. Record before/after for every write.

6. Apply: only catalogue entries whose evidence/applicability/default permit. Run each nested WS2 offline adapter, record truthful result.

7. Verify: reread values, independent byte-level check where possible, unload every hive and verify. Failed unload blocks commit.

8. Commit/discard: commit only after all verification passes, else discard explicitly. Verify mount list clean after.

9. Outputs: serviced WIM + SHA-256; evidence manifest (inputs, hashes, catalogue version/hash, per-setting before/after, tool versions, timestamps, verifier output); documentation + residual-risk statement. Never infer bootability/OOBE/runtime effectiveness from serviced WIM alone.

## Settings Catalogue

Schema-validated data-driven JSON or PSD1 with tests. Each row: ID + goal G1-G9; hive + machine/default-user scope; full path/value name/type/data; policy vs preference; purpose; threat + mechanism; limitations/uncovered paths; sources + CLAIMS IDs + evidence labels; verified build/SKU applicability; whether presence before first boot required + why; functionality impact; how to skip; offline + runtime validation; Default on/off/opt-in.

Rules: No deprecated/undocumented/cargo-cult tweaks. "All settings" = researched justified catalogue. Machine policy is not user policy. Default-user changes affect only profiles created afterward. Value under Policies key is not a GPO. Domain GPO/MDM may override local policy. Local policy does not protect against malicious local admin. Separate OOBE/first-boot from later controls. Every category documents what breaks + how to skip. Pin baselines by version/date. Baseline recommendation does not prove applicability to target build.

## Goal Coverage

G1/G8 WPBT; G2 enrollment/registration; G3 finite read-only persistence inventory, never auto-cleaned; G4 network only after semantics research; G5 functionality-impact matrix; G6 preview/discard/backup/rollback; G7 evidence manifest; G9 runbook.

## WPBT

Keep separate: (1) firmware ACPI WPBT table/payload, (2) OS-side setting affecting execution, (3) device-managed UEFI/DFCI (out of scope for offline WIM). Research whether Microsoft documents OS-side control for target build. Research lead only: DisableWpbtExecution, DWORD 1, under active control set Control\Session Manager. Where primary docs don't establish exact name/semantics/target-build behavior: keep UNVERIFIED (community-consistent), ship opt-in off by default, claim only "value present in serviced image", never "WPBT execution prevented". Never invent a WPBT value. Offline edit cannot remove firmware content, ESP bootkits, SPI implants, or already-run payloads. Secure Boot alone does not prove payload benign. Distinguish ESP bootkits, SPI implants, WPBT binaries, legitimate OEM modules.

## Enrollment

Enumerate/research separately: MDM automatic enrollment; Entra ID registration/Workplace Join; Settings Access work or school; Company Portal; app sign-in prompts; Classic Autopilot; Autopilot v2; Autopilot device preparation incl device association/corporate IDs; provisioning packages; GPO-delivered enrollment; leftover enrollment keys/certs.

MDM path: verify exact path/names/types/semantics/build applicability of e.g. Software\Policies\Microsoft\Windows\CurrentVersion\MDM, AutoEnrollMDM, DisableRegistration. Verify exact name/path of any BlockAADWorkplaceJoin-type policy before implementing. Do not add widely repeated non-Policies locations without primary evidence. Reopen current Microsoft Autopilot overview/requirements/comparison/FAQ where available. Offline writes cannot change tenant registration, assignments, hardware hashes, device association, corporate IDs. Inventory provisioning packages, GPO triggers, leftover artifacts in WS1; do not automatically delete. Every control document needs its covered and uncovered paths documented.

Required conclusion: Offline servicing may disable specific local triggers. It cannot guarantee device will never register/join/enroll when tenant/user/provisioning package/domain policy/firmware/online workflow later enables it. Never write "blocks enrollment" without listing covered/uncovered paths.
