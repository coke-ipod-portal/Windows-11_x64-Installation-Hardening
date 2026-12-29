# Windows 11 x64 Installation Hardening

> **Experimental — not yet run against a real image.** This repository has never
> serviced a real Windows WIM, booted a serviced image, or touched firmware or a
> tenant. Everything below is machine-verified only at the portable/CI level; real
> execution stays `gate:human`. Do not use it on production media — start with
> [`docs/live-lab-validation-plan.md`](docs/live-lab-validation-plan.md).

**Glossary.** *WS1* = offline image servicing (`OfflineImage` parameter set).
*WS2* = mounted-image inventory → plan → apply → verify → roll back
(`OfflineRemediation` set). *W1 / W2 / W3* = first-boot pre-OOBE, SetupComplete
before first logon, and first-logon windows. *Tier A / B / C* = offline byte-level
writes, staged verification kit, and server-side/out-of-reach state. *R0–R7* =
verification rungs (R0 portable tests … R7 human lab gate). *G1–G9* = the
catalogue's goals. *CRSI / SIM* = the self-improving optimizer under `optimizer/`.
*IR* = incident response. *OOBE* = out-of-box experience. *WHIM* = the mounted image
WS2 inventories and changes.

[![Windows PowerShell 5.1 parse](https://github.com/coke-ipod-portal/Windows-11_x64-Installation-Hardening/actions/workflows/windows-powershell51-parse.yml/badge.svg)](https://github.com/coke-ipod-portal/Windows-11_x64-Installation-Hardening/actions/workflows/windows-powershell51-parse.yml)

Defensive, offline-first hardening for Windows 11 x64 installation images. Think of it
as a way to service an image you don't fully trust yet, without ever modifying the
original in place. Build engineers use it. IR folks use it when they need a mounted
image cleaned up before anyone boots it. Everything ships as one PowerShell file,
`WIM-Servicer-2.0.0.ps1`, plus a data-driven policy catalogue
(`WIM-Servicer-Catalogue.json`, 177 static rows) and the contract tests that keep both
of them honest.

Two workstreams, kept strictly apart:

- **WS1, the `OfflineImage` set (this is the default).** Services one index of a
  Windows 11 x64 `.wim` on a trusted host before first boot. Applies the curated
  offline-policy catalogue: privacy, hardening, Windows Update, the anti-MDM enrollment
  controls. Can also stage a post-setup verification kit. The source image is never
  touched. Every commit runs against a verified working copy.
- **WS2, the `OfflineRemediation` set (offline images only).** Inventory, plan, apply,
  verify, roll back. You name a `.wim` and a new `-WorkingCopyPath`; the script copies
  the image, mounts the copy itself, runs one phase, unloads the hives, and commits
  only a successful authorized Apply. Everything else is discarded, and the source is
  never mounted. The old live-endpoint mode is gone on purpose. No live inventory, no
  endpoint mutation, no live rollback. See `docs/ws2-artifact-matrix.md`.

> **IR WARNING (WS2):** This is not a complete APT response. Use an authorized incident-response plan,
> qualified forensic preservation before cleanup, out-of-band communications, and credential/secret rotation.
> Local inventory may be incomplete or deceived because the endpoint OS may be untrustworthy.
> For suspected nation-state compromise, professional IR escalation and reimaging from trusted media are the
> default recommendation. In-place remediation is a containment stopgap.

WS2 **never** contacts, authenticates to, probes, or modifies tenant / attacker
infrastructure. No tenant IDs, no UPNs, no indicators accepted as parameters. Nowhere.

## Table of contents

- [What this is for](#what-this-is-for)
- [How this repository was made (full disclosure)](#how-this-repository-was-made-full-disclosure)
- [Repository layout](#repository-layout)
- [Prerequisites](#prerequisites)
- [Execution order](#execution-order)
- [Quick start](#quick-start)
  - [One-command verification](#one-command-verification)
- [Parameter reference](#parameter-reference)
  - [Common to both parameter sets](#common-to-both-parameter-sets)
  - [WS1: `OfflineImage`](#ws1-offlineimage)
  - [WS2: `OfflineRemediation`](#ws2-offlineremediation)
- [Usage examples, every scenario](#usage-examples-every-scenario)
  - [WS1 examples](#ws1-examples)
  - [WS2 examples](#ws2-examples)
  - [Post-setup verification examples](#post-setup-verification-examples)
- [Safety contracts (both workstreams)](#safety-contracts-both-workstreams)
- [Exit codes](#exit-codes)
  - [WS1 servicing](#ws1-servicing)
  - [WS2 phases](#ws2-phases)
- [Backup, recovery, and rollback](#backup-recovery-and-rollback)
- [Post-setup verification (Tier B)](#post-setup-verification-tier-b)
- [Nested tiered phase mapping (WS1 outer, WS2 inner)](#nested-tiered-phase-mapping-ws1-outer-ws2-inner)
- [WS1 source validation (Part 11 steps 1-2)](#ws1-source-validation-part-11-steps-1-2)
- [WS1 offline-policy catalogue (data-driven)](#ws1-offline-policy-catalogue-data-driven)
- [What a default run changes](#what-a-default-run-changes)
- [Tests and verification status](#tests-and-verification-status)
- [Honest residual risk](#honest-residual-risk)
- [Deliverables index](#deliverables-index)
- [Consolidated human-validation checklist](#consolidated-human-validation-checklist)

## What this is for

It exists because "just reimage the box" isn't always available, and because registry
values written blind are how half-finished hardening efforts fall apart. Every value
this tool writes shows up with a goal (`G1`–`G9`), a source label, an impact
statement, and a validation method. You can review the whole thing before a single
byte lands in the hives.

What it does:

- Serves a WIM index offline with DISM on an elevated Windows host. Writes go to
  uniquely named offline hive mount points, never the live `HKLM`/`HKCU`.
- Stages a post-setup verification kit (Tier B) if you ask for one. Nothing in it
  runs automatically: you run `Verify-AfterSetup.cmd` after setup (no PowerShell,
  no network) and judge its output on the servicing host. A separate operator-run
  assessment script collects read-only UEFI/NVRAM candidate metadata (v8.0.0
  `SAFE-03`, `DoNotCollect` exclusions, no firmware writes or deletes) on machines
  whose policy permits it.
- Inventories a mounted image read-only: files, offline hives, certificates, tasks,
  provisioning packages, the usual persistence surfaces. Produces a hash-bound plan
  (inventory, component-class registry, and coverage SHA-256).
  Only behind explicit authorization switches does it write the three sourced
  re-enrollment-reduction policy values to the mounted image.
- Emits evidence everywhere. JSON event logs, a JSON-lines evidence manifest that is
  written once and never overwritten, plan and inventory digests, nested WS2 phase
  results with one of eight explicit result codes.

What it doesn't do, and this part matters:

- No live, booted endpoint. WS2 is mounted-image only. That's a design choice, not a
  gap to close later.
- Doesn't unenroll devices, touch tenant state, block network paths, or delete
  attacker artifacts. Readback proves bytes, not behavior. Runtime, boot and firmware
  behavior sit behind the human R7 gate (`docs/human-validation-checklist.md`).
- Doesn't silently write anything questionable. `UNVERIFIED` rows are excluded by
  default. You opt in per row, by name. Blocked rows stay blocked.

## How this repository was made (full disclosure)

**This project was built with [arena.ai](https://arena.ai) Agent Mode.** A human
operator set the direction, reviewed the work, and approved every external
action; an AI coding agent did most of the actual writing of code, tests, and
documentation across many sessions against this GitHub repository. The specific
model is not fixed — Arena assigns an orchestrator per session — so treat every
line here as machine-written under human direction, not as the work of a single
human author. Work ships through pull requests; merging is operator-only.

The `optimizer/` directory implements Continual Recursive Self-Improvement
(CRSI) and Self-Improvement Memory (SIM) as described in:

> Xin Yu et al., *Self-Improvement Memory Enables Continual Recursive
> Self-Improvement*, arXiv:2611.18856v2 (2026).

That optimizer proposes harness edits, screens them with anti-gaming guards,
scores them on disjoint evolve/held-out splits using any LLM backend (or a
deterministic offline mode), and records root causes, rationales, predicted and
observed outcomes in a memory that carries across runs and across models. This
is what makes the work thread- and LLM-agnostic: a brand-new session on any
model can resume exactly where the previous one stopped, because the durable
memory lives in this repository (`state/`), not in any chat. The paper's
Appendix D.2 memory-playbook rules are compiled into every optimizer prompt and
into the generated `state/CONTEXT_PACK.md`.

**What was verified, and what was not — stated plainly:**

- **Machine-verified:** the portable test suite, the malformed-state negative
  controls, and both GitHub Actions runs on every push (Windows PowerShell 5.1
  parser, PSScriptAnalyzer, Pester contracts, preview harness, hive-fixture
  checks) — see [Tests and verification status](#tests-and-verification-status).
- **Not verified:** these sessions never serviced a real Windows image, touched
  an endpoint, firmware, or a tenant. Runtime behavior remains `gate:human` per
  `docs/human-validation-checklist.md`; every claim's evidence label in
  `state/CLAIMS.csv` says exactly what it rests on.
- **Provenance:** every correction, decision, and lesson is append-only in
  `state/LEDGER.jsonl` and summarized in `state/HANDOFF.md`; `AGENTS.md` and
  `docs/thread-agnostic-resume.md` document how any agent or thread picks the
  work up from this repository alone.

## Repository layout

```
WIM-Servicer-2.0.0.ps1        Canonical WS1 + mounted-image-only nested WS2 implementation
                              (single production file; all shared helpers are functions inside it)
WIM-Servicer-Catalogue.json   WS1 static offline-policy catalogue (177 rows, data-driven; see below)
AGENTS.md                     Entry point for AI coding agents: resume + turn protocol, rules
tests/                        Portable Python contract tests + Windows PowerShell parse/Pester harnesses
tools/                        Resume brief, context-pack export, state validators (R0 gates)
optimizer/                    LLM-agnostic CRSI+SIM optimizer (arXiv:2611.18856v2)
docs/                         Scope, coverage matrix, WS2 artifact matrix, runbook, validation checklist
state/                        Durable engineering ledger (HANDOFF, QUEUE, CLAIMS, LEDGER, GUARDS, ...)
```

Cross-reference note: "Part 11" and "Part 13" in headings, prose, source comments,
and test messages are section numbers from the engineering specification this
repository was built against. They are one convention shared by the README, the
source markers, and the contract tests — not dangling references.

## Prerequisites

- **Windows PowerShell 5.1, Desktop edition, elevated.** Run as Administrator on the
  servicing host. PowerShell 7 is not a supported runtime here. The source deliberately
  avoids PS7-only syntax, and CI enforces that.
- **WS1 needs** DISM, which ships with Windows, and a Windows 11 x64 `.wim` you're
  authorized to service. ESD and split-WIM variants are out of scope (see source
  validation below).
- **WS2 needs** DISM and the same kind of `.wim` (usually the one WS1 produced), plus
  free space for one more copy of it. Pass the copy's path with `-WorkingCopyPath`.
  Don't mount anything yourself.
- **Run it from the repository folder**, not from a copied `.ps1`. WS2 reads
  `WIM-Servicer-Catalogue.json`, `catalog\classes.json`, `catalog\probes.json`,
  `catalog\firmware.json`, `state\COVERAGE.json` and `state\CLAIMS.csv` beside the
  script. Plan and Apply refuse without any of them; Inventory needs the two sweep
  files, `catalog\classes.json` and `catalog\probes.json`.
- **Python 3** for the portable test suite. **Pester 5** on Windows for the
  Windows-only parse and runtime harnesses.
- A disposable VM, if you plan to reach the R7 gates. This sandbox and its CI prove
  parsing and contracts, plus synthetic previews. They never prove real-image behavior.

### Windows editions and builds supported

| Target | Status |
|---|---|
| Windows 11 x64, IoT Enterprise LTSC 2024 (reference target) | The intended target of every sourced mapping in the catalogue. Still never run against a real image in this repository — R7 gate. |
| Windows 11 x64, other editions (Pro, Enterprise, Education, Home) | Loadable and serviceable; per-row applicability is `UNVERIFIED` and each row's `applicability` field says so. Edition-specific feature differences are not validated. |
| Windows 11 x64, any build | No build gate: the script does not parse or enforce the target build. Per-row ADMX `supportedOn` is recorded, not enforced. |
| Windows 10, Windows Server, ARM64, x86 | Out of scope. Not validated; do not assume. |

WS2 reads the edition, architecture and build from the image's hives, records them in its
inventory, plan and class report, and warns when the image is not a Windows 11 x64 client.
It does not refuse.

The script prints the DISM index details and warns that it does not validate OS
version, architecture, edition, intended role or policy applicability; it does not
read the image's edition back through DISM at run time, so this table is a
documentation gate, not a runtime one. Every catalogue row repeats the edition/build
caveat in its own `applicability` field.

## Execution order

The order we recommend, with the tier and window each step belongs to:

1. **Preview (WS1, no writes).** `-WhatIf` with a positive `-Index`. You get a
   read-only plan of what would be written.
2. **Rehearsal (WS1).** `-WorkingCopyPath … -Backup -Discard`. Full pipeline against
   a copy, changes thrown away at the end. Cheap confidence.
3. **Commit (WS1, Tier A, window W1).** `-WorkingCopyPath … -Backup -Confirm`.
   Catalogued values land in the offline hives of the working copy.
4. **Optional staging (WS1, Tier B).** Add `-StageFirstBootPayload` to the commit
   run (plus `-NvramMode` if you want firmware observation) and the verification kit
   is written into the mounted image. Nothing is registered to run.
5. **WS2 against that same mount (Tiers A and B, windows W1 and W2).** `Inventory`,
   then `Plan`, review it, `Apply` with the authorizations, `Verify`, `Rollback` if
   needed. Each phase refuses to run without the artifact from the phase before it.
6. **Post-setup verification.** On the set-up machine, from an elevated 64-bit
   Command Prompt, run `Verify-AfterSetup.cmd`, copy the folder it prints to the
   servicing host, and evaluate it with `-VerificationEvidencePath`.
7. **R7.** Boot the serviced image in a lab, work through
   `docs/human-validation-checklist.md`. Nothing in this repo substitutes for that
   step.

## Quick start

WS1. Preview first, then a discard rehearsal against a copy:

```powershell
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WhatIf   # preview, no writes
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\rehearsal.wim -Backup -Discard
```

WS1 again, this time committing for real. Hash-pinned to a vendor-published SHA-256,
with a JSON-lines evidence manifest on the side:

```powershell
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -ReferenceSha256 <64-hex> -EvidenceManifestPath C:\evidence\ws1-manifest.jsonl
```

WS2, against the image WS1 produced. Each run copies the image you name, mounts the
copy, and discards it unless it is a successful authorized Apply. Keep the Plan JSON
and its SHA-256 somewhere safe before you Apply. Apply writes only the curated local
policy rows (plus any plan-bound egress rules and the device-join task disable):

```powershell
.\WIM-Servicer-2.0.0.ps1 -Phase Inventory -ImageFile C:\work\serviced.wim -Index 1 -WorkingCopyPath C:\work\ws2-inventory.wim -WhatIf
.\WIM-Servicer-2.0.0.ps1 -Phase Plan -ImageFile C:\work\serviced.wim -Index 1 -WorkingCopyPath C:\work\ws2-plan.wim -OutputDirectory C:\evidence\ws2
# Apply only after reviewing the generated plan and recording its SHA-256:
.\WIM-Servicer-2.0.0.ps1 -Phase Apply -ImageFile C:\work\serviced.wim -Index 1 -WorkingCopyPath C:\work\hardened.wim -OutputDirectory C:\evidence\ws2 -PlanPath C:\evidence\ws2\ws2-offline-plan.json -PlanHash <sha256> -AuthorizeOfflineApply -AuthorizeOfflinePolicyWrite -OfflineRecoverySourceAvailable -Confirm
.\WIM-Servicer-2.0.0.ps1 -Phase Verify -ImageFile C:\work\hardened.wim -Index 1 -WorkingCopyPath C:\work\ws2-verify.wim -OutputDirectory C:\evidence\ws2
```

Inventory and Plan also sweep the 36 component classes and write
`ws2-class-coverage.json` and `ws2-class-report.md`. Each class is `enumerated`,
`enumerated-partial` or `not-enumerable` with its residuals (not observed is not zero:
firmware variables and the SAM hive are not read). Members are `linked` or
`possibly-linked` only when local organizational identity records support it; the rest
stay `unknown`. Evidence against a link is listed beside it (`conflicting-attribution`):
records naming more than one tenant, or a link that also reaches another management
provider's enrollment. Account, tenant and device identifiers and profile names are
pseudonymized. Proposed actions are review items: Apply does not act on them. The sweep
needs `catalog\classes.json` and `catalog\probes.json` next to the script.

There is no live-endpoint quick start. Live WS2 was deliberately retired. The legacy
compatibility shim `Invoke-EnrollmentRemediation.ps1` and the `src/*.psm1` test shims
went away on 2026-12-15. All production logic lives in `WIM-Servicer-2.0.0.ps1`, and
its `-Phase` mounted-image set is the only way into WS2.

### One-command verification

Run it from the repository root:

```bash
python3 verify.py
```

That runs the complete contract suite and fails closed on any regression. `verify.py`
is read-only with respect to test data. Required deliverables, source encodings,
banned PowerShell 7-only constructs, catalogue validation, Markdown links, state
validation, mutation negative controls, all of it. A Windows PowerShell 5.1 runtime is
optional. When it's missing, the parser, PSScriptAnalyzer, and Pester rungs come back
as `SKIP` rather than counted as passed.

## Parameter reference

Two parameter sets exist, and that's all.
`DefaultParameterSetName = 'OfflineImage'`. Anything from the WS1 table gets rejected
on a WS2 run, and the reverse too. The sets share only `-LogPath`, `-WhatIf`, and
`-Confirm`. Need to hunt down a parameter?

```powershell
Get-Help .\WIM-Servicer-2.0.0.ps1 -Detailed
.\WIM-Servicer-2.0.0.ps1 -?                 # parameter sets and per-parameter help messages
```

### Common to both parameter sets

| Parameter | Type / default | Meaning |
|---|---|---|
| `-LogPath <path>` | string, none | Optional log file path. The console log gets mirrored there. |
| `-WhatIf` | switch | Preview mode. No log, no backup, no working copy, no mount, no directory, no registry writes. WS1 preview also suppresses native DISM entirely and needs an explicit positive `-Index`. WS2 preview exits before hive loading or output-directory creation. |
| `-Confirm` | switch | Prompts before any high-impact change (`ConfirmImpact = 'High'`). Real Apply and commit paths are approval-gated. |
| `-Force` | switch | **Rejected by design.** Throws `-Force is no longer supported: backups are never overwritten…`. Backups are never overwritten. Use a new WIM copy. |

### WS1: `OfflineImage`

Positional: `-ImageFile` (position 0), `-Index` (position 1).

| Parameter | Type / default | Meaning |
|---|---|---|
| `-ImageFile <path>` | string, required for WS1 | The `.wim` file to mount and service. Must exist as a file leaf. |
| `-WorkingCopyPath <path>` | string | New WIM path the script copies the source to and services. The destination must **not** already exist. **Required for every commit and for `-Discard`**, since DISM may mutate mounted WIM metadata. Only `-WhatIf` may omit it. |
| `-CataloguePath <path>` (alias `-CatalogPath`) | string, adjacent default | Custom JSON catalogue. Defaults to `WIM-Servicer-Catalogue.json` next to the script. Must resolve through the FileSystem provider to an existing normal `.json` leaf. |
| `-ClassRegistryPath <path>` | string, adjacent default | Component-class registry JSON (schema `classes/1`, `Id`..`Cnn` rows). Defaults to `catalog\classes.json` next to the script. Must resolve through the FileSystem provider to an existing normal `.json` leaf with `schema: classes/1` and a non-empty unique `Id` set; a failure refuses the run before any write. Its SHA-256, schema and row count are recorded in the evidence manifest (`class_registry_*`). |
| `-Index <n>` | int, `0` | 1-based image index. `0` lists indexes and prompts on real runs. Preview requires a positive index. |
| `-MountDir <path>` | string | Optional mount directory. Must be empty, DISM insists on that. |
| `-ScratchDir <path>` | string | Optional local DISM scratch directory. Also must be empty. |
| `-Backup` | switch | Copy the source WIM to a non-overwriting `.bak` (SHA-256 verified) before modifying anything. Required for commit-capable runs. |
| `-Discard` | switch | Test mode. Runs the full pipeline, then discards the changes instead of committing. |
| `-SkipEdge` | switch | Skip Edge policy rows. |
| `-SkipWindowsAI` | switch | Skip Windows AI policy rows. |
| `-SkipPrivacy` | switch | Skip privacy and telemetry policy rows. |
| `-SkipAntiMDM` | switch | Skip anti-MDM policy rows **and** the built-in Automatic-Device-Join task disable. |
| `-SkipHardening` | switch | Skip hardening policy rows. |
| `-SkipWindowsUpdate` | switch | Skip Windows Update policy rows. |
| `-SkipStoreAutoUpdate` | switch | Omit the Store automatic app-update restriction. An existing policy is not cleared. |
| `-EnableUnverifiedWorkplaceJoinValue` | switch | Opt in to the `UNVERIFIED` `W1-0157` `autoWorkplaceJoin` row. No effectiveness claim is made. Excluded from default runs. |
| `-EnableWorkplacePageHide` | switch | Opt in to writing `hide:ms-settings:workplace` into the machine `SettingsPageVisibility` policy, and only when no such value exists yet. Existing content is never merged or overwritten; a conflict is recorded instead. UI-only page hide, `SOURCED-THIRD-PARTY` (C-0023). |
| `-EgressBlockListPath <path>` | string, none | JSON list of outbound egress block rules (bare IPv4/IPv6 targets plus a required `evidence` field per rule). Absent means zero firewall writes. Each accepted rule becomes one run-tagged `v2.30` outbound `Block` value under `FirewallPolicy\FirewallRules`, written only with `-EvidenceManifestPath` or `-LogPath` set so the pre-write snapshot has somewhere to land. BFE parsing stays an R7 check (C-0022). Also accepted on the `OfflineRemediation` set. |
| `-EnableUnverifiedWpbtValue` | switch | Opt in to writing the `UNVERIFIED` `DisableWpbtExecution` DWORD. Presence does not prove WPBT suppression. The value is not in the catalogue file; it gets written only when this switch is supplied. |
| `-EnableUnsourcedCatalogueRows` | switch | Opt in to the off-by-default rows labelled `VERIFIED-LOCAL` (local observation, no primary-source label on the row). Rows excluded by policy remain blocked. |
| `-EnableStoreAutoUpdateRestriction` | switch | Opt in to Store `AutoDownload=2`. May prevent Store app security updates. |
| `-EnableNetworkProtection` | switch | Opt in to Defender Network Protection block mode (`EnableNetworkProtection=1`). May block legitimate destinations; requires Defender active with real-time protection. Default off; `-SkipHardening` still omits it. |
| `-EnableBlockNtlm` | switch | Opt in to `BlockNTLM=1` (`W1-0095`, category `Compatibility`). **Default off** since the repository review: blocks NTLM on the workstation; confirm nothing you need still uses NTLM. |
| `-EnableCompatibilityPolicies` | switch | Opt in to the `Compatibility` group: `RestrictRemoteClients=1` (`W1-0149`, RPC) and `DisableUserAuth=1` (`W1-0057`, Microsoft account sign-in). **Default off** since the repository review; validate role and account workflows first. |
| `-EnableBiometricPolicy` | switch | Opt in to `Enabled=0` under `Policies\Microsoft\Biometrics` (`W1-0002`): disables Windows Hello biometric sign-in. **Default off** since the repository review. |
| `-EnableRemoteManagementWinRM` | switch | Opt in to the WinRM service hardening group (`W1-0134`–`W1-0144`, category `RemoteManagement`). **Default off** since the repository review; remote-management tooling may stop working. |
| `-DisableRemoteManagementServices` | switch | Opt in (anti-MDM, 20th increment) to setting `Start=4` (`REG_DWORD`) under `SYSTEM\<CS>\Services\<name>` for exactly five presence-guarded services: `WinRM`, `RemoteRegistry`, `PushToInstall`, `CcmExec`, `IntuneManagementExtension` (claims `C-0024`–`C-0027`, `UNVERIFIED` leads). **Default off**: absent services are `NotApplicable` (never an error), a non-numeric existing `Start` is recorded `Blocked`, and a failed readback refuses the commit. WinRM/ConfigMgr/Intune remote tooling stops working after reboot; Microsoft's server guidance says do not disable these services (client/server divergence recorded in `docs/antimdm-scope.md`). Included by `-KitchenSink`. |
| `-SetOobeUnattendAnswers` | switch | Opt in (anti-MDM/anti-consumer OOBE, 21st increment) to writing the OOBE answer children `HideEULAPage`, `HideOEMRegistrationScreen`, `HideOnlineAccountScreens`, `HideWirelessSetupInOOBE` = `true` and `ProtectYourPC` = `3` into `Windows\Panther\unattend.xml` (claim `C-0028`, Microsoft Learn ADK unattend docs). Creates the file when absent; merges only missing children into a validated existing file (existing values are never overwritten; unsafe files are refused); original backed up as `unattend.xml.bak.<sha12>` with hash readback. `HideLocalAccountScreen` is Server-only and never written. **Default off**: OOBE skips those pages, including the online-account prompt; local-account creation stays an operator step (`docs/antimdm-scope.md`). Included by `-KitchenSink`. |
| `-DisableEnrollmentTasks` | switch | Opt in (anti-MDM, 21st increment, extended 24th increment) to disabling every scheduled-task XML under `Windows\\System32\\Tasks\\Microsoft\\Windows\\EnterpriseMgmt` and `Windows\\System32\\Tasks\\Microsoft\\Windows\\EnterpriseMgmtNonCritical` (auto-enrollment schedule plus per-`EnrollmentID` PushLaunch/PushRenewal/Schedule tasks, plus the Config Refresh `Schedule created by dm client to refresh settings` task under the NonCritical node; claims `C-0030`, Microsoft Learn Intune auto-enrollment troubleshooting, and `C-0045`, Microsoft Windows IT Pro Blog Config Refresh task path). Presence-guarded per root: no directory or no files records `NotApplicable`; each file is backed up (`EnrollmentTask-*.xml.bak-<sha12>`), `Settings/Enabled` flipped to `false` with XML re-validation and readback; any `Blocked` file refuses the commit. **Default off**: enrollment-management and Config Refresh tasks stop running (re-enrollment repair flows and MDM policy refresh affected); restore = per-file backup. Included by `-KitchenSink`. |
| `-DisableMdmPlatformServices` | switch | Opt in (anti-MDM, 23rd increment; fourth target added 24th increment) to setting `Start=4` (`REG_DWORD`) under `SYSTEM\\<CS>\\Services\\<name>` for exactly four presence-guarded MDM platform services: `dmwappushservice`, `DmEnrollmentSvc`, `dcsvc`, `OMADMClient` (claims `C-0035`/`C-0036` `SOURCED` MicrosoftDocs service-guidelines table, `C-0037`/`C-0044` `SOURCED-THIRD-PARTY` service names; the MicrosoftDocs table has no `OMADMClient` row, recorded in the `C-0044` limits, and the key is presence-guarded exactly like `dcsvc`). Presence-guarded exactly like `-DisableRemoteManagementServices` (`NotApplicable`/`Blocked`/`NoChange`/`WriteAttempted`/`AppliedOffline`, readback mismatch refuses the commit). **Default off**: MDM/Intune push sync, enrollment activity and OMA-DM client sessions stop after reboot (the intended anti-MDM effect); Microsoft documents `dmwappushservice` as required on client devices, community reports say Windows may revert it to `Manual (Triggered)`, and sysprep flows may need it (recorded in `docs/antimdm-scope.md`). Included by `-KitchenSink`. |
| `-RemoveCompanyPortalAppx` | switch | Opt in (anti-MDM, 23rd increment) to removing provisioned Company Portal app packages with `DISM /Image /Remove-ProvisionedAppxPackage -PackageName:` for `Package Name` prefix `Microsoft.CompanyPortal_` (claims `C-0031`/`C-0038` `SOURCED`, `C-0039` `UNVERIFIED` community-consistent prefix). Requires an evidence directory (`-EvidenceManifestPath` or `-LogPath`): the pre-removal package list is snapshotted (`companyportal-appx-prestate-<runid>.json`), absence is read back with a fresh `/Get-ProvisionedAppxPackages`, and any failed removal refuses the commit. **Default off**: Company Portal is unavailable to new user profiles (per-user registrations untouched); restore = the working copy or re-provision from an operator-retained package source. Included by `-KitchenSink`. |
| `-DisableEnrollmentUriHandler` | switch | Opt in (anti-MDM, 23rd increment) to deleting the machine-side `ms-device-enrollment:` deep-link protocol handler key (`SOFTWARE\Classes\ms-device-enrollment`) from the offline SOFTWARE hive (claims `C-0040` `SOURCED` Microsoft Learn deep-link contract, `C-0041` `SOURCED-THIRD-PARTY` HKCR registration observed). Requires an evidence directory: the whole key tree is snapshotted with a bounded walk (`enrollment-uri-handler-prestate-<runid>.json`), then `reg.exe DELETE /f`, then readback proves key absence (`Blocked` refuses the commit; absent key = `NotApplicable`, never guessed as a manifest-based registration). **Default off**: the built-in enrollment deep link stops launching; Settings/OOBE enrollment paths stay covered by the policy rows. Included by `-KitchenSink`. |
| `-RemoveEnrollmentResidue` | switch | Opt in (anti-MDM, 24th increment) to removing MDM enrollment residue from the offline SOFTWARE hive: canonical-GUID subkey trees (shape `[8,4,4,4,12]`) under `Microsoft\\Enrollments`, `Microsoft\\Enrollments\\Status`, `Microsoft\\EnterpriseResourceManager\\Tracked`, `Microsoft\\PolicyManager\\AdmxInstalled`, `Microsoft\\PolicyManager\\Providers` and `Microsoft\\Provisioning\\OMADM\\Accounts/Logger/Sessions` (claims `C-0042` `SOURCED` Microsoft Learn diagnose-enrollment manual-removal of outdated enrollment entries, `C-0043` `SOURCED-THIRD-PARTY` per-GUID cleanup family with housekeeping preservation). Housekeeping subkeys (`Context`/`Ownership`/`Status`/`ValidNodePaths`) and every non-GUID child are preserved by construction; roots with no GUID child record `NotApplicable`. Requires an evidence directory: every targeted tree is snapshotted (`enrollment-residue-prestate-<runid>.json`), deleted with `reg.exe DELETE /f` per GUID key, and all roots are re-enumerated so any surviving GUID refuses the commit; the OMADM `Logger` `CurrentEnrollmentId` value is removed only when its data matches a GUID deleted in the same run. **Default off**: stale enrollment records that can block re-enrollment are removed; restore = the snapshot JSON or the working copy. Included by `-KitchenSink`. |
| `-RemoveMdmEnrollmentCertificates` | switch | Opt in (anti-MDM, 25th increment) to removing MDM enrollment certificate entries from the offline SOFTWARE hive: entries under the machine and machine-policy `My` and `CA` `SystemCertificates` roots whose **issuer** matches the MDM enrollment CA family (`CN=Microsoft Intune MDM Device CA` or `CN=SC_Online_Issuing`) (claims `C-0046`/`C-0047` `SOURCED` Microsoft Learn disconnect/troubleshooting cert removal, `C-0051` `SOURCED-THIRD-PARTY` MS-Organization-Access preservation, `C-0053` `SOURCED` MS-GPEF Certificate BLOB encoding). Parse-guarded: every entry `Blob` is walked with the MS-GPEF record structure (fallback whole-blob load); entries that cannot be parsed are preserved, never deleted. Requires an evidence directory: matched entries are snapshotted (`mdm-enrollment-certificates-prestate-<runid>.json`, public metadata + DER base64), deleted with `reg.exe DELETE /f` per thumbprint subkey, and all four roots are re-enumerated so any surviving target or issuer-family certificate refuses the commit; zero matches record `NotApplicable`. **Default off**: enrollment-CA certificates are removed while `MS-Organization-Access` and unrelated issuers stay; restore = the snapshot JSON or the working copy; `ProgramData\Microsoft\Crypto` private-key containers are not touched (documented orphaned-key limit). Included by `-KitchenSink`. |
| `-RemoveLegacyMdmResidue` | switch | Opt in (anti-MDM, 25th increment) to removing legacy MDM/Intune agent residue from the offline SOFTWARE hive: delete the `Microsoft\OnlineManagement` tree (claim `C-0048` `SOURCED`), delete the legacy Intune PC-agent MSI product key `Classes\Installer\Products\6985F0077D3EEB44AB6849B5D7913E95` (claim `C-0049` `SOURCED`), and set `MmpcEnrollmentFlag` under `Microsoft\Enrollments` to `0` (claim `C-0050` `SOURCED-THIRD-PARTY`; value-only - the `Enrollments` key and its GUID children are never written here). Presence-guarded per target (absent = `NotApplicable`), bounded snapshot (`legacy-mdm-residue-prestate-<runid>.json`) before any write, `reg.exe DELETE /f` for key targets and `reg.exe ADD REG_DWORD 0` for the flag with before/after readback; zero targets record `NotApplicable`. Provisioning-package stores are out of scope (claim `C-0052`: OOBE always-apply, settings-removal only). **Default off**: legacy agent registration records are removed; restore = the snapshot JSON or the working copy. Included by `-KitchenSink`. |
| `-RemoveDeviceJoinIdentity` | switch | Opt in (anti-MDM, 26th increment) to removing device-join identity residue from the offline hives: presence-guarded delete of exactly four subtrees - `SOFTWARE\Microsoft\Windows\CurrentVersion\CDJ\AAD` (claim `C-0054` `SOURCED` Microsoft hybrid-registration reads), `SOFTWARE\Microsoft\Windows NT\CurrentVersion\WorkplaceJoin` (claim `C-0059` `SOURCED-THIRD-PARTY`), and `SYSTEM\<CS>\Control\CloudDomainJoin\JoinInfo` (claim `C-0058` `SOURCED-THIRD-PARTY`) plus `CloudDomainJoin\TenantInfo` (claim `C-0055` `SOURCED` stale old-tenant AuthCode/AccessToken URLs). The active control set must resolve from the offline SYSTEM hive or the run blocks; the `CDJ` and `CloudDomainJoin` parent keys are never targets. Requires an evidence directory: bounded snapshot (`device-join-identity-prestate-<runid>.json`), `reg.exe DELETE /f` per present subtree, subtree readback refusing survivors; zero targets record `NotApplicable`. **Default off**: join-identity records are removed while parents and unrelated join content stay; restore = the snapshot JSON or the working copy. Included by `-KitchenSink`. |
| `-RemoveAutopilotProfileResidue` | switch | Opt in (anti-MDM, 26th increment) to removing tenant-bound Autopilot profile residue from the offline SOFTWARE hive: values-only delete of exactly the five documented `Microsoft\Provisioning\Diagnostics\AutoPilot` names (`AadTenantId`, `CloudAssignedTenantDomain`, `CloudAssignedTenantId`, `TenantMatched`, `CloudAssignedOobeConfig`; claim `C-0056` `SOURCED` Microsoft troubleshooting value table) with the key itself and the `IsAutopilotDisabled` diagnostic value retained, plus the exact-name staged profile file `Windows\Provisioning\Autopilot\AutopilotConfigurationFile.json` (claim `C-0060` `SOURCED` - Microsoft's own existing-devices task sequence deletes it). Directory components are reparse-point guarded; community-reverse-engineered `AutopilotSettings`/`PolicyCache` surfaces are never deleted. Requires an evidence directory: bounded snapshot (`autopilot-profile-residue-prestate-<runid>.json`), per-value `reg.exe DELETE /v /f`, file delete, readback refusing survivors; zero targets record `NotApplicable`. **Default off**: documented diagnostics and the staged file go; Autopilot registration/assignment unchanged (Tier C); restore = the snapshot JSON or the working copy. Included by `-KitchenSink`. |
| `-RemoveIntuneManagementExtension` | switch | Opt in (anti-MDM, 26th increment) to removing Intune Management Extension agent state from the offline image: the three documented agent directories - `Program Files (x86)\Microsoft Intune Management Extension`, `Program Files\Microsoft Intune Management Extension`, `ProgramData\Microsoft\IntuneManagementExtension` (claim `C-0057` `SOURCED` Microsoft install-path documentation) - plus the `SOFTWARE\Microsoft\IntuneManagementExtension` subtree (claim `WS2-IME-006` `UNVERIFIED community-consistent`, stated as opt-in). Every path component is reparse-point guarded (a link blocks instead of deleting through it); the `IntuneManagementExtension` **service** is written only by `-DisableRemoteManagementServices` and `IMECache` is untouched. Requires an evidence directory: bounded snapshot (`intune-management-extension-prestate-<runid>.json`), `reg.exe DELETE /f` of the subtree plus `Remove-Item` of the directories with readback refusing survivors; zero targets record `NotApplicable`. **Default off**: agent directories and the registry subtree are removed while the service and `IMECache` stay; restore = the snapshot JSON or the working copy. Included by `-KitchenSink`. |
| `-RemoveNetworkResidue` | switch | Opt in (anti-MDM, 27th increment) to removing network profile residue from the offline image: delete WLAN profile XML files under `ProgramData\Microsoft\Wlansvc\Profiles\Interfaces` (claim `C-0061` `SOURCED-THIRD-PARTY` - community and Microsoft-hosted forum documentation of the store path; the source states it is not officially documented), the per-interface `Profiles` registry subtrees under `SOFTWARE\Microsoft\WLansvc\Interfaces` (claim `C-0061`), `NetworkList\Profiles` subkeys (claim `C-0062` `SOURCED-THIRD-PARTY` Microsoft Q&A map) and `rasphone.pbk` at `ProgramData\Microsoft\Network\Connections\Pbk` plus each mounted user profile's `AppData\Roaming\...\Pbk` (claim `C-0063` `SOURCED-THIRD-PARTY`; the Windows-managed `_hiddenPbk` folder is deliberately excluded). Component reparse-point guards; bounded snapshot (file length/SHA-256 plus registry walk) before any write, `reg.exe DELETE /f` per registry target plus `Remove-Item` per file, readback refusing survivors; zero targets record `NotApplicable`. **Machine proxy values are never written** (claim `C-0066` `SOURCED`: Microsoft says do not manually edit the `WinHttpSettings` binary; proxy reset stays a documented runtime operator step). **Default off**: saved Wi-Fi/VPN/dial-up connections and network category metadata are removed; restore = the snapshot JSON or the working copy; saved credentials must be re-entered. Included by `-KitchenSink`. |
| `-RemoveProvisioningPackages` | switch | Opt in (anti-MDM, 27th increment) to removing baked-in provisioning packages from the offline image: delete only `*.ppkg` files under `Recovery\Customizations` and `ProgramData\Microsoft\Provisioning` (claim `C-0052` `SOURCED` - Microsoft documents that the provisioning engine always applies packages persisted in `C:\Recovery\Customizations`, copies acquired packages to `%ProgramData%\Microsoft\Provisioning`, and always applies image-embedded packages during OOBE regardless of signature). Recursive reparse-guarded walks with visit/file caps; extension filter is the target guard (every other file untouched, package contents never opened); bounded snapshot (path/length/SHA-256 per file) before any write, `Remove-Item` per file, readback confirming no `*.ppkg` remains under either root; zero targets record `NotApplicable`. **Default off**: image-embedded provisioning packages are removed so OOBE cannot apply them; factory-reset/OEM customizations carried as ppkgs are lost (restore = the snapshot JSON or the working copy); registered runtime package removal stays the Settings operator step. Included by `-KitchenSink`. |
| `-RemovePolicyTattoo` | switch | Opt in (anti-MDM, 27th increment) to removing applied-policy tattoo records from the offline SOFTWARE hive: delete exactly the `SOFTWARE\Microsoft\PolicyManager\current\device` subtree (claims `C-0064` `SOURCED-THIRD-PARTY` current/providers map, `C-0065` `SOURCED-THIRD-PARTY` community delete-key workaround). Scope-guarded: the `current` parent, `providers` and `AdmxInstalled` remain `-RemoveEnrollmentResidue` scope, `AdmxDefault` is untouched, and `SOFTWARE\Policies` tenant-pushed keys are never auto-deleted (attribution overlap - operator review). Bounded snapshot (`policy-tattoo-prestate-<runid>.json`) before any write, `reg.exe DELETE /f`, readback refusing survivors; zero targets record `NotApplicable`. Bytes-only claim: runtime re-derivation from remaining sources is an R7 observation. **Default off**: records of previously applied policy are removed; restore = the snapshot JSON or the working copy. Included by `-KitchenSink`. |
| `-RemoveEnrollmentTaskCache` | switch | Opt in (anti-MDM, 27th increment) to removing enrollment scheduled-task registry cache entries from the offline SOFTWARE hive: delete the `TaskCache\Tree\Microsoft\Windows\EnterpriseMgmt` and `EnterpriseMgmtNonCritical` subtrees plus every Id-linked canonical-GUID `TaskCache\Tasks\{GUID}` entry (claim `TASKCACHE-STRUCT-001` `SOURCED-THIRD-PARTY` - Microsoft Tarrask analysis documents the Tree `Id`/`Index`/`SD` to `Tasks\{GUID}` pairing). Ids are collected from the Tree walk before any delete (canonical `[8,4,4,4,12]` shape only); bounded snapshot (`enrollment-task-cache-prestate-<runid>.json`) before any write, per-target deletion through the registry API using only delete and read rights (`reg.exe` is refused on TaskCache keys; no ownership or ACL change, never through a registry link), readback refusing survivors; zero targets record `NotApplicable`. Task XML files are **not** written here - execution disable stays `-DisableEnrollmentTasks` scope (`Settings/Enabled=false`); runtime visibility of cacheless task files is an R7 observation (execution stop never relies on this switch). **Default off**: enrollment-task registry residue is removed; restore = the snapshot JSON or the working copy. Included by `-KitchenSink`. |
| `-RemoveTokenCache` | switch | Opt in (anti-MDM, 28th increment) to removing WAM/token-broker cache residue from the offline image: delete per-profile `AppData\\Local\\Microsoft\\TokenBroker\\Cache` `*.tbres` files, the `AppData\\Local\\Microsoft\\OneAuth` and `AppData\\Local\\Microsoft\\IdentityCache` folders, and the bounded `AppData\\Local\\Packages\\Microsoft.AAD.BrokerPlugin_*\\AC\\TokenBroker` subtrees (claims `C-0067` `SOURCED` Microsoft FSLogix broker-directory documentation, `C-0068`/`C-0069`/`C-0070` `SOURCED-THIRD-PARTY` Microsoft Q&A clearing guidance). Component and interior-reparse subtree guards; bounded redacted snapshot (`token-cache-prestate-<runid>.json`: profile/surface/kind/length/last-write only) before any write, `Remove-Item` per target, readback refusing survivors; zero targets record `NotApplicable`. **Never targeted**: the machine `CloudAPCache` (no sourced safe-removal procedure - inventory only), the BrokerPlugin package root, `CloudExperienceHost`, Credential Manager, and any token contents (**never opened, read, hashed or copied**). **Default off**: per-user cached sign-in state is removed and is **not restorable** (caches regenerate; users re-authenticate; restore = the working copy). Included by `-KitchenSink`. |
| `-ExportCompressedCopy` | switch | Opt in (spec section 3 step 12, 21st increment) to exporting the committed servicing result to a sibling `*-compressed.wim` with `DISM /Export-Image /Compress:Max /CheckIntegrity`, logging size and SHA-256. Additive only: the committed image is never modified, an existing destination is refused (never overwritten), a failed export leaves the committed copy intact, and the export runs only on the commit path. **Default off** (disk-cost opt-in). Included by `-KitchenSink`. |
| `-EnableNoAutoReboot` | switch | Opt in to `NoAutoRebootWithLoggedOnUsers=1` (`W1-0131`). **Default off** since the repository review. |
| `-AllowTelemetryValue <0\|1\|3>` | int, `0` | AllowTelemetry value (ValidateSet 0, 1, 3). |
| `-DODownloadMode <0\|1\|2\|3\|99\|100>` | int, `0` | Delivery Optimization mode. `0` means HTTP only. |
| `-DeferFeatureDays <0-365>` | int, `30` | Feature-update deferral in days. |
| `-DeferQualityDays <0-30>` | int, `0` | Quality-update deferral in days. |
| `-TargetReleaseVersionInfo <string>` | string, none | Optional feature-update pin, e.g. `24H2`. The value is written as given; the format is not validated (operator decision). |
| `-ReferenceSha256 <64-hex>` | string, none | Expected SHA-256 of the source image. Supply it and a mismatch refuses to service the image. |
| `-EvidenceManifestPath <path>` | string, none | JSON-lines evidence manifest (Part 11 step 9). Reserved with `CreateNew`, so it is written once and never overwritten. Emitted only on non-`-WhatIf` runs. |
| `-StageFirstBootPayload` | switch | Stage the post-setup verification kit into the mounted image during a real WS1 apply. Registers nothing to run. Default off. |
| `-NvramMode <Off\|Inventory\|RecoveryAssessment\|Compare\|VerifyLifecycle>` | string, `Off` | Read-only UEFI/NVRAM evidence mode (v8.0.0 `SAFE-03`) used with `-StageFirstBootPayload`. Payload never calls firmware write APIs or undocumented NT enumeration. `Off` disables firmware steps; `Inventory` records `CandidateListOnly` metadata with `DoNotCollect` exclusions, labelled by the payload's `-ObservationEpoch` (for example `PostRestart`; default `InitialObservation`); `RecoveryAssessment` also records recovery requirements for each variable that run observed (`EvidenceSnapshotOnly`; nothing is restored); `Compare` verifies snapshot SHA-256 and target identity; `VerifyLifecycle` classifies pre/post states after authorized Tier C release. |
| *(Retired in 1.0.0 / v8.0.0 `SAFE-03`)* | — | `-ConfirmNvramAggressiveDeletion`, `-NvramMode EnrollmentOnly`, `-NvramMode Aggressive`, `-RestoreNvram`, and `-RepairBoot` were removed. See [`docs/firmware-v5-migration-and-lifecycle.md`](docs/firmware-v5-migration-and-lifecycle.md). |
| `-DeleteDeviceLinkFirmware` | switch | Amendment 004: stage guarded deletion of Autopilot Device Link and FORCED_NETWORK_FLAG UEFI variables into the first-boot payload. Requires `-StageFirstBootPayload`, `-AuthorizeFirmwareDelete` and `-FirmwareDeleteScope`. Runs on the target device only, never on the servicing host. The on-target executor is not implemented yet (its step reports `blocked`). |
| `-AuthorizeFirmwareDelete` | switch | Explicit authority for `-DeleteDeviceLinkFirmware`. `-KitchenSink` never supplies it. |
| `-FirmwareDeleteScope` | string[] | Exact allow-list names to delete (for example `DeviceLinkId`, `FORCED_NETWORK_FLAG`). Unknown, duplicate or mis-cased names are refused. |
| `-KitchenSink` | switch | Convenience meta-switch: enables **every non-mutually-exclusive explicit opt-in** in one flag — the reversible capability switches (`-Backup`, `-EnableWorkplacePageHide`, `-EnableStoreAutoUpdateRestriction`, `-EnableNetworkProtection`, `-DisableRemoteManagementServices`, `-SetOobeUnattendAnswers`, `-DisableEnrollmentTasks`, `-DisableMdmPlatformServices`, `-RemoveCompanyPortalAppx`, `-DisableEnrollmentUriHandler`, `-RemoveEnrollmentResidue`, `-RemoveMdmEnrollmentCertificates`, `-RemoveLegacyMdmResidue`, `-RemoveDeviceJoinIdentity`,
`-RemoveAutopilotProfileResidue`, `-RemoveIntuneManagementExtension`, `-RemoveNetworkResidue`, `-RemoveProvisioningPackages`, `-RemovePolicyTattoo`, `-RemoveEnrollmentTaskCache`, `-RemoveTokenCache`, `-ExportCompressedCopy`), the default-off catalogue gates (`-EnableBlockNtlm`, `-EnableCompatibilityPolicies`, `-EnableBiometricPolicy`, `-EnableRemoteManagementWinRM`, `-EnableNoAutoReboot`), the unverified options (`-EnableUnverifiedWpbtValue`, `-EnableUnverifiedWorkplaceJoinValue`, `-EnableUnsourcedCatalogueRows`; rows keep their evidence labels and limitations), and the destructive-write capabilities (`-StageFirstBootPayload`, `-StageFirstLogonTask`, `-NvramMode Inventory` (read-only firmware observation under v8.0.0 `SAFE-03`). Never set: `Skip*` scope reducers (any operator-supplied `Skip*` still wins at catalogue-filter time), `-Discard` (mode selector), `-Force` (rejected), `-SkipVerification` (weakens verification), WS2-set parameters (`-Phase`/`-PlanPath`/authorizations/risk-gate), and operator-supplied value parameters (`-EgressBlockListPath` — values are never invented). The expansion is disclosed in the run log and fills only flags you did not name: an explicit `-<name>:$false` alongside `-KitchenSink` opts that one out, and an explicit `-NvramMode:<value>` keeps your mode. It also satisfies the commit-time `-Backup` requirement. Default off; preview with `-WhatIf` first. |
| `-SkipVerification` | switch | Skips post-write verification **only in a discard rehearsal**. A commit with this switch is refused. |
| `-Force` | switch | Rejected, see the common table. |

### Verification: `VerificationEvidence`

| Parameter | Type | Meaning |
|-----------|------|---------|
| `-VerificationEvidencePath <dir>` | string, required | Folder written by `Verify-AfterSetup.cmd`. Read-only; no mount, no elevation. |
| `-VerificationReportPath <file>` | string | Optional JSON report; an existing file is never overwritten. |

### WS2: `OfflineRemediation`

| Parameter | Type / default | Meaning |
|---|---|---|
| `-ImageFile <path.wim>` | string, **mandatory** | The image to work from. Never mounted or changed. For Verify it is the committed copy from Apply; for Rollback it is Apply's source. |
| `-Index <n>` | int, **mandatory** | Image index to service. |
| `-WorkingCopyPath <path.wim>` | string | A new `.wim` in an existing folder. The run copies the image here and mounts the copy. Required for every phase but Rollback; an existing file is refused. |
| `-MountDir <path>` | string, temp folder | Mount folder. Must be empty, or not exist yet. |
| `-Discard` | switch | Apply rehearsal: run Apply, then discard instead of committing. |
| `-ReferenceSha256 <64-hex>` | string, none | Expected SHA-256 of `-ImageFile`; a mismatch refuses the run. |
| `-Phase <Inventory\|Plan\|Apply\|Verify\|Rollback>` | string, **mandatory** | Which phase to run. Only a successful Apply commits. |
| `-OutputDirectory <path>` | string | Where inventory, plan and apply evidence lands. Required for Apply, Verify and Rollback (the Apply folder). Must not be inside a Windows image. Existing evidence is never overwritten. |
| `-PlanPath <path>` | string | Path to the reviewed Plan JSON. Required for Apply. A plan is usable for 30 days and allows one commit attempt. |
| `-PlanHash <64-hex>` | string | Expected SHA-256 of that plan. Verified before the plan is parsed. Required for Apply. |
| `-OfflineRecoverySourceAvailable` | switch | Your acknowledgment that an independently verified recovery source exists for the image. Required before a real Apply unless you override it. |
| `-RiskGateOverride` | switch | Acknowledged override path around the recovery-source gate. |
| `-RiskGateOverrideReason <AuthorizedIRPlan\|DisposableLab\|OtherDocumentedReason>` | string | Mandatory category when `-RiskGateOverride` is used. The override is refused without it. |
| `-InventoryPath <path>` | string | Declared on this parameter set for interface stability. The current offline implementation does not read it. Don't rely on it. |
| `-SkipCertificateInventory` | switch | Skips the offline certificate-store walk during Inventory. Faster, narrower. |
| `-AuthorizeOfflineApply` | switch | First of the two mandatory Apply authorizations. Authorizes the offline Apply of selected re-enrollment-reduction values to the mounted image. |
| `-AuthorizeOfflinePolicyWrite` | switch | Second mandatory Apply authorization. Authorizes writing the sourced policy values to the mounted image. Both switches are required together. Apply records them in `ws2-offline-approval.json` as an authorization for this plan that lasts at most 12 hours. |
| `-EgressBlockListPath <path>` | string, none | Same egress block list as the WS1 set. At Plan time the validated rules are embedded in the hash-bound plan; Apply writes exactly those rules, Verify rereads them (run tags normalized across invocations), and a list that disagrees with the reviewed plan is refused. |

## Usage examples, every scenario

All of these assumes an elevated Windows PowerShell 5.1 session in the repository
directory. `<64-hex>` and `<sha256>` are placeholders for real hex strings.

### WS1 examples

**1. Find your parameters**

```powershell
Get-Help .\WIM-Servicer-2.0.0.ps1 -Detailed
```

**2. List the indexes in a WIM (real run; index 0 lists and prompts)**

```powershell
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 0
```

**3. Full preview. No writes, no DISM, no log files.**

```powershell
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WhatIf
```

**4. Preview with a custom catalogue and a log path**

```powershell
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -CataloguePath C:\work\catalogue.json -LogPath C:\logs\ws1-preview.log -WhatIf
```

**5. Discard rehearsal. Backup, working copy, changes thrown away.**

```powershell
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\rehearsal.wim -Backup -Discard
```

**6. Real commit. Working copy, backup, approval prompt.**

```powershell
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -Confirm
```

**7. Hash-pinned commit. Refuses to service an image whose SHA-256 doesn't match.**

```powershell
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -ReferenceSha256 <64-hex>
```

**8. Commit with a JSON-lines evidence manifest. Written once, never overwritten.**

```powershell
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -EvidenceManifestPath C:\evidence\ws1-manifest.jsonl
```

**9. Custom mount and scratch directories**

```powershell
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -MountDir C:\mount\wim -ScratchDir C:\scratch\dism
```

**10. Skip a category. Each `-Skip*` switch pulls its rows out of the run.**

```powershell
# Skip Edge policies only:
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -SkipEdge
# Skip Windows AI policies only:
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -SkipWindowsAI
# Skip privacy/telemetry policies only:
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -SkipPrivacy
# Skip anti-MDM policies only:
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -SkipAntiMDM
# Skip hardening policies only:
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -SkipHardening
# Skip Windows Update policies only:
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -SkipWindowsUpdate
# Omit the Store auto-update restriction (existing policy untouched):
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -SkipStoreAutoUpdate
```

**11. Stack a few skips at once**

```powershell
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -SkipEdge -SkipWindowsAI -SkipPrivacy -SkipAntiMDM
```

**12. Tunables. Telemetry, delivery optimization, deferrals, update pin.**

```powershell
# AllowTelemetry=1 (ValidateSet is 0, 1, or 3; default 0):
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -AllowTelemetryValue 1
# Delivery Optimization mode 99 (ValidateSet 0,1,2,3,99,100; default 0):
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -DODownloadMode 99
# 45-day feature deferral, 7-day quality deferral, pinned to 24H2:
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -DeferFeatureDays 45 -DeferQualityDays 7 -TargetReleaseVersionInfo 24H2
```

**13. Opt-ins. Unverified and unsourced rows stay off unless you ask by name.**

```powershell
# Opt in to the UNVERIFIED WPBT value (presence ≠ suppression proof):
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -EnableUnverifiedWpbtValue
# Opt in to the UNVERIFIED autoWorkplaceJoin row (W1-0157):
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -EnableUnverifiedWorkplaceJoinValue
# Opt in to the off-by-default VERIFIED-LOCAL rows (policy-excluded rows remain blocked):
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -EnableUnsourcedCatalogueRows
# Opt in to Store AutoDownload=2 (may prevent Store app security updates):
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -EnableStoreAutoUpdateRestriction
# All four together. Each one is an explicit, logged operator decision:
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -EnableUnverifiedWpbtValue -EnableUnverifiedWorkplaceJoinValue -EnableUnsourcedCatalogueRows -EnableStoreAutoUpdateRestriction
```

**14. Discard rehearsal that skips post-write verification. Commit is refused with
this switch.**

```powershell
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\rehearsal.wim -Backup -Discard -SkipVerification
```

**15. `-Force` gets rejected. Backups are never overwritten.**

```powershell
# Throws immediately; shown here so the refusal is recognizable:
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -Force
```

**16. Stage the verification kit during a real commit (Tier B)**

```powershell
# Default NVRAM mode (Off — firmware steps skipped):
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -StageFirstBootPayload
# Read-only UEFI/NVRAM candidate inventory (v8.0.0 SAFE-03; DoNotCollect enforced):
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -StageFirstBootPayload -NvramMode Inventory
# Preview of a staging run: prints the plan, writes nothing:
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -StageFirstBootPayload -WhatIf
# Discard run: staging is recorded NotApplicable (it would be discarded with the changes):
.\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\rehearsal.wim -Backup -Discard -StageFirstBootPayload
```

**17. Kitchen sink. Every WS1 switch class on one annotated run.**

```powershell
.\WIM-Servicer-2.0.0.ps1 `
  -ImageFile C:\images\install.wim `            # source (never modified in place)
  -Index 1 `                                     # target index
  -WorkingCopyPath C:\work\serviced.wim `        # mandatory for any commit
  -Backup `                                      # .bak of source, hash-verified
  -CataloguePath C:\work\catalogue.json `        # custom catalogue (or omit for shipped 177 rows)
  -MountDir C:\mount\wim -ScratchDir C:\scratch\dism `
  -ReferenceSha256 <64-hex> `                    # refuse on source hash mismatch
  -EvidenceManifestPath C:\evidence\ws1-manifest.jsonl `
  -SkipEdge -SkipWindowsAI `                     # category skips (any subset)
  -AllowTelemetryValue 0 -DODownloadMode 0 `     # tunables at their defaults
  -DeferFeatureDays 30 -DeferQualityDays 0 `
  -StageFirstBootPayload -NvramMode Inventory `
  -LogPath C:\logs\ws1-run.log `
  -Confirm
```

**17b. The maximum-scope opt-in half of example 17 in one flag.** `-KitchenSink`
enables every non-mutually-exclusive explicit opt-in: the reversible capability
switches (`-Backup`, `-EnableWorkplacePageHide`, `-EnableStoreAutoUpdateRestriction`,
`-EnableNetworkProtection`, `-DisableRemoteManagementServices`, `-SetOobeUnattendAnswers`,
`-DisableEnrollmentTasks`, `-DisableMdmPlatformServices`, `-RemoveCompanyPortalAppx`,
`-DisableEnrollmentUriHandler`, `-RemoveEnrollmentResidue`, `-RemoveMdmEnrollmentCertificates`, `-RemoveLegacyMdmResidue`, `-RemoveDeviceJoinIdentity`,
`-RemoveAutopilotProfileResidue`, `-RemoveIntuneManagementExtension`, `-RemoveNetworkResidue`, `-RemoveProvisioningPackages`, `-RemovePolicyTattoo`, `-RemoveEnrollmentTaskCache`, `-RemoveTokenCache`, `-ExportCompressedCopy`), the default-off catalogue gates (`-EnableBlockNtlm`,
`-EnableCompatibilityPolicies`, `-EnableBiometricPolicy`,
`-EnableRemoteManagementWinRM`, `-EnableNoAutoReboot`), the unverified options
(`-EnableUnverifiedWpbtValue`, `-EnableUnverifiedWorkplaceJoinValue`,
`-EnableUnsourcedCatalogueRows` — rows keep their evidence labels and limitations),
and the image-writing capabilities (`-StageFirstBootPayload`, `-NvramMode Inventory`). It never sets `Skip*`, `-Discard`, `-Force`, or `-SkipVerification`,
never touches WS2-set parameters, and never invents operator-supplied values such
as `-EgressBlockListPath` (full rules in the parameter table). Category skips stay
individual flags; any `Skip*` you pass yourself still wins at catalogue-filter time,
an explicit `-<name>:$false` opts one enabled flag back out, and an explicit
`-NvramMode:<value>` keeps your mode. Preview first:

```powershell
.\WIM-Servicer-2.0.0.ps1 `
  -ImageFile C:\images\install.wim `
  -Index 1 `
  -WorkingCopyPath C:\work\serviced.wim `
  -CataloguePath C:\work\catalogue.json `
  -MountDir C:\mount\wim -ScratchDir C:\scratch\dism `
  -ReferenceSha256 <64-hex> `
  -EvidenceManifestPath C:\evidence\ws1-manifest.jsonl `
  -KitchenSink `                            # every non-mutually-exclusive opt-in (see 17b)
  -LogPath C:\logs\ws1-run.log `
  -Confirm
```

### WS2 examples

There are four gates before Apply will run: plan hash, the component-class
registry / coverage bindings, authorization switches, and the recovery
acknowledgment. Miss one and it stops with a clear exit code.

**18. Inventory, preview first. Nothing is read from the image, mounted or written.**

```powershell
.\WIM-Servicer-2.0.0.ps1 -Phase Inventory -ImageFile C:\work\serviced.wim -Index 1 -WorkingCopyPath C:\work\ws2-inventory.wim -WhatIf
```

**19. Inventory, real run: copy, mount, read, discard**

```powershell
.\WIM-Servicer-2.0.0.ps1 -Phase Inventory -ImageFile C:\work\serviced.wim -Index 1 -WorkingCopyPath C:\work\ws2-inventory.wim -OutputDirectory C:\evidence\inventory
```

**20. Inventory without certificate stores. Narrower, faster.**

```powershell
.\WIM-Servicer-2.0.0.ps1 -Phase Inventory -ImageFile C:\work\serviced.wim -Index 1 -WorkingCopyPath C:\work\ws2-inventory2.wim -OutputDirectory C:\evidence\inventory2 -SkipCertificateInventory
```

**21. Your own mount folder, and a pinned source hash**

```powershell
.\WIM-Servicer-2.0.0.ps1 -Phase Inventory -ImageFile C:\work\serviced.wim -Index 1 -WorkingCopyPath C:\work\ws2-inventory3.wim -MountDir C:\mount\ws2 -ReferenceSha256 <64-hex>
```

**22. Plan. Bound to the source image hash and index, the inventory, the
component-class registry, and the coverage record.**

```powershell
.\WIM-Servicer-2.0.0.ps1 -Phase Plan -ImageFile C:\work\serviced.wim -Index 1 -WorkingCopyPath C:\work\ws2-plan.wim -OutputDirectory C:\evidence\ws2
```

**23. Apply, the full authorization chain. Review the plan and record its SHA-256
first. A successful run commits `hardened.wim`.**

```powershell
.\WIM-Servicer-2.0.0.ps1 -Phase Apply -ImageFile C:\work\serviced.wim -Index 1 -WorkingCopyPath C:\work\hardened.wim -OutputDirectory C:\evidence\ws2 -PlanPath C:\evidence\ws2\ws2-offline-plan.json -PlanHash <sha256> -AuthorizeOfflineApply -AuthorizeOfflinePolicyWrite -OfflineRecoverySourceAvailable -Confirm
```

The plan's `PlanCore` lists each change with the value it found and the value it
will write. Apply rebuilds that PlanCore from the mounted image before it writes
anything, and refuses if it differs. It saves `ws2-offline-approval.json` (PlanCore
digest, risk decision, authorization) with the other evidence. Just before a
commit it records the plan as used in two places: `ws2-offline-plan.json.consumed.json`
next to the plan, and `%ProgramData%\WimServicer\ws2-consumed` on the servicing host,
which also refuses a copy of the plan. Run Plan again before committing another copy.
A `-Discard` rehearsal doesn't use the plan up. A plan moved to another host without
its `.consumed.json` isn't recognized there. These records aren't signed: they stop
stale or repeated use by mistake, not someone who can edit your evidence folder or
ProgramData.

**24. Apply rehearsal with a categorized risk-gate override: everything runs,
nothing is committed**

```powershell
.\WIM-Servicer-2.0.0.ps1 -Phase Apply -ImageFile C:\work\serviced.wim -Index 1 -WorkingCopyPath C:\work\rehearsal.wim -OutputDirectory C:\evidence\rehearsal -PlanPath C:\evidence\ws2\ws2-offline-plan.json -PlanHash <sha256> -AuthorizeOfflineApply -AuthorizeOfflinePolicyWrite -RiskGateOverride -RiskGateOverrideReason DisposableLab -Discard -Confirm
# Valid -RiskGateOverrideReason values: AuthorizedIRPlan | DisposableLab | OtherDocumentedReason
# (omitting the reason is refused; so is -RiskGateOverride without the category)
```

**25. Verify. Point it at the committed image and the Apply evidence folder.**

```powershell
.\WIM-Servicer-2.0.0.ps1 -Phase Verify -ImageFile C:\work\hardened.wim -Index 1 -WorkingCopyPath C:\work\ws2-verify.wim -OutputDirectory C:\evidence\ws2
```

**26. Rollback. Checks the recorded source and tells you what to use; mounts
nothing.**

```powershell
.\WIM-Servicer-2.0.0.ps1 -Phase Rollback -ImageFile C:\work\serviced.wim -Index 1 -OutputDirectory C:\evidence\ws2
```

**27. What each WS2 phase refuses without**

```powershell
# Apply without PlanPath+PlanHash, or with a plan for another image or index: exit 12.
# Apply with a wrong -PlanHash: exit 13.
# Apply with a plan older than 30 days, one already used for a commit attempt, or one
#   whose PlanCore no longer matches the image: exit 12. Run Plan again.
# Plan (exit 18) or Apply (exit 12) when a claim behind a change is past its recheck date.
# Apply without both authorization switches: exit 12.
# Verify or Rollback without the Apply record (ws2-offline-transaction.json): exit 12.
# A WorkingCopyPath that already exists, or a MountDir that is non-empty or still listed
#   by DISM as mounted, or too little free space for the working copy: exit 10.
```

### Post-setup verification examples

**28. Stage the kit against an already-mounted image. High-impact confirmation.**

```powershell
# From a dot-sourced or child-process context on the servicing host:
$r = New-WimServicerFirstBootPayload -ImageRoot C:\mount\whim `
     -VerifyValues @(@{ Path='SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM'; Name='AutoEnrollMDM'; Data=0 }) `
     -Confirm
$r.VerifyCmdPath
```

**29. Verify a set-up machine, then judge the result on the servicing host.**

```bat
:: On the target, elevated 64-bit Command Prompt. /audit prints the commands only.
C:\Windows\Setup\Scripts\WimServicer\Verify-AfterSetup.cmd
```

```powershell
# On the servicing host, after copying the folder the collector printed:
.\WIM-Servicer-2.0.0.ps1 -VerificationEvidencePath D:\evidence\verify-1234 -VerificationReportPath D:\evidence\verify-1234.json
```

**30. Compare read-only firmware observations (`-NvramMode Compare`)**

```powershell
# Generic NVRAM write-back (-RestoreNvram) was retired in 1.0.0 per v8.0.0 SAFE-03.
# WimServicer-FirstBoot.ps1 -NvramMode Inventory -ObservationEpoch PostRestart -Config <config>
# WimServicer-FirstBoot.ps1 -NvramMode Compare -BaselineObservation <a.json> -BaselineObservationHash <sha256> -CurrentObservation <b.json> -CurrentObservationHash <sha256>
# Add -PriorObservation <older.json> -PriorObservationHash <sha256> to report variables that came back.
```

## Safety contracts (both workstreams)

### Preview, confirmation, and force

- `-WhatIf` performs **no** log, backup, working-copy, mount, directory, or registry
  writes. WS1 preview suppresses native DISM entirely and requires an explicit
  positive `-Index`. Native index and metadata validation gets deferred to real
  servicing (`VERIFIED-LOCAL`: source/portable; Windows runtime unexecuted).
  Mounted-image WS2 preview exits before hive loading or output-directory creation.
- `-Force` is **rejected**. Backups are never overwritten.

### Working copy and backup

- A commit-capable run requires `-Backup`. The servicing target gets a
  non-overwriting `.bak` copy whose SHA-256 is verified before mounting. `-WhatIf` and
  `-Discard` don't need a backup, they don't commit image changes.
- Every commit requires `-WorkingCopyPath C:\work\serviced.wim`;
  in-place source-image commits are refused. The path is also required for
  `-Discard`, because DISM may mutate mounted WIM metadata. Only `-WhatIf` may omit
  it. Once `ShouldProcess` approves, the script copies the source to a new `.wim`
  path (existing destinations are refused), verifies its SHA-256 against the source,
  then mounts only the copy. Before approval it checks that the destination volume
  has at least the source WIM's current byte length free. That minimum covers copy
  capacity only, not DISM mount and scratch space. The manifest identifies
  `source_image_file` separately from the servicing `image_file`. Reparse-point
  directories in the working-copy destination's ancestor chain get rejected. The
  script does not prove physical-volume identity, and it doesn't resolve all aliases
  either, mapped drives for example. Use distinct normal local paths. Keep
  independent recovery media.
- Every destructive change is backed up first and is idempotent where feasible.

### Offline hive safety

- The opt-in `-SetOobeUnattendAnswers`, `-DisableEnrollmentTasks` and
  `-ExportCompressedCopy` (21st increment) are covered by
  [`docs/antimdm-artifact-dossier.md`](docs/antimdm-artifact-dossier.md); OOBE
  screen suppression and enrollment-task non-execution are R7 observations.
- The opt-in 23rd/24th-increment writers — `-DisableMdmPlatformServices`
  (four service `Start=4` writes incl. `OMADMClient`), `-RemoveCompanyPortalAppx`
  (DISM removal of `Microsoft.CompanyPortal_*` provisioned packages),
  `-DisableEnrollmentUriHandler` (`reg.exe DELETE` of
  `SOFTWARE\Classes\ms-device-enrollment`), `-RemoveEnrollmentResidue`
  (canonical-GUID `reg.exe DELETE` across the eight enrollment-residue roots),
  `-RemoveMdmEnrollmentCertificates` (issuer-family certificate `reg.exe DELETE`
  under the four `SystemCertificates` `My`/`CA` roots) and `-RemoveLegacyMdmResidue`
  (`OnlineManagement`/legacy-MSI `reg.exe DELETE` plus `MmpcEnrollmentFlag = 0`) —
  are default-off, disclosed under `-WhatIf`, expanded by `-KitchenSink`,
  refused by WS2, and covered by
  [`docs/antimdm-artifact-dossier.md`](docs/antimdm-artifact-dossier.md)
  records `AM-069`–`AM-077`. Readback proves bytes/absence only; runtime
  non-start, non-launch, Company Portal non-availability and re-enrollment
  unblocking are R7 observations.
- The opt-in 26th-increment writers — `-RemoveDeviceJoinIdentity` (four
  presence-guarded join-identity subtree `reg.exe DELETE`s with the `CDJ` and
  `CloudDomainJoin` parents never targeted), `-RemoveAutopilotProfileResidue`
  (values-only delete of the five documented `Diagnostics\AutoPilot` names
  plus the exact-name staged `AutopilotConfigurationFile.json`) and
  `-RemoveIntuneManagementExtension` (the three documented agent directories
  plus the `SOFTWARE\Microsoft\IntuneManagementExtension` subtree; the
  service and `IMECache` untouched) — are default-off, disclosed under
  `-WhatIf`, expanded by `-KitchenSink`, refused by WS2, and covered by
  [`docs/antimdm-artifact-dossier.md`](docs/antimdm-artifact-dossier.md)
  records `AM-080`–`AM-082`. Readback proves bytes/absence only; a booted
  image showing no join identity, no Autopilot diagnostics and no agent
  directories are R7 observations.
- The opt-in 27th-increment writers — `-RemoveNetworkResidue` (documented
  WLAN/NetworkList/rasphone.pbk targets with proxy values never written),
  `-RemoveProvisioningPackages` (`*.ppkg`-only deletion under the two
  documented provisioning roots, contents never opened),
  `-RemovePolicyTattoo` (the `PolicyManager\current\device` subtree only;
  `Policies`/`providers`/`AdmxInstalled` never targeted) and
  `-RemoveEnrollmentTaskCache` (Tree `EnterpriseMgmt(+NonCritical)` subtrees
  plus Id-linked `Tasks\{GUID}` entries; task XML untouched) — are
  default-off, disclosed under `-WhatIf`, expanded by `-KitchenSink`, refused
  by WS2, and covered by
  [`docs/antimdm-artifact-dossier.md`](docs/antimdm-artifact-dossier.md)
  records `AM-083`–`AM-086`. Readback proves bytes/absence only; saved
  connections re-entered, OOBE applying no embedded ppkg, policy re-derivation
  and enrollment-task visibility are R7 observations.
- The opt-in 28th-increment writer — `-RemoveTokenCache` (per-profile
  `TokenBroker\\Cache` `*.tbres` files, the `OneAuth`/`IdentityCache` folders
  and the bounded `Microsoft.AAD.BrokerPlugin_*\\AC\\TokenBroker` subtrees;
  token contents never opened, read, hashed or copied; machine `CloudAPCache`
  stays inventory-only) — is default-off, disclosed under `-WhatIf`, expanded
  by `-KitchenSink`, refused by WS2, and covered by
  [`docs/antimdm-artifact-dossier.md`](docs/antimdm-artifact-dossier.md)
  record `AM-087`. Readback proves bytes/absence only; cache regeneration and
  re-authentication are R7 observations, and removal is not restorable
  (restore = the working copy).
- The opt-in `-DisableRemoteManagementServices` (anti-MDM, 20th increment) writes
  only `Start=4` under `SYSTEM\<CS>\Services\<name>` for five presence-guarded
  names (`WinRM`, `RemoteRegistry`, `PushToInstall`, `CcmExec`,
  `IntuneManagementExtension`); absent services are `NotApplicable`, never an
  error, and a failed readback refuses the commit. Default off - remote-tooling
  impact and the Microsoft server-guidance divergence are recorded in
  `docs/antimdm-scope.md`.

- WS1 refuses to write the live `HKLM`/`HKCU`. Writes go only under uniquely named
  offline mount points. Offline provisioning-package inventory is bounded,
  read-only and metadata-only at the conventional `Windows\Provisioning\Packages`
  root. Immediate `.ppkg` names are redacted, links are skipped, package
  contents are never opened; the inventory itself never deletes — the only
  deletion path is the explicit `-RemoveProvisioningPackages` opt-in (27th
  increment, `*.ppkg` under `Recovery\Customizations` and
  `ProgramData\Microsoft\Provisioning` only). Attribution stays `unknown`. This does not
  establish enrollment linkage or package behavior.
- Real servicing displays native DISM index details but does not automatically
  validate target OS version, architecture, edition, intended role, offline SOFTWARE
  build/UBR or languages. Record and verify those facts on the actual image. A
  positive preview index is not target validation. The script implements offline
  `target_metadata` (`CurrentVersion` plus bounds-checked `ntdll.dll` PE machine
  arch) and a Default-User `Users\Default\NTUSER.DAT` load, read-only summary and
  unload under a unique alias (`default_user_profile`, wired into
  `Dismount-OfflineHive` and `finally -HivesUnloaded`). Real Windows image execution
  remains `gate:human`.

### Links inside a mounted image

A mounted WIM presents its files, and folders not yet listed, as reparse points
belonging to the WIM filter. Those and WOF-compressed files are image content.
Junctions, symbolic links and every other reparse point are links: inventories
skip them, and nothing is loaded, written or deleted through one. Folders you
supply (`-MountDir`, `-ScratchDir`, the working copy's folder) may not contain
any reparse point.

### WS2 image gates

- WS2 exposes only the `OfflineRemediation` parameter set. It takes `-ImageFile`,
  `-Index` and `-WorkingCopyPath`, never a mounted path. The run refuses a working
  copy that already exists, a mount folder that is a root, a reparse point or not
  empty, and a mount that DISM already lists. The live-endpoint parameter set and
  dispatch route are gone. The adapter does not inspect endpoint join state,
  current-user state, running services, tokens, or tenant state.
- Offline WS2 Apply needs both `-PlanPath` and `-PlanHash` from a reviewed Plan
  phase, plus `-AuthorizeOfflineApply` and `-AuthorizeOfflinePolicyWrite`. The plan
  hash is verified before parsing; the plan must name the same source SHA-256 and
  index and the current registry and coverage files, be under 30 days old and not
  already used to commit. All of that happens before anything is copied or mounted.
  Then the inventory digest and the PlanCore are compared, and the three curated
  policy rows and the task action must match the current allowlist before any write.
- A failed readback, a failed egress rule or a blocked task disable discards the
  copy (exit 15). If DISM will not commit or unmount, the script says so and keeps
  the mount for manual recovery; it never discards after a commit attempt.
- Every run writes a journal next to the working copy
  (`<name>.wim.TRANSACTIONS.jsonl`): intent before each change, then what was
  observed. After an interruption, read it and `dism /Get-MountedImageInfo` before
  retrying. Apply also writes `ws2-offline-transaction.json` into
  `-OutputDirectory`; if that record can't be written after a commit, the run
  says the image was committed and exits 15.
- Offline WS2 doesn't select incident enrollments or remove artifacts. It
  inventories bounded offline metadata and keeps every discovered file,
  certificate, task, package, and registry state.
- Offline WS2 inventory doesn't fabricate live UPN, tenant, device, token, join, or
  service state. No incident identifier input exists in the set.

### Risk gate

- Before a real Apply, the offline risk gate wants
  `-OfflineRecoverySourceAvailable`, your acknowledgment that a verified recovery
  source exists. Rollback has no gate: it mounts and writes nothing. **These switches are operator
  acknowledgments, not verifications**: passing them records your assertion; the
  script does not check a backup file, a recovery source, or any other fact on your
  behalf. It never reads or hashes a backup you claim exists. An explicit categorized `-RiskGateOverride`
  with `-RiskGateOverrideReason` works too. None of this assesses live sign-in,
  network, management, or EDR risks. Never pass secrets. The risk summary marks
  those live risks unassessable offline.

## Exit codes

### WS1 servicing

| Code | Meaning |
|------|---------|
| 0 | Success: commit or explicit discard completed cleanly (preview/declined paths return early and write nothing; see note below) |
| 1 | Any failure: preflight, validation (bad image/index/role), backup-hash mismatch, mount, hive load/unload, verification failure (refuses commit), commit/discard failure, a cleanup failure that cannot be fully recovered, or an evidence manifest that could not be written (the message says whether the image was committed) |

WS1 collapses to a binary contract on purpose. Zero means a clean run. One means
anything went wrong. That way a caller can't mistake a degraded run for a good one.
The failure class and the offending step are recorded in the console log (and
`-LogPath`), not in the exit code. Failure paths exit with 1: the catch-all
`$script:ExitCode = 1` (FAILED message plus stack), and the finally block, which
raises `$script:ExitCode = 1` if cleanup finds an orphaned hive, an unfinished mount,
a commit or discard that was started and interrupted, or a failed cleanup-discard
attempt. A mount directory that couldn't be removed logs a warning. It doesn't flip
the exit code by itself. See the tail of `WIM-Servicer-2.0.0.ps1` for the exact
paths.

Two paths are special and never take the commit path: `-WhatIf` preview, and an
operation you decline at the `ShouldProcess` prompt. Both return early, perform no
writes, and leave the process exit code to the natural script exit (the
`exit $script:ExitCode` line is bypassed on those paths). Neither commits nor
modifies any image. A `-WhatIf` run that reaches its preview return exits `0`;
a preview that is refused earlier (bad arguments, missing elevation, on WS1 also
missing hive files) exits the documented non-zero code (`10`–`18` on WS2, `1` on
WS1) — preview never means "exit 0 whatever happens". A WS2 preview mounts
nothing, so it cannot check the image's hives.

### WS2 phases

| Code | Meaning |
|------|---------|
| 0 | Success |
| 10 | Parameter error |
| 11 | Not elevated |
| 12 | Phase gate (missing prior-phase artifact) |
| 13 | Plan hash mismatch |
| 14 | Inventory failure |
| 15 | Apply failure, including a failed readback (nothing committed) or a transaction record that could not be written (the message says whether the image was committed) |
| 16 | Verify unresolved items |
| 17 | Rollback failure |
| 18 | Plan-phase evidence failure (e.g. refusing to overwrite an existing plan file) |

Every class above is produced by mapping the failure-class marker thrown inside
the transaction owner `Invoke-WS2ImageTransaction` or the phase function
`Invoke-WS2OfflineRemediation` (`ParamError`, `NotElevated`, `PhaseGate`,
`PlanHashMismatch`, `InventoryFailed`, `PlanFailed`, `ApplyFailed`,
`RollbackFailed`) at the WS2 dispatch; an unmarked failure stays `1`.

### Verification evaluation

| Code | Meaning |
|------|---------|
| 0 | Every expected value matches |
| 1 | At least one value is missing, different or of the wrong type |
| 2 | Evidence incomplete or unreadable; nothing is reported as passed |
| 10 | Parameter error (no or unsupported config, report file not new or not writable) |

### Snapshot comparison

Compares two `inventory.json` firmware snapshots on the servicing host. It reads no
firmware and needs no elevation. Each file must match the SHA-256 you supply.

```powershell
.\WIM-Servicer-2.0.0.ps1 -BaselineObservation C:\evidence\before\inventory.json -BaselineObservationHash <sha256> `
    -CurrentObservation C:\evidence\after\inventory.json -CurrentObservationHash <sha256> `
    -ComparisonReportPath C:\evidence\comparison.json
```

| Code | Meaning |
|------|---------|
| 0 | Compared; differences are listed, not judged |
| 10 | Refused: missing file, hash mismatch, unreadable snapshot, different firmware target without `-CrossPlatformComparison`, a prior snapshot of another target or newer than the baseline, or report path not new |

Variables are matched by namespace and case-sensitive name. Presence, access, data
length, attributes and, for BootNext, BootCurrent, Timeout, PlatformLang,
BootOptionSupport, SecureBoot and SetupMode, the value are compared. For every other
variable `Unchanged` means the same presence, length and attributes, not the same
content. A consumed BootNext is `ExpectedChange`; other appearances and
disappearances are `UnexpectedChange`, and `AccessChanged` means a query could not
read the variable. A variable one snapshot never queried is `CoverageChanged`. Add
`-PriorObservation` and `-PriorObservationHash` (an older snapshot) to report a
variable that was present, gone at the baseline and present again as `Reappeared`.
A current snapshot older than its baseline is labelled `StaleObservation`.

A change in visibility does not prove that firmware storage changed.

## Backup, recovery, and rollback

- **WS1 backup, before anything is touched.** `-Backup` writes a non-overwriting
  `.bak` next to the source and verifies its SHA-256 before mounting. Combined with
  the mandatory working copy, a commit can never modify your only copy. Source,
  `.bak` and working copy are three separate files.
- **WS1 recovery.** Restore the original `.bak` over the working copy, or re-copy the
  source and re-run. Nothing in WS1 edits the source in place, so recovery is
  copy-level, not registry-level. `-Discard` is the built-in no-op exit. Full
  pipeline, zero committed changes.
- **WS2 rollback.** Apply only ever writes to a new working copy, so rolling back
  means going back to the source image. `-Phase Rollback` checks that the image you
  name is the recorded Apply source and unchanged, then says so; it mounts nothing.
  It does not edit `SetupComplete.cmd` chains written by 1.0.0; staging reports
  those. Automated firmware write-back is disabled (v8.0.0 `SAFE-03`): the payload
  produces `EvidenceSnapshotOnly` records and supports `-NvramMode Compare` and
  `-NvramMode VerifyLifecycle` only. See `docs/firmware-v5-migration-and-lifecycle.md`.
- **Independent media.** Keep at least one verified copy of the original ISO/WIM
  outside the servicing host. The free-space and hash checks protect the host volume.
  They don't protect your only copy of the image.

## Post-setup verification (Tier B)

### Nothing runs automatically

The image cannot carry a compliant unattended first-boot script: the payload is not
code-signed, and no `ExecutionPolicy` override is used. Staging therefore registers
nothing in `specialize`, `SetupComplete.cmd` or first logon; all three are recorded
`DeferredBlocked`. The policy values themselves are written offline and need no
first-boot code.

Stage with `-StageFirstBootPayload` during a real WS1 apply (`-Discard` runs record
`NotApplicable`), or call `New-WimServicerFirstBootPayload` against a mounted image.
While its mount is live, WS1 records every nested WS2 phase with a result from
`AppliedOffline / StagedFirstBoot / Inventoried / Planned / Eligible / NotApplicable / DeferredBlocked / Blocked`,
plus a reason and evidence, under `nested_ws2_phases` in the evidence manifest.

### What gets written into the image

All in `\Windows\Setup\Scripts\WimServicer\`:

| File | Purpose |
|------|---------|
| `Verify-AfterSetup.cmd` | Read-only collector using `reg.exe` and `bcdedit.exe`; runs where PowerShell scripts are not permitted |
| `WimServicer-Config.json` | Expected values (every applied machine and default-user policy row) and the keys to export |
| `WimServicer-FirstBoot.ps1` | Optional operator-run assessment, including firmware observation; unsigned |
| `WimServicer-Emission.json` | Hashes, actions, `DeferredBlocked` reasons, leftover 1.0.0 auto-run entries |

A file that would change is first kept beside itself as `<name>.bak.<sha256-12>`.

**Signing vs pinned hash:** nothing emitted here is Authenticode-signed. Hashes are
pinned in `WimServicer-Emission.json` and the WS1 evidence manifest, but no step on
the target enforces them. If your approved process signs the payload, verify it
under the target's policy without bypassing it.

### Verify a set-up machine

1. Elevated 64-bit Command Prompt:
   `C:\Windows\Setup\Scripts\WimServicer\Verify-AfterSetup.cmd`
   (`/audit` prints the commands and writes nothing). Exit 0 collected, 1 refused,
   2 collected with gaps.
2. Copy the folder it prints (`%ProgramData%\WimServicer\verify-*`) to the servicing host.
   Offline `SYSTEM` values are compared with `CurrentControlSet`; a key that did not
   export is reported `KeyNotExported` and counts as a failure.
3. `.\WIM-Servicer-2.0.0.ps1 -VerificationEvidencePath <folder>`. Exit codes are
   listed under [Exit codes](#exit-codes).

A matching value proves the value is present, not that Windows enforces it. `HKCU`
rows reflect the account that ran the collector. The evidence is not signed: treat a
folder from an untrusted machine accordingly.

### The operator-run assessment

`WimServicer-FirstBoot.ps1 -Audit -Config <config>` reads firmware and policy state
and prints a report with each step's status. It writes no log, evidence, report or
state file and collects each step's output in memory; with an NVRAM mode other than
`Off`, `Add-Type` still compiles the read-only firmware helper through temporary
files under `%TEMP%`. Without `-Audit` it writes logs under
`Windows\Logs\WimServicer\` and state, reports and evidence under
`ProgramData\WimServicer\`. It works only where the machine's execution policy
permits an unsigned local script. It never deletes itself, never writes firmware
variables, and makes no network connections. The optional network-verify step was
removed (not implemented; a spec deviation from the `-AllowNetworkVerify` opt-in).

One run at a time per machine: a second run exits 1 while another holds the lock.
A completed run is not repeated only when the script, configuration file, NVRAM
mode and machine are all unchanged. An interrupted run, or a
run with a failed, timed-out, deferred or blocked step, repeats every step.

### Images staged by 1.0.0

Re-staging does not edit an old `SetupComplete.cmd` chain, first-logon task file or
`specialize` entry, because the chain may wrap an OEM script. It lists them in the
result and the manifest; remove them or service a clean copy of the source image.

## Nested tiered phase mapping (WS1 outer, WS2 inner)

| WS2 phase | Tier | Offline mechanism | Window | Result code | What remains impossible |
|---|---|---|---|---|---|
| Inventory | A | Inspect mount, hives, files, cert stores, tasks, image shape (`golden`, `captured` or `indeterminate`) | W1 | `Inventoried` | Live token, running service, current user, `dsregcmd` output |
| Plan | A | Build plan bound to inventory, class-registry, and coverage hashes | W1 | `Planned` | Server-side state, per-device selection on a golden image |
| Risk gate | A | Image integrity, cleanup, recovery-source gate | W1 | `Eligible` / `Blocked` | Real sign-in, EDR, and network impact |
| Apply: policy/files | A | Write the sourced Policies values, plan-bound egress rules and the device-join task disable; artifact deletion refused | W1 | `AppliedOffline` / `Blocked` | Anything requiring a running OS or linked cleanup |
| Apply: NVRAM/live APIs | B | Operator-run assessment staged; W1, W2 and W3 auto-run are all `DeferredBlocked` | manual | `StagedFirstBoot` / `DeferredBlocked` | Unattended first-boot execution; firmware-locked vars |
| Re-enrollment reduction | A/B | Three sourced Policies rows offline; post-setup checks staged | W1/manual | `AppliedOffline` / `StagedFirstBoot` | Server-side unenrollment, tenant-side assignment |
| Verify | A/B | Reread offline hives; collector folder judged on the host | W1/manual | `AppliedOffline` / `StagedFirstBoot` | Runtime confirmation without a real boot |
| Rollback | A/B | Working copy restore, `EvidenceSnapshotOnly` (v8.0.0 `SAFE-03`) | W1 | `AppliedOffline` / `StagedFirstBoot` | Server-side re-enrollment, firmware state |

Every nested phase returns one of the 8 result codes: `AppliedOffline`,
`StagedFirstBoot`, `Inventoried`, `Planned`, `Eligible`, `NotApplicable`,
`DeferredBlocked`, or `Blocked`.

## WS1 source validation (Part 11 steps 1-2)

- **By-inspection format detection.** Before any mount, the script reads the image's
  first 8 bytes and confirms the WIM-family signature `MSWIM\0\0\0`
  (`0x4D 0x53 0x57 0x49 0x4D 0x00 0x00 0x00`). A file whose extension is `.wim` but
  whose header is not a WIM-family container is refused regardless of extension.
  (SOURCED: `state/CLAIMS.csv` `WS1-FORMAT-INSPECT-001`.) ESD and the first
  split-WIM segment share this signature, so the probe confirms a WIM-family
  container, not a specific variant. WIM/ESD/SWM dispatch remains extension-based.
- **Split WIM (`.swm`) is rejected** explicitly and out of scope.
- **Source SHA-256 is always recorded** for chain-of-custody. When
  `-ReferenceSha256` `<64-hex>` is supplied, a mismatch refuses to service the
  image. Leave the reference out and the script logs an honest "source authenticity
  not independently verified" warning. It never claims the image is genuine.
- A structured evidence manifest (serviced WIM hash, catalogue path/hash/schema,
  per-setting before/after, tool versions, timestamps, verifier output, Part 11
  step 9) is produced when `-EvidenceManifestPath` is supplied. It is
  **JSON-lines**: one object per line, a run envelope then one record per setting
  with desired / before / after / passed. UTF-8 without BOM, LF. The path is
  reserved with `CreateNew` so it is **never overwritten**. It gets emitted from
  `finally` on every exit path, success or failure, but never during `-WhatIf`. It
  records bytes written, not runtime, boot or firmware behavior (R7 human gate).
  The source SHA-256 computed during validation is included.

## WS1 offline-policy catalogue (data-driven)

### The file and how loading works

`WIM-Servicer-Catalogue.json` holds the 177 static rows of the WS1 catalogue. Same
hive, path, name, type, data, category and original_line values, same order, as the
operator-authored inline catalogue. Each row carries a source label
(`VERIFIED-LOCAL` / `SOURCED` / `UNVERIFIED`) and a `claims` array mapping to
`state/CLAIMS.csv` ids. Default-on rows require exact first-party mappings.
Unsourced rows are off unless you explicitly opt in. Six groups are also
deliberately default-off behind their own `-Enable*` switches (repository review
P3): `BlockNTLM` (`-EnableBlockNtlm`), `RestrictRemoteClients` +
`DisableUserAuth` (`-EnableCompatibilityPolicies`), Windows Hello biometrics
(`-EnableBiometricPolicy`), the WinRM service set (`-EnableRemoteManagementWinRM`)
and `NoAutoRebootWithLoggedOnUsers` (`-EnableNoAutoReboot`). The exact set a
default run writes is tabled in [What a default run changes](#what-a-default-run-changes). Store `AutoDownload=2` is
separately opt-in. RDP disabling and the Defender-adjacent and Store OS-upgrade rows
are blocked.

WS1 optionally accepts `-CataloguePath C:\work\catalogue.json` (`-CatalogPath`
alias). Leave it out and the script picks `WIM-Servicer-Catalogue.json` adjacent to
itself. Relative explicit paths resolve against the current PowerShell location. The
path has to resolve through the FileSystem provider to an existing normal `.json`
leaf, not a directory or reparse point, ancestors included. The script captures the
bytes once, hashes those raw bytes (SHA-256), and parses the same UTF-8 snapshot.
Plan and apply both reuse it. The manifest records the selected path, digest and
schema from the captured object, even if the file changes between planning and
apply. Invalid JSON, missing paths, unsafe providers, all refused. Never replaced
with the default. A custom file gets the same runtime validation and safeguards.
Selecting a custom path is not an evidence or trust override. Preview only reads
the catalogue and emits no output files. `-CataloguePath` is not a WS2 parameter.

### Row decision fields

Each row also carries the documented decision fields, because a registry value with
no recorded goal, impact and validation method cannot be reviewed before it's
written:

| field | meaning |
| --- | --- |
| `goal` | which goal of the mission the row serves (`G1`–`G9`) |
| `scope` / `role` / `default_state` | machine vs default-user, policy vs data, and whether the row is written by default (`on` / `off` / `opt-in`) |
| `purpose` / `mechanism` | what the row is for and which component is expected to read it |
| `skip_switch` | the switch that controls this row: a `-Skip*` category switch, or the `-Enable*` opt-in for the default-off groups |
| `impact` | the functionality the operator gives up |
| `uncovered` | the paths the row does **not** cover (per-user policy, tenant-side enforcement, values a build ignores) |
| `offline_validation` / `runtime_validation` | what readback proves, and what only the R7 human gate on a booted image can confirm |
| `requires_before_first_boot` | whether the value must land before OOBE for it to matter |

### Runtime enforcement and provenance

The product enforces the same contract at runtime. `Get-PolicyCatalog` throws on a
row that's missing or has an empty documented field, a goal outside `G1`–`G9`, an
unrecognised `default_state` or evidence label, a row with no claim anchor, a
non-boolean `requires_before_first_boot`, a row without applicability, a SOURCED row
without a source mapping, or a row with no runtime-validation statement. The
code-side parameter rows (`AllowTelemetry`, `DODownloadMode`, deferrals, the opt-in
`TargetReleaseVersion` pin) carry the same provenance shape under the label
`OPERATOR-PARAM`. Their **value** is an operator decision, sure, but their path and
policy identity are catalogue facts.

Provenance travels with the value. Every `setting` record in the evidence manifest
carries `catalogue_id`, `claims`, `evidence_label`, `goal`, `runtime_validation` and
`still_needs_runtime_validation`, `applicability`, `blocked_reason` and
`provenance_role`. A written byte can always be traced back to a reviewable row.
Rows labelled `UNVERIFIED` are named in the plan, marked `[UNVERIFIED: <id>]` in the
`-WhatIf` preview, and listed in the manifest envelope. The one current `UNVERIFIED`
catalogue row (`W1-0157`, `autoWorkplaceJoin`) is excluded from writes by default.
It needs the separate `-EnableUnverifiedWorkplaceJoinValue` opt-in on top of any
category selection. That opts into writing the value only, and it makes no
runtime-effect claim. The four param-driven rows (AllowTelemetry, DODownloadMode,
DeferFeatureUpdatesPeriodInDays, DeferQualityUpdatesPeriodInDays) and the opt-in
TargetReleaseVersion pin stay in `Get-PolicyCatalog` because their data is
parameter-driven. WPBT (`DisableWpbtExecution`, SYSTEM hive) is intentionally NOT in
this file. The value gets written only when `-EnableUnverifiedWpbtValue` is
explicitly supplied. It is UNVERIFIED as OS behavior. Default runs leave it
unchanged (see R7/human gate).

### Tests and the preserved path finding

Tests: `tests/test_ws1_catalogue_documentation.py` holds the documented-field
contract, the `UNVERIFIED` allowlist (currently the single row `W1-0157`), and
negative controls that strip the loader checks, the disclosure lines or the manifest
provenance, then assert the detectors fire.
`tests/test_ws1_catalogue_contract.py` proves equivalence with the committed
pre-refactor snapshot (`tests/ws1-catalogue-golden.json`), validates the schema (ids,
positions, types, categories, unique path+name, non-empty lists), requires every
claim id to resolve in `state/CLAIMS.csv`, and runs negative controls: bad schema
version, bad type, mismatched REG_DWORD/REG_SZ data, duplicate position, unknown
claim, non-unique path+name, param-driven slot used by a static row.
`tests/test_ws1_catalogue_snapshot.py` checks the custom/default path and
single-byte snapshot wiring, manifest provenance and WS2 context separation. Its
authored Windows fixture is in `tests/WIM-Servicer.DotSource.Tests.ps1` (Windows
execution remains unverified).

**Path-inconsistency finding (preserved verbatim):** the three WindowsAI rows
(`DisableImageCreator`, `DisableCocreator`, `DisableGenerativeFill`) inherit a
non-`Policies\...` path convention
(`Microsoft\Windows\CurrentVersion\Policies\Paint`). These are intentionally NOT
silently normalized, see claim `WS1-CATALOGUE-PAINT-001`. Confirm the intended path
before production use.

## What a default run changes

A default WS1 commit run (no `Skip*`, no `-Enable*` opt-ins) writes exactly the
rows below: 92 of the catalogue's 177 static rows, generated from
`WIM-Servicer-Catalogue.json` where `default_state` is `on`. The other 85 rows
(84 `off`, 1 `opt-in`) stay out unless you ask for them. **The catalogue is not the
complete list of what any run writes**: the four param-driven values
(`AllowTelemetry`, `DODownloadMode`, the two deferral tunables), the optional
release pin, the opt-in WPBT value, and opt-in egress rules live in code and are
named in the parameter reference above. Groups that used to be default-on and
surprised operators — `BlockNTLM`, `RestrictRemoteClients`, `DisableUserAuth`,
Windows Hello biometrics, the WinRM service hardening set, and
`NoAutoRebootWithLoggedOnUsers` — are now default-off behind their own `-Enable*`
switches (repository review P3). `tests/test_default_run_table.py` regenerates this
table and fails if the README drifts from the catalogue.

| ID | Policy (`path\name`) | Data | Category | What you give up (first clause) |
|---|---|---|---|---|
| W1-0001 | `Policies\Microsoft\AppV\Client\Enabled` | `0` | Hardening | Disables the App-V client where the policy is honoured |
| W1-0003 | `Policies\Microsoft\Dsh\AllowNewsAndInterests` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0004 | `Policies\Microsoft\Dsh\DisableWidgetsBoard` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0005 | `Policies\Microsoft\Dsh\DisableWidgetsOnLockScreen` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0054 | `Policies\Microsoft\Edge\SmartScreenEnabled` | `1` | Edge | Edge features tied to these policies (sync, suggestions, some site features) may be unavailable |
| W1-0055 | `Policies\Microsoft\FindMyDevice\AllowFindMyDevice` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0056 | `Policies\Microsoft\InputPersonalization\AllowInputPersonalization` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0060 | `Microsoft\Windows\CurrentVersion\Policies\Paint\DisableImageCreator` | `1` | WindowsAI | Copilot/AI features unavailable where the policy is honoured |
| W1-0061 | `Microsoft\Windows\CurrentVersion\Policies\Paint\DisableCocreator` | `1` | WindowsAI | Copilot/AI features unavailable where the policy is honoured |
| W1-0062 | `Microsoft\Windows\CurrentVersion\Policies\Paint\DisableGenerativeFill` | `1` | WindowsAI | Copilot/AI features unavailable where the policy is honoured |
| W1-0063 | `Policies\Microsoft\PushToInstall\DisablePushToInstall` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0064 | `Policies\Microsoft\Speech\AllowSpeechModelUpdate` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0065 | `Policies\Microsoft\TabletPC\DisableJournal` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0066 | `Policies\Microsoft\TabletPC\PreventFlicksLearningMode` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0067 | `Policies\Microsoft\TabletPC\PreventFlicks` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0068 | `Policies\Microsoft\Windows\AdvertisingInfo\DisabledByGroupPolicy` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0070 | `Policies\Microsoft\Windows\AppCompat\DisableUAR` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0071 | `Policies\Microsoft\Windows\AppCompat\AITEnable` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0073 | `Policies\Microsoft\Windows\AppPrivacy\LetAppsAccessSystemAIModels` | `2` | Privacy | Diagnostic data becomes less useful for support |
| W1-0074 | `Policies\Microsoft\Windows\AppPrivacy\LetAppsRunInBackground` | `2` | Privacy | Diagnostic data becomes less useful for support |
| W1-0075 | `Policies\Microsoft\Windows\AppPrivacy\LetAppsAccessHumanPresence` | `2` | Privacy | Diagnostic data becomes less useful for support |
| W1-0076 | `Policies\Microsoft\Windows\CloudContent\DisableWindowsConsumerFeatures` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0077 | `Policies\Microsoft\Windows\CloudContent\DisableCloudOptimizedContent` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0078 | `Policies\Microsoft\Windows\CloudContent\DisableConsumerAccountStateContent` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0079 | `Policies\Microsoft\Windows\CredUI\DisablePasswordReveal` | `1` | Hardening | Hides the password-reveal button in credential UI |
| W1-0080 | `Policies\Microsoft\Windows\CurrentVersion\MDM\AutoEnrollMDM` | `0` | AntiMDM | Automatic MDM enrollment no longer occurs where the policy is honoured |
| W1-0081 | `Policies\Microsoft\Windows\CurrentVersion\MDM\DisableRegistration` | `1` | AntiMDM | MDM enrollment is refused where honoured |
| W1-0082 | `Policies\Microsoft\Windows\DataCollection\LimitDiagnosticLogCollection` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0083 | `Policies\Microsoft\Windows\DataCollection\DisableOneSettingsDownloads` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0084 | `Policies\Microsoft\Windows\DataCollection\DoNotShowFeedbackNotifications` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0085 | `Policies\Microsoft\Windows\DataCollection\AllowDeviceNameInTelemetry` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0086 | `Policies\Microsoft\Windows\DataCollection\LimitDumpCollection` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0087 | `Policies\Microsoft\Windows\Device Metadata\PreventDeviceMetadataFromNetwork` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0088 | `Policies\Microsoft\Windows\DeviceGuard\EnableVirtualizationBasedSecurity` | `1` | Hardening | Requests virtualisation-based security where supported |
| W1-0090 | `Policies\Microsoft\Windows\Explorer\DisableGraphRecentItems` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0092 | `Policies\Microsoft\Windows\HandwritingErrorReports\PreventHandwritingErrorReports` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0093 | `Policies\Microsoft\Windows\HotspotAuthentication\Enabled` | `0` | Hardening | Disables the Wi-Fi hotspot authentication helper where the policy is honoured |
| W1-0096 | `Policies\Microsoft\Windows\LanmanWorkstation\AllowInsecureGuestAuth` | `0` | Hardening | Refuses insecure SMB guest logons where honoured |
| W1-0097 | `Policies\Microsoft\Windows\LocationAndSensors\DisableLocation` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0098 | `Policies\Microsoft\Windows\LocationAndSensors\DisableWindowsLocationProvider` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0099 | `Policies\Microsoft\Windows\LocationAndSensors\DisableLocationScripting` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0100 | `Policies\Microsoft\Windows\LocationAndSensors\DisableSensors` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0101 | `Policies\Microsoft\Windows\Maps\AutoDownloadAndUpdateMapData` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0102 | `Policies\Microsoft\Windows\Maps\AllowUntriggeredNetworkTrafficOnSettingsPage` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0103 | `Policies\Microsoft\Windows\Messaging\AllowMessageSync` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0104 | `Policies\Microsoft\Windows\OneDrive\DisableFileSyncNGSC` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0106 | `Policies\Microsoft\Windows\SettingSync\EnableWindowsBackup` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0107 | `Policies\Microsoft\Windows\StorageSense\AllowStorageSenseGlobal` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0108 | `Policies\Microsoft\Windows\System\EnableMmx` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0109 | `Policies\Microsoft\Windows\System\AllowClipboardHistory` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0110 | `Policies\Microsoft\Windows\System\AllowCrossDeviceClipboard` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0111 | `Policies\Microsoft\Windows\System\PublishUserActivities` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0112 | `Policies\Microsoft\Windows\System\EnableActivityFeed` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0113 | `Policies\Microsoft\Windows\System\UploadUserActivities` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0114 | `Policies\Microsoft\Windows\System\EnableFontProviders` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0115 | `Policies\Microsoft\Windows\TabletPC\PreventHandwritingDataSharing` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0116 | `Policies\Microsoft\Windows\Windows Error Reporting\AutoApproveOSDumps` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0117 | `Policies\Microsoft\Windows\Windows Error Reporting\Disabled` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0118 | `Policies\Microsoft\Windows\Windows Error Reporting\DontSendAdditionalData` | `1` | Privacy | Diagnostic data becomes less useful for support |
| W1-0119 | `Policies\Microsoft\Windows\Windows Feeds\EnableFeeds` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0126 | `Policies\Microsoft\Windows\WindowsAI\AllowRecallEnablement` | `0` | WindowsAI | Copilot/AI features unavailable where the policy is honoured |
| W1-0127 | `Policies\Microsoft\Windows\WindowsAI\DisableAIDataAnalysis` | `1` | WindowsAI | Copilot/AI features unavailable where the policy is honoured |
| W1-0128 | `Policies\Microsoft\Windows\WindowsAI\DisableClickToDo` | `1` | WindowsAI | Copilot/AI features unavailable where the policy is honoured |
| W1-0129 | `Policies\Microsoft\Windows\WindowsAI\DisableSettingsAgent` | `1` | WindowsAI | Copilot/AI features unavailable where the policy is honoured |
| W1-0130 | `Policies\Microsoft\Windows\WindowsUpdate\SetAllowOptionalContent` | `0` | WindowsUpdate | Update and Store behaviour changes deliberately |
| W1-0132 | `Policies\Microsoft\Windows\WinRM\Client\AllowBasic` | `0` | Hardening | Disables HTTP Basic authentication for WinRM connections this machine makes |
| W1-0133 | `Policies\Microsoft\Windows\WinRM\Client\AllowUnencryptedTraffic` | `0` | Hardening | Refuses unencrypted WinRM connections this machine makes |
| W1-0145 | `Policies\Microsoft\Windows\WorkFolders\AutoProvision` | `0` | AntiMDM | Work Folders auto-provisioning disabled where honoured |
| W1-0146 | `Policies\Microsoft\Windows\WorkplaceJoin\BlockAADWorkplaceJoin` | `1` | AntiMDM | Users cannot add work accounts through Settings where honoured |
| W1-0148 | `Policies\Microsoft\Windows NT\DNSClient\EnableNetbios` | `0` | Hardening | Disables NetBIOS over TCP/IP where honoured |
| W1-0150 | `Policies\Microsoft\Windows NT\Terminal Services\fAllowToGetHelp` | `0` | Hardening | Disables Remote Assistance offers where honoured |
| W1-0154 | `Policies\Microsoft\WirelessDisplay\EnforcePinBasedPairing` | `1` | Hardening | Requires PIN-based pairing for Wireless Display (Miracast) receivers |
| W1-0156 | `Policies\Microsoft\SQMClient\Windows\CEIPEnable` | `0` | Privacy | Diagnostic data becomes less useful for support |
| W1-0158 | `Policies\Microsoft\Windows\WindowsUpdate\DeferFeatureUpdates` | `1` | WindowsUpdate | Update and Store behaviour changes deliberately |
| W1-0159 | `Policies\Microsoft\Windows\WindowsUpdate\DeferQualityUpdates` | `1` | WindowsUpdate | Update and Store behaviour changes deliberately |
| W1-0160 | `Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging` | `1` | Hardening | Event 4104 records script block text locally |
| W1-0162 | `Policies\Microsoft\Windows Defender\PUAProtection` | `1` | Hardening | Defender quarantines detected PUA items |
| W1-0163 | `Policies\Microsoft\Windows NT\Terminal Services\UserAuthentication` | `1` | Hardening | RDP clients that cannot supply credentials before session establishment (legacy non-NLA clients) are refused |
| W1-0164 | `Policies\Microsoft\Windows NT\DNSClient\EnableMulticast` | `0` | Hardening | Single-label names (for example \\fileserver not registered in DNS) stop resolving |
| W1-0165 | `Policies\Microsoft\Windows\CloudContent\DisableSoftLanding` | `1` | Privacy | Soft Landing promotional tips are suppressed |
| W1-0166 | `Policies\Microsoft\Windows\CloudContent\DisableGetStarted` | `1` | Privacy | Get Started tips are suppressed |
| W1-0167 | `Policies\Microsoft\Windows\CloudContent\DisableCopilotPinScreen` | `1` | WindowsAI | Copilot cannot be pinned to the taskbar |
| W1-0168 | `Policies\Microsoft\Windows\OOBE\DisablePrivacyExperience` | `1` | Privacy | First sign-in skips the privacy-choices screen |
| W1-0169 | `Policies\Microsoft\Windows\ShareSheet\DisableShareAppPromotions` | `1` | Privacy | Share sheet opens with no promotional app suggestions |
| W1-0170 | `Software\Policies\Microsoft\Windows\CloudContent\DisableWindowsSpotlightFeatures` | `1` | Privacy | Lock-screen spotlight, Windows Tips and Microsoft consumer features are suppressed for new profiles |
| W1-0171 | `Software\Policies\Microsoft\Windows\CloudContent\DisableSpotlightCollectionOnDesktop` | `1` | Privacy | Daily Microsoft desktop images cannot be selected for new profiles |
| W1-0172 | `Software\Policies\Microsoft\Windows\CloudContent\DisableWindowsSpotlightOnActionCenter` | `1` | Privacy | No Microsoft app/feature suggestions in the Action Center from Spotlight |
| W1-0173 | `Software\Policies\Microsoft\Windows\CloudContent\DisableWindowsSpotlightOnSettings` | `1` | Privacy | No suggested content in Settings from Spotlight |
| W1-0174 | `Software\Policies\Microsoft\Windows\CloudContent\DisableWindowsSpotlightWindowsWelcomeExperience` | `1` | Privacy | The post-update welcome/onboarding page does not launch |
| W1-0175 | `Software\Policies\Microsoft\Windows\CloudContent\DisableThirdPartySuggestions` | `1` | Privacy | No third-party publisher suggestions in lock screen/Start/tips surfaces |
| W1-0176 | `Software\Policies\Microsoft\Windows\CloudContent\DisableTailoredExperiencesWithDiagnosticData` | `1` | Privacy | Tips and offers are no longer tailored from diagnostic data |
| W1-0177 | `Software\Policies\Microsoft\Windows\CloudContent\EnableOrganizationalMessages` | `0` | Privacy | No administrator-booked messages appear on taskbar/notifications/Spotlight surfaces |

## Tests and verification status

Run locally (R0):
```bash
python3 verify.py
python3 -m unittest discover -s tests -v
python3 tools/turn_check.py --fast
```
Run on Windows PowerShell 5.1 (R1/R6):
```powershell
.\tests\parse-powershell51.ps1
.\tests\parse-ws2-powershell51.ps1
Invoke-Pester -Path tests/WS2.Remediation.Tests.ps1,tests/WIM-Servicer.DotSource.Tests.ps1,tests/FirstBootPayload.Tests.ps1,tests/VerificationKit.Tests.ps1,tests/SnapshotComparison.Tests.ps1,tests/ImageLinkGuards.Tests.ps1,tests/WS2.ClassSweep.Tests.ps1,tests/WS2.Approval.Tests.ps1 -CI
.\tests\ws2-transaction-e2e.ps1                           # elevated: real DISM and reg.exe on a synthetic WIM
.\tests\ps-analyzer-check.ps1                             # R2, see rung table below
```

`tests/FIXTURES.md` lists which required fixture families have a test and which do not.

`verify.py` is the R0 entry point: portable suite, state validator, mutation negative
controls, encoding and compatibility checks, required-deliverable checks. The
individual commands above remain available for narrower reruns. `verify.py` does not
replace R1/R2/R4 or the human Windows gates.

`ws2-transaction-e2e.ps1` builds a small WIM with real registry hives and task files,
then runs every WS2 phase, the discard paths and a WS1 commit against it with real
DISM. It proves the mount, commit and cleanup mechanics. The image is not Windows, so
it proves nothing about booting it or about policy taking effect.

| Rung | What it is | Status this session |
|------|------------|---------------------|
| R0 | Local invariants (Python): WS2 transaction-owner and journal ordering, in-file call signatures, single-separator `reg.exe` arguments, BOM, banned PS-7 syntax (incl. extracted emitted payload + negative control), canonical `[8,4,4,4,12]` GUID validator, guard markers, exit-code reachability, backup-or-abort, inventory redaction, fail-closed selection, WhatIf-safe hashing, Pester module scoping, catalogue schema/uniqueness, catalogue-to-ADMX semantic cross-check (policy/class/key/valueName/type/data re-derived from `vendor/admx` with negative controls), per-row documented catalogue fields (incl. `tier`/`window`), unverified-row disclosure, evidence provenance, workflow schema, Pester container/block/`$PSScriptRoot`/BeforeAll checks, image-shape classifier, WS2 RiskGate deferred risk dimensions, `bcdedit`/`bcdboot` quoting & stderr capture, post-setup verification kit contracts (nothing auto-runs), audit-fix regression guards, claims provenance, claims `recheck_by` freshness gate (time-sensitive labels require a valid ISO date after the access anchor; no default-on row may be gated by an expired claim), LEDGER.jsonl append-only row contract (unique id, ISO date, 12-hex fp or later supersede, ordered supersedes), optimizer workspace-copy exclusion of default `.crsi-runs` output (no recursive incumbent nesting), CRSI+SIM optimizer tests (`structural`, `safety_docs`, `prompt_compliance`, `deep_correctness`, `all`), the stage-0 and stage-9 propagation contracts (surface registry schema/enums/globs, `state/SURFACES.json` parity, 12-area/84-marker checklist skeleton with every area exactly one complete state - seven open markers, seven `(change: CHG-xxxx)`-cited filled slots, or one not-applicable line - marker-inventory hash plus inventory/document state parity and filled-change citations against `state/DELTA.jsonl`, `state/DELTA.jsonl` destinations), and the component-class registry / coverage / problem-memory / version contracts (`classes/1` schema + enum + ordered `Cnn` IDs, `ClaimsId` provenance resolution against `state/CLAIMS.csv`, coverage invariants with the registry sha pin, `state/PROBLEMS.jsonl` row contract + every 12-hex `state/LEDGER.jsonl` fingerprint attached exactly once, four-site version-declaration agreement, stale previous-version sweep outside append-only state, single-BOM LF script bytes, section 24.7 invariant 2 (exit-code reachability: the README WS1/WS2 exit-code tables agree bidirectionally with every executable exit path in the product, every documented WS2 code has a reachable dispatcher-literal or `$ExitCode.<key>` path, and the WS2 remediation function returns only the ExitCode-table value), invariant 3 (every registry class ID appears in the WS2 artifact matrix and the goal matrix, no invented IDs, goal-matrix status column locked to `state/COVERAGE.json`), invariant 5 (no relative link or anchor resolves to nothing across tracked markdown, with `#L` line-anchor and GitHub heading-slug semantics), and invariant 7 (each Safety-contracts rule statement has exactly one normative home across tracked markdown - other documents may link or paraphrase but not copy), and invariant 9 (help/parameter parity: every .PARAMETER entry in the comment-based help names a real script parameter and every script parameter appears in the help block), each with negative controls), and the v9.0.0 contract suite `tests/test_v9_contract.py` (initial-production-increment foundation F01-F10: PS 5.1 entry point, four-site version contract, parameter-set separation, side-effect-free dot-sourcing, read-only default and strict no-write preview, structured exit-code outcomes, error classification, evidence-manifest construction, authorization-domain separation, guarded `-Force`/firmware-mode refusals; plus section 25.4 invariant proxies I61-I90 over state and product — acceptance-contract immutability, verifier identity, candidate independence, memory-index fidelity, plan-hash authority invalidation, registry-sha propagation, publication visibility, marker honesty, empty-population honesty, requirement dispositions, deliverable discovery, release reproducibility, capability bookkeeping — each with a negative control), and the merged 9.0.1 contract suite `tests/test_merged901_contract.py` (turn 45: section-34 R01-R25 requirement dispositions, FBR-01 Part-I-absence reconciliation under section 34.0/SAFE-03 with the capability Blocked, Part III unchecked exhaustive-crosswalk item preserved as blocked, section 34.25 historical-only interface absence, read-only five-mode ValidateSets, AUTH-01 record limits (offline working copy only, unsigned) — each with a negative control), the WS2 approval-chain wiring contract `tests/test_ws2_approval_contract.py`, and active-document claim guards `tests/test_active_docs_claims.py`, `tests/test_round23_test_matrix.py`, `tests/test_round24_token_inventory_limits.py`, `tests/test_round25_registry_inventory.py`, `tests/test_round26_service_inventory.py` | **RUN — 1202 tests pass** |
| R1 | Windows PowerShell 5.1 parser | **RUN — Windows CI run 51261590345** (head `b646482`): WS1 and WS2 PowerShell 5.1 parser checks plus malformed-input negative controls passed; no real WIM was serviced. Future pushes require their own check. |
| R2 | PSScriptAnalyzer (pinned 1.25.0) | **RUN — Windows CI run 51261590345** (head `b646482`): pinned settings, negative controls and the fail-on-actionable-finding gate passed over the product script, payload and test harnesses (both Windows PowerShell 5.1 and pwsh PS 5.1-target jobs). |
| R3 | Catalogue cross-checks | **RUN — data-driven catalogue landed** (`WIM-Servicer-Catalogue.json`, 177 static rows; 4 param-driven rows + optional TargetRelease pin stay in code; per-row labels + CLAIMS id mapping; contract test proves byte-equivalence with the pre-refactor snapshot and rejects malformed data) |
| R4 | Pester (mocked) | **RUN — Windows CI run 51261590345** (head `b646482`): 142 of 142 tests passed, covering shared helpers, dot-source isolation, mounted-image parameter boundaries and link guards, WS1 preview and catalogue, the WS2 class sweep, approval chain and refusals, snapshot comparison, the verification kit and the first-boot assessment. Mocks and synthetic fixtures only; no real image, firmware or endpoint modified. |
| R5 | WhatIf/preview/failure-injection | **RUN — Windows CI run 51261590345** (head `b646482`): the synthetic preview/discard harness, the WS2 CLI smoke and the end-to-end test (every WS2 phase, discard paths and a WS1 commit with real DISM on a synthetic WIM) passed. |
| R5b | Byte-level hive verification | **RUN — Windows CI run 51261590345** (head `b646482`): regipy 6.5.0 parsed the `reg.exe save`-exported fixture hive; positive assertions and five negative controls passed. **NOT run against a serviced image** (no real WIM in CI); that remains a human gate. |
| R6 | CI green on this branch/commit | **RUN — commit `b646482` passed branch CI 5/5** (workflow run `51261590345`: `parse`, `portable-tests`, `state`, `r5b`, `analyzer-pwsh` all green; pull_request run `51261600796` likewise; prior branch heads retained in `state/LEDGER.jsonl`/`state/HANDOFF.md`). Future changes still require their own check. |
| R7 | Real Windows host / VM / firmware / tenant | **HUMAN GATE** — see `docs/human-validation-checklist.md` |

## Honest residual risk

The consolidated limitations statement lives in
[`docs/residual-risk.md`](docs/residual-risk.md). The bullets below cover the
highest-impact boundaries.

- **WPBT `DisableWpbtExecution` is opt-in and UNVERIFIED** as OS behavior
  (community-consistent). Without `-EnableUnverifiedWpbtValue`, the script leaves it
  unchanged. Readback proves bytes only. It does not prove WPBT suppression, and it
  cannot remove firmware/ESP/SPI payloads.
- **MDM and Workplace Join policy: WS1's default catalogue writes it, WS2's
  mounted-image remediation writes the same three sourced values against the mounted
  image.** `WIM-Servicer-Catalogue.json` carries three `AntiMDM` rows applied on a
  default run (no `-SkipAntiMDM`): `AutoEnrollMDM=0` and `DisableRegistration=1`
  under `SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM`, plus
  `BlockAADWorkplaceJoin=1` under
  `SOFTWARE\Policies\Microsoft\Windows\WorkplaceJoin`. They follow the documented
  GPO *Policies* path only (see `docs/antimdm-scope.md`). The `-OfflineRemediation` path writes these to a mounted image only after reviewed-plan,
  current-inventory, explicit authorization, recovery acknowledgment and
  `ShouldProcess` gates. The direct non-`Policies` `AutoEnrollMDM` path remains out
  of scope (`blocked(evidence-exhausted)`). Adding these values does not guarantee a
  device will not later enroll via tenant, user, provisioning package, domain GPO,
  Autopilot (v1/v2), firmware, or online workflow. It does not unenroll an
  already-enrolled device.
- **WS2 Apply is destructive and UNVERIFIED at runtime.** No Windows host in this
  sandbox. It's gated, backed-up and idempotent by design, but full validation is a
  human/Windows gate (R7).
- **No automatic network blocks.** Per Part 13, attacker-tenant traffic may share
  Microsoft endpoints, and blocking them would break Windows Update, Entra and M365.
  The only network write is the opt-in `-EgressBlockListPath` list you supply
  yourself, with its limits in `docs/residual-risk.md`; a generic block list stays
  out of scope.

## Deliverables index

- `docs/research-and-coverage-matrix.md`. G1-G9 plus WS2 coverage map with sources.
- `docs/ws2-artifact-matrix.md`. WS2 artifact categories, linkage, actions, limits.
- `docs/operator-runbook.md`. The WS1 runbook.
- `docs/antimdm-scope.md`. MDM, Entra and Workplace Join scope: sources, evidence limits.
- `docs/antimdm-artifact-dossier.md`. Per-artifact REMOVE/DISABLE/SET/LEAVE dispositions (also `.json`/`.csv`).
- `docs/offline-inventory-coverage.md`. Which offline inventories exist, and what they can't see.
- `docs/live-lab-validation-plan.md`. WPBT, DFCI, the live-lab plan and its limits.
- `docs/residual-risk.md`. Consolidated limitations, scope boundaries, what isn't proven.
- `verify.py`. One-command portable verifier: suite, state validation, mutation controls, encoding and deliverable checks.
- `CONTRIBUTING.md`. Contributor guide covering encodings, PS 5.1 rules, R0 vs Windows CI vs R7 gates.
- `docs/crsi-sim-optimizer.md`. The zero-dependency, LLM-agnostic CRSI + SIM recursive optimizer (`optimizer/`).
- `docs/CHECKLIST.md`. Fixed-area propagation checklist skeleton (spec section 23); every marker fills from a `state/DELTA.jsonl` `change_id` at stage 9 or resolves `not-applicable` with predicate evidence.
- `catalog/surfaces.psd1`. Surface registry (spec section 24.2) enumerating every document surface that consumes a change, with authority, update mode, verifier, and coverage status; mirrored to `state/SURFACES.json`.
- `Windows_PowerShell_5.1_SKILL.md`. PowerShell 5.1 authoring constraints used by the servicer and emitted payload.
- `state/`. Engineering ledger: claims, guards, queue, handoff.

## Consolidated human-validation checklist

[Human-validation checklist (R7)](docs/human-validation-checklist.md). Executable
preflight, WS1/WS2 steps, expectations, pass/fail criteria, timeouts, aborts,
evidence and recovery. **Start here** before any Windows or lab execution.

[Propagation checklist skeleton](docs/CHECKLIST.md) is the fixed 12-area completion
contract for repository-wide propagation (spec section 23). Stage 9 is in progress in
area order: Areas 1-12 are filled (84 of 84 markers, every filled line citing its
`change_id` from `state/DELTA.jsonl`), 0 markers remain open. Document completion
is not execution — all R7 Windows/VM/firmware/tenant steps remain human-gated.
