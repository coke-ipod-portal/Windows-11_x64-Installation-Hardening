# Windows-11_x64-Installation-Hardening

Defensive, research-backed hardening for Windows 11 x64, in two strictly separated
workstreams:

- **WS1 — OfflineImage** (`WIM-Servicer-0.1.0.ps1`): service one index of a Windows 11 x64
  install image on a trusted host before first boot — optional unverified WPBT registry value, MDM / Entra /
  Workplace-Join enrollment controls, and a justified privacy/hardening catalogue. See
  `docs/operator-runbook.md`.
- **WS2 — mounted-image only**: the nested WS2 adapter in `WIM-Servicer-0.1.0.ps1` operates only against an already-mounted Windows image passed with `-ImageRoot`. The former live-endpoint parameter set and dispatcher have been removed; no live inventory, endpoint mutation, or live rollback is supported. Offline Inventory / Plan / Apply / Verify / Rollback reuse WS1's offline hives, inventory helpers, and the curated three-value sourced re-enrollment-reduction catalogue. The shared pure row helper is `Get-WS2ReEnrollmentPolicyRows`; offline writes use `Add-OfflinePolicyValue` and `Test-OfflinePolicyValue`. Apply requires both `-AuthorizeOfflineApply` and `-AuthorizeOfflinePolicyWrite`; artifact deletion remains prohibited. This converges only applicable local configuration and does not simulate live join state, endpoint runtime state, tenant state, or enrollment prevention. See `docs/ws2-artifact-matrix.md` and `docs/human-validation-checklist.md`.

> **IR WARNING (WS2):** This is not a complete APT response. Use an authorized incident-response plan,
> qualified forensic preservation before cleanup, out-of-band communications, and credential/secret rotation.
> Local inventory may be incomplete or deceived because the endpoint OS may be untrustworthy.
> For suspected nation-state compromise, professional IR escalation and reimaging from trusted media are the
> default recommendation. In-place remediation is a containment stopgap.

WS2 **never** contacts, authenticates to, probes, or modifies tenant / attacker infrastructure.

## Repository layout

```
WIM-Servicer-0.1.0.ps1        Canonical WS1 + mounted-image-only nested WS2 implementation
                              (single production file; all shared helpers are functions inside it)
WIM-Servicer-Catalogue.json  WS1 static offline-policy catalogue (159 rows, data-driven; see below)
tests/                        Portable Python contract tests + Windows PowerShell parse/Pester harnesses
docs/                         Scope, coverage matrix, WS2 artifact matrix, runbook, validation checklist
state/                        Durable engineering ledger (HANDOFF, QUEUE, CLAIMS, LEDGER, GUARDS, ...)
```

## Prerequisites

- Windows PowerShell 5.1, Desktop edition, **elevated** (Run as Administrator).
- WS1: DISM present; a legitimate Windows 11 x64 ISO you are authorized to service.
- WS2: a Windows image already mounted at a dedicated directory — pass its root via `-ImageRoot`. The root must not resolve to the running OS. Live endpoint mode is intentionally unsupported.
- Python 3 for the portable tests. Pester 5 (Windows) for Windows-only parser/runtime checks.

## Quick start

WS1 (servicing a copy, then discard to rehearse):
```powershell
.\WIM-Servicer-0.1.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\rehearsal.wim -Backup -Discard
.\WIM-Servicer-0.1.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WhatIf   # preview, no writes
# Optional supply a vendor/published SHA-256; the script refuses to service a mismatch:
.\WIM-Servicer-0.1.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -ReferenceSha256 <64-hex>
# Optional JSON-lines evidence manifest (Part 11 step 9); written once, never overwritten:
.\WIM-Servicer-0.1.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup -EvidenceManifestPath C:\evidence\ws1-manifest.jsonl
```

WS2 against the image already mounted by WS1 (WHIM). Inventory and Plan are read-only. Preserve the Plan JSON and its SHA-256 before Apply; Apply is authorized explicitly and only writes the curated local policy rows to the mounted SOFTWARE hive:
```powershell
.\WIM-Servicer-0.1.0.ps1 -Phase Inventory -ImageRoot C:\mount\whim -WhatIf
.\WIM-Servicer-0.1.0.ps1 -Phase Inventory -ImageRoot C:\mount\whim -OutputDirectory C:\evidence
.\WIM-Servicer-0.1.0.ps1 -Phase Plan -ImageRoot C:\mount\whim -OutputDirectory C:\evidence
# Apply only after reviewing the generated plan and recording its SHA-256:
.\WIM-Servicer-0.1.0.ps1 -Phase Apply -ImageRoot C:\mount\whim -PlanPath C:\evidence\ws2-offline-plan.json -PlanHash <sha256> -AuthorizeOfflineApply -AuthorizeOfflinePolicyWrite -OfflineRecoverySourceAvailable -Confirm
.\WIM-Servicer-0.1.0.ps1 -Phase Verify -ImageRoot C:\mount\whim
```

There is no live-endpoint quick start: live WS2 was deliberately retired. The legacy compatibility shim `Invoke-EnrollmentRemediation.ps1` and the `src/*.psm1` test shims were retired on 2026-12-15; all production logic lives in `WIM-Servicer-0.1.0.ps1` and its `-Phase` mounted-image parameter set is the only WS2 entry point.

### One-command verification

From the repository root, the portable verifier runs the complete contract suite and
fails closed on any regression:

```bash
python3 verify.py
```

`verify.py` is read-only with respect to test data: it checks required deliverables,
source encodings, banned PowerShell 7-only constructs, catalogue validation, Markdown
links, state validation, and the mutation negative controls. A Windows PowerShell 5.1
runtime is optional; when absent, the parser, PSScriptAnalyzer, and Pester rungs are
reported as `SKIP` rather than counted as passed.


## Safety contracts (both workstreams)

- `-WhatIf` performs **no** log, backup, working-copy, mount, directory, or registry writes. WS1 preview suppresses native DISM entirely and requires an explicit positive `-Index`; native index/metadata validation is deferred to real servicing (`VERIFIED-LOCAL`: source/portable; Windows runtime unexecuted). Mounted-image WS2 preview exits before hive loading or output-directory creation.
- `-Force` is **rejected** (backups are never overwritten).
- A commit-capable run requires `-Backup`: the servicing target gets a non-overwriting `.bak` copy whose SHA-256 is verified before mounting. `-WhatIf` and `-Discard` do not require a backup because they do not commit image changes.
- Every commit requires `-WorkingCopyPath C:\work\serviced.wim`; in-place source-image commits are refused. The path is also required for `-Discard`, because DISM may mutate mounted WIM metadata; only `-WhatIf` may omit it. After `ShouldProcess` approval, the script copies the source to a new `.wim` path (existing destinations are refused), verifies its SHA-256 against the source, then mounts only the copy. Before approval it checks the destination volume has at least the source WIM's current byte length free; that minimum covers copy capacity only, not DISM mount/scratch space. The manifest identifies `source_image_file` separately from the servicing `image_file`. The script rejects reparse-point directories in the working-copy destination's existing ancestor chain, but does not prove physical-volume identity or resolve all aliases (for example mapped drives). Use distinct normal local paths and retain independent recovery media.
- Every destructive change is backed up first and is idempotent where feasible.
- WS1 refuses to write the live `HKLM/HKCU`; it writes only under uniquely named offline mount points. Offline provisioning-package inventory is bounded, read-only and metadata-only at the conventional `Windows\Provisioning\Packages` root: immediate `.ppkg` names are redacted, reparse points are skipped, and package contents are never opened or deleted. Attribution remains `unknown`; this does not establish enrollment linkage or package behavior.
- Real servicing displays native DISM index details but does not automatically validate target OS version, architecture, edition, intended role, offline SOFTWARE build/UBR or languages. Record and verify those facts on the actual image; a positive preview index is not target validation. Slice 5 implemented offline `target_metadata` (`CurrentVersion` + bounds-checked `ntdll.dll` PE machine arch) and Default-User `Users\Default\NTUSER.DAT` load/read-only summary/unload under a unique alias (`default_user_profile`, wired into `Dismount-OfflineHive` and `finally -HivesUnloaded`); real Windows image execution remains `gate:human`.
- WS2 exposes only the `OfflineRemediation` parameter set and **requires** `-ImageRoot` (the root of a mounted image such as `C:\mount\whim` containing `Windows\System32\config\SYSTEM`). It refuses an `-ImageRoot` that points at the running OS root. The live-endpoint parameter set and dispatch route have been removed; the mounted-image adapter does not inspect endpoint join state, current-user state, running services, tokens, or tenant state.
- Offline WS2 Apply requires both `-PlanPath` and `-PlanHash` from a reviewed Plan phase, plus `-AuthorizeOfflineApply` and `-AuthorizeOfflinePolicyWrite`. It verifies the plan hash before parsing, requires target `mounted-image` and the same normalized `ImageRoot`, compares the current offline inventory digest, and rejects a plan whose three curated policy rows do not match the current allowlist. These checks occur before creating `OutputDirectory` or writing policy values.
- Offline WS2 does not select incident enrollments or remove artifacts. It inventories bounded offline metadata and retains all discovered files, certificates, tasks, packages, and registry state; `Apply` writes only the three allowed sourced policy values.
- Offline WS2 inventory does not fabricate live UPN, tenant, device, token, join, or service state. No incident identifier input is exposed in the mounted-image parameter set.
- Before real Apply/Rollback, the offline risk gate requires `-OfflineRecoverySourceAvailable` (an operator acknowledgment that discard or a verified working-copy recovery source exists), or an explicit categorized `-RiskGateOverride`. This does not assess live sign-in, network, management, or EDR risks; never pass secrets. The risk summary marks those live risks unassessable offline.

## Exit codes (WS2)

| Code | Meaning |
|------|---------|
| 0 | Success |
| 10 | Parameter error |
| 11 | Not elevated |
| 12 | Phase gate (missing prior-phase artifact) |
| 13 | Plan hash mismatch |
| 14 | Inventory failure |
| 15 | Apply failure |
| 16 | Verify unresolved items |
| 17 | Rollback failure |

## Exit codes (WS1)

| Code | Meaning |
|------|---------|
| 0 | Success — commit or explicit discard completed cleanly (preview/declined paths return early and write nothing; see note below) |
| 1 | Any failure — preflight, validation (bad image/index/role), backup-hash mismatch, mount, hive load/unload, verification failure (refuses commit), commit/discard failure, or a cleanup failure that cannot be fully recovered |

WS1 deliberately collapses to a binary contract (0 = clean run, 1 = anything went wrong) so
the caller cannot accidentally treat a degraded-but-exited run as clean; the failure class and
the offending step are recorded in the console log (and `-LogPath`), not in the exit code.
Failure paths exit with 1: the catch-all `$script:ExitCode = 1` (FAILED message + stack), and
the finally block, which raises `$script:ExitCode = 1` if cleanup finds an orphaned hive, an
unfinished mount (e.g. an interrupted mount), a commit or discard that was started and
interrupted, or a failed cleanup-discard attempt. A mount directory that could not be removed
logs a warning but does not itself flip the exit code. See the tail of `WIM-Servicer-0.1.0.ps1` for the exact paths.

Two paths are special and do not take the commit path: `-WhatIf` preview and an operation
declined at the `ShouldProcess` prompt. Both return early, perform no writes, and leave the
process exit code to the natural script exit (the `exit $script:ExitCode` line is bypassed on
those paths); neither commits nor modifies any image.

## First-boot payload (Tier B, window W2)

The only permitted production artifact outside `WIM-Servicer-0.1.0.ps1` is the first-boot
payload, emitted from an in-file here-string so the servicer remains the single source of
truth. The emitted payload never imports or dot-sources the servicer.

Stage it against an already-mounted image (high-impact confirmation; `-WhatIf` prints the
plan and writes nothing):

```powershell
# From a dot-sourced or child-process context on the servicing host:
$r = New-WimServicerFirstBootPayload -ImageRoot C:\mount\whim -NvramMode EnrollmentOnly `
     -VerifyValues @(@{ Path='SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM'; Name='AutoEnrollMDM'; Data=0 }) `
     -RunId <run-id> -Confirm
$r.PayloadSha256   # byte-stable for a fixed servicer hash
```

WS1 can also stage it directly during a real apply run (mount live) with
`-StageFirstBootPayload` (plus `-NvramMode Off|EnrollmentOnly|Aggressive`, default
`EnrollmentOnly`, and `-StageFirstLogonTask` for the opt-in W3 first-logon task). While its mount is live, WS1 invokes or truthfully records every nested WS2
phase — `Inventory`, `Plan`, `RiskGate`, `Apply`, `Re-enrollment reduction`, `Verify`,
`First-boot staging`, `Rollback` — each with a result from
`AppliedOffline / StagedFirstBoot / Inventoried / Planned / NotApplicable / DeferredBlocked / Blocked`
plus a reason and evidence; phases are never silently skipped. All records land in the WS1
evidence manifest under `nested_ws2_phases` and as `Nested WS2 offline phase:` log lines.
Without `-StageFirstBootPayload`, staging is recorded `NotApplicable` with the operator-request
reason; `-Discard` runs record `NotApplicable` (staging would be discarded with the changes).
The WS2 standalone parameter set refuses both new WS1-only parameters.

Emitted into the image:

| File | Purpose |
|------|---------|
| `\Windows\Setup\Scripts\WimServicer\WimServicer-FirstBoot.ps1` | Payload (BOM-less ASCII; parses under Windows PowerShell 5.1) |
| `\Windows\Setup\Scripts\WimServicer\WimServicer-Config.json` | Deterministic step/verify/NVRAM-mode config |
| `\Windows\Setup\Scripts\WimServicer\WimServicer-Emission.json` | Emission manifest: hashes, actions, DeferredBlocked reasons |
| `\Windows\Setup\Scripts\SetupComplete.cmd` | Entry point; created fresh, or an existing script is preserved as `SetupComplete.cmd.oem.<sha256-12>` and chained first; always ends in an unconditional `exit /b 0` |
| `\Windows\System32\Tasks\WimServicer\FirstBoot-User.xml` | Opt-in W3 (`-StageFirstLogonTask`): first-logon task XML; registration/execution `OFFLINE-TASK-REGISTRATION-UNVERIFIED` |
| `\ProgramData\WimServicer\FirstLogon-Marker.ps1` | Standalone marker the W3 task runs at first logon (schema + UTC timestamp only; no identifiers) |

Payload behavior at first boot (SYSTEM, before first logon): bounded wall-clock budget,
per-step timeout, one retry maximum, idempotency marker `ProgramData\WimServicer\state.json`
(completed marker short-circuits with a recorded reason), JSONL event log + transcript under
`Windows\Logs\WimServicer\` mirrored to `ProgramData\WimServicer\`, `-Audit` read-only mode,
NVRAM dump-before-delete with per-variable classification (default `keep`; `EnrollmentOnly`
deletes researched enrollment candidates such as the Autopilot DeviceLink variables; deletion
success is only reported after readback proves absence), `-RestoreNvram <dump>` restore mode,
and no network access unless `-AllowNetworkVerify` with operator-supplied targets.

Known limits: `SetupComplete.cmd` does not run on OEM-keyed images except Enterprise/Server
editions (SOURCED `SETUPCOMPLETE-RUNTIME-004`); the W3 first-logon window is **opt-in**
(`-StageFirstLogonTask`): staging writes a plain scheduled-task XML + standalone marker script
and is labeled `OFFLINE-TASK-REGISTRATION-UNVERIFIED` (file placement only — never
`Register-ScheduledTask`; registration and first-logon execution must be observed on a real
boot); specialize `RunSynchronous` staging remains `DeferredBlocked` until its offline merge
path is proven;
NVRAM absence is claimed only where enumeration (`NtEnumerateSystemEnvironmentValuesEx`,
undocumented) or a per-name probe resolved; everything is local state — no server-side or
tenant record is touched. **Payload audit before any real deployment:** run the emitted
`WimServicer-FirstBoot.ps1 -Audit -Config <config>` on a booted disposable VM and read the
report under `Windows\Logs\WimServicer\`.

Byte-stability and PS 5.1 parse of the emitted payload are proved by
`tests/FirstBootPayload.Tests.ps1` (green on Windows CI synthetic fixture; real boot is R7).
**Payload signing vs pinned hash:** the emitted payload is **not** Authenticode-signed by this
repository. Integrity is pinned by SHA-256 in `WimServicer-Emission.json`, the WS1 evidence
manifest, and every payload log record (`self_hash`). Operators who require signed execution must
sign through their approved code-signing workflow and verify policy without bypassing execution
policy.

## Nested tiered phase mapping (WS1 outer / WS2 inner)

| WS2 phase | Tier | Offline mechanism | Window | Result code | What remains impossible |
|---|---|---|---|---|---|
| Inventory | A | Inspect mount, hives, files, cert stores, tasks, image shape (`golden` vs `captured`) | W1 | `Inventoried` | Live token, running service, current user, `dsregcmd` output |
| Plan | A | Build plan bound to inventory hash | W1 | `Planned` | Server-side state, per-device selection on a golden image |
| Risk gate | A | Image integrity, cleanup, recovery-source gate | W1 | `Planned` | Real sign-in, EDR, and network impact |
| Apply: policy/files | A | Write sourced machine Policies values only; artifact deletion refused | W1 | `AppliedOffline` / `Blocked` | Anything requiring a running OS or linked cleanup |
| Apply: NVRAM/live APIs | B | Staged first-boot payload (`SetupComplete.cmd`) | W2 (W3 opt-in) | `StagedFirstBoot` / `DeferredBlocked` | Firmware-locked vars; specialize `RunSynchronous` merge |
| Re-enrollment reduction | A/B | Three sourced Policies rows offline; runtime checks staged | W1/W2 | `AppliedOffline` / `StagedFirstBoot` | Server-side unenrollment, tenant-side assignment |
| Verify | A/B | Reread offline hives; payload self-report at boot | W1/W3 | `AppliedOffline` / `StagedFirstBoot` | Runtime confirmation without a real boot |
| Rollback | A/B | Working copy restore, `.oem.<hash12>` de-chaining, `-RestoreNvram` | W1/W3 | `AppliedOffline` / `StagedFirstBoot` | Server-side re-enrollment, firmware state |

Every nested phase returns one of the 7 result codes: `AppliedOffline`, `StagedFirstBoot`,
`Inventoried`, `Planned`, `NotApplicable`, `DeferredBlocked`, or `Blocked`.

Note on API naming: prompt text cites `NtEnumerateSystemEnvironmentValueEx` (singular); the
researched undocumented `ntdll.dll` export used in the payload is
`NtEnumerateSystemEnvironmentValuesEx` (plural `ValuesEx`, `SOURCED-THIRD-PARTY`
`NVRAM-ENUM-NT-001`), gated behind curated candidate-list + `bcdedit /enum firmware` fallback.

## WS1 source validation (Part 11 steps 1-2)

- **By-inspection format detection.** Before any mount, the script reads the image's first
  8 bytes and confirms the WIM-family signature `MSWIM\0\0\0`
  (`0x4D 0x53 0x57 0x49 0x4D 0x00 0x00 0x00`). A file whose extension is `.wim` but whose
  header is not a WIM-family container is refused regardless of extension. (SOURCED:
  `state/CLAIMS.csv` `WS1-FORMAT-INSPECT-001`.) Note: ESD and the first split-WIM segment
  share this signature, so the probe confirms a WIM-family container, not a specific variant;
  WIM/ESD/SWM dispatch remains extension-based.
- **Split WIM (`.swm`) is rejected** explicitly and out of scope.
- **Source SHA-256 is always recorded** for chain-of-custody, and, when `-ReferenceSha256`
  `<64-hex>` is supplied, a mismatch refuses to service the image. With no reference supplied,
  the script logs an honest "source authenticity not independently verified" warning and never
  claims the image is genuine.
- A structured evidence manifest (serviced WIM hash, catalogue path/hash/schema, per-setting before/after,
  tool versions, timestamps, verifier output — Part 11 step 9) is produced when `-EvidenceManifestPath`
  is supplied. It is **JSON-lines** (one object per line: a run envelope, then one record per setting
  with desired / before / after / passed), UTF-8 without BOM, LF. The path is reserved with
  `CreateNew` so it is **never overwritten**; it is emitted from `finally` on every exit path
  (success or failure) but never during `-WhatIf`. It records bytes written, not runtime/boot/firmware
  behavior (R7 human gate). Source SHA-256 computed during validation is included.

## WS1 offline-policy catalogue (data-driven)

`WIM-Servicer-Catalogue.json` holds the 159 static rows of the WS1 catalogue — the same
hive/path/name/type/data/category/original_line values and order as the operator-authored
inline catalogue. Each row carries a source label (`VERIFIED-LOCAL` / `SOURCED` /
`UNVERIFIED`) and a `claims` array mapping to `state/CLAIMS.csv` ids. Default-on rows require
exact first-party mappings; unsourced rows are off unless explicitly opted in. Store
`AutoDownload=2` is separately opt-in; RDP disabling and Defender-adjacent/Store OS-upgrade
rows are blocked.

WS1 optionally accepts `-CataloguePath C:\work\catalogue.json` (`-CatalogPath` alias);
when omitted it selects `WIM-Servicer-Catalogue.json` adjacent to the script. Relative
explicit paths resolve against the current PowerShell location. The path must
resolve through the FileSystem provider to an existing normal `.json` leaf, not a directory
or reparse point (including its ancestors). The script captures its bytes once, hashes those
raw bytes (SHA-256), and parses the same UTF-8 snapshot; both plan and apply reuse it. The
manifest records that selected path, digest and schema from the captured object, including if
the file changes between planning and apply. Invalid JSON, missing paths and unsafe providers
are refused, not replaced with the default. The same runtime validation and safeguards apply
to a custom file; selecting a custom path is not an evidence or trust override. Preview only
reads the catalogue and emits no output files; `-CataloguePath` is not a WS2 parameter.

Each row also carries the documented decision fields, because a registry value with no
recorded goal, impact and validation method cannot be reviewed before it is written:

| field | meaning |
| --- | --- |
| `goal` | which goal of the mission the row serves (`G1`–`G9`) |
| `scope` / `role` / `default_state` | machine vs default-user, policy vs data, and whether the row is written by default (`on` / `off` / `opt-in`) |
| `purpose` / `mechanism` | what the row is for and which component is expected to read it |
| `skip_switch` | the `-Skip*` switch that removes it from a run |
| `impact` | the functionality the operator gives up |
| `uncovered` | the paths the row does **not** cover (per-user policy, tenant-side enforcement, values a build ignores) |
| `offline_validation` / `runtime_validation` | what readback proves, and what only the R7 human gate on a booted image can confirm |
| `requires_before_first_boot` | whether the value must land before OOBE for it to matter |

The product enforces the same contract at runtime: `Get-PolicyCatalog` throws on a row that is
missing or has an empty documented field, a goal outside `G1`–`G9`, an unrecognised
`default_state` or evidence label, a row with no claim anchor, a non-boolean
`requires_before_first_boot`, a row without applicability, a SOURCED row without a source mapping, or a row with no runtime-validation statement. The code-side
parameter rows (`AllowTelemetry`, `DODownloadMode`, deferrals, the opt-in `TargetReleaseVersion`
pin) carry the same provenance shape under the label `OPERATOR-PARAM`, because their **value**
is an operator decision even though their path and policy identity are catalogue facts.

Provenance travels with the value: every `setting` record in the evidence manifest carries
`catalogue_id`, `claims`, `evidence_label`, `goal`, `runtime_validation` and
`still_needs_runtime_validation`, `applicability`, `blocked_reason` and `provenance_role`, so a written byte can always be traced back to a reviewable
row. Rows whose label is `UNVERIFIED` are named in the plan, marked `[UNVERIFIED: <id>]` in the
`-WhatIf` preview, and listed in the manifest envelope. The only current `UNVERIFIED` catalogue
row (`W1-0157`, `autoWorkplaceJoin`) is now excluded from writes by default; it requires the
separate `-EnableUnverifiedWorkplaceJoinValue` opt-in in addition to any category selection.
This opts into writing the value only and makes no runtime-effect claim. The four param-driven
rows (AllowTelemetry, DODownloadMode, DeferFeatureUpdatesPeriodInDays,
DeferQualityUpdatesPeriodInDays) and the opt-in TargetReleaseVersion pin remain in
`Get-PolicyCatalog` because their data is parameter-driven. WPBT (`DisableWpbtExecution`, SYSTEM hive) is intentionally NOT in this file: the value is written only when `-EnableUnverifiedWpbtValue` is explicitly supplied. It is UNVERIFIED as OS behavior; default runs leave it unchanged (see R7/human gate).

Tests: `tests/test_ws1_catalogue_documentation.py` holds the documented-field contract,
the `UNVERIFIED` allowlist (currently the single row `W1-0157`), and negative controls that
strip the loader checks, the disclosure lines or the manifest provenance and assert the
detectors fire. `tests/test_ws1_catalogue_contract.py` proves equivalence with the committed
pre-refactor snapshot (`tests/ws1-catalogue-golden.json`), validates the schema (ids,
positions, types, categories, unique path+name, non-empty lists), requires every claim id
to resolve in `state/CLAIMS.csv`, and runs negative controls (bad schema version, bad type,
mismatched REG_DWORD/REG_SZ data, duplicate position, unknown claim, non-unique path+name,
param-driven slot used by a static row). `tests/test_ws1_catalogue_snapshot.py` checks the
custom/default path and single-byte snapshot wiring, manifest provenance and WS2 context
separation; its authored Windows fixture is in `tests/WIM-Servicer.DotSource.Tests.ps1`
(Windows execution remains unverified).

**Path-inconsistency finding (preserved verbatim):** the three WindowsAI rows
(`DisableImageCreator`, `DisableCocreator`, `DisableGenerativeFill`) inherit a
non-`Policies\...` path convention (`Microsoft\Windows\CurrentVersion\Policies\Paint`).
These are intentionally NOT silently normalized — see claim `WS1-CATALOGUE-PAINT-001`. The
operator must confirm the intended path before production use.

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
Invoke-Pester -Path tests/WS2.Remediation.Tests.ps1,tests/WIM-Servicer.DotSource.Tests.ps1 -CI   # Windows CI; UNEXECUTED locally (no pwsh)
.\tests\ps-analyzer-check.ps1                             # R2, see rung table below
```

`verify.py` is the R0 entry point: it runs the portable suite, the state validator, the
mutation negative controls, encoding/compatibility checks, and required-deliverable
checks. The individual commands above remain available for narrower reruns; `verify.py`
does not replace R1/R2/R4 or the human Windows gates.

| Rung | What it is | Status this session |
|------|------------|---------------------|
| R0 | Local invariants (Python): BOM, banned PS-7 syntax (incl. extracted emitted payload + negative control), canonical `[8,4,4,4,12]` GUID validator, guard markers, exit-code reachability, backup-or-abort, inventory redaction, fail-closed selection, WhatIf-safe hashing, Pester module scoping, catalogue schema/uniqueness, per-row documented catalogue fields (incl. `tier`/`window`), unverified-row disclosure, evidence provenance, workflow schema, Pester container/block/`$PSScriptRoot`/BeforeAll checks, image-shape classifier, WS2 RiskGate deferred risk dimensions, `bcdedit`/`bcdboot` quoting & stderr capture, `SetupComplete.cmd` chaining invocation contract, audit-fix regression guards, claims provenance, claims `recheck_by` freshness gate (time-sensitive labels require a valid ISO date after the access anchor; no default-on row may be gated by an expired claim), LEDGER.jsonl append-only row contract (unique id, ISO date, 12-hex fp or later supersede, ordered supersedes), and CRSI+SIM optimizer tests (`structural`, `safety_docs`, `prompt_compliance`, `deep_correctness`, `all`) | **RUN — 404 tests pass** |
| R1 | Windows PowerShell 5.1 parser | **RUN — current-branch Windows CI run 49537740759** (product commit `ac84538`): WS1, WS2 and shim PowerShell 5.1 parser checks plus malformed-input negative controls passed; no real WIM was serviced. |
| R2 | PSScriptAnalyzer (pinned 1.25.0) | **RUN — current-branch Windows CI run 49537740759** (product commit `ac84538`): pinned settings, negative controls and fail-on-actionable-finding gate passed with zero findings over product files and test harnesses. PS 5.1 compatibility remains enforced by R1 plus the banned-construct detector; Pester `Should` is excluded from platform-command compatibility analysis as an external Pester assertion cmdlet. |
| R3 | Catalogue cross-checks | **RUN — data-driven catalogue landed** (`WIM-Servicer-Catalogue.json`, 159 static rows; 4 param-driven rows + optional TargetRelease pin stay in code; per-row labels + CLAIMS id mapping; contract test proves byte-equivalence with the pre-refactor snapshot and rejects malformed data) |
| R4 | Pester (mocked) | **RUN — current-branch Windows CI run 49537740759** (product commit `ac84538`): authored Pester contracts passed for shared helpers, WIM dot-source/context isolation, mounted-image parameter boundaries and preview, WS1 preview/catalogue, mounted-image IR warning, and bounded provisioning-package metadata. Tests use mocks/synthetic fixtures; no real image or live endpoint was modified. Windows PowerShell is unavailable locally. |
| R5 | WhatIf/preview/failure-injection | **RUN — current-branch Windows CI run 49537740759** (product commit `ac84538`): synthetic preview/discard harness passed, including strict no-write WhatIf, explicit-index behavior, native-DISM isolation, and failure-cleanup assertions. This does not establish real-image servicing outcomes. |
| R5b | Byte-level hive verification | **RUN — current-branch Windows CI run 49537740759**: regipy 6.5.0 parsed the `reg.exe save`-exported fixture hive; positive assertions and five negative controls passed. Portable rejection-path tests also run on the portable runner. **NOT run against a serviced image** (no real WIM in CI); that remains a human gate. |
| R6 | CI green on this branch/commit | **RUN — commit `6f72270` passed current-branch CI** (workflow run 49539069381; duplicate run 49539080667 also succeeded): state, portable-tests, Windows parse/analyzer/Pester/preview, and R5b all green. Future changes still require their own check. |
| R7 | Real Windows host / VM / firmware / tenant | **HUMAN GATE** — see `docs/human-validation-checklist.md` |

## Honest residual risk

The consolidated limitations statement lives in [`docs/residual-risk.md`](docs/residual-risk.md);
the bullets below summarize the highest-impact boundaries.

- **WPBT `DisableWpbtExecution` is opt-in and UNVERIFIED** as OS behavior (community-consistent). Without `-EnableUnverifiedWpbtValue`, the script leaves it unchanged. Readback proves bytes only; it does not prove WPBT suppression, and cannot remove firmware/ESP/SPI payloads.
- **MDM/Workplace Join policy is written by WS1's default catalogue; WS2 mounted-image-only remediation writes the same three sourced values against the mounted image.**
  `WIM-Servicer-Catalogue.json` carries three `AntiMDM` rows that are applied on a default run
  (no `-SkipAntiMDM`): `AutoEnrollMDM=0` and `DisableRegistration=1` under
  `SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM`, plus `BlockAADWorkplaceJoin=1`
  under `SOFTWARE\Policies\Microsoft\Windows\WorkplaceJoin`. These follow the documented GPO
  *Policies* path only (see `docs/antimdm-scope.md`). Against a mounted image, the `-OfflineRemediation` path writes these only after reviewed-plan, current-inventory, explicit authorization, recovery acknowledgment, and `ShouldProcess` gates. The direct non-
  `Policies` `AutoEnrollMDM` path remains out of scope (`blocked(evidence-exhausted)`).
  Adding these values does not guarantee a device will not later enroll via tenant, user,
  provisioning package, domain GPO, Autopilot (v1/v2), firmware, or online workflow, and it does
  not unenroll an already-enrolled device.
- **WS2 Apply is destructive and UNVERIFIED at runtime** (no Windows host in this sandbox). It is
  gated, backed-up, and idempotent by design, but full validation is a human/Windows gate (R7).
- **No automatic network blocks.** Per Part 13, attacker-tenant traffic may share Microsoft
  endpoints; blocking them would break Windows Update / Entra / M365. Network containment is
  deferred to an operator decision with tenant-owned infrastructure.

## Deliverables index

- `docs/research-and-coverage-matrix.md` — G1-G9 + WS2 coverage map with sources.
- `docs/ws2-artifact-matrix.md` — WS2 artifact categories, linkage, actions, limits.
- `docs/operator-runbook.md` — WS1 runbook.
- `docs/antimdm-scope.md` — MDM / Entra / Workplace Join scope, sources, and evidence limits.
- `docs/offline-inventory-coverage.md` — which offline inventories exist and what they cannot see.
- `docs/live-lab-validation-plan.md` — WPBT / DFCI / live-lab plan and its limits.
- `docs/residual-risk.md` — consolidated limitations, scope boundaries, and what is not proven.
- `verify.py` — one-command portable verifier (suite, state validation, mutation controls, encoding and deliverable checks).
- `CONTRIBUTING.md` — contributor guide (encodings, PS 5.1 rules, R0 vs Windows CI vs R7 gates).
- `docs/crsi-sim-optimizer.md` — zero-dependency, LLM-agnostic CRSI + SIM recursive optimizer (`optimizer/`).
- `Windows_PowerShell_5.1_SKILL.md` — PowerShell 5.1 authoring constraints used by the servicer and emitted payload.
- `state/` — engineering ledger, claims, guards, queue, handoff.

## Consolidated human-validation checklist

[Human-validation checklist (R7)](docs/human-validation-checklist.md) — executable preflight, WS1/WS2 steps, expectations, pass/fail criteria, timeouts, aborts, evidence and recovery. **Start here** before any Windows or lab execution.
