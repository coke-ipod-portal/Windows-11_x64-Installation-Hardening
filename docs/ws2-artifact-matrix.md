# WS2 artifact-category matrix (live remediation with offline applicability)

Discovery is **read-only** during Inventory. Each live artifact is recorded with locator, type,
observed data (redacted where sensitive), linkage to a selected enrollment, attribution, and
proposed action. Only artifacts with recorded linkage evidence to a selected enrollment are eligible
for removal in Apply. `unknown` attribution means **retained and reported**.

Source labels: SOURCED = primary Microsoft source; UNVERIFIED (community-consistent) = community
write-up, not a primary Microsoft contract. The offline column below is a code-surface audit, not a
claim of runtime coverage or artifact attribution.

| # | WS2 category / live locator | Offline WIM path (code-audited) | Live WS2 path | Convergence and offline limit |
|---|---|---|---|---|
| 1 | Entra join / registration (`dsregcmd /status`) | No dsregcmd or live join-state reader; offline SOFTWARE enrollment count is separate metadata only. | Local registry/CIM indicators only; dsregcmd is intentionally not invoked because DeviceAuthStatus can require network access. No tenant operation. | Both are inventory contexts only; offline image cannot establish current join state or tenant registration. |
| 2 | MDM enrollment (`HKLM\SOFTWARE\Microsoft\Enrollments\{GUID}`) | `Get-OfflineEnrollmentInventory`: count/presence only; names and values intentionally omitted; no removal. | Inventory and selected linked key removal with backup per plan. | Both preserve unknown state; offline count cannot attribute entries to a selected live enrollment. |
| 3 | OMADM account (`...\Provisioning\OMADM\Accounts\{GUID}`) | No dedicated offline OMADM inventory/removal path identified in WIM code. | WS2 inventory/action path per locally correlated plan, if supported. | No offline handling currently; do not infer equivalence from an enrollment count. |
| 4 | Enrollment scheduled tasks (`\Microsoft\Windows\EnterpriseMgmt\{GUID}\*`) | `Get-OfflineScheduledTaskInventory` parses task files read-only and reports metadata; no task deletion. | Plan records linked tasks as retained with a reason; Apply independently refuses task removal until exact task identity and rollback/re-registration are validated. | Same evidence-preservation intent; offline parser does not establish current task registration or selected-enrollment linkage. |
| 5 | MDM device certificates (`Cert:\LocalMachine\My`) | `Get-OfflineCertificateInventory` reports store/entry names only; no certificate data, issuer, trust, or removal. | Live certificate metadata inventory; subject/issuer are redacted by default. Removal only if linked and backed up; MS-Organization-Access is always retained. | Offline names cannot prove certificate identity/linkage; never export private keys. |
| 6 | Root / intermediate CAs (`Root`, `CA`) | Limited offline certificate-store name inventory only; no trust assessment/removal. | Inventory/flag for human investigation; do not auto-remove. | Both require careful trust/linkage analysis; offline inventory does not prove a CA is malicious or enrollment-delivered. |
| 7 | Management agent / IME (service + registry) | WIM `Get-OfflineServiceInventory` and generic registry inventory surfaces do not provide verified IME-specific attribution or removal. | Registry artifact planning is scoped separately; Apply refuses service stop/disable until a durable, tested service-state rollback is implemented. | Generic offline service metadata is not proof of tenant linkage; no offline stop/disable equivalent. |
| 8 | Pushed policies (`PolicyManager\Providers\{GUID}` etc.) | Offline registry inventories/policy readback may observe selected hive data; no provider-attributed cleanup. | WS2 records provider-linked evidence; selected cleanup may leave tattooed settings. | Local policy values can be shared/overridden; offline state cannot prove which tenant delivered a value. |
| 9 | Per-user WAM / Workplace Join (`HKCU` paths) | No user-profile hive targeting in current WIM remediation path; no token-content inspection. | WS2 inventory is metadata-only and context-limited; token contents are never read/exported. | A generic image cannot safely select an incident user/profile; offline token/cache cleanup is not implemented. |
| 10 | Provisioning packages (`C:\Windows\Provisioning\Packages\*.ppkg`) | `Get-OfflineProvisioningPackageInventory`: immediate `.ppkg` metadata-only (redacted filename, length, status); reparse/limit/missing reported; no package contents opened, attribution unknown, no deletion. | WS2 inventory/action only where a specific package is linked and removal is authorized/researched. | Conventional root is INFERRED from the live WS2 path, not a primary target-build contract; generic presence does not prove malicious/enrollment linkage or package behavior. |
| 11 | Event logs (DeviceManagement, AAD, TaskScheduler) | WIM does not export/hash these channels from an offline image. | WS2 may preserve selected live event-log evidence before actions. | Offline event-log parsing/export is not implemented; channel availability varies. |

**Interpretation:** this is a code-surface crosswalk, not a claim that every live action is supported or
that offline and live results are interchangeable. Where the offline column says no dedicated path,
that category remains outside WIM's current scope. WS1's researched local re-enrollment policy
catalogue is shared by the guarded `ReEnrollmentReduction` phase for exactly three sourced
Policies rows; generic artifact Apply remains separate and offline artifact removal stays `Blocked`. The optional `-CataloguePath` is offline-only and refuses in WS2. WS1 captures one normal FileSystem JSON leaf snapshot (path/hash/schema) for planning, apply and manifest; a custom path does not bypass row validation or change live parameter context.

## Nested phase outcomes: live and offline contexts

| WS2 phase | Live-machine path | Offline-image path in `WIM-Servicer-0.1.0.ps1` | Shared functions / convergence | Cannot be done offline |
|---|---|---|---|---|
| Inventory | `Invoke-Inventory` collects local enrollment/artifact observations; evidence export is phase-specific. | Existing finite file/hive inventory helpers run against the mounted image. Manifest reports `Inventoried` only when the servicing run completes. | Reuse explicit artifact categories and evidence/report conventions; offline reads do not claim live state. | `dsregcmd`, running services, current user, live tasks/cert stores, and token/WAM contents are not simulated. |
| Plan | `Invoke-Plan` consumes a prior inventory and local enrollment selection; unknown/unlinked items remain retained. | `Get-PolicyCatalog` selects image configuration; phase result is `Planned`, not a selected incident-enrollment deletion plan. | Catalogue/configuration planning converges on supported local policy intent only. | No incident-specific enrollment selection or linkage can be established from a generic image. |
| Risk gate | `Get-ApplyRiskGateSummary` gates live Apply on acknowledged break-glass and BitLocker recovery prerequisites or categorized override. | `Get-OfflineNestedWs2PhaseResults` reports `Planned` only when source hash is recorded, the working copy hash matched, hive and mount cleanup completed, verification passed, commit/discard is resolved, and the original source still exists with a hash matching its pre-run value; otherwise `Blocked` with failed check names. This complements, but does not replace, WS1 host/image preflight. | Both gate writes, but the assessed risks and evidence are context-specific. | Sign-in lockout, tenant-management loss, live BitLocker recovery access, VPN/network, and EDR coverage cannot be assessed offline. |
| Apply | `Invoke-Apply` applies only backed-up, selected, linked plan actions under confirmation. | Policy writes occur only in loaded offline hives; the nested `ArtifactRemoval` outcome is always `Blocked`. No provisioning package, enrollment leftover, certificate, or persistence item is deleted. | Supported policy values may converge where the same researched catalogue applies; live artifact actions do not. | Live disconnect/leave behavior, selected enrollment cleanup, certificate/task/service changes and tenant-side state are unavailable offline. |
| Re-enrollment reduction | Canonical WS2 has a guarded three-value setter with prior-state snapshots and rollback; explicit `-AuthorizeLivePolicyWrite` is required. | The image policy catalogue applies only its selected sourced settings. Phase outcome states whether settings were committed, discarded, or blocked. | Shared paths are exact; runtime equivalence and enrollment prevention are not claimed. | User/app-triggered enrollment, tenant assignment, domain policy, provisioning actions and online workflows remain outside offline control. |
| Verify | `Invoke-Verify` compares fresh local inventory with the authorized plan. | WIM rereads offline values before hive unload; manifest reports `Applied` only when verification ran and passed. Runtime/OOBE behavior remains unverified. | Typed value validation and evidence concepts converge; no live enrollment status is inferred. | Boot behavior, OOBE, active join state, policy refresh, and effectiveness on a running endpoint. |
| Rollback | `Invoke-Rollback` restores available local backups; server-side enrollment cannot be recreated locally. | WS1 discards the mounted image on discard/failure or relies on the independent verified copy/backup for recovery; manifest reports `Discarded` after a completed discard and `NotApplicable` after a commit (no live rollback is claimed). | Preserve evidence, verify hashes, and report recovery outcomes. | Recreating tenant enrollment or restoring server-side assignments and associations. |

The WIM manifest's nested phase records are outcomes for the offline execution only. They do not
represent invocation of the live functions. `ArtifactRemoval=Blocked` is intentional: WS1 inventory
is read-only and there is no safe image-level enrollment attribution/removal adapter.

## IR boundaries (mandatory)

- This is **not** a complete APT response. Forensic preservation (memory/disk) must precede
  cleanup. Suspected nation-state compromise -> professional IR + reimage from trusted media.
- Never contact, authenticate to, probe, or modify tenant/attacker infrastructure.
- Local OS may be untrustworthy; inventory can be incomplete or deceived.
- `MS-Organization-Access` (Entra device identity cert) must never be deleted.
- Unrelated accounts, certificates, management components, and configuration are never touched.
