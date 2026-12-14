# SPEC_WS2 — Live Remediation (WS2) + Nested Mapping + Network

## Role

WS2 is the inner stream of WS1, not independent. For every WS2 phase implement/document: Live-machine path | Offline-image path | Shared functions/convergence | What cannot be done offline. During WS1 invoke applicable offline adapter per phase; each returns Applied/Inventoried/Planned/NotApplicable/Blocked with reason. Never silently skip, never simulate live behavior. Where valid offline equivalent exists, reuse same catalogue/classification/validation/verification helpers. Nesting never overrides stricter safety: WS1 persistence inventory read-only; WS1 must not auto-delete provisioning packages/enrollment leftovers/certs/persistence findings; prohibited offline deletions produce guarded refusal not simulated success; offline remediation only on artifacts actually present in image with recorded evidence+authorization; never embed live incident IDs/tenant IDs/UPNs/device IDs in image. "Matches remediated end state" = applicable researched local policies/config converge only — not identical runtime state, server-side enrollment removal, recreated join state, or guaranteed prevention.

## Warning (README + console banner, verbatim)

This is not a complete APT response. Use an authorized incident-response plan, qualified forensic preservation before cleanup, out-of-band communications, and credential/secret rotation. Local inventory may be incomplete or deceived because the endpoint OS may be untrustworthy. For suspected nation-state compromise, professional IR escalation and reimaging from trusted media are the default recommendation. In-place remediation is a containment stopgap.

## Principles

No tenant IDs/indicators required as parameters. Discover enrollments locally; operator selects via locally discovered identifier in inventory output. Optional allow/deny hints may narrow, never widen. Each later phase refuses without required prior artifact.

## Phase 1 Inventory (default, read-only)

Hashed machine-readable JSON + readable report. Verify artifact locations/event-channel names for target build before relying on them. Research leads (not assumed facts): dsregcmd /status; MDM enrollments/OMADM accounts/PolicyManager provider/current state/provider IDs/UPNs; enrollment scheduled tasks incl EnterpriseMgmt; MDM device certs; Workplace Join/Entra device certs; enrollment-delivered root/intermediate CAs, VPN, Wi-Fi, client certs; management agents/services incl Intune Management Extension; deployed apps/scripts/remediation scripts; pushed Defender settings/exclusions; ASR/firewall/proxy/VPN/Wi-Fi; WDAC/AppLocker; local admin/group changes; LAPS/account/Hello for Business; update rings; BitLocker + recovery-key escrow state; tenant-controlled security/EDR onboarding; per-user work/school accounts; WAM/token-broker metadata only (never read/export token contents); provisioning packages; relevant event logs incl DeviceManagement/AAD operational channels after names verified. Export evidence with hashes before cleanup. Per artifact: path/locator, type, observed data (redacted), linkage evidence, attribution linked/possibly linked/unrelated/unknown, proposed action. Flag potentially attacker-delivered trusted roots (TLS interception risk). Flag BitLocker escrow concerns, recommend rotation via authorized procedures.

## Phase 2 Plan (read-only)

Hashed JSON + readable plan. Bind to source inventory hash. Only artifacts with recorded linkage to selected enrollment are candidates. Unknown = retained+reported. Every action: backup, rollback, risk, source/CLAIMS ID. Refuse stale/mismatched/hash-invalid plans.

## Phase 3 Risk Gate

Assess/display: account lockout (esp Entra-joined without local admin), loss of legitimate management, Windows Update impact, sign-in impact, BitLocker recovery risk, VPN/network, EDR coverage. Require documented break-glass local admin + available BitLocker recovery material before apply, or explicit recorded operator override. Do not print/request actual recovery secret in chat.

## Phase 4 Apply

Require: -PlanPath, matching plan hash, matching source inventory, elevation, completed evidence export, passed/overridden risk gate, ShouldProcess + high-impact confirmation, action-specific authorization. Prefer documented disconnect/leave mechanisms for join type; fall back to artifact-level removal only for researched artifacts after backup. Never touch unrelated accounts/certs/management/config. Expect policy tattooing; identify residual pushed settings, handle only per plan.

## Phase 5 Re-enrollment Reduction

Same researched enrollment controls as WS1 via live adapter, same limits stated.

## Phase 6 Verify

Post-checks vs plan; rerun Inventory+Plan for idempotence; expect no pending actions for removed items; report removed/retained/skipped/failed/unresolved with reasons. Do not claim server-side state from local checks.

## Phase 7 Rollback

Per-action: registry export re-import; cert metadata/public-cert restoration where possible; scheduled-task XML re-registration; firewall policy restoration. State honestly what cannot be restored. Server-side enrollment cannot be recreated locally.

## Required Offline-vs-Live Mapping

Inventory: Live=inspect join/registry/tasks/certs/services/users/logs/policies | Offline=inspect mounted files/offline hives only, do not fabricate dsregcmd/live token/running-service/current-user state.

Plan: Live=selected-enrollment removal plan from linkage | Offline=image-applicable config/inventory plan only, no live incident selection/IDs.

Risk gate: Live=sign-in/management/recovery/network/EDR risk | Offline=source-copy integrity, mount/hive cleanup, commit/discard, image rollback; live sign-in not assessable offline.

Apply: Live=authorized documented removal + researched artifact actions | Offline=only WS1-permitted catalogue/config writes; prohibited deletion = guarded refusal.

Re-enrollment: Live=write supported live local policies | Offline=write corresponding offline machine/default-user policies where applicable.

Verify: Live=live post-checks + repeat Inventory/Plan | Offline=reread offline values/artifacts, unload hives, verify image; defer runtime claims.

Rollback: Live=restore researched local artifacts where possible | Offline=discard mount or restore verified working copy; do not claim live rollback.

Convergence: reuse same pure helpers, catalogue rows, evidence labels, validation inside WIM-Servicer-0.1.0.ps1.

## Network Containment

Research before writing: Firewall rule evaluation, lead that explicit block rules take precedence, default outbound action, per-program/per-service scoping, WinHTTP vs WinINet/user proxy, DoH/hardcoded-IP bypass, non-HTTP transports. Attacker+legitimate tenants may share Microsoft multi-tenant endpoints; domain/IP/DNS blocks may break Update/Entra/M365/CDNs/DNS. Prefer enrollment removal + disabling local triggers. Block only infrastructure verified from local evidence/authoritative intel as attacker-dedicated. Never block shared Microsoft/CDN/DNS wholesale. Generic endpoint list never automatic block list. Evaluate tenant-scoped restriction only from current primary docs where org owns required infrastructure. Document limits of domain/DNS (DoH, IP literals, shared names), IP (rotation, shared hosting), cert trust removal (TLS/app side effects). Rules: named/grouped/tagged with run ID; backed up first (authorized firewall-policy export); intended-vs-effective semantic diff; removable via tested rollback. Do not invent offline firewall mechanism; if no supported offline path, return NotApplicable/Blocked.
