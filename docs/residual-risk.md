# Residual risk and limitations

This file consolidates the limitations that are easy to lose between the README,
the runbook, and the research matrix. It does not certify production readiness.

## WS1 image servicing

- **No Windows runtime proof.** The repository's automated checks are PowerShell 5.1
  parse/source-contract tests plus portable Python checks; they do not execute
  `powershell.exe`, DISM, or `reg.exe` against a licensed Windows image. Static checks
  do not prove mount, hive-load, commit, discard, or boot behavior.
- **Strict offline preview defers index metadata.** `-WhatIf` invokes no native DISM and requires a positive explicit index. That index is not proof it exists or matches the target; real servicing retains native index listing/validation.
- **Actual target metadata is an operator gate.** The script displays native DISM index details but does not automatically validate OS version, architecture, edition, intended role, offline SOFTWARE build/UBR or languages. Record those facts from the actual image before servicing; a positive preview index is not target validation. The default-profile `NTUSER.DAT` is currently metadata-only and is not loaded.
- **WPBT is opt-in and unverified.** `DisableWpbtExecution=1` is a community-consistent
  recipe. Readback proves only that the DWORD was written; it does not prove WPBT
  suppression, and it cannot remove firmware, ESP, SPI, or already-executed payloads.
  Default runs leave the value unchanged.
- **Policy presence is not policy enforcement.** A registry value can be ignored,
  overridden by higher-precedence configuration, or differ by build/SKU/role. The
  manifest records bytes and typed readback, not runtime effectiveness.
- **The catalogue is data-driven and reviewable, not infallible.** The 159 static rows
  are validated against the schema and the pre-refactor golden snapshot. The WindowsAI
  rows retain a non-`Policies\...` path convention; that asymmetry is preserved rather
  than silently normalized and remains opt-in because the exact mapping is unverified.
  Unsourced rows default off; RDP disabling and Defender-adjacent/OS-upgrade rows are blocked.
  Store automatic app-update restriction is separately opt-in. An optional offline
  `-CataloguePath` is resolved as a normal FileSystem JSON leaf and captured once; the
  plan/apply/manifest share its path, SHA-256 and schema. A custom file is not trusted
  merely because it was supplied and is still subject to runtime validation. The authored
  Windows snapshot and path-refusal mocks remain unexecuted.
- **The direct non-Policies `AutoEnrollMDM` path is not implemented.** Evidence for a
  direct `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MDM` contract and its numeric
  encoding was exhausted; only the documented GPO `Policies` mapping is written.
  Offline writes cannot guarantee future enrollment prevention or unenroll an existing
  device.

## WS2 live remediation

- **Live phases are guarded, not runtime-certified.** `WIM-Servicer-0.1.0.ps1` is canonical;
  the standalone entry point and modules are compatibility forwarding shims. Real Apply,
  The mounted-image OfflineRemediation Apply and Rollback require separate explicit authorization switches and
  the risk gate. Task and service mutation remains refused. The live reduction setter
  covers exactly three sourced Policies values and preserves prior state in snapshots.
- **Apply/Verify/Rollback are not runtime-validated by the automated checks.** They are
  gated, backed-up, and source-contract tested, but no Windows host or disposable
  endpoint is available to the repository's test suite. A successful static check is not
  a destructive-action authorization.
- **Service and task rollback are incomplete.** Apply refuses management-service
  stop/disable and scheduled-task unregistration where rollback is not validated; the
  remaining rollback paths restore registry exports and public certificate metadata only.
  Private keys and server-side enrollment state are not locally recoverable.
- **Inventory is finite and context-limited.** It covers documented local surfaces,
  not every user hive, WAM/token store, provisioning-package location or content, event channel,
  or firmware mechanism. Offline WS1 now inventories only immediate `.ppkg` metadata at the
  conventional `Windows\Provisioning\Packages` root (INFERRED from the live WS2 convention);
  names are redacted, reparse points are skipped, and package contents are never opened or deleted.
  Missing or inaccessible records are not proof of absence, and
  an endpoint OS that is untrusted can produce incomplete or misleading local data.

## Scope boundaries

- No automatic network blocks. Attacker and legitimate tenant traffic may share
  Microsoft multi-tenant endpoints; blocking shared infrastructure would break Update,
  Entra, or M365 connectivity. G4 (network containment) is a deliberate non-goal:
  researched and deferred because shared Microsoft/365/Entra endpoints and DoH/IP-literal/DNS
  bypass cannot be cleanly separated without breaking Windows Update/Entra/365. No automatic
  network blocks are implemented; operator decision only.
- No production endpoint, tenant infrastructure, firmware, or external destructive
  testing is authorized by this repository. Human lab validation remains a separate gate.
