# Residual risk and limitations

This file consolidates the limitations that are easy to lose between the README,
the runbook, and the research matrix. It does not certify production readiness.

## WS1 image servicing

- **No Windows runtime proof.** The repository's automated checks are PowerShell 5.1
  parse/source-contract tests plus portable Python checks; they do not execute
  `powershell.exe`, DISM, or `reg.exe` against a licensed Windows image. Static checks
  do not prove mount, hive-load, commit, discard, or boot behavior.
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
  than silently normalized and requires operator confirmation.
- **The direct non-Policies `AutoEnrollMDM` path is not implemented.** Evidence for a
  direct `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MDM` contract and its numeric
  encoding was exhausted; only the documented GPO `Policies` mapping is written.
  Offline writes cannot guarantee future enrollment prevention or unenroll an existing
  device.

## WS2 live remediation

- **The live route is deliberately fail-closed.** The standalone WS2 entry point and
  helper modules remain separate from the required single-file architecture. The copied
  orchestration in `WIM-Servicer-0.1.0.ps1` is not dispatched by the public live route.
- **Apply/Verify/Rollback are not runtime-validated by the automated checks.** They are
  gated, backed-up, and source-contract tested, but no Windows host or disposable
  endpoint is available to the repository's test suite. A successful static check is not
  a destructive-action authorization.
- **Service and task rollback are incomplete.** Apply refuses management-service
  stop/disable and scheduled-task unregistration where rollback is not validated; the
  remaining rollback paths restore registry exports and public certificate metadata only.
  Private keys and server-side enrollment state are not locally recoverable.
- **Inventory is finite and context-limited.** It covers documented local surfaces,
  not every user hive, WAM/token store, provisioning package, event channel, or
  firmware mechanism. Missing or inaccessible records are not proof of absence, and
  an endpoint OS that is untrusted can produce incomplete or misleading local data.

## Scope boundaries

- No automatic network blocks. Attacker and legitimate tenant traffic may share
  Microsoft multi-tenant endpoints; blocking shared infrastructure would break Update,
  Entra, or M365 connectivity.
- No production endpoint, tenant infrastructure, firmware, or external destructive
  testing is authorized by this repository. Human lab validation remains a separate gate.
