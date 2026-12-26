# Research pass, round 12 (external sources)

Scope: the claims that gate firmware writes and provisioning changes. This is not a complete pass over the whole claims register (225 rows). Items marked OPEN are still unresearched or unresolved.
Method: web search only (no page-by-page fetch in this pass). Search snippets are not treated as full-page evidence; a row is SOURCED only when the wording is quoted from a snippet and the URL is the one returned.

## Results
1. Device Link variable names (R12-RES-001). Microsoft Learn versions disagree: an en-US fetch in round 6 listed DeviceLinkId, DeviceLinkJwtCompressed, DeviceLinkJwtLastWrite and DeviceLinkCreationTimeUtc; an es-ES snippet (dated 12/09/2026) lists DeviceLinkId, DeviceLinkBlob and DeviceLinkUtc. The script's delete scope already covers the union of six names, so both versions are covered. No code change. DeviceLinkBlob and DeviceLinkUtc stay UNVERIFIED as primary.
2. Third-party evidence on DeviceLinkCreationTimeUtc (GitHub issue, call4cloud, 2026-11): reports that a removal script which omitted this name left it behind. Our removal scope includes it and reads back every name. Reported, not reproduced.
3. TenantLockdown CSP (R12-RES-002): Microsoft Learn DDF defines RequireNetworkInOOBE as a boolean under ./Vendor/MSFT/TenantLockdown. This is primary for the policy node. It does not name a UEFI variable.
4. FORCED_NETWORK_FLAG (R12-RES-003): a 2022 post by Michael Niehaus describes the UEFI variable, its first byte meaning (1 = enabled), clearing by setting it null, and a sysprep step needed on Windows 11. Personal blog, not Learn. The namespace GUID is still NOT confirmed by any source in this pass.

## OPEN (not researched in this pass)
- The namespace GUID for FORCED_NETWORK_FLAG (A001-FORCEDNET-LOCATOR): no primary source found yet.
- The Company Portal provisioned-package prefix (C-0039).
- DisableWpbtExecution (C-0012), autoWorkplaceJoin (C-0018).
- Service Start-value targets (C-0024..C-0027): the value meaning is known; the choice of services is not.
- Windows 11 build applicability of the DISM and Appx claims (DISM documentation pages were read as search snippets only).
- The remaining roughly 200 register rows.

## Gaps
All sources above were read through search snippets, not full fetches. Execution on a physical Windows 11 machine remains UNEXECUTED and is a human gate.
