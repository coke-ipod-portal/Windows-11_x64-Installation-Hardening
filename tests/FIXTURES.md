# Fixture coverage (spec 19.3, 19.4 and the union in 34)

Which required fixture families have a test, and what that test exercises:

- **product**: a test runs product code under that condition. Pester and the
  end-to-end script run only on Windows CI.
- **partial**: a test touches the condition but not the whole of it.
- **source only**: a portable test reads the product source; nothing runs.
- **repository**: about this repository's records or tooling, not the product.
- **none**: no test.

`tools/validate_v8_invariants.py` checks only the length of its two name lists.
The firmware names in `tests/test_v8_firmware_contract.py` run against a model
written inside that file, not against the product, so they are not counted here.

## General (47): 24 product, 3 partial, 5 source only, 8 repository, 7 none

| Fixture | Coverage | Where or why |
|---|---|---|
| GoldenImage | product | WS2.Remediation.Tests.ps1 |
| CapturedImage | product | WS2.Remediation.Tests.ps1 |
| IndeterminateImage | product | WS2.Remediation.Tests.ps1 |
| EmptyClass | product | WS2.ClassSweep.Tests.ps1 |
| PartialEnumeration | product | WS2.ClassSweep.Tests.ps1 |
| UnknownAttribution | product | WS2.ClassSweep.Tests.ps1 |
| ConflictingAttribution | product | WS2.ClassSweep.Tests.ps1 (second tenant; another provider reached through the tenant) |
| CyclicDependencies | none |  |
| ProtectedSecurityComponent | partial | WS2.ClassSweep.Tests.ps1 (boot-start and framework retention; no security-class member is asserted) |
| MissingAuthorization | product | WS2.Approval.Tests.ps1 |
| ExpiredAuthorization | product | WS2.Approval.Tests.ps1 |
| ReplayedAuthorization | product | WS2.Approval.Tests.ps1 |
| ExpiredClaim | product | WS2.Approval.Tests.ps1 |
| InapplicableClaim | none |  |
| ConflictingClaims | none |  |
| StalePlan | product | ws2-transaction-e2e.ps1 (expired plan) |
| ChangedSource | product | WS2.Approval.Tests.ps1 |
| ChangedCatalogue | partial | WS2.Approval.Tests.ps1 changes the configuration digest, not the catalogue file |
| ChangedRegistry | product | WS2.Remediation.Tests.ps1 |
| InsufficientDisk | product | WS2.Approval.Tests.ps1 (WS2 refusal); test_ws1_format_validation.py (WS1 preflight order, source only) |
| StaleMount | product | WS2.Approval.Tests.ps1 (WS2 refuses a listed mount); test_ws1_format_validation.py (WS1 preflight, source only) |
| IncorrectMountOwner | product | WS2.Approval.Tests.ps1 (a mount this run did not create is refused, never unmounted); ws2-transaction-e2e.ps1 (ownership recorded) |
| HiveUnloadFailure | source only | test_powershell_source_contract.py |
| CleanupFailure | source only | test_ws1_format_validation.py (WS1 keeps a mount DISM still lists), test_servicing_transaction.py |
| IncorrectIndex | product | WS2.Approval.Tests.ps1 (plan from another index) |
| ExportedIndexChanged | none |  |
| UnsupportedBuild | none | the build is recorded and warned about, not gated; no test uses an older build |
| RuntimeWindowUnavailable | none |  |
| RuntimeStepInterrupted | product | FirstBootPayload.Tests.ps1 |
| RuntimeMarkerCorrupt | product | FirstBootPayload.Tests.ps1 |
| RuntimeMarkerStale | product | FirstBootPayload.Tests.ps1 |
| OverlappingRuntimeInvocation | product | FirstBootPayload.Tests.ps1 |
| ExistingDeploymentArtifact | product | FirstBootPayload.Tests.ps1 |
| MalformedManifest | repository | test_r5b_hive_verify.py (checker manifest) |
| ArtifactHashMismatch | product | SnapshotComparison.Tests.ps1, ws2-transaction-e2e.ps1 |
| CircularArtifactDependency | repository | test_v9_contract.py |
| UnknownTransactionOutcome | source only | test_servicing_transaction.py (no discard after a commit attempt) |
| PublicationFailure | source only | test_servicing_transaction.py, test_v9_contract.py |
| PartialFileWrite | source only | test_review_fixes.py (temp-file writers) |
| MemoryProjectionMismatch | repository | test_merged901_contract.py |
| DuplicateProblemEvent | repository | test_validate_state.py |
| TruncatedProblemEvent | none |  |
| ChangedEvaluator | repository | test_v9_contract.py |
| ContaminatedEvaluation | repository | test_crsi_optimizer.py |
| MissingDeliveryArtifact | repository | test_v9_contract.py |
| EmptyMandatoryGatePopulation | repository | test_release_status.py |
| UnsupportedFirmwareAccess | partial | FirstBootPayload.Tests.ps1 (error-code mapping only) |

## Firmware (46): 21 product, 11 partial, 2 source only, 1 repository, 11 none

| Fixture | Coverage | Where or why |
|---|---|---|
| FirmwareModeOff | product | FirstBootPayload.Tests.ps1 (audit run skips the inventory) |
| FirmwareProviderUnavailable | none |  |
| FirmwareProviderUnsupported | partial | FirstBootPayload.Tests.ps1 (error-code mapping only) |
| LegacyBios | partial | FirstBootPayload.Tests.ps1 (error-code mapping only) |
| UnknownFirmwareMode | none |  |
| VirtualFirmware | none | VM detection is untested |
| PhysicalFirmwareEvidence | repository | human gate; test_v9_contract.py keeps it unvalidated |
| FirmwareTargetMismatch | product | SnapshotComparison.Tests.ps1 |
| FirmwareRevisionChanged | product | SnapshotComparison.Tests.ps1 |
| DuplicateVariableNameDifferentNamespace | product | SnapshotComparison.Tests.ps1 |
| UnknownNamespace | product | FirstBootPayload.Tests.ps1 |
| UnknownVariable | product | FirstBootPayload.Tests.ps1 |
| UnknownAttributeBits | product | FirstBootPayload.Tests.ps1 |
| MalformedVariableMetadata | none |  |
| UnexpectedValueLength | product | FirstBootPayload.Tests.ps1 |
| UnsupportedValueEncoding | product | FirstBootPayload.Tests.ps1 |
| SensitiveVariableExcluded | partial | FirstBootPayload.Tests.ps1 (classification only; collection is not run) |
| AuthenticationMaterialExcluded | partial | FirstBootPayload.Tests.ps1 (classification only; collection is not run) |
| MetadataOnlyObservation | product | FirstBootPayload.Tests.ps1, SnapshotComparison.Tests.ps1 |
| CandidateListEmpty | none |  |
| PartialNamespaceCoverage | none |  |
| EnumerationTimeout | partial | FirstBootPayload.Tests.ps1 (error-code mapping only) |
| EnumerationAccessDenied | product | FirstBootPayload.Tests.ps1, SnapshotComparison.Tests.ps1 |
| PrivilegeUnavailable | partial | FirstBootPayload.Tests.ps1 (error-code mapping only) |
| FirmwareRestrictionReported | none |  |
| FirmwareErrorUnknown | partial | FirstBootPayload.Tests.ps1 (error-code mapping only) |
| FirmwareSnapshotHashMismatch | product | SnapshotComparison.Tests.ps1 |
| FirmwareSnapshotWrongDevice | product | SnapshotComparison.Tests.ps1 |
| FirmwareSnapshotIncomplete | partial | SnapshotComparison.Tests.ps1 (unreadable variables only; there is no incomplete status) |
| FirmwareObservationStale | product | SnapshotComparison.Tests.ps1 |
| FirmwareCoverageRegression | product | SnapshotComparison.Tests.ps1 (a variable the current snapshot never queried is CoverageChanged) |
| UnexpectedProtectedStateChange | partial | SnapshotComparison.Tests.ps1 (not specific to protected variables) |
| AdministrativeRemovalPending | product | FirstBootPayload.Tests.ps1 |
| AdministrativeRemovalUnverified | product | FirstBootPayload.Tests.ps1 |
| AdministrativeRemovalVerifiedWithinScope | product | FirstBootPayload.Tests.ps1 |
| ResidualAssociationObserved | product | FirstBootPayload.Tests.ps1 |
| ReassociationObserved | product | FirstBootPayload.Tests.ps1 |
| PostRestartStateChanged | none |  |
| PostColdBootStateChanged | none |  |
| BootEntryUnexpectedChange | partial | SnapshotComparison.Tests.ps1 (not specific to boot entries) |
| RecoverySupportUnavailable | partial | FirstBootPayload.Tests.ps1 (no automated restoration is claimed; no variable without a supported method) |
| RecoveryEvidenceMissing | product | FirstBootPayload.Tests.ps1 (no inventory in the run: RecoveryNotEstablished, no records) |
| RecoveryReportedButUnverified | none | nothing accepts a recovery report; every record says NotVerified |
| RecoveryVerifiedWithinScope | none | recovery is never verified |
| FirmwareWriteRefused | source only | test_nvram_coverage.py: no write API is declared |
| SecureBootModificationRefused | source only | test_nvram_coverage.py: no write API is declared |
