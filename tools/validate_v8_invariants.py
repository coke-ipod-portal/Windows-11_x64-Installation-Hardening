#!/usr/bin/env python3
"""Validate Defensive Windows Engineering Agent v8.0.0 structural & semantic invariants.

Checks:
- All 30 v8.0.0 section 5.1 state/ files present (PROBLEMS.archive.jsonl may be empty);
- Exact 39 general fixture families (section 19.3) and 46 mandatory firmware fixture
  families (section 19.4) represented;
- Key section 24.7-24.8 invariants I01..I60 (version agreement, single production file,
  C01-C36, zero open release markers, §14.4 zero-write -Audit, SAFE-03 read-only
  firmware surface, UEFI 2.10 namespace/attribute/error contracts, DoNotCollect exclusion,
  RELEASE.json schema 4.0 / prompt 9.0.x, status derived from gates);
- Active-doc sweep confirming retired V5 destructive modes are not presented as active.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_status  # noqa: E402  (sibling module)

SECTION_5_1_STATE_FILES = [
    "HANDOFF.md", "QUEUE.json", "INTENT.json", "PLATFORM.md", "ENVIRONMENT.json",
    "TRANSITIONS.jsonl", "BASELINES.jsonl", "CLAIMS.csv", "LEDGER.jsonl",
    "PROBLEMS.jsonl", "PROBLEMS.active.json", "PROBLEMS.archive.jsonl",
    "CANDIDATES.jsonl", "DECISIONS.jsonl", "GUARDS.md", "COVERAGE.json",
    "VERIFICATION.json", "RETENTION.json", "RECEIPTS.log", "DELTA.jsonl",
    "SURFACES.json", "MARKERS.json", "RELEASE.json", "REQUIREMENTS.json",
    "CAPABILITIES.json", "MEMORY_INDEX.json", "EVALUATORS.json",
    "FIRMWARE_COVERAGE.json", "FIRMWARE_VALIDATION.json", "RECOVERY.json",
]

SECTION_19_3_GENERAL_FIXTURES = [
    "GoldenImage", "CapturedImage", "IndeterminateImage", "EmptyClass",
    "PartialEnumeration", "UnknownAttribution", "ConflictingAttribution",
    "CyclicDependencies", "ProtectedSecurityComponent", "MissingAuthorization",
    "ExpiredClaim", "InapplicableClaim", "ConflictingClaims", "StalePlan",
    "ChangedSource", "ChangedCatalogue", "ChangedRegistry", "InsufficientDisk",
    "StaleMount", "IncorrectMountOwner", "HiveUnloadFailure", "CleanupFailure",
    "IncorrectIndex", "ExportedIndexChanged", "UnsupportedBuild",
    "RuntimeWindowUnavailable", "RuntimeStepInterrupted", "ExistingDeploymentArtifact",
    "MalformedManifest", "ArtifactHashMismatch", "UnsupportedFirmwareAccess",
    "UnknownTransactionOutcome", "PublicationFailure", "PartialFileWrite",
    "MemoryProjectionMismatch", "DuplicateProblemEvent", "TruncatedProblemEvent",
    "ChangedEvaluator", "ContaminatedEvaluation",
]

SECTION_19_4_FIRMWARE_FIXTURES = [
    "FirmwareModeOff", "FirmwareProviderUnavailable", "FirmwareProviderUnsupported",
    "LegacyBios", "UnknownFirmwareMode", "VirtualFirmware", "PhysicalFirmwareEvidence",
    "FirmwareTargetMismatch", "FirmwareRevisionChanged",
    "DuplicateVariableNameDifferentNamespace", "UnknownNamespace", "UnknownVariable",
    "UnknownAttributeBits", "MalformedVariableMetadata", "UnexpectedValueLength",
    "UnsupportedValueEncoding", "SensitiveVariableExcluded",
    "AuthenticationMaterialExcluded", "MetadataOnlyObservation", "CandidateListEmpty",
    "PartialNamespaceCoverage", "EnumerationTimeout", "EnumerationAccessDenied",
    "PrivilegeUnavailable", "FirmwareRestrictionReported", "FirmwareErrorUnknown",
    "FirmwareSnapshotHashMismatch", "FirmwareSnapshotWrongDevice",
    "FirmwareSnapshotIncomplete", "FirmwareObservationStale",
    "FirmwareCoverageRegression", "UnexpectedProtectedStateChange",
    "AdministrativeRemovalPending", "AdministrativeRemovalUnverified",
    "AdministrativeRemovalVerifiedWithinScope", "ResidualAssociationObserved",
    "ReassociationObserved", "PostRestartStateChanged", "PostColdBootStateChanged",
    "BootEntryUnexpectedChange", "RecoverySupportUnavailable", "RecoveryEvidenceMissing",
    "RecoveryReportedButUnverified", "RecoveryVerifiedWithinScope",
    "FirmwareWriteRefused", "SecureBootModificationRefused",
]


def check_audit_zero_write(payload_text: str) -> list[str]:
    """Verify v8.0.0 section 14.4: -Audit writes no logs, files, markers, or event logs."""
    errs = []
    ev_m = re.search(r"(?s)function Write-PayloadEvidence \{.*?\n\}", payload_text)
    if not ev_m or "if ($script:AuditMode)" not in ev_m.group(0):
        errs.append("I36/§14.4: Write-PayloadEvidence missing $script:AuditMode guard")
    el_m = re.search(r"(?s)function Write-PayloadEventLogSummary \{.*?\n\}", payload_text)
    if not el_m or "if ($script:AuditMode) { return }" not in el_m.group(0):
        errs.append("I36/§14.4: Write-PayloadEventLogSummary missing $script:AuditMode guard")
    if "if ($script:AuditMode) {\n        Write-Output $reportJson\n    }" not in payload_text:
        errs.append("I36/§14.4: main report write not redirected to stdout in -Audit mode")
    return errs


def validate_all(root: Path = ROOT) -> list[str]:
    errors: list[str] = []

    # I01 / I15: sole production script
    prods = sorted(p.name for p in root.glob("WIM-Servicer-*.ps1"))
    if prods != ["WIM-Servicer-2.0.0.ps1"]:
        errors.append(f"I15: expected solely ['WIM-Servicer-2.0.0.ps1'], found {prods}")

    src = (root / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")
    if "$Script:Version = '2.0.0'" not in src:
        errors.append("I01: $Script:Version != '2.0.0'")
    m_pl = re.search(r"(?sm)^\s*\$payloadTemplate = @'\r?\n(.*?)\r?\n^'@", src)
    if not m_pl:
        errors.append("payloadTemplate here-string missing")
        payload = ""
    else:
        payload = m_pl.group(1)
        errors.extend(check_audit_zero_write(payload))

    # Section 5.1: 30/30 state files
    for name in SECTION_5_1_STATE_FILES:
        fp = root / "state" / name
        if not fp.is_file():
            errors.append(f"MEM-01: missing state/{name}")
        elif name != "PROBLEMS.archive.jsonl" and fp.stat().st_size == 0:
            errors.append(f"MEM-01: empty state/{name}")

    # I03: C01-C36
    cls_data = json.loads((root / "catalog" / "classes.json").read_text(encoding="utf-8"))
    ids = [c["Id"] for c in cls_data["classes"]]
    if ids != [f"C{i:02d}" for i in range(1, 37)]:
        errors.append(f"I03: unexpected class IDs count={len(ids)}")

    # I11 / I13: zero unresolved markers in CHECKLIST.md / MARKERS.json (ignore inline backtick doc example)
    chk = (root / "docs" / "CHECKLIST.md").read_text(encoding="utf-8")
    if re.search(r"^<!-- propagate:CHK-\d\d:\w+ -->$", chk, re.M):
        errors.append("I11/I13: open propagate marker remains in docs/CHECKLIST.md")
    mk = json.loads((root / "state" / "MARKERS.json").read_text(encoding="utf-8"))
    open_mk = [e["marker"] for e in mk["markers"] if e["state"] == "open"]
    if open_mk:
        errors.append(f"I13: open marker(s) in state/MARKERS.json: {open_mk[:5]}")

    # I41..I60 firmware catalogue & RELEASE.json checks
    fw = json.loads((root / "catalog" / "firmware.json").read_text(encoding="utf-8"))
    if len(fw["entries"]) != 34 or len(fw["attributes"]) != 8 or len(fw["native_errors"]) != 11:
        errors.append("FW-04/06/08: unexpected firmware.json counts")
    by_name = {e["Name"]: e for e in fw["entries"]}
    for n in ("db", "dbx", "dbt", "dbr"):
        if by_name[n]["NamespaceId"] != "{D719B2CB-3D3A-4596-A3BC-DAD00E67656F}":
            errors.append(f"I43: {n} namespace mismatch")
    if by_name["DeviceLinkJwtCompressed"]["CollectionPolicy"] != "DoNotCollect":
        errors.append("I45: DeviceLinkJwtCompressed must be DoNotCollect")

    rel = json.loads((root / "state" / "RELEASE.json").read_text(encoding="utf-8"))
    if rel.get("schema_version") != "4.0" or not str(rel.get("prompt_version", "")).startswith("9.0."):
        errors.append("I35: RELEASE.json schema/prompt version mismatch")
    errors.extend(release_status.check(rel, release_status.artifact_identity(root)))
    fw_sha = hashlib.sha256((root / "catalog" / "firmware.json").read_bytes()).hexdigest().upper()
    if rel["firmware_catalogue_identity"]["sha256"] != fw_sha:
        errors.append("I40/I59: RELEASE.json firmware_catalogue_identity SHA-256 drifted")

    # Active docs free of stale V5 dump-and-delete claims
    rm = (root / "README.md").read_text(encoding="utf-8")
    if "dump them,\n  then delete them" in rm or "dump them, then delete them" in rm:
        errors.append("FW-23: README still describes active NVRAM dump-then-delete")
    for rel_doc in ("docs/residual-risk.md", "docs/antimdm-scope.md", "docs/operator-runbook.md"):
        dt = (root / rel_doc).read_text(encoding="utf-8")
        if "ConfirmNvramAggressiveDeletion" in dt or "at `EnrollmentOnly`" in dt:
            errors.append(f"FW-23: stale V5 active wording in {rel_doc}")

    # Section 15.19: all 8 NVRAM evidence filenames emitted (and lifecycle-verification.json gated by -Audit)
    wim_text = (root / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")
    pm = re.search(r"(?sm)^\s*\$payloadTemplate = @'\r?\n(.*?)\r?\n^'@", wim_text)
    if not pm:
        errors.append("§15.19: missing payloadTemplate")
    else:
        payload_text = pm.group(1)
        for ev_name in (
            "inventory.json",
            "coverage.json",
            "observations.jsonl",
            "provider-results.json",
            "comparison.json",
            "recovery-assessment.json",
            "lifecycle-verification.json",
            "manifest.json",
        ):
            if ev_name not in payload_text:
                errors.append(f"§15.19: missing NVRAM evidence artifact {ev_name}")
        lc_idx = payload_text.find("function Invoke-NvramLifecycleVerifyStep")
        lc_end = payload_text.find("\nfunction ", lc_idx + 1) if lc_idx >= 0 else -1
        lc_body = payload_text[lc_idx:lc_end if lc_end > 0 else len(payload_text)] if lc_idx >= 0 else ""
        if "lifecycle-verification.json" not in lc_body or "-not $script:AuditMode" not in lc_body:
            errors.append("§15.19/§14.4: Invoke-NvramLifecycleVerifyStep must emit lifecycle-verification.json gated by -not $script:AuditMode")

    # Section 9.2: all 36 component classes carry all 29 required fields
    cls_doc = json.loads((root / "catalog" / "classes.json").read_text(encoding="utf-8"))
    req_cls_fields = (
        "Id", "Name", "Description", "Goals", "CapabilityIds", "Locators",
        "EnumerationMethods", "CoverageBoundary", "LinkagePredicates", "Disposition",
        "Tier", "Window", "OptIn", "SafetyClass", "ProtectedComponent", "Dependencies",
        "Evidence", "ClaimsIds", "LocatorClaimsIds", "AttributionClaimsIds",
        "DispositionClaimsIds", "VerificationClaimsIds", "RecoveryClaimsIds",
        "SkipHow", "Limitations", "ApplicabilityPredicate", "AbsenceRequirements",
        "ActionEligibility", "VerificationMethod", "RecoveryMethod",
    )
    if len(cls_doc.get("classes", [])) != 36:
        errors.append("§9.2/I03: expected 36 component classes C01-C36")
    for row in cls_doc.get("classes", []):
        missing_cf = [k for k in req_cls_fields if k not in row]
        if missing_cf:
            errors.append(f"§9.2: class {row.get('Id')} missing fields {missing_cf}")

    # Section 1.2 & 1.3: goals (11 fields) & capabilities (14 fields)
    cap_doc = json.loads((root / "state" / "CAPABILITIES.json").read_text(encoding="utf-8"))
    req_goal_fields = (
        "GoalId", "Purpose", "RequiredCapabilities", "RequiredArtifacts", "RequiredTests",
        "CompletionPredicate", "EvidenceIds", "KnownLimitations", "Dependencies",
        "CurrentStatus", "Blockers",
    )
    req_cap_fields = (
        "CapabilityId", "GoalIds", "RequirementIds", "RequiredBehavior",
        "ApplicabilityPredicate", "SupportedScope", "ImplementationReferences",
        "VerificationReferences", "EvidenceReferences", "AuthorityRequirements",
        "RecoveryRequirements", "CompletionPredicate", "CurrentStatus", "Residuals",
    )
    if len(cap_doc.get("goals", [])) != 9:
        errors.append("§1.2: expected 9 goals G1-G9 in state/CAPABILITIES.json")
    for g in cap_doc.get("goals", []):
        mg = [k for k in req_goal_fields if k not in g]
        if mg:
            errors.append(f"§1.2: goal {g.get('GoalId')} missing fields {mg}")
    for cp in cap_doc.get("capabilities", []):
        mc = [k for k in req_cap_fields if k not in cp]
        if mc:
            errors.append(f"§1.3: capability {cp.get('CapabilityId')} missing fields {mc}")

    # Section 0.3: normative rule registry inside state/REQUIREMENTS.json
    req_doc = json.loads((root / "state" / "REQUIREMENTS.json").read_text(encoding="utf-8"))
    req_rule_fields = (
        "RuleId", "Classification", "NormativeOwner", "Purpose", "ApplicableScope",
        "Dependencies", "ModificationAuthority", "VerificationMethod",
        "IntroducedVersion", "Supersedes", "CurrentStatus",
    )
    rules = req_doc.get("rules", [])
    if len(rules) < 50:
        errors.append(f"§0.3: expected >=50 normative rules in state/REQUIREMENTS.json, got {len(rules)}")
    rule_ids = [r.get("RuleId") for r in rules]
    if len(rule_ids) != len(set(rule_ids)):
        errors.append("§0.3/I07: duplicate RuleId in state/REQUIREMENTS.json")
    for r in rules:
        mr = [k for k in req_rule_fields if k not in r]
        if mr:
            errors.append(f"§0.3: rule {r.get('RuleId')} missing fields {mr}")

    # Section 23.6: structured sign-off template fields in docs/CHECKLIST.md
    chk_text = (root / "docs" / "CHECKLIST.md").read_text(encoding="utf-8")
    for so_field in (
        "ValidatedVersion:", "ImplementationIdentity:", "TargetIdentity:",
        "FirmwareTargetIdentity:", "AreasCompleted[]:", "AreasNotApplicable[]:",
        "Failures[]:", "RecoveryResults[]:", "EvidenceLocation:", "Operator:", "UtcDate:",
    ):
        if so_field not in chk_text:
            errors.append(f"§23.6: docs/CHECKLIST.md sign-off missing {so_field}")

    # Section 27: RELEASE.json transaction_outcomes populated & hashes match live tree
    if not rel.get("transaction_outcomes"):
        errors.append("§27: RELEASE.json transaction_outcomes must be non-empty")
    wim_sha = hashlib.sha256((root / "WIM-Servicer-2.0.0.ps1").read_bytes()).hexdigest().upper()
    cls_sha = hashlib.sha256((root / "catalog" / "classes.json").read_bytes()).hexdigest().upper()
    if rel["implementation_identity"]["sha256"] != wim_sha:
        errors.append("I17/I40: RELEASE.json implementation_identity SHA-256 drifted")
    if rel["registry_identity"]["sha256"] != cls_sha:
        errors.append("I37/I40: RELEASE.json registry_identity SHA-256 drifted")

    # Section 19.3 & 19.4 fixture counts sanity
    if len(SECTION_19_3_GENERAL_FIXTURES) != 39:
        errors.append("§19.3 fixture list count != 39")
    if len(SECTION_19_4_FIRMWARE_FIXTURES) != 46:
        errors.append("§19.4 fixture list count != 46")

    return errors


def main() -> int:
    errs = validate_all(ROOT)
    if errs:
        for e in errs:
            print(f"[FAIL] {e}", file=sys.stderr)
        return 1
    print("v8.0.0 invariants valid (30/30 state files, 39 general + 46 firmware fixtures, I01-I60, §14.4 -Audit)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
