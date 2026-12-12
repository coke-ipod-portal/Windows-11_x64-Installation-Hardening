"""Portable source-contract checks for WS1 format/source-hash validation (Part 11 steps 1-2).

These tests do NOT execute PowerShell. They assert, against the shipped
WIM-Servicer-0.1.0.ps1 source, that the by-inspection format detection and the
source SHA-256 / reference-hash recording are present and correctly wired, and
that the documented WIM-family magic (0x4D 0x53 0x57 0x49 0x4D 0x00 0x00 0x00)
is the constant used (negative control: a wrong magic is not used).
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-0.1.0.ps1"

# SOURCED magic per WS1-FORMAT-INSPECT-001 (Microsoft _WIMHEADER_V1_PACKED ImageTag[8]).
WIM_MAGIC_BYTES = "0x4D, 0x53, 0x57, 0x49, 0x4D, 0x00, 0x00, 0x00"
WRONG_MAGIC_BYTES = "0x4D, 0x53, 0x57, 0x49, 0x4D, 0x00, 0x00, 0x01"


class FormatValidationSourceContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not PRODUCT.exists():
            raise unittest.SkipTest("product script not found: %s" % PRODUCT)
        cls.text = PRODUCT.read_text(encoding="utf-8-sig")

    def test_wim_container_probe_function_present(self):
        self.assertIn(
            "function Test-WimContainer",
            self.text,
            "Test-WimContainer (by-inspection WIM-family probe) must exist",
        )

    def test_wim_magic_constant_is_correct(self):
        # The probe must compare against the documented MSWIM\0\0 signature.
        self.assertIn(
            WIM_MAGIC_BYTES,
            self.text,
            "Test-WimContainer must validate the WIM-family signature 0x4D 0x53 0x57 0x49 0x4D 0x00 0x00 0x00",
        )

    def test_wim_magic_constant_negative_control(self):
        # A mutated trailing byte must NOT appear as the probe's constant.
        self.assertNotIn(
            WRONG_MAGIC_BYTES,
            self.text,
            "Probe must not validate a mutated WIM signature",
        )

    def test_split_wim_rejected_by_extension(self):
        self.assertIn(
            ".swm",
            self.text,
            "Split WIM (.swm) detection/rejection must be present (Part 11 step 2)",
        )
        self.assertIn(
            "Split WIM (.swm) images are out of scope",
            self.text,
            "Split WIM (.swm) must be explicitly detected and rejected",
        )

    def test_reference_sha256_parameter_present(self):
        self.assertIn(
            "ReferenceSha256",
            self.text,
            "Optional -ReferenceSha256 parameter must exist (Part 11 step 1)",
        )
        self.assertIn(
            "must be a 64-character hexadecimal SHA-256 value",
            self.text,
            "ReferenceSha256 must be validated as a 64-hex SHA-256",
        )

    def test_source_sha256_recorded_and_compared(self):
        self.assertIn(
            "$script:SourceSha256 = (Get-FileHash",
            self.text,
            "Source image SHA-256 must be recorded for chain-of-custody (Part 11 step 1)",
        )
        self.assertIn(
            "does not match the supplied reference",
            self.text,
            "Reference-hash mismatch must refuse to service the image",
        )
        self.assertIn(
            "source authenticity is not independently verified",
            self.text,
            "Absent reference hash must produce an honest 'not verified' warning",
        )

    def test_evidence_manifest_parameter_and_function_present(self):
        self.assertIn(
            "EvidenceManifestPath",
            self.text,
            "Optional -EvidenceManifestPath parameter must exist (Part 11 step 9)",
        )
        self.assertIn(
            "function Write-EvidenceManifest {",
            self.text,
            "Write-EvidenceManifest must exist (JSON-lines evidence manifest emitter)",
        )
        self.assertIn(
            "never overwritten",
            self.text,
            "Evidence manifest must be documented as never overwritten",
        )

    def test_evidence_manifest_reserved_with_createnew(self):
        # Reserve the path with CreateNew so an existing file cannot be clobbered.
        self.assertIn(
            "[System.IO.FileMode]::CreateNew",
            self.text,
            "Evidence manifest path must be reserved with CreateNew (never overwrite)",
        )
        self.assertIn(
            "EvidenceManifestPath already exists",
            self.text,
            "Reuse of an existing manifest path must be refused (overwrite guard)",
        )

    def test_evidence_manifest_not_written_during_whatif(self):
        # Ordering negative control: the WhatIf early-return must precede the
        # manifest emission block, so a -WhatIf run never writes a manifest.
        whatif_marker = "Preview only: no log, backup, directory, mount or registry writes."
        emit_marker = "Evidence manifest emission (Part 11 step 9)"
        self.assertIn(whatif_marker, self.text, "WhatIf early-return marker must exist")
        self.assertIn(emit_marker, self.text, "Manifest emission block must exist")
        self.assertLess(
            self.text.index(whatif_marker),
            self.text.index(emit_marker),
            "Manifest emission must occur AFTER the WhatIf early-return (never written in WhatIf)",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
