"""Active documentation must not credit the product with behavior it retired.

Spec 5.5 ranks a materially false claim above failing checks. Two checks:
retired firmware interfaces are named only on a line that says so, and the
research matrix cites only functions that exist. The two history documents are
exempt: one preserves the V5 contract, the other is a dated review.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-2.0.0.ps1"
HISTORY = {"firmware-v5-migration-and-lifecycle.md", "repository-review-and-roadmap.md"}
RETIRED = re.compile(
    r"-RestoreNvram|-RepairBoot|-ConfirmNvramAggressiveDeletion|EnrollmentOnly"
    r"|`Aggressive`|NvramMode Aggressive|[Dd]ump-before-delete"
)
# A bare "removed" is not enough: "removed at EnrollmentOnly" was a live claim.
MARKED = re.compile(r"retired|was removed|were removed|not implemented|no longer", re.IGNORECASE)


def active_documents():
    names = ["README.md", "AGENTS.md", "CONTRIBUTING.md"]
    docs = [p for p in sorted((ROOT / "docs").glob("*.md")) if p.name not in HISTORY]
    return [ROOT / n for n in names] + docs


def unmarked_retired_lines(text):
    return [n for n, line in enumerate(text.splitlines(), 1)
            if RETIRED.search(line) and not MARKED.search(line)]


def missing_functions(matrix_text, product_text):
    defined = set(re.findall(r"(?m)^\s*function\s+([A-Za-z]+-[A-Za-z0-9]+)", product_text))
    missing = []
    for line in matrix_text.splitlines():
        cells = line.split("|")
        # Source | Publisher | URL | Date | Claim | Implementation | Tests | Label | Gaps
        if len(cells) != 11:
            continue
        for name in re.findall(r"`([A-Z][a-z]+-[A-Z][A-Za-z0-9]+)`", cells[6]):
            if name not in defined:
                missing.append(name)
    return missing


class TestActiveDocumentClaims(unittest.TestCase):
    def test_retired_firmware_interfaces_are_only_named_as_retired(self):
        for path in active_documents():
            with self.subTest(document=path.name):
                self.assertEqual(unmarked_retired_lines(path.read_text(encoding="utf-8-sig")), [])

    def test_research_matrix_cites_only_functions_that_exist(self):
        matrix = (ROOT / "docs" / "research-and-coverage-matrix.md").read_text(encoding="utf-8-sig")
        product = PRODUCT.read_text(encoding="utf-8-sig")
        self.assertEqual(missing_functions(matrix, product), [])
        # The column is really being read.
        self.assertIn("`Get-NvramClassification`", matrix)

    def test_negative_controls_reject_the_claims_this_guards(self):
        stale = "| 13 | DeviceLink | delete under default `EnrollmentOnly` mode; restore via `-RestoreNvram` |"
        self.assertEqual(unmarked_retired_lines(stale), [1])
        acted = "| DeviceLink | all four removed at `EnrollmentOnly` with readback proof |"
        self.assertEqual(unmarked_retired_lines(acted), [1])
        row = "| s | p | u | d | c | payload `Remove-NvramVariableEntry` | t | SOURCED | g |"
        self.assertEqual(missing_functions(row, "function Get-Other {\n}\n"), ["Remove-NvramVariableEntry"])


if __name__ == "__main__":
    unittest.main()
