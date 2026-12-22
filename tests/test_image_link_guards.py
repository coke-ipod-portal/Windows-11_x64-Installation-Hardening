"""Image content is read through WIM reparse points; links are never followed.

Runtime behaviour on real NTFS links is checked by ImageLinkGuards.Tests.ps1 and,
on a mounted WIM, by ws2-transaction-e2e.ps1. These are source contracts.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRODUCT = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


def function_body(name, next_function):
    start = PRODUCT.index("function %s {" % name)
    return PRODUCT[start:PRODUCT.index("\nfunction %s {" % next_function, start)]


class ImageLinkGuardContract(unittest.TestCase):
    def test_only_wim_and_wof_tags_are_image_content(self):
        body = function_body("Test-LinkReparsePoint", "Assert-NoImageLinkPath")
        self.assertEqual(["0x80000008u", "0x80000017u"], re.findall(r"case (0x[0-9A-F]{8}u):", body))
        self.assertIn("if (handle == new IntPtr(-1)) { return false; }", body)
        self.assertIn("return -not [WimServicerReparse]::IsImageBacked($path)", body)

    def test_reparse_attribute_checks_remain_only_on_host_paths(self):
        # Host paths (MountDir, ScratchDir, working copy) refuse every reparse point.
        lines = [l for l in PRODUCT.split("\n") if "FileAttributes]::ReparsePoint" in l]
        image = [l for l in lines if not re.search(r"MountDir|ScratchDir|\$pathItem|\$preflight|\$parentItem", l)]
        self.assertEqual(1, len(image), image)
        self.assertIn("-eq 0) { return $false }", image[0])

    def test_hive_loads_and_image_writers_check_the_whole_path(self):
        for relative in ("Windows\\System32\\config\\SYSTEM", "Windows\\System32\\config\\SOFTWARE",
                         "Users\\Default\\NTUSER.DAT"):
            self.assertIn("Assert-NoImageLinkPath -ImageRoot", PRODUCT)
            self.assertRegex(PRODUCT, r"Assert-NoImageLinkPath -ImageRoot \$(script:MountDirPath|mountPath) -RelativePath '%s'" % re.escape(relative))
        for name in ("Disable-OfflineDeviceJoinTask", "Disable-OfflineEnrollmentTask", "Add-OfflineOobeUnattendAnswers"):
            body = PRODUCT[PRODUCT.index("function %s {" % name):]
            guard = body.index("Assert-NoImageLinkPath")
            self.assertLess(guard, body.index("ReadAllBytes"), name)
            self.assertNotIn("\nfunction ", body[:guard], name)
        self.assertLess(PRODUCT.index("Assert-NoImageLinkPath -ImageRoot $root "),
                        PRODUCT.index("New-Item -ItemType Directory -Path $payloadDir"))

    def test_recursive_image_deletes_need_a_complete_link_check(self):
        self.assertEqual(["imeDirAbs", "tkAbs", "tkAcToken"],
                         re.findall(r"Get-ImageTreeDeleteBlocker -Path \$(\w+)", PRODUCT))
        self.assertEqual(2, len(re.findall(r"Remove-Item [^\n]*-Recurse", PRODUCT)))


if __name__ == "__main__":
    unittest.main()
