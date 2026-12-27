"""Semantic catalogue<->ADMX cross-check (R3 strengthening).

`tests/test_ws1_catalogue_admx_present.py` proves only that each
`source_mapping.file` exists on disk. This test proves the stronger contract:
for every catalogue row that cites the vendored ADMX corpus, the XML actually
defines the row's registry target with the row's type, data, class and
supportedOn reference — i.e. the `WS1-ADMX-EXACT-MAPPING-001` claim is
re-derivable from the artifact instead of taken on trust.

Resolution follows the PolicyDefinitions schema ([MS-GPREG] ADMX Policy
Definition Schema, Microsoft Learn, accessed 2026-12-15):
- `enabledValue`/`disabledValue` carry the value either on the policy
  (key/valueName attributes) or on a child element that supplies valueName;
- `enabledList`/`disabledList` items each carry their own key+valueName;
- `enum` elements carry their own valueName and an item whitelist.
Elements are resolved in the namespace each file declares (the corpus mixes
the 2006/07 and legacy GroupPolicy namespaces).
- Registry key and value-name comparisons are case-insensitive (registry
semantics); class must match the catalogue scope, with `Both` accepted for
either scope because Both means the setting exists on both hive sides.

Negative controls prove the checker rejects doctored rows (spec section 17).
"""
import copy
import json
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CATALOGUE = ROOT / "WIM-Servicer-Catalogue.json"
ADMX_CORPUS = ROOT / "vendor" / "admx"
ARCHIVE_CORPUS = ROOT / "vendor" / "admx-archive"
NS = "{http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions}"
EXPECTED_CORPUS_FILES = 236  # OPERATOR-ADMX-OFFICIAL-VERIFIED-055 asserts 236

def load_admx(path):
    """Parse one vendored ADMX file regardless of its byte encoding.

    The corpus is mixed-encoding: most files are UTF-8 (some with BOM), but at
    least staging_Search.admx.txt is UTF-16LE with a BOM and declares
    encoding='unicode' (PowerShell Out-File default). Return the parsed root
    or raise ValueError with a classified reason.
    """
    raw = path.read_bytes()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = raw.decode("utf-16")
    else:
        text = raw.decode("utf-8-sig")
    # A str fed to ElementTree must not carry an encoding declaration.
    text = re.sub(r"^\s*<\?xml[^>]*\?>", "", text, count=1)
    return ET.fromstring(text)


REG_TYPE = {
    "decimal": "REG_DWORD",
    "string": "REG_SZ",
    "longDecimal": "REG_QWORD",
    "multiString": "REG_MULTI_SZ",
}
# Prefix that turns a catalogue path into the ADMX key. SOFTWARE rows are
# relative to the SOFTWARE hive; HKCU rows are relative to the NTUSER.DAT root,
# which is HKCU itself, so their path must already start with Software.
HIVE_ROOT = {"SOFTWARE": "Software\\", "HKCU": ""}


def _inner_value(node):
    """Return (admx_type_tag, value_text) for a value-bearing child of node."""
    for child in node:
        tag = child.tag.rsplit("}", 1)[-1]
        if tag == "deleted":
            return ("deleted", None)
        if tag == "string":
            return ("string", (child.text or "").strip())
        value = child.get("value")
        if value is not None:
            return (tag, value)
    return (None, None)


def check_setting(setting, corpus_dir=ADMX_CORPUS):
    """Return a list of contract problems for one catalogue row (empty = OK).

    Rows without `source_mapping.file` are non-ADMX mappings (e.g. FAQ-sourced)
    and are out of scope for this checker; they return [].
    """
    probs = []
    sm = setting.get("source_mapping")
    if not isinstance(sm, dict):
        return probs
    fname = sm.get("file")
    if not fname:
        return probs

    path = corpus_dir / fname
    if not path.is_file():
        return ["ADMX file missing on disk: %s" % fname]
    try:
        root = load_admx(path)
    except (ET.ParseError, UnicodeDecodeError, ValueError) as exc:
        return ["ADMX XML does not parse (%s): %s" % (fname, exc)]
    # The corpus mixes ADMX namespaces: most files use the 2006/07 PolicyDefinitions
    # namespace, but at least staging_PowerShellExecutionPolicy.admx.txt ships the
    # legacy www.microsoft.com/GroupPolicy/PolicyDefinitions namespace. Resolve
    # elements in whichever namespace the file itself declares.
    ns = root.tag.partition("}")[0] + "}" if root.tag.startswith("{") else ""

    policy_name = sm.get("policy")
    pol = None
    for candidate in root.iter(ns + "policy"):
        if candidate.get("name") == policy_name:
            pol = candidate
            break
    if pol is None:
        return ["policy %r not defined in %s" % (policy_name, fname)]

    # --- class vs mapping vs catalogue scope -----------------------------
    pol_class = pol.get("class")
    if pol_class != sm.get("class"):
        probs.append(
            "ADMX class %r != source_mapping.class %r" % (pol_class, sm.get("class")))
    scope = (setting.get("scope") or "").lower()
    claimed = (sm.get("class") or "").lower()
    # The catalogue's canonical user-scope token is "default-user" (the
    # default-user NTUSER.DAT template); ADMX class spells it "user". Accept
    # the canonical token as the exact equivalent - never a looser match.
    if claimed == "both":
        scope_ok = scope in ("machine", "user", "default-user")
    elif claimed == "user":
        scope_ok = scope in ("user", "default-user")
    else:
        scope_ok = claimed == scope
    if not scope_ok:
        probs.append(
            "source_mapping.class %r incompatible with catalogue scope %r"
            % (sm.get("class"), setting.get("scope")))

    # --- supportedOn ------------------------------------------------------
    sm_supported = sm.get("supported_on")
    if sm_supported:
        supported = pol.find(ns + "supportedOn")
        actual = supported.get("ref") if supported is not None else None
        if actual != sm_supported:
            probs.append(
                "ADMX supportedOn %r != source_mapping.supported_on %r"
                % (actual, sm_supported))

    # --- full registry key -------------------------------------------------
    hive = setting.get("hive") or ""
    root_prefix = HIVE_ROOT.get(hive)
    if root_prefix is None:
        probs.append("unsupported hive %r for ADMX mapping" % hive)
        return probs
    full_key = root_prefix + setting.get("path", "")
    row_name = setting.get("name", "")
    row_type = setting.get("type")
    row_data = setting.get("data")
    mapping = sm.get("mapping")

    def cmp_key_value(key, value_name, where):
        if key is None:
            probs.append("%s: ADMX provides no registry key" % where)
        elif key.replace("/", "\\").lower() != full_key.lower():
            probs.append(
                "%s: ADMX key %r != catalogue key %r" % (where, key, full_key))
        if value_name is None:
            probs.append("%s: ADMX provides no valueName" % where)
        elif value_name.lower() != row_name.lower():
            probs.append(
                "%s: ADMX valueName %r != catalogue name %r"
                % (where, value_name, row_name))

    if mapping in ("enabledValue", "disabledValue"):
        node = None
        element = None
        for child in pol:
            if child.tag.rsplit("}", 1)[-1] == mapping:
                node = child
                break
        if node is None:
            elements = pol.find(ns + "elements")
            if elements is not None:
                for child in elements:
                    if child.tag.rsplit("}", 1)[-1] == mapping:
                        node, element = child, child
                        break
        if node is None:
            probs.append("policy defines no %s child" % mapping)
            return probs
        key = (element.get("key") if element is not None else None) or pol.get("key")
        value_name = (
            (element.get("valueName") if element is not None else None)
            or pol.get("valueName"))
        cmp_key_value(key, value_name, mapping)
        admx_type, admx_value = _inner_value(node)
        if admx_value is None:
            probs.append("%s carries no value" % mapping)
        else:
            expected_reg = REG_TYPE.get(admx_type)
            if expected_reg != row_type:
                probs.append(
                    "ADMX type %r (%s) != catalogue type %r"
                    % (admx_type, expected_reg, row_type))
            if str(admx_value) != str(row_data):
                probs.append(
                    "ADMX value %r != catalogue data %r" % (admx_value, row_data))
            if sm.get("value") is not None and str(sm.get("value")) != str(admx_value):
                probs.append(
                    "source_mapping.value %r != ADMX value %r"
                    % (sm.get("value"), admx_value))

    elif mapping in ("enabledList", "disabledList"):
        list_node = None
        for child in pol:
            if child.tag.rsplit("}", 1)[-1] == mapping:
                list_node = child
                break
        if list_node is None:
            probs.append("policy defines no %s child" % mapping)
            return probs
        match = None
        for item in list_node.findall(ns + "item"):
            if (item.get("key") or "").lower() == full_key.lower() and (
                    item.get("valueName") or "").lower() == row_name.lower():
                match = item
                break
        if match is None:
            probs.append(
                "%s has no item for key %r valueName %r"
                % (mapping, full_key, row_name))
            return probs
        # ValueItem structure: <item key=... valueName=...><value><decimal .../>
        value_node = match.find(ns + "value")
        if value_node is None:
            probs.append("%s item carries no <value>" % mapping)
            return probs
        admx_type, admx_value = _inner_value(value_node)
        if admx_value is None:
            probs.append("%s item carries no value" % mapping)
        else:
            expected_reg = REG_TYPE.get(admx_type)
            if expected_reg != row_type:
                probs.append(
                    "ADMX item type %r (%s) != catalogue type %r"
                    % (admx_type, expected_reg, row_type))
            if str(admx_value) != str(row_data):
                probs.append(
                    "ADMX item value %r != catalogue data %r" % (admx_value, row_data))
            if sm.get("value") is not None and str(sm.get("value")) != str(admx_value):
                probs.append(
                    "source_mapping.value %r != ADMX item value %r"
                    % (sm.get("value"), admx_value))

    elif mapping == "enum":
        enum_el = None
        elements = pol.find(ns + "elements")
        if elements is not None:
            for child in elements:
                if child.tag.rsplit("}", 1)[-1] == "enum":
                    enum_el = child
                    break
        if enum_el is None:
            probs.append("policy defines no enum element")
            return probs
        key = enum_el.get("key") or pol.get("key")
        cmp_key_value(key, enum_el.get("valueName"), "enum")
        allowed = []
        admx_type = None
        for item in enum_el.findall(ns + "item"):
            value_node = item.find(ns + "value")
            if value_node is None:
                continue
            admx_type, admx_value = _inner_value(value_node)
            allowed.append(admx_value)
        if not allowed:
            probs.append("enum carries no items")
            return probs
        if str(row_data) not in [str(v) for v in allowed]:
            probs.append(
                "catalogue data %r not among enum items %r" % (row_data, allowed))
        expected_reg = REG_TYPE.get(admx_type)
        if expected_reg != row_type:
            probs.append(
                "ADMX enum type %r (%s) != catalogue type %r"
                % (admx_type, expected_reg, row_type))
        if sm.get("value") is not None and str(sm.get("value")) != str(row_data):
            probs.append(
                "source_mapping.value %r != catalogue data %r"
                % (sm.get("value"), row_data))
    else:
        probs.append("unknown source_mapping.mapping %r" % mapping)

    # --- registry_type vs catalogue type -----------------------------------
    sm_reg = sm.get("registry_type")
    if sm_reg:
        expected = REG_TYPE.get(sm_reg)
        if expected != row_type:
            probs.append(
                "source_mapping.registry_type %r maps to %r != catalogue type %r"
                % (sm_reg, expected, row_type))

    return probs


class CatalogueAdmxSemanticsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalogue = json.loads(CATALOGUE.read_text(encoding="utf-8"))
        cls.mapped = [
            s for s in cls.catalogue["settings"]
            if isinstance(s.get("source_mapping"), dict)
            and s["source_mapping"].get("file")
        ]

    def test_corpus_file_count_matches_operator_confirmation(self):
        files = list(ADMX_CORPUS.glob("*.txt")) + list(ARCHIVE_CORPUS.glob("*.txt"))
        self.assertEqual(
            len(files), EXPECTED_CORPUS_FILES,
            "vendored ADMX corpus drifted from the operator-confirmed 236 files")

    def test_every_corpus_file_parses_as_admx_xml(self):
        """Mixed encodings are tolerated (BOM-aware loader) but every one of
        the 236 files must be well-formed PolicyDefinitions XML."""
        broken = []
        for directory in (ADMX_CORPUS, ARCHIVE_CORPUS):
            for path in sorted(directory.glob("*.txt")):
                try:
                    load_admx(path)
                except Exception as exc:  # noqa: BLE001 - report any failure
                    broken.append("%s: %s" % (path.name, exc))
        self.assertEqual(broken, [], "corpus files that do not parse:\n" + "\n".join(broken))

    def test_every_admx_mapped_row_matches_the_xml(self):
        self.assertGreaterEqual(len(self.mapped), 90)
        failures = []
        for setting in self.mapped:
            probs = check_setting(setting)
            if probs:
                failures.append("%s: %s" % (setting.get("id"), "; ".join(probs)))
        self.assertEqual(failures, [], "catalogue<->ADMX mismatches:\n" + "\n".join(failures))

    def test_non_admx_mapped_rows_are_explicitly_sourced(self):
        """Rows whose source_mapping has no file must carry a named non-ADMX
        source (they are checked by claim provenance, not by this corpus)."""
        others = [
            s for s in self.catalogue["settings"]
            if isinstance(s.get("source_mapping"), dict)
            and not s["source_mapping"].get("file")
        ]
        self.assertEqual(len(others), 3, "expected exactly three non-file mapping rows")
        for setting in others:
            sm = setting["source_mapping"]
            self.assertTrue(sm.get("source"), "non-file mapping must name its source")
            self.assertTrue(sm.get("claim"), "non-file mapping must name its claim")
            self.assertIsNone(sm.get("policy"))

    def test_negative_control_doctored_rows_are_rejected(self):
        """Spec section 17: every guard needs a negative control proving it
        rejects malformed input. Doctor a known-good row four ways."""
        base = next(s for s in self.mapped if s.get("id") == "W1-0001")
        self.assertEqual(check_setting(base), [], "baseline row must be clean")

        doctors = {}

        bad_name = copy.deepcopy(base)
        bad_name["name"] = "NotTheAdmxValueName"
        doctors["valueName"] = bad_name

        bad_data = copy.deepcopy(base)
        bad_data["data"] = 7
        doctors["data"] = bad_data

        bad_policy = copy.deepcopy(base)
        bad_policy["source_mapping"] = dict(base["source_mapping"])
        bad_policy["source_mapping"]["policy"] = "NoSuchPolicy_AtAll"
        doctors["policy"] = bad_policy

        bad_class = copy.deepcopy(base)
        bad_class["source_mapping"] = dict(base["source_mapping"])
        bad_class["source_mapping"]["class"] = "User"
        doctors["class"] = bad_class

        for label, doctored in doctors.items():
            with self.subTest(doctor=label):
                probs = check_setting(doctored)
                self.assertTrue(
                    probs, "checker accepted a doctored row (%s)" % label)


if __name__ == "__main__":
    unittest.main()
