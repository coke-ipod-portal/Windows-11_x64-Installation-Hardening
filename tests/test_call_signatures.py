"""Every -Parameter passed to an in-file function must be declared by it.

A source-level approximation of PowerShell parameter binding, so a renamed or
removed parameter is caught without a PowerShell host. The exact check over the
PowerShell AST runs in CI (WIM-Servicer.DotSource.Tests.ps1).
"""
import re
import unittest
from pathlib import Path

PRODUCT = Path(__file__).resolve().parents[1] / "WIM-Servicer-2.0.0.ps1"
COMMON = {"verbose", "debug", "erroraction", "warningaction", "informationaction", "errorvariable",
          "warningvariable", "informationvariable", "outvariable", "outbuffer", "pipelinevariable"}


def blank_strings_and_comments(text):
    """Replace comments and string bodies with spaces, keeping newlines and offsets."""
    out = list(text)
    i, n = 0, len(text)

    def blank(a, b):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = text[i]
        if text.startswith("<#", i):
            j = text.find("#>", i + 2)
            j = n if j < 0 else j + 2
            blank(i, j)
            i = j
        elif c == "#" and (i == 0 or text[i - 1] in " \t\n(){};|"):
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif text.startswith("@'\n", i) or text.startswith('@"\n', i):
            end = "\n'@" if text[i + 1] == "'" else '\n"@'
            j = text.find(end, i + 2)
            j = n if j < 0 else j + 3
            blank(i + 1, j)
            i = j
        elif c in "'\"":
            j = i + 1
            while j < n:
                if c == '"' and text[j] == "`":
                    j += 2
                    continue
                if text[j] == c:
                    if j + 1 < n and text[j + 1] == c:
                        j += 2
                        continue
                    break
                j += 1
            blank(i + 1, j)
            i = j + 1
        else:
            i += 1
    return "".join(out)


def closing(code, open_at):
    pairs = {"(": ")", "{": "}", "[": "]"}
    stack = []
    for k in range(open_at, len(code)):
        ch = code[k]
        if ch in pairs:
            stack.append(pairs[ch])
        elif stack and ch == stack[-1]:
            stack.pop()
            if not stack:
                return k
    return len(code)


def function_parameters(code):
    """Function name -> declared parameter names (lower case)."""
    result = {}
    for match in re.finditer(r"(?m)^\s*function\s+([A-Za-z][A-Za-z0-9_-]*)\s*\{", code):
        body_open = match.end() - 1
        body = code[body_open:closing(code, body_open) + 1]
        names = set()
        k = 1
        while True:  # skip attributes such as [CmdletBinding()] and [OutputType()]
            k += len(body[k:]) - len(body[k:].lstrip())
            if not body.startswith("[", k):
                break
            k = closing(body, k) + 1
        head = re.compile(r"param\s*\(").match(body, k)
        if head:
            block_open = head.end() - 1
            block = body[block_open:closing(body, block_open) + 1]
            depth = 0
            k = 0
            while k < len(block):
                ch = block[k]
                if ch in "([{":
                    depth += 1
                elif ch in ")]}":
                    depth -= 1
                elif ch == "$" and depth == 1:
                    name = re.match(r"\$([A-Za-z0-9_]+)", block[k:])
                    if name:
                        names.add(name.group(1).lower())
                        k += len(name.group(0))
                        continue
                k += 1
            if "supportsshouldprocess" in body[:block_open].lower():
                names |= {"whatif", "confirm"}
        result[match.group(1)] = names
    return result


def call_arguments(code, start):
    """Parameter names passed by the command whose name ends at `start`."""
    used, depth, k, n = [], 0, start, len(code)
    while k < n:
        ch = code[k]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and ch in ";|":
            break
        elif depth == 0 and ch == "\n":
            before = code[start:k].rstrip()
            if not before.endswith("`"):
                break
        elif depth == 0 and ch == "-" and code[k - 1] in " \t\n":
            name = re.match(r"-([A-Za-z][A-Za-z0-9_]*)", code[k:])
            if name:
                used.append(name.group(1))
                k += len(name.group(0))
                continue
        k += 1
    return used


def unbound_parameters(source):
    code = blank_strings_and_comments(source)
    declared = function_parameters(code)
    names = sorted(declared, key=len, reverse=True)
    call = re.compile(r"(?<![A-Za-z0-9_\-$:.\\])(" + "|".join(map(re.escape, names)) + r")(?![A-Za-z0-9_\-])")
    problems = []
    for match in call.finditer(code):
        name = match.group(1)
        head = code[code.rfind("\n", 0, match.start()) + 1:match.start()].strip()
        if head == "function":
            continue
        for parameter in call_arguments(code, match.end()):
            if parameter.lower() not in declared[name] and parameter.lower() not in COMMON:
                line = code.count("\n", 0, match.start()) + 1
                problems.append("line %d: %s -%s" % (line, name, parameter))
    return problems


def wrapped_new_object_lists(source):
    """Lines that apply @() to a New-Object generic list. Windows PowerShell 5.1
    can fail there with "Argument types do not match"; use .ToArray()."""
    assign = re.compile(r"\$([A-Za-z_:]+)\s*=(?!=)\s*(.*)")
    history, found = {}, []
    for number, line in enumerate(source.split("\n"), 1):
        if line.startswith("function "):
            history = {}
        for name in re.findall(r"@\(\s*\$([A-Za-z_:]+)\s*\)", line):
            if re.search(r"New-Object\s+'?System\.Collections\.Generic\.", history.get(name.lower(), ""), re.I):
                found.append("line %d: @($%s)" % (number, name))
        match = assign.search(line)
        if match:
            history[match.group(1).lower()] = match.group(2)
    return found


class CallSignatureTests(unittest.TestCase):
    def setUp(self):
        self.source = PRODUCT.read_text(encoding="utf-8-sig")

    def test_every_in_file_call_uses_declared_parameters(self):
        self.assertEqual([], unbound_parameters(self.source))

    def test_the_check_reads_the_product(self):
        declared = function_parameters(blank_strings_and_comments(self.source))
        self.assertGreater(len(declared), 100)
        self.assertIn("offlinerecoverysourceavailable", declared["Get-WS2OfflineRiskGateSummary"])
        self.assertNotIn("imageroot", declared["Get-WS2OfflineRiskGateSummary"])

    def test_negative_control_removed_parameter_is_reported(self):
        source = ("function Get-Thing {\n    param([string] $Name)\n}\n"
                  "Get-Thing -Name 'x -NotAParameter' # -AlsoNotOne\n"
                  "$y = Get-Thing `\n    -ImageRoot $x\n")
        self.assertEqual(["line 5: Get-Thing -ImageRoot"], unbound_parameters(source))

    def test_new_object_lists_are_not_wrapped_in_array_subexpressions(self):
        self.assertEqual([], wrapped_new_object_lists(self.source))
        bad = "$x = New-Object 'System.Collections.Generic.List[object]'\n$n = @($x).Count\n"
        self.assertEqual(["line 2: @($x)"], wrapped_new_object_lists(bad))

    def test_reg_exe_arguments_carry_single_backslashes(self):
        # reg.exe receives its arguments verbatim, so a doubled separator is part of the key name.
        calls = re.findall(r"-FilePath \$script:RegExe -ArgumentList @\(.*?\) -Description",
                           PRODUCT.read_text(encoding="utf-8-sig"))
        self.assertGreater(len(calls), 10)
        for call in calls:
            self.assertNotIn(chr(92) * 2, call, call)


if __name__ == "__main__":
    unittest.main()
