#!/usr/bin/env python3
"""Portable gate; PowerShell 5.1 and Windows behavior remain human gates on Linux."""
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PRODUCT = ROOT / 'WIM-Servicer-0.1.0.ps1'


def check(condition, message):
    if not condition:
        raise ValueError(message)


def banned(source):
    # Mask strings/comments so URLs and prose do not trigger the syntax check.
    source = re.sub(r'<#.*?#>', ' ', source, flags=re.S)
    source = re.sub(r'(?m)#.*$', ' ', source)
    source = re.sub(r"'(?:''|[^'])*'|\"(?:`.|[^\"])*\"", ' ', source)
    return bool(re.search(r'\?\?=?|\?\.|\?\[|\bForEach-Object\s+-Parallel\b|\bConvertFrom-Json\s+-AsHashtable\b|\$IsWindows\b|^\s*clean\s*\{|^\s*[^#\n]+\s(?:&&|\|\|)\s', source, re.I | re.M))


def offline_statuses_valid(source):
    start = source.find("function Get-OfflineNestedWs2PhaseResults {")
    end = source.find("function Write-EvidenceManifest {", start)
    if start < 0 or end <= start:
        return False
    body = source[start:end]
    allowed = {"Applied", "Inventoried", "Planned", "NotApplicable", "Blocked"}
    # Status literals only, not descriptive prose. Every return object and conditional
    # status assignment in this helper must use one of the contract dispositions.
    assignments = re.findall(r"(?:status\s*=|Status\s*=|\{)\s*\'([A-Za-z]+)\'", body)
    check(bool(assignments), "offline phase status scan found no assignments")
    return all(value in allowed for value in assignments) and "\'Verified\'" not in body


def main():
    raw = PRODUCT.read_bytes()
    check(raw.startswith(b'\xef\xbb\xbf') or raw.isascii(), 'PS 5.1 source must be ASCII or UTF-8 BOM')
    source = raw.decode('utf-8-sig')
    check(not banned(source), 'PS7-only syntax detected')
    check(banned('function X { $x = $a ?? $b }'), 'banned syntax negative control failed')
    check(not banned("# $a ?? $b\n$x = '??'"), 'banned syntax masking control failed')
    check(offline_statuses_valid(source), "offline phase uses non-contract disposition")
    check(not offline_statuses_valid(source.replace("{ 'Inventoried' } else { 'Blocked' }", "{ 'Verified' } else { 'Blocked' }", 1)), "offline status negative control failed")
    sys.path.insert(0, str(ROOT / 'tests'))
    from ws1_catalogue_schema import load_claims, validate_catalogue
    claims = load_claims()
    doc = json.loads((ROOT / "WIM-Servicer-Catalogue.json").read_text(encoding="utf-8-sig"))
    validate_catalogue(doc, claims)
    check(all('G' + str(n) in source or 'G' + str(n) in json.dumps(doc) for n in range(1, 10)), 'G1-G9 coverage marker missing')
    print('VERIFIED-LOCAL: encoding, PS7 syntax negative controls, catalogue schema/claim references')
    result = subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', 'tests', '-q'], cwd=ROOT)
    check(result.returncode == 0, 'portable test suite failed')
    print('VERIFIED-LOCAL: portable Python contracts passed')
    required = ('WIM-Servicer-0.1.0.ps1', 'README.md', 'WIM-Servicer-Catalogue.json',
                'state/CLAIMS.csv', 'PROGRESS.md', 'RESEARCH_MATRIX.md',
                'WS2_ARTIFACT_MATRIX.md', 'RESIDUAL_RISK.md',
                'HUMAN_VALIDATION_CHECKLIST.md', 'PSScriptAnalyzerSettings.psd1')
    check(all((ROOT / name).is_file() and (ROOT / name).stat().st_size > 0
              for name in required), 'M6 deliverable missing or empty')
    print('VERIFIED-LOCAL: M6 required deliverables present and nonempty')
    if shutil.which('pwsh'):
        cmd = ['pwsh', '-NoProfile', '-Command', "[System.Management.Automation.Language.Parser]::ParseFile('WIM-Servicer-0.1.0.ps1',[ref]$null,[ref]$e) | Out-Null; if ($e.Count) { $e | Out-String | Write-Error; exit 1 }"]
        check(subprocess.run(cmd, cwd=ROOT).returncode == 0, 'pwsh parser failed')
        print('VERIFIED-LOCAL: pwsh parser (not Windows PowerShell 5.1)')
    else:
        print('SKIPPED: pwsh parser/Pester/PSScriptAnalyzer unavailable; Windows PS5.1 human gate')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, OSError) as exc:
        print('FAIL:', exc, file=sys.stderr)
        sys.exit(1)
