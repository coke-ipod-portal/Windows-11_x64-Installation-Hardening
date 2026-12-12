# R2 settings for the Windows PowerShell 5.1 product scripts.
#
# Repo-root autodiscovery: Invoke-ScriptAnalyzer -Path <root> -Recurse picks this
# up automatically; tests/ps-analyzer-check.ps1 passes it explicitly.
#
# Narrow by design: only the two PS 5.1 compatibility rules are enabled, so the gate
# is actionable. Broader/style rules are NOT enforced here.
#
# Runtime caveat (honest): this file is checked by CI on PowerShell 5.1 (net462
# build of PSScriptAnalyzer), where PSUseCompatibleSyntax cannot fire:
#   - the syntax checks that target 5.1 (null-coalescing `??`, `??=`, null-conditional
#     `?.`, ternary `cond ? a : b`, `&&`/`||` chains, null-conditional-assignment) are
#     gated behind a net8-only `#if PSV7` compile path in the rule;
#   - the PS 5.1 parser cannot even parse those constructs, so no AST exists to
#     analyze.
# The rule is kept in the settings because the same settings hold under PS 7 (e.g. a
# local `pwsh` run). The PS 5.1-runtime syntax gate is the R1 parse harness
# (tests/parse-*.ps1) plus the banned-construct detector (tests/test_ws2_source_contract.py).
#
# PSUseCompatibleCommands is the rule that does real static-analysis work under PS 5.1:
# it parses the command AST (which 5.1 can parse) and compares command availability and
# parameters against the bundled Windows 10/2019-era 5.1 framework profile below.
# Note the bundled profiles are 5.1-framework era (Win10 10.0.17763 / Server 2019); they
# check the PS 5.1 framework command set, NOT a Windows 11 build 26100 command set.
#
# Sourced this turn (2026-12-12, Microsoft Learn + PSScriptAnalyzer repo, rule sources):
#   PSUseCompatibleSyntax  - severity Error (source: UseCompatibleSyntax.cs), enabled,
#     TargetVersions documented at:
#     https://learn.microsoft.com/en-us/powershell/utility-modules/psscriptanalyzer/rules/usecompatiblesyntax?view=ps-modules
#   PSUseCompatibleCommands - severity Warning (source: CompatibilityRule.cs), enabled,
#     TargetProfiles documented at:
#     https://learn.microsoft.com/en-us/powershell/utility-modules/psscriptanalyzer/rules/usecompatiblecommands?view=ps-modules
#   Bundled 5.1 framework profile names (repo: PSCompatibilityCollector/profiles/):
#     .../win-48_x64_10.0.17763.0_5.1.17763.316_x64_4.0.30319.42000_framework.json
@{
    Severity = @('Error', 'Warning')
    IncludeRules = @('PSUseCompatibleSyntax', 'PSUseCompatibleCommands')
    Rules = @{
        PSUseCompatibleSyntax = @{
            Enable = $true
            TargetVersions = @('5.1')
        }
        PSUseCompatibleCommands = @{
            Enable = $true
            # Windows 10 Pro (win-48) framework profile - the repo's declared target.
            TargetProfiles = @(
                'win-48_x64_10.0.17763.0_5.1.17763.316_x64_4.0.30319.42000_framework'
            )
            # IGNORING (justified): 'Should' and its assertion parameters (Should/Be/BeNullOrEmpty/etc.)
            # are PSester 5.x-provided cmdlets. The rule compares against the bundled 5.1 framework
            # profile, which does not contain Pester's command set (Pester is not a platform command),
            # so every 'Should' invocation in the Pester test harness would be flagged as an
            # unavailable/incompatible command or parameter - a false positive on external-but-
            # legitimate tooling pinned by CI (Pester 5.6.1). Product files (WIM-Servicer/
            # Invoke-EnrollmentRemediation/HardeningHelpers) invoke no Pester cmdlets and are
            # unaffected. IgnoreCommands ignores the command and its parameters wholly.
            IgnoreCommands = @('Should')
        }
    }
}
