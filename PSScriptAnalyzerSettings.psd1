# R2 settings for the Windows 11 hardening tools (repo root; auto-discovered by
# Invoke-ScriptAnalyzer -Path <root> -Recurse, passed explicitly by tests/ps-analyzer-check.ps1).
#
# Deliberately narrow: ONLY the two PS 5.1 compatibility rules are enabled so the
# gate is actionable (default rules and style rules are NOT enforced here - see
# README.md "Rung 2" for what is and is not covered).
#
# Sourced this turn (Opened Microsoft Learn page bodies, 2026-12-12):
#   PSUseCompatibleSyntax  - severity Error, Enable + TargetVersions.
#     https://learn.microsoft.com/en-us/powershell/utility-modules/psscriptanalyzer/rules/usecompatiblesyntax?view=ps-modules
#   PSUseCompatibleCommands - severity Warning, Enable + TargetProfiles.
#     https://learn.microsoft.com/en-us/powershell/utility-modules/psscriptanalyzer/rules/usecompatiblecommands?view=ps-modules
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
            # Windows 10 Pro 5.1 framework profile (bundled with PSScriptAnalyzer).
            # Note: the bundled 5.1 profiles are Windows 10/Server 2019-era; they check
            # the framework command set, NOT Windows 11 build 26100 specifically.
            TargetProfiles = @(
                'win-48_x64_10.0.17763.0_5.1.17763.316_x64_4.0.30319.42000_framework'
            )
        }
    }
}
