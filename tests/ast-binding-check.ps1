#Requires -Version 5.1
<#
.SYNOPSIS
    AST-based static bug finder for the product script (Windows PowerShell 5.1).

.DESCRIPTION
    Uses the PowerShell parser (System.Management.Automation.Language) to find three
    defect classes that text scanning cannot separate reliably:

      PARAM    a named parameter passed to a script-defined function that the
               function does not declare (a prefix of a declared name is accepted,
               as PowerShell itself accepts it). Fails at runtime on that branch only.
      COMMAND  a command name that is neither defined in the script nor resolvable
               on this host with Get-Command (typo, or a module that is not
               auto-loadable on a stock Windows 11 PowerShell 5.1 install).
      VARIABLE a variable that is read but never assigned, declared as a parameter,
               or bound by foreach/catch/automatic meaning anywhere in the file.

    Report-only by default: findings are written to a JSON-lines file and printed.
    Pass -FailOnFindings to turn any finding into a failure. Throws if the parser
    itself reports syntax errors (the product script must parse cleanly).
#>
[CmdletBinding()]
param(
    [string] $ScriptPath,
    [string] $ReportPath,
    [switch] $FailOnFindings
)
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrEmpty($ScriptPath)) { $ScriptPath = Join-Path $repoRoot 'WIM-Servicer-2.0.0.ps1' }
if ([string]::IsNullOrEmpty($ReportPath)) { $ReportPath = Join-Path $repoRoot 'ast-binding-report.jsonl' }
if (-not (Test-Path -LiteralPath $ScriptPath -PathType Leaf)) { throw "Script not found: $ScriptPath" }

$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors -and $parseErrors.Count -gt 0) {
    throw ('Parse errors in ' + $ScriptPath + ': ' + (($parseErrors | ForEach-Object { $_.Message }) -join ' | '))
}

$findings = New-Object System.Collections.Generic.List[object]
function Add-Finding {
    param([string] $Kind, [int] $Line, [string] $Name, [string] $Detail)
    $findings.Add([pscustomobject]@{ kind = $Kind; line = $Line; name = $Name; detail = $Detail })
}

# Common parameters every advanced function accepts.
$commonParams = @('Verbose', 'Debug', 'ErrorAction', 'WarningAction', 'InformationAction', 'ErrorVariable',
    'WarningVariable', 'InformationVariable', 'OutVariable', 'OutBuffer', 'PipelineVariable', 'WhatIf', 'Confirm', 'ProgressAction')

# 1. Script-defined functions and their declared parameters.
$functionAsts = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))
$functionParams = @{}
foreach ($fn in $functionAsts) {
    $names = New-Object System.Collections.Generic.List[string]
    $paramBlock = $fn.Body.ParamBlock
    if ($paramBlock) {
        foreach ($p in $paramBlock.Parameters) { $names.Add([string]$p.Name.VariablePath.UserPath) }
    }
    # A function may also be defined twice (duplicate definitions are a bug in their own right).
    if ($functionParams.ContainsKey($fn.Name)) {
        Add-Finding 'DUPLICATE-FUNCTION' $fn.Extent.StartLineNumber $fn.Name 'function defined more than once'
    }
    $functionParams[$fn.Name] = @($names)
}

# 2. Named parameters passed to script-defined functions.
$commandAsts = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
foreach ($cmd in $commandAsts) {
    $name = $cmd.GetCommandName()
    if (-not $name -or -not $functionParams.ContainsKey($name)) { continue }
    $declared = @($functionParams[$name]) + $commonParams
    foreach ($el in $cmd.CommandElements) {
        if ($el -isnot [System.Management.Automation.Language.CommandParameterAst]) { continue }
        $pn = [string]$el.ParameterName
        $hit = $false
        foreach ($d in $declared) { if ($d.StartsWith($pn, [System.StringComparison]::OrdinalIgnoreCase)) { $hit = $true; break } }
        if (-not $hit) { Add-Finding 'PARAM' $el.Extent.StartLineNumber $name ("undeclared parameter -$pn") }
    }
}

# 3. Commands that resolve neither to a script function nor to anything on this host.
$unresolved = @{}
foreach ($cmd in $commandAsts) {
    $name = $cmd.GetCommandName()
    if (-not $name) { continue }
    if ($functionParams.ContainsKey($name)) { continue }
    if ($unresolved.ContainsKey($name)) { continue }
    $found = Get-Command -Name $name -ErrorAction SilentlyContinue
    if (-not $found) { $unresolved[$name] = $cmd.Extent.StartLineNumber }
}
foreach ($k in $unresolved.Keys) {
    Add-Finding 'COMMAND' $unresolved[$k] $k 'not defined in the script and not resolvable on this host'
}

# 4. Variables read but never assigned (file-wide approximation; scope prefixes stripped).
$automatic = @('_', 'PSItem', 'args', 'input', 'this', 'true', 'false', 'null', 'PSCmdlet', 'PSBoundParameters',
    'MyInvocation', 'PSScriptRoot', 'PSCommandPath', 'LASTEXITCODE', 'Error', 'Host', 'PSVersionTable',
    'ErrorActionPreference', 'WhatIfPreference', 'ConfirmPreference', 'VerbosePreference', 'DebugPreference',
    'WarningPreference', 'InformationPreference', 'ProgressPreference', 'StackTrace', 'ExecutionContext',
    'HOME', 'PWD', 'PSHOME', 'ShellId', 'Matches', 'ForEach', 'Switch', 'Sender', 'EventArgs', 'OFS', 'Event')
$assigned = @{}
function Get-BareVariableName {
    param([string] $Raw)
    return ($Raw -replace '^(script|global|local|private|env|using|variable):', '')
}
# Every param block binds names: the script itself, functions, and scriptblock parameters.
foreach ($pb in @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ParamBlockAst] }, $true))) {
    foreach ($p in $pb.Parameters) {
        $assigned[(Get-BareVariableName ([string]$p.Name.VariablePath.UserPath))] = $true
    }
}
foreach ($a in @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true))) {
    $left = $a.Left
    if ($left -is [System.Management.Automation.Language.ConvertExpressionAst]) { $left = $left.Child }
    if ($left -is [System.Management.Automation.Language.VariableExpressionAst]) { $assigned[(Get-BareVariableName ([string]$left.VariablePath.UserPath))] = $true }
}
foreach ($f in @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ForEachStatementAst] }, $true))) {
    $assigned[(Get-BareVariableName ([string]$f.Variable.VariablePath.UserPath))] = $true
}
foreach ($c in @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CatchClauseAst] }, $true))) {
    if ($c.Parameter) { $assigned[(Get-BareVariableName ([string]$c.Parameter.VariablePath.UserPath))] = $true }
}
$readSeen = @{}
foreach ($v in @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] }, $true))) {
    $full = [string]$v.VariablePath.UserPath
    # Environment and using-scope variables are not script variables.
    if ($full -match '^(env|using):') { continue }
    $raw = Get-BareVariableName $full
    # A write target is handled above; this loop only needs reads, but an
    # un-assigned name is reported whichever side it appears on.
    if ($automatic -contains $raw) { continue }
    if ($assigned.ContainsKey($raw)) { continue }
    if ($readSeen.ContainsKey($raw)) { continue }
    $readSeen[$raw] = $true
    Add-Finding 'VARIABLE' $v.Extent.StartLineNumber $raw 'read but never assigned, declared or bound in the file'
}

# Report.
$lines = @($findings | ForEach-Object { $_ | ConvertTo-Json -Compress })
[System.IO.File]::WriteAllLines($ReportPath, [string[]]$lines, (New-Object System.Text.UTF8Encoding($false)))
$byKind = @($findings | Group-Object -Property kind | ForEach-Object { '{0}={1}' -f $_.Name, $_.Count })
Write-Host ('AST binding check: ' + $findings.Count + ' finding(s) (' + ($byKind -join ', ') + ').')
foreach ($f in $findings) { Write-Host ('  {0} line {1}: {2} - {3}' -f $f.kind, $f.line, $f.name, $f.detail) }
Write-Host ('Report: ' + $ReportPath)
if ($FailOnFindings -and $findings.Count -gt 0) { exit 1 }
exit 0
