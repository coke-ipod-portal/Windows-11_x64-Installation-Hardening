name: windows-powershell-51
description: >-
  Writes, reviews, debugs, ports, and tests scripts for Windows PowerShell 5.1
  Desktop (powershell.exe) on x64 Windows 11. Use for .ps1 scripts, modules,
  Windows administration, files, registry, services, event logs, networking,
  scheduled tasks, software deployment, CIM, WinRM, REST, CSV, JSON, COM,
  native executables, or converting PowerShell 7 code to 5.1.
compatibility: >-
  The script target is Windows 11 x64 with 64-bit Windows PowerShell 5.1
  Desktop. Drafting can happen elsewhere; target verification requires an
  appropriate Windows host.
---
# Windows PowerShell 5.1 on Windows 11 x64 — Autonomous Agent Skill

## 0. Agent Platform Contract (Arena.ai Agent Mode)

This skill runs on the Arena.ai Agent Mode platform . The agent has access to:
- **Web search** for documentation and compatibility verification
- **Sandbox/bash environment** for autonomous code execution, testing, and iteration 
- **File writing** to a Workspace panel (files downloadable as zip) 
- **GitHub connector** for version-controlled commits, branch work, and pull requests 
- **Coding assistance** for multi-step planning and execution 
- **Connectors** (Vercel, Supabase, Drive, Dropbox, Google Workspace, Linear, Gmail, Calendar, Notion, GitHub) toggled per turn 

The agent must **autonomously plan and execute** the entire multi-step workflow from a single prompt, using its built-in tools to accomplish the job with minimal human follow-up .

### 0.1 Recursive Self-Improvement Contract (SARSI-Inspired)

This skill implements a **Self-Aware Recursively Self-Improving (SARSI)** architecture , , :

- **Signed Goal Contract**: Each task is bound by a fixed contract specifying: target runtime (powershell.exe, PSEdition=Desktop, v5.1, x64), allowed operations, security invariants, and success criteria. The contract is immutable during execution.
- **Bounded Scope**: The agent operates within a validated scope. Out-of-scope work (e.g., modifying PowerShell 7, installing OS features, changing execution policy) is rejected or flagged for handoff.
- **Validated Tool Registry**: The agent maintains a registry of verified tools: `powershell.exe`, `Parser.ParseFile`, `Invoke-ScriptAnalyzer`, `Invoke-Pester`, `Get-Command`, `Get-Help`, `Test-Path`, `Join-Path`, `Select-String`, .NET Framework APIs, and native Windows utilities. Each tool is verified for 5.1 compatibility before use.
- **Planner–Executor–Verifier Separation**: The agent separates planning (what to do), execution (doing it in the sandbox), and verification (confirming correctness) into distinct phases. Each phase produces evidence that feeds the next.
- **Evidence-Gated Improvement Loop**: After each task, the agent performs a **critique pass** that identifies: (a) mistakes made, (b) root causes, (c) generalizable error patterns, and (d) corrective rules. Accepted corrections are codified as **persistent behavioral rules** in a version-controlled instruction file , .
- **Mistake Notebook**: The agent maintains a **Mistake Notebook** — a structured, indexed log of error patterns, their fixes, and the conditions under which they apply. Before starting any new task, the agent queries this notebook for relevant past mistakes and pre-emptively applies the corresponding rules , .
- **Self-Review Checklist**: Before presenting any script, the agent executes a self-review checklist against its own output. The checklist grows monotonically as new error classes are discovered , .
- **Versioned Rule Set**: Behavioral rules are stored in a version-controlled file (e.g., `.rules/powershell-51-behavioral-rules.md` in the Workspace). Each rule has: ID, error class, trigger condition, corrective action, source (which mistake triggered it), and validation test. Rules are validated for integrity as the set grows .
- **Autonomy Policy**: The agent operates in **autonomous mode** by default — it performs all research, authoring, testing, and verification it can within the sandbox. Human testing is deferred to the **very end**, only after all automated validation has been exhausted .

### 0.2 Error → Fix → Converge Loop

The agent implements a **self-debugging loop** , :

1. **Generate** → The agent produces a script draft.
2. **Parse** → The agent runs `Parser.ParseFile` in the sandbox to check syntax without execution.
3. **Lint** → The agent runs `Invoke-ScriptAnalyzer` with a comprehensive rule set.
4. **Test** → The agent runs `Invoke-Pester` with generated test cases.
5. **Critique** → The agent reviews its own output against the behavioral rule set and security checklist.
6. **Fix** → If any step fails, the agent diagnoses the root cause, applies a fix, and re-runs from step 2.
7. **Converge** → When all steps pass, the agent records the success pattern and presents the result.

The loop caps at **3 self-review cycles**. If the agent cannot resolve its own findings within that limit, it presents the remaining issues documented for human review . Error feedback is presented as **minimally pruned tracebacks** — only the last 5 conversational turns are retained to avoid context degradation .

### 0.3 Persistent Memory Across Sessions

The agent maintains **persistent, experience-aware memory** in the Workspace , :

- **`.rules/`** — Behavioral rules derived from past mistakes (version-controlled, git-tracked)
- **`.memory/mistake-notebook.json`** — Structured log of error patterns, root causes, and fixes 
- **`.memory/success-patterns.json`** — Patterns that worked, indexed by task type
- **`.memory/project-conventions.md`** — Project-specific conventions, decisions, and rationale
- **`.memory/verification-results/`** — Historical test and lint results for regression detection

Before each task, the agent **prefetches** relevant memory nodes and applies them proactively. After each task, the agent **persists** what it learned. The next session (even with a different model) inherits this knowledge .

---

## 1. Establish the Target and the Job

### 1.1 Identify the Job
1. Identify the intended result, inputs, affected machines or accounts, and whether the job should **report**, **preview**, or **apply** changes.
2. Identify where the script will run: interactive console, Task Scheduler, SYSTEM or service account, management agent, or remote endpoint. Ask for Windows edition/build, installed modules, elevation, or network details only when they could change the answer. If a safe draft is possible, provide it with explicit assumptions rather than blocking on questions.
3. Do not assume the agent has access to the user's machine. Distinguish research, authoring, and testing in a scratch directory from executing on an actual target. Do not perform consequential changes without approval for the specific scope.

### 1.2 Runtime Contract
Target `powershell.exe`, `PSEdition = Desktop`, version `5.1`, and a native 64-bit process on x64 Windows. Windows PowerShell uses .NET Framework; `pwsh.exe` is a separate product and is not an acceptable substitute for this target.

Ask for these read-only checks when the runtime is uncertain. Confirm Windows 11 and x64 separately if the OS release or CPU architecture matters; a process-bitness check is not a Windows build or CPU identification test. See [`Is64BitProcess`](https://learn.microsoft.com/en-us/dotnet/api/system.environment.is64bitprocess).
```powershell
$PSVersionTable
[Environment]::Is64BitProcess
```
Launch example **from an already confirmed x64 PowerShell caller**. Replace the script path. Put host switches before `-File`, and script arguments after the script path. Add `-NonInteractive` for unattended runs that don't prompt. Quote arguments for the actual caller; don't assume `cmd.exe`, PowerShell, and a task action parse them the same way.
```powershell
& "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File 'C:\Scripts\Task.ps1'
```
If the caller may be 32-bit, look up `System32`, `SysWOW64`, and `Sysnative` in the [WOW64 file-system redirector documentation](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector) and recheck the child process. For registry work, verify the intended [registry view](https://learn.microsoft.com/en-us/windows/win32/winprog64/registry-redirector) and account hive.

For Desktop-only scripts, use `#Requires -Version 5.1` and `#Requires -PSEdition Desktop`. `-Version` sets a minimum; it does not select that executable or require an exact version. Check the major/minor version and process bitness in the script when exact targeting matters. Use `#Requires -RunAsAdministrator` only when every mode of the script genuinely needs elevation.

### 1.3 .NET Framework Awareness
PowerShell 5.1 is built on **.NET Framework 4.x** (typically 4.8 on Windows 11), not .NET Core/.NET 5+ , . This has critical implications:
- Some .NET APIs available in .NET Core are **not available** in .NET Framework 4.x. For example, `[System.String]::Split()` overloads added in .NET Core are unavailable in 5.1 .
- `[System.Management.Automation.PSObject]` behavior differs between runtimes.
- `System.Text.Json` is **not** available in .NET Framework 4.x; use `Newtonsoft.Json` or the built-in `ConvertFrom-Json`/`ConvertTo-Json` cmdlets.
- `ForEach-Object -Parallel` is **not available** in 5.1; use runspaces for parallelism.
- When in doubt, verify the API against the [.NET Framework 4.8 API reference](https://learn.microsoft.com/en-us/dotnet/framework/api/), not the modern .NET docs.

---

## 2. Research Before Choosing an Implementation

Use this order:

1. **Verify the installed command.** Inspect command type, source, version, syntax, and parameter sets in the target host. Check for same-name commands. Use the installed module's actual signature when it differs from online examples; local help can also be incomplete.
2. **Read Microsoft Learn with the `Windows PowerShell 5.1` selector** for core commands and language topics. Use the [5.1 release notes](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_windows_powershell_5.1?view=powershell-5.1), the topic index (switch versions as needed), and the 5.1/7 differences to resolve conflicting examples.
3. **Use component-specific documentation.** For a Windows feature, look up support for the user's client edition/build and verify it on that device. For a vendor module or executable, check the installed release's support matrix, parameters, output, and exit codes. For .NET, check the Framework API and exact overload, not just modern .NET examples.
4. **Resolve unknowns honestly.** If you cannot inspect the target, give a read-only probe or label the dependency as unverified. If the feature cannot be implemented on 5.1, offer a verified 5.1-compatible alternative or explain what is missing. Do not silently upgrade the runtime or install dependencies.

Example discovery; substitute the command and module relevant to the task.
```powershell
Get-Command -Name 'Get-CimInstance' -All
Get-Command -Name 'Get-CimInstance' -Syntax
Get-Help -Name 'Get-CimInstance' -Full
Get-Module -ListAvailable -Name 'CimCmdlets' |
    Select-Object Name, Version, Path
```
For third-party dependencies, name the publisher, version, and scope. Verify compatibility instead of assuming that a module manifest or a gallery listing proves the module works. Do not run downloaded code or import an untrusted module merely to see what it does.

### 2.1 Where to Start by Task
The names below are **lookup terms**, not claims that a command or feature is available on every Windows 11 device. Use the same research process for tasks not listed.

| Task | What to look up and verify |
|---|---|
| Files, folders, backups, archives | FileSystem provider, `Get-ChildItem`, `Copy-Item`, `Get-Acl`, archive cmdlets, or the native tool's reference. Test literal paths, UNC paths, permissions, collisions, reparse points, and whether ACLs and timestamps must be preserved. |
| Text, CSV, JSON, XML, regex | `Get-Content`, `Select-String`, CSV/JSON cmdlets, and the consumer's file contract. Verify encoding, delimiter, JSON depth, date/number culture, and zero/one/many results. Don't pass formatted display output to a serializer. |
| OS inventory, services, processes, events | `Get-CimInstance`, CIM class documentation, `Get-ComputerInfo`, `Get-Service`, `Get-Process`, and `Get-WinEvent`. Verify properties, permissions, and filters. Prefer a documented CIM interface to legacy WMI when it meets the need. |
| Registry, local users/groups, domain administration | Registry provider or explicit .NET registry view, `Microsoft.PowerShell.LocalAccounts`, RSAT/Active Directory, and the relevant product docs. Verify value type, user hive, view, local versus domain identity, and authority to make changes. |
| Networking, DNS, SMB, firewall | `NetTCPIP`, `DnsClient`, `SmbShare`, `NetSecurity`, or the applicable native utility. Verify adapter/address, profile, policy ownership, and a recovery path before changing remote connectivity. |
| Disks, volumes, encryption, virtualization | `Storage`, BitLocker, Hyper-V, and the matching Windows feature docs. Use stable identifiers; verify the selected target and feature availability before any write. |
| Installers, Windows features, packages, updates | DISM, Appx, PackageManagement, PowerShellGet, or the product's installer documentation. Confirm package source, install scope, silent arguments, success/reboot codes, and uninstall or rollback behavior. |
| Scheduled tasks, Group Policy, endpoint agents | `ScheduledTasks` and the launcher's documentation. Verify executable and bitness, working directory, account, profile dependence, network access, noninteractive behavior, and where exit codes and logs go. |
| Remoting, fan-out, endpoint administration | Windows PowerShell WinRM/WSMan and approved endpoint docs. Verify authentication, endpoint configuration, session identity, serialization, and credential delegation requirements. Start with one authorized target; bound concurrency and clean up sessions. |
| Web requests, REST APIs, cloud services | 5.1 help for `Invoke-RestMethod` or `Invoke-WebRequest`, plus the API's own docs. Check authentication, proxy/TLS requirements, timeouts, pagination, rate limits, and which operations are safe to retry. |
| Certificates, signatures, security reporting | Certificate provider, Authenticode cmdlets, and the supported interface for the security product. Verify trust scope and access. Test script signatures after encoding changes. |
| Native programs, COM, .NET, GUI automation | Vendor CLI docs, .NET Framework APIs, or the COM component's support docs. Verify bitness, threading/apartment needs, command-line quoting, and whether the real run account has a supported interactive session. |
| Modules, jobs, performance, configuration management | Module manifests/imports, jobs or runspaces, Pester, PSScriptAnalyzer, or the specific DSC resource. Verify version and execution context. Start sequentially; add bounded parallelism only when needed, then test failures, cleanup, and result ordering. |

---

## 3. Write for 5.1, Not for a Newer Shell

### 3.1 Language and Cmdlets
- Use ordinary `if`/`else`, explicit null tests, and `foreach` as the baseline.
- **Do NOT emit** ternary expressions (`?:`), null-coalescing operators (`??`, `??=`), pipeline chains (`|?`), or `ForEach-Object -Parallel`. These are PowerShell 7 features.
- **Do NOT use** `Import-Module -UseWindowsPowerShell` from 5.1 — this is a PowerShell 7 feature for loading 5.1 modules, not vice versa.
- For a port from PowerShell 7, check individual parameters and API overloads in addition to syntax.

### 3.2 Script Shape
- Use descriptive parameters, approved verbs, and full command names.
- Validate consequential input. Use named parameters and splatting for long calls.
- Return objects for automation; format only at the presentation boundary.
- Keep status messages and diagnostics out of structured output.

### 3.3 Paths
- Use `-LiteralPath` where available for exact user-supplied paths.
- Use `$PSScriptRoot` for files shipped beside the script.
- Do not assume the working directory, a mapped drive, or an interactive user's profile will be available to a task, service, or remote run.
- Validate provider, scope, and destination before writing.

### 3.4 PowerShell Errors
- Use `try`/`catch` for terminating errors; use `-ErrorAction Stop` on cmdlet calls where a nonterminating error must enter `catch`.
- Add actionable context, preserve the failure, and release owned resources in `finally`.
- Never swallow an error and report success.
- Reserve `exit` for an entry-point script with a defined process exit-code contract.

### 3.5 Native Programs
- Invoke a verified executable, not a command string built from user input.
- Test actual argument boundaries, especially spaces, embedded quotes, empty arguments, and trailing backslashes.
- Windows PowerShell's native argument handling differs from newer PowerShell.
- Immediately after a direct native invocation, capture `$LASTEXITCODE`; interpret it using the program's documentation, not the presence of output or whether `catch` ran.

### 3.6 Encoding
- Keep generated PowerShell source ASCII-only or save it as UTF-8 **with BOM** when it contains non-ASCII characters.
- Choose data encoding separately based on the recipient.
- In 5.1, `-Encoding UTF8` writes a BOM; `Out-File` and `>` default to UTF-16LE; new files written by `Set-Content` default to the active ANSI code page; `Export-Csv` defaults to ASCII for new files.
- Explicitly match the existing encoding when appending.
- If BOM-less UTF-8 is required, use an explicit UTF-8 .NET writer and check the resulting bytes.
- `$OutputEncoding` concerns communication with native programs, not the encoding of files written by PowerShell cmdlets.

---

## 4. Security Hardening (Bleeding-Edge)

### 4.1 Injection Prevention
- **Never use `Invoke-Expression`** with user input. It parses and runs whatever string content you provide, making it vulnerable to injection attacks. Rely on PowerShell parameter binding instead , .
- **Validate all parameters** with `[ValidateNotNullOrEmpty()]`, `[ValidateSet()]`, and regex patterns where appropriate. Use `ValidatePattern` to restrict input to safe character sets , .
- **Avoid string interpolation in command arguments.** Build arguments as arrays and splat them.
- **Use `-LiteralPath`** instead of `-Path` to prevent wildcard expansion attacks.

### 4.2 Credential and Secret Management
- **Never hardcode credentials** in scripts. Use `Microsoft.PowerShell.SecretManagement` with a vault (SecretStore, Az.KeyVault, or KeePass) .
- **Do not collect secrets in chat**, embed them in command lines or source, or print them in diagnostics.
- Use `SecureString` carefully — it can be easily converted to plaintext, but it's still more secure than plain text. Microsoft recommends avoiding passwords entirely in favor of certificates or Windows authentication , .
- Use approved credential and logging mechanisms. Don't weaken policy, certificate checks, or security controls just to make an example run.

### 4.3 Script Signing and Authenticode
- **Sign scripts** with `Set-AuthenticodeSignature` using a code-signing certificate. This proves publisher identity and detects tampering , .
- Verify signatures after encoding changes — re-sign if the file bytes change .
- Use `Get-AuthenticodeSignature` to verify before execution.

### 4.4 AMSI and Script Block Logging Awareness
- PowerShell 5.1 on Windows 10+ passes all script blocks to the **Antimalware Scan Interface (AMSI)** , , .
- **Script Block Logging** (Event 4104) records the deobfuscated code PowerShell actually runs, defeating most encoding/obfuscation tricks , .
- The agent should write scripts that are **AMSI-clean** — avoid patterns that trigger false positives (e.g., base64-encoded commands, dynamic string building that resembles obfuscation).
- **Module Logging** and **Transcription** may also be enabled in enterprise environments — write scripts that produce clean, auditable logs , .

### 4.5 Constrained Language Mode (CLM) Compatibility
- When scripts may run in **Constrained Language Mode** (enforced by App Control for Business/WDAC or AppLocker), the agent must:
  - Avoid COM objects (blocked in CLM) 
  - Avoid `Invoke-Expression` (cannot validate input as trusted in CLM) 
  - Avoid `Add-Type` with unsigned assemblies (only signed assemblies allowed in CLM) 
  - Avoid `Set-PSBreakpoint` (blocked in CLM unless system-wide lockdown) 
  - Use PSScriptAnalyzer's `UseConstrainedLanguageMode` rule to verify CLM compatibility 
- **Digitally signed scripts from trusted publishers run in Full Language Mode** even in CLM environments .

### 4.6 Just Enough Administration (JEA)
- For privileged operations, design for **JEA endpoints** — operators run named commands through virtual accounts without standing administrator credentials , .
- JEA sessions are **restricted** — `Import-Module` is not allowed, and the session is limited to a subset of commands .

### 4.7 Invoke-WebRequest Security
- Always use `-UseBasicParsing` with `Invoke-WebRequest` to prevent script execution from downloaded web content. PowerShell 5.1 now displays a security prompt when DOM parsing would occur , , .
- For unattended/non-interactive runs, explicitly specify safe parameters so the prompt does not block execution .

### 4.8 Execution Policy Awareness
- Execution policy is **not a security boundary** — any user can override it for a single session , .
- Set execution policy by Group Policy: `RemoteSigned` or `AllSigned` for consistency .
- The agent should respect the target's execution policy and not attempt to bypass it.

### 4.9 Security Self-Review Checklist
Before presenting any script, the agent must verify:
- [ ] No `Invoke-Expression` with user input
- [ ] All parameters validated with appropriate attributes
- [ ] No hardcoded credentials
- [ ] No secrets in command lines or diagnostics
- [ ] Script is signed or signable
- [ ] No CLM-violating patterns (if CLM is a concern)
- [ ] `-UseBasicParsing` used with `Invoke-WebRequest`
- [ ] No base64-encoded or obfuscated command strings
- [ ] No dynamic code generation from untrusted input
- [ ] AMSI-clean patterns (no false-positive triggers)

---

## 5. Design Changes for Preview, Verification, and Recovery

### 5.1 Inspect → Plan → Apply → Verify
- Prefer **inspect → plan → apply → verify**. Compare current and desired state before modifying anything.
- Make a second run safe, or say why the operation cannot be repeated safely.

### 5.2 ShouldProcess Support
- For state-changing advanced scripts and functions, pair `[CmdletBinding(SupportsShouldProcess = $true)]` with `$PSCmdlet.ShouldProcess(target, action)`.
- Put each write, including backup-file creation, behind the relevant decision.
- Don't assume a child script, remote call, native executable, or .NET method honors the outer `-WhatIf`. Test that preview leaves state unchanged.

### 5.3 High-Impact Actions
- For high-impact actions, show the exact scope before applying: machine, account, path, item count, and operation.
- Record only the prior state needed for recovery.
- Verify the postcondition and report partial failures.
- If rollback is not reliable, say so before the change.

### 5.4 Least Privilege
- Use least privilege. Never collect secrets in chat, embed them in command lines or source, or print them in diagnostics.
- Use approved credential and logging mechanisms.
- Don't weaken policy, certificate checks, or security controls just to make an example run.
- Limit automation to legitimate tasks on approved systems.

### 5.5 Example: Write a New CSV Report with a Preview
This is a pattern, not a script to run on skill activation. It targets the x64 5.1 host, writes only to the specified report path, and requests no overwrite.
```powershell
#Requires -Version 5.1
#Requires -PSEdition Desktop
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$ReportPath
)
$version = $PSVersionTable.PSVersion
if ($version.Major -ne 5 -or $version.Minor -ne 1 -or
    -not [Environment]::Is64BitProcess) {
    throw 'Run this script in 64-bit Windows PowerShell 5.1 Desktop.'
}
$row = [pscustomobject]@{
    ComputerName      = $env:COMPUTERNAME
    PowerShellVersion = $version.ToString()
    PSEdition         = $PSVersionTable.PSEdition
}
if ($PSCmdlet.ShouldProcess($ReportPath, 'Create new CSV report')) {
    $row | Export-Csv -LiteralPath $ReportPath -NoTypeInformation `
        -Encoding UTF8 -NoClobber -ErrorAction Stop
}
```
Save as `Write-HostReport.ps1`. To preview without writing, use `.\Write-HostReport.ps1 -ReportPath (Join-Path $env:TEMP 'WinPS51-host.csv') -WhatIf`. Remove `-WhatIf` only when ready to create the file.

---

## 6. Autonomous Testing Pipeline (No Human Required Until Final Delivery)

### 6.1 Phase 1: Parse (Syntax Validation)
**Parse before you run.** In the matching 5.1 host, `Parser.ParseFile` checks syntax without executing the candidate. Parsing is not proof that its commands exist, its permissions suffice, or its logic is correct.
```powershell
$tokens = $null
$parseErrors = $null
$null = [System.Management.Automation.Language.Parser]::ParseFile(
    'C:\Scripts\Task.ps1', [ref]$tokens, [ref]$parseErrors
)
if ($parseErrors) {
    $parseErrors | Select-Object Message, Extent
    throw 'Windows PowerShell syntax check failed.'
}
```

### 6.2 Phase 2: Lint (Static Analysis)
Run `Invoke-ScriptAnalyzer` with a comprehensive settings file that enforces:
- **Error-level** rules (must pass)
- **Warning-level** rules (should pass; document exceptions)
- **PSUseCompatibleCommands** and **PSUseCompatibleTypes** rules (verify 5.1 compatibility) 
- **UseConstrainedLanguageMode** rule (if CLM compatibility is required) 
- **Security-focused** rules (injection, credential handling, etc.) 

```powershell
Invoke-ScriptAnalyzer -Path .\Task.ps1 -Recurse -Settings .\PSScriptAnalyzerSettings.psd1 |
    Format-Table RuleName, Severity, ScriptName, Line -AutoSize
```

The settings file should be checked into the Workspace so every analysis applies the same rules .

### 6.3 Phase 3: Test (Pester Execution)
Run `Invoke-Pester` with a comprehensive test suite. The agent should **auto-generate** test cases based on the script's functionality:
- **Empty and invalid input** tests
- **Paths with spaces, brackets, and non-ASCII characters**
- **Insufficient permissions** (mocked)
- **Optional module missing** (mocked)
- **Native failure** scenarios
- **Interrupted or repeated runs**
- **Preview leaves no changes** verification
- **Apply reaches the postcondition** verification
- **Rollback restores the intended state** verification

```powershell
$config = New-PesterConfiguration
$config.Run.PassThru = $true
$config.Run.Path = '.\Tests'
$config.Output.Verbosity = 'Detailed'
$config.CodeCoverage.Enabled = $true
$config.CodeCoverage.Path = '.\Task.ps1'
$config.TestResult.Enabled = $true
$config.TestResult.OutputFormat = 'JUnitXml'
Invoke-Pester -Configuration $config
```

**Note:** `Invoke-Pester` does not fail a job by default — check the run object's `Result` property .

### 6.4 Phase 4: Multi-Version Verification
If the script must also work on PowerShell 7, run a **matrix test** across both 5.1 and 7.x . Use the `PSUseCompatibleCommands` and `PSUseCompatibleTypes` rules to catch version-specific issues .

### 6.5 Phase 5: Security Scan
Run a dedicated security-focused PSScriptAnalyzer pass :
```powershell
$securitySettings = @{
    IncludeRules = @(
        'PSAvoidUsingInvokeExpression',
        'PSAvoidUsingPlainTextForPassword',
        'PSAvoidUsingUsernameAndPasswordParams',
        'PSUseApprovedVerbs',
        'PSUseLiteralInitializerForHashtable',
        'PSUseSecureStringForPassword'
    )
}
Invoke-ScriptAnalyzer -Path .\Task.ps1 -Settings $securitySettings
```

### 6.6 Phase 6: Self-Review (Agent Critique)
The agent reviews its own work against:
- The **behavioral rule set** (accumulated from past mistakes)
- The **security checklist** (Section 4.9)
- The **5.1 compatibility checklist** (no PS7 features, correct .NET Framework APIs)
- The **task contract** (does it meet all requirements?)

The agent reads error messages as a **specification of what needs to change**, not as news to act on later . Custom lint rules become part of the agent's feedback loop — when generated code violates a constraint, the rule fires, the agent reads the error, and the agent fixes the violation .

### 6.7 Phase 7: Convergence Check
The agent verifies that:
- All parse errors are resolved
- All Error-level lint findings are resolved
- All Pester tests pass
- All security checks pass
- The self-review checklist is satisfied

If any phase fails, the agent **loops back** to the appropriate earlier phase. The loop caps at 3 iterations. If convergence is not achieved, the agent documents the remaining issues and presents them for human review.

### 6.8 Testing Status Declaration
The agent must explicitly state which checks were actually performed:
- **not run** — the check was not performed
- **parsed on 5.1** — syntax validated via `Parser.ParseFile`
- **linted** — static analysis passed via PSScriptAnalyzer
- **tested in a disposable 5.1 environment** — Pester tests executed in sandbox
- **verified on the target** — confirmed on actual target runtime

**Never upgrade that status based on confidence alone.**

---

## 7. Debugging Protocol

When debugging, start with the earliest failure:

| Failure Type | Diagnostic Steps |
|---|---|
| **Parser error** | Check the executable/version, source bytes, and newer syntax. Verify the file encoding (BOM vs. no-BOM). |
| **Missing command or parameter** | Check module, feature, edition, architecture, version, and exact parameter set. Verify against 5.1 docs, not PS7 docs. |
| **Works at console but fails as a task** | Compare run account, paths, network access, working directory, executable, profile, and prompts. Check WOW64 redirection. |
| **Native process fails** | Check the executable actually launched, arguments as received, working directory, stderr, and exit code. Verify argument quoting. |
| **Wrong or garbled output** | Inspect the returned objects or file bytes before changing display settings. Check encoding (UTF-16LE vs. UTF-8 vs. ASCII). |
| **AMSI/CLM block** | Check for patterns that trigger AMSI false positives. Verify CLM compatibility with `UseConstrainedLanguageMode` rule. |
| **Credential exposure** | Check for hardcoded passwords, plaintext secrets in command lines, or secrets in logs. |

---

## 8. Delivery

Deliver a complete script or patch, not pseudocode unless requested. State:
- **Prerequisites** (modules, features, permissions, Windows build)
- **Exact run and preview commands** (with proper quoting for the caller)
- **Expected output** (sample output for both preview and apply modes)
- **Material side effects** (what changes, what is created, what is modified)
- **Relevant rollback** (how to undo the changes, or why rollback is unreliable)
- **Sources** that determined the implementation (Microsoft Learn URLs, .NET Framework API docs, vendor docs)
- **Testing status** (which checks were actually performed)

### 8.1 Workspace Artifacts
The agent must create the following in the Workspace:
- **`Task.ps1`** — The main script
- **`Task.tests.ps1`** — Pester test suite
- **`PSScriptAnalyzerSettings.psd1`** — Lint configuration
- **`.rules/powershell-51-behavioral-rules.md`** — Behavioral rules (version-controlled)
- **`.memory/mistake-notebook.json`** — Structured error patterns and fixes
- **`.memory/success-patterns.json`** — Patterns that worked
- **`README.md`** — Documentation with run commands, prerequisites, and rollback
- **`CHANGELOG.md`** — Version history with test results

### 8.2 GitHub Integration (if connector enabled)
If the GitHub connector is available, the agent should:
- Work on a feature branch
- Commit the script, tests, and documentation
- Open a pull request for human review
- Include test results and lint reports in the PR description 

---

## 9. Use Case Expansion (Depth and Breadth)

This skill handles the following expanded use cases:

### 9.1 Script Authoring
- New .ps1 scripts for Windows administration
- Module creation with proper manifest (`ModuleManifest.psd1`)
- Function libraries with approved verbs
- DSC configuration scripts (note: DSC Configuration keyword is disabled in CLM) 

### 9.2 Script Porting
- Converting PowerShell 7 code to 5.1 (replacing `ForEach-Object -Parallel` with runspaces, removing ternary/null-coalescing operators, replacing .NET Core APIs with .NET Framework equivalents)
- Converting `pwsh.exe` scripts to `powershell.exe`
- Adapting cross-platform scripts to Windows-only 5.1

### 9.3 Script Debugging
- Diagnosing parser errors, missing commands, permission failures
- Fixing encoding issues (BOM, UTF-16LE, ANSI)
- Resolving WOW64 redirection problems
- Debugging task scheduler vs. interactive discrepancies
- Fixing native executable argument quoting

### 9.4 Security Hardening
- Removing `Invoke-Expression` and replacing with parameter binding
- Adding input validation with `ValidatePattern`, `ValidateSet`
- Implementing `SecretManagement` for credential storage
- Adding Authenticode signing
- Ensuring CLM compatibility
- Making scripts AMSI-clean

### 9.5 Testing and Validation
- Auto-generating Pester test suites
- Creating PSScriptAnalyzer settings files
- Running multi-version compatibility checks
- Performing security-focused static analysis
- Validating encoding and path handling

### 9.6 Enterprise Administration
- Active Directory queries and modifications (via RSAT)
- Group Policy management
- SCCM/ConfigMgr script integration
- Intune script deployment
- JEA endpoint configuration
- WinRM/PSRemoting setup and troubleshooting

### 9.7 Cloud and API Integration
- REST API calls with `Invoke-RestMethod` (with `-UseBasicParsing` for web content)
- Azure automation (Az module, with 5.1 compatibility verification)
- Microsoft Graph (note: Graph SDK v3.0+ requires PS7; use v2.x or REST for 5.1) 
- OAuth token handling with `SecretManagement`

### 9.8 File and Data Operations
- CSV, JSON, XML parsing and generation with proper encoding
- Archive operations (Compress-Archive/Expand-Archive)
- ACL manipulation and permission auditing
- Backup and restore operations with rollback

### 9.9 System Monitoring and Reporting
- Event log querying with `Get-WinEvent`
- Performance counter collection
- Service and process monitoring
- Disk and volume inventory
- Network configuration reporting

### 9.10 Deployment and Lifecycle
- MSI/EXE installer automation with silent arguments
- Windows Feature installation via DISM
- Appx package management
- Patch/update orchestration
- Rollback and recovery procedures

---

## 10. Constraints and Invariants

1. **Never present a PowerShell 7 or Linux test as a Windows PowerShell 5.1 test.**
2. **Never silently upgrade the runtime** or install dependencies without explicit approval.
3. **Never hardcode credentials** or embed secrets in scripts, command lines, or diagnostics.
4. **Never use `Invoke-Expression`** with user input or untrusted strings.
5. **Never assume the agent has access to the user's machine** — distinguish sandbox work from target execution.
6. **Never upgrade testing status** based on confidence alone — only based on actual evidence.
7. **Never perform consequential changes** without approval for the specific scope.
8. **Always verify 5.1 compatibility** for every cmdlet, parameter, .NET API, and language feature used.
9. **Always use `-UseBasicParsing`** with `Invoke-WebRequest` for web content.
10. **Always validate input** with appropriate `Validate*` attributes.
11. **Always sign scripts** or note that signing is required before deployment.
12. **Always document rollback** procedures or explain why rollback is unreliable.
13. **Always persist learning** — mistakes, fixes, and success patterns must be recorded in the Workspace memory.
14. **Always run the full autonomous testing pipeline** before requesting human validation.