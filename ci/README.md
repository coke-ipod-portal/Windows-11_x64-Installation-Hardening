# ci/

CI support notes for this repository.

GitHub Actions runs only the workflow files in `.github/workflows/`. The workflow stays there.
Moving it here would stop CI from running, and the workflow-structure pins expect the original path.

Current workflow: `.github/workflows/windows-powershell51-parse.yml`

| Job | What it covers | Runs on |
|---|---|---|
| `parse` | PowerShell 5.1 parser, switch-combination `-WhatIf` matrix, preview/discard tests | Windows |
| `analyzer-pwsh` | PSScriptAnalyzer (pinned) with actionable-finding gate | Windows |
| `portable-tests` | Python unit and contract tests | Linux |
| `state` | State and claims validation | Linux |
| `r5b` | Independent hive verification | Windows |

Results from the Windows jobs are only real when the CI run completed. Local runs in the agent sandbox do
not execute Windows PowerShell 5.1, Pester, or PSScriptAnalyzer; those are recorded as UNEXECUTED in
`docs/stress-test-round9.md`.
