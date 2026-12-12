# Platform observations

## 2026-12-10

- Repository checkout: `/home/user/Windows-11_x64-Installation-Hardening`; branch `arena/5f76d922-windows-11-x64-installation-ha`.
- `python3 -V`: Python 3.11.2.
- `command -v pwsh powershell dotnet mono`: no paths returned; target PowerShell runtime/parser unavailable.
- `git`, `gh`, `node`, `npm`, `jq`, `curl` are available.
- `df -h /tmp`: filesystem 21G total, 814M used, 20G available.
- `python3 tools/turn_check.py --fast`: blocked because `tools/turn_check.py` is absent; Python reports it cannot open the file (exit 2).
- `gh run list --branch arena/5f76d922-windows-11-x64-installation-ha --limit 5`: no output; no branch run observed. This does not establish CI success.
- Research tools: searched and opened Microsoft Learn page bodies for automatic MDM enrollment using Group Policy and mobile device enrollment. Shell network not probed. Web search is a lead only; claims recorded from opened source bodies in `state/CLAIMS.csv`.
- Opened official Microsoft Download Center listing for Windows 11 24H2 ADMX package and official Microsoft Learn ADMX overview. `fetch_page` on the listed official MSI binary returned HTTP 500; package contents unavailable through this tool in this turn. Do not retry same unchanged binary fetch.
- The official 24H2 Group Policy Settings Reference XLSX was successfully fetched and parsed by `fetch_page`; the workbook's `mdm.admx` rows were inspected at chunk 344. This was sufficient to read documented policy metadata, not the package's raw ADMX numeric data.
- On 2026-12-10, web searches scoped to Microsoft Learn for the exact non-Policies `AutoEnrollMDM` path and numeric mapping returned no relevant primary-source contract. This is a bounded search observation, not evidence that the path does not exist.
- `gh search code AutoEnrollMDM --owner microsoft --limit 10` was not supported by this installed `gh` CLI (`unknown flag: --owner`; available search subcommands listed commits/issues/PRs/repos). Fallback `gh api -X GET search/code -f q='AutoEnrollMDM org:microsoft'` succeeded; GitHub API returned 3 hits, all unrelated Sysmon/Sysmon-Linux files. This bounded result does not prove absence from Microsoft artifacts.
- Turn 13 `gh api search/repositories` queries scoped to `org:microsoft` for Windows ADMX/templates and policy templates each returned `total_count=0`. Recorded as `GH-MDM-REPO-SEARCH-008`; search terms/indexing may miss relevant repositories, so no absence claim follows.
- `fetch_page` opened the official Microsoft Download Center page https://www.microsoft.com/en-us/download/details.aspx?id=106254. It lists Windows 11 24H2 ADMX v1.0 (published 2024-09-30, 14.1 MB) and explains the generic template role; no policy XML content is exposed. Claim `MS-ADMX-PACKAGE-007` records the limits.
- Turn 10 workflow validation probe: PyYAML unavailable (`ModuleNotFoundError: No module named 'yaml'`) and Ruby unavailable (`ruby: command not found`). In turn 11, installed npm package `yaml` temporarily under `/tmp/arena-yaml`; Node parsed `.github/workflows/windows-powershell51-parse.yml` successfully. The initial `npm exec` package-resolution attempt failed (`Cannot find module 'yaml'`); isolated prefix installation resolved it without repository changes.
- Windows PowerShell is absent locally. Turn 19 GitHub Actions run `48636870192` on branch `arena/5f76d922-windows-11-x64-installation-ha`, SHA `ea6fa241e3ea428cc8fba889905f08e1e933616f`, completed successfully: Windows PowerShell Parser.ParseFile/malformed-input job and Ubuntu portable tests both passed. This does not prove product runtime behavior.
- Historical baseline: the Windows PowerShell 5.1 parse-only workflow was added in turn 10 and initially had no branch run. Superseded by the successful turn 19 run documented above; the full servicing safety harness remains incomplete.

## 2026-12-10 (turn 15 re-probe)
- `command -v pwsh powershell dotnet mono`: no executable paths; PowerShell 5.1 target runtime/parser unavailable.
- Python 3.11.2; `git`, `gh`, `node`, `npm`, `jq`, `curl` present; `/tmp` filesystem reported 20G available.
- `gh run list --branch arena/5f76d922-windows-11-x64-installation-ha --limit 5`: no output; no current-branch run observed.
- Workflow YAML parsed locally with previously installed `/tmp/arena-yaml` package; no Windows workflow execution observed.

## 2026-12-10 (turn 23 intake/research)
- Active branch `arena/5f76d922-windows-11-x64-installation-ha`, commit `e0438dd`; tree clean at intake. `python3 tools/turn_check.py --fast` passed all 10 tests.
- `command -v pwsh powershell dotnet mono`: no executable paths; Windows PowerShell 5.1 unavailable locally. Python 3.11.2, git/gh/node/npm/jq/curl available; `/tmp` filesystem 20G free.
- Active-branch Actions run `48638739474` succeeded after state closeout; prior behavioral Windows fixture run `48638586283` succeeded on code commit `6d381ba`.
- Reopened Microsoft Learn GPO auto-enrollment and Intune automatic enrollment page bodies via fetch_page. Official Microsoft Download Center 24H2 ADMX package listing opened; the MSI contents were not fetched/inspected. Search results on the exact DWORD/direct path did not produce an authoritative mapping. Do not retry the prior failing binary fetch unchanged.

## 2026-12-10 (turn 24)
- GitHub search/repositories for `MDM.admx org:microsoft` returned zero; GitHub code search `AutoEnrollMDM org:microsoft` returned three unrelated Sysmon results. These are bounded index results, not proof of absence.
- Opened a third-party GitHub mirror of `MDM.admx`; page metadata identifies its latest commit as 2019-07-23 and content includes GPO key path/1/0 values, but this is not a Microsoft-hosted authoritative copy and does not establish current-version provenance or the requested direct path. Recorded as unverified lead only.
- Initial `gh api search/...` calls returned HTTP 404 due endpoint path usage; corrected `gh api -X GET /search/...` worked. No repository files were changed by those API calls.
- No local PowerShell/.NET runtime; no change to prior probe.

## 2026-12-10 (turn 25)
- Opened Microsoft Learn DFCI profile settings and Surface DFCI guide bodies. Generic page documents the DFCI WPBT `Disabled` behavior; Surface guide explicitly says WPBT is among DFCI settings that do not currently apply to Surface devices. These sources do not establish the separate offline DisableWpbtExecution registry value.
- Latest observed branch CI before this docs change: run 48640431641 passed on commit 011225c. No local PowerShell runtime.

## 2026-12-10 (turn 56 intake, current)
- Branch corrected: active branch is `arena/05c30420-windows-11-x64-installation-ha` (HEAD `26e494b2da68363a5aa60811a4a3efb26d960783` at intake). Prior PLATFORM entries referencing `arena/5f76d922-...` are historical for that branch.
- `python3 -V`: Python 3.11.2. `git`/`gh`/`node`/`npm`/`jq`/`curl` present. `pwsh`/`powershell`/`dotnet`/`mono` absent (no local Windows PS 5.1). `df -h /tmp` 20G avail.
- `python3 tools/turn_check.py --fast`: pass (10 tests at intake; 12 after T56 test additions).
- `gh run list --branch arena/05c30420-windows-11-x64-installation-ha --limit 5`: no runs observed. Rung 6 unavailable for this branch at intake.
- No network probes repeated; no binary ADMX MSI fetch retried.

## 2026-12-11 (T71 WS2 bootstrap, current branch)

- Branch corrected to `arena/4b9e12e8-windows-11-x64-installation-ha` @ `8d5e314` (prior state files referenced `arena/05c30420-...` and were reconciled under G-STATE-STALE).
- `python3 -V`: Python 3.11.2. `git`/`gh`/`node`/`npm`/`jq`/`curl` present. `pwsh`/`powershell`/`dotnet`/`mono` absent (no local Windows PS 5.1; R1 parse runs only in CI on windows-latest). `df -h /tmp` ~20G avail.
- WS2 workstream added: `Invoke-EnrollmentRemediation.ps1` + `src/HardeningHelpers.psm1`, plus `tests/parse-ws2-powershell51.ps1`, `tests/test_ws2_source_contract.py`, `tests/WS2.Remediation.Tests.ps1` (Pester, UNEXECUTED locally). WS2 parse step added to `.github/workflows/windows-powershell51-parse.yml`.
- Local verification (R0): `python3 tools/turn_check.py --fast` PASS (96 tests). WS2 .ps1 files carry UTF-8 BOM (verified); crude brace/paren/bracket balance heuristic OK; `git diff --check` clean.
- R2 (PSScriptAnalyzer) and R5b (regipy/hivex byte-level) not run this turn; R4 Pester written but UNEXECUTED locally (no pwsh). R6 pending first CI run on this branch.
- Open: no Windows host/VM/firmware/tenant for R7; MDM direct non-Policies path still blocked(evidence-exhausted).

## 2026-12-12 (T72 WS2 R4 red-gate fix, current branch arena/cc446218)

- Branch reconciliation: actual branch `arena/cc446218-windows-11-x64-installation-ha` @ `5d863cc` (branched from 4dca711 of arena/4b9e12e8-windows-11-x64-installation-ha). Prior state files (HANDOFF/STATE/INTENT/PLATFORM/TURNLOG/CLAIMS) were stale (arena/4b9e12e8 @ 8d5e314) and were reconciled under G-STATE-STALE.
- `python3 -V`: Python 3.11.2. `git`/`gh`/`node`/`npm`/`jq`/`curl` present. `pwsh`/`powershell`/`dotnet`/`mono` ABSENT (no local Windows PS 5.1; R1/R4 run only in windows-latest CI). `/tmp` filesystem ~20G avail.
- Red gate: run 48909787423 (head 4dca711) failed the Pester R4 step with only a Describe-level annotation `[-] Describe WS2 HardeningHelpers pure helpers failed` (raw log downloads EOF in this sandbox: `gh run view --log-failed` and `gh api .../actions/jobs/<id>/logs` both EOF; do not retry unchanged).
- Diagnosis: 6 CI iterations. Minimal probe (no script-scope state) GREEN (48918176515); BeforeAll-local resolution GREEN (48918304263, 48918421881). Root cause: script-scope state in tests/WS2.Remediation.Tests.ps1 (module path / $PSScriptRoot) is not reliably visible to Pester's BeforeAll/It blocks.
- CI after fix: run 48918421881 GREEN on this branch (portable-tests [96 tests] + parse job: WS1 parse, WS2 parse, WS2 Pester R4, preview fixture). Annotations API reports parse -> success; portable-tests -> success.
- pwsh install locally blocked (GitHub release assets redirect to release-assets.githubusercontent.com, outside the allowed hosts; PyPI has no PowerShell runtime; npm/Debian apt not reachable). Local R4 stays UNEXECUTED; CI is the R4/R6 rung here.
- Workflow YAML validated with node yaml (via /tmp/arena-yaml, not repo); no repo files changed by YAML tooling.
