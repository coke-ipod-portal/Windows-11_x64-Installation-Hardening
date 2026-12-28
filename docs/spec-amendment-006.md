# Spec amendment 006: approved spelling of the undocumented ntdll export name

Status: operator-approved (this session). Amends the historical-only rule in spec section 34.25 for one token only. Other amendments stand.

## 1. Decision

- The operator approved the singular token `NtEnumerateSystemEnvironmentValueEx` for the product script, as a documentation alias.
- The real undocumented ntdll export is `NtEnumerateSystemEnvironmentValuesEx` (plural). The product refers to it by that name, labelled undocumented.
- The product script never calls either spelling. The NVRAM read path stays on `GetFirmwareEnvironmentVariableExW` (read-only P/Invoke, A-001 / SAFE-03). No `DllImport` or `Add-Type` declaration names either export.

## 2. Scope of the exception

- Permitted: the singular token in comment lines of the product script, to record the naming note.
- Not permitted: the singular token in code, parameters, switches, P/Invoke declarations, emitted payloads, or as a call target.
- The historical-only guard (`tests/test_merged901_contract.py::historical_only_absent`) no longer forbids the singular token. Every other historical-only token stays forbidden.

## 3. Verification

- Source-contract test: `tests/test_amendment006_ntdll_naming.py` checks the token appears only on comment lines and never in code.
- The optimizer task `prompt-ntdll-undocumented-label` checks for the plural name, the word "undocumented", and the singular naming note in the product script and both matrices.
- UNEXECUTED on Windows: no runtime test of any ntdll export is performed or claimed.
