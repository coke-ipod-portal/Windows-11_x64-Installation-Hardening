# WIM-Servicer 2.0.0 — Prerelease 1 (physical Windows 11 test kit)

This folder holds only the files the servicer reads at runtime. Keep the folder layout as it is: the script finds its data files relative to its own location.

| File | Used for |
|---|---|
| `WIM-Servicer-2.0.0.ps1` | The servicer (single script, Windows PowerShell 5.1 x64). |
| `WIM-Servicer-Catalogue.json` | Default policy catalogue (`-CataloguePath` default). |
| `catalog/classes.json` | Component-class registry (`-ClassRegistryPath` default). |
| `catalog/probes.json` | Read-only class-sweep probe catalogue. |
| `catalog/firmware.json` | Firmware name and namespace policy. |
| `state/CLAIMS.csv` | Claim anchors that offline-policy catalogue rows must cite. |
| `state/COVERAGE.json` | Coverage record read when evidence is produced. |

Tests, optimizer, documentation and CI are not included.

## What changed since Prerelease 0

- `Invoke-NativeCommand` clears `$global:LASTEXITCODE` before each native call (round 9, R-1), so a process that fails to start cannot inherit a stale exit code. **Its runtime effect on Windows PowerShell 5.1 is UNEXECUTED**; the Windows CI parse and analyzer jobs only confirm the file parses and passes analysis.

- The PowerShell-host and Administrator refusal messages named an old function. They now name `WIM-Servicer-2.0.0.ps1`. No behaviour change.
- The repository CI job `prerelease-kit` runs the README steps from a copy of this folder under Windows PowerShell 5.1, against a synthetic image that is not Windows. It is CI evidence for the kit's file layout and refusal paths. It is **not** evidence from hardware.

## Status: UNEXECUTED on hardware

Nothing in this folder has been run on Windows. The repository's Windows PowerShell 5.1 parse and Pester checks run only in CI, and CI does not mount images, load hives, write registry values, change firmware, or boot a machine. Treat every result from this kit as a new observation, and record it as one.

## Before you start

- Use a disposable Windows 11 x64 install image (`.wim`), never the only copy. Copy it to a local NTFS volume first.
- Open **64-bit Windows PowerShell 5.1** as Administrator. PowerShell 7 is refused.
- Run `Unblock-File` on the folder if Windows marks the files as downloaded.
- Check the script hash against the repository copy before you trust it: `Get-FileHash .\WIM-Servicer-2.0.0.ps1 -Algorithm SHA256`.
- Use an empty local mount directory and a new working-copy path. The script never overwrites an existing file.

## Test sequence (run in this order, and stop at the first surprise)

1. **Preview, no writes.** This needs a positive index.
   ```powershell
   .\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\test.wim -WhatIf
   ```
2. **Discard rehearsal.** The image is mounted and modified, then the changes are thrown away.
   ```powershell
   .\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\test.wim -Discard
   ```
3. **Commit, default options only.** A commit requires `-Backup`. The script creates the working copy first, then writes `<working copy>.bak` (a copy of the working copy, hash-checked before any mount). If that `.bak` already exists it refuses before creating the working copy, the script log, the journal or any manifest. DISM may still write its own diagnostic logs during the index query. Run this only after steps 1 and 2 are clean.
   ```powershell
   .\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\test2.wim -Backup
   ```

Expect a confirmation prompt on each real run (`ConfirmImpact = High`). Read the plan it prints before you answer.

## Not in scope for this prerelease

- **Do not** use `-KitchenSink` on the first run. It turns on every opt-in at once.
- **Do not** use `-DeleteDeviceLinkFirmware`, `-AuthorizeFirmwareDelete` or `-FirmwareDeleteScope`. They delete UEFI variables, which cannot be restored from the image. This path is UNEXECUTED and needs its own test plan.
- **Do not** use `-NvramMode` on a machine you are not prepared to change. `Inventory` only reads, but it has not been run on hardware.
- The OfflineRemediation phases (`-Phase`), the first-boot payload, the optional `-Remove*` groups and the post-setup kit are not part of Prerelease 1.

## What to record after each run

For each step, write down: the exact command, the script SHA-256, the Windows build (`winver`), the image SHA-256, the exit code, the log folder the script reports, and anything that differed from the plan. A result that is not written down did not happen.

## Known gaps (not verified by this kit)

- DISM mount, hive load and unload, registry writes, read-back and commit: UNEXECUTED.
- Whether the policy values have the effect they describe on a booted system: UNEXECUTED. The script states this as a runtime gate.
- First boot, reboots and any firmware observation: UNEXECUTED.
