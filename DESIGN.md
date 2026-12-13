# Standalone scripts and shared functions

Every published PowerShell file must work when downloaded on its own. The
repository stores generated copies of shared code so users can run a script
offline without a helper module or a second checkout.

## Where to edit

| Change | Source |
| --- | --- |
| Shared function body, parameters or help | [release/common-functions.ps1](release/common-functions.ps1) |
| Updater logic outside the generated region | [GetComputerHealth/Update-GetHealthCode.ps1](https://github.com/ndemou/GetComputerHealth/blob/main/Update-GetHealthCode.ps1) |
| Script-specific logic in other downloads | The root script, outside the generated region |
| Which functions a script embeds | [release/Sync-EmbeddedFunctions.ps1](release/Sync-EmbeddedFunctions.ps1) |

The entire root copy of `Update-GetHealthCode.ps1` in this repository is a
mirror. Move any local updater edits to GetComputerHealth **before** running
`-Update`. No updater-specific edits flow back from the mirror.

## Refreshing downloads

Use trusted local checkouts of `scripts` and `GetComputerHealth` side by side.
From the `scripts` root run

```powershell
.\release\Sync-EmbeddedFunctions.ps1 -Update
.\release\Sync-EmbeddedFunctions.ps1 -Check
```

Both commands accept `-GetComputerHealthRoot <path>`. Review the changes in
both repositories together. Commit the shared source alongside the refreshed
downloads in `scripts` and the authoritative updater in GetComputerHealth.

The sync tool reads top-level function definitions with the PowerShell parser.
It never invokes the scripts. It prepares the generated regions in the
standalone scripts and the GetComputerHealth launcher, checker, updater,
installer, `TestAndFix-PathSecurity.ps1` and version 9 migration. It then mirrors the updater and validates all
targets before writing. A missing or duplicate region stops the update.

`Test-ProtectedFilePath` accepts the specific conditional Interactive read
policy defined by `Get-AdminReadDescriptor`. Keep the callback Deny first.
An Interactive allow without the complete policy must fail verification.
Keep the worker definitions in `Get-PathProtectionSource` in sync with
the embedded dependencies. Upgrade the validators before using the
maintenance tool on paths shared with older downloads.

To add a consumer, register its required functions and dependencies in the
sync tool and put these markers at the top level, before the first call.
Keep comment-based help inside each shared function so it travels with it.

```powershell
#region Generated from scripts/release/common-functions.ps1 - do not edit
#endregion Generated functions
```

## Release checks

- `release/Publish-NewRelease.ps1` runs the read-only check before tests or
  index generation. It fails on drift in any region or the whole updater mirror.
- GetComputerHealth's `scripts/release/New-GetComputerHealthRelease.ps1` runs
  `-Check -UpdaterOnly` on all GetComputerHealth targets before bumping the version, even with
  `-SkipTests`. The upstream release can proceed independently of publication
  of the mirror. Pass `-ScriptsRepoRoot <path>` for another checkout location.
- Both checks use the local checkout contents. Select the revisions you intend
  to release first. A failed check leaves generated files alone for review.

Keep build tools and shared source under `release/`, and test code under
`tests/`. Both directories are excluded from the [script index](INDEX_DESIGN.md).
