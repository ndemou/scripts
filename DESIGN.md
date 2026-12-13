# Standalone scripts and shared functions

Every published PowerShell file must work when downloaded on its own. The
repository stores generated copies of shared code so users can run a script
offline without a helper module or a second checkout.

## Where to edit

| Change | Source |
| --- | --- |
| Shared function body, parameters or help | [release/common-functions.ps1](release/common-functions.ps1) |
| Updater logic outside the generated region | [GetComputerHealth/Update-GetHealthCode.ps1](https://github.com/ndemou/GetComputerHealth/blob/main/Update-GetHealthCode.ps1) |
| Path tool parameters, help and logic outside the generated region | [GetComputerHealth/TestAndFix-PathSecurity.ps1](https://github.com/ndemou/GetComputerHealth/blob/main/TestAndFix-PathSecurity.ps1) |
| Script-specific logic in other downloads | The root script, outside the generated region |
| Which functions a script embeds | [release/Sync-EmbeddedFunctions.ps1](release/Sync-EmbeddedFunctions.ps1) |

The root copies of `Update-GetHealthCode.ps1` and `TestAndFix-PathSecurity.ps1`
are complete mirrors. Make script-specific changes in GetComputerHealth.
Running `-Update` overwrites local edits to either mirror. Changes flow from
GetComputerHealth to this repository in one direction.

## Refreshing downloads

Use trusted local checkouts of `scripts` and `GetComputerHealth` side by side.
From the `scripts` root run

```powershell
.\release\Sync-EmbeddedFunctions.ps1 -Update
.\release\Sync-EmbeddedFunctions.ps1 -Check
```

Both commands accept `-GetComputerHealthRoot <path>`. Review the changes in
both repositories together. Commit the shared source alongside the refreshed
downloads in `scripts` and any changed originals in GetComputerHealth.

The sync tool reads top-level function definitions with the PowerShell parser.
It never invokes the scripts. It prepares the generated regions in the
standalone scripts and the GetComputerHealth launcher, checker, updater,
installer, `TestAndFix-PathSecurity.ps1` and version 9 migration. It uses
the refreshed scripts to prepare both complete mirrors in the same pass.
A missing or duplicate region in a source stops the update before any writes.
A missing mirror is recreated by `-Update`.

Register a new whole-file mirror and its required functions in
`$mirroredScripts` in the sync tool. The filename must match in both roots.

`Test-ProtectedFilePath` accepts the specific conditional Interactive read
policy defined by `Get-AdminReadDescriptor`. Keep the callback Deny first.
An Interactive allow without the complete policy must fail verification.
Keep the worker definitions in `Get-PathProtectionSource` in sync with
the embedded dependencies. Upgrade the validators before using the
maintenance tool on paths shared with older downloads.

## Generated function markers

The outer region tells the sync tool which block to replace and lets
editors fold the block. The comment immediately above each generated
function points to its source, even when you jump straight to a definition.

```powershell
#region Generated from scripts/release/common-functions.ps1 - do not edit
# DO NOT EDIT HERE - generated from scripts/release/common-functions.ps1
function Get-AdminReadDescriptor {
    # ...
}

# DO NOT EDIT HERE - generated from scripts/release/common-functions.ps1
function Test-AdminReadAcl {
    # ...
}
#endregion Generated functions
```

Edit shared functions in [release/common-functions.ps1](release/common-functions.ps1).
Keep comment-based help inside the function. The sync tool adds the warning
to each embedded copy. Running `-Check` detects missing, changed or duplicate
warnings, and `-Update` regenerates the entire region.

To add a consumer, register its functions and dependencies in the sync tool.
Place the opening and closing region lines together at the top level before
the first call, then run `-Update` to fill the empty region.

## Release checks

- `release/Publish-NewRelease.ps1` runs the read-only check before tests or
  index generation. It fails on drift in any region or either complete mirror.
- GetComputerHealth's `scripts/release/New-GetComputerHealthRelease.ps1` runs
  `-Check -UpdaterOnly` on all GetComputerHealth targets before bumping the
  version, even with `-SkipTests`. This check skips both download mirrors so
  either repository can publish independently. Pass `-ScriptsRepoRoot <path>`
  for another checkout location.
- Both checks use the local checkout contents. Select the revisions you intend
  to release first. A failed check leaves generated files alone for review.

Keep build tools and shared source under `release/`, and test code under
`tests/`. Both directories are excluded from the [script index](INDEX_DESIGN.md).
