# scripts

A collection of scripts I use often.

See https://ndemou.github.io/scripts/

## Check or repair script permissions

Download [TestAndFix-PathSecurity.ps1](TestAndFix-PathSecurity.ps1) to a trusted
location. It works without a GetComputerHealth installation. Preview a
dedicated administration tree before applying changes in elevated Windows
PowerShell.

```powershell
.\TestAndFix-PathSecurity.ps1 -Path C:\IT -Recurse -WhatIf
.\TestAndFix-PathSecurity.ps1 -Path C:\IT -Recurse
```

The second command asks for approval. Adding `-AutoFix` skips the prompt.
Recursive repair replaces permissions throughout the selected tree, including
unrelated files. Service accounts can lose access. A copy in `C:\IT\bin`
can also check its own path without parameters. That mode can automatically
upgrade existing administrator-only ACLs to allow filtered administrators to
browse. Use `-WhatIf` for preview only.

[update-all-github-ndemou-scripts.ps1](update-all-github-ndemou-scripts.ps1)
refreshes existing files in `C:\IT\bin` after the initial download.

## Publishing a new release

Keep a trusted checkout of [GetComputerHealth](https://github.com/ndemou/GetComputerHealth)
beside this repository. It owns `Update-GetHealthCode.ps1` and
`TestAndFix-PathSecurity.ps1`. A `DO NOT EDIT HERE` comment above a function
marks a generated copy. Edit the original in
[release/common-functions.ps1](release/common-functions.ps1). See
[Generated function markers](DESIGN.md#generated-function-markers) for an example.

After changing a source, refresh the downloads and review both diffs.
This replaces both mirrored scripts in full.

```powershell
.\release\Sync-EmbeddedFunctions.ps1 -Update
```

To validate and rebuild the static script index, run

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\release\Publish-NewRelease.ps1
```

Both commands accept `-GetComputerHealthRoot <path>`. The release script

- checks embedded functions and both complete script mirrors for drift
- runs all PowerShell test scripts under `.\tests\`
- runs Python unit tests under `.\tests\`
- stops immediately if any test fails
- runs `python .\release\build_index.py` only after all tests pass

This updates `index.html`, which is what powers https://ndemou.github.io/scripts/



