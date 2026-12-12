# scripts

A collection of scripts I use often.

See https://ndemou.github.io/scripts/

## Publishing a new release

Keep a trusted checkout of [GetComputerHealth](https://github.com/ndemou/GetComputerHealth)
beside this repository. It owns `Update-GetHealthCode.ps1`. Edit shared functions
in [release/common-functions.ps1](release/common-functions.ps1). See
[DESIGN.md](DESIGN.md) for the sync direction and release checks.

After changing either source, refresh the downloads and review both diffs.
This replaces the entire updater in this repository.

```powershell
.\release\Sync-EmbeddedFunctions.ps1 -Update
```

To validate and rebuild the static script index, run

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\release\Publish-NewRelease.ps1
```

Both commands accept `-GetComputerHealthRoot <path>`. The release script

- checks embedded functions and the entire updater mirror for drift
- runs all PowerShell test scripts under `.\tests\`
- runs Python unit tests under `.\tests\`
- stops immediately if any test fails
- runs `python .\release\build_index.py` only after all tests pass

This updates `index.html`, which is what powers https://ndemou.github.io/scripts/



