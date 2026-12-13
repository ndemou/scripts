<#
.SYNOPSIS
Checks or refreshes the standalone scripts without executing their code.
.DESCRIPTION
Run -Check (the default) before publishing. Run -Update after editing
common-functions.ps1 or the corresponding GetComputerHealth sources.
This replaces both standalone copies in scripts. See ../DESIGN.md.
.PARAMETER GetComputerHealthRoot
Path to the GetComputerHealth checkout. Defaults to a sibling of scripts.
.PARAMETER UpdaterOnly
Check the authoritative GetComputerHealth scripts during their release.
#>
[CmdletBinding(DefaultParameterSetName = 'Check')]
param(
  [Parameter(ParameterSetName = 'Check')][switch]$Check,
  [Parameter(ParameterSetName = 'Check')][switch]$UpdaterOnly,
  [Parameter(ParameterSetName = 'Update', Mandatory)][switch]$Update,
  [string]$GetComputerHealthRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $GetComputerHealthRoot) {
  $GetComputerHealthRoot = Join-Path (Split-Path -Parent $root) 'GetComputerHealth'
}
$source = Join-Path $PSScriptRoot 'common-functions.ps1'
$sourceLabel = 'scripts/release/common-functions.ps1'
$begin = "#region Generated from $sourceLabel - do not edit"
$end = '#endregion Generated functions'
$functionMarker = "# DO NOT EDIT HERE - generated from $sourceLabel"

function Get-TopLevelFunctions([string]$Text, [string]$Path) {
  $errors = $null
  $ast = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$null, [ref]$errors)
  if ($errors) { throw "Cannot parse ${Path}: $($errors[0])" }
  $functions = @{}
  foreach ($statement in $ast.EndBlock.Statements) {
    if ($statement -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
      if ($functions.ContainsKey($statement.Name)) { throw "Duplicate $($statement.Name) in $Path" }
      $functions[$statement.Name] = $statement.Extent.Text
    }
  }
  return $functions
}

$common = Get-TopLevelFunctions ([IO.File]::ReadAllText($source)) $source
$pathCheck = @('Get-AdminReadDescriptor', 'Test-AdminReadAcl', 'Format-FileAccessMask', 'Test-ProtectedFilePath')
$assertions = $pathCheck + 'Assert-ProtectedFilePath'
$directories = $assertions + 'New-ProtectedDirectory'
$health = $assertions + 'Test-PrivilegedProcess' + 'Assert-HealthScriptPath'
$menu = $pathCheck + 'Show-UnprotectedParentHelp' + 'Show-UnprotectedPathHelp' + 'Test-CanPromptForPath'
$downloads = $directories + 'Save-VerifiedScriptDownload'
$scheduledTasks = @('Quote-Win32Arg', 'Join-Win32CommandLine') + $directories + 'New-ScheduledTaskForPSScript'
$aclPlan = @('Initialize-GchAclNative','Get-GchAclState','Save-GchAclBackup','Invoke-PathSecurityPlan')
$aclTools = @('Test-PrivilegedProcess') + $aclPlan
$repair = $directories + $aclTools + 'Repair-GchITDirectory'
$mirroredScripts = [ordered]@{
  'Update-GetHealthCode.ps1' = $scheduledTasks + $aclTools + 'Assert-HealthScriptPath' + 'Repair-GchITDirectory'
  'TestAndFix-PathSecurity.ps1' = $directories + $aclTools + 'Test-CanPromptForPath'
}
$targets = [ordered]@{}
$mirrors = @{}
foreach ($name in $mirroredScripts.Keys) {
  $upstream = Join-Path $GetComputerHealthRoot $name
  if (-not (Test-Path -LiteralPath $upstream -PathType Leaf)) {
    throw "Missing $upstream. Use -GetComputerHealthRoot to select a GetComputerHealth checkout."
  }
  $path = (Resolve-Path -LiteralPath $upstream).ProviderPath
  $mirror = Join-Path $root $name
  if ($path -eq $mirror) { throw 'GetComputerHealthRoot must point to a separate checkout.' }
  $targets[$path] = $mirroredScripts[$name]
  if (-not $UpdaterOnly) { $mirrors[$path] = $mirror }
}
$targets[(Join-Path $GetComputerHealthRoot 'disk-format-migrations\migrate-to-version-9.ps1')] = $repair
$targets[(Join-Path $GetComputerHealthRoot 'install.ps1')] = $repair
$targets[(Join-Path $GetComputerHealthRoot 'Get-ComputerHealth.ps1')] = $health
$targets[(Join-Path $GetComputerHealthRoot 'Invoke-GetComputerHealth.ps1')] = $health + 'New-ProtectedDirectory' + $aclPlan + 'Repair-GchITDirectory' + 'Get-PathProtectionSource'
if (-not $UpdaterOnly) {
  $targets[(Join-Path $root 'helpers-processes.ps1')] = $scheduledTasks + 'Get-PathProtectionSource'
  $targets[(Join-Path $root 'helpers-files.ps1')] = $downloads
  $targets[(Join-Path $root 'WindowsUpdatesHelper.ps1')] = $menu
  $targets[(Join-Path $root 'Start-Copy4Toula.ps1')] = $menu
  $targets[(Join-Path $root 'Install-PrepLapCode.ps1')] = $directories
  $targets[(Join-Path $root 'prepare-laptop-public-code.ps1')] = $downloads
  $targets[(Join-Path $root 'update-all-github-ndemou-scripts.ps1')] = $downloads
}

# Prepare and validate every replacement before writing any file.
$changes = [ordered]@{}
foreach ($path in $targets.Keys) {
  $text = [IO.File]::ReadAllText($path)
  $start = [regex]::Matches($text, '(?m)^' + [regex]::Escape($begin) + '\r?\n')
  $stop = [regex]::Matches($text, '(?m)^' + [regex]::Escape($end) + '\r?$')
  if ($start.Count -ne 1 -or $stop.Count -ne 1 -or $stop[0].Index -le $start[0].Index) {
    throw "Expected one generated region in $path"
  }

  $newline = $start[0].Value.Substring($begin.Length)
  $definitions = foreach ($name in $targets[$path]) {
    if (-not $common.ContainsKey($name)) { throw "Missing $name in $source" }
    $functionMarker + $newline + ($common[$name] -replace '\r?\n', $newline)
  }
  $block = $definitions -join ($newline + $newline)
  $prefix = $text.Substring(0, $start[0].Index + $start[0].Length)
  $expected = $prefix + $block + $newline + $text.Substring($stop[0].Index)
  $parsed = Get-TopLevelFunctions $expected $path
  foreach ($name in $targets[$path]) {
    if (-not $parsed.ContainsKey($name)) { throw "Expected top-level $name in $path" }
  }
  if (-not $expected.Equals($text)) { $changes[$path] = $expected }
  # Mirror the complete, refreshed script, including changes outside the region.
  if ($mirrors.ContainsKey($path)) {
    $mirror = $mirrors[$path]
    if (-not [IO.File]::Exists($mirror) -or
        -not [IO.File]::ReadAllText($mirror).Replace("`r`n", "`n").Equals($expected.Replace("`r`n", "`n"))) {
      $changes[$mirror] = $expected
    }
  }
}

if ($changes.Count -and -not $Update) {
  throw "Out of sync:`n$($changes.Keys -join "`n")`nRun $PSCommandPath -Update -GetComputerHealthRoot `"$GetComputerHealthRoot`" and review both diffs."
}
foreach ($path in $changes.Keys) {
  [IO.File]::WriteAllText($path, $changes[$path])
  Write-Host "Updated $path"
}
