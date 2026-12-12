<#
.SYNOPSIS
Checks or refreshes the standalone scripts without executing their code.
.DESCRIPTION
Run -Check (the default) before publishing. Run -Update after editing
common-functions.ps1 or the GetComputerHealth updater. This replaces the
entire scripts copy of Update-GetHealthCode.ps1. See ../DESIGN.md.
.PARAMETER GetComputerHealthRoot
Path to the GetComputerHealth checkout. Defaults to a sibling of scripts.
.PARAMETER UpdaterOnly
Check just the authoritative updater during a GetComputerHealth release.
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
$updater = 'Update-GetHealthCode.ps1'
$begin = '#region Generated from scripts/release/common-functions.ps1 - do not edit'
$end = '#endregion Generated functions'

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
$pathCheck = @('Test-ProtectedFilePath')
$directories = $pathCheck + 'New-ProtectedDirectory'
$scheduledTasks = @('Quote-Win32Arg', 'Join-Win32CommandLine') + $directories + 'New-ScheduledTaskForPSScript'
$targets = [ordered]@{}
$upstreamPath = Join-Path $GetComputerHealthRoot $updater
if (-not (Test-Path -LiteralPath $upstreamPath -PathType Leaf)) {
  throw "Missing $upstreamPath. Use -GetComputerHealthRoot to select a GetComputerHealth checkout."
}
$authoritative = (Resolve-Path -LiteralPath $upstreamPath).ProviderPath
$mirror = Join-Path $root $updater
if ($authoritative -eq $mirror) { throw 'GetComputerHealthRoot must point to a separate checkout.' }
$targets[$authoritative] = $scheduledTasks
if (-not $UpdaterOnly) {
  $targets[(Join-Path $root 'helpers-processes.ps1')] = $scheduledTasks
  $targets[(Join-Path $root 'helpers-files.ps1')] = $directories
  $targets[(Join-Path $root 'WindowsUpdatesHelper.ps1')] = $pathCheck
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
    $common[$name] -replace '\r?\n', $newline
  }
  $block = $definitions -join ($newline + $newline)
  $prefix = $text.Substring(0, $start[0].Index + $start[0].Length)
  $expected = $prefix + $block + $newline + $text.Substring($stop[0].Index)
  $parsed = Get-TopLevelFunctions $expected $path
  foreach ($name in $targets[$path]) {
    if (-not $parsed.ContainsKey($name)) { throw "Expected top-level $name in $path" }
  }
  if (-not $expected.Equals($text)) { $changes[$path] = $expected }
  if ($path -eq $authoritative) { $updaterText = $expected }
}

# Include pending upstream changes in the mirror on this same pass.
if (-not $UpdaterOnly) {
  if (-not [IO.File]::Exists($mirror) -or
      -not [IO.File]::ReadAllText($mirror).Replace("`r`n", "`n").Equals($updaterText.Replace("`r`n", "`n"))) {
    $changes[$mirror] = $updaterText
  }
}

if ($changes.Count -and -not $Update) {
  throw "Out of sync:`n$($changes.Keys -join "`n")`nRun $PSCommandPath -Update -GetComputerHealthRoot `"$GetComputerHealthRoot`" and review both diffs."
}
foreach ($path in $changes.Keys) {
  [IO.File]::WriteAllText($path, $changes[$path])
  Write-Host "Updated $path"
}
