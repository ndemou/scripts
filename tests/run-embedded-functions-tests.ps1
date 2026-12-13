<# Exercise synchronization on isolated copies, without a second checkout. #>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('sync-tests-' + [guid]::NewGuid())
$scripts = Join-Path $fixture 'scripts'
$release = Join-Path $scripts 'release'
$health = Join-Path $fixture 'GetComputerHealth'
$sync = Join-Path $release 'Sync-EmbeddedFunctions.ps1'
$original = Join-Path $health 'Update-GetHealthCode.ps1'
$mirror = Join-Path $scripts 'Update-GetHealthCode.ps1'
$helper = Join-Path $scripts 'helpers-files.ps1'

function Assert-SyncFails([string]$Message, [switch]$Update, [switch]$UpdaterOnly) {
  try {
    if ($Update) { & $sync -Update } else { & $sync -Check -UpdaterOnly:$UpdaterOnly }
  }
  catch {
    if ($_.Exception.Message.Contains($Message)) { return }
    throw
  }
  throw "Expected sync failure containing '$Message'"
}

try {
  $null = New-Item -ItemType Directory -Path $release, $health -Force
  foreach ($name in 'Sync-EmbeddedFunctions.ps1', 'common-functions.ps1') {
    Copy-Item -LiteralPath (Join-Path $root "release\$name") -Destination $release
  }
  foreach ($name in 'helpers-files.ps1', 'helpers-processes.ps1', 'WindowsUpdatesHelper.ps1', 'Update-GetHealthCode.ps1',
      'Start-Copy4Toula.ps1', 'Install-PrepLapCode.ps1', 'prepare-laptop-public-code.ps1', 'update-all-github-ndemou-scripts.ps1') {
    Copy-Item -LiteralPath (Join-Path $root $name) -Destination $scripts
  }
  Copy-Item -LiteralPath $mirror -Destination $original
  $null = New-Item -ItemType Directory -Path (Join-Path $health 'disk-format-migrations')
  foreach ($name in 'Get-ComputerHealth.ps1', 'TestAndFix-PathSecurity.ps1', 'Invoke-GetComputerHealth.ps1', 'install.ps1', 'disk-format-migrations\migrate-to-version-9.ps1') {
    $target = Join-Path $health $name
    [IO.File]::WriteAllText($target, "#region Generated from scripts/release/common-functions.ps1 - do not edit`n#endregion Generated functions`n")
  }
  Assert-SyncFails 'Get-ComputerHealth.ps1' -UpdaterOnly
  & $sync -Update
  & $sync -Check

  # A local edit must never flow back into the authoritative file.
  $upstream = [IO.File]::ReadAllText($original) + "`r`n# upstream edit"
  [IO.File]::WriteAllText($original, $upstream)
  $local = [IO.File]::ReadAllText($mirror) + "`r`n# local edit"
  [IO.File]::WriteAllText($mirror, $local)
  & $sync -Check -UpdaterOnly
  Assert-SyncFails $mirror
  if ([IO.File]::ReadAllText($mirror) -cne $local) { throw 'Check modified the mirror' }

  $source = Join-Path $release 'common-functions.ps1'
  $text = [IO.File]::ReadAllText($source)
  $tag = '# changed shared function'
  $text = $text.Replace('function Test-ProtectedFilePath {', "function Test-ProtectedFilePath { $tag")
  [IO.File]::WriteAllText($source, $text + "`nthrow 'Source must never execute'")
  Assert-SyncFails $original -UpdaterOnly
  & $sync -Update
  & $sync -Check
  if ([IO.File]::ReadAllText($original) -cne $upstream.Replace('function Test-ProtectedFilePath {', "function Test-ProtectedFilePath { $tag")) {
    throw 'Unexpected changes to authoritative updater'
  }
  foreach ($file in Get-ChildItem -LiteralPath $scripts -Filter *.ps1) {
    if (-not [IO.File]::ReadAllText($file.FullName).Contains($tag)) { throw "Missed $file" }
  }
  $timestamp = [IO.File]::GetLastWriteTimeUtc($mirror)
  & $sync -Update
  if ($timestamp -ne [IO.File]::GetLastWriteTimeUtc($mirror)) { throw 'Rewrote an unchanged mirror' }

  $broken = [IO.File]::ReadAllText($helper).Replace('#endregion Generated functions', '#endregion Generated functions (edited)')
  [IO.File]::WriteAllText($helper, $broken)
  [IO.File]::WriteAllText($mirror, $local)
  Assert-SyncFails 'Expected one generated region' -Update
  if ([IO.File]::ReadAllText($mirror) -cne $local) { throw 'Changed the mirror before validating all regions' }
}
finally {
  if (Test-Path -LiteralPath $fixture) { Remove-Item -LiteralPath $fixture -Recurse -Force }
}
