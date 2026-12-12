<# Offline checks for protected downloads, startup rejection and cleanup boundaries. #>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'release\common-functions.ps1')
. (Join-Path $root 'Clear-DiskJunk.ps1')

function Assert-Rejection([scriptblock]$Action, [string]$Expected) {
    try { & $Action }
    catch {
        if ($_.Exception.Message.Contains($Expected)) { return }
        throw
    }
    throw "Expected rejection for $Expected"
}

$fixture = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid())))
try {
    # The validation code must travel with the worker, even in a fresh runspace.
    $source = Get-PathProtectionSource -Health
    $worker = [powershell]::Create()
    try {
        $null = $worker.AddScript($source + [Environment]::NewLine + @'
$healthVerifiedPaths = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
Assert-HealthScriptPath 'relative.ps1'
'@)
        Assert-Rejection { $worker.Invoke() } 'Invalid or unsupported file path'
    } finally { $worker.Dispose() }

    # Force rejection before transcript creation, clipboard access or installation of q.
    $copy = Join-Path $fixture.FullName 'unsafe%.ps1'
    Copy-Item -LiteralPath (Join-Path $root 'Start-Copy4Toula.ps1') -Destination $copy
    Assert-Rejection { . $copy 6>$null } 'Refusing to load Start-Copy4Toula'

    # Use mock downloads only. No outbound traffic and no execution.
    function Assert-ProtectedFilePath {
        param([string]$Path, [switch]$Directory)
        if ($Path -ne $fixture.FullName -and (Split-Path -Parent $Path) -ne $fixture.FullName) {
            throw "Unexpected path: $Path"
        }
    }
    function Invoke-WebRequest {
        param($Uri, $OutFile, [switch]$UseBasicParsing, $MaximumRedirection)
        $data = if ($Uri -like 'https://raw.githubusercontent.com/*') { 'published' } else { $content }
        [IO.File]::WriteAllText($OutFile, $data)
    }
    $target = Join-Path $fixture.FullName 'fixture.ps1'
    $content = 'different'
    Assert-Rejection { Save-VerifiedScriptDownload $target } 'differs from the repository'
    if (Test-Path -LiteralPath $target) { throw 'Unverified file was installed.' }
    $content = 'published'
    Save-VerifiedScriptDownload $target
    if ([IO.File]::ReadAllText($target) -ne $content) { throw 'Missing verified file.' }
    Assert-Rejection { Save-VerifiedScriptDownload $target } 'Expected a new staging file'
    if (Get-ChildItem -LiteralPath $fixture.FullName -Filter '*.download*') { throw 'Staging files leaked.' }

    $scan = Join-Path $fixture.FullName 'scan'
    $cache = Join-Path $scan 'Chrome\Default\Cache'
    $outside = Join-Path $fixture.FullName 'outside'
    $null = [IO.Directory]::CreateDirectory($cache)
    $null = [IO.Directory]::CreateDirectory($outside)
    $link = Join-Path $cache 'linked'
    $null = New-Item -ItemType Junction -Path $link -Target $outside
    try {
        Assert-Rejection { Clear-DiskJunk -Path $link -WhatIf } 'reparse point'
        $result = Clear-DiskJunk -Path $scan -WhatIf
        if ($result.SkippedCount -ne 1 -or $result.WouldDeleteCount) {
            throw 'Cleanup did not skip a candidate containing a junction.'
        }
    } finally { [IO.Directory]::Delete($link) }
    if ((Clear-DiskJunk -Path $scan -WhatIf).WouldDeleteCount -ne 1) {
        throw 'A regular browser cache was not recognized.'
    }
} finally {
    $fixture.Delete($true)
}
Write-Output 'Protected script workflow tests passed.'
