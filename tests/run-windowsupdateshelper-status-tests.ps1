<#
.SYNOPSIS
Exercises the complete status entry point with a fake WUA session and no system changes.
#>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$statusTestState = @{}
$scriptPath = Join-Path $PSScriptRoot '..\WindowsUpdatesHelper.ps1'

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}
function Assert-Throws {
    param([scriptblock]$Action)
    $caught = $false
    try { & $Action | Out-Null } catch { $caught = $true }
    Assert-True $caught 'Expected the invocation to fail.'
}

# Intercept every COM creation. Only a search session is available, so attempts
# to create an installer/downloader cannot reach Windows Update.
function New-Object {
    [CmdletBinding()]
    param([string]$ComObject, [string]$TypeName)
    $statusTestState.ComCalls++
    if ($ComObject -eq 'Microsoft.Update.AutoUpdate') {
        [pscustomobject]@{ Results = [pscustomobject]@{ LastSearchSuccessDate = [datetime]::UtcNow.AddHours(-1) } }
        return
    }
    Assert-True ($ComObject -eq 'Microsoft.Update.Session') 'Unexpected object creation.'
    $statusTestState.Session
}
function Fail-SideEffect {
    $statusTestState.SideEffects++
    throw 'Status attempted an operation outside the read-only search.'
}
function Get-CimInstance {
    [CmdletBinding()] param([string]$ClassName, [string]$Property)
    [pscustomobject]@{ LastBootUpTime = (Get-Date).AddHours(-2) }
}
function Get-ItemProperty {
    [CmdletBinding()] param([string]$LiteralPath)
    [pscustomobject]@{ CurrentBuildNumber = $statusTestState.Build; UBR = $statusTestState.Revision; InstallationType = $statusTestState.InstallationType; EditionID = 'ServerStandard' }
}
function Get-WindowsPackage {
    [CmdletBinding()] param([switch]$Online)
    [pscustomobject]@{ PackageName = 'Package_for_RollupFix~31bf3856ad364e35~amd64~~20348.5873.1.0'; PackageState = 'Installed' }
}
function Get-HotFix {
    [CmdletBinding()] param()
    if ($statusTestState.HotFixFailure) { throw 'Simulated CBS inventory failure' }
    foreach ($date in @('2024-02-13', '2024-01-09', $null)) {
        [pscustomobject]@{ InstalledOn = $date }
    }
}
function Invoke-WebRequest {
    [CmdletBinding()] param([string]$Uri, [switch]$UseBasicParsing, [int]$TimeoutSec)
    $statusTestState.ReleaseRequests += $Uri
    if ($statusTestState.ReleaseFailure) { throw 'Simulated release history failure' }
    [pscustomobject]@{ Content = $statusTestState.ReleaseHtml.Replace('BUILD', $statusTestState.Build) }
}
function Get-ScheduledTask { Fail-SideEffect }
function Unregister-ScheduledTask { Fail-SideEffect }
function Register-ScheduledTask { Fail-SideEffect }
function Start-Transcript { Fail-SideEffect }
function Set-Content { Fail-SideEffect }
function Remove-Item { Fail-SideEffect }
function Start-Service { Fail-SideEffect }
function Add-Type { Fail-SideEffect }
function shutdown.exe { Fail-SideEffect }
function Write-Host { param($Object, $ForegroundColor) $statusTestState.Messages += [string]$Object }

$statusTestState.Build = '20348'
$statusTestState.Revision = 9400
$statusTestState.InstallationType = 'Server'
$statusTestState.HotFixFailure = $false
$statusTestState.ReleaseFailure = $false
$statusTestState.ReleaseRequests = @()
$statusTestState.ReleaseHtml = @'
<table>
<tr><th>Servicing option</th><th>Update type</th><th>Availability date</th><th>Build</th><th>KB article</th></tr>
<tr><td>GA</td><td>2024-02 D</td><td>2024-02-27</td><td>BUILD.11000</td><td>KB1234569</td></tr>
<tr><td>GA</td><td>2024-02 B</td><td>2024-02-13</td><td>BUILD.10000</td><td><a href="kb">KB1234568</a></td></tr>
<tr><td>GA</td><td>2024-01 B</td><td>2024-01-09</td><td>BUILD.9500</td><td>KB1234567</td></tr>
</table>
<table>
<tr><th>Update type</th><th>Type</th><th>Availability date</th><th>Build</th><th>KB article</th></tr>
<tr><td>2024-02 B</td><td>Hotpatch</td><td>2024-02-13</td><td>BUILD.12000</td><td>KB1234570</td></tr>
</table>
'@
$statusTestState.ComCalls = 0
$statusTestState.SideEffects = 0
$statusTestState.Messages = @()
$statusTestState.Searches = @()
$statusTestState.SearchFailure = $false
$statusTestState.ResultCode = 2
$usage = @(& $scriptPath)
Assert-True ($usage.Count -eq 0 -and $statusTestState.ComCalls -eq 0 -and $statusTestState.SideEffects -eq 0) 'No arguments must print usage without touching Windows Update or the system.'
Assert-True (($statusTestState.Messages -join "`n") -match 'STATUS[\s\S]*INSTALL[\s\S]*HISTORY') 'Usage must explain all three modes.'
$statusTestState.Updates = @(
    [pscustomobject]@{ IsDownloaded = $true; KBArticleIDs = @('123', '456'); Title = 'Downloaded update'; Categories = @(); Identity = [pscustomobject]@{ UpdateID = 'downloaded' } },
    [pscustomobject]@{ IsDownloaded = $false; KBArticleIDs = @('789'); Title = 'Available update'; Categories = @(); Identity = [pscustomobject]@{ UpdateID = 'available' } },
    [pscustomobject]@{ IsDownloaded = $true; KBArticleIDs = @(); Title = 'Optional interactive driver'; Categories = @(); Identity = [pscustomobject]@{ UpdateID = 'optional' } }
)
$statusTestState.Collection = [pscustomobject]@{ Count = $statusTestState.Updates.Count }
$statusTestState.Collection | Add-Member ScriptMethod Item { param($Index) $statusTestState.Updates[$Index] }
$statusTestState.Searcher = [pscustomobject]@{ Online = $null; CanAutomaticallyUpgradeService = $true; ServerSelection = 0 }
$statusTestState.Searcher | Add-Member ScriptMethod Search {
    param($Criteria)
    $statusTestState.Searches += [pscustomobject]@{ Online = $this.Online; Criteria = $Criteria }
    if ($statusTestState.SearchFailure) { throw 'Simulated scan failure' }
    [pscustomobject]@{ ResultCode = $statusTestState.ResultCode; Updates = $statusTestState.Collection }
}
$statusTestState.Searcher | Add-Member ScriptMethod QueryHistory { param($Start, $Count) }
$statusTestState.Session = [pscustomobject]@{}
$statusTestState.Session | Add-Member ScriptMethod CreateUpdateSearcher { $statusTestState.Searcher }

$offline = @(& $scriptPath -Status offline)
Assert-True ($offline.Count -eq 2 -and ($offline.UpdateID -join ',') -eq 'downloaded,optional') 'Offline must return only downloaded updates, including optional/interactive updates.'
Assert-True (-not $statusTestState.Searches[0].Online) 'Offline must not scan online.'
Assert-True ($offline[0].Downloaded -is [bool] -and $offline[0].KB -eq '123, 456' -and $offline[1].KB -eq '') 'Return usable objects, including multiple or absent KB IDs.'
Assert-True ($statusTestState.ReleaseRequests.Count -eq 0) 'Offline must not request release history.'
$summary = $statusTestState.Messages -join "`n"
Assert-True ($summary -match 'Latest installed CBS update\s+2024-02-13' -and $summary -match 'Available with -Status Online') 'Offline reports the latest CBS update date and how to get the baseline.'
$statusTestState.Messages = @()
$online = @(& $scriptPath -Status ONLINE)
$summary = $statusTestState.Messages -join "`n"
Assert-True ($summary -match 'Behind: installed 20348\.9400, latest 20348\.10000 \(KB1234568\), gap since 2024-01-09') 'Use the latest B build and the first missing release, excluding previews and Hotpatch.'
Assert-True ($statusTestState.ReleaseRequests[0] -like '*/windows-server-release-info') 'Server status must use the Microsoft Server release history.'
Assert-True ($online.Count -eq 3 -and -not $online[1].Downloaded) 'Online must return downloaded and undownloaded updates.'
Assert-True $statusTestState.Searches[1].Online 'Online must scan online.'
Assert-True (-not $statusTestState.Searcher.CanAutomaticallyUpgradeService -and $statusTestState.Searcher.ServerSelection -eq 0) 'Disable agent self-upgrades and preserve the configured source.'
foreach ($search in $statusTestState.Searches) {
    $groups = @($search.Criteria -split ' or ')
    Assert-True ($groups.Count -eq 2) 'Search normal and optional installation deployments.'
    foreach ($group in $groups) {
        Assert-True ($group.Contains('IsInstalled=0') -and $group.Contains('IsHidden=0')) 'Exclude installed and hidden updates in both groups.'
    }
    Assert-True ($groups[0].Contains("DeploymentAction='Installation'") -and $groups[1].Contains("DeploymentAction='OptionalInstallation'")) 'Include both kinds of installation deployment.'
}

$statusTestState.Collection.Count = 0
$empty = @(& $scriptPath -Status Offline)
Assert-True ($empty.Count -eq 0 -and $statusTestState.Messages[-1] -match 'Visible pending updates\s+0') 'Empty results must produce no data objects and a clear message.'
$statusTestState.Collection.Count = $statusTestState.Updates.Count
foreach ($code in @(3, 4, 5)) {
    $statusTestState.ResultCode = $code
    Assert-Throws { & $scriptPath -Status Online }
}
$statusTestState.ResultCode = 2
$statusTestState.SearchFailure = $true
Assert-Throws { & $scriptPath -Status Offline }
$statusTestState.SearchFailure = $false
$null = & $scriptPath -Status
Assert-True $statusTestState.Searches[-1].Online 'Bare -Status defaults to the online status mode.'

$statusTestState.InstallationType = 'Client'
$statusTestState.Build = '26200'
$statusTestState.Revision = 10000
$statusTestState.HotFixFailure = $true
$statusTestState.Messages = @()
$null = & $scriptPath -Status Online
$summary = $statusTestState.Messages -join "`n"
Assert-True ($summary -match 'Latest installed CBS update Unavailable \(Simulated CBS inventory failure\)' -and $summary -match 'Met: installed 26200\.10000') 'A CBS read failure must not block the online baseline.'
Assert-True ($statusTestState.ReleaseRequests[-1] -like '*/windows11-release-information') 'Windows 11 status must use the Microsoft Windows 11 release history.'

$statusTestState.Build = '19045'
$statusTestState.HotFixFailure = $false
$statusTestState.ReleaseFailure = $true
$statusTestState.Messages = @()
$null = & $scriptPath -Status Online
$summary = $statusTestState.Messages -join "`n"
Assert-True ($summary -match 'Latest installed CBS update\s+2024-02-13' -and $summary -match 'Monthly security baseline\s+Unavailable \(Simulated release history failure\)') 'An online lookup failure must preserve local status and report an unavailable baseline.'
Assert-True ($statusTestState.ReleaseRequests[-1] -like '*/release-information') 'Windows 10 status must use the Microsoft Windows 10 release history.'

$before = $statusTestState.ComCalls
Assert-Throws { & $scriptPath -Status invalid }
foreach ($option in @('Install', 'Download', 'Reboot', 'RebootAnyway', 'Interactive', 'AbortReboot', 'ShowHistory', 'ListRecentLogs', 'XXX_RebootNow', 'XXX_ResumeAfterReboot', 'XXX_ContinueAfterReboot')) {
    $arguments = @{ Status = $true; StatusMode = 'Online' }
    $arguments[$option] = $true
    Assert-Throws { & $scriptPath @arguments }
}
foreach ($option in @('RebootAt', 'InstallOptional', 'XXX_RebootArmedAt', 'XXX_ScheduledRebootAt', 'XXX_RebootAtUntil')) {
    $arguments = @{ Status = $true; StatusMode = 'Offline' }
    $arguments[$option] = '2026-11-01T06:14:00Z'
    Assert-Throws { & $scriptPath @arguments }
}
Assert-True ($statusTestState.ComCalls -eq $before) 'Invalid/mixed modes must fail during binding, before any search.'
Assert-True ($statusTestState.SideEffects -eq 0) 'Status must not touch logging, task cleanup, installation setup, or shutdown, even on failure.'
Write-Output 'All WindowsUpdatesHelper status tests passed.'
