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

$parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$null, [ref]$parseErrors)
if ($parseErrors) { throw $parseErrors[0] }
$pathCheck = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Test-WuProtectedScriptPath' }, $false)
# The fake status script and its worker deliberately run from memory or a temporary folder.
$testSource = $ast.Extent.Text.Replace($pathCheck.Extent.Text, 'function Test-WuProtectedScriptPath { $true }')
$scanProcess = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-WuStatusScanProcess' }, $true)
. ([scriptblock]::Create(($scanProcess.Extent.Text -replace '^function Invoke-WuStatusScanProcess', 'function Invoke-TestWuStatusScanProcess')))
# Use fake WUA in-process for most tests and a short deadline for worker integration tests.
$statusScript = [scriptblock]::Create($testSource.Replace($scanProcess.Extent.Text, @'
function Invoke-WuStatusScanProcess($ScriptPath, $Mode, $TimeoutSeconds, [switch]$TraceStages) {
    $statusTestState.Timeouts += $TimeoutSeconds
    if ($statusTestState.SearchTimedOut) { throw [TimeoutException]::new('Simulated timeout') }
    if ($statusTestState.WorkerPath) {
        return Invoke-TestWuStatusScanProcess $statusTestState.WorkerPath $Mode 5 -TraceStages:$TraceStages
    }
    Get-WuStatusScan $Mode
}
'@))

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
function Write-Host {
    param($Object, $ForegroundColor)
    $statusTestState.Messages += [string]$Object
    $statusTestState.Output += [pscustomobject]@{ Text = [string]$Object; Color = $ForegroundColor }
}
function Assert-Line($Pattern, $Color) {
    $matching = $statusTestState.Output | Where-Object { $_.Text -match $Pattern -and $_.Color -eq $Color }
    Assert-True ([bool]$matching) "Expected a $Color line matching '$Pattern'."
}
function Test-Path {
    param([string]$Path, [string]$LiteralPath)
    if ($Path -like '*WindowsUpdate*RebootRequired') { return $statusTestState.RebootPending }
    return $false
}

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
$statusTestState.Output = @()
$statusTestState.RebootPending = $false
$statusTestState.SearchTimedOut = $false
$statusTestState.WorkerPath = $null
$statusTestState.HiddenUpdates = @()
$statusTestState.Searches = @()
$statusTestState.Timeouts = @()
$statusTestState.SearchFailure = $false
$statusTestState.ResultCode = 2
$usage = @(& $statusScript)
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
    if ($Criteria -eq "IsInstalled=0 and IsHidden=1 and Type='Software'") {
        return [pscustomobject]@{ ResultCode = 2; Updates = $statusTestState.HiddenUpdates }
    }
    [pscustomobject]@{ ResultCode = $statusTestState.ResultCode; Updates = $statusTestState.Collection }
}
$statusTestState.Searcher | Add-Member ScriptMethod QueryHistory { param($Start, $Count) }
$statusTestState.Session = [pscustomobject]@{}
$statusTestState.Session | Add-Member ScriptMethod CreateUpdateSearcher { $statusTestState.Searcher }

$offline = @(& $statusScript -Status offline)
Assert-True ($offline.Count -eq 2 -and ($offline.UpdateID -join ',') -eq 'downloaded,optional') 'Offline must return only downloaded updates, including optional/interactive updates.'
Assert-True (-not $statusTestState.Searches[0].Online) 'Offline must not scan online.'
Assert-True ($offline[0].Downloaded -is [bool] -and $offline[0].KB -eq '123, 456' -and $offline[1].KB -eq '') 'Return usable objects, including multiple or absent KB IDs.'
Assert-True ($statusTestState.ReleaseRequests.Count -eq 0) 'Offline must not request release history.'
Assert-Line 'Last installed Windows OS update: 2024-02-13' White
Assert-Line 'Restart: No update restart is pending' Green
Assert-Line 'Downloaded updates waiting to install: 2' Yellow
$statusTestState.Output = @()
$online = @(& $statusScript -Status ONLINE)
Assert-Line 'Monthly security update: This PC has been behind since 2024-01-09. Review KB1234568' Yellow
Assert-Line 'Next step: Review the pending security updates' Yellow
Assert-True (-not ($statusTestState.Output | Where-Object Text -Match 'Diagnostic details|Build comparison')) 'Default status should omit diagnostic details.'
Assert-True ($statusTestState.ReleaseRequests[0] -like '*/windows-server-release-info') 'Server status must use the Microsoft Server release history.'
Assert-True ($online.Count -eq 3 -and -not $online[1].Downloaded) 'Online must return downloaded and undownloaded updates.'
Assert-True $statusTestState.Searches[1].Online 'Online must scan online.'
Assert-True (($statusTestState.Timeouts -join ',') -eq '30,120') 'Offline and online scans must have finite timeouts.'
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
$statusTestState.Output = @()
$empty = @(& $statusScript -Status Offline)
Assert-True ($empty.Count -eq 0) 'Empty results must produce no data objects.'
Assert-Line 'Downloaded updates waiting to install: 0' White
Assert-Line 'Next step: Run -Status Online' Yellow
Assert-True (-not ($statusTestState.Output | Where-Object Text -Match 'No update action needed')) 'Empty cached results must not be reported as current.'
$statusTestState.Collection.Count = $statusTestState.Updates.Count
foreach ($code in @(3, 4, 5)) {
    $statusTestState.ResultCode = $code
    Assert-Throws { & $statusScript -Status Online }
}
$statusTestState.ResultCode = 2
$statusTestState.SearchFailure = $true
$failure = $null
try { $null = & $statusScript -Status Offline -Debug } catch { $failure = $_ }
Assert-True ($failure -and $failure.ErrorDetails.Message -match 'Open Windows Update on this computer and check again') 'A failed check should terminate with a practical next step on the error stream.'
Assert-Line 'Windows Update Agent:.*Simulated scan failure' Gray
$statusTestState.SearchFailure = $false
$statusTestState.SearchTimedOut = $true
$failure = $null
try { $null = & $statusScript -Status } catch { $failure = $_ }
Assert-True ($failure -and $failure.ErrorDetails.Message -match 'did not respond within 120 seconds') 'A timeout should explain how long Windows Update was given.'
$offlineTimeoutMessage = 'Offline update check timed out after 30 seconds while waiting for Windows Update Agent. Pending downloaded updates: unknown.'
$statusTestState.Output = @()
$failure = $null
try { $null = & $statusScript -Status Offline } catch { $failure = $_ }
Assert-True ($failure.Exception -is [TimeoutException] -and $failure.ErrorDetails.Message -ceq $offlineTimeoutMessage) 'The offline timeout must report an unknown count and terminate.'
Assert-True (-not ($statusTestState.Output | Where-Object Text -Match 'Last completed stage|Scan start time|Worker PID|Downloaded updates waiting to install')) 'A regular timeout should omit debug fields and a pending-update count.'
$statusTestState.SearchTimedOut = $false
$null = & $statusScript -Status
Assert-True $statusTestState.Searches[-1].Online 'Bare -Status defaults to the online status mode.'

$statusTestState.InstallationType = 'Client'
$statusTestState.Build = '26200'
$statusTestState.Revision = 10000
$statusTestState.Collection.Count = 0
$statusTestState.HotFixFailure = $true
$statusTestState.Output = @()
$null = & $statusScript -Status Online -Debug
Assert-Line 'CBS inventory: Simulated CBS inventory failure' Gray
Assert-Line 'Build comparison: installed 26200\.10000' Gray
Assert-Line 'Monthly security update: This PC meets the latest Microsoft security baseline' Green
Assert-Line 'No update action needed' Green
Assert-True ($statusTestState.ReleaseRequests[-1] -like '*/windows11-release-information') 'Windows 11 status must use the Microsoft Windows 11 release history.'

$statusTestState.HiddenUpdates = @([pscustomobject]@{
    Title = 'KB1234568'; Categories = @([pscustomobject]@{ CategoryID = '0fa1201d-4330-4fa8-8ae9-b877473b6441' })
})
$statusTestState.Output = @()
$null = & $statusScript -Status Online -WarningVariable hiddenWarnings -WarningAction SilentlyContinue
Assert-True ([bool]($hiddenWarnings -match 'Hidden security or critical update needs review: KB1234568')) 'A hidden security update must be reported on the warning stream.'
Assert-Line 'Next step: Review the update warnings' Yellow
$statusTestState.HiddenUpdates = @()

$statusTestState.RebootPending = $true
$statusTestState.Output = @()
$null = & $statusScript -Status Online
Assert-Line 'Restart required' Yellow
Assert-Line 'Next step: Arrange a restart' Yellow
$statusTestState.RebootPending = $false

$statusTestState.Build = '19045'
$statusTestState.HotFixFailure = $false
$statusTestState.ReleaseFailure = $true
$statusTestState.Output = @()
$null = & $statusScript -Status Online
Assert-Line 'Last installed Windows OS update: 2024-02-13' White
Assert-Line 'Monthly security update: Could not verify' Yellow
Assert-Line 'Next step: Verify the monthly Windows security update' Yellow
Assert-True ($statusTestState.ReleaseRequests[-1] -like '*/release-information') 'Windows 10 status must use the Microsoft Windows 10 release history.'

$before = $statusTestState.ComCalls
Assert-Throws { & $statusScript -Status invalid }
foreach ($option in @('Install', 'Download', 'Reboot', 'RebootAnyway', 'Interactive', 'AbortReboot', 'ShowHistory', 'ListRecentLogs', 'XXX_RebootNow', 'XXX_ResumeAfterReboot', 'XXX_ContinueAfterReboot', 'XXX_StatusTrace')) {
    $arguments = @{ Status = $true; StatusMode = 'Online' }
    $arguments[$option] = $true
    Assert-Throws { & $statusScript @arguments }
}
foreach ($option in @('RebootAt', 'InstallOptional', 'XXX_RebootArmedAt', 'XXX_ScheduledRebootAt', 'XXX_RebootAtUntil')) {
    $arguments = @{ Status = $true; StatusMode = 'Offline' }
    $arguments[$option] = '2026-11-01T06:14:00Z'
    Assert-Throws { & $statusScript @arguments }
}
Assert-True ($statusTestState.ComCalls -eq $before) 'Invalid/mixed modes must fail during binding, before any search.'
Assert-True ($statusTestState.SideEffects -eq 0) 'Status must not touch logging, task cleanup, installation setup, or shutdown, even on failure.'
$searcherDefinition = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'New-WuStatusSearcher' }, $true)
$fakeSearcher = @'
function New-WuStatusSearcher([string]$Mode) {
    [IO.File]::WriteAllText("$PSCommandPath.pid", [string]$PID)
    $script:stall = 'TEST_STALL'
    if ($script:stall -eq 'Startup') { [Threading.Thread]::Sleep(45000) }
    $searcher = [pscustomobject]@{}
    $searcher | Add-Member ScriptMethod Search {
        param($Criteria)
        if ($Criteria -match 'IsHidden=1') {
            if ($script:stall -eq 'Hidden') { [Threading.Thread]::Sleep(45000) }
            return [pscustomobject]@{ ResultCode = 2; Updates = @() }
        }
        if ($script:stall -eq 'Visible') { [Threading.Thread]::Sleep(45000) }
        $collection = [pscustomobject]@{ Count = [int]($script:stall -ne 'Hidden') }
        $collection | Add-Member ScriptMethod Item {
            param($Index)
            if ($script:stall -eq 'Results') { [Threading.Thread]::Sleep(45000) }
            [pscustomobject]@{ IsDownloaded = $true; KBArticleIDs = @('123'); Title = 'Downloaded update'; Categories = @(); Identity = [pscustomobject]@{ UpdateID = 'downloaded' } }
        }
        [pscustomobject]@{ ResultCode = 2; Updates = $collection }
    }
    $searcher
}
'@

$workerFile = Join-Path ([IO.Path]::GetTempPath()) ('WuStatus worker ' + [guid]::NewGuid().ToString('N') + '.ps1')
$workerIdFile = "$workerFile.pid"
$statusTestState.WorkerPath = $workerFile
$expectedStages = [ordered]@{
    Startup = 'none yet'
    Visible = 'Windows Update Agent initialization'
    Results = 'Visible-update search'
    Hidden = 'Visible-update result processing'
}
try {
    foreach ($stall in $expectedStages.Keys) {
        [IO.File]::Delete($workerIdFile)
        [IO.File]::WriteAllText($workerFile, $testSource.Replace($searcherDefinition.Extent.Text, $fakeSearcher.Replace('TEST_STALL', $stall)), [Text.UTF8Encoding]::new($true))
        $statusTestState.Output = @()
        $returnedUpdates = [Collections.Generic.List[object]]::new()
        $testStarted = [DateTimeOffset]::Now
        $failure = $null
        try { & $statusScript -Status Offline -Debug | ForEach-Object { $returnedUpdates.Add($_) } } catch { $failure = $_ }
        Assert-True ($failure.Exception -is [TimeoutException] -and $failure.ErrorDetails.Message -ceq $offlineTimeoutMessage) "$stall must return the terminating offline timeout."
        Assert-True ($returnedUpdates.Count -eq 0 -and -not ($statusTestState.Output | Where-Object Text -Match 'Downloaded updates waiting to install')) "$stall must not emit a count or update objects."
        Assert-Line 'Restart: No update restart is pending' Green
        Assert-Line 'Last installed Windows OS update: 2024-02-13' White
        Assert-Line ('Last completed stage: ' + $expectedStages[$stall] + '$') Gray
        if ($stall -eq 'Startup') {
            Assert-Line 'Scan start time: not yet started$' Gray
        } else {
            $start = ($statusTestState.Output | Where-Object Text -Match 'Scan start time: ').Text -replace '^\s*Scan start time: '
            $scanStarted = [DateTimeOffset]::ParseExact($start, 'o', [Globalization.CultureInfo]::InvariantCulture)
            Assert-True ($scanStarted -ge $testStarted -and $scanStarted -le [DateTimeOffset]::Now) "$stall should report when the visible search started."
        }
        $workerId = [int][IO.File]::ReadAllText($workerIdFile)
        Assert-Line "Worker PID: $workerId$" Gray
        $worker = Get-Process -Id $workerId -ErrorAction Ignore
        Assert-True (-not $worker -or $worker.WaitForExit(3000)) "$stall timeout must terminate its child process."
    }

    [IO.File]::WriteAllText($workerFile, $testSource.Replace($searcherDefinition.Extent.Text, $fakeSearcher.Replace('TEST_STALL', 'None')), [Text.UTF8Encoding]::new($true))
    $statusTestState.Output = @()
    $successful = @(& $statusScript -Status Offline -Debug)
    Assert-True ($successful.Count -eq 1 -and $successful[0].UpdateID -eq 'downloaded') 'A successful worker must still return its normal output object.'
    Assert-Line 'Downloaded updates waiting to install: 1' Yellow
    Assert-True (-not ($statusTestState.Output | Where-Object Text -Match 'Last completed stage|Scan start time|Worker PID')) 'A successful worker should not print timeout diagnostics.'
} finally {
    [IO.File]::Delete($workerFile)
    [IO.File]::Delete($workerIdFile)
}
Write-Output 'All WindowsUpdatesHelper status tests passed.'
