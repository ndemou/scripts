[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$helper = Join-Path $PSScriptRoot '..\WindowsUpdatesHelper.ps1'
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($helper, [ref]$null, [ref]$errors)
if ($errors.Count -gt 0) { throw ($errors | Out-String) }

function Assert-Equal($Actual, $Expected, [string]$Context) {
    if ($Actual -cne $Expected) { throw "$Context Expected '$Expected', observed '$Actual'." }
}
foreach ($name in @('Get-WuReleaseHistory', 'Get-WuCumulativeAttempts', 'Set-WuCumulativeEvidence', 'Invoke-WuCumulativeVerification', 'Write-WuCumulativeAttemptStatus', 'Complete-WuCumulativeAttempts')) {
    $definition = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $true)
    if (-not $definition) { throw "Missing function $name." }
    . ([scriptblock]::Create($definition.Extent.Text))
}

$html = @'
<table>
<tr><th>Servicing option</th><th>Update type</th><th>Availability date</th><th>Build</th><th>KB article</th></tr>
<tr><td>LTSC</td><td>2026-11 B</td><td>2026-11-10</td><td>20348.5870</td><td><a href="kb">KB5131090</a></td></tr>
<tr><td>LTSC</td><td>2026-11 OOB</td><td>2026-11-13</td><td>20348.5873</td><td>KB5136487</td></tr>
<tr><td>LTSC</td><td>2026-11 B</td><td>2026-11-10</td><td>26100.33822</td><td>KB5131080</td></tr>
<tr><td>2026.11 B</td><td>Baseline (Restart)</td><td>2026-11-10</td><td>20348.5870</td><td>KB5131090</td></tr>
</table>
'@

$script:attempts = @()
$script:packages = @()
$script:written = @()
$script:armCount = 0
$script:rebootPending = $true
$script:system = [pscustomobject]@{ Supported = $true; Build = '20348.5761'; BootUtc = '2026-11-16T09:31:40Z' }
function Get-WuCumulativeSystem { $script:system }
function Invoke-WebRequest {
    [CmdletBinding()] param($Uri, [switch]$UseBasicParsing, $TimeoutSec)
    [pscustomobject]@{ Content = $html }
}
$updates = foreach ($kb in '5131090', '5136487', '5131080') {
    [pscustomobject]@{
        Title = 'Cumulative Update for Windows Server 2022'
        KBArticleIDs = @($kb)
        Identity = [pscustomobject]@{ UpdateID = $kb; RevisionNumber = 1 }
    }
}
$mapped = @(Get-WuCumulativeAttempts $updates)
Assert-Equal $mapped[0].ExpectedBuild '20348.5870' 'The monthly release maps to its actual build.'
Assert-Equal $mapped[1].ExpectedBuild '20348.5873' 'The OOB cumulative release remains mappable.'
Assert-Equal $mapped[2].ExpectedBuild $null 'A different Windows build family must not be mapped.'
function Get-WuCbsCumulativePackages { $script:packages }
function Read-WuCumulativeAttempts { $script:attempts }
function Save-WuCumulativeAttempt($Attempt) { $script:written += $Attempt.State }
function Register-WuCumulativeVerificationTask([string]$ScriptPath) {
    Assert-Equal $ScriptPath $helper 'The startup task must rerun the same Helper file.'
    $script:armCount++
}
function Test-RebootPending { $script:rebootPending }
function New-TestCumulativeAttempt([string]$Expected = '20348.5870') {
    [pscustomobject]@{
        StartedUtc = '2026-11-29T08:49:00Z'; KB = 'KB5131090'; UpdateId = 'lcu-id'; BeforeBuild = '20348.5761'
        BeforeBootUtc = '2026-11-16T09:31:40Z'; ExpectedBuild = $Expected; WuaResult = $null; WuaHResult = $null
        RequiresReboot = $false; State = 'AwaitingVerification'; Explanation = 'Awaiting verification.'
        CheckedUtc = $null; ObservedBuild = $null; ObservedBootUtc = $null; CbsEvidence = $null
    }
}
function Set-TestCbsPackage([string]$Build, [string]$State) {
    $script:packages = @([pscustomobject]@{ Build = $Build; State = $State; Name = "Package_for_RollupFix-$Build" })
}

$script:attempts = @(New-TestCumulativeAttempt)
$wua = [pscustomobject]@{ UpdateID = 'lcu-id'; ResultCode = 'Succeeded'; HResult = '0x00000000'; RebootRequired = $true }
Complete-WuCumulativeAttempts -Attempts $script:attempts -WuaResults @($wua) -WuaReboot $true -ScriptPath $helper
Assert-Equal $script:attempts[0].State 'AwaitingReboot' 'A successful WUA response before reboot is provisional.'
Assert-Equal $script:armCount 1 'Verification is registered independently of reboot or continuation options.'
Invoke-WuCumulativeVerification
Assert-Equal $script:written.Count 1 'A run on the original boot must not finalize verification.'

$script:system.BootUtc = '2026-11-29T08:51:41Z'
Set-TestCbsPackage '20348.5761' 'Installed'
Invoke-WuCumulativeVerification
Assert-Equal $script:attempts[0].State 'Unverified' 'WUA success after a manual reboot cannot override the old build and absent CBS package.'
Assert-Equal $script:attempts[0].ObservedBuild '20348.5761' 'The recorded result identifies the real running build.'
Assert-Equal $script:attempts[0].CbsEvidence 'Expected cumulative package absent from CBS.' 'The discrepancy should identify the missing package.'

$script:attempts = @(New-TestCumulativeAttempt '20348.5873')
Set-TestCbsPackage '20348.5873' 'InstallPending'
Invoke-WuCumulativeVerification
Assert-Equal $script:attempts[0].State 'AwaitingVerification' 'CBS InstallPending is provisional.'

$script:system.Build = '20348.5873'
Set-TestCbsPackage '20348.5873' 'Installed'
Invoke-WuCumulativeVerification
Assert-Equal $script:attempts[0].State 'VerifiedInstalled' 'Matching build plus CBS Installed verifies the exact update.'

$script:attempts = @(New-TestCumulativeAttempt)
Invoke-WuCumulativeVerification
Assert-Equal $script:attempts[0].State 'CoveredByNewerCumulative' 'A newer installed cumulative covers the older baseline without claiming that exact KB was installed.'

$script:attempts = @(New-TestCumulativeAttempt '')
Invoke-WuCumulativeVerification
Assert-Equal $script:attempts[0].State 'Unverified' 'Missing Microsoft release metadata cannot produce a verified result.'

$script:attempts = @(New-TestCumulativeAttempt)
$wua.ResultCode = 'Failed'
Complete-WuCumulativeAttempts -Attempts $script:attempts -WuaResults @($wua) -WuaReboot $false -ScriptPath $helper
Assert-Equal $script:attempts[0].State 'WuaFailed' 'A failed WUA attempt should have a distinct history entry.'
Assert-Equal $script:armCount 1 'A failure does not register a verification action.'
Write-Output 'All WindowsUpdatesHelper cumulative verification tests passed.'
