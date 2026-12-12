<#
.SYNOPSIS
Checks scheduled-task argument binding without registering or starting tasks.
#>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# A controlled trust decision lets us test both outcomes for the same fixture.
$script:allowScript = $false
$script:registered = 0
$script:started = 0
function New-ProtectedDirectory { param($Path) }
function Assert-ProtectedFilePath { param($Path) }
function Test-ProtectedFilePath {
  param($Path, [ref]$FailureReason)
  if ($Path -ne $script:scriptPath) { throw "Checked the wrong path: $Path" }
  if (-not $script:allowScript) { $FailureReason.Value = 'Unsafe fixture' }
  $script:allowScript
}

# Keep Task Scheduler entirely out of the tests.
function Start-ScheduledTask { $script:started++ }
function Get-ScheduledTask {}
function Unregister-ScheduledTask { throw 'Unexpected task cleanup.' }
function New-ScheduledTaskTrigger { throw 'Unexpected trigger creation.' }
function New-ScheduledTaskAction {
  param($Execute, $Argument, $ErrorAction)
  [pscustomobject]@{ Execute = $Execute; Arguments = $Argument }
}
function New-ScheduledTaskPrincipal {
  param($UserId, $LogonType, $RunLevel)
  [pscustomobject]@{ UserId = $UserId }
}
function New-ScheduledTaskSettingsSet {
  param([switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries, $MultipleInstances, $ExecutionTimeLimit)
  [pscustomobject]@{ MultipleInstances = $MultipleInstances }
}
function Register-ScheduledTask {
  param($TaskName, $TaskPath, $Action, $Principal, $Settings, $Description, [switch]$Force, $ErrorAction)
  $script:registered++
  $script:lastAction = $Action
  $Action
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('scheduled-task-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($testRoot)
$psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$fixture = @'
[CmdletBinding()]
param(
  [switch]$Download,
  [string]$RebootAt,
  [Parameter(Position = 0)][AllowEmptyString()][string]$Text,
  [Parameter(Position = 1)][AllowEmptyString()][string]$Other,
  [int]$Number
)
[pscustomobject]@{
  Download = $Download.IsPresent; RebootAt = $RebootAt
  Text = $Text; Other = $Other; Number = $Number
} | ConvertTo-Json -Compress
'@
# Parentheses force the encoded command branch even for positional/empty input.
$scriptPath = Join-Path $testRoot "O'Brien (arguments).ps1"
[IO.File]::WriteAllText($scriptPath, $fixture)
$cases = @(
  @{ Arguments = @('-Download', '-RebootAt', '06:14 and WeekDay=Sunday'); Expected = @{ Download = $true; RebootAt = '06:14 and WeekDay=Sunday' } },
  @{ Arguments = @('-Text', 'O''Brien; $(throw "injected") & | < > ` "', '-Other', '', '-Number', '-42'); Expected = @{ Text = 'O''Brien; $(throw "injected") & | < > ` "'; Other = ''; Number = -42 } },
  @{ Arguments = @('Full report', 'EU'); Expected = @{ Text = 'Full report'; Other = 'EU' } },
  @{ Arguments = @('', 'second'); Expected = @{ Text = ''; Other = 'second' } },
  @{ Arguments = @(); Expected = @{ Download = $false; Text = '' } }
)

try {
  foreach ($source in @('helpers-processes.ps1', 'Update-GetHealthCode.ps1')) {
    # Load only the relevant definitions for the argument tests.
    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile(
      (Join-Path $PSScriptRoot "..\$source"), [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors) { throw $parseErrors[0].Message }
    $names = @('Quote-Win32Arg', 'Join-Win32CommandLine', 'New-ScheduledTaskForPSScript')
    if ($source -eq 'helpers-processes.ps1') { $names += 'Invoke-DetachedScriptLocally' }
    foreach ($name in $names) {
      $definition = $ast.Find({ param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
      }, $true)
      if (-not $definition) { throw "Missing $name in $source" }
      . ([scriptblock]::Create($definition.Extent.Text))
    }

    $script:allowScript = $false
    $script:registered = $script:started = 0
    try {
      New-ScheduledTaskForPSScript -ScriptPath $scriptPath -ScheduleType Manual -StartItNow -Confirm:$false
      throw "Accepted an unsafe script in $source."
    } catch { if ($_.Exception.Message -notmatch 'Unsafe fixture') { throw } }
    if ($source -eq 'helpers-processes.ps1') {
      try {
        Invoke-DetachedScriptLocally -ScriptPath $scriptPath
        throw 'Accepted an unsafe detached script.'
      } catch { if ($_.Exception.Message -notmatch 'Unsafe fixture') { throw } }
    }
    if ($script:registered -or $script:started) { throw 'Unsafe script reached Task Scheduler.' }
    $script:allowScript = $true
    if ($source -eq 'helpers-processes.ps1') {
      $null = Invoke-DetachedScriptLocally -ScriptPath $scriptPath
      if ($script:registered -ne 1 -or $script:started -ne 1 -or -not $script:lastAction.Arguments.Contains($scriptPath)) {
        throw 'Expected to register and start the checked detached script.'
      }
    }

    $complexPath = $scriptPath
    $scriptPath = Join-Path $testRoot 'simple.ps1'
    [IO.File]::WriteAllText($scriptPath, $fixture)
    $action = New-ScheduledTaskForPSScript -ScriptPath $scriptPath -ScheduleType Manual -Confirm:$false 6>$null
    if ($action.Execute -ne $psExe -or $action.Arguments -notmatch ' -File ' -or -not $action.Arguments.Contains($scriptPath)) {
      throw "Expected $source to use the checked path in its -File action."
    }
    $scriptPath = $complexPath

    foreach ($case in $cases) {
      $action = New-ScheduledTaskForPSScript -ScriptPath $scriptPath -ScheduleType Manual `
        -ScriptArguments $case.Arguments -Confirm:$false 6>$null
      if ($action.Execute -ne $psExe) { throw 'Expected a direct PowerShell task action.' }
      if ($action.Arguments -notmatch '-EncodedCommand ([A-Za-z0-9+/=]+)\s*$') { throw 'Missing encoded command.' }
      $encoded = $Matches[1]
      $result = & $psExe -NoLogo -NoProfile -ExecutionPolicy Bypass -OutputFormat Text -EncodedCommand $encoded
      if ($LASTEXITCODE -ne 0) { throw "Encoded invocation failed for $source" }
      $actual = ($result -join "`n") | ConvertFrom-Json
      foreach ($key in $case.Expected.Keys) {
        if ($actual.$key -cne $case.Expected[$key]) {
          throw "$source failed to preserve ${key}: expected '$($case.Expected[$key])', got '$($actual.$key)'"
        }
      }
    }
    if (Get-ChildItem -LiteralPath $testRoot -Filter '*.cmd') { throw 'Unexpected task wrapper.' }
    Write-Host "PASS: $source checks paths and preserves encoded arguments."
  }

  # Exercise the actual daily-scheduling entry point with a rejected path.
  $root = Join-Path $testRoot 'unsafe%'
  $bin = [IO.Directory]::CreateDirectory((Join-Path $root 'bin'))
  $target = Join-Path $bin.FullName 'Invoke-GetComputerHealth.ps1'
  [IO.File]::WriteAllText($target, '')
  $script:registered = 0
  try {
    & (Join-Path $PSScriptRoot '..\Update-GetHealthCode.ps1') -Config @{ Options = @{ InstallDir = $root } } -ScheduleDailyInvokationAt '07:12'
    throw 'The daily scheduler accepted an unsafe path.'
  } catch {
    if (-not $_.Exception.Message.Contains("Refusing to schedule '$target' as SYSTEM.")) { throw }
    if ($script:registered) { throw 'The daily scheduler registered an unsafe path.' }
  } finally {
    [IO.File]::Delete($target)
    $bin.Delete()
    [IO.Directory]::Delete($root)
  }
  Write-Host 'PASS: Daily scheduling refuses an unsafe installation path.'
}
finally {
  Get-ChildItem -LiteralPath $testRoot -File | Remove-Item -Force
  Remove-Item -LiteralPath $testRoot
}
