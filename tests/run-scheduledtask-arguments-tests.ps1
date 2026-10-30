<#
.SYNOPSIS
Checks scheduled-task argument binding without registering or starting tasks.
#>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Replace every Task Scheduler call used by Manual tasks with an inert stub.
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
  param($TaskName, $TaskPath, $Action, $Principal, $Settings, $Description, $Force, $ErrorAction)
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
# Parentheses force the encoded-wrapper branch even for positional/empty input.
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
    # Load only the relevant definitions, never the updater's entry point.
    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile(
      (Join-Path $PSScriptRoot "..\$source"), [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors) { throw $parseErrors[0].Message }
    foreach ($name in @('Quote-Win32Arg', 'Join-Win32CommandLine', 'New-ScheduledTaskForPSScript')) {
      $definition = $ast.Find({ param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
      }, $true)
      if (-not $definition) { throw "Missing $name in $source" }
      . ([scriptblock]::Create($definition.Extent.Text))
    }

    foreach ($case in $cases) {
      $action = New-ScheduledTaskForPSScript -ScriptPath $scriptPath -ScheduleType Manual `
        -ScriptArguments $case.Arguments -Confirm:$false 6>$null
      $wrapper = [IO.File]::ReadAllText($action.Execute)
      if ($wrapper -notmatch '-EncodedCommand ([A-Za-z0-9+/=]+)\s*$') { throw 'Missing encoded command.' }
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
    Write-Host "PASS: $source encoded arguments bind correctly in Windows PowerShell."
  }
}
finally {
  Get-ChildItem -LiteralPath $testRoot -File | Remove-Item -Force
  Remove-Item -LiteralPath $testRoot
}
