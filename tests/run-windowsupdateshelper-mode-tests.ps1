<#
.SYNOPSIS
Checks explicit installation requests and legacy mode selection without system changes.
#>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot '..\WindowsUpdatesHelper.ps1'
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors) { throw $parseErrors[0].Message }

# Execute the real argument binding and entry-point dispatch, stopping at the
# installation boundary. Function definitions and installation code are excluded.
$source = @($ast.ParamBlock.Attributes | ForEach-Object { $_.Extent.Text })
$source += $ast.ParamBlock.Extent.Text
foreach ($statement in $ast.EndBlock.Statements) {
    if ($statement.Extent.Text -eq 'Assert-Elevated') { break }
    if ($statement -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) {
        $source += $statement.Extent.Text
    }
}
$source += '$modeTestState.Installs++'
$dispatch = [scriptblock]::Create($source -join "`n")

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}
function Write-Host { param($Object, $ForegroundColor) $modeTestState.Messages += [string]$Object }
function Test-WuProtectedScriptPath { $true } # Path rejection is covered in the path tests.
function Start-WuTranscript {
    param([switch]$EmitStatus)
    $modeTestState.Logging++
    [pscustomobject]@{ TranscriptEnabled = $false }
}
function Remove-WuForcedRebootTask { param($Context) $modeTestState.TaskCleanups++ }
function Get-WuRebootTime { param($Schedule) [datetime]'2026-11-01T06:14:00' }

foreach ($arguments in @(
    @{}, @{ Interactive = $true }, @{ Debug = $true }, @{ Install = $false },
    @{ Download = $false; Reboot = $false }
)) {
    $modeTestState = @{ Installs = 0; Logging = 0; TaskCleanups = 0; Messages = @() }
    & $dispatch @arguments
    Assert-True ($modeTestState.Installs -eq 0 -and $modeTestState.Logging -eq 0 -and $modeTestState.TaskCleanups -eq 0) 'No installation request must exit before logging, task cleanup, or installation.'
    Assert-True (($modeTestState.Messages -join "`n") -match '-Status Offline[\s\S]*-Install[\s\S]*-ShowHistory') 'Usage must show how to select status, installation, and history.'
}

foreach ($arguments in @(
    @{ Install = $true },
    @{ Install = $true; Download = $true; Reboot = $true },
    @{ Download = $true; Reboot = $true }, @{ Download = $true }, @{ Reboot = $true },
    @{ RebootAnyway = $true }, @{ RebootAt = '06:14' },
    @{ Install = $true; Interactive = $true }, @{ XXX_ResumeAfterReboot = $true },
    @{ XXX_ResumeAfterReboot = $true; XXX_RebootAtUntil = [datetimeoffset]'2026-11-01T07:14:00Z' }
)) {
    $modeTestState = @{ Installs = 0; Logging = 0; TaskCleanups = 0; Messages = @() }
    & $dispatch @arguments
    Assert-True ($modeTestState.Installs -eq 1 -and $modeTestState.Logging -eq 1) 'Explicit and compatible installation requests must reach the installation boundary.'
}

foreach ($arguments in @(
    @{ Install = $true; Status = 'Offline' }, @{ Install = $true; ShowHistory = $true },
    @{ Install = $true; ListRecentLogs = $true }, @{ Install = $true; AbortReboot = $true }
)) {
    $caught = $false
    try { & $dispatch @arguments } catch { $caught = $true }
    Assert-True $caught 'Install must not combine with a different mode.'
}
Write-Output 'All WindowsUpdatesHelper mode-selection tests passed.'
