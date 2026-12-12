<#
.SYNOPSIS
Single source of truth for functions shared by standalone PowerShell downloads.

.DESCRIPTION
Edit the definitions here, keeping each function's help inside its body.
From the scripts checkout, with GetComputerHealth checked out beside it, run

    .\release\Sync-EmbeddedFunctions.ps1 -Update
    .\release\Sync-EmbeddedFunctions.ps1 -Check

The sync tool parses this file without executing it. It embeds the selected
functions in helpers-files.ps1, helpers-processes.ps1, WindowsUpdatesHelper.ps1
and the GetComputerHealth updater, then copies the entire updater back here
to the scripts repository root. Edit updater-specific code in GetComputerHealth.
Review both checkouts. Use -GetComputerHealthRoot for a different checkout path.

This file stays under release/. Published scripts never load it at runtime.
See ../DESIGN.md for the release checks and how to add a consumer.
#>

function Quote-Win32Arg {
<#
.DESCRIPTION
Quotes a string so it can be safely passed as a single argument to a Windows process via CreateProcess, following the exact Win32 command-line parsing rules. It ensures arguments containing spaces, quotes, or trailing backslashes are preserved exactly as intended when reconstructed by the target program.

	'simple'				=> simple
	'hello world'			=> "hello world"
	'He said "hello"'		=> "He said \"hello\""
	'C:\Temp\'				=> "C:\Temp\\"
	'C:\Path With Spaces\'	=> "C:\Path With Spaces\\"
	'C:\X\"Y"\Z\'			=> "C:\X\\\"Y\\\"\Z\\"
#>
  param([Alias('s')][AllowNull()][string]$InputString)

  if ($null -eq $InputString) { return '""' }
  if ($InputString.Length -eq 0) { return '""' }
  if ($InputString -notmatch '[\s"]') { return $InputString }

  $builder = New-Object System.Text.StringBuilder
  [void]$builder.Append('"')
  $index = 0
  while ($index -lt $InputString.Length) {
    $character = $InputString[$index]
    if ($character -eq '\') {
      $backslashCount = 0
      while ($index -lt $InputString.Length -and $InputString[$index] -eq '\') {
        $backslashCount++
        $index++
      }

      if ($index -eq $InputString.Length) {
        [void]$builder.Append(('\' * ($backslashCount * 2)))
        break
      }

      if ($InputString[$index] -eq '"') {
        [void]$builder.Append(('\' * ($backslashCount * 2 + 1)))
        [void]$builder.Append('"')
        $index++
      }
      else {
        [void]$builder.Append(('\' * $backslashCount))
      }
      continue
    }

    if ($character -eq '"') {
      [void]$builder.Append('\\"')
      $index++
      continue
    }

    [void]$builder.Append($character)
    $index++
  }

  [void]$builder.Append('"')
  return $builder.ToString()
}

function Join-Win32CommandLine {
<#
.SYNOPSIS
Constructs a valid Win32 command-line string from a list of arguments.

.DESCRIPTION
Iterates through a collection of arguments, applies Win32 escaping to each (via Quote-Win32Arg), and joins them with spaces. This creates a single string safe for use with APIs like System.Diagnostics.Process or CreateProcess.

    ['git', 'commit', '-m', 'Msg']           => git commit -m Msg
    ['app.exe', 'C:\Program Files\', '/v']   => app.exe "C:\Program Files\\" /v
    ['echo', '', 'foo']                      => echo "" foo

.PARAMETER ArgumentList
The collection of objects (strings) to be joined. Objects are converted to strings before quoting.
#>
  param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$ArgumentList)
  (($ArgumentList | ForEach-Object { Quote-Win32Arg ([string]$_) }) -join ' ')
}

function Test-ProtectedFilePath {
    <#
    .SYNOPSIS
    Checks that a local NTFS file and its ancestors are protected from untrusted changes.
    .PARAMETER Path
    Absolute drive path to an existing file of any type.
    .PARAMETER AdditionalTrustedSids
    Owners and writers to trust in addition to SYSTEM, Administrators and TrustedInstaller.
    .PARAMETER FailureReason
    Receives the reason for rejection.
    .PARAMETER AclFailurePath
    Receives the path with an untrusted owner or unsafe permissions.
    .PARAMETER Directory
    Check an existing directory and its ancestors instead of a file.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory=$true)]
        [AllowEmptyString()][AllowNull()][string]$Path,
        [string[]]$AdditionalTrustedSids = @(),
        [ref]$FailureReason,
        [ref]$AclFailurePath,
        [switch]$Directory
    )

    $ErrorActionPreference = 'Stop'
    if ($FailureReason) { $FailureReason.Value = $null }
    if ($AclFailurePath) { $AclFailurePath.Value = $null }
    try {
        $trustedSids = @(
            'S-1-5-18'       # SYSTEM
            'S-1-5-32-544'   # Administrators
            'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' # TrustedInstaller
        )
        foreach ($sid in $AdditionalTrustedSids) {
            $trustedSids += [Security.Principal.SecurityIdentifier]::new($sid).Value
        }

        if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
            throw 'Use 64-bit PowerShell to avoid filesystem redirection.'
        }

        if ($Path -notmatch '^[A-Za-z]:\\' -or
            $Path.Substring(3) -match '[:/"<>|?*%\x00-\x1f]' -or
            [IO.Path]::GetFullPath($Path) -ne $Path) {
            throw "Invalid or unsupported file path: $Path"
        }

        $parts = @()
        if ($Path.Length -gt 3) { $parts = $Path.Substring(3).Split([char]'\') }
        foreach ($part in $parts) {
            if (-not $part -or $part -match '[. ]$') {
                throw "Noncanonical file path: $Path"
            }
        }

        $root = [IO.Path]::GetPathRoot($Path)
        $letter = $root.Substring(0,2)
        $volumes = @(Get-CimInstance -ClassName Win32_Volume -Filter "DriveLetter='$letter'")
        if ($volumes.Count -ne 1 -or $volumes[0].DriveType -ne 3 -or $volumes[0].FileSystem -ne 'NTFS') {
            throw "File must reside on a local fixed NTFS volume: $root"
        }

        if (-not ('ProtectedFilePathNative' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class ProtectedFilePathNative {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true, ExactSpelling=true)]
    private static extern uint QueryDosDeviceW(string name, StringBuilder target, int capacity);
    public static string GetTarget(string name) {
        var buffer = new StringBuilder(32768);
        if (QueryDosDeviceW(name, buffer, buffer.Capacity) == 0)
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return buffer.ToString().Split('\0')[0];
    }
}
'@
        }

        $volumeId = $volumes[0].DeviceID
        if ($volumeId -notmatch '^\\\\\?\\Volume\{[0-9a-f-]{36}\}\\$') {
            throw "Cannot establish volume identity: $root"
        }

        $volumeName = $volumeId.Substring(4).TrimEnd([char]'\')
        $driveTarget = [ProtectedFilePathNative]::GetTarget($letter)
        $volumeTarget = [ProtectedFilePathNative]::GetTarget($volumeName)

        if ($driveTarget -ne $volumeTarget -or $driveTarget -notmatch '^\\Device\\HarddiskVolume\d+$') {
            throw "Redirected or substituted drive letter: $letter"
        }

        [int]$readOnlyMask = [int]::MinValue -bor 0x201200A9

        $current = $root
        for ($i = 0; $i -le $parts.Count; $i++) {
            $isFile = -not $Directory -and $i -eq $parts.Count
            $attributes = [IO.File]::GetAttributes($current)

            if ($attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) {
                throw "Unsafe reparse point: $current"
            }
            if ($isFile -eq $attributes.HasFlag([IO.FileAttributes]::Directory)) {
                throw "Unexpected filesystem object type: $current"
            }

            # Use the filesystem provider on both Windows PowerShell and PowerShell 7.
            $acl = Get-Acl -LiteralPath ("Microsoft.PowerShell.Core\FileSystem::" + $current)
            $sd = [Security.AccessControl.RawSecurityDescriptor]::new(
                $acl.GetSecurityDescriptorBinaryForm(), 0
            )

            if ($null -eq $sd.Owner -or $sd.Owner.Value -notin $trustedSids) {
                if ($AclFailurePath) { $AclFailurePath.Value = $current }
                throw "Untrusted owner: '$current' (SID: $($sd.Owner.Value))"
            }
            if ($null -eq $sd.DiscretionaryAcl -or
                -not $sd.ControlFlags.HasFlag([Security.AccessControl.ControlFlags]::DiscretionaryAclPresent)) {
                throw "Missing or NULL DACL: $current"
            }

            $allowedMask = $readOnlyMask
            if ($current -eq $root) { $allowedMask = $allowedMask -bor 0x4 }

            foreach ($ace in $sd.DiscretionaryAcl) {
                if ($ace.AceFlags.HasFlag([Security.AccessControl.AceFlags]::InheritOnly)) { continue }
                if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback) {
                    throw "Unsupported ACL entry in '$current': $($ace.AceType)"
                }
                if ($ace.AceQualifier -eq 'AccessDenied') { continue }
                if ($ace.AceQualifier -ne 'AccessAllowed') {
                    throw "Unexpected ACL entry in '$current': $($ace.AceType)"
                }

                $sid = $ace.SecurityIdentifier.Value
                if ($sid -in $trustedSids) { continue }

                $unsafeRights = $ace.AccessMask -band (-bnot $allowedMask)
                if ($unsafeRights) {
                    if ($AclFailurePath) { $AclFailurePath.Value = $current }
                    $rights = [Security.AccessControl.FileSystemRights]$unsafeRights
                    throw "Unsafe permissions on '$current': SID=$sid, Rights=$rights"
                }
            }

            Write-Verbose "Protected: $current"
            if ($i -lt $parts.Count) {
                $current = [IO.Path]::Combine($current, $parts[$i])
            }
        }
        return $true
    } catch {
        if ($FailureReason) { $FailureReason.Value = $_.Exception.Message }
        Write-Verbose "Protection check failed: $($_.Exception.Message)"
        return $false
    }
}

function New-ProtectedDirectory {
    <#
    .SYNOPSIS
    Creates missing directories with administrator and SYSTEM access only.
    Checks existing directories without changing their permissions.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    $ErrorActionPreference = 'Stop'
    if ($Path -notmatch '^[A-Za-z]:\\') { throw "Expected an absolute local path: $Path" }
    $directory = [IO.DirectoryInfo]::new($Path)
    if (-not $directory.Exists) {
        if (-not $directory.Parent) { throw "Cannot create drive root '$Path'." }
        New-ProtectedDirectory -Path $directory.Parent.FullName

        # Set the protected DACL at creation, before writing anything inside.
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)')
        if ($PSVersionTable.PSEdition -eq 'Core') {
            [IO.FileSystemAclExtensions]::Create($directory, $acl)
        } else {
            $directory.Create($acl)
        }
    }

    $reason = $null
    if (-not (Test-ProtectedFilePath -Path $directory.FullName -Directory -FailureReason ([ref]$reason))) {
        throw "Cannot use directory '$Path'. $reason"
    }
}

function New-ScheduledTaskForPSScript {
  <#
.SYNOPSIS
Registers a Windows Scheduled Task that runs a PowerShell script as SYSTEM.

.DESCRIPTION
Creates or updates a scheduled task that runs the script specified by
-ScriptPath using Windows PowerShell (powershell.exe).

The task is registered under -TaskPath and -TaskName (a default name is
chosen when -TaskName is not provided). If a task with the same name
already exists at that path, it is replaced.

The task runs as the built-in SYSTEM account with highest run level. Task
settings limit concurrent executions by ignoring new starts while an
instance is already running, and apply -ExecutionTimeLimit to each run.

The script and its parent directories must be protected from untrusted changes.
Complex arguments are passed directly to PowerShell using -EncodedCommand.

If -ScheduleType is Manual, the task is created without a trigger and
will only run when started manually (or by other tooling).

Supports -WhatIf and -Confirm. If confirmation is declined (or -WhatIf is
used), no task is registered.

.OUTPUTS
Microsoft.Management.Infrastructure.CimInstance
A scheduled task object returned by Register-ScheduledTask when the task
is registered. If ShouldProcess declines the action, no output is
produced.

.PARAMETER ScriptPath
Path to an existing PowerShell script file. The path MUST exist or the
function throws before making changes.

.PARAMETER ScheduleType
Selects how (or whether) the task is triggered.

Valid values:
- Startup: runs at system startup.
- Daily: runs daily at -Time.
- Weekly: runs weekly on -Day at -Time.
- Hourly: repeats every hour starting shortly after creation time.
- EveryMinute: repeats every minute starting shortly after creation time.
- Manual: no trigger is created.

.PARAMETER Time
Time of day in HH:mm (24-hour) format. Required for Daily and Weekly.

.PARAMETER Day
One or more weekdays. Required for Weekly.

.PARAMETER TaskPath
Scheduled task folder path in Task Scheduler (for example '\enLogic\').
Defaults to '\enLogic\'.

.PARAMETER TaskName
Scheduled task name. If omitted, a name is derived from the script file
name.

.PARAMETER ScriptArguments
Command-line tokens passed to the script. Standalone -Name tokens are
parameter names or switches; other tokens are literal argument values.
For example: @('-Download', '-RebootAt', '06:14 and WeekDay=Sunday').
Provide either -ScriptArguments or -RawArgumentsAvoidMe, not both.

Elements MAY be $null. How the script receives $null depends on the
invocation mode chosen by the function.

.PARAMETER RawArgumentsAvoidMe
A raw argument string appended to the invocation. Intended for advanced
cases. Provide either -ScriptArguments or -RawArgumentsAvoidMe, not both.

.PARAMETER ExecutionTimeLimit
Maximum runtime allowed for each task invocation. Defaults to 2 hours.

.PARAMETER StartItNow
If set, the function attempts to start the task immediately after it is
registered. If starting fails, the task remains created and an error is
written.

.EXAMPLE
New-ScheduledTaskForPSScript -ScriptPath 'C:\Ops\Health.ps1' `
  -ScheduleType Startup -TaskPath '\enLogic\'

.EXAMPLE
New-ScheduledTaskForPSScript -ScriptPath 'C:\Ops\Report.ps1' `
  -ScheduleType Daily -Time '02:30' -TaskName 'Daily Report' `
  -ScriptArguments @('Full','EU')

.EXAMPLE
New-ScheduledTaskForPSScript -ScriptPath 'C:\Ops\Cleanup.ps1' `
  -ScheduleType Weekly -Day Monday,Thursday -Time '03:00' `
  -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -StartItNow

.EXAMPLE
New-ScheduledTaskForPSScript -ScriptPath 'C:\Ops\OnDemand.ps1' `
  -ScheduleType Manual -TaskName 'Run On Demand'

.NOTES
Registers the task to run as SYSTEM with highest privileges, and sets
MultipleInstances to IgnoreNew.

For Hourly and EveryMinute schedules, the first run is anchored to a
start time shortly after the function is invoked (not aligned to clock
boundaries).
#>
  [CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'Generic')]
  param(
    [Parameter(Mandatory = $true)][string]$ScriptPath,

    [Parameter(Mandatory = $true, ParameterSetName = 'Generic')]
    [Parameter(Mandatory = $true, ParameterSetName = 'Daily')]
    [Parameter(Mandatory = $true, ParameterSetName = 'Weekly')]
    [ValidateSet('Startup', 'Daily', 'Weekly', 'Hourly', 'EveryMinute', 'Manual')]
    [string]$ScheduleType,

    [Parameter(Mandatory = $true, ParameterSetName = 'Daily')]
    [Parameter(Mandatory = $true, ParameterSetName = 'Weekly')]
    [ValidatePattern('^\d{2}:\d{2}$')]
    [string]$Time,

    [Parameter(Mandatory = $true, ParameterSetName = 'Weekly')]
    [DayOfWeek[]]$Day,

    [string]$TaskPath = '\enLogic\',
    [string]$TaskName,
    [string[]]$ScriptArguments,
    [string]$RawArgumentsAvoidMe,
    [TimeSpan]$ExecutionTimeLimit = (New-TimeSpan -Hours 2),
    [switch]$StartItNow
  )

  if ($RawArgumentsAvoidMe -and $ScriptArguments) {
    throw "Use either -ScriptArguments (recommended) or -RawArgumentsAvoidMe (for advanced users), not both."
  }

  $ScriptFullName = (Resolve-Path -LiteralPath $ScriptPath -ErrorAction Stop).ProviderPath
  $reason = $null
  if (-not (Test-ProtectedFilePath -Path $ScriptFullName -FailureReason ([ref]$reason))) {
    throw "Refusing to schedule '$ScriptFullName' as SYSTEM. $reason"
  }
  $scriptFile = [IO.Path]::GetFileName($ScriptFullName)

  if (-not $TaskName) { $TaskName = "Execute $scriptFile" }
  $TaskDescription = "Run script $ScriptFullName"

  $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  if (-not (Test-Path -LiteralPath $psExe)) { throw "powershell.exe not found at expected path: $psExe" }

  $useEncodedCommand = $false
  $scriptUnsafePattern = '[\"`^&|<>()]'
  $argUnsafePattern = '[\s\"`^&|<>()]'
  $rawUnsafePattern = '[\"`^]'

  if ($ScriptFullName -match $scriptUnsafePattern) { $useEncodedCommand = $true }

  if (-not $useEncodedCommand -and $ScriptArguments) {
    foreach ($a in $ScriptArguments) {
      if ($null -ne $a -and $a -match $argUnsafePattern) { $useEncodedCommand = $true; break }
    }
  }

  if (-not $useEncodedCommand -and $RawArgumentsAvoidMe) {
    if ($RawArgumentsAvoidMe -match $rawUnsafePattern) { $useEncodedCommand = $true }
  }

  if ($useEncodedCommand) {
    $escapedScript = $ScriptFullName.Replace("'", "''")
    if ($ScriptArguments) {
      $escapedArgs = @()
      foreach ($a in $ScriptArguments) {
        if ($null -eq $a) { $escapedArgs += '$null' }
        # Parameter names must remain source tokens to bind as named arguments.
        elseif ($a -match '^-[\p{L}_?][\p{L}\p{Nd}_?-]*\z') { $escapedArgs += $a }
        else { $escapedArgs += "'" + $a.Replace("'", "''") + "'" }
      }
      $argLiteral = $escapedArgs -join ' '
      $code = "& '$escapedScript' $argLiteral"
    }
    elseif ($RawArgumentsAvoidMe) {
      $code = "& '$escapedScript' $RawArgumentsAvoidMe"
    }
    else {
      $code = "& '$escapedScript'"
    }

    $bytes = [System.Text.Encoding]::Unicode.GetBytes($code)
    $enc = [Convert]::ToBase64String($bytes)

    $Action = New-ScheduledTaskAction -Execute $psExe -Argument "-NoLogo -NoProfile -ExecutionPolicy Bypass -EncodedCommand $enc" -ErrorAction Stop
  }
  else {
    $argParts = @('-NoLogo', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ScriptFullName)
    if ($ScriptArguments) { $argParts += $ScriptArguments }
    elseif ($RawArgumentsAvoidMe) { $argParts += $RawArgumentsAvoidMe }

    $argString = Join-Win32CommandLine -ArgumentList $argParts
    if ([string]::IsNullOrWhiteSpace($argString)) { throw "Internal error: produced empty argument string for task action." }

    $Action = New-ScheduledTaskAction -Execute $psExe -Argument $argString -ErrorAction Stop
  }

  if (-not $Action) {
    throw "Internal error: Scheduled task action was not created."
  }

  $Trigger = $null
  switch ($ScheduleType) {
    'Startup' { $Trigger = New-ScheduledTaskTrigger -AtStartup }
    'Daily' { $Trigger = New-ScheduledTaskTrigger -Daily  -At $Time }
    'Weekly' { $Trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek $Day -At $Time }
    'Hourly' {
      $start = (Get-Date).AddMinutes(1)
      $Trigger = New-ScheduledTaskTrigger -Once -At $start -RepetitionInterval (New-TimeSpan -Hours 1)
    }
    'EveryMinute' {
      $start = (Get-Date).AddMinutes(1)
      $Trigger = New-ScheduledTaskTrigger -Once -At $start -RepetitionInterval (New-TimeSpan -Minutes 1)
    }
    'Manual' { $Trigger = $null }
  }
  # Note that in all repeating cases above we don't define $Trigger.Repetition.Duration
  # so that the task repeats forever

  $Principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest

  $Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit $ExecutionTimeLimit

  $taskPathWithSlash = if ($TaskPath.EndsWith('\')) { $TaskPath } else { $TaskPath + '\' }
  $targetDisplay = "$taskPathWithSlash$TaskName"

  $registerParams = @{
    TaskName    = $TaskName
    TaskPath    = $taskPathWithSlash
    Action      = $Action
    Principal   = $Principal
    Settings    = $Settings
    Description = $TaskDescription
    Force       = $true
  }
  if ($Trigger) { $registerParams['Trigger'] = $Trigger }

  if (-not $PSCmdlet.ShouldProcess($targetDisplay, 'Register scheduled task')) { return }

  try {
    $registerParams | Format-Table | Out-String | Write-Host -ForegroundColor DarkGray
  }
  catch {
    Write-Verbose ($registerParams | Out-String)
  }
  $task = Register-ScheduledTask @registerParams -ErrorAction Stop

  Write-Host "Success! Created Task: '$targetDisplay'" -ForegroundColor Green

  if ($StartItNow) {
    try {
      Start-ScheduledTask -TaskPath $taskPathWithSlash -TaskName $TaskName
      Write-Host "Task started immediately." -ForegroundColor Cyan
    }
    catch {
      Write-Error "Task '$taskPathWithSlash$TaskName' was created but failed to start. Error: $_"
    }
  }

  Write-Host ""
  Write-Host "To remove this task, run:" -ForegroundColor Yellow
  Write-Host "Unregister-ScheduledTask -TaskPath '$taskPathWithSlash' -TaskName '$TaskName' -Confirm:`$false"

  $task
}
