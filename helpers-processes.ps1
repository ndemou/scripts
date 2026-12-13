##############################################################
#
# A collection of helper functions for Processes & Tasks
#
##############################################################

<#
.SYNOPSIS
Escapes a value as a PowerShell single-quoted string literal.
#>
function ConvertTo-PowerShellSingleQuotedString {
  param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value)
  "'$($Value -replace "'", "''")'"
}

<#
.SYNOPSIS
Encodes PowerShell source text for powershell.exe -EncodedCommand.
#>
function ConvertTo-PowerShellEncodedCommand {
  param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Command)
  [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Command))
}

<#
.SYNOPSIS
Builds the remote powershell.exe command line for Invoke-DetachedPSScript.
#>
function New-DetachedPSScriptRemoteCommandLine {
  param(
    [Parameter(Mandatory = $true)][string]$PowerShellPath,
    [Parameter(Mandatory = $true)][string]$RemoteScriptPath,
    [string]$LogFile
  )

  $baseArguments = @(
    $PowerShellPath,
    '-NoProfile',
    '-NonInteractive',
    '-ExecutionPolicy',
    'Bypass'
  )

  if ([string]::IsNullOrWhiteSpace($LogFile)) {
    return Join-Win32CommandLine -ArgumentList ($baseArguments + @('-File', $RemoteScriptPath))
  }

  $logFileLiteral = ConvertTo-PowerShellSingleQuotedString -Value $LogFile
  $remoteScriptLiteral = ConvertTo-PowerShellSingleQuotedString -Value $RemoteScriptPath
  $command = "Start-Transcript -Path $logFileLiteral -Append -Force; try { & $remoteScriptLiteral } finally { Stop-Transcript }"
  $encodedCommand = ConvertTo-PowerShellEncodedCommand -Command $command

  Join-Win32CommandLine -ArgumentList ($baseArguments + @('-EncodedCommand', $encodedCommand))
}

#region Generated from scripts/release/common-functions.ps1 - do not edit
# DO NOT EDIT HERE - generated from scripts/release/common-functions.ps1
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

# DO NOT EDIT HERE - generated from scripts/release/common-functions.ps1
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

# DO NOT EDIT HERE - generated from scripts/release/common-functions.ps1
function Get-AdminReadDescriptor {
    # IU gets read access only behind the matching conditional Deny. Windows
    # includes deny-only group SIDs in Member_of for a Deny ACE.
    param([switch]$Directory)
    if ($Directory) {
        return [Security.AccessControl.RawSecurityDescriptor]::new(
            'O:BAD:P(XD;OICI;FRFX;;;IU;(!(Member_of {SID(BA)})))(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;CI;FRFX;;;IU)(A;OIIO;FR;;;IU)')
    }
    return [Security.AccessControl.RawSecurityDescriptor]::new(
        'O:BAD:P(XD;;FRFX;;;IU;(!(Member_of {SID(BA)})))(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;IU)')
}

# DO NOT EDIT HERE - generated from scripts/release/common-functions.ps1
function Test-AdminReadAcl {
    param([Security.AccessControl.RawSecurityDescriptor]$Descriptor, [switch]$Directory)
    $rules = $Descriptor.DiscretionaryAcl
    $expected = (Get-AdminReadDescriptor -Directory:$Directory).DiscretionaryAcl
    if ($null -eq $rules -or $rules.Count -ne $expected.Count) { return $false }

    # Compare binary ACEs including the condition, trustee, mask and propagation
    # flags. Allow order can vary. Only the inherited marker may differ.
    $remaining = [Collections.Generic.HashSet[Security.AccessControl.GenericAce]]::new()
    foreach ($rule in $expected) { [void]$remaining.Add($rule) }
    for ($i = 0; $i -lt $rules.Count; $i++) {
        $ace = $rules[$i].Copy()
        $ace.AceFlags = [int]$ace.AceFlags -band (-bnot [int][Security.AccessControl.AceFlags]::Inherited)
        if ($i -eq 0 -and -not $ace.Equals($expected[0])) { return $false }
        if (-not $remaining.Remove($ace)) { return $false }
    }
    return $true
}

# DO NOT EDIT HERE - generated from scripts/release/common-functions.ps1
function Format-FileAccessMask {
    param([int]$Mask, [switch]$Directory)
    # Generic access bits can survive on inherit-only ACEs such as CREATOR OWNER.
    # Only the file-specific and standard rights belong to FileSystemRights.
    $parts = @()
    if ($Mask -band [int]::MinValue) { $parts += 'GENERIC_READ' }
    if ($Mask -band 0x40000000) { $parts += 'GENERIC_WRITE' }
    if ($Mask -band 0x20000000) { $parts += 'GENERIC_EXECUTE' }
    if ($Mask -band 0x10000000) { $parts += 'GENERIC_ALL' }
    $fileBits = $Mask -band [int][Security.AccessControl.FileSystemRights]::FullControl
    if ($fileBits) {
        $rights = ([Security.AccessControl.FileSystemRights]$fileBits).ToString()
        if ($Directory) {
            $rights = $rights.Replace('AppendData','CreateDirectories').Replace('WriteData','CreateFiles').Replace('ReadData','ListDirectory')
        }
        $parts += $rights
    }
    $other = $Mask -band 0x0FFFFFFF -band (-bnot $fileBits)
    if ($other -or -not $parts.Count) { $parts += '0x{0:X8}' -f $other }
    return $parts -join ', '
}

# DO NOT EDIT HERE - generated from scripts/release/common-functions.ps1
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
    .PARAMETER ForChildDirectory
    Check the parent for a directory repair or exclusive creation. Only a
    drive root has different rights in this role. Never validates the child.
    .PARAMETER VerifiedPaths
    Optional case-sensitive cache for one read-only pass on one computer.
    Start empty and discard it after installing or replacing files.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory=$true)]
        [AllowEmptyString()][AllowNull()][string]$Path,
        [string[]]$AdditionalTrustedSids = @(),
        [ref]$FailureReason,
        [ref]$AclFailurePath,
        [switch]$Directory,
        [switch]$ForChildDirectory,
        [Collections.Generic.HashSet[string]]$VerifiedPaths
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
        # At a drive root, creating siblings cannot replace a directory we
        # validate separately. Never reuse that check for the root or a direct file.
        $aboveDirectory = $parts.Count -gt 1 -or ($Directory -and ($parts.Count -gt 0 -or $ForChildDirectory))
        $rootKey = if ($aboveDirectory) { "A|$root" } else { "D|$root" }
        if ($AdditionalTrustedSids) { $VerifiedPaths = $null }
        if ($null -eq $VerifiedPaths -or -not $VerifiedPaths.Contains($rootKey)) {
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
        }

        [int]$readOnlyMask = [int]::MinValue -bor 0x201200A9

        $current = $root
        for ($i = 0; $i -le $parts.Count; $i++) {
            $isFile = -not $Directory -and $i -eq $parts.Count
            if ($i -gt 0) { $current = [IO.Path]::Combine($current,$parts[$i-1]) }
            $key = if ($isFile) { "F|$current" } elseif ($i -eq 0) { $rootKey } else { "D|$current" }
            if ($null -ne $VerifiedPaths -and $VerifiedPaths.Contains($key)) { continue }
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
            if ($i -eq 0 -and $aboveDirectory) { $allowedMask = $allowedMask -bor 0x6 }

            foreach ($ace in $sd.DiscretionaryAcl) {
                # Check the whole policy even if only an Interactive allow
                # survived, or a callback is marked inherit-only.
                if ($ace -is [Security.AccessControl.QualifiedAce] -and
                    ($ace.IsCallback -or ($ace.AceQualifier -eq 'AccessAllowed' -and
                     $ace.SecurityIdentifier.Value -eq 'S-1-5-4'))) {
                    if (-not (Test-AdminReadAcl -Descriptor $sd -Directory:(-not $isFile))) {
                        throw "Unrecognized conditional or Interactive permissions on '$current'."
                    }
                    break
                }
                if ($ace -isnot [Security.AccessControl.CommonAce]) {
                    throw "Unsupported ACL entry in '$current': $($ace.AceType)"
                }
                if ($ace.AceQualifier -eq 'AccessDenied') { continue }
                if ($ace.AceQualifier -ne 'AccessAllowed') {
                    throw "Unexpected ACL entry in '$current': $($ace.AceType)"
                }

                if ($ace.AceFlags.HasFlag([Security.AccessControl.AceFlags]::InheritOnly)) { continue }
                $sid = $ace.SecurityIdentifier.Value
                if ($sid -in $trustedSids) { continue }

                $unsafeRights = $ace.AccessMask -band (-bnot $allowedMask)
                if ($unsafeRights) {
                    if ($AclFailurePath) { $AclFailurePath.Value = $current }
                    $rights = Format-FileAccessMask $unsafeRights -Directory:(-not $isFile)
                    throw "Unsafe permissions on '$current': SID=$sid, Rights=$rights"
                }
            }

            Write-Verbose "Protected: $current"
            if ($null -ne $VerifiedPaths) { [void]$VerifiedPaths.Add($key) }
        }
        return $true
    } catch {
        if ($FailureReason) { $FailureReason.Value = $_.Exception.Message }
        Write-Verbose "Protection check failed: $($_.Exception.Message)"
        return $false
    }
}

# DO NOT EDIT HERE - generated from scripts/release/common-functions.ps1
function Assert-ProtectedFilePath {
    <#
    .SYNOPSIS
    Stops before using a file or directory with an unsafe path.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [switch]$Directory,
        [Collections.Generic.HashSet[string]]$VerifiedPaths,
        [switch]$ForChildDirectory
    )
    $reason = $null
    if (-not (Test-ProtectedFilePath -Path $Path -Directory:$Directory -ForChildDirectory:$ForChildDirectory -VerifiedPaths $VerifiedPaths -FailureReason ([ref]$reason))) {
        throw "Cannot use '$Path'. $reason"
    }
}

# DO NOT EDIT HERE - generated from scripts/release/common-functions.ps1
function New-ProtectedDirectory {
    <#
    .SYNOPSIS
    Creates missing directories with administrator and SYSTEM access.
    Preserves filtered administrator browsing under a matching parent.
    Checks existing directories without changing their permissions.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Collections.Generic.HashSet[string]]$VerifiedPaths,
        [switch]$RequireNew
    )

    $ErrorActionPreference = 'Stop'
    if ($Path.Length -gt 3) { $Path = $Path.TrimEnd('\') }
    if ($Path -notmatch '^[A-Za-z]:\\' -or $Path.Substring(3) -match '[:/"<>|?*%\x00-\x1f]|[. ](\\|$)' -or
        [IO.Path]::GetFullPath($Path) -ne $Path) {
        throw "Expected a canonical absolute local path: $Path"
    }
    $directory = [IO.DirectoryInfo]::new($Path)
    if ($RequireNew -or -not $directory.Exists) {
        if (-not $directory.Parent) { throw "Cannot create drive root '$Path'." }
        if ($directory.Parent.Parent) {
            New-ProtectedDirectory -Path $directory.Parent.FullName -VerifiedPaths $VerifiedPaths
        } else {
            Assert-ProtectedFilePath -Path $directory.Parent.FullName -Directory -ForChildDirectory -VerifiedPaths $VerifiedPaths
        }

        # Set the protected DACL at creation, before writing anything inside.
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $parentAcl = Get-Acl -LiteralPath $directory.Parent.FullName
        $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($parentAcl.GetSecurityDescriptorBinaryForm(), 0)
        if (Test-AdminReadAcl $descriptor -Directory) {
            $acl.SetSecurityDescriptorSddlForm((Get-AdminReadDescriptor -Directory).GetSddlForm('Owner,Access'))
        } else {
            $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)')
        }
        # DirectoryInfo.Create silently accepts a concurrent creator. Create
        # only this leaf, with its ACL, and fail even on ERROR_ALREADY_EXISTS.
        if (-not ('ProtectedDirectoryNative' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class ProtectedDirectoryNative {
    [StructLayout(LayoutKind.Sequential)]
    struct SecurityAttributes {
        public int Length;
        public IntPtr Descriptor;
        public int InheritHandle;
    }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true, ExactSpelling=true)]
    static extern bool CreateDirectoryW(string path, ref SecurityAttributes attributes);

    public static void Create(string path, byte[] descriptor) {
        var pinned = GCHandle.Alloc(descriptor, GCHandleType.Pinned);
        try {
            var attributes = new SecurityAttributes {
                Length = Marshal.SizeOf(typeof(SecurityAttributes)),
                Descriptor = pinned.AddrOfPinnedObject()
            };
            if (!CreateDirectoryW(path, ref attributes)) {
                int code = Marshal.GetLastWin32Error();
                throw new Win32Exception(code, path + " (Win32 " + code + "): " + new Win32Exception(code).Message);
            }
        } finally { pinned.Free(); }
    }
}
'@
        }
        [ProtectedDirectoryNative]::Create($directory.FullName, $acl.GetSecurityDescriptorBinaryForm())
        if ($null -ne $VerifiedPaths) { [void]$VerifiedPaths.Remove("D|$($directory.FullName)") }
    }

    $reason = $null
    if (-not (Test-ProtectedFilePath -Path $directory.FullName -Directory -VerifiedPaths $VerifiedPaths -FailureReason ([ref]$reason))) {
        throw "Cannot use directory '$Path'. $reason"
    }
}

# DO NOT EDIT HERE - generated from scripts/release/common-functions.ps1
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

# DO NOT EDIT HERE - generated from scripts/release/common-functions.ps1
function Get-PathProtectionSource {
    param([switch]$Health)
    # Transfer the already loaded checks to a worker or remote runspace.
    $names = 'Get-AdminReadDescriptor','Test-AdminReadAcl','Format-FileAccessMask','Test-ProtectedFilePath','Assert-ProtectedFilePath','New-ProtectedDirectory'
    if ($Health) {
        $names += 'Test-PrivilegedProcess','Assert-HealthScriptPath','Initialize-GchAclNative','Get-GchAclState',
            'Save-GchAclBackup','Invoke-PathSecurityPlan','Repair-GchITDirectory'
    }
    $definitions = foreach ($name in $names) {
        (Get-Command -CommandType Function -Name $name -ErrorAction Stop).ScriptBlock.Ast.Extent.Text
    }
    return ($definitions -join [Environment]::NewLine)
}
#endregion Generated functions

function Invoke-DetachedScriptLocally {
<#
.SYNOPSIS
Runs a PowerShell script in the background as SYSTEM user.

.DESCRIPTION
The script runs elevated as a scheduled task under the local SYSTEM account, 
and does not depend on the current terminal staying open or the user staying 
logged-in. Note: SYSTEM has very limited network access. In many environments, 
it cannot access normal user-mapped drives, user profile locations, remote 
file shares, SharePoint/OneDrive sync paths owned by a user, or network 
resources that require the user's credentials.

.PARAMETER ScriptPath
The local .ps1 file and its parent directories must be protected from untrusted changes.

.PARAMETER ArgumentList
Optional arguments to pass to the script.

.PARAMETER LogPath
Optional path for redirected script output. If omitted, a log file is created
under Program Files\TempForDetachedScripts\Logs.

.EXAMPLE
Invoke-DetachedScriptLocally -ScriptPath 'C:\Scripts\Foo.ps1'

.EXAMPLE
Invoke-DetachedScriptLocally -ScriptPath 'C:\Scripts\Foo.ps1' -ArgumentList 'server01', 'full'

Runs the script as SYSTEM and passes two arguments.

.EXAMPLE
Invoke-DetachedScriptLocally -ScriptPath 'C:\Scripts\Foo.ps1' -LogPath 'C:\IT\log\Foo.log' -Verbose

Runs the script as SYSTEM and writes verbose messages about cleanup of old idle
tasks.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string] $ScriptPath,

        [string[]] $ArgumentList,

        [string] $LogPath,

        [switch] $UsePowerShell7
    )

    $rootFolder = '\TempForDetachedScripts\'

    $resolvedScript = (Resolve-Path -LiteralPath $ScriptPath -ErrorAction Stop).ProviderPath
    $reason = $null
    if (-not (Test-ProtectedFilePath -Path $resolvedScript -FailureReason ([ref]$reason))) {
        throw "Refusing to schedule '$resolvedScript' as SYSTEM. $reason"
    }
    $scriptBaseName = [IO.Path]::GetFileNameWithoutExtension($resolvedScript)
    $randomHex = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $TaskName = "$scriptBaseName-$randomHex"

    if ([string]::IsNullOrWhiteSpace($LogPath)) {
        $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
        $logs = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'TempForDetachedScripts\Logs'
        $LogPath = Join-Path $logs "$scriptBaseName-$stamp-$randomHex.log"
    }

    New-ProtectedDirectory -Path ([IO.Path]::GetDirectoryName($LogPath))
    if (Test-Path -LiteralPath $LogPath) { Assert-ProtectedFilePath $LogPath }
    $exe = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
    if ($UsePowerShell7) {
        $exe = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'PowerShell\7\pwsh.exe'
    }
    Assert-ProtectedFilePath $exe

    $quotedScript = '"' + $resolvedScript.Replace('"', '\"') + '"'
    $quotedLog = '"' + $LogPath.Replace('"', '\"') + '"'

    $args = @(
        '-NoProfile'
        '-ExecutionPolicy', 'Bypass'
        '-File', $quotedScript
    )

    if ($ArgumentList) {
        foreach ($arg in $ArgumentList) {
            $args += '"' + $arg.Replace('"', '\"') + '"'
        }
    }

    $taskArgs = ($args -join ' ') + " *> $quotedLog"

    $action = New-ScheduledTaskAction -Execute $exe -Argument $taskArgs

    $principal = New-ScheduledTaskPrincipal `
        -UserId 'SYSTEM' `
        -LogonType ServiceAccount `
        -RunLevel Highest

    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero)

    Register-ScheduledTask `
        -TaskPath $rootFolder `
        -TaskName $TaskName `
        -Action $action `
        -Principal $principal `
        -Settings $settings `
        -Force -ErrorAction Stop | Out-Null

    Start-ScheduledTask -TaskPath $rootFolder -TaskName $TaskName

    Write-Verbose "Deleting idle scheduled tasks under TaskPath '$rootFolder'. The newly created task '$TaskName' is excluded from this cleanup."

    $idleTasks = Get-ScheduledTask -TaskPath $rootFolder -ErrorAction SilentlyContinue |
        Where-Object {
            $_.TaskName -ne $TaskName -and
            $_.State -ne 'Running' -and
            $_.State -ne 'Queued'
        }

    foreach ($task in $idleTasks) {
        Write-Verbose "Deleting idle scheduled task '$($task.TaskPath)$($task.TaskName)' with state '$($task.State)'."

        Unregister-ScheduledTask `
            -TaskPath $task.TaskPath `
            -TaskName $task.TaskName `
            -Confirm:$false
    }

    [pscustomobject]@{
        TaskPath   = $rootFolder
        TaskName   = $TaskName
        FullName   = "$rootFolder$TaskName"
        ScriptPath = $resolvedScript
        LogPath    = $LogPath
        PowerShell = $exe
        RunAs      = 'SYSTEM'
        RunLevel   = 'Highest'
    }
}

function Invoke-DetachedPSScript {
<#
.SYNOPSIS
Executes a PowerShell script locally or on a remote host as a detached process.

.DESCRIPTION
If Computer refers to the local machine, the script is executed through
Invoke-DetachedScriptLocally. This means that:
the script runs elevated as a scheduled task under the local SYSTEM account, 
and does not depend on the current terminal staying open or the user staying 
logged-in. Note: SYSTEM has very limited network access. In many environments, 
it cannot access normal user-mapped drives, user profile locations, remote 
file shares, SharePoint/OneDrive sync paths owned by a user, or network 
resources that require the user's credentials.

If Computer refers to a remote machine, the script is copied if needed and then
started remotely through CIM/WMI using Win32_Process.Create. Again the script 
does not depend on the current terminal staying open or the user staying 
logged-in or even the controller-computer being powered-on. This method also
avoids leaving a disconnected PowerShell remoting session after execution 
completes.

.PARAMETER Script
Path to a .ps1 script. 

.PARAMETER ScriptBlock
For local execution, it is written to:
%ProgramFiles%\TempForDetachedScripts\Scripts

For remote execution, it is written directly into the protected script folder on the target.

.PARAMETER LogFile
Optional log file path. For local execution, if omitted, a log file is created
under:
%ProgramFiles%\TempForDetachedScripts\Logs

For remote execution, if supplied, Start-Transcript is used on the remote host.

.OUTPUTS
For local execution, returns task information from Invoke-DetachedScriptLocally
plus ComputerName, Status, and ExecutionMode.

For remote execution, returns a PSCustomObject with:
ComputerName, ProcessId, ReturnValue, Status, and ExecutionPath.
#>
    [CmdletBinding(DefaultParameterSetName = 'FilePath')]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Computer,

        [Parameter(Mandatory = $true, ParameterSetName = 'FilePath')]
        [ValidateNotNullOrEmpty()]
        [string] $Script,

        [Parameter(Mandatory = $true, ParameterSetName = 'ScriptBlock')]
        [ValidateNotNull()]
        [scriptblock] $ScriptBlock,

        [string] $LogFile
    )

    function Test-IsLocalComputerName {
        param(
            [Parameter(Mandatory = $true)]
            [string] $Name
        )

        $candidate = $Name.Trim().ToLowerInvariant()
        $hostName = [System.Net.Dns]::GetHostName()
        $fqdn = ([System.Net.Dns]::GetHostEntry($hostName)).HostName

        $localNames = @(
            '.',
            'localhost',
            '127.0.0.1',
            '::1',
            $env:COMPUTERNAME,
            $hostName,
            $fqdn
        ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
            ForEach-Object { $_.ToLowerInvariant() }

        $localNames -contains $candidate
    }

    $wmiReturnCodes = @{
        0  = 'Successful completion'
        2  = 'Access denied'
        3  = 'Insufficient privilege'
        8  = 'Unknown failure'
        9  = 'Path not found'
        21 = 'Invalid parameter'
    }

    $tempFilePrefix = 'InvokeDetachedPSScript_AutoGenerated_'

    if (Test-IsLocalComputerName -Name $Computer) {
        Write-Verbose "Computer '$Computer' is local. Using Invoke-DetachedScriptLocally."

        $baseDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'TempForDetachedScripts'

        if ($PSCmdlet.ParameterSetName -eq 'ScriptBlock') {
            $scriptTempDir = Join-Path $baseDir 'Scripts'
            New-ProtectedDirectory -Path $scriptTempDir
            $cutoffTime = (Get-Date).AddHours(-24)
            Get-ChildItem -LiteralPath $scriptTempDir -Filter "$tempFilePrefix*.ps1" -File -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -lt $cutoffTime -and -not $_.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) } |
                Remove-Item -Force -ErrorAction SilentlyContinue

            $uniqueId = [guid]::NewGuid().ToString('N')
            $tempFileName = "$tempFilePrefix$uniqueId.ps1"
            $localScriptPath = Join-Path $scriptTempDir $tempFileName

            Write-Verbose "Writing ScriptBlock to local SYSTEM-readable temp file: $localScriptPath"
            $ScriptBlock.ToString() | Out-File -LiteralPath $localScriptPath -Encoding UTF8 -NoClobber -ErrorAction Stop
        }
        else {
            $localScriptPath = (Resolve-Path -LiteralPath $Script -ErrorAction Stop).ProviderPath
        }

        $taskResult = Invoke-DetachedScriptLocally -ScriptPath $localScriptPath -LogPath $LogFile

        [pscustomobject]@{
            ComputerName  = $env:COMPUTERNAME
            Status        = 'Success'
            ExecutionMode = 'LocalScheduledTask'
            ExecutionPath = $localScriptPath
            LogPath       = $taskResult.LogPath
            TaskPath      = $taskResult.TaskPath
            TaskName      = $taskResult.TaskName
            FullName      = $taskResult.FullName
            PowerShell    = $taskResult.PowerShell
            RunAs         = $taskResult.RunAs
            RunLevel      = $taskResult.RunLevel
        }

        return
    }

    $checks = Get-PathProtectionSource
    $generated = $PSCmdlet.ParameterSetName -eq 'ScriptBlock'
    $sourceText = $null
    $localScriptPath = $null
    if ($generated) {
        $sourceText = $ScriptBlock.ToString()
    } else {
        $localScriptPath = (Resolve-Path -LiteralPath $Script -ErrorAction Stop).ProviderPath
        Assert-ProtectedFilePath $localScriptPath
    }

    $psSession = New-PSSession -ComputerName $Computer -ErrorAction Stop
    try {
        $remoteScriptPath = Invoke-Command -Session $psSession -ErrorAction Stop -ScriptBlock {
            . ([scriptblock]::Create($using:checks))
            $path = $using:localScriptPath
            if ($using:generated) {
                $dir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'TempForDetachedScripts\Scripts'
                New-ProtectedDirectory $dir
                $prefix = $using:tempFilePrefix
                $cutoff = (Get-Date).AddHours(-24)
                Get-ChildItem -LiteralPath $dir -Filter "$prefix*.ps1" -File |
                    Where-Object { $_.LastWriteTime -lt $cutoff -and -not $_.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) } |
                    Remove-Item -Force -ErrorAction SilentlyContinue
                $path = Join-Path $dir ($prefix + [guid]::NewGuid().ToString('N') + '.ps1')
                $using:sourceText | Out-File -LiteralPath $path -Encoding UTF8 -NoClobber -ErrorAction Stop
            } else {
                New-ProtectedDirectory ([IO.Path]::GetDirectoryName($path))
            }
            $log = $using:LogFile
            if ($log) {
                New-ProtectedDirectory ([IO.Path]::GetDirectoryName($log))
                if (Test-Path -LiteralPath $log) { Assert-ProtectedFilePath $log }
            }
            return $path
        }
        if (-not $generated) {
            $exists = Invoke-Command -Session $psSession -ErrorAction Stop -ScriptBlock {
                Test-Path -LiteralPath $using:remoteScriptPath
            }
            if (-not $exists) {
                Copy-Item -LiteralPath $localScriptPath -Destination $remoteScriptPath -ToSession $psSession -ErrorAction Stop
            }
        }
        Invoke-Command -Session $psSession -ErrorAction Stop -ScriptBlock {
            . ([scriptblock]::Create($using:checks))
            Assert-ProtectedFilePath $using:remoteScriptPath
        }
    } finally {
        Remove-PSSession $psSession -ErrorAction SilentlyContinue
    }

    $cimSession = $null

    try {
        Write-Verbose "Establishing CIM session to execute process on $Computer."
        $cimSession = New-CimSession -ComputerName $Computer -ErrorAction Stop

        $psPath = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'

        $cmd = New-DetachedPSScriptRemoteCommandLine `
            -PowerShellPath $psPath `
            -RemoteScriptPath $remoteScriptPath `
            -LogFile $LogFile

        Write-Verbose "Executing command via WMI: $cmd"

        $r = Invoke-CimMethod -CimSession $cimSession -ClassName Win32_Process -MethodName Create -Arguments @{
            CommandLine = $cmd
        } -ErrorAction Stop

        if ($r.ReturnValue -ne 0) {
            $reason = if ($wmiReturnCodes.ContainsKey([int] $r.ReturnValue)) {
                $wmiReturnCodes[[int] $r.ReturnValue]
            }
            else {
                'Unknown WMI Error'
            }

            throw "Process creation failed. ReturnValue=$($r.ReturnValue) ($reason)."
        }

        if (-not $r.ProcessId) {
            throw 'Process creation failed. No ProcessId was returned by WMI.'
        }

        [pscustomobject]@{
            ComputerName  = $Computer
            ProcessId     = $r.ProcessId
            ReturnValue   = $r.ReturnValue
            Status        = 'Success'
            ExecutionMode = 'RemoteWmiProcess'
            ExecutionPath = $remoteScriptPath
        }
    }
    catch {
        Write-Error "Failed to execute detached process on $($Computer): $_"
    }
    finally {
        if ($null -ne $cimSession) {
            Remove-CimSession $cimSession -ErrorAction SilentlyContinue
        }
    }
}


function Get-ProcessesWithMatchingCommandLine($likeExpression) {
  <#
.DESCRIPTION
List processes with command lines matching a like expression (e.g. "*myScript.ps1*")
.EXAMPLE
Get-ProcessesWithMatchingCommandLine "*myScript.ps1*" 
#>
  Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" `
  | Sort-Object CreationDate `
  | Select-Object ProcessId, CreationDate, CommandLine `
  | Where-Object { $_.commandline -like $likeExpression }
}

<#
.SYNOPSIS
  Tests whether an executable can be resolved either as a full path or via PATH/PATHEXT.

.DESCRIPTION
  Accepts either:
    - A rooted path (e.g. C:\Tools\uchardet or C:\Tools\uchardet.exe), in which case it checks existence and,
      if no extension was given, also tries common executable extensions (.exe/.cmd/.bat/.com).
    - A bare command name (e.g. uchardet), in which case it resolves it the same way PowerShell would when
      launching a process (Get-Command + PATHEXT).
  Returns $true if the executable can be found, otherwise $false.
#>
function Test-ExeFound {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory, Position = 0)][string]$Exe
  )

  if ([string]::IsNullOrWhiteSpace($Exe)) { return $false }
  $x = $Exe.Trim()

  if ([IO.Path]::IsPathRooted($x)) {
    if (Test-Path -LiteralPath $x) { return $true }
    $ext = [IO.Path]::GetExtension($x)
    if ([string]::IsNullOrWhiteSpace($ext)) {
      foreach ($e in @('.exe', '.cmd', '.bat', '.com')) {
        if (Test-Path -LiteralPath ($x + $e)) { return $true }
      }
    }
    return $false
  }

  $c = Get-Command -Name $x -CommandType 'Application' -ErrorAction SilentlyContinue
  if ($c) { return $true }

  $pathext = ($env:PATHEXT -split ';' | Where-Object { $_ } | ForEach-Object { $_.Trim() })
  if ($x -match '\.') { return $false }
  foreach ($e in $pathext) {
    if (Get-Command -Name ($x + $e) -ErrorAction SilentlyContinue) { return $true }
  }
  return $false

}


function Get-TopRamProcess {
    <#
    .SYNOPSIS
    Returns the processes consuming the most resident physical memory.

    .DESCRIPTION
    Returns at least MinProcesses processes, ordered by working-set size.

    Processes continue to be included until their combined working sets reach
    TargetPercentOfUsedRam percent of currently used physical RAM, or until
    MaxProcesses processes have been included. Estimated non-process RAM is
    included in the ranking as a synthetic entry named [non-process].

    Command lines are excluded by default because retrieving them requires an
    additional CIM/WMI query. Use IncludeCommandLine when they are required.

    .PARAMETER MinProcesses
    Minimum number of processes to return.

    The default is 10.

    .PARAMETER MaxProcesses
    Maximum number of processes to return, even when the requested RAM target
    has not been reached.

    MaxProcesses cannot be less than MinProcesses.

    The default is 100.

    .PARAMETER TargetPercentOfUsedRam
    Target percentage of currently used physical RAM to cover with the
    cumulative working sets of the returned processes.

    This is a target rather than an exact limit. The final process is included
    in full, so the reported cumulative percentage normally exceeds the
    requested percentage slightly.

    The default is 25.

    .PARAMETER IncludeCommandLine
    Retrieves and returns the command line for each selected process.

    This requires an additional CIM/WMI query and therefore adds work on an
    already stressed system. Command lines may also expose passwords, tokens,
    connection strings, or other sensitive values.

    Some command lines may be unavailable because of permissions, protected
    processes, or processes terminating during collection.

    .OUTPUTS
    PSCustomObject with the following properties:

      PID
      Name
      RAM_MB
      RAM_PercentOfTotal
      RAM_PercentOfUsed
      CumulativeUsedRAMPct
      CommandLine

    CommandLine is null unless IncludeCommandLine is specified.

    .NOTES
    RAM usage is based on each process's working set. A working set represents
    physical pages currently resident for that process, but it can contain
    shared pages such as DLL code. Summing process working sets can therefore
    count the same physical pages more than once. CumulativeUsedRAMPct is an
    approximate diagnostic value and can exceed 100 percent.

    Not all used physical RAM belongs to user-visible processes. Kernel pools,
    drivers, the file cache, modified pages, memory compression, Hyper-V guest
    memory, and other operating-system allocations may consume substantial
    memory. The function estimates that gap as:

      used physical RAM minus the summed working sets of all readable
      processes

    The estimate is exposed as the synthetic [non-process] entry. When summed
    working sets exceed used RAM because of shared pages, the synthetic entry
    is reported as zero.

    Process state can change during collection. A process may terminate after
    it is enumerated, and Windows could theoretically reuse its PID before the
    optional command-line query. Such races cannot be eliminated by a snapshot
    function.

    The function creates and sorts a small object for every process before
    selecting the result set. This is normally minor, but its cost increases on
    systems running unusually large numbers of processes.

    When IncludeCommandLine is used, the additional CIM/WMI query consumes more
    CPU and memory and may involve provider activity at a time when the system
    is already under pressure.

    .EXAMPLE
    Get-TopRamProcess

    Returns at least 10 entries and continues until their combined RAM usage
    approximately covers 25 percent of currently used RAM, up to a maximum of
    100 entries. The ranking may include the synthetic [non-process] entry.

    .EXAMPLE
    Get-TopRamProcess -MinProcesses 5 -MaxProcesses 50 `
        -TargetPercentOfUsedRam 40

    Returns at least 5 and at most 50 processes, targeting approximately
    40 percent of currently used RAM.

    .EXAMPLE
    Get-TopRamProcess -IncludeCommandLine

    Includes process command lines using an additional CIM/WMI query.
    #>

    [CmdletBinding()]
    param(
        [ValidateRange(1, 10000)]
        [int]$MinProcesses = 10,

        [ValidateRange(1, 10000)]
        [int]$MaxProcesses = 100,

        [ValidateRange(0.1, 100)]
        [double]$TargetPercentOfUsedRam = 25,

        [switch]$IncludeCommandLine
    )

    if ($MaxProcesses -lt $MinProcesses) {
        throw 'MaxProcesses cannot be less than MinProcesses.'
    }

    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem `
            -Property TotalVisibleMemorySize, FreePhysicalMemory `
            -ErrorAction Stop
    }
    catch {
        throw "Unable to obtain system memory information: $($_.Exception.Message)"
    }

    $totalRamBytes = [double]$os.TotalVisibleMemorySize * 1KB
    $freeRamBytes = [double]$os.FreePhysicalMemory * 1KB

    if ($totalRamBytes -le 0) {
        throw 'The operating system returned an invalid total RAM value.'
    }

    $usedRamBytes = [double]$totalRamBytes - [double]$freeRamBytes

    if ($usedRamBytes -lt 0) {
        $usedRamBytes = 0.0
    }
    elseif ($usedRamBytes -gt $totalRamBytes) {
        $usedRamBytes = $totalRamBytes
    }

    $targetRamBytes = (
        $usedRamBytes *
        ($TargetPercentOfUsedRam / 100)
    )

    $unreadableProcessCount = 0

    $processes = @(
        Get-Process -ErrorAction SilentlyContinue |
            ForEach-Object {
                $process = $_

                try {
                    [pscustomobject]@{
                        PID      = [int]$process.Id
                        Name     = [string]$process.ProcessName
                        RamBytes = [int64]$process.WorkingSet64
                    }
                }
                catch {
                    $unreadableProcessCount++
                }
                finally {
                    $process.Dispose()
                }
            } |
            Sort-Object -Property RamBytes -Descending
    )

    $summedProcessRamBytes = (
        $processes |
            Measure-Object -Property RamBytes -Sum
    ).Sum

    if ($null -eq $summedProcessRamBytes) {
        $summedProcessRamBytes = 0.0
    }

    $nonProcessRamBytes = $usedRamBytes - [double]$summedProcessRamBytes

    if ($nonProcessRamBytes -lt 0) {
        $nonProcessRamBytes = 0.0
    }

    $processes = @(
        $processes + [pscustomobject]@{
            PID      = -1
            Name     = '[non-process]'
            RamBytes = [int64][math]::Round($nonProcessRamBytes)
        } |
            Sort-Object -Property RamBytes -Descending
    )

    if ($unreadableProcessCount -gt 0) {
        Write-Verbose (
            "$unreadableProcessCount process(es) exited or could not be read."
        )
    }

    $selected = New-Object 'System.Collections.Generic.List[object]'
    $selectedRamBytes = 0.0

    foreach ($process in $processes) {
        if ($selected.Count -ge $MaxProcesses) {
            break
        }

        [void]$selected.Add($process)
        $selectedRamBytes += $process.RamBytes

        if (
            $selected.Count -ge $MinProcesses -and
            $selectedRamBytes -ge $targetRamBytes
        ) {
            break
        }
    }

    $processes = $null
    $commandLines = @{}

    if ($IncludeCommandLine -and $selected.Count -gt 0) {
        $filter = (
            $selected |
                ForEach-Object {
                    "ProcessId = $($_.PID)"
                }
        ) -join ' OR '

        try {
            Get-CimInstance -ClassName Win32_Process `
                -Filter $filter `
                -Property ProcessId, CommandLine `
                -ErrorAction Stop |
                ForEach-Object {
                    $commandLines[[int]$_.ProcessId] = $_.CommandLine
                }
        }
        catch {
            Write-Verbose (
                "Unable to retrieve command lines: $($_.Exception.Message)"
            )
        }
    }

    if ($selectedRamBytes -lt $targetRamBytes) {
        $coveredPercent = if ($usedRamBytes -gt 0) {
            $selectedRamBytes / $usedRamBytes * 100
        }
        else {
            0
        }

        Write-Verbose (
            'The approximate target was not reached. ' +
            "Returned $($selected.Count) entr$(if ($selected.Count -eq 1) { 'y' } else { 'ies' }), covering " +
            "$([math]::Round($coveredPercent, 1))% of used RAM by measured " +
            'RAM usage. MaxProcesses may be the cause.'
        )
    }

    $cumulativeRamBytes = 0.0

    foreach ($process in $selected) {
        $cumulativeRamBytes += $process.RamBytes

        [pscustomobject][ordered]@{
            PID                  = $process.PID
            Name                 = $process.Name
            RAM_MB               = [math]::Round(
                $process.RamBytes / 1MB,
                1
            )
            RAM_PercentOfTotal   = [math]::Round(
                $process.RamBytes / $totalRamBytes * 100,
                2
            )
            RAM_PercentOfUsed    = if ($usedRamBytes -gt 0) {
                [math]::Round(
                    $process.RamBytes / $usedRamBytes * 100,
                    2
                )
            }
            else {
                0
            }
            CumulativeUsedRAMPct = if ($usedRamBytes -gt 0) {
                [math]::Round(
                    $cumulativeRamBytes / $usedRamBytes * 100,
                    2
                )
            }
            else {
                0
            }
            CommandLine          = if ($IncludeCommandLine) {
                $commandLines[$process.PID]
            }
            else {
                $null
            }
        }
    }
}
