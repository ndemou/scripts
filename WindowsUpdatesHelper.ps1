<#
.SYNOPSIS
Lists pending Windows Updates, installs updates, or shows update history using the WUA COM API.

.DESCRIPTION
Run the script from a permanent, administrator-protected folder on a local fixed NTFS drive.
The post-reboot verification task runs this file as SYSTEM.

Three main modes. Choose one per invocation:

1. STATUS: view update health and pending updates without changing them.
   -Status defaults to Online.
   -Status Offline lists only updates already downloaded, using cached information.
   -Status Online scans the configured update source and lists both downloaded
   updates and updates available for download. Neither downloads update payloads,
   installs updates, or reboots.

2. INSTALL: use -Install to install pending updates already downloaded.
   Add -Download to scan online, download missing updates, and then install them.
   For compatibility, -Download and -Reboot imply -Install.
   -Reboot, -RebootAnyway, and -RebootAt control whether and when to reboot.
   -InstallOptional <UpdateID> installs one optional update by ID.

3. HISTORY: view past update activity.
   -ShowHistory lists recorded update operations and their results, including
   failed attempts. It does not list pending updates, download, install, or reboot.

-ListRecentLogs and -AbortReboot are separate log and reboot-management commands.
With no arguments, the script prints a short usage message and exits.
Detailed arguments and usage examples follow.

.PARAMETER Status
Show whether this computer needs an update or restart and what to do next.
Status defaults to Online, which also checks Microsoft's monthly security baseline.
Add -Debug for the active OS build, CBS verification, and update history details.
Pending update scans time out after 120 seconds online or 30 seconds offline.
Offline uses cached update information and lists
only updates already downloaded. Online scans the configured Windows Update
source (including WSUS when configured) and lists downloaded and undownloaded
updates. The online scan retrieves metadata, not update payloads.
Both modes include optional and interactive updates, excluding installed or
hidden updates. Output objects contain Downloaded, KB, Title, and UpdateID.
Cannot be combined with installation, reboot, history, or log options.

.PARAMETER Install
Install eligible pending updates already downloaded. Add -Download to download
missing updates first. -Download and -Reboot imply -Install for compatibility;
-RebootAnyway, -RebootAt, and internal continuation runs also select installation.
With no installation request, the script prints usage and exits.

.PARAMETER Download
Implies -Install. Perform online scan and download applicable updates that are not yet downloaded, then proceed to install everything downloaded.

.PARAMETER Reboot
Implies -Install. After installation, reboot only if updates require it
(or regardless if -RebootAnyway is also used).

.PARAMETER RebootAt
Implies -Reboot. After installation, schedules one reboot at the next matching
local date and time, only if needed (or regardless with -RebootAnyway).
Syntax: 'HH:mm', optionally followed by WeekDay or MonthDay comparisons joined
with 'and', for example '06:14 and WeekDay=Sunday and MonthDay>14'.
WeekDay supports = and <> with English day names. MonthDay (1-31) supports
=, <>, <, <=, >, >=. Hour and Hour24 are not supported here.
Nonexistent local times during a DST change are skipped; ambiguous local times
use the standard-time occurrence.

The scheduled task issues `shutdown /r /t 60` so it starts the reboot about one
minute later. A missed scheduled minute is skipped without catch-up or retry.
The reboot will be performed even when an intervening manual reboot occurred.
If after the reboot further installation is needed, continuation runs may request
additional reboots independently of the original schedule for up to ONE HOUR after
the initial scheduled time. This deadline is never extended by continuation runs.
Continuation state is only created when requesting a reboot, not while scheduling
it days in advance.
Use -AbortReboot to cancel the future task and any continuation state too.

.PARAMETER Interactive
If specified, the script will include updates flagged as InstallationBehavior.CanRequestUserInput
(Like some drivers/firmware that show GUI prompts and wait for user actions -- e.g. clicking "Accept").
Without this switch, such updates are skipped.
Alias: -CanRequestUserInput

.PARAMETER RebootAnyway
Reboot regardless of whether updates require it (implies -Reboot).
Still subject to -RebootAt when supplied.

.PARAMETER AbortReboot
Abort a reboot initiated by this script and cancel its future reboot and continuation tasks.

.PARAMETER InstallOptional
Installs an optional update (needs the update ID)

.PARAMETER ShowHistory
List Windows Update history (no install/download/reboot) and exit.

.PARAMETER MaxResults
(ShowHistory mode) Maximum number of matching history entries to output. Default: 30. Use 0 to return all matches found (within MaxScanEntries).

.PARAMETER LastDays
(ShowHistory mode) Only include history entries from the last N days.

.PARAMETER IncludeAV
(ShowHistory mode) Include KB2267602 (Defender definitions) entries (excluded by default).

.PARAMETER MaxScanEntries
(ShowHistory mode) Safety cap: maximum number of history rows to scan. Default: 10000.

.PARAMETER ListRecentLogs
List this script's log files and exit. Returns FileInfo objects sorted by LastWriteTime (oldest -> newest; most recent last).
By default it returns the most recent 10 log files.

.PARAMETER ListAll
Used only with -ListRecentLogs. If specified, returns all log files that can be found (instead of only the most recent 10).

.EXAMPLE
# List already downloaded pending updates without installing them:
.\WindowsUpdatesHelper.ps1 -Status Offline

.EXAMPLE
# Scan online and list pending updates with their download state:
.\WindowsUpdatesHelper.ps1 -Status Online

.EXAMPLE
# Install any already downloaded updates and reboot if needed:
.\WindowsUpdatesHelper.ps1 -Install -Reboot

.EXAMPLE
# Download, Install and if needed reboot:
.\WindowsUpdatesHelper.ps1 -Install -Download -Reboot

.EXAMPLE
# Compatibility: -Download and -Reboot imply -Install:
.\WindowsUpdatesHelper.ps1 -Download -Reboot

.EXAMPLE
# Compatibility: -Download alone downloads and installs:
.\WindowsUpdatesHelper.ps1 -Download

.EXAMPLE
# Download, Install and reboot regardless of whether updates require it:
.\WindowsUpdatesHelper.ps1 -Install -Download -Reboot -RebootAnyway

.EXAMPLE
.\WindowsUpdatesHelper.ps1 -Install -Download -RebootAt "06:14"

.EXAMPLE
.\WindowsUpdatesHelper.ps1 -Install -Download -RebootAt "06:14 and WeekDay=Sunday and MonthDay>14"

.EXAMPLE
# Show latest Windows Update history entries:
.\WindowsUpdatesHelper.ps1 -ShowHistory

.EXAMPLE
# Show latest Windows Update history entries, include AV updates:
.\WindowsUpdatesHelper.ps1 -ShowHistory -LastDays 14 -IncludeAV

.EXAMPLE
# List the most recent 10 log files created by this script (most recent last):
.\WindowsUpdatesHelper.ps1 -ListRecentLogs

.EXAMPLE
The fastest way to bring a new installation up-to-date:
**CAUTION**: WILL REBOOT WITHOUT WAITING / WITHOUT ASKING
```
# Download & first run 
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Unrestricted -Force
$p="C:\it\bin";mkdir $p -force >$null
$f="WindowsUpdatesHelper.ps1";iwr -useb https://wiki.enlogic.gr/pub/KnowledgeBase/PublicFiles/$f -OutFile $p\$f
& C:\it\bin\WindowsUpdatesHelper.ps1 -Install -Download -Reboot

# 2nd Run (REPEAT UNTIL YOU GET 0 Updates Found)
& c:\it\bin\WindowsUpdatesHelper.ps1 -Install -Download -Reboot -Interactive
# It will also install updates that MAY ask you to accept EULAs or make choices
```
.EXAMPLE
# Display the logs from the last 10 executions of this script
& c:\it\bin\WindowsUpdatesHelper.ps1 -ListRecentLogs | %{cat $_.fullname|sls -NotMatch '^(Machine|Host Application|Process ID|Log file|Configuration Name|Username|End time|[A-Z][a-z]*(Versions?|Edition)): '} 

.EXAMPLE
**CAUTION**: An unfortunate side-effect of this script is that the updates
it installs are not visible in the GUI (Settings -> Windows Updates). 
The only way to view them:
```
& c:\it\bin\WindowsUpdatesHelper.ps1 -ShowHistory | ft 
# You may add -IncludeAV if you want to also view (the very frequent) Antivirus udpates
```

---

.PARAMETER XXX_ResumeAfterReboot
DO NOT USE THIS SWITCH. It is used INTERNALLY to continue installations after a reboot.

.PARAMETER XXX_RebootNow
DO NOT USE THIS SWITCH. It is used INTERNALLY to force a reboot.

.PARAMETER XXX_RebootArmedAt
DO NOT USE THIS SWITCH. It is used INTERNALLY to avoid rebooting if a reboot already occured after this time.

.PARAMETER XXX_ScheduledRebootAt
INTERNAL: the chosen instant for a one-shot -RebootAt task.

.PARAMETER XXX_ContinueAfterReboot
INTERNAL: prepare continuation only when the scheduled reboot is requested.

.PARAMETER XXX_RebootAtUntil
INTERNAL: the original, fixed one-hour deadline for -RebootAt continuations.

.NOTES
## Regarding Robustness
 - Service start is retried up to 3x with exponential delays (5s, 10s, 20s) before failing.
 - Pending reboot detection uses WU `RebootRequired` and CBS `RebootPending`.
 - Post-download refresh search has a catch/fallback: if the refresh search throws, proceeds using the initial search results (with a warning).
 - Uses only supported, inbox components (no extra modules, no `UsoClient`, PS 5.1-safe syntax).
 - The 60-second shutdown countdown implies /f. Immediate -Reboot mode
   retains a second attempt after five minutes; -RebootAt has no forced fallback.

When some updates succeed and others fail or report errors, the script recommends
another install run if WUA requests a reboot or Windows newly reports one pending.
If the script initiates that reboot, it can schedule a startup task to retry installation.

## Logging
Logs everything to `WindowsUpdateHelper-YYYY-MM-DD.log`
  1. If C:\IT\LOG exists, log is created there.
  2. Else if C:\IT\LOGS exists, there.
  3. Else in the system temp folder.
#>

<#
=== TODO ===
 * Interactive updates should be defered as long as possible:
Without -Reboot:
    We should first try to install everything that is
    Non-interactive, then try to install interactive ones.
With -Reboot:
    We should first try to install everything that is
    Non-interactive, reboot as necessary, then try to install
    interactive ones then again reboot as necessary.
    (For the moment I have logic that never reboots a 2nd time
    I must adjust it for this case)

 * Detect if another version of this script is already running
   Notify user accordingly

 * React to these access denied errors that are thrown if you run this script from within Enter-PSSession. 
I can probably create a throwaway scheduled task that will execute the script with the same arguments.

Downloading 1 update(s)...
Access is denied. (Exception from HRESULT: 0x80070005 (E_ACCESSDENIED))
    + CategoryInfo          : OperationStopped: (:) [WindowsUpdatesHelper.ps1], UnauthorizedAccessException
    + FullyQualifiedErrorId : System.UnauthorizedAccessException,WindowsUpdatesHelper.ps1

Installing 1 normal update(s) as a batch...
Access is denied. (Exception from HRESULT: 0x80070005 (E_ACCESSDENIED))
    + CategoryInfo          : OperationStopped: (:) [WindowsUpdatesHelper.ps1], UnauthorizedAccessException
    + FullyQualifiedErrorId : System.UnauthorizedAccessException,WindowsUpdatesHelper.ps1
#>
[CmdletBinding(PositionalBinding=$false, DefaultParameterSetName='Install')]
param(
    [Parameter(ParameterSetName='Install')][switch]$Install,
    [Parameter(ParameterSetName='Install')][switch]$Download,
    [Parameter(ParameterSetName='Install')][switch]$Reboot,
    [Parameter(ParameterSetName='Install')][switch]$RebootAnyway,
    [Parameter(ParameterSetName='Install')][AllowEmptyString()][string]$RebootAt,
    [Parameter(ParameterSetName='Install')][datetimeoffset]$XXX_RebootAtUntil = [datetimeoffset]::MinValue,
    [Parameter(ParameterSetName='Install')][Alias('CanRequestUserInput')][switch]$Interactive,
    [Parameter(ParameterSetName='Install')][switch]$XXX_ResumeAfterReboot,

    [Parameter(ParameterSetName='VerifyCumulative', Mandatory=$true)][switch]$XXX_VerifyCumulativeAfterReboot,

    [Parameter(ParameterSetName='Status', Mandatory=$true)][switch]$Status,
    [Parameter(ParameterSetName='Status', Position=0)][ValidateSet('Offline','Online')][string]$StatusMode = 'Online',

    [Parameter(ParameterSetName='StatusScan', Mandatory=$true)][ValidateSet('Offline','Online')][string]$XXX_StatusScan,
    [Parameter(ParameterSetName='StatusScan')][switch]$XXX_StatusTrace,

    [Parameter(ParameterSetName='History', Mandatory=$true)][switch]$ShowHistory,
    [Parameter(ParameterSetName='History')][int]$MaxResults = 30,
    [Parameter(ParameterSetName='History')][int]$LastDays,
    [Parameter(ParameterSetName='History')][switch]$IncludeAV,
    [Parameter(ParameterSetName='History')][int]$MaxScanEntries = 10000,

    [Parameter(ParameterSetName='Logs', Mandatory=$true)][switch]$ListRecentLogs,
    [Parameter(ParameterSetName='Logs')][switch]$ListAll,
    
    [Parameter(ParameterSetName='Special')][switch]$XXX_RebootNow,
    [Parameter(ParameterSetName='Special')][string]$XXX_RebootArmedAt,
    [Parameter(ParameterSetName='Special')][datetimeoffset]$XXX_ScheduledRebootAt = [datetimeoffset]::MinValue,
    [Parameter(ParameterSetName='Special')][switch]$XXX_ContinueAfterReboot,
	
	[Parameter(ParameterSetName='InstallOptional')][string]$InstallOptional,
    
    [Parameter(ParameterSetName='AbortReboot')][switch]$AbortReboot
)

# -------------------------------------------------------------------------------------------------
# START
#       Generic Helper Functions
# -------------------------------------------------------------------------------------------------
#region Generated from scripts/release/common-functions.ps1 - do not edit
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
function Show-UnprotectedParentHelp {
    param([string]$Folder)

    # Limit the suggested parent change to ordinary tool folders created under a
    # drive root. Never reset a profile, system directory, or custom subtree.
    $quoted = [Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($Folder)
    $item = Get-Item -LiteralPath $Folder -Force -ErrorAction Stop
    $acl = Get-Acl -LiteralPath $Folder -ErrorAction Stop
    # Match the default inherited drive permissions before offering a repair.
    # The last ACE is inherit-only. Keep it for siblings such as IT\log and IT\data.
    $defaultAccess = 'D:(A;OICIID;FA;;;BA)(A;OICIID;FA;;;SY)(A;OICIID;0x1200a9;;;BU)(A;ID;0x1301bf;;;AU)(A;OICIIOID;SDGXGWGR;;;AU)'
    if (-not $item.Parent -or $item.Parent.Parent -or
        $item.Name -in 'Windows','Users','ProgramData','Program Files','Program Files (x86)' -or
        ($item.Attributes -band ([IO.FileAttributes]::System -bor [IO.FileAttributes]::ReparsePoint)) -or
        $acl.GetSecurityDescriptorSddlForm('Access') -ne $defaultAccess) {
        Write-Host 'Review the owner and permissions with an administrator before changing this parent.'
        Write-Host "Get-Acl -LiteralPath '$quoted' | Format-List Owner, AccessToString" -ForegroundColor Cyan
        return
    }

    $original = $acl.GetSecurityDescriptorSddlForm('Owner, Access')
    $proposed = 'O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)(A;OICIIO;SDGXGWGR;;;AU)'
    Write-Host @"

Only use these commands if $Folder is a dedicated administrative tools folder.
They make Administrators the owner, stop inheritance from the drive root, and remove
the default Authenticated Users Modify grant on this folder only. Existing rules
for child folders are preserved. Run in PowerShell as administrator, then retry
the script to check the rest of the path.
"@
    Write-Host @"

& {
    `$ErrorActionPreference = 'Stop'
    `$folder = '$quoted'
    `$sections = [Security.AccessControl.AccessControlSections]'Owner, Access'
    if ((Get-Item -LiteralPath `$folder -Force).Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) { throw 'Folder is a link.' }
    `$acl = Get-Acl -LiteralPath `$folder
    if (`$acl.GetSecurityDescriptorSddlForm(`$sections) -ne '$original') { throw 'Permissions changed. Check the path again.' }
    `$acl.SetSecurityDescriptorSddlForm('$proposed', `$sections)
    Set-Acl -LiteralPath `$folder -AclObject `$acl
}
"@ -ForegroundColor Cyan
}

# DO NOT EDIT HERE - generated from scripts/release/common-functions.ps1
function Show-UnprotectedPathHelp {
    param([string]$Path, [string]$Reason, [string]$AclFailurePath, [switch]$CanPrompt)

    Write-Host @"
This script will NOT run if it's not saved in a secure directory.

  Script: $Path
  Path check: $Reason

You must save it in a folder with tight security rights (only SYSTEM
and BUILTIN\Administrators should have write access). If you don't,
a non-admin user can modify it and gain elevated privileges.
"@ -ForegroundColor White -BackgroundColor DarkRed

    if (-not $CanPrompt) { return }
    Write-Host
    Write-Host '1. Move the script to Program Files'
    $folder = [IO.Path]::GetDirectoryName($Path)
    $parentFailed = $AclFailurePath -and $AclFailurePath -ne $folder -and $AclFailurePath -ne $Path
    if ($parentFailed) {
        Write-Host "2. Review the parent folder that failed the check ($AclFailurePath)"
    } else {
        Write-Host '2. Secure the current folder and script'
    }
    Write-Host
    do {
        try { $choice = Read-Host 'Type 1 or 2 to get help, or press Enter to exit' -ErrorAction Stop }
        catch { return } # Hosts started with -NonInteractive cannot read input.
        if ([string]::IsNullOrWhiteSpace($choice)) { return }
        $choice = $choice.Trim()
    } until ($choice -in '1', '2')

    Write-Host
    if ($choice -eq '2' -and (-not $AclFailurePath -or $AclFailurePath -eq [IO.Path]::GetPathRoot($Path))) {
        Write-Host 'Changing the script folder cannot resolve this check. Review the reported error before retrying.'
        return
    }
    if ($choice -eq '2' -and $parentFailed) {
        Write-Host "Securing $folder alone cannot fix the permissions on $AclFailurePath."
        Write-Host 'Use option 1 for shared, system, or user profile folders.'
        Show-UnprotectedParentHelp -Folder $AclFailurePath
        return
    }
    Write-Host 'Run the following commands in PowerShell as administrator.'
    if ($choice -eq '1') {
        Write-Host 'This creates a new folder and stops if that folder already exists.'
        $steps = @'
    $folder = Join-Path $env:ProgramFiles ([IO.Path]::GetFileNameWithoutExtension($source))
    $null = New-Item -ItemType Directory -Path $folder
    $file = Join-Path $folder ([IO.Path]::GetFileName($source))
'@
    } else {
        Write-Host @'
Use this only for a permanent folder dedicated to this script. The folder permissions
will also apply to contents that inherit them. Every parent must already be protected.
For Downloads, Temp, a user profile, or a shared folder, use option 1.
'@
        $steps = @'
    $file = $source
    $folder = Split-Path -LiteralPath $file
    $directory = Get-Item -LiteralPath $folder -Force
    if (-not $directory.Parent) { throw 'Choose a dedicated folder instead of the drive root.' }
    while ($directory) {
        if ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Choose a path without links or junctions.' }
        $directory = $directory.Parent
    }
'@
    }

    $quotedPath = [Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($Path)
    Write-Host
    $commands = @(
        '& {'
        "    `$ErrorActionPreference = 'Stop'"
        "    `$source = '$quotedPath'"
        '    if ((Get-Item -LiteralPath $source -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw ''Use a regular script file.'' }'
        $steps
        @'

    # Administrators own both objects. Administrators and SYSTEM have full control.
    # Standard users can read and execute. The folder permissions apply to new files.
    $acl = Get-Acl -LiteralPath $folder
    $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FRFX;;;BU)')
    Set-Acl -LiteralPath $folder -AclObject $acl
'@
        # A fresh copy cannot retain writable handles or hard links to the original.
        if ($choice -eq '1') { '    Copy-Item -LiteralPath $source -Destination $file' }
        @'
    $acl = Get-Acl -LiteralPath $file
    $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FRFX;;;BU)')
    Set-Acl -LiteralPath $file -AclObject $acl
'@
        if ($choice -eq '1') { '    Remove-Item -LiteralPath $source' }
        '    Write-Host "Run the script again to check the full path: $file"'
        '}'
    )
    Write-Host ($commands -join [Environment]::NewLine) -ForegroundColor Cyan
}

# DO NOT EDIT HERE - generated from scripts/release/common-functions.ps1
function Test-CanPromptForPath {
    return [Environment]::UserInteractive -and
        -not [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem -and
        $Host.Name -eq 'ConsoleHost' -and -not [Console]::IsInputRedirected -and
        -not ([Environment]::GetCommandLineArgs() -match '^-(?:noni|noninteractive)$')
}
#endregion Generated functions

function Assert-Elevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal $id
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)) {
        throw "Must be run elevated."
    }
}

function Test-IsSystemAccount {
  $id=[Security.Principal.WindowsIdentity]::GetCurrent()
  if($id -and $id.User){ return ($id.User.Value -eq 'S-1-5-18') }
  return $false
}

$pathFailure = $null
$aclFailurePath = $null
if (-not (Test-ProtectedFilePath -Path $PSCommandPath -FailureReason ([ref]$pathFailure) -AclFailurePath ([ref]$aclFailurePath))) {
    $canPrompt = $PSCmdlet.ParameterSetName -ne 'StatusScan' -and (Test-CanPromptForPath)
    Show-UnprotectedPathHelp -Path $PSCommandPath -Reason $pathFailure -AclFailurePath $aclFailurePath -CanPrompt:$canPrompt
    if ($PSCmdlet.ParameterSetName -eq 'StatusScan') { [Console]::Error.WriteLine($pathFailure) }
    exit 1
}

function Test-WuSecurityOrCriticalUpdate($Update) {
    foreach ($category in $Update.Categories) {
        if ($category.CategoryID -in @('0fa1201d-4330-4fa8-8ae9-b877473b6441', 'e6cf1350-c01b-414d-a61f-263d14d133b4')) {
            return $true
        }
    }
    return $false
}

function Get-WuHiddenSecurityWarnings($Searcher) {
    try {
        $result = $Searcher.Search("IsInstalled=0 and IsHidden=1 and Type='Software'")
        Write-WuStatusCheckpoint 'Last completed stage' 'Hidden-update search'
        if ([int]$result.ResultCode -ne 2) {
            throw "Hidden update search returned $($result.ResultCode): $(Get-DescrFromResultCode $result.ResultCode)."
        }
        foreach ($update in $result.Updates) {
            if (Test-WuSecurityOrCriticalUpdate $update) {
                [pscustomobject]@{ Message = "Hidden security or critical update needs review: $($update.Title)"; Detail = $null }
            }
        }
    } catch {
        [pscustomobject]@{ Message = 'Could not check for hidden security or critical updates.'; Detail = $_.Exception.Message }
    }
}

$script:WuCumulativeVerificationKey = 'HKLM:\SOFTWARE\WindowsUpdatesHelper-CumulativeVerification'
$script:WuCumulativeVerificationTask = 'WindowsUpdateHelper-VerifyCumulativeAfterReboot'

function Get-WuCumulativeSystem {
    $os = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
    $boot = (Get-CimInstance -ClassName Win32_OperatingSystem -Property LastBootUpTime -ErrorAction Stop).LastBootUpTime
    [pscustomobject]@{
        Supported = ($os.CurrentBuildNumber -eq '20348' -and $os.InstallationType -like 'Server*' -and
            $os.EditionID -notmatch 'Azure|Turbine|Hotpatch' -and $env:PROCESSOR_ARCHITECTURE -eq 'AMD64')
        Build = "$($os.CurrentBuildNumber).$($os.UBR)"
        BootUtc = $boot.ToUniversalTime().ToString('o')
    }
}

function Get-WuReleaseHistory([string]$Html, [int]$BuildNumber) {
    foreach ($table in [regex]::Matches($Html, '(?is)<table\b[^>]*>.*?</table>')) {
        $headers = @([regex]::Matches($table.Value, '(?is)<th\b[^>]*>(.*?)</th>') | ForEach-Object {
            [Net.WebUtility]::HtmlDecode(($_.Groups[1].Value -replace '<[^>]+>', '')).Trim()
        })
        # Summary and Hotpatch tables use different columns.
        if (($headers -join '|') -ne 'Servicing option|Update type|Availability date|Build|KB article') { continue }
        foreach ($row in [regex]::Matches($table.Value, '(?is)<tr\b[^>]*>(.*?)</tr>')) {
            $cells = @([regex]::Matches($row.Value, '(?is)<td\b[^>]*>(.*?)</td>') | ForEach-Object {
                [Net.WebUtility]::HtmlDecode(($_.Groups[1].Value -replace '<[^>]+>', '')).Trim()
            })
            if ($cells.Count -ne 5 -or $cells[3] -notmatch "^$BuildNumber\.\d+$") { continue }
            [pscustomobject]@{
                ServicingOption = $cells[0]
                UpdateType = $cells[1]
                PublishedDate = $cells[2]
                Build = [version]$cells[3]
                KB = $cells[4]
            }
        }
    }
}

function Get-WuCumulativeAttempts($Updates) {
    $candidates = @($Updates | Where-Object {
        $_.Title -match '\bCumulative Update for (?:Microsoft server operating system version 21H2|Windows Server 2022)\b'
    })
    if ($candidates.Count -eq 0) { return }
    try {
        $system = Get-WuCumulativeSystem
        if (-not $system.Supported) { return }
    } catch {
        Write-Warning "Cumulative verification could not record the starting build and boot time. $($_.Exception.Message)"
        return
    }

    $releases = @()
    try {
        $uri = 'https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info'
        $response = Invoke-WebRequest -Uri $uri -UseBasicParsing -TimeoutSec 15 -ErrorAction Stop
        $releases = @(Get-WuReleaseHistory -Html $response.Content -BuildNumber 20348 | Where-Object {
            $_.ServicingOption -eq 'LTSC' -and $_.UpdateType -match '^\d{4}-\d{2}\s+(?:[A-Z]|OOB)$' -and $_.KB -match '^KB\d+$'
        })
        if ($releases.Count -eq 0) { throw 'No Server 2022 LTSC cumulative builds were found in Microsoft release history.' }
    } catch {
        Write-Warning "Cumulative verification cannot resolve the expected build from Microsoft release history. $($_.Exception.Message)"
    }

    foreach ($update in $candidates) {
        $kbs = @($update.KBArticleIDs | ForEach-Object { "KB$_" })
        $identified = @($releases | Where-Object { $_.KB -in $kbs } | Sort-Object KB, Build -Unique)
        $expected = if ($identified.Count -eq 1) { $identified[0].Build.ToString() } else { $null }
        [pscustomobject]@{
            RecordId = 'Attempt_' + [guid]::NewGuid().ToString('N')
            StartedUtc = [datetime]::UtcNow.ToString('o')
            KB = if ($identified.Count -eq 1) { $identified[0].KB } elseif ($kbs.Count) { $kbs -join ', ' } else { 'Unknown KB' }
            UpdateId = [string]$update.Identity.UpdateID
            Revision = [string]$update.Identity.RevisionNumber
            BeforeBuild = $system.Build
            BeforeBootUtc = $system.BootUtc
            ExpectedBuild = $expected
            WuaResult = $null
            WuaHResult = $null
            RequiresReboot = $false
            State = 'AwaitingVerification'
            Explanation = 'Waiting for build and CBS verification.'
            CheckedUtc = $null
            ObservedBuild = $null
            ObservedBootUtc = $null
            CbsEvidence = $null
        }
    }
}

function Read-WuCumulativeAttempts {
    if (-not (Test-Path -LiteralPath $script:WuCumulativeVerificationKey)) { return }
    $key = Get-ItemProperty -LiteralPath $script:WuCumulativeVerificationKey -ErrorAction Stop
    foreach ($entry in $key.PSObject.Properties | Where-Object Name -match '^Attempt_[a-f0-9]{32}$') {
        try { ConvertFrom-Json -InputObject $entry.Value -ErrorAction Stop }
        catch { Write-Warning "A cumulative verification record ($($entry.Name)) could not be read. $($_.Exception.Message)" }
    }
}

function Save-WuCumulativeAttempt($Attempt) {
    if (-not (Test-Path -LiteralPath $script:WuCumulativeVerificationKey)) {
        $null = New-Item -Path $script:WuCumulativeVerificationKey -Force -ErrorAction Stop
    }
    $json = ConvertTo-Json -InputObject $Attempt -Depth 3 -Compress
    $null = New-ItemProperty -LiteralPath $script:WuCumulativeVerificationKey -Name $Attempt.RecordId -Value $json -PropertyType String -Force -ErrorAction Stop
}

function Register-WuCumulativeVerificationTask([string]$ScriptPath) {
    if (Get-ScheduledTask -TaskPath '\' -TaskName $script:WuCumulativeVerificationTask -ErrorAction SilentlyContinue) { return }
    if (-not $ScriptPath -or -not (Test-Path -LiteralPath $ScriptPath -PathType Leaf)) { throw 'The Helper script path is unavailable.' }
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $argsText = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -XXX_VerifyCumulativeAfterReboot' -f $ScriptPath
    $action = New-ScheduledTaskAction -Execute $exe -Argument $argsText
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 8)
    $null = Register-ScheduledTask -TaskPath '\' -TaskName $script:WuCumulativeVerificationTask -Action $action -Trigger $trigger -Principal $principal -Settings $settings -ErrorAction Stop
}

function Get-WuCbsCumulativePackages {
    foreach ($package in Get-WindowsPackage -Online -ErrorAction Stop) {
        if ($package.PackageName -match '^Package_for_RollupFix~[^~]+~amd64~~(?<Build>20348\.\d+)\.\d+\.\d+$') {
            [pscustomobject]@{ Build = $Matches.Build; State = [string]$package.PackageState; Name = $package.PackageName }
        }
    }
}

function Set-WuCumulativeEvidence($Attempt, $System, [array]$Packages, [string]$InventoryError) {
    $Attempt.CheckedUtc = [datetime]::UtcNow.ToString('o')
    $Attempt.ObservedBuild = $System.Build
    $Attempt.ObservedBootUtc = $System.BootUtc
    $matching = @($Packages | Where-Object { $_.Build -eq $Attempt.ExpectedBuild })
    $active = $Packages | Where-Object { $_.Build -eq $System.Build -and $_.State -eq 'Installed' } | Select-Object -First 1
    $Attempt.CbsEvidence = if ($matching.Count) {
        ($matching | ForEach-Object { "$($_.State) ($($_.Name))" }) -join '; '
    } elseif ($InventoryError) { 'CBS inventory unavailable.' } else { 'Expected cumulative package absent from CBS.' }

    if (-not $Attempt.ExpectedBuild) {
        $Attempt.State = 'Unverified'
        $Attempt.Explanation = 'The update could not be mapped to an exact OS build using Microsoft release history.'
    } elseif ($InventoryError) {
        $Attempt.State = 'AwaitingVerification'
        $Attempt.Explanation = "CBS inventory could not be read. $InventoryError"
    } elseif (-not $System.Supported) {
        $Attempt.State = 'Unverified'
        $Attempt.Explanation = 'The running OS is outside the supported Server 2022 x64 LTSC servicing branch.'
    } elseif ($active -and $System.Build -eq $Attempt.ExpectedBuild) {
        $Attempt.State = 'VerifiedInstalled'
        $Attempt.Explanation = 'The expected build is active and its matching cumulative CBS package is Installed.'
    } elseif ($active -and [version]$System.Build -gt [version]$Attempt.ExpectedBuild) {
        $Attempt.State = 'CoveredByNewerCumulative'
        $Attempt.Explanation = "The active build belongs to a newer installed Server 2022 LTSC cumulative package ($($active.Name)). The requested security level is covered."
    } elseif ($matching | Where-Object State -eq 'InstallPending') {
        $Attempt.State = 'AwaitingVerification'
        $Attempt.Explanation = 'CBS still reports InstallPending and the active build is not confirmed.'
    } else {
        $Attempt.State = 'Unverified'
        $Attempt.Explanation = 'The running build and installed CBS cumulative package do not confirm the expected update.'
    }
}

function Write-WuCumulativeAttemptStatus($Attempt, [switch]$Diagnostic) {
    $style = if ($Diagnostic) { @{ ForegroundColor = 'Gray' } } else { @{} }
    Write-Host "  Tracked cumulative attempt  $($Attempt.KB) ($($Attempt.State))" @style
    Write-Host "    Attempt started (UTC)      $($Attempt.StartedUtc)" @style
    Write-Host "    Windows Update Agent      $($Attempt.WuaResult), HRESULT $($Attempt.WuaHResult), reboot required $($Attempt.RequiresReboot)" @style
    Write-Host "    Build before install       $($Attempt.BeforeBuild)" @style
    Write-Host "    Boot before install (UTC) $($Attempt.BeforeBootUtc)" @style
    $expected = if ($Attempt.ExpectedBuild) { $Attempt.ExpectedBuild } else { 'Unavailable from Microsoft release history' }
    Write-Host "    Expected active build     $expected" @style
    if ($Attempt.CheckedUtc) {
        Write-Host "    Verification time (UTC)   $($Attempt.CheckedUtc)" @style
        Write-Host "    Build at verification     $($Attempt.ObservedBuild)" @style
        Write-Host "    Boot at verification (UTC) $($Attempt.ObservedBootUtc)" @style
        Write-Host "    CBS at verification       $($Attempt.CbsEvidence)" @style
    }
    Write-Host "    Verification explanation  $($Attempt.Explanation)" @style
}

function Invoke-WuCumulativeVerification([switch]$WaitForServicing) {
    $mutex = [Threading.Mutex]::new($false, 'Global\WindowsUpdateHelper-CumulativeVerification')
    $owns = $false
    try {
        try { $owns = $mutex.WaitOne([TimeSpan]::FromMinutes(4)) }
        catch [Threading.AbandonedMutexException] { $owns = $true }
        if (-not $owns) { Write-Warning 'Another process is still verifying cumulative updates.'; return }

        $pending = @(Read-WuCumulativeAttempts | Where-Object State -in @('AwaitingReboot','AwaitingVerification'))
        if ($pending.Count -eq 0) { return }
        $system = Get-WuCumulativeSystem
        $ready = @($pending | Where-Object { -not $_.RequiresReboot -or $_.BeforeBootUtc -ne $system.BootUtc })
        if ($ready.Count -eq 0) { return }

        $tries = if ($WaitForServicing) { 5 } else { 1 }
        for ($i = 1; $i -le $tries; $i++) {
            $packages = @()
            $inventoryError = $null
            try { $packages = @(Get-WuCbsCumulativePackages) }
            catch { $inventoryError = $_.Exception.Message }
            foreach ($attempt in $ready) {
                Set-WuCumulativeEvidence $attempt $system $packages $inventoryError
            }
            $unconfirmed = @($ready | Where-Object { $_.ExpectedBuild -and $_.State -in @('Unverified','AwaitingVerification') })
            if ($unconfirmed.Count -eq 0 -or $i -eq $tries) { break }
            Start-Sleep -Seconds 15
            $system = Get-WuCumulativeSystem
        }
        foreach ($attempt in $ready) {
            Save-WuCumulativeAttempt $attempt
            Write-WuCumulativeAttemptStatus $attempt
        }
    } finally {
        if ($owns) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}

function Complete-WuCumulativeAttempts {
    param([array]$Attempts,[array]$WuaResults,[bool]$WuaReboot,[string]$ScriptPath)

    $saved = @()
    foreach ($attempt in $Attempts) {
        $result = $WuaResults | Where-Object UpdateID -eq $attempt.UpdateId | Select-Object -First 1
        if (-not $result) { continue }
        $attempt.WuaResult = $result.ResultCode
        $attempt.WuaHResult = $result.HResult
        if ($result.ResultCode -notin 'Succeeded','SucceededWithErrors') {
            $attempt.State = 'WuaFailed'
            $attempt.Explanation = 'WUA did not report successful installation for this attempt.'
            try {
                Save-WuCumulativeAttempt $attempt
                Write-WuCumulativeAttemptStatus $attempt
            } catch { Write-Warning "Cumulative verification could not save the attempt for $($attempt.KB). $($_.Exception.Message)" }
            continue
        }
        $attempt.RequiresReboot = $WuaReboot -or $result.RebootRequired -or (Test-RebootPending)
        if ($attempt.RequiresReboot) {
            $attempt.State = 'AwaitingReboot'
            $attempt.Explanation = 'WUA reported an installation result and a reboot is required. The Helper will verify the build and CBS after the next reboot.'
        }
        try {
            Save-WuCumulativeAttempt $attempt
            $saved += $attempt
            Write-WuCumulativeAttemptStatus $attempt
        } catch { Write-Warning "Cumulative verification could not save the attempt for $($attempt.KB). $($_.Exception.Message)" }
    }
    if ($saved.Count -gt 0) {
        try { Register-WuCumulativeVerificationTask $ScriptPath }
        catch { Write-Warning "Cumulative verification could not register its startup task. $($_.Exception.Message)" }
        if ($saved | Where-Object { -not $_.RequiresReboot }) {
            try { Invoke-WuCumulativeVerification }
            catch { Write-Warning "Cumulative verification could not finish this run. $($_.Exception.Message)" }
        }
    }
}

function Show-WuCumulativeVerificationStatus {
    Write-Host '  OS cumulative update verification' -ForegroundColor Gray
    try {
        $system = Get-WuCumulativeSystem
        Write-Host "    Current active build      $($system.Build)" -ForegroundColor Gray
        if ($system.Supported) {
            $package = Get-WuCbsCumulativePackages | Where-Object { $_.Build -eq $system.Build -and $_.State -eq 'Installed' } | Select-Object -First 1
            if ($package) {
                Write-Host "    Current CBS package       Installed ($($package.Name))" -ForegroundColor Gray
                Write-Host '    Current build verification Verified against the matching installed CBS cumulative package.' -ForegroundColor Gray
            } else {
                Write-Host '    Current CBS package       CBS has no Installed cumulative package matching the active build.' -ForegroundColor Gray
                Write-Host '    Current build verification Unverified by CBS.' -ForegroundColor Gray
            }
        } else {
            Write-Host '    CBS build verification is available for Windows Server 2022 LTSC x64.' -ForegroundColor Gray
        }
    } catch { Write-Host "    Current build verification Unavailable ($($_.Exception.Message))" -ForegroundColor Gray }

    try {
        $last = Read-WuCumulativeAttempts | Sort-Object StartedUtc -Descending | Select-Object -First 1
        if ($last) { Write-WuCumulativeAttemptStatus $last -Diagnostic }
        else { Write-Host '  Tracked cumulative attempt  The Helper has no recorded cumulative install attempt.' -ForegroundColor Gray }
    } catch { Write-Host "    Cumulative verification history unavailable. $($_.Exception.Message)" -ForegroundColor Gray }
}

# Status checks adapted from GetComputerHealth's HealthTest-WindowsUpdates.ps1.
function Write-WuInstalledUpdateAge([datetime]$Now, [switch]$ShowDetails) {
    try {
        $lastInstalled = $null
        foreach ($hotfix in Get-HotFix -ErrorAction Stop) {
            if (-not $hotfix.InstalledOn) { continue }
            $date = [datetime]$hotfix.InstalledOn
            if ($date -gt $Now) { throw 'An installed update has a future installation date.' }
            if ($null -eq $lastInstalled -or $date -gt $lastInstalled) { $lastInstalled = $date }
        }
        if ($null -eq $lastInstalled) { throw 'No installed CBS update has a usable installation date.' }
        $age = [math]::Floor(($Now - $lastInstalled).TotalDays)
        Write-Host ('  Last installed Windows OS update: {0:yyyy-MM-dd} ({1} days ago).' -f $lastInstalled, $age) -ForegroundColor White
    } catch {
        Write-Host '  Last installed Windows OS update: Date unavailable.' -ForegroundColor White
        if ($ShowDetails) { Write-Host "    CBS inventory: $($_.Exception.Message)" -ForegroundColor Gray }
    }
}

function Show-WuMonthlySecurityBaseline([datetime]$Now, [switch]$ShowDetails) {
    try {
        $os = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        if (-not $os.CurrentBuildNumber -or $null -eq $os.UBR -or -not $os.InstallationType) {
            throw 'Cannot identify the installed Windows build, revision, and installation type.'
        }
        $buildNumber = [int]$os.CurrentBuildNumber
        $installed = [version]"$buildNumber.$($os.UBR)"
        if ($os.InstallationType -like 'Server*') { $page = 'windows-server-release-info' }
        elseif ($os.InstallationType -ne 'Client') { throw "Unsupported Windows installation type '$($os.InstallationType)'." }
        elseif ($buildNumber -ge 22000) { $page = 'windows11-release-information' }
        else { $page = 'release-information' }

        $uri = "https://learn.microsoft.com/en-us/windows/release-health/$page"
        $response = Invoke-WebRequest -Uri $uri -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
        $releases = @(Get-WuReleaseHistory -Html $response.Content -BuildNumber $buildNumber | Where-Object UpdateType -match '^\d{4}-\d{2}\s+B$' | Sort-Object Build -Descending)
        if ($releases.Count -eq 0) { throw "No monthly security baseline found for build $buildNumber." }

        foreach ($release in $releases) {
            $release.KB = [regex]::Match($release.KB, '\bKB\d+\b').Value
            if (-not $release.KB) { throw 'A matching Microsoft security release has no KB identifier.' }
            $date = [datetime]::ParseExact($release.PublishedDate, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
            $release.PublishedDate = [datetime]::SpecifyKind($date, [DateTimeKind]::Utc)
        }
        $latest = $releases[0]
        if ($latest.PublishedDate -gt $Now.ToUniversalTime()) { throw 'The Microsoft baseline has a future publication date.' }
        if ($ShowDetails) {
            Write-Host ('    Build comparison: installed {0}, security baseline {1} ({2}, {3:yyyy-MM-dd}).' -f $installed, $latest.Build, $latest.KB, $latest.PublishedDate) -ForegroundColor Gray
        }
        if ($installed -lt $latest.Build) {
            $firstMissing = $releases | Where-Object Build -gt $installed | Sort-Object PublishedDate | Select-Object -First 1
            Write-Host ('  Monthly security update: This PC has been behind since {0:yyyy-MM-dd}. Review {1}.' -f $firstMissing.PublishedDate, $latest.KB) -ForegroundColor Yellow
            return 'Behind'
        }
        Write-Host '  Monthly security update: This PC meets the latest Microsoft security baseline.' -ForegroundColor Green
        return 'Met'
    } catch {
        Write-Host '  Monthly security update: Could not verify this PC against Microsoft release history.' -ForegroundColor Yellow
        if ($ShowDetails) { Write-Host "    Release history: $($_.Exception.Message)" -ForegroundColor Gray }
        return 'Unavailable'
    }
}

function Show-WuStatusDetails([datetime]$Now, [string]$Mode) {
    Write-Host '  Diagnostic details' -ForegroundColor Gray
    try {
        $boot = (Get-CimInstance -ClassName Win32_OperatingSystem -Property LastBootUpTime -ErrorAction Stop).LastBootUpTime
        $uptime = $now.ToUniversalTime() - $boot.ToUniversalTime()
        Write-Host ('  Last reboot                 {0:yyyy-MM-dd HH:mm:ss} ({1}d {2}h ago, local time)' -f $boot, $uptime.Days, $uptime.Hours) -ForegroundColor Gray
    } catch {
        Write-Host "  Last reboot                 Unavailable ($($_.Exception.Message))" -ForegroundColor Gray
    }
    Show-WuCumulativeVerificationStatus

    try {
        $automaticUpdates = New-Object -ComObject Microsoft.Update.AutoUpdate -ErrorAction Stop
        $lastSearch = $automaticUpdates.Results.LastSearchSuccessDate
        $scanText = 'No recorded successful scan'
        if ($lastSearch) {
            $scanUtc = [datetime]::SpecifyKind($lastSearch, [DateTimeKind]::Utc)
            $scanHours = [math]::Floor(($now.ToUniversalTime() - $scanUtc).TotalHours)
            $scanText = '{0:yyyy-MM-dd HH:mm:ss} ({1}h ago, local time)' -f $scanUtc.ToLocalTime(), $scanHours
        }
        Write-Host "  Last successful auto scan   $scanText" -ForegroundColor Gray
    } catch {
        Write-Host "  Last successful auto scan   Unavailable ($($_.Exception.Message))" -ForegroundColor Gray
    }

    try {
        $lastInstall = Get-WindowsUpdateHistory -Searcher (New-WuStatusSearcher $Mode) -MaxResults 1 -SuccessfulInstallOnly -ErrorAction Stop
        if ($lastInstall) {
            Write-Host ('  Last WUA-reported install success {0:yyyy-MM-dd HH:mm:ss}  {1}' -f $lastInstall.Date, $lastInstall.Title) -ForegroundColor Gray
        } else {
            Write-Host '  Last WUA-reported install success No matching history entry' -ForegroundColor Gray
        }
    } catch {
        Write-Host "  Last WUA-reported install success Unavailable ($($_.Exception.Message))" -ForegroundColor Gray
    }
}

function New-WuStatusSearcher([string]$Mode) {
    $session = New-Object -ComObject 'Microsoft.Update.Session' -ErrorAction Stop
    $searcher = $session.CreateUpdateSearcher()
    $searcher.Online = ($Mode -eq 'Online')
    $searcher.CanAutomaticallyUpgradeService = $false
    $searcher
}

# Keep checkpoints on stderr so stdout contains only the serialized result.
function Write-WuStatusCheckpoint([string]$Field, [string]$Value) {
    if ($XXX_StatusTrace) { [Console]::Error.WriteLine("WU status checkpoint: ${Field}: $Value") }
}

function Get-WuStatusScan([string]$Mode) {
    $searcher = New-WuStatusSearcher $Mode
    $criteria = "(IsInstalled=0 and IsHidden=0 and DeploymentAction='Installation') or (IsInstalled=0 and IsHidden=0 and DeploymentAction='OptionalInstallation')"
    Write-WuStatusCheckpoint 'Last completed stage' 'Windows Update Agent initialization'
    Write-WuStatusCheckpoint 'Scan start time' ([DateTimeOffset]::Now.ToString('o'))
    $result = $searcher.Search($criteria)
    Write-WuStatusCheckpoint 'Last completed stage' 'Visible-update search'
    if ([int]$result.ResultCode -ne 2) {
        throw "Visible Windows Update status scan incomplete ($(Get-DescrFromResultCode $result.ResultCode), ResultCode $($result.ResultCode))."
    }
    $security = 0
    $updates = @(for ($i = 0; $i -lt $result.Updates.Count; $i++) {
        $update = $result.Updates.Item($i)
        if ($Mode -eq 'Offline' -and -not $update.IsDownloaded) { continue }
        if (Test-WuSecurityOrCriticalUpdate $update) { $security++ }
        [pscustomobject]@{
            Downloaded = [bool]$update.IsDownloaded
            KB = (@($update.KBArticleIDs) -join ', ')
            Title = [string]$update.Title
            UpdateID = [string]$update.Identity.UpdateID
        }
    })

    $hasVisibleUpdates = $result.Updates.Count -gt 0
    Write-WuStatusCheckpoint 'Last completed stage' 'Visible-update result processing'
    [pscustomobject]@{
        Updates = $updates
        SecurityCount = $security
        Warnings = @(if (-not $hasVisibleUpdates) { Get-WuHiddenSecurityWarnings $searcher })
    }
}

function Invoke-WuStatusScanProcess([string]$ScriptPath, [string]$Mode, [int]$TimeoutSeconds, [switch]$TraceStages) {
    $startInfo = [Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $startInfo.Arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}" -XXX_StatusScan {1}' -f $ScriptPath, $Mode
    if ($TraceStages) { $startInfo.Arguments += ' -XXX_StatusTrace' }
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.StandardOutputEncoding = [Text.Encoding]::UTF8
    $startInfo.StandardErrorEncoding = [Text.Encoding]::UTF8
    $timeoutError = $null
    $process = [Diagnostics.Process]::Start($startInfo)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        $elapsed = [Diagnostics.Stopwatch]::StartNew()
        # A short wait lets PowerShell process Ctrl+C between calls.
        while (-not $process.WaitForExit(200)) {
            if ($elapsed.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
                $timeoutError = [TimeoutException]::new("Windows Update Agent $Mode search did not respond within $TimeoutSeconds seconds.")
                throw $timeoutError
            }
        }
        if ($process.ExitCode -ne 0) {
            $workerError = $stderr.GetAwaiter().GetResult() -replace '(?m)^WU status checkpoint: [^\r\n]*\r?\n'
            throw "Windows Update Agent $Mode search failed (exit $($process.ExitCode)): $($workerError.Trim())"
        }
        [Management.Automation.PSSerializer]::Deserialize($stdout.GetAwaiter().GetResult())
    } finally {
        try {
            if (-not $process.HasExited) {
                try { $process.Kill() } catch { if (-not $process.HasExited) { throw } }
            }
            if ($timeoutError -and $TraceStages) {
                $timeoutError.Data['WorkerPid'] = $process.Id
                # Allow the redirected stderr reader to drain after killing the worker.
                $null = [Threading.Tasks.Task]::WaitAny(@($stderr), 1000)
                if ($stderr.Status -eq 'RanToCompletion') {
                    $timeoutError.Data['StatusCheckpoints'] = $stderr.GetAwaiter().GetResult()
                }
            }
        } finally { $process.Dispose() }
    }
}

function Get-WuPendingUpdateStatus {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][ValidateSet('Offline','Online')][string]$Mode, [switch]$ShowDetails)

    $now = Get-Date
    Write-Host "Windows Update check on $($env:COMPUTERNAME) ($Mode)" -ForegroundColor White
    $rebootPending = Test-RebootPending
    if ($rebootPending) {
        Write-Host '  Restart required: Windows needs a restart to finish installing updates.' -ForegroundColor Yellow
    } else {
        Write-Host '  Restart: No update restart is pending.' -ForegroundColor Green
    }
    Write-WuInstalledUpdateAge -Now $now -ShowDetails:$ShowDetails
    $baseline = if ($Mode -eq 'Online') { Show-WuMonthlySecurityBaseline -Now $now -ShowDetails:$ShowDetails }
    else { Write-Host '  Offline check: Uses cached information and lists updates already downloaded.' -ForegroundColor White }
    if ($ShowDetails) { Show-WuStatusDetails -Now $now -Mode $Mode }

    $timeout = if ($Mode -eq 'Offline') { 30 } else { 120 }
    Write-Host "  Checking for pending updates (up to $timeout seconds). Press Ctrl+C to cancel." -ForegroundColor White
    try { $scan = Invoke-WuStatusScanProcess -ScriptPath $PSCommandPath -Mode $Mode -TimeoutSeconds $timeout -TraceStages:($ShowDetails -and $Mode -eq 'Offline') }
    catch {
        if ($Mode -eq 'Offline' -and $_.Exception -is [TimeoutException]) {
            $message = "Offline update check timed out after $timeout seconds while waiting for Windows Update Agent. Pending downloaded updates: unknown."
            if ($ShowDetails) {
                $checkpoints = $_.Exception.Data['StatusCheckpoints']
                $workerPid = $_.Exception.Data['WorkerPid']
                $diagnostics = [ordered]@{
                    'Last completed stage' = if ($null -eq $checkpoints) { 'unavailable' } else { 'none yet' }
                    'Scan start time' = if ($null -eq $checkpoints) { 'unavailable' } else { 'not yet started' }
                    'Worker PID' = if ($workerPid) { $workerPid } else { 'unavailable' }
                }
                foreach ($line in ($checkpoints -split '\r?\n')) {
                    if ($line -match '^WU status checkpoint: (Last completed stage|Scan start time): (.+)$') {
                        $diagnostics[$Matches[1]] = $Matches[2]
                    }
                }
                foreach ($field in $diagnostics.Keys) {
                    Write-Host ('    {0}: {1}' -f $field, $diagnostics[$field]) -ForegroundColor Gray
                }
            }
        } else {
            if ($ShowDetails) { Write-Host "    Windows Update Agent: $($_.Exception.Message)" -ForegroundColor Gray }
            $reason = if ($_.Exception -is [TimeoutException]) { "Windows Update did not respond within $timeout seconds." }
            else { 'Windows Update could not complete the check for pending updates.' }
            $message = "$reason Open Windows Update on this computer and check again."
            if ($rebootPending) { $message += ' Restart the computer first to finish installing updates.' }
        }
        $_.ErrorDetails = [Management.Automation.ErrorDetails]::new($message)
        $PSCmdlet.ThrowTerminatingError($_)
    }

    $count = $scan.Updates.Count
    $label = if ($Mode -eq 'Offline') { 'Downloaded updates waiting to install' } else { 'Pending updates' }
    $color = if ($count) { 'Yellow' } else { 'White' }
    Write-Host "  ${label}: $count ($($scan.SecurityCount) security or critical)." -ForegroundColor $color
    foreach ($warning in $scan.Warnings) {
        Write-Warning $warning.Message
        if ($ShowDetails -and $warning.Detail) { Write-Host "    $($warning.Detail)" -ForegroundColor Gray }
    }

    $nextStep = if ($rebootPending) { 'Arrange a restart, then check for updates again.' }
    elseif ($baseline -eq 'Behind' -or $scan.SecurityCount) { 'Review the pending security updates.' }
    elseif ($scan.Warnings.Count) { 'Review the update warnings above before closing this check.' }
    elseif ($count) { 'Review the pending updates listed below.' }
    elseif ($Mode -eq 'Offline') { 'Run -Status Online for a full update check.' }
    elseif ($baseline -ne 'Met') { 'Verify the monthly Windows security update before closing this check.' }

    if ($nextStep) { Write-Host "  Next step: $nextStep" -ForegroundColor Yellow }
    else { Write-Host '  No update action needed. The online check found no pending updates and the security baseline is current.' -ForegroundColor Green }
    $scan.Updates
}

function Test-RebootPending {
    $wu  = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    $cbs = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    return ($wu -or $cbs)
}

<#
.SYNOPSIS
Validates and evaluates the date conditions in a reboot schedule.
#>
function Test-WuRebootDateCondition {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][AllowEmptyString()][string]$Condition,
        [datetime]$At = (Get-Date)
    )

    if ([string]::IsNullOrWhiteSpace($Condition)) { throw "-RebootAt must not be empty." }
    $isMatch = $true
    foreach ($clause in [regex]::Split($Condition.Trim(), '(?i)\s+and\s+')) {
        if ($clause -notmatch '^\s*(WeekDay|MonthDay)\s*(<>|<=|>=|=|<|>)\s*([A-Za-z]+|[0-9]+)\s*$') {
            throw "Invalid -RebootAt clause '$clause'. Use supported comparisons joined with 'and'."
        }
        $field = $Matches[1]
        $operator = $Matches[2]
        $value = $Matches[3]
        if ($field -eq 'WeekDay') {
            if ($operator -notin @('=', '<>') -or $value -notin [enum]::GetNames([DayOfWeek])) {
                throw "Invalid -RebootAt clause '$clause'. WeekDay requires = or <> and an English day name."
            }
            $actual = [int]$At.DayOfWeek
            $expected = [int][enum]::Parse([DayOfWeek], $value, $true)
        } else {
            $actual = $At.Day
            $expected = 0
            if (-not [int]::TryParse($value, [ref]$expected) -or $expected -lt 1 -or $expected -gt 31) {
                throw "Invalid -RebootAt clause '$clause'. MonthDay requires a number from 1 to 31."
            }
        }
        $clauseMatches = switch ($operator) {
            '='  { $actual -eq $expected }
            '<>' { $actual -ne $expected }
            '<'  { $actual -lt $expected }
            '<=' { $actual -le $expected }
            '>'  { $actual -gt $expected }
            '>=' { $actual -ge $expected }
        }
        # Evaluate every clause so an earlier false comparison cannot hide a typo.
        $isMatch = $isMatch -and $clauseMatches
    }
    return $isMatch
}

<#
.SYNOPSIS
Finds the next matching local reboot time; rejects impossible date conditions.
#>
function Get-WuRebootTime {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][AllowEmptyString()][string]$Schedule, [datetime]$After = (Get-Date))

    $clauses = [regex]::Split($Schedule.Trim(), '(?i)\s+and\s+')
    if ($clauses[0] -notmatch '^([01][0-9]|2[0-3]):([0-5][0-9])$') {
        throw '-RebootAt must start with a 24-hour time in HH:mm format.'
    }
    $time = [timespan]::FromMinutes(([int]$Matches[1] * 60) + [int]$Matches[2])
    $dateClauses = @($clauses | Select-Object -Skip 1)
    if ($dateClauses.Count) { [void](Test-WuRebootDateCondition -Condition ($dateClauses -join ' and ')) }

    # Date fields are independent. Reuse the comparison evaluator to intersect
    # each field's possible values and reject contradictions before searching.
    $weekCondition = (@($dateClauses | Where-Object { $_ -match '^\s*WeekDay\b' }) -join ' and ')
    $monthCondition = (@($dateClauses | Where-Object { $_ -match '^\s*MonthDay\b' }) -join ' and ')
    $weekDays = @(0..6 | Where-Object { -not $weekCondition -or (Test-WuRebootDateCondition -Condition $weekCondition -At ([datetime]'2023-01-01').AddDays($_)) })
    $monthDays = @(1..31 | Where-Object { -not $monthCondition -or (Test-WuRebootDateCondition -Condition $monthCondition -At ([datetime]'2023-01-01').AddDays($_ - 1)) })
    if (-not $weekDays.Count -or -not $monthDays.Count) { throw '-RebootAt date conditions cannot be satisfied.' }

    # Gregorian weekdays/dates repeat every 400 years; this is a complete bound.
    for ($day = $After.Date; $day -lt $After.Date.AddYears(400); $day = $day.AddDays(1)) {
        $candidate = [datetime]::SpecifyKind($day.Add($time), [DateTimeKind]::Unspecified)
        if ([int]$candidate.DayOfWeek -notin $weekDays -or $candidate.Day -notin $monthDays) { continue }
        if ([TimeZoneInfo]::Local.IsInvalidTime($candidate)) { continue }
        if ($candidate.ToUniversalTime() -le $After.ToUniversalTime()) { continue }
        return $candidate
    }
    throw '-RebootAt has no future matching date.'
}

<#
.SYNOPSIS
Estimates the UTC boot time from native 64-bit uptime, without WMI.
.NOTES
Uptime includes sleep and hibernation. Wall-clock corrections can shift the
estimated boot timestamp because it is calculated from the current UTC time.
#>
function Get-WuSystemBootTimeUtc {
    [CmdletBinding()]
    param()

    if (-not ('WindowsUpdateHelperBootClock' -as [type])) {
        Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
public static class WindowsUpdateHelperBootClock {
    [DllImport("kernel32.dll", ExactSpelling = true)]
    public static extern ulong GetTickCount64();
}
'@ -ErrorAction Stop
    }

    $uptimeMilliseconds = [WindowsUpdateHelperBootClock]::GetTickCount64()
    [datetime]::UtcNow.AddMilliseconds(-[double]$uptimeMilliseconds)
}

<#
.SYNOPSIS
Writes a labeled debug dump of an object to host output.

.DESCRIPTION
Writes a host-formatted debug block for the supplied label and object.

When Obj is null, it writes a null marker line. When Json is set, it writes
JSON text. Otherwise it writes a CLIXML block delimited by BEGIN/END marker
lines. If dump generation fails, it writes an error line to the host and does
not throw.

.OUTPUTS
None.

.PARAMETER Label
Text shown in the debug header.
.PARAMETER Obj
Value to dump. Null is accepted and produces a null marker line.
.PARAMETER Depth
Maximum serialization depth used for JSON or CLIXML output.
.PARAMETER Json
When set, writes JSON output; otherwise writes CLIXML output.
#>
function Write-DbgDump {
  [CmdletBinding()]
  param(
  [Parameter(Mandatory=$true)][string]$Label,
  [Parameter()][AllowNull()][object]$Obj,
  [int]$Depth=20,
  [switch]$Json
  )
  if (-not $script:WuDebugOutputEnabled) { return }
  try {
      if ($null -eq $Obj) {
        Write-Host "`n-----DEBUG $Label = `$null -----" -ForegroundColor Cyan
      } else {
        if ($Json) {
            Write-Host "`n-----DEBUG JSON of $Label -----" -ForegroundColor Cyan
            Write-Host -ForegroundColor DarkCyan ($Obj|ConvertTo-Json -Depth $Depth)
        } else {
            Write-Host ("`n-----BEGIN DEBUG CLIXML of {0} -----" -f $Label) -ForegroundColor Cyan
            $xml=[System.Management.Automation.PSSerializer]::Serialize($Obj,$Depth)
            Write-Host $xml -ForegroundColor DarkCyan
            Write-Host ("-----END DEBUG CLIXML --------------------`n" -f $Label) -ForegroundColor Cyan
        }
      }
  } catch {
        Write-Host -ForegroundColor Red "Write-DbgDump exception: $($_.Exception.Message)"
  }
}

<#
.SYNOPSIS
Reads a CLIXML debug dump text and returns the deserialized value.

.OUTPUTS
Deserialized object from the CLIXML content.

.DESCRIPTION
Accepts either a full debug dump block produced by Write-DbgDump in CLIXML
mode or raw CLIXML text.

If Text does not contain a CLIXML debug block, the full Text value is treated
as CLIXML input. The function throws if the effective CLIXML input is empty or
cannot be deserialized.

.PARAMETER Text
Input text containing a CLIXML debug block or raw CLIXML text.

.EXAMPLE
$obj = Read-DbgDump -Text $dumpText
#>
function Read-DbgDump {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][string]$Text)
  $m=[regex]::Match($Text,'(?ms)-----BEGIN DEBUG CLIXML .*?-----\s*(?<xml>.*?)\s*-----END DEBUG CLIXML .*?-----')
  $xml=if($m.Success){$m.Groups['xml'].Value}else{$Text}
  if(-not $xml -or -not $xml.Trim()){ throw "Read-DbgDump: empty input." }
  try{ [System.Management.Automation.PSSerializer]::Deserialize($xml) }catch{ throw "Read-DbgDump: deserialize failed: $($_.Exception.Message)" }
}

<#
.SYNOPSIS
Starts transcript logging in a timestamped file

.DESCRIPTION
Chooses a log root in this order:
  1. C:\IT\LOG
  2. C:\IT\LOGS
  3. System temp folder

Attempts to start transcript to the chosen file. If that fails, falls back to temp and retries.
Returns the chosen log path and whether transcript was successfully enabled.

.OUTPUTS
PSCustomObject with properties:
 - LogFile (string)
 - TranscriptEnabled (bool)
#>
function Start-WuTranscript {
    [CmdletBinding()]
    param([switch]$EmitStatus)

    $logRoot = if (Test-Path 'C:\IT\LOG') { 'C:\IT\LOG' } elseif (Test-Path 'C:\IT\LOGS') { 'C:\IT\LOGS' } else { [System.IO.Path]::GetTempPath().TrimEnd('\') }
    $logName = 'WindowsUpdateHelper-{0}.log' -f (Get-Date -Format 'yyyy-MM-dd_HH.mm.ss')
    $LogFile = Join-Path $logRoot $logName
    $enabled = $false

    try {
        Start-Transcript -Path $LogFile -Force | Out-Null
        $enabled = $true
        if ($EmitStatus) { Write-Host "Logging to file: $LogFile" }
    } catch {
        Write-Host -ForegroundColor Yellow ("WARNING: Failed to start transcript at '{0}'. Error: {1}" -f $LogFile, $_.Exception.Message)

        $fallbackRoot = [System.IO.Path]::GetTempPath().TrimEnd('\')
        $fallbackFile = Join-Path $fallbackRoot ([System.IO.Path]::GetFileName($LogFile))
        if ($fallbackFile -ne $LogFile) {
            try {
                Start-Transcript -Path $fallbackFile -Append -Force | Out-Null
                $LogFile = $fallbackFile
                $enabled = $true
                if ($EmitStatus) { Write-Host -ForegroundColor Yellow ("WARNING: Using fallback log file: {0}" -f $LogFile) }
            } catch {
                Write-Host -ForegroundColor Yellow ("WARNING: Failed to start transcript fallback at '{0}'. Error: {1}" -f $fallbackFile, $_.Exception.Message)
            }
        }
    }

    [pscustomobject]@{ LogFile = $LogFile; TranscriptEnabled = $enabled }
}

function Get-DescrFromResultCode([int]$rc) {
  switch ($rc) {
    0 { 'NotStarted' }
    1 { 'InProgress' }
    2 { 'Succeeded' }
    3 { 'SucceededWithErrors' }
    4 { 'Failed' }
    5 { 'Aborted' }
    default { 'Unknown' }
  }
}

function Get-DescrFromHResult([int]$hr) {
  if ($hr -eq 0) { return 'No error' }
  try {
    $ex = [System.Runtime.InteropServices.Marshal]::GetExceptionForHR($hr)
    if ($ex -and $ex.Message) { return $ex.Message }
  } catch { }
  'error'
}

# -------------------------------------------------------------------------------------------------
# END
#       Generic Helper Functions
# -------------------------------------------------------------------------------------------------

function Remove-WuForcedRebootTask {
  param([string]$Context)

  $taskPath = '\WindowsUpdateHelper-ForcedReboot'
  $process = $null
  Write-Host ("{0} Cleaning up forced-reboot task '{1}' {2}." -f (Get-Date), $taskPath, $Context)
  try {
    # The ScheduledTasks CIM provider can stall even when Task Scheduler responds.
    $scheduler = Join-Path $env:SystemRoot 'System32\schtasks.exe'
    $process = Start-Process -FilePath $scheduler -ArgumentList @('/delete', '/tn', $taskPath, '/f', '/hresult') -WindowStyle Hidden -PassThru -ErrorAction Stop
    if (-not $process.WaitForExit(10000)) {
      if (-not $process.HasExited) { $process.Kill() }
      throw 'Task Scheduler did not respond within 10 seconds.'
    }

    $result = $process.ExitCode
    if ($result -eq 0) {
      Write-Host ("{0} Removed forced-reboot task '{1}'." -f (Get-Date), $taskPath)
    } elseif ($result -ne 0x80070002) { # ERROR_FILE_NOT_FOUND
      throw ('schtasks.exe returned HRESULT 0x{0:X8}.' -f $result)
    }
  } catch {
    Write-Warning ("Could not clean up forced-reboot task '{0}' {1}. {2}" -f $taskPath, $Context, $_.Exception.Message)
  } finally {
    if ($process) { $process.Dispose() }
  }
}

<#
.SYNOPSIS
Registers a scheduled task that runs this script later to force a reboot.

.DESCRIPTION
Creates or replaces a scheduled task named
WindowsUpdateHelper-ForcedReboot.

The task is configured to run this script with internal reboot arguments.
If registration fails, no task is available for the forced reboot path.

.OUTPUTS
Boolean.
True when the task is registered.
False when registration is not completed.
#>
function Register-WuForcedRebootTask {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][string]$ScriptPath,[Parameter(Mandatory=$true)][int]$Minutes,[Parameter(Mandatory=$true)][datetime]$ArmedAt)
  $taskName='WindowsUpdateHelper-ForcedReboot'
  if(-not $ScriptPath){ Write-Host -ForegroundColor Red "ERROR: Tried to schedule a forced reboot but ScriptPath is empty."; return $false }
  try{
    $psExe=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $armedAtText=$ArmedAt.ToUniversalTime().ToString('o',[Globalization.CultureInfo]::InvariantCulture)
    $argLine='-NoLogo -NoProfile -ExecutionPolicy Bypass -File "'+$ScriptPath+'" -XXX_RebootNow -XXX_RebootArmedAt "'+$armedAtText+'"'
    $action=New-ScheduledTaskAction -Execute $psExe -Argument $argLine
    $runAt=(Get-Date).AddMinutes($Minutes)
    $trigger=New-ScheduledTaskTrigger -Once -At $runAt
    $principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
    return $true
  } catch {
    Write-Host -ForegroundColor Yellow ("ERROR: [ForcedReboot] Failed to register task '{0}': {1}" -f $taskName,$_.Exception.Message)
    return $false
  }
}

<#
.SYNOPSIS
Registers startup continuation state for a post-reboot rerun.

.DESCRIPTION
Writes a continuation flag file and creates or replaces a startup task named
WindowsUpdateHelper-ResumeAfterReboot.

The function can leave one of the two resources present when the other one
fails to be created.

.OUTPUTS
Boolean.
True when both the flag file and the startup task are created.
False otherwise.
#>
function Register-WuResumeAfterRebootTask {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][string]$ScriptPath,[Parameter(Mandatory=$true)][string]$FlagFilePath,[datetimeoffset]$RebootAtUntil = [datetimeoffset]::MinValue)
  $taskName='WindowsUpdateHelper-ResumeAfterReboot'
  # The deadline argument alone carries -RebootAt continuation state.
  $okFlag=($RebootAtUntil -ne [datetimeoffset]::MinValue);$okTask=$false
  if(-not $okFlag){
    try{
      $now=Get-Date
      Set-Content -LiteralPath $FlagFilePath -Value $now.ToString('s') -Encoding ASCII -Force
      Write-Host ("[ResumeAfterReboot] Created flag file: {0} (timestamp {1})" -f $FlagFilePath,$now.ToString('s'))
      $okFlag=$true
    } catch {
      Write-Host -ForegroundColor Yellow ("ERROR: [ResumeAfterReboot] Failed to create flag file '{0}': {1}" -f $FlagFilePath,$_.Exception.Message)
    }
  }
  try{
    $psExe=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $argLine='-NoLogo -NoProfile -ExecutionPolicy Bypass -File "'+$ScriptPath+'" -XXX_ResumeAfterReboot'
    if($RebootAtUntil -ne [datetimeoffset]::MinValue){ $argLine+=' -XXX_RebootAtUntil "'+$RebootAtUntil.ToString('o',[Globalization.CultureInfo]::InvariantCulture)+'"' }
    $action=New-ScheduledTaskAction -Execute $psExe -Argument $argLine
    $trigger=New-ScheduledTaskTrigger -AtStartup
    $principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Force -ErrorAction Stop | Out-Null
    Write-Host ("[ResumeAfterReboot] Registered startup task '{0}' to continue Windows Update after reboot." -f $taskName)
    $okTask=$true
  } catch {
    Write-Host -ForegroundColor Yellow ("ERROR: [ResumeAfterReboot] Failed to register startup task '{0}': {1}" -f $taskName,$_.Exception.Message)
  }
  return ($okFlag -and $okTask)
}

<#
.SYNOPSIS
Registers a single future reboot without creating startup continuation state.
#>
function Register-WuScheduledRebootTask {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][string]$ScriptPath,[Parameter(Mandatory=$true)][datetime]$At,[switch]$ContinueAfterReboot)

  $dueUtc=$At.ToUniversalTime()
  $psExe=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  $arguments='-NoLogo -NoProfile -ExecutionPolicy Bypass -File "'+$ScriptPath+'" -XXX_ScheduledRebootAt "'+$dueUtc.ToString('o',[Globalization.CultureInfo]::InvariantCulture)+'"'
  if($ContinueAfterReboot){ $arguments+=' -XXX_ContinueAfterReboot' }
  $action=New-ScheduledTaskAction -Execute $psExe -Argument $arguments
  $trigger=New-ScheduledTaskTrigger -Once -At $At
  # Pin the chosen instant across DST and enforce a single scheduled minute.
  $trigger.StartBoundary=$dueUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
  $trigger.EndBoundary=$dueUtc.AddMinutes(1).ToString('yyyy-MM-ddTHH:mm:ssZ')
  $settings=New-ScheduledTaskSettingsSet -StartWhenAvailable:$false -DeleteExpiredTaskAfter (New-TimeSpan -Hours 1) -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
  $principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  Register-ScheduledTask -TaskName 'WindowsUpdateHelper-ScheduledReboot' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force -ErrorAction Stop | Out-Null
  Write-Host ("[RebootAt] Scheduled one reboot request for {0} local time ({1} UTC). Reboot normally starts 60 seconds later. No catch-up or forced fallback." -f $At.ToString('yyyy-MM-dd HH:mm:ss'),$dueUtc.ToString('yyyy-MM-dd HH:mm:ss'))
}

<#
.SYNOPSIS
Requests a scheduled/continuation restart within the original one-hour deadline.
#>
function Invoke-WuScheduledRestart {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][string]$ScriptPath,[Parameter(Mandatory=$true)][string]$FlagFilePath,[Parameter(Mandatory=$true)][datetimeoffset]$Until,[switch]$ContinueAfterReboot,[datetimeoffset]$RequestBefore = [datetimeoffset]::MaxValue)

  $nowUtc=(Get-Date).ToUniversalTime()
  if($nowUtc.AddSeconds(60) -gt $Until.UtcDateTime -or $nowUtc -ge $RequestBefore.UtcDateTime){
    Write-Host -ForegroundColor Yellow '[RebootAt] Skipping reboot: outside the permitted request time or the countdown would exceed the one-hour deadline.'
    return
  }
  $registered=$false
  $requested=$false
  try {
    if($ContinueAfterReboot){
      $registered=Register-WuResumeAfterRebootTask -ScriptPath $ScriptPath -FlagFilePath $FlagFilePath -RebootAtUntil $Until
      if(-not $registered){ Write-Host -ForegroundColor Yellow '[RebootAt] Could not prepare continuation; rerun manually after reboot if needed.' }
    }
    $nowUtc=(Get-Date).ToUniversalTime()
    if($nowUtc.AddSeconds(60) -gt $Until.UtcDateTime -or $nowUtc -ge $RequestBefore.UtcDateTime){
      Write-Host -ForegroundColor Yellow '[RebootAt] Skipping reboot: permitted request time expired while preparing continuation.'
      return
    }
    Write-Host ("[RebootAt] Requesting reboot in 60 seconds. Continuation deadline: {0} local time. Use -AbortReboot to cancel." -f $Until.LocalDateTime.ToString('yyyy-MM-dd HH:mm:ss'))
    shutdown.exe /r /t 60 /c "WindowsUpdatesHelper.ps1: scheduled Windows Update reboot" /d p:0:0
    if($LASTEXITCODE -ne 0){ throw "[RebootAt] shutdown.exe failed with exit code $LASTEXITCODE. No retry is scheduled." }
    $requested=$true
  } finally {
    if($registered -and -not $requested){
      try { Unregister-ScheduledTask -TaskName 'WindowsUpdateHelper-ResumeAfterReboot' -Confirm:$false -ErrorAction Stop | Out-Null }
      catch { Write-Host -ForegroundColor Yellow ("[RebootAt] WARNING: Could not remove prepared continuation task: {0}" -f $_.Exception.Message) }
    }
  }
}

<#
.SYNOPSIS
Executes a scheduled request only during its chosen minute, with no boot check.
#>
function Invoke-WuScheduledReboot {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][datetimeoffset]$At,[Parameter(Mandatory=$true)][string]$ScriptPath,[Parameter(Mandatory=$true)][string]$FlagFilePath,[switch]$ContinueAfterReboot)

  $nowUtc=(Get-Date).ToUniversalTime()
  if($nowUtc -lt $At.UtcDateTime -or $nowUtc -ge $At.UtcDateTime.AddMinutes(1)){
    Write-Host -ForegroundColor Yellow ("[RebootAt] Skipping reboot: outside the scheduled minute {0}. No catch-up or retry." -f $At.LocalDateTime.ToString('yyyy-MM-dd HH:mm'))
    return
  }
  # The scheduled reboot remains valid even after an intervening manual reboot.
  Invoke-WuScheduledRestart -ScriptPath $ScriptPath -FlagFilePath $FlagFilePath -Until $At.AddHours(1) -ContinueAfterReboot:$ContinueAfterReboot -RequestBefore $At.AddMinutes(1)
}

<#
.SYNOPSIS
Builds the reboot/continuation decision object for the current run.

.OUTPUTS
Produces one psCustomObject:
  RebootPendingAtStart   : Pending reboot state before install work.
  RebootPendingAtEnd     : Pending reboot state at evaluation time.
  InstalledSomething     : True when at least one update installed.
  WuaRequestsReboot      : True when install results request reboot.
  RebootIsNeeded         : Script decision about reboot necessity.
  InitiateReboot         : Script decision to trigger reboot now.
  RebootAnyway           : Echo of input policy switch.
  RebootAt               : Schedule used to select one future reboot time.
  RebootAtUntil          : Fixed deadline for scheduled-reboot continuations.
  XXX_ResumeAfterReboot  : Echo of internal continuation switch.
  BestToRerunAfterReboot : True when another run after reboot is advised.
  Has80240030            : True when WUA reports an invalid proxy server list.
  HasFailures            : True when any result failed or had errors.
  HasSuccesses           : True when any result succeeded.
  FailedOrErrorResults   : Subset of result objects with failures/errors.
  AllUpdateResultsCount  : Count of supplied result objects.
  ShutdownDelaySeconds   : Delay used by reboot request path.
  ForcedRebootMinutes    : Delay used by forced reboot task path.

.PARAMETER InstalledSomething
When set to True, reboot decisions may consider install outcomes.

.PARAMETER WuaRequestsReboot
When set to True, reboot decisions may mark reboot as needed.

.PARAMETER RebootPendingAtStart
Pending reboot state captured before installation activity.

.PARAMETER AllUpdateResults
Per-update result objects used for failure and rerun signals.

.PARAMETER Reboot
When set, reboot may be initiated when the plan marks reboot as needed;
otherwise a reboot request is not initiated unless RebootAnyway is set.

.PARAMETER RebootAnyway
When set, the plan marks reboot initiation regardless of need.

.PARAMETER XXX_ResumeAfterReboot
Internal continuation marker included in the plan object.
#>
function Get-WuRebootPlan {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory=$true)][bool]$InstalledSomething,
    [Parameter(Mandatory=$true)][bool]$WuaRequestsReboot,
    [Parameter(Mandatory=$true)][bool]$RebootPendingAtStart,
    [Parameter()][AllowNull()][object[]]$AllUpdateResults,
    [switch]$Reboot,
    [switch]$RebootAnyway,
    [string]$RebootAt,
    [datetimeoffset]$RebootAtUntil = [datetimeoffset]::MinValue,
    [switch]$XXX_ResumeAfterReboot
  )
  $RebootPendingAtEnd=Test-RebootPending
  $rebootIsNeeded=$InstalledSomething -and ($WuaRequestsReboot -or $RebootPendingAtEnd)

  $failedOrErrorResults=@();$successfulResults=@()
  if($AllUpdateResults -and $AllUpdateResults.Count -gt 0){
    $failedOrErrorResults=$AllUpdateResults | Where-Object { $_.ResultCode -in @('Failed','SucceededWithErrors') }
    $successfulResults=$AllUpdateResults | Where-Object { $_.ResultCode -eq 'Succeeded' }
  }
  $hasFailures=(@($failedOrErrorResults)).Count -gt 0
  $hasSuccesses=(@($successfulResults)).Count -gt 0

  $bestToRerunAfterReboot=$InstalledSomething -and $hasSuccesses -and $hasFailures -and (
    ((-not $RebootPendingAtStart) -and $RebootPendingAtEnd) -or $WuaRequestsReboot
  )

  $initiateReboot=$false
  if($RebootAnyway){ $initiateReboot=$true }
  else { $initiateReboot=($rebootIsNeeded -and ($Reboot -or [bool]$RebootAt -or $RebootAtUntil -ne [datetimeoffset]::MinValue)) }

  [pscustomobject]@{
    RebootPendingAtStart=[bool]$RebootPendingAtStart
    RebootPendingAtEnd=[bool]$RebootPendingAtEnd
    InstalledSomething=[bool]$InstalledSomething
    WuaRequestsReboot=[bool]$WuaRequestsReboot
    RebootIsNeeded=[bool]$rebootIsNeeded
    InitiateReboot=[bool]$initiateReboot
    RebootAnyway=[bool]$RebootAnyway
    RebootAt=$RebootAt
    RebootAtUntil=$RebootAtUntil
    XXX_ResumeAfterReboot=[bool]$XXX_ResumeAfterReboot
    BestToRerunAfterReboot=[bool]$bestToRerunAfterReboot
    Has80240030=[bool]($AllUpdateResults | Where-Object HResult -eq '0x80240030')
    HasFailures=[bool]$hasFailures
    HasSuccesses=[bool]$hasSuccesses
    FailedOrErrorResults=$failedOrErrorResults
    AllUpdateResultsCount=(@($AllUpdateResults)).Count
    ShutdownDelaySeconds=60
    ForcedRebootMinutes=5
  }
}

<#
.SYNOPSIS
Applies a reboot plan and performs related user-visible actions.

.DESCRIPTION
Writes decision details to the host, may register continuation state for a
post-reboot rerun, and may schedule a forced reboot task.

When the plan requests reboot initiation, the function issues a reboot
request and may not return before process termination. If continuation or
forced reboot registration fails, the function continues and instructs the
user to rerun after reboot when needed.

.OUTPUTS
None.
#>
function Invoke-WuApplyRebootPlan {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)]$Plan,[Parameter()][AllowNull()][string]$ScriptPath,[Parameter(Mandatory=$true)][string]$FlagFilePath)

  if($Plan.Has80240030){
    Write-Host "  [Signal] Windows Update reported 0x80240030 (WU_E_INVALID_PROXY_SERVER). Check the format of the proxy server list." -ForegroundColor Yellow
  }

  # Scheduled reboots and their continuations never use the legacy fallback.
  if($Plan.RebootAt -or $Plan.RebootAtUntil -ne [datetimeoffset]::MinValue){
    if(-not $Plan.InitiateReboot){ Write-Host '[RebootAt] No reboot needed; no task was created.'; return }
    if(-not $ScriptPath){ throw '[RebootAt] A script file path is required to schedule reboot/continuation.' }
    if($Plan.RebootAtUntil -ne [datetimeoffset]::MinValue){
      Invoke-WuScheduledRestart -ScriptPath $ScriptPath -FlagFilePath $FlagFilePath -Until $Plan.RebootAtUntil -ContinueAfterReboot:$Plan.BestToRerunAfterReboot
    } else {
      $at=Get-WuRebootTime -Schedule $Plan.RebootAt
      Register-WuScheduledRebootTask -ScriptPath $ScriptPath -At $at -ContinueAfterReboot:$Plan.BestToRerunAfterReboot
    }
    return
  }

  $askUserToReRun=$false
  $continuationRegistered=$false

  if($Plan.InitiateReboot -and $Plan.BestToRerunAfterReboot){
    if($Plan.XXX_ResumeAfterReboot){
      Write-Host -ForegroundColor Yellow "WARNING: We probably need to rerun after the reboot but we already did once. We will NOT rerun a 2nd time."
      $askUserToReRun=$true
    } elseif(-not $ScriptPath){
      Write-Host -ForegroundColor Red "ERROR: We probably need to rerun after the reboot but ScriptPath is not valid (maybe you dot-sourced this script?)"
      $askUserToReRun=$true
    } else {
      Write-Host "Scheduling a continuation of installations after the reboot" -ForegroundColor Magenta
      $continuationRegistered=Register-WuResumeAfterRebootTask -ScriptPath $ScriptPath -FlagFilePath $FlagFilePath
      if(-not $continuationRegistered){ $askUserToReRun=$true }
    }
  }

  Write-Host "Done." -ForegroundColor Cyan
  
  # ---- Raw state / inputs to decision (facts) ----
  Write-Host "  [Policy] -RebootAnyway: $($Plan.RebootAnyway)" -ForegroundColor DarkGray
  Write-Host "  [Policy] -XXX_ResumeAfterReboot: $($Plan.XXX_ResumeAfterReboot)" -ForegroundColor DarkGray
  Write-Host "  [State ] Windows reboot pending at start: $([bool]$Plan.RebootPendingAtStart)" -ForegroundColor DarkGray
  Write-Host "  [State ] Windows reboot pending now:      $([bool]$Plan.RebootPendingAtEnd)" -ForegroundColor DarkGray
  Write-Host "  [State ] Installer requested reboot now:  $([bool]$Plan.WuaRequestsReboot)" -ForegroundColor DarkGray
  Write-Host "  [Run   ] Update result objects produced:  $($Plan.AllUpdateResultsCount)" -ForegroundColor Cyan
  Write-Host "  [Run   ] WUA reported at least one install success:   $([bool]$Plan.InstalledSomething)" -ForegroundColor Cyan
  # ---- Script decision (current logic / policy outcome) ----
  Write-Host "  [Decide] Script computed RebootIsNeeded:  $([bool]$Plan.RebootIsNeeded)" -ForegroundColor Cyan
  Write-Host "  [Decide] Script will initiate reboot:     $([bool]$Plan.InitiateReboot)" -ForegroundColor Cyan
  if($Plan.RebootIsNeeded){
    Write-Host "  [Note  ] Current policy says a reboot is needed to finish installations from this run." -ForegroundColor Yellow
  } else {
    Write-Host "  [Note  ] Current policy says no reboot is needed to finish installations from this run." -ForegroundColor Green
    if($Plan.RebootPendingAtEnd){
      Write-Host "  [Note  ] Windows still reports a pending reboot state (this may be from an earlier operation/run)." -ForegroundColor Yellow
    }
    if($Plan.RebootAnyway){
      Write-Host "  [Note  ] -RebootAnyway ignores reboot necessity." -ForegroundColor Yellow
    }
  }
  # ---- Extra signals / diagnostics ----
  if(( -not $Plan.RebootPendingAtStart) -and $Plan.RebootPendingAtEnd){
    Write-Host "  [Signal] RebootPending changed from False to True during this run."
  }
  if($Plan.WuaRequestsReboot){
    Write-Host "  [Signal] At least one installation reported 'reboot required'."
  }
  if($Plan.InstalledSomething -and $Plan.HasSuccesses){
    Write-Host "  [Signal] WUA reported success for at least one update. See cumulative verification for the final OS installation result." -ForegroundColor Green
  }
  if($Plan.HasFailures){
    Write-Host "  [Signal] At least one update failed to install." -ForegroundColor Yellow
    Write-DbgDump -Json -Label 'failedOrErrorResults' -Obj $Plan.FailedOrErrorResults
  }
  if($Plan.BestToRerunAfterReboot){
    Write-Host "  [Advice ] Script suggests running again after reboot." -ForegroundColor Yellow
  }
  if($askUserToReRun){
    Write-Host "*****************************************" -ForegroundColor Magenta
    Write-Host "* Please run me again after the reboot. *" -ForegroundColor Magenta
    Write-Host "*****************************************" -ForegroundColor Magenta
  }
  
  if($Plan.InitiateReboot){
    Write-Host "-----------------------" -ForegroundColor Magenta
    Write-Host ("REBOOTING in {0} seconds" -f $Plan.ShutdownDelaySeconds) -ForegroundColor Magenta
    Write-Host "-----------------------" -ForegroundColor Magenta
    Write-Host "To abort, run:"
    if($ScriptPath){ Write-Host ('& "'+$ScriptPath+'" -AbortReboot') -ForegroundColor White }
    else { Write-Host "shutdown.exe /a" -ForegroundColor White }

    if($ScriptPath){
      Write-Host ("Scheduling a forced reboot in {0} minutes (just in case the normal reboot request is blocked)." -f $Plan.ForcedRebootMinutes)
      $null=Register-WuForcedRebootTask -ScriptPath $ScriptPath -Minutes $Plan.ForcedRebootMinutes -ArmedAt (Get-Date)
    } else {
      Write-Host -ForegroundColor Yellow "WARNING: Skipping forced reboot safety-net because ScriptPath is not available."
    }

    Start-Sleep -Seconds 1
    if($script:TranscriptEnabled){ try{ Stop-Transcript|Out-Null;$script:TranscriptEnabled=$false }catch{} }
    shutdown.exe /r /t $Plan.ShutdownDelaySeconds /c "WindowsUpdatesHelper.ps1: reboot after installing Windows Updates (60-second countdown)" /d p:0:0
  } else {
    if($Plan.RebootIsNeeded){
      Write-Host "****************************************" -ForegroundColor Magenta
      Write-Host "* Please reboot to finish installation *" -ForegroundColor Magenta
      Write-Host "****************************************" -ForegroundColor Magenta
    }
  }
}

# -------------------------------------------------------------------------------------------------
# START
#       Function(s) that implememt the mode of operation:
#       "History"/"ShowHistory" (where we show windows updates history)
# -------------------------------------------------------------------------------------------------
<#
.SYNOPSIS
Lists Windows Update history entries from the local update history store.

.DESCRIPTION
Returns update history rows after optional date and Defender-definition
filtering.

The scan is limited by MaxScanEntries. Result count is limited by MaxResults
unless MaxResults is 0 or negative.

.OUTPUTS
Produces one psCustomObject per matching history entry:
  Date       : History entry date/time.
  KB         : KB number parsed from the title, or empty string.
  Title      : History entry title text.
  Operation  : Operation code with text label.
  ResultCode : Result code with text label.
  HResult    : HResult with text description.

.PARAMETER MaxResults
Maximum number of matching rows to return. Use 0 or a negative value to
return all matches found within MaxScanEntries.

.PARAMETER LastDays
When set, only rows on or after now minus this number of days are returned.

.PARAMETER IncludeAV
When set, Defender definition entries are included; otherwise they are
excluded.

.PARAMETER MaxScanEntries
Maximum number of history rows to scan. Must be 1 or greater.

.EXAMPLE
Get-WindowsUpdateHistory -LastDays 14 -MaxResults 100
#>
function Get-WindowsUpdateHistory {
  [CmdletBinding()]
  param(
    [int]$MaxResults = 30,
    [int]$LastDays,
    [switch]$IncludeAV,
    [int]$MaxScanEntries = 10000,
    [object]$Searcher,
    [switch]$SuccessfulInstallOnly
  )

  function _OpText([int]$op) {
    switch ($op) {
      1 { 'Install' }
      2 { 'Uninstall' }
      default { 'unknown' }
    }
  }

  if ($MaxScanEntries -lt 1) { throw "MaxScanEntries must be >= 1." }

  $cut = $null
  if ($PSBoundParameters.ContainsKey('LastDays')) {
    $cut = (Get-Date).AddDays(-1 * $LastDays)
  }

  $batchSize = 100
  $start = 0
  $scanned = 0
  $collected = New-Object System.Collections.Generic.List[object]

  if ($null -eq $Searcher) {
    $s = New-Object -ComObject Microsoft.Update.Session
    $Searcher = $s.CreateUpdateSearcher()
  }

  while ($scanned -lt $MaxScanEntries) {
    $remaining = $MaxScanEntries - $scanned
    $take = if ($remaining -lt $batchSize) { $remaining } else { $batchSize }

    $batch = $Searcher.QueryHistory($start, $take)
    if (-not $batch -or $batch.Count -eq 0) { break }
    $returnedCount = $batch.Count

    $scanned += $returnedCount
    $start += $returnedCount

    if ($cut) {
      $batch = $batch | Where-Object { $_.Date -ge $cut }
    }

    if (-not $IncludeAV) {
      $batch = $batch | Where-Object { $_.Title -notmatch 'KB2267602' }
    }

    if ($SuccessfulInstallOnly) {
      $batch = $batch | Where-Object { $_.Operation -eq 1 -and $_.ResultCode -eq 2 }
    }
    foreach ($e in $batch) { [void]$collected.Add($e) }

    if ($MaxResults -gt 0 -and $collected.Count -ge $MaxResults) { break }

    if ($cut) {
      $oldestInReturned = ($Searcher.QueryHistory($start-1,1) | Select-Object -First 1).Date
      if ($oldestInReturned -and $oldestInReturned -lt $cut) { break }
    }

    if ($returnedCount -lt $take) { break }
  }

  $final = $collected
  if ($MaxResults -gt 0 -and $final.Count -gt $MaxResults) {
    $final = $final | Select-Object -First $MaxResults
  }

  $final | Sort-Object Date | Select-Object `
    @{n='Date';e={$_.Date}},
    @{n='KB';e={ if ($_.Title -match '(KB\d{5,16})') { $matches[1] } else { '' } }},
    @{n='Title';e={$_.Title}},
    @{n='Operation';e={ "$($_.Operation)($(_OpText $_.Operation))" }},
    @{n='ResultCode';e={ "$($_.ResultCode)($(Get-DescrFromResultCode $_.ResultCode))" }},
    @{n='HResult';e={ "$($_.HResult)($(Get-DescrFromHResult $_.HResult))" }}
}
# -------------------------------------------------------------------------------------------------
# END
#       Function(s) that implememt the mode of operation:
#       "History"/"ShowHistory" (where we show windows updates history)
# -------------------------------------------------------------------------------------------------

# -------------------------------------------------------------------------------------------------
# START
#       Function(s) that implememt the mode of operation:
#       "Logs"/"ListRecentLogs" (where we list log files)
# -------------------------------------------------------------------------------------------------
<#
.SYNOPSIS
Finds this script's transcript log files in known log locations.

.DESCRIPTION
Searches the configured log locations and returns files matching the script
log filename pattern, sorted by LastWriteTime ascending.

Listing failures in one location do not stop listing from other locations.
If no matching files are found, the function writes a host warning.

.OUTPUTS
Produces FileInfo objects sorted by LastWriteTime (oldest to newest).

.PARAMETER RecentCount
Maximum number of files returned when All is not set.

.PARAMETER All
When set, returns all matching files found; otherwise returns only the most
recent RecentCount files.
#>
function Get-WindowsUpdateHelperLogFiles {
    param([int]$RecentCount=10,[switch]$All)
    $roots=@()
    if(Test-Path 'C:\IT\LOG'){ $roots+='C:\IT\LOG' }
    if(Test-Path 'C:\IT\LOGS'){ $roots+='C:\IT\LOGS' }
    $tmp=[System.IO.Path]::GetTempPath().TrimEnd('\')
    if(Test-Path $tmp){ $roots+=$tmp }
    $files=@()
    foreach($r in $roots){
        try {
            $files += Get-ChildItem -LiteralPath $r -Filter 'WindowsUpdateHelper-*.log' -File -ErrorAction Stop
        } catch {
            Write-Host -ForegroundColor Yellow ("WARNING: Could not list log files in '{0}': {1}" -f $r, $_.Exception.Message)
        }
    }
    $files = $files | Sort-Object LastWriteTime
    if(-not $All){ $files = $files | Select-Object -Last $RecentCount }
    if(-not $files -or $files.Count -eq 0){ Write-Host -ForegroundColor Yellow "No WindowsUpdateHelper log files found in: $($roots -join ', ')" }
    $files
}
# -------------------------------------------------------------------------------------------------
# END
#       Function(s) that implememt the mode of operation:
#       "Logs"/"ListRecentLogs" (where we list log files)
# -------------------------------------------------------------------------------------------------


# -------------------------------------------------------------------------------------------------
# START
#       Function(s) that implememts -InstallOptional
# -------------------------------------------------------------------------------------------------
<#
.SYNOPSIS
Downloads and installs one update selected by update identifier.

.DESCRIPTION
Searches for applicable updates, locates the requested update ID, downloads
it when needed, and installs it.

The function performs update installation work and writes status lines to the
host. A terminating error can occur after partial progress, including cases
where the target update was downloaded but not installed.

.OUTPUTS
None.

.PARAMETER UpdateId
Identifier of the target update to install. Braced and unbraced GUID text is
accepted.

.PARAMETER Interactive
When set, installation may present prompts; otherwise quiet installation is
requested.

.PARAMETER IncludeNonOptional
When set, the search also includes non-optional updates; otherwise only
optional updates are considered.

.EXAMPLE
Invoke-WuInstallOptionalByUpdateId -UpdateId $id -Interactive
#>
function Invoke-WuInstallOptionalByUpdateId {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory=$true)][string]$UpdateId,
    [switch]$Interactive,
    [switch]$IncludeNonOptional
  )

  function _NormGuid([string]$s){
    if(-not $s){ return '' }
    $t=$s.Trim()
    if($t.StartsWith('{') -and $t.EndsWith('}')){ $t=$t.Substring(1,$t.Length-2) }
    $t.ToLowerInvariant()
  }

  function _TryReleaseCom($o){ if($null -eq $o){return}; try{[void][Runtime.InteropServices.Marshal]::ReleaseComObject($o)}catch{} }

  Assert-Elevated
  $want=_NormGuid $UpdateId

  $session=$null;$searcher=$null;$results=$null
  $downloader=$null;$installer=$null
  try{
    $session=New-Object -ComObject Microsoft.Update.Session
    $searcher=$session.CreateUpdateSearcher()
    $searcher.Online=$true
    $searcher.ServerSelection=2  # ssWindowsUpdate

    $base="IsInstalled=0 and IsHidden=0"
    $criteria=if($IncludeNonOptional){
      "$base and (DeploymentAction='OptionalInstallation' or DeploymentAction='Installation')"
    } else {
      "$base and DeploymentAction='OptionalInstallation'"
    }

    Write-Host ("$(Get-Date) Searching WU with criteria: {0}" -f $criteria)
    $results=$searcher.Search($criteria)

    if(-not $results -or $results.Updates.Count -lt 1){
      throw "No matching updates returned by WUA for that criteria."
    }

    $uMatch=$null
    for($i=0;$i -lt $results.Updates.Count;$i++){
      $u=$results.Updates.Item($i)
      $id=_NormGuid ([string]$u.Identity.UpdateID)
      if($id -eq $want){ $uMatch=$u; break }
    }

    if(-not $uMatch){
      $avail=@()
      for($i=0;$i -lt $results.Updates.Count;$i++){
        $u=$results.Updates.Item($i)
        $avail += ("- {0}  {1}" -f $u.Title,([string]$u.Identity.UpdateID))
      }
      throw ("UpdateID not found among returned updates.`nAvailable:`n{0}" -f ($avail -join "`n"))
    }

    Write-Host ("$(Get-Date) Found update: {0}" -f $uMatch.Title)
	if ($uMatch.InstallationBehavior.CanRequestUserInput) {
      Write-Host "`nThe installation may need your feedback. Be available.`n"  -ForegroundColor Magenta
	}
    if(-not $uMatch.EulaAccepted){
      try{ $uMatch.AcceptEula() } catch { throw ("AcceptEULA failed: {0}" -f $_.Exception.Message) }
    }
    if(-not $uMatch.IsDownloaded){
      Write-Host "$(Get-Date) Downloading..."
      $dlColl=New-Object -ComObject Microsoft.Update.UpdateColl
      [void]$dlColl.Add($uMatch)

      $downloader=$session.CreateUpdateDownloader()
      $downloader.Priority=3
      $downloader.Updates=$dlColl

      $dr=$downloader.Download()
      $ur=$dr.GetUpdateResult(0)
      if(-not $uMatch.IsDownloaded){
          throw ("Download did not result in IsDownloaded=True. ResultCode={0} HResult=0x{1:X8}" -f $dr.ResultCode, $ur.HResult)
      }
    } else {
      Write-Host "Already downloaded." -ForegroundColor DarkGray
    }

    $instColl=New-Object -ComObject Microsoft.Update.UpdateColl
    [void]$instColl.Add($uMatch)

    $installer=$session.CreateUpdateInstaller()
    $installer.Updates=$instColl
    $installer.ForceQuiet = (-not $Interactive)
    $installer.AllowSourcePrompts = [bool]$Interactive

    Write-Host "$(Get-Date) Installing..."
    $verificationAttempts = @()
    try { $verificationAttempts = @(Get-WuCumulativeAttempts -Updates @($uMatch)) }
    catch { Write-Warning "Cumulative verification could not identify this update. $($_.Exception.Message)" }
    $ir=$installer.Install()
    $one=$ir.GetUpdateResult(0)

    $obj=[pscustomobject]@{
      Title          = $uMatch.Title
      UpdateID       = [string]$uMatch.Identity.UpdateID
      ResultCode     = [int]$ir.ResultCode
      HResult        = ('0x{0:X8}' -f $one.HResult)
      RebootRequired = [bool]$ir.RebootRequired -or [bool]$one.RebootRequired
    }

    Write-Host "WUA operation result = $($obj.ResultCode)($(Get-DescrFromResultCode $obj.ResultCode))"
    try {
        $wuaResult = [pscustomobject]@{
            UpdateID = $obj.UpdateID
            ResultCode = Get-DescrFromResultCode $one.ResultCode
            HResult = $obj.HResult
            RebootRequired = $obj.RebootRequired
        }
        Complete-WuCumulativeAttempts -Attempts $verificationAttempts -WuaResults @($wuaResult) -WuaReboot ([bool]$ir.RebootRequired) -ScriptPath $PSCommandPath
    } catch { Write-Warning "Cumulative verification could not record this update. $($_.Exception.Message)" }
    Write-Host "HResult    = $($obj.HResult)($(Get-DescrFromHResult $obj.HResult))"
    if($obj.RebootRequired){
      Write-Host "****************************************" -ForegroundColor Magenta
      Write-Host "* Please reboot to finish installation *" -ForegroundColor Magenta
      Write-Host "****************************************" -ForegroundColor Magenta
    }
	  
    # return $obj
  }
  finally{
    _TryReleaseCom $installer
    _TryReleaseCom $downloader
    _TryReleaseCom $results
    _TryReleaseCom $searcher
    _TryReleaseCom $session
  }
}
# -------------------------------------------------------------------------------------------------
# END
#       Function(s) that implememts -InstallOptional
# -------------------------------------------------------------------------------------------------


# -------------------------------------------------------------------------------------------------
# START
#       Function(s) that implememt the NORMAL mode of operation
#       (where we install updates)
# -------------------------------------------------------------------------------------------------
function Format-WuResultCodeName([int]$code){
    switch ($code) {
        0 {'NotStarted'}
        1 {'InProgress'}
        2 {'Succeeded'}
        3 {'SucceededWithErrors'}
        4 {'Failed'}
        5 {'Aborted'}
        default { "$code" }
    }
}

<#
.SYNOPSIS
Runs install mode for this script, including search, optional download,
installation, and reboot handling.

.DESCRIPTION
High-level orchestrator for the Windows Update helper. In order, it:
 - Handles "continue after reboot" mode (flag cleanup + optional forced reboot switch)
 - Creates WUA session/searcher and performs update search (online only when -Download is used)
 - Partitions updates into already-downloaded vs not-downloaded (and filters out user-input updates unless -Interactive)
 - Downloads not-downloaded updates when -Download is set
 - Builds the final install pool from the same update objects (post-download state)
 - Accepts EULAs and splits updates into normal vs exclusive handling
 - Installs via Invoke-WuInstallPart
 - Decides and performs reboot/continuation via Invoke-WuRebootAndContinuePart

.OUTPUTS
None.

.PARAMETER Download
When set, online search and download are included before installation;
otherwise only already-downloaded updates are considered for install.

.PARAMETER Reboot
When set, the run may request reboot when the final plan marks reboot as
needed; otherwise reboot is not requested unless RebootAnyway is set.

.PARAMETER RebootAnyway
When set, the run may request reboot regardless of whether updates require
it.

.PARAMETER XXX_ResumeAfterReboot
Internal continuation switch for startup reruns after reboot.

.PARAMETER Interactive
When set, updates that may require user input are included; otherwise they
are skipped.

.EXAMPLE
Invoke-InstallPhase -Download -Reboot

.NOTES
Uses $script:AllUpdateResults as an accumulation store for per-update install results.
#>
function Invoke-InstallPhase {
    [CmdletBinding()]
    param(
        [switch]$Download,
        [switch]$Reboot,
        [switch]$RebootAnyway,
        [string]$RebootAt,
        [datetimeoffset]$RebootAtUntil = [datetimeoffset]::MinValue,
        [switch]$XXX_ResumeAfterReboot,
        [switch]$Interactive
    )

    # ---- START of DEBUG DUMP helpers (CLIXML, no gzip/b64) ----
    function Get-DbgOutSafe { param([scriptblock]$Sb) try { & $Sb } catch { "[EXCEPTION] $($_.Exception.Message)" } }
    function Get-DbgUpdateSnapshot {
        [CmdletBinding()]
        param([Parameter(Mandatory=$true)]$Updates)
        try {
            if($null -eq $Updates){ return @() }

            # $Updates is an array of update-objects
            if($Updates -is [System.Array]){
                $acc=@()
                foreach($x in $Updates){ $acc += (Get-DbgUpdateSnapshot -Updates $x) }
                return $acc
            }

            # $Updates is a Microsoft.Update.UpdateColl
            # (It has a .Count property and each update is stored in .Item(i))
            $hasCount = ($Updates -isnot [string]) -and ($Updates.PSObject.Properties.Name -contains 'Count')
            $hasItem  = ($Updates -isnot [string]) -and ($Updates.PSObject.Methods.Name -contains 'Item')
            if($hasCount -and $hasItem){
                $acc=@()
                for($i=0; $i -lt $Updates.Count; $i++){
                    $acc += (Get-DbgUpdateSnapshot -Updates ($Updates.Item($i)))
                }
                return $acc
            }

            # $Updates is a single update-object from a Microsoft.Update.UpdateColl collection
            $u=$Updates
            $kbs=@()
            $kbIds = Get-DbgOutSafe { $u.KBArticleIDs }
            if($kbIds -and $kbIds -isnot [string]){
                for($j=0; $j -lt $kbIds.Count; $j++){ $kbs += $kbIds.Item($j) }
            }
            [pscustomobject]@{
                Title        = Get-DbgOutSafe { $u.Title }
                UpdateID     = Get-DbgOutSafe { $u.Identity.UpdateID }
                KBs          = ($kbs -join ',')
                IsDownloaded = Get-DbgOutSafe { [bool]$u.IsDownloaded }
                EulaAccepted = Get-DbgOutSafe { [bool]$u.EulaAccepted }
                UserInput    = Get-DbgOutSafe { [bool]$u.InstallationBehavior.CanRequestUserInput }
                Exclusive    = Get-DbgOutSafe { $u.InstallationBehavior.Impact -eq 2 }
                MaxDLSize    = Get-DbgOutSafe {
                              $vals=@()
                              $max=[decimal]$u.MaxDownloadSize
                              if($max -gt 0){ $vals += $max }

                              $recMb=[decimal]$u.RecommendedHardDiskSpace
                              if($recMb -gt 0){ $vals += ($recMb * 1MB) }  # MB -> bytes

                              if($vals.Count){ ($vals | Measure-Object -Minimum).Minimum } else { $null }
                }               
                MinDLSize    = Get-DbgOutSafe { $u.MinDownloadSize }
                Type 		 = Get-DbgOutSafe {switch ([int]$u.Type) { 1{'1(Software)'} 2{'2(Driver)'} default{[string]$u.Type} }}
            }
        } catch {
            Write-Host -ForegroundColor Red "Get-DbgUpdateSnapshot exception: $($_.Exception.Message)"
            return @()
        }
    }
    function Get-DbgInstallResultSnapshot {
        [CmdletBinding()]
        param([Parameter(Mandatory=$true)]$InstallResult,[int]$ExpectedCount=-1)
        try {
            $items=@()
            $n = $ExpectedCount
            if($n -lt 0){
                $n = Get-DbgOutSafe { $InstallResult.Updates.Count }
                if($n -is [string]){ $n = 0 }
            }
            for($i=0; $i -lt $n; $i++){
                try{
                    $ur = $InstallResult.GetUpdateResult($i)
                    $items += [pscustomobject]@{
                        Index          = $i
                        ResultCode     = Get-DbgOutSafe { (Format-WuResultCodeName $ur.ResultCode) }
                        HResult        = Get-DbgOutSafe { ('0x{0:X8}' -f $ur.HResult) }
                        RebootRequired = Get-DbgOutSafe { [bool]$ur.RebootRequired }
                    }
                } catch {
                    $items += [pscustomobject]@{ Index=$i; Exception=$_.Exception.Message }
                }
            }
            [pscustomobject]@{
                ResultCode      = Get-DbgOutSafe { (Format-WuResultCodeName $InstallResult.ResultCode) }
                RebootRequired  = Get-DbgOutSafe { [bool]$InstallResult.RebootRequired }
                ExpectedCount   = $ExpectedCount
                UpdateResults   = $items
            }
        } catch {
            Write-Host -ForegroundColor Red "Get-DbgInstallResultSnapshot exception: $($_.Exception.Message)"
            [pscustomobject]@{
                ResultCode      = $null
                RebootRequired  = $null
                ExpectedCount   = $null
                UpdateResults   = $null
            }
        }
    }
    function Get-DbgDownloadResultSnapshot {
        [CmdletBinding()]
        param([Parameter(Mandatory=$true)]$DownloadResult,[int]$ExpectedCount=-1)
        try {
            $items=@()
            $n = $ExpectedCount
            if($n -lt 0){ $n = 0 }
            for($i=0; $i -lt $n; $i++){
                try{
                    $ur = $DownloadResult.GetUpdateResult($i)
                    $items += [pscustomobject]@{
                        Index      = $i
                        ResultCode = Get-DbgOutSafe { (Format-WuResultCodeName $ur.ResultCode) }
                        HResult    = Get-DbgOutSafe { ('0x{0:X8}' -f $ur.HResult) }
                    }
                } catch {
                    $items += [pscustomobject]@{ Index=$i; Exception=$_.Exception.Message }
                }
            }
            [pscustomobject]@{
                ResultCode    = Get-DbgOutSafe { (Format-WuResultCodeName $DownloadResult.ResultCode) }
                HResult       = Get-DbgOutSafe { ('0x{0:X8}' -f $DownloadResult.HResult) }
                ExpectedCount = $ExpectedCount
                UpdateResults = $items
            }
        } catch {
            Write-Host -ForegroundColor Red "Get-DbgDownloadResultSnapshot exception: $($_.Exception.Message)"
            [pscustomobject]@{
                ResultCode    = $null
                HResult       = $null
                ExpectedCount = $null
                UpdateResults = $null
            }
        }
    }
    # ---- END of DEBUG DUMP helpers (CLIXML, no gzip/b64) ----

    function Invoke-WuaInstallWithProgress {
        <#
        .SYNOPSIS
          Installs Windows Updates via the WUA COM API while providing visible progress/heartbeats.

        .DESCRIPTION
          Wraps a WUA UpdateInstaller installation in a polling loop that periodically queries the WUA job
          for progress and prints indications of activity (Write-Progress plus periodic Write-Host heartbeats).
          Designed for long-running installs where the console would otherwise show only a "blinking cursor".

          Key behavior:
            - Prefers BeginInstall()/EndInstall() so we can poll progress during installation.
            - Falls back to synchronous Install() if BeginInstall() is unavailable/fails.
            - Tracks current update index/title and percent complete and emits "now working on ..." transitions.
            - Supports optional timeouts:
                * MaxMinutes: overall maximum wall-clock time for the install operation.
                * NoProgressMinutes: abort if update index/percent do not change for too long.
            - Supports external cancellation:
                * CancelFilePath: abort if a file appears.
                * ShouldStop: scriptblock that can signal cancellation (returns $true).
            - Attempts to be resilient in headless/limited hosts:
                * Can disable Write-Progress automatically if it throws.
                * Releases COM progress/job objects best-effort to reduce long-run COM wrapper buildup.

        .PARAMETER Installer
          A Microsoft.Update.Installer / UpdateInstaller COM object configured with .Updates and options
          (ForceQuiet, AllowSourcePrompts, etc.) prior to calling this function.

        .PARAMETER Updates
          The updates collection being installed (typically Microsoft.Update.UpdateColl). Used to snapshot
          identifying metadata (Title/UpdateID/KBs) so the progress loop avoids repeated COM property access.

        .PARAMETER Activity
          The activity text shown by Write-Progress.

        .PARAMETER ProgressId
          The Write-Progress Id used for updates to the same progress record.

        .PARAMETER PollMilliseconds
          How often to poll the WUA job for progress. Lower values are more responsive but increase overhead.

        .PARAMETER HeartbeatSeconds
          How often to emit a "still working..." line even when progress does not visibly change.

        .PARAMETER MaxMinutes
          Optional overall timeout. 0 means no overall timeout.

        .PARAMETER NoProgressMinutes
          Optional "stalled progress" timeout. 0 means no no-progress timeout.

        .PARAMETER CancelFilePath
          Optional "break-glass" cancellation: if this file exists, the function aborts the install.

        .PARAMETER ShouldStop
          Optional scriptblock to evaluate periodically. If it returns $true, the function aborts the install.

        .PARAMETER NoProgressBar
          If set, suppresses Write-Progress and relies on heartbeats/host output only.

        .OUTPUTS
          Returns the WUA installation result object (the same type returned by UpdateInstaller.Install()).

        .NOTES
          This function performs real installation work. On error/timeout/cancel it may request abort of the
          WUA job and then rethrows the exception so callers see a normal PowerShell error/stack trace.
        #>
      [CmdletBinding()]
      param(
        [Parameter(Mandatory=$true)]$Installer,
        [Parameter(Mandatory=$true)]$Updates,
        [string]$Activity='Installing Windows Updates',
        [int]$ProgressId=1,
        [int]$PollMilliseconds=800,
        [int]$HeartbeatSeconds=30,
        [int]$MaxMinutes=0,
        [int]$NoProgressMinutes=20,
        [string]$CancelFilePath='',
        [scriptblock]$ShouldStop=$null,
        [switch]$Interactive,
        [switch]$NoProgressBar
      )

      function Get-WuCount($c){ if($null -eq $c){0}else{try{[int]$c.Count}catch{try{[int]$c.Length}catch{0}}} }
      function Get-WuItem($c,[int]$i){ if($null -eq $c){$null}else{try{$c.Item($i)}catch{try{$c[$i]}catch{$null}}} }
      function Try-ReleaseCom($o){ if($null -eq $o){return}; try{[void][Runtime.InteropServices.Marshal]::ReleaseComObject($o)}catch{} }

      $count=Get-WuCount $Updates
      $countSafe=[math]::Max($count,1)

      $snap=@()
      $atLeastOneMayNeedUserInput=$false
      if($count -gt 0){
        for($i=0;$i -lt $count;$i++){
          $u=Get-WuItem $Updates $i
          $title='(unknown)';$id='(unknown)'
          if($u){
            try{$title=[string]$u.Title}catch{}
            try{$id=[string]$u.Identity.UpdateID}catch{}
            try{
                if ([bool]$u.InstallationBehavior.CanRequestUserInput) {$atLeastOneMayNeedUserInput=$true}
            } catch {
                $atLeastOneMayNeedUserInput=$true
            }
          }
          $snap += [pscustomobject]@{Index=$i;Title=$title;UpdateID=$id}
        }
      }

      $job=$null
      try{ 
        $job = $Installer.BeginInstall($null,$null) 
        Write-Host 'Debug: Used `$Installer.BeginInstall($null,$null)` to get progress bar' -ForegroundColor DarkGray
      }catch{ 
        try{ $job = $Installer.BeginInstall() }catch{} 
        Write-Host 'Debug: Used `$Installer.BeginInstall()` to get progress bar' -ForegroundColor DarkGray
      }

      if(-not $job){ 
        Write-Host "Notice: can not display update progress; will only anounce installation completion."
        if ($Interactive -and $atLeastOneMayNeedUserInput) {
            Write-Host -ForegroundColor Yellow "Notice: This update _may_ present GUI prompts, be ready to respond to them."
        }
        $result = $Installer.Install() 
        Write-Host "Installation completed."
        return $result
      }

      $sw=[Diagnostics.Stopwatch]::StartNew()
      $hb=[Diagnostics.Stopwatch]::StartNew()
      $lastSignal=Get-Date

      $spin=@('|','/','-','\');$spinI=0
      $lastIdx=$null;$lastPct=$null;$curTitle=''
      $canProgress=(-not $NoProgressBar)

      try {
        while($true){
          if($CancelFilePath -and (Test-Path -LiteralPath $CancelFilePath)){ throw ("Cancel requested (file exists): {0}" -f $CancelFilePath) }
          if($ShouldStop){ if(& $ShouldStop){ throw "Cancel requested (ShouldStop returned true)" } }

          $done=$false
          try{ $done=[bool]$job.IsCompleted; $lastSignal=Get-Date }catch{ $done=$false }
          if($done){ break }

          if($MaxMinutes -gt 0 -and $sw.Elapsed.TotalMinutes -ge $MaxMinutes){
            throw ("Timed out after {0} minute(s). Last known: {1}% update {2}/{3} '{4}'" -f $MaxMinutes,($lastPct -as [string]),([math]::Min((($lastIdx -as [int]) + 1),$countSafe)),$countSafe,$curTitle)
          }

          $p=$null
          $gotProgress=$false
          try{ $p=$job.GetProgress(); $gotProgress=$true; $lastSignal=Get-Date }catch{ $gotProgress=$false }

          if($NoProgressMinutes -gt 0){
            $mins=((Get-Date) - $lastSignal).TotalMinutes
            if($mins -ge $NoProgressMinutes){
              throw ("No signal from WUA job for {0} minute(s). Last known: {1}% update {2}/{3} '{4}'" -f $NoProgressMinutes,($lastPct -as [string]),([math]::Min((($lastIdx -as [int]) + 1),$countSafe)),$countSafe,$curTitle)
            }
          }

          if($gotProgress -and $p){
            $idx=0;$pct=0
            try{ $idx=[int]$p.CurrentUpdateIndex }catch{ $idx=0 }
            try{ $pct=[int]$p.PercentComplete }catch{ $pct=0 }

            if($pct -lt 0){$pct=0}; if($pct -gt 100){$pct=100}
            if($idx -lt 0){$idx=0}
            if($count -gt 0 -and $idx -ge $count){$idx=$count-1}

            if($null -eq $lastIdx -or $idx -ne $lastIdx){
              $curTitle=''
              if($count -gt 0 -and $idx -ge 0 -and $idx -lt $snap.Count){ $curTitle=[string]$snap[$idx].Title }
              if($curTitle){ Write-Host ("[Install] Now working on {0}/{1}: {2}" -f ([math]::Min($idx+1,$countSafe)),$countSafe,$curTitle) }
              $lastIdx=$idx
            }
            $lastPct=$pct

            if($canProgress){
              try{
                Write-Progress -Id $ProgressId -Activity $Activity -Status ("{0}/{1} {2}" -f ([math]::Min($lastIdx+1,$countSafe)),$countSafe,$curTitle) -PercentComplete $pct
              } catch { $canProgress=$false }
            }
          } else {
            $spinCh=$spin[$spinI % $spin.Count];$spinI++
            if($canProgress){
              try{ Write-Progress -Id $ProgressId -Activity $Activity -Status ("working... {0}" -f $spinCh) -PercentComplete (if($lastPct -is [int]){$lastPct}else{0}) }catch{ $canProgress=$false }
            }
          }

          if($hb.Elapsed.TotalSeconds -ge $HeartbeatSeconds){
            $pctText=if($lastPct -is [int]){"$lastPct%"}else{"?"}
            $idxText=if($lastIdx -is [int]){ "{0}/{1}" -f ([math]::Min($lastIdx+1,$countSafe)),$countSafe }else{ "?/$countSafe" }
            Write-Host ("[Install] still working... {0} (update {1})" -f $pctText,$idxText)
            $hb.Restart()
          }

          Try-ReleaseCom $p
          Start-Sleep -Milliseconds ([math]::Max($PollMilliseconds,250))
        }

        if($canProgress){ try{ Write-Progress -Id $ProgressId -Activity $Activity -Completed }catch{} }
        try { return $Installer.EndInstall($job) } catch { Write-Host -ForegroundColor Yellow ("EndInstall failed: {0}" -f $_.Exception.Message); throw }
      } catch {
        if($canProgress){ try{ Write-Progress -Id $ProgressId -Activity $Activity -Completed }catch{} }
        try{ $job.RequestAbort() | Out-Null }catch{}
        throw
      } finally {
        Try-ReleaseCom $job
      }
    }

    function Invoke-WuInstallPart {
        <#
        .SYNOPSIS
          Orchestrates the installation of updates

        .DESCRIPTION
          Orchestrates installation for two groups of already-downloaded updates:
            - NonExclusive: a WUA UpdateColl of non-exclusive updates installed as a single batch
            - Exclusive: an array of exclusive-handling updates installed individually

          Returns only the "facts" needed by later stages (reboot/continue logic)
          Detailed per-update results are accumulated in $script:AllUpdateResults.

        .PARAMETER Session
          A Microsoft.Update.Session COM object used for creating installers.

        .PARAMETER NonExclusive
          Microsoft.Update.UpdateColl containing non-exclusive (batchable) downloaded updates.

        .PARAMETER Exclusive
          object[] containing updates that require exclusive handling (installed one at a time).

        .PARAMETER Interactive
          Enables interactive installation behavior (see Invoke-WuaInstallBatch).

        .OUTPUTS
          PSCustomObject with properties:
            - InstalledSomething (bool)
            - WuaRequestsReboot  (bool)

        .NOTES
          Does not perform search or download; expects updates to already be downloaded.
        #>
        [CmdletBinding()]
        param(
          [Parameter(Mandatory=$true)]$Session,
          [Parameter()][AllowNull()]$NonExclusive,
          [Parameter()][AllowNull()]$Exclusive,
          [switch]$Interactive
        )

        function Invoke-WuaInstallBatch {
            <#
            .SYNOPSIS
              Installs a batch of Windows Updates using the WUA COM API.

            .DESCRIPTION
              Takes an UpdateColl (Microsoft.Update.UpdateColl) and installs it using a WUA UpdateInstaller created
              from the provided Microsoft.Update.Session.

              For each update, emits a human-readable per-update line and also constructs structured result objects.
              Appends those per-update result objects into $script:AllUpdateResults for later reboot/continuation logic.

            .PARAMETER WuaUpdateCol
              The WUA UpdateColl to install (Microsoft.Update.UpdateColl). Must contain one or more updates.

            .PARAMETER Session
              A Microsoft.Update.Session COM object used to create the UpdateInstaller.

            .PARAMETER Interactive
              When set, allows user interaction/source prompts (ForceQuiet off, AllowSourcePrompts on).
              When not set, runs silently (ForceQuiet on, no prompts).

            .OUTPUTS
              PSCustomObject with properties:
                - OverallResultCode   (numeric WUA overall result)
                - RebootRequired      (bool)
                - UpdateResults       (object[] per-update result objects)

            .NOTES
              Side effects:
                - Installs updates
                - Adds result objects to $script:AllUpdateResults
            #>
            [CmdletBinding()]
            param(
                [Parameter(Mandatory=$true)]$WuaUpdateCol,
                [Parameter(Mandatory=$true)]$Session,
                [switch]$Interactive
            )

            if (-not $WuaUpdateCol -or $WuaUpdateCol.Count -eq 0) { return $null }

            Write-DbgDump -Json -Label 'InstallBatch.Inputs' -Obj ([pscustomobject]@{
                UpdateCount = $WuaUpdateCol.Count
                Interactive = [bool]$Interactive
                UpdatesSnap = (Get-DbgUpdateSnapshot $WuaUpdateCol)
            })

            $inst = $Session.CreateUpdateInstaller()
            $inst.ForceQuiet = (-not $Interactive)
            $inst.AllowSourcePrompts = [bool]$Interactive
            $inst.Updates = $WuaUpdateCol
            $verificationAttempts = @()
            try { $verificationAttempts = @(Get-WuCumulativeAttempts -Updates $WuaUpdateCol) }
            catch { Write-Warning "Cumulative verification could not identify this batch. $($_.Exception.Message)" }

            if(Test-IsSystemAccount){
                # Blocking call without progress indication (but simple and robust)
                $r = $inst.Install()
            } else {
                # Async call with progress (but complicated and possibly fragile)
                $r = Invoke-WuaInstallWithProgress -Installer $inst -Updates $WuaUpdateCol -Interactive:$Interactive
            }

            Write-DbgDump -Json -Label 'InstallBatch.InstallResult.PreLoopSnapshot' -Obj ([pscustomobject]@{
                UpdateCount = $WuaUpdateCol.Count
                InstallResultSnapshot = (Get-DbgInstallResultSnapshot -InstallResult $r -ExpectedCount $WuaUpdateCol.Count)
            })

            $results = @()
            for ($i=0; $i -lt $WuaUpdateCol.Count; $i++) {
                $u = $WuaUpdateCol.Item($i)
                $ur = $r.GetUpdateResult($i)

                $obj = [pscustomobject]@{
                    Title          = $u.Title
                    UpdateID       = $u.Identity.UpdateID
                    HResult        = ('0x{0:X8}' -f $ur.HResult)
                    ResultCode     = (Format-WuResultCodeName $ur.ResultCode)
                    RebootRequired = $ur.RebootRequired
                }

                Write-Host ("[WUA install result] {0} ID:{1} -> {2} {3}" -f $obj.Title, $obj.UpdateID, $obj.ResultCode, $obj.HResult)
                $results += $obj
            }

            try {
                Complete-WuCumulativeAttempts -Attempts $verificationAttempts -WuaResults $results -WuaReboot ([bool]$r.RebootRequired) -ScriptPath $PSCommandPath
            } catch { Write-Warning "Cumulative verification could not record this batch. $($_.Exception.Message)" }

            if (-not $script:AllUpdateResults) { $script:AllUpdateResults = @() }
            $script:AllUpdateResults += $results

            Write-DbgDump -Json -Label 'InstallBatch.Results' -Obj ([pscustomobject]@{
                OverallResultCode = $r.ResultCode
                RebootRequired    = [bool]$r.RebootRequired
                UpdateResults     = $results
                AllUpdateResultsCount = (@($script:AllUpdateResults)).Count
            })

            [pscustomobject]@{
                OverallResultCode = $r.ResultCode
                RebootRequired    = $r.RebootRequired
                UpdateResults     = $results
            }
        }

        Write-DbgDump -Json -Label 'NonExclusive' -Obj (Get-DbgUpdateSnapshot $NonExclusive)
        Write-DbgDump -Json -Label 'Exclusive'    -Obj (Get-DbgUpdateSnapshot $Exclusive)

        $installedSomething = $false
        $wuaRequestsReboot = $false

        if ($NonExclusive -and $NonExclusive.Count -gt 0) {
            Write-Host ("$(Get-Date) Installing {0} normal(non-exclusive) update(s) as a batch..." -f $NonExclusive.Count)
            $res = Invoke-WuaInstallBatch -WuaUpdateCol $NonExclusive -Session $Session -Interactive:$Interactive
            if ($res) {
                $installedSomething = $true
                $wuaRequestsReboot = $wuaRequestsReboot -or [bool]$res.RebootRequired
            }
            Write-DbgDump -Json -Label 'InstallPart.AfterNonExclusive' -Obj ([pscustomobject]@{
                InstalledSomething=[bool]$installedSomething
                WuaRequestsReboot=[bool]$wuaRequestsReboot
                BatchResult=$res
            })
        }

        foreach ($u in @($Exclusive)) {
            Write-Host ("$(Get-Date) Installing exclusive update: {0}" -f $u.Title)
            $tmp = New-Object -ComObject 'Microsoft.Update.UpdateColl'
            [void]$tmp.Add($u)

            Write-DbgDump -Json -Label 'InstallPart.Exclusive.OneUpdateSnap' -Obj ([pscustomobject]@{
                Title = $u.Title
                UpdateSnap = (Get-DbgUpdateSnapshot $u)
            })

            $res = Invoke-WuaInstallBatch -WuaUpdateCol $tmp -Session $Session -Interactive:$Interactive
            if ($res) {
                $installedSomething = $true
                $wuaRequestsReboot = $wuaRequestsReboot -or [bool]$res.RebootRequired
            }
            Write-DbgDump -Json -Label 'InstallPart.AfterExclusiveOne' -Obj ([pscustomobject]@{
                InstalledSomething=[bool]$installedSomething
                WuaRequestsReboot=[bool]$wuaRequestsReboot
                BatchResult=$res
            })
        }

        [pscustomobject]@{
            InstalledSomething = $installedSomething
            WuaRequestsReboot  = $wuaRequestsReboot
        }
    }

    <#
    .SYNOPSIS
    Downloads the provided eligible updates by using the supplied update
    session.
    
    .DESCRIPTION
    Starts a download operation for all items in EligibleNotDownloaded and
    reports per-update results to the host.
    Writes diagnostic dump records before download, after download, and after
    result reporting. If a terminating error occurs, some updates may already
    be downloaded.
    
    .OUTPUTS No pipeline output.
    
    .PARAMETER Session
    Update session used to create the downloader.
    
    .PARAMETER EligibleNotDownloaded
    Updates to download in this phase. Each item must be accepted by the
    session downloader and support collection membership.
    #>
    function Invoke-DownloadPhase {
      [CmdletBinding()]
      param(
        [Parameter(Mandatory=$true)]$Session,
        [Parameter(Mandatory=$true)][object[]]$EligibleNotDownloaded
      )

      Write-DbgDump -Json -Label 'DownloadPhase.Inputs' -Obj ([pscustomobject]@{
          Count = (@($EligibleNotDownloaded)).Count
          UpdatesSnap = (Get-DbgUpdateSnapshot $EligibleNotDownloaded)
      })

      $dlColl = New-Object -ComObject 'Microsoft.Update.UpdateColl'
      foreach ($u in $EligibleNotDownloaded) { [void]$dlColl.Add($u) }

      $maxGB = 0
      foreach ($u in $EligibleNotDownloaded) {
        if ($u.MaxDownloadSize) { $maxGB += [math]::Round($u.MaxDownloadSize/1GB,2) }
      }

      Write-Host ("$(Get-Date) Downloading {0} update(s) (at most {1} GB)..." -f $EligibleNotDownloaded.Count, ($maxGB -as [string]))

      $downloader = $Session.CreateUpdateDownloader()
      $downloader.Priority = 3
      $downloader.Updates  = $dlColl

      $dr = $downloader.Download()

      Write-DbgDump -Json -Label 'DownloadPhase.DownloadResult.PreLoopSnapshot' -Obj ([pscustomobject]@{
          UpdateCount = $dlColl.Count
          DownloadResultSnapshot = (Get-DbgDownloadResultSnapshot -DownloadResult $dr -ExpectedCount $dlColl.Count)
          UpdatesSnapPost = (Get-DbgUpdateSnapshot $dlColl)
      })

      for ($i=0; $i -lt $dlColl.Count; $i++) {
        $u  = $dlColl.Item($i)
        $ur = $dr.GetUpdateResult($i)

        Write-Host ("[Download] {0} ID:{1} -> {2} 0x{3:X8}" -f $u.Title,$u.Identity.UpdateID,(Format-WuResultCodeName $ur.ResultCode),$ur.HResult)
      }

      Write-DbgDump -Json -Label 'DownloadPhase.AfterLoop.EligibleNotDownloadedSnap' -Obj (Get-DbgUpdateSnapshot $EligibleNotDownloaded)

      Write-Host "Download phase complete.`n"
    }

    # Removes the "ResumeAfterReboot" ScheduledTask that has been created by Schedule-ContinueWUStartupTask
    function Clear-ContinueWUStartupTask {
        $taskName = 'WindowsUpdateHelper-ResumeAfterReboot'
        try {
            Write-Host ("{0} Checking for startup continuation task '{1}'." -f (Get-Date), $taskName)
            $t = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
            if ($t) {
                Write-Host ("{0} Removing startup continuation task '{1}'." -f (Get-Date), $taskName)
                Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction Stop
                Write-Host ("[Continue] Removed startup task '{0}'." -f $taskName)
            }
        } catch {
            Write-Host -ForegroundColor Yellow ("ERROR: [Continue] Failed to remove startup task '{0}': {1}" -f 'WindowsUpdateHelper-ResumeAfterReboot', $_.Exception.Message)
        }
    }

    function Ensure-WuService {
        $svc = Get-Service wuauserv -ErrorAction Stop
        if ($svc.Status -eq 'Running') { return }
        $delays = 5,10,20
        for ($i=0; $i -lt $delays.Count; $i++) {
            try {
                Start-Service wuauserv
                $svc.WaitForStatus('Running',[TimeSpan]::FromSeconds(15)) | Out-Null
                $svc = Get-Service wuauserv
                if ($svc.Status -eq 'Running') { return }
            } catch {
                Write-Host ("[WUService] Attempt {0} failed: {1}" -f ($i+1), $_.Exception.Message)
            }
            Start-Sleep -Seconds $delays[$i]
        }
        throw "Failed to start 'wuauserv' after retries."
    }

    function Invoke-WuResumeAfterRebootPart {
        <#
        .SYNOPSIS
          Handles "continue after reboot" mode by clearing state and deciding whether to force a reboot.

        .DESCRIPTION
          If -XXX_ResumeAfterReboot is set:
            - Removes the startup task (Clear-ContinueWUStartupTask)
            - Reads a flag file timestamp (by file creation time)
            - If the flag file is "fresh" (<= MaxAgeHours), returns $true to force -Reboot for this run
            - Deletes the flag file (best-effort), and returns the decision

        .PARAMETER XXX_ResumeAfterReboot
          Enables this continuation logic. If not set, the function returns $false immediately.

        .PARAMETER FlagFilePath
          Full path to the continuation flag file.

        .PARAMETER MaxAgeHours
          Maximum age (hours) for the flag file to be considered valid for forcing reboot.

        .OUTPUTS
          Boolean. $true means "force reboot for this continuation run"; $false otherwise.
        #>

        [CmdletBinding()]
        param(
          [switch]$XXX_ResumeAfterReboot,
          [Parameter(Mandatory=$true)][string]$FlagFilePath,
          [int]$MaxAgeHours = 4
        )
      
        if (-not $XXX_ResumeAfterReboot) { return $false }
      
        Clear-ContinueWUStartupTask
      
        if (-not (Test-Path -LiteralPath $FlagFilePath)) {
          Write-Host -ForegroundColor Yellow ("WARNING: [Continue] Flag file not found at {0}; continuing without forcing -Reboot." -f $FlagFilePath)
          return $false
        }
      
        $ts=$null;$raw=$null
        try{
          $raw = (Get-Content -LiteralPath $FlagFilePath -ErrorAction Stop | Select-Object -First 1)
          $raw = ($raw -as [string]).Trim()
          if($raw){
            $ts = [datetime]::ParseExact($raw,'s',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeLocal)
          }
        } catch {
          $ts=$null
        }
      
        $fi = Get-Item -LiteralPath $FlagFilePath
        if(-not $ts){
          Write-Host -ForegroundColor Yellow ("WARNING: [Continue] Flag file '{0}' has no parseable timestamp content ('{1}'). Falling back to LastWriteTime." -f $FlagFilePath, $raw)
          $ts = $fi.LastWriteTime
        }
      
        $age = (Get-Date) - $ts
        $ageHours = [math]::Round($age.TotalHours,2)
      
        $forceReboot = $false
        if ($age.TotalHours -le $MaxAgeHours) {
          Write-Host ("[Continue] Flag timestamp {0} (age {1}h) found in {2}; enabling -Reboot." -f $ts.ToString('s'), $ageHours, $FlagFilePath)
          $forceReboot = $true
        } else {
          Write-Host -ForegroundColor Yellow ("WARNING: [Continue] Flag timestamp {0} (age {1}h) in {2}; NOT forcing -Reboot." -f $ts.ToString('s'), $ageHours, $FlagFilePath)
        }
      
        try {
          Remove-Item -LiteralPath $FlagFilePath -Force -ErrorAction Stop
          Write-Host ("[Continue] Removed flag file {0}." -f $FlagFilePath)
        } catch {
          if (Test-Path -LiteralPath $FlagFilePath) {
            Write-Host -ForegroundColor Yellow ("WARNING: [Continue] Failed to remove flag file '{0}': {1}" -f $FlagFilePath, $_.Exception.Message)
          }
        }
      
        return $forceReboot
    }

    function Invoke-WuSearchAndDisplayPart {
        <#
        .SYNOPSIS
          Searches for applicable updates and displays a summary of the results.

        .DESCRIPTION
          Performs a WUA search using the provided Searcher (which should already have Online set appropriately).
          Builds a friendly table view for visibility (KBs, size, downloaded state, user-input flag, exclusive flag, EULA state).

          Returns the raw WUA search result object so the caller can partition and act on the update COM objects.

        .PARAMETER Searcher
          A WUA UpdateSearcher created from Microsoft.Update.Session. Its Online property controls online/offline scan.

        .OUTPUTS
          The WUA search result object returned by $Searcher.Search(...).
        #>

        [CmdletBinding()]
        param(
            [Parameter(Mandatory=$true)]$Searcher
        )

        Write-Host ("$(Get-Date) Searching for updates -- Online={0} ServerSelection={1} ServiceID='{2}'" -f $searcher.Online,[int]$searcher.ServerSelection,($searcher.ServiceID -as [string]))

        $searchResults = $Searcher.Search("IsInstalled=0 and IsHidden=0")

        $searchCompleted = [int]$searchResults.ResultCode -eq 2
        if (-not $searchCompleted) {
            Write-Warning "Visible Windows Update scan incomplete ($(Get-DescrFromResultCode $searchResults.ResultCode), ResultCode $($searchResults.ResultCode)); returned $($searchResults.Updates.Count) visible update(s)."
        }
        if ($searchResults.Updates.Count -gt 0) {
            Write-Host ("$(Get-Date) Found {0} visible update(s)." -f $searchResults.Updates.Count) -ForegroundColor Magenta
            Write-DbgDump -Json -Label "The Updates" -Obj (Get-DbgUpdateSnapshot $searchResults.Updates)
        } elseif ($searchCompleted) {
            Write-Host "$(Get-Date) No visible updates offered by Windows Update." -ForegroundColor Green
            foreach ($warning in (Get-WuHiddenSecurityWarnings $Searcher)) {
                $message = $warning.Message
                if ($warning.Detail) { $message += " $($warning.Detail)" }
                Write-Warning $message
            }
        }
        Write-Host ""
        return $searchResults
    }

    #------------------------------------------------------------------------
    # START OF MAIN PART OF FUNCTION
    #------------------------------------------------------------------------

    $script:ContinueflagFile = Join-Path "$env:windir\Temp" 'WindowsUpdateHelper.ResumeAfterReboot.flag'
    $script:AllUpdateResults = @()

    if ($script:WuDebugOutputEnabled) {
        Write-Host ("{0} Collecting OS diagnostics from the registry." -f (Get-Date))
        $osDiagnostics = 'unavailable'
        try {
            $osDiagnostics = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop |
                Select-Object ProductName, CurrentBuild
        } catch {
            Write-Host -ForegroundColor Yellow ("WARNING: Could not read OS diagnostics ({0}). OS details unavailable; continuing." -f $_.Exception.Message)
        }
        Write-DbgDump -Json -Label 'InstallPhase.ParamsAndEnv' -Obj ([pscustomobject]@{
            PSCommandPath=$PSCommandPath
            PID=$PID
            ComputerName=$env:COMPUTERNAME
            UserName=$env:USERNAME
            PSVersion=($PSVersionTable.PSVersion.ToString())
            OS=$osDiagnostics
        })
    }

    $rebootPendingAtStart = Test-RebootPending
    if ($rebootPendingAtStart) {Write-Host "INFO: Windows indicates a reboot is already pending before performing any action"}

    if (-not $Download) {
        Write-Host "NOTE: Not doing an online check` and only installing already downloaded updates (Use -Download if you do want downloading and online check)"
    }


    if ($XXX_ResumeAfterReboot) {
        try { Invoke-WuCumulativeVerification -WaitForServicing }
        catch { Write-Warning "Cumulative verification could not finish after reboot. $($_.Exception.Message)" }
    }

    # Handle "continue-after-reboot" mode
    if($RebootAtUntil -ne [datetimeoffset]::MinValue){
        Clear-ContinueWUStartupTask
        $forceReboot=$true
    } else {
        $forceReboot = Invoke-WuResumeAfterRebootPart `
            -XXX_ResumeAfterReboot:$XXX_ResumeAfterReboot `
            -FlagFilePath $script:ContinueflagFile
    }
    if($RebootAtUntil -ne [datetimeoffset]::MinValue -and (Get-Date).ToUniversalTime() -ge $RebootAtUntil.UtcDateTime){
        Write-Host -ForegroundColor Yellow '[RebootAt] Continuation deadline has passed; skipping installation and reboot.'
        return
    }
    if ($forceReboot) { $Reboot = $true }

    Ensure-WuService

    $session  = New-Object -ComObject 'Microsoft.Update.Session'
    $searcher = $session.CreateUpdateSearcher()
    $searcher.Online = [bool]$Download # will only look online if -Download is passed
	
    $searchResults = Invoke-WuSearchAndDisplayPart -Searcher $searcher

    # Partition initial results (and keep the eligible already-downloaded ones)
    $eligibleNotDownloaded = @()
    $eligibleDownloaded = @()
    $skippedUpdates = $false

    for ($i=0; $i -lt $searchResults.Updates.Count; $i++) {
        $u = $searchResults.Updates.Item($i)
        if ($u.InstallationBehavior.CanRequestUserInput -and -not $Interactive) {
            Write-Host "  Skipping $($u.Title) because it is flagged as 'CanRequestUserInput' (Add -Interactive to inlcude it, but be prepared to respond to GUI prompts)." -ForegroundColor Yellow
            $skippedUpdates = $true
            continue
        } elseif ($u.IsDownloaded) { 
            $eligibleDownloaded += $u 
        } else {
            $eligibleNotDownloaded += $u 
            if (-not $Download) {
                Write-Host "  Skipping $($u.Title) because it is not downloaded (add -Download to force)" -ForegroundColor Yellow
                $skippedUpdates = $true
            }
        }
    }

    if ($skippedUpdates) { Write-Host "" } # visual separation

    Write-DbgDump -Json -Label "eligibleDownloaded" -Obj (Get-DbgUpdateSnapshot $eligibleDownloaded)
    Write-DbgDump -Json -Label "eligibleNotDownloaded" -Obj (Get-DbgUpdateSnapshot $eligibleNotDownloaded)

    # Download updates (if needed)
    if ($Download -and $eligibleNotDownloaded -and $eligibleNotDownloaded.Count -gt 0) { 
        Invoke-DownloadPhase -Session $session -EligibleNotDownloaded $eligibleNotDownloaded
    }

    # Build pool from the SAME objects (post-download state, no refresh search)
    $pool = @()

    foreach ($u in @($eligibleDownloaded)) {
        if ($u.IsDownloaded) {
            $pool += $u
        } else {
            Write-Host -ForegroundColor Yellow ("WARNING: Update previously reported as downloaded is now not downloaded: {0}" -f $u.Title)
        }
    }

    foreach ($u in @($eligibleNotDownloaded)) {
        if ($u.IsDownloaded) {
            $pool += $u
        } else {
            if ($Download) { Write-Host "  Skipping $($u.Title) because it is not downloaded (download may have failed)" }
        }
    }

    Write-DbgDump -Json -Label "pool" -Obj (Get-DbgUpdateSnapshot $pool)

    # Partition pool: normal vs exclusive
    $nonExclusive = New-Object -ComObject 'Microsoft.Update.UpdateColl'
    $exclusive = @()
    foreach ($u in $pool) {
        if (-not $u.EulaAccepted) {
            try { $u.AcceptEula() } catch {
                Write-Host -ForegroundColor Yellow ("WARNING: Failed to accept EULA for '{0}': {1}" -f $u.Title, $_.Exception.Message)
                continue
            }
        }
        if ($u.InstallationBehavior.Impact -eq 2) { # WUA iiRequiresExclusiveHandling
            $exclusive += $u
        } else {
            [void]$nonExclusive.Add($u)
        }
    }

    Write-DbgDump -Json -Label "nonExclusive" -Obj (Get-DbgUpdateSnapshot $nonExclusive)
    Write-DbgDump -Json -Label "exclusive" -Obj (Get-DbgUpdateSnapshot $exclusive)

    Write-DbgDump -Json -Label 'InstallPhase.BeforeInstall' -Obj ([pscustomobject]@{
        Interactive=[bool]$Interactive
        AllUpdateResultsCount=$script:AllUpdateResults.Count
    })

    $installFacts = Invoke-WuInstallPart -Session $session -NonExclusive $nonExclusive -Exclusive $exclusive -Interactive:$Interactive
    $installedSomething = [bool]$installFacts.InstalledSomething
    $wuaRequestsReboot = [bool]$installFacts.WuaRequestsReboot

    Write-DbgDump -Json -Label 'InstallPhase.AllUpdateResults' -Obj $script:AllUpdateResults

	if ($Interactive -and $script:AllUpdateResults.Count -eq 0) {
		# No udpates found and this is an -Interactive run; let's check if optional updates are available
		Write-Host "Checking if there are any OPTIONAL updates available (will not download nor install)."
		$s=New-Object -ComObject Microsoft.Update.Session
		$searcher=$s.CreateUpdateSearcher()
		$searcher.Online=$true
		$searcher.ServerSelection=2  # Windows Update (not Microsoft Update)

		$results=$searcher.Search("IsInstalled=0 and IsHidden=0 and DeploymentAction='OptionalInstallation'")
		if ($results.Updates.Count -gt 0){
			Write-Host "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~" -ForegroundColor DarkGreen
			Write-Host "Note that there are some *OPTIONAL* updates available (the command to install them is also shown):" -ForegroundColor DarkGreen
			$results.Updates | %{
				Write-Host "  * $($_.Title) "-ForegroundColor DarkGreen
				Write-Host "    & '$PSCommandPath' -InstallOptional $($_.Identity.UpdateID)" -ForegroundColor DarkGray
			}
			Write-Host ""
			Write-Host "These you must install manually." -ForegroundColor DarkGreen
			Write-Host "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~" -ForegroundColor DarkGreen
			Write-Host ""
		}
	}

    # Post-install reboot handling
    $plan=Get-WuRebootPlan `
      -InstalledSomething:$installedSomething `
      -WuaRequestsReboot:$wuaRequestsReboot `
      -RebootPendingAtStart:$rebootPendingAtStart `
      -AllUpdateResults:$script:AllUpdateResults `
      -Reboot:$Reboot `
      -RebootAnyway:$RebootAnyway `
      -RebootAt $RebootAt `
      -RebootAtUntil $RebootAtUntil `
      -XXX_ResumeAfterReboot:$XXX_ResumeAfterReboot

    Invoke-WuApplyRebootPlan -Plan $plan -ScriptPath $PSCommandPath -FlagFilePath $script:ContinueflagFile

}

# -------------------------------------------------------------------------------------------------
# END
#       Function(s) that implememt the NORMAL mode of operation
#       (where we install updates)
# -------------------------------------------------------------------------------------------------

# Verification-only startup path. It does not enter installation or reboot handling.
if ($PSCmdlet.ParameterSetName -eq 'VerifyCumulative') {
    Assert-Elevated
    if (-not (Read-WuCumulativeAttempts | Where-Object State -in @('AwaitingReboot','AwaitingVerification'))) { return }
    $verificationLog = Start-WuTranscript
    try { Invoke-WuCumulativeVerification -WaitForServicing }
    finally { if ($verificationLog.TranscriptEnabled) { Stop-Transcript | Out-Null } }
    return
}

# Installation requires an explicit request or a compatible installation switch.
if ($PSCmdlet.ParameterSetName -eq 'Install' -and -not (
    $Install -or $Download -or $Reboot -or $RebootAnyway -or
    $PSBoundParameters.ContainsKey('RebootAt') -or $XXX_ResumeAfterReboot -or
    $XXX_RebootAtUntil -ne [datetimeoffset]::MinValue
)) {
    Write-Host @'
WindowsUpdatesHelper.ps1 - choose one mode:
  STATUS   -Status           Show update health, cumulative verification, and online scan results.
           -Status Offline   Show update health using cached update information.
  INSTALL  -Install          Install updates already downloaded.
           -Install -Download -Reboot   Download, install, and reboot if needed.
  HISTORY  -ShowHistory      List past update operations and results.

-Download and -Reboot imply -Install for compatibility.
Status and history do not download update payloads, install updates, or reboot.
For full help: Get-Help .\WindowsUpdatesHelper.ps1 -Full
'@
    return
}

# Internal child process for the read-only status scan.
if ($PSCmdlet.ParameterSetName -eq 'StatusScan') {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    [Console]::OutputEncoding = [Text.Encoding]::UTF8
    try {
        [Console]::Write([Management.Automation.PSSerializer]::Serialize((Get-WuStatusScan $XXX_StatusScan), 4))
    } catch {
        [Console]::Error.WriteLine($_.Exception.Message)
        exit 1
    }
    return
}

# Status must exit before logging, task cleanup, or any update/reboot operations.
if ($PSCmdlet.ParameterSetName -eq 'Status') {
    Get-WuPendingUpdateStatus -Mode $StatusMode -ShowDetails:([bool]$PSBoundParameters['Debug'])
    return
}

# Validate the schedule before logging, task cleanup, or update work.
if($PSBoundParameters.ContainsKey('RebootAt')){
  [void](Get-WuRebootTime -Schedule $RebootAt)
}
if($XXX_RebootAtUntil -ne [datetimeoffset]::MinValue -and (-not $XXX_ResumeAfterReboot -or $RebootAt)){
  throw '-XXX_RebootAtUntil is only valid for an internal continuation without -RebootAt.'
}

# ----- Logging / transcript -----
$script:WuDebugOutputEnabled = ($PSBoundParameters.ContainsKey('Debug') -and [bool]$PSBoundParameters['Debug'])
$script:TranscriptEnabled = (Start-WuTranscript -EmitStatus:$script:WuDebugOutputEnabled).TranscriptEnabled
if ($script:WuDebugOutputEnabled) {
  Write-Host "Debug: Command: $($MyInvocation.Line)" -ForegroundColor DarkGray
  Write-Host "Debug: Arguments:" -ForegroundColor DarkGray
  $MyInvocation.BoundParameters.GetEnumerator() |
    Sort-Object Key |
    ForEach-Object{
      Write-Host ("  -{0} = {1}" -f $_.Key,$_.Value) -ForegroundColor DarkGray
    }
  for($i=0;$i -lt $args.Count;$i++){
    Write-Host ("  args[{0}] = {1}" -f $i,$args[$i]) -ForegroundColor DarkGray
  }
}

#-------------------------------------------------------------------------------
# Implement -AbortReboot
#-------------------------------------------------------------------------------
if($AbortReboot){
    Assert-Elevated
    foreach($taskName in @('WindowsUpdateHelper-ScheduledReboot','WindowsUpdateHelper-ForcedReboot','WindowsUpdateHelper-ResumeAfterReboot')){
      $task=Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
      if($task){
        try {
          if($task.State -eq 'Running'){ Stop-ScheduledTask -TaskName $taskName -ErrorAction Stop }
        } catch { Write-Host -ForegroundColor Yellow ("WARNING: Could not stop task '{0}': {1}" -f $taskName,$_.Exception.Message) }
        try {
          Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction Stop | Out-Null
          Write-Host ("Cancelled task '{0}'." -f $taskName)
        } catch { Write-Host -ForegroundColor Yellow ("WARNING: Could not remove task '{0}': {1}" -f $taskName,$_.Exception.Message) }
      }
    }
    $flag=Join-Path "$env:windir\Temp" 'WindowsUpdateHelper.ResumeAfterReboot.flag'
    try {
      if(Test-Path -LiteralPath $flag){ Remove-Item -LiteralPath $flag -Force -ErrorAction Stop }
    } catch { Write-Host -ForegroundColor Yellow ("WARNING: Could not remove continuation flag: {0}" -f $_.Exception.Message) }
    shutdown.exe /a
    if ($LASTEXITCODE -eq 0) {Write-Host -ForegroundColor green "Reboot aborted."}
    if($script:TranscriptEnabled){try{Stop-Transcript|Out-Null;$script:TranscriptEnabled=$false}catch{}}
    return
}

# Scheduled actions must not perform update work or use the forced-reboot path.
if($XXX_ScheduledRebootAt -ne [datetimeoffset]::MinValue){
    Assert-Elevated
    try {
      Invoke-WuScheduledReboot -At $XXX_ScheduledRebootAt -ScriptPath $PSCommandPath -FlagFilePath (Join-Path "$env:windir\Temp" 'WindowsUpdateHelper.ResumeAfterReboot.flag') -ContinueAfterReboot:$XXX_ContinueAfterReboot
    } finally {
      if($script:TranscriptEnabled){try{Stop-Transcript|Out-Null;$script:TranscriptEnabled=$false}catch{}}
    }
    return
}

# Legacy cleanup only: never remove a future -RebootAt task on another run.
if (-not $XXX_RebootNow) {
  Remove-WuForcedRebootTask -Context 'during startup cleanup'
}

#-------------------------------------------------------------------------------
# Implement -XXX_RebootNow
#-------------------------------------------------------------------------------
# MAYBE TODO: postpone reboot for a few minutes if we suspect an installation 
# is still going on (maybe from high CPU or disk activity or from processess 
# related to installations).
# Rationale: I observed a case, where after the windows updated some Lenovo 
# drivers/firmware, some other Lenovo udpates kicked of. 
if($XXX_RebootNow){
  if(-not $XXX_RebootArmedAt){
    Write-Host -ForegroundColor Red "WARNING: -XXX_RebootNow was passed without -XXX_RebootArmedAt. Will NOT reboot."
    if($script:TranscriptEnabled){try{Stop-Transcript|Out-Null;$script:TranscriptEnabled=$false}catch{}}
    return
  }
  Assert-Elevated

  $armedText=(($XXX_RebootArmedAt -as [string]).Trim())
  $armed=[datetime]::MinValue
  # New tasks use round-trip UTC timestamps; accept legacy local timestamps too.
  if(-not [datetime]::TryParseExact($armedText,[string[]]@('o','s'),[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind,[ref]$armed)){
    Write-Host -ForegroundColor Red ("WARNING: -XXX_RebootNow was passed but -XXX_RebootArmedAt is not a valid timestamp ('{0}'). Refusing to reboot." -f $armedText)
    if($script:TranscriptEnabled){try{Stop-Transcript|Out-Null;$script:TranscriptEnabled=$false}catch{}}
    return
  }
  $armedUtc=$armed.ToUniversalTime()

  Remove-WuForcedRebootTask -Context 'before reboot'

  try{
    Write-Host ("{0} Estimating system boot time using GetTickCount64 before the forced-reboot check." -f (Get-Date))
    $bootUtc=Get-WuSystemBootTimeUtc
    if($bootUtc -gt $armedUtc){
      Write-Host -ForegroundColor Yellow ("Skipping forced reboot because we already rebooted (estimated boot time {0} is after armed-at {1})." -f $bootUtc.ToString('o'),$armedUtc.ToString('o'))
      if($script:TranscriptEnabled){try{Stop-Transcript|Out-Null;$script:TranscriptEnabled=$false}catch{}}
      return
    }
  } catch {
    Write-Host -ForegroundColor Yellow ("[ForcedReboot] WARNING: Could not read system boot time ({0}). Proceeding with forced reboot." -f $_.Exception.Message)
  }

  write-Host "Executing shutdown.exe /f /r /t 0 /c ..."
  if($script:TranscriptEnabled){try{Stop-Transcript|Out-Null;$script:TranscriptEnabled=$false}catch{}}
  shutdown.exe /f /r /t 0 /c "WindowsUpdatesHelper.ps1: reboot after installing Windows Updates (FORCED)" /d p:0:0
  return
}

#-------------------------------------------------------------------------------
# Implement -Logs / -ListRecentLogs
#-------------------------------------------------------------------------------
if($ListRecentLogs){
    Get-WindowsUpdateHelperLogFiles -RecentCount 10 -All:$ListAll
    if($script:TranscriptEnabled){try{Stop-Transcript|Out-Null;$script:TranscriptEnabled=$false}catch{}}
    return
}

if($InstallOptional){
    Invoke-WuInstallOptionalByUpdateId -UpdateId:$InstallOptional -Interactive
    if($script:TranscriptEnabled){try{Stop-Transcript|Out-Null;$script:TranscriptEnabled=$false}catch{}}
    return
}

#-------------------------------------------------------------------------------
# Implement -History / -ShowHistory (where we show windows updates history)
#-------------------------------------------------------------------------------
if ($ShowHistory) {
    $p = @{ MaxResults = $MaxResults; IncludeAV = $IncludeAV; MaxScanEntries = $MaxScanEntries }
    if ($PSBoundParameters.ContainsKey('LastDays')) { $p.LastDays = $LastDays }
    Get-WindowsUpdateHistory @p
    if($script:TranscriptEnabled){try{Stop-Transcript|Out-Null;$script:TranscriptEnabled=$false}catch{}}
    return
}

#-------------------------------------------------------------------------------
# Implement normal "Install" mode of operation (where we install updates)
#-------------------------------------------------------------------------------
Assert-Elevated
$srcForceSystemToNotSleep=@"
using System;
using System.Runtime.InteropServices;
public static class Awake {
  [DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint es);
  public const uint ES_CONTINUOUS=0x80000000, ES_SYSTEM_REQUIRED=0x00000001, ES_DISPLAY_REQUIRED=0x00000002;
}
"@
if(-not ("Awake" -as [type])){ Add-Type -TypeDefinition $srcForceSystemToNotSleep -ErrorAction Stop }
[Awake]::SetThreadExecutionState([Awake]::ES_CONTINUOUS -bor [Awake]::ES_SYSTEM_REQUIRED) | Out-Null
try {
    $ErrorActionPreference = 'Stop'
    Invoke-InstallPhase `
        -Download:$Download `
        -Reboot:$Reboot `
        -RebootAnyway:$RebootAnyway `
        -RebootAt $RebootAt `
        -RebootAtUntil $XXX_RebootAtUntil `
        -XXX_ResumeAfterReboot:$XXX_ResumeAfterReboot `
        -Interactive:$Interactive
} finally {
    [Awake]::SetThreadExecutionState([Awake]::ES_CONTINUOUS) | Out-Null
    if($script:TranscriptEnabled){try{Stop-Transcript|Out-Null;$script:TranscriptEnabled=$false}catch{}}
}

if($script:TranscriptEnabled){try{Stop-Transcript|Out-Null;$script:TranscriptEnabled=$false}catch{}}
