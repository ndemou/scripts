<#
.SYNOPSIS
Installs or updates the GetComputerHealth scripts from a release package.

.DESCRIPTION
Missing files are created. Existing files that differ are replaced.
Identical files are left unchanged. If this script updates itself,
it re-invokes the updated copy. When replacing a file, backup copies
are created in the installation's temp directory.
Does not install PowerShell modules or change PSGallery trust settings.

The updater also tracks a small "release marker" for the currently
installed code and for the target update source. A release marker is a
stable identifier for a specific release source, typically derived from
GitHub release metadata or from a manually supplied zip file name plus
its content hash. These markers are cached locally and let the updater
decide whether the requested update is already installed, whether it can
skip re-downloading or reapplying files, and when `-Reinstall` should
force the update to run again.

.PARAMETER Reinstall
Forces reinstall even when installed release matches target release.

.PARAMETER UpdateFromZip
Overides the default which is to fetch the latest GitHub release.

.PARAMETER Version
Explicit semantic version to associate with `-UpdateFromZip` when the zip
file name does not already embed a version token such as `v4.4.3`.
Use `X.Y.Z` or `vX.Y.Z`. 

.PARAMETER ForceRefreshReleaseMetadata
Overides the default which is to cache latest-release metadata locally
for a few minutes (to avoid querying GitHub on every run).

.PARAMETER Config
Hashtable or PowerShell data file path for customized installs. `Options.InstallDir`
sets the install root; `ConfigFiles` writes named .psd1 files under the config folder.

.PARAMETER SelfRerunCount
Internal use only. Tracks the one-time self-rerun pass count.

.PARAMETER PersistReleaseMarker
Internal use only. Carries the resolved release marker across self-rerun.

.PARAMETER StagedRelease
Internal use only. Reuses the release prepared by the first pass.

.PARAMETER GenerateConfigPsd1
Creates a template PowerShell data file named GetComputerHealth.install.psd1 in the current
working directory, then exits. Customize that file and pass its path to -Config.

.PARAMETER ScheduleDailyInvokationAt
Creates or updates a daily scheduled task for Invoke-GetComputerHealth.ps1
at the specified 24-hour time in HH:mm format, then exits. The script and
its parent directories must be protected from untrusted changes.

.EXAMPLE
.\Update-GetHealthCode.ps1

Checks the locally cached latest-release metadata, refreshes it from
GitHub when needed, and installs the latest published release when its
marker/version is not equivalent to the installed release, unless disabled by config.

.EXAMPLE
.\Update-GetHealthCode.ps1 -UpdateFromZip C:\Downloads\GetComputerHealth-v4.4.3.zip

.EXAMPLE
.\Update-GetHealthCode.ps1 -ScheduleDailyInvokationAt 07:12

#>
[CmdletBinding()]
param(
  [switch]$Reinstall,
  [string]$UpdateFromZip,
  [string]$Version,
  [switch]$ForceRefreshReleaseMetadata,
  [object]$Config,
  [switch]$GenerateConfigPsd1,
  [ValidatePattern('^\d{2}:\d{2}$')][string]$ScheduleDailyInvokationAt,
  [Parameter(DontShow=$true)][int]$SelfRerunCount = 0,
  [Parameter(DontShow=$true)][string]$PersistReleaseMarker,
  [Parameter(DontShow=$true)][hashtable]$StagedRelease
)


function Get-EarlyGchInstallConfigSection {
  param(
    [AllowNull()]$ConfigObject,
    [Parameter(Mandatory)][string]$Key
  )

  if ($null -eq $ConfigObject) { return $null }
  if ($ConfigObject -is [hashtable]) {
    if ($ConfigObject.ContainsKey($Key)) { return $ConfigObject[$Key] }
    return $null
  }
  if ($ConfigObject.PSObject.Properties[$Key]) { return $ConfigObject.$Key }
  return $null
}

function Resolve-EarlyGchInstallConfig {
  param([AllowNull()]$InputObject)

  if ($null -eq $InputObject) { return $null }
  if ($InputObject -is [string]) {
    $configPath = [string]$InputObject
    if ([string]::IsNullOrWhiteSpace($configPath)) { return $null }
    if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
      throw "Install configuration file not found: '$configPath'"
    }
    return (Import-PowerShellDataFile -LiteralPath $configPath -ErrorAction Stop)
  }
  return $InputObject
}

function Get-EarlyGchInstallConfigValue {
  param(
    [Parameter(Mandatory)]$ConfigObject,
    [Parameter(Mandatory)][string]$Key
  )

  if ($ConfigObject -is [hashtable]) { return $ConfigObject[$Key] }
  return $ConfigObject.$Key
}

####################################################################
#
#  START OF CONFIG
#
$script:InstallConfig = Resolve-EarlyGchInstallConfig -InputObject $Config
$SCRIPT_BIN_DIR = (Resolve-Path -LiteralPath $PSScriptRoot).Path
$installOptions = Get-EarlyGchInstallConfigSection -ConfigObject $script:InstallConfig -Key 'Options'
if ($installOptions -and ((($installOptions -is [hashtable]) -and $installOptions.ContainsKey('InstallDir')) -or ($installOptions.PSObject.Properties['InstallDir']))) {
  $installDir = [string](Get-EarlyGchInstallConfigValue -ConfigObject $installOptions -Key 'InstallDir')
  if ([string]::IsNullOrWhiteSpace($installDir)) {
    throw 'Config.Options.InstallDir cannot be empty.'
  }
  $ROOT_DIR = [System.IO.Path]::GetFullPath($installDir)
  $SCRIPT_BIN_DIR = Join-Path $ROOT_DIR 'bin'
}
elseif ((Split-Path -Leaf $SCRIPT_BIN_DIR) -ine 'bin') {
  throw "Refusing to run. Update-GetHealthCode.ps1 must be located in and executed from a 'bin' folder unless -Config @{ Options = @{ InstallDir = ... } } is provided. Current script location: '$SCRIPT_BIN_DIR'."
}
else {
  $ROOT_DIR = Split-Path -Parent $SCRIPT_BIN_DIR
}

$DEST_DIR = $SCRIPT_BIN_DIR
$BAK_DIR  = Join-Path $ROOT_DIR 'temp'
$CFG_DIR  = Join-Path $ROOT_DIR 'config'
$LOG_DIR  = Join-Path $ROOT_DIR 'log'
$script:UpdateTranscriptStarted = $false
$script:UpdateTranscriptTempPath = $null
$script:UpdateTranscriptFinalPath = $null
$script:UpdateTranscriptTimestamp = (Get-Date)
$REPO_URL = 'https://github.com/ndemou/GetComputerHealth'
$SHOW_AS_POSTPONED_WINDOW_DAYS = 150
$REPO_REF = 'main'
$GCH_CONFIG_PATH = $null
$LATEST_RELEASE_METADATA_CACHE_PATH = $null
$RELEASE_METADATA_CACHE_TTL_MINUTES = 60
$ZIP_CACHE_PATTERN = 'GetComputerHealth-release-*.zip'
$MANUAL_ZIP_CACHE_PATTERN = 'GetComputerHealth-MANUAL-UPDATE-*.zip'
$repoSlug = $null
#
#  END OF CONFIG
#
####################################################################

####################################################################
#
#  HELPER FUNCTIONS START
#
function Write-UpdateEvent {
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$Message)

  if ([string]::IsNullOrWhiteSpace($Message)) { return }
  Write-Host $Message
}

function Write-UpdateTiming {
  param([string]$Phase, [System.Diagnostics.Stopwatch]$Timer)

  Write-UpdateEvent ('Timing: {0} took {1:F3} s' -f $Phase, $Timer.Elapsed.TotalSeconds)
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
function Test-PrivilegedProcess {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return $id.IsSystem -or [Security.Principal.WindowsPrincipal]::new($id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

# DO NOT EDIT HERE - generated from scripts/release/common-functions.ps1
function Initialize-GchAclNative {
    # Set permissions on the same handle that was checked for links. Do not
    # recursively follow paths on the strength of an earlier directory listing.
    if (-not ('GchPathAcl' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;

public static class GchPathAcl {
    [StructLayout(LayoutKind.Sequential)]
    struct Info {
        public FileAttributes Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Modified;
        public uint Volume, High, Low, Links, IndexHigh, IndexLow;
    }

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle file, out Info info);
    [DllImport("ntdll.dll")]
    static extern int NtSetSecurityObject(SafeFileHandle file, uint parts, byte[] descriptor);
    [DllImport("ntdll.dll")]
    static extern int RtlNtStatusToDosError(int status);

    static readonly RawSecurityDescriptor Folder =
        new RawSecurityDescriptor("O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)");
    static readonly RawSecurityDescriptor FileAcl =
        new RawSecurityDescriptor("O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)");

    [DllImport("ntdll.dll")]
    static extern int NtQuerySecurityObject(SafeFileHandle file, uint parts,
        [Out] byte[] descriptor, int length, out int needed);

    public static RawSecurityDescriptor ReadAcl(SafeFileHandle h) {
        // GetSecurityInfo can infer inheritance or protection by comparing
        // legacy ACLs to their parent. Back up the stored owner and DACL.
        int needed;
        var bytes = new byte[1024];
        int status = NtQuerySecurityObject(h, 5, bytes, bytes.Length, out needed);
        if (status == unchecked((int)0xc0000023)) { // STATUS_BUFFER_TOO_SMALL
            bytes = new byte[needed];
            status = NtQuerySecurityObject(h, 5, bytes, bytes.Length, out needed);
        }
        if (status < 0) throw new Win32Exception(RtlNtStatusToDosError(status));
        return new RawSecurityDescriptor(bytes, 0);
    }

    public static bool IsStrict(RawSecurityDescriptor sd, bool dir) {
        var target = dir ? Folder : FileAcl;
        var rules = sd.DiscretionaryAcl;
        var expected = target.DiscretionaryAcl;
        return sd.Owner == target.Owner && (sd.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0 &&
            rules != null && rules.Count == 2 &&
            ((rules[0] == expected[0] && rules[1] == expected[1]) ||
             (rules[0] == expected[1] && rules[1] == expected[0]));
    }

    public static SafeFileHandle Open(string path, bool dir, bool writable, out ulong id) {
        if (path.EndsWith(".") || path.EndsWith(" ") || Path.GetFullPath(path) != path)
            throw new IOException("Ambiguous name: " + path);
        // OPEN_REPARSE_POINT | BACKUP_SEMANTICS. Do not share delete access.
        uint access = writable ? 0x000e0080u : 0x00020080u;
        var h = CreateFile(path, access, 3, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
        try {
            Info i;
            if (h.IsInvalid || !GetFileInformationByHandle(h, out i))
                throw Failure(path, Marshal.GetLastWin32Error());
            if ((i.Attributes & FileAttributes.ReparsePoint) != 0 ||
                dir != ((i.Attributes & FileAttributes.Directory) != 0) || (!dir && i.Links != 1))
                throw new IOException("Link or changed object: " + path);

            id = ((ulong)i.IndexHigh << 32) | i.IndexLow;
            return h;
        } catch { h.Dispose(); throw; }
    }

    public static void SetAcl(SafeFileHandle h, RawSecurityDescriptor target) {
        // Write the owner and protected DACL only on h. Do not trigger
        // Win32 propagation of inheritable rules to existing children.
        var bytes = new byte[target.BinaryLength];
        target.GetBinaryForm(bytes, 0);
        int status = NtSetSecurityObject(h, 0x80000005, bytes);
        if (status < 0) throw new Win32Exception(RtlNtStatusToDosError(status));
    }

    static IOException Failure(string path, int code) {
        return new IOException(path + " (Win32 " + code + "): " + new Win32Exception(code).Message);
    }

    public sealed class Entry {
        public string Path, Before, State;
        public bool Directory, Verified;
        public ulong Id;
        public RawSecurityDescriptor Original, Target;
    }

    // Keep parent handles open during each walk, including the final write.
    // A nonrecursive list is a single chain from the first managed parent
    // to the last target. Recursion starts only at the last target.
    public static List<Entry> Scan(string[] paths, bool recurse) {
        var entries = new List<Entry>();
        Visit(paths[0], paths, 0, recurse, entries, null, false);
        return entries;
    }

    public static void Check(string[] paths, bool recurse, List<Entry> entries, bool apply) {
        var remaining = new Dictionary<string,Entry>(StringComparer.Ordinal);
        foreach (var e in entries) remaining.Add(e.Path, e);
        Visit(paths[0], paths, 0, recurse, null, remaining, apply);
        if (remaining.Count != 0) throw new IOException("An object disappeared during review. Run the check again.");
    }

    static void Visit(string path, string[] paths, int index, bool recurse, List<Entry> inventory,
                      Dictionary<string,Entry> remaining, bool apply) {
        bool dir = (File.GetAttributes(path) & FileAttributes.Directory) != 0;
        Entry entry = null;
        if (remaining != null && !remaining.TryGetValue(path, out entry))
            throw new IOException("Unexpected new object: " + path);
        bool write = apply && entry.Target != null;
        ulong id;
        using (var h = Open(path, dir, write, out id)) {
            try {
                var sd = ReadAcl(h);
                var sddl = sd.GetSddlForm(AccessControlSections.Owner | AccessControlSections.Access);
                if (inventory != null) {
                    inventory.Add(new Entry { Path = path, Directory = dir, Id = id, Original = sd, Before = sddl });
                } else {
                    if (entry.Id != id || entry.Directory != dir || entry.Before != sddl)
                        throw new IOException("Object or ACL changed during review: " + path);
                    if (write) {
                        SetAcl(h, entry.Target);
                        var after = ReadAcl(h);
                        if (after.Owner != entry.Target.Owner ||
                            (after.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0 ||
                            after.DiscretionaryAcl == null ||
                            after.DiscretionaryAcl.Count != entry.Target.DiscretionaryAcl.Count)
                            throw new IOException("Owner or DACL verification failed: " + path);
                        for (int i = 0; i < after.DiscretionaryAcl.Count; ++i)
                            if (after.DiscretionaryAcl[i] != entry.Target.DiscretionaryAcl[i])
                                throw new IOException("ACL verification failed: " + path);
                        entry.Verified = true;
                        entry.Before = after.GetSddlForm(AccessControlSections.Owner | AccessControlSections.Access);
                    }
                    remaining.Remove(path);
                }
            } catch (Win32Exception error) { throw Failure(path, error.NativeErrorCode); }

            if (index + 1 < paths.Length) {
                if (!dir || Path.GetDirectoryName(paths[index+1]) != path)
                    throw new IOException("Invalid parent: " + path);
                Visit(paths[index+1], paths, index+1, recurse, inventory, remaining, apply);
            } else if (recurse && dir) {
                foreach (string child in Directory.EnumerateFileSystemEntries(path))
                    Visit(child, paths, index, true, inventory, remaining, apply);
            }
        }
    }
}
'@
    }
}

# DO NOT EDIT HERE - generated from scripts/release/common-functions.ps1
function Get-GchAclState {
    param($Descriptor, [bool]$Directory)
    if ($null -eq $Descriptor.Owner -or $Descriptor.Owner.Value -notin 'S-1-5-32-544','S-1-5-18') {
        return 'Untrusted owner'
    }
    if (Test-AdminReadAcl -Descriptor $Descriptor -Directory:$Directory) { return 'Ready' }
    if ([GchPathAcl]::IsStrict($Descriptor, $Directory)) { return 'Admin-only' }
    if ($null -eq $Descriptor.DiscretionaryAcl) { return 'Missing DACL' }
    foreach ($ace in $Descriptor.DiscretionaryAcl) {
        if ($ace -is [Security.AccessControl.QualifiedAce] -and $ace.AceQualifier -eq 'AccessAllowed') {
            $sid = $ace.SecurityIdentifier.Value
            if ($sid -eq 'S-1-5-4') { return 'Interactive access without the exact conditional Deny and read policy' }
            if ($sid -notin 'S-1-5-32-544','S-1-5-18') { return "Unexpected access for $sid" }
        }
    }
    return 'Unexpected permissions or inheritance for the administrator-only policy'
}

# DO NOT EDIT HERE - generated from scripts/release/common-functions.ps1
function Save-GchAclBackup {
    param($Changes, [string]$Store)
    New-ProtectedDirectory -Path $store
    $backup = Join-Path $store ("Path-{0}.tsv" -f [guid]::NewGuid())
    $writer = [IO.StreamWriter]::new([IO.File]::Open($backup, 'CreateNew', 'Write', 'None'))
    try {
        foreach ($item in $Changes) {
            $writer.WriteLine($item.Path + [char]9 + $item.Before)
        }
    } finally { $writer.Dispose() }
    Assert-ProtectedFilePath -Path $backup
    return $backup
}

# DO NOT EDIT HERE - generated from scripts/release/common-functions.ps1
function Invoke-PathSecurityPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$Paths,
        [switch]$Recurse,
        [switch]$AutoFix,
        [switch]$WhatIfOnly
    )
    $ErrorActionPreference = 'Stop'
    $parent = [IO.Path]::GetDirectoryName($Paths[0])
    if (-not $parent) { throw 'A drive root cannot be repaired.' }
    # Validate outside the repair scope first. The selected objects may
    # have untrusted owners and ACLs until the handle-based repair finishes.
    $rootChild = $parent -eq [IO.Path]::GetPathRoot($Paths[0])
    $childDirectory = $rootChild -and [IO.Directory]::Exists($Paths[0])
    Assert-ProtectedFilePath -Path $parent -Directory -ForChildDirectory:$childDirectory
    Initialize-GchAclNative
    $store = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'GetComputerHealth-AclBackups'
    if ($store -eq $Paths[0] -or $store.StartsWith($Paths[0] + '\',[StringComparison]::OrdinalIgnoreCase) -or
        $Paths[0].StartsWith($store + '\',[StringComparison]::OrdinalIgnoreCase)) {
        throw 'The target and the ACL backup directory must be separate.'
    }

    $folderAcl = Get-AdminReadDescriptor -Directory
    $fileAcl = Get-AdminReadDescriptor
    $plan = [GchPathAcl]::Scan($Paths, $Recurse.IsPresent)
    if ($childDirectory -and -not $plan[0].Directory) { throw "Expected a directory at '$($Paths[0])'." }
    if ($Recurse -and -not $plan[0].Directory) { throw 'Use -Recurse with a directory.' }
    $repairs = 0
    $changes = @(foreach ($item in $plan) {
        $item.State = Get-GchAclState $item.Original $item.Directory
        if ($item.State -eq 'Ready') { continue }
        if ($item.State -ne 'Admin-only') { $repairs++ }
        $item.Target = if ($item.Directory) { $folderAcl } else { $fileAcl }
        $item
    })
    $target = $Paths[-1]
    $targetIsDirectory = $plan[$Paths.Count - 1].Directory
    if (-not $changes.Count) {
        [GchPathAcl]::Check($Paths, $Recurse.IsPresent, $plan, $false)
        Assert-ProtectedFilePath -Path $target -Directory:$targetIsDirectory
        Write-Host "Secure path. Verified ancestors and $($plan.Count) objects for '$target'. No changes needed."
        return
    }

    Write-Host "Checked $($plan.Count) objects for '$target'. Changes needed on $($changes.Count)."
    $confirmPlan = -not $AutoFix -and ($repairs -or $Recurse)
    $canApply = -not $WhatIfOnly -and (Test-PrivilegedProcess)
    if ($WhatIfOnly -or $confirmPlan) { Show-GchAclPlan $changes -ForApproval:$canApply }
    if ($WhatIfOnly) { Write-Host 'Preview only. No changes made.'; return }
    if (-not $canApply) { throw 'Changes require an elevated session. No changes made.' }
    if ($confirmPlan) {
        try { $answer = Read-Host 'Apply all changes shown above? [y/N]' }
        catch { $answer = '' }
        if ($answer -notin 'y','yes') { Write-Host 'Cancelled. No changes made.'; return }
    }
    Assert-ProtectedFilePath -Path $parent -Directory -ForChildDirectory:$childDirectory
    [GchPathAcl]::Check($Paths, $Recurse.IsPresent, $plan, $false)
    $backup = Save-GchAclBackup $changes $store
    Write-Host "Owner and DACL backup saved to $backup"
    try {
        [GchPathAcl]::Check($Paths, $Recurse.IsPresent, $plan, $true)
        [GchPathAcl]::Check($Paths, $Recurse.IsPresent, $plan, $false)
        Assert-ProtectedFilePath -Path $target -Directory:$targetIsDirectory
        Write-Host "Updated and verified $($changes.Count) objects. Verified the full selection for '$target'."
    } catch {
        $pending = @($changes | Where-Object { -not $_.Verified })
        Write-Warning "Verified $($changes.Count - $pending.Count) changes. Pending or unverified: $($pending.Count). Backup: $backup"
        foreach ($item in ($pending | Select-Object -First 10)) { Write-Warning $item.Path }
        if ($pending.Count -gt 10) { Write-Warning 'Showing only the first 10 pending paths. Run a fresh preview for the full list.' }
        throw
    }
}

# DO NOT EDIT HERE - generated from scripts/release/common-functions.ps1
function Assert-HealthScriptPath {
    # Never accept a command-line opt-out when actually running elevated.
    param([Parameter(Mandatory)][string]$Path, [switch]$Directory)
    if ($null -ne $healthVerifiedPaths) {
        Assert-ProtectedFilePath -Path $Path -Directory:$Directory -VerifiedPaths $healthVerifiedPaths
    }
}

# DO NOT EDIT HERE - generated from scripts/release/common-functions.ps1
function Repair-GchITDirectory {
    <#
    .SYNOPSIS
    Migrates the dedicated C:\IT administration tree to Administrators and SYSTEM.
    .DESCRIPTION
    Runs once per computer before a privileged GCH install or update. Saves
    owner and DACL data outside the tree before the first change. A failed
    attempt leaves the backup and no completion record, so it can be retried.
    .PARAMETER InstallRoot
    GCH installation directory, the parent of bin. Other locations are ignored.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$InstallRoot)

    $ErrorActionPreference = 'Stop'
    $tree = 'C:\IT'
    $root = $InstallRoot.TrimEnd('\')
    if (-not ($root.Equals($tree, [StringComparison]::OrdinalIgnoreCase) -or
              $root.StartsWith("$tree\", [StringComparison]::OrdinalIgnoreCase))) { return }
    if ([IO.Path]::GetFullPath($root) -cne $root -or $root.Substring(3) -match '[:/*?"<>|%]|[. ](\\|$)') {
        throw "Refusing ambiguous installation path '$root'."
    }
    if (-not (Test-PrivilegedProcess)) { throw "Administrator rights are required for installation under $tree." }
    Assert-ProtectedFilePath -Path ([IO.Path]::GetDirectoryName($tree)) -Directory -ForChildDirectory
    if (-not [IO.Directory]::Exists($tree)) { New-ProtectedDirectory $tree -RequireNew }

    $store = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'GetComputerHealth-AclBackups'
    New-ProtectedDirectory $store
    # A v9.0.0 marker only certifies the old strict ACL. Revisit that tree once.
    $done = Join-Path $store 'IT-conditional-v1.complete'
    if (Test-Path -LiteralPath $done) {
        Assert-ProtectedFilePath $done
        if (Test-ProtectedFilePath $tree -Directory) {
            $acl = Get-Acl -LiteralPath $tree
            $sd = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
            if (Test-AdminReadAcl $sd -Directory) { return }
        }
        [IO.File]::Delete($done)
    }

    Invoke-PathSecurityPlan -Paths $tree -AutoFix -Recurse
    $record = [IO.File]::Open($done, 'CreateNew', 'Write', 'None')
    $record.Dispose()
}
#endregion Generated functions

function ConvertTo-GchHashtable {
  [CmdletBinding()]
  param([AllowNull()]$Value)

  if ($null -eq $Value) {
    return @{}
  }

  if ($Value -is [hashtable]) {
    return $Value
  }

  if ($Value -is [string]) {
    $path = [System.IO.Path]::GetFullPath($Value)
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
      throw "Configuration file '$path' does not exist."
    }

    try {
      $loadedConfig = Import-PowerShellDataFile -LiteralPath $path -ErrorAction Stop
    } catch {
      throw "Failed reading configuration file '$path': $($_.Exception.Message)"
    }

    if ($null -eq $loadedConfig) {
      return @{}
    }

    if ($loadedConfig -isnot [hashtable]) {
      throw "Configuration file '$path' must contain a top-level hashtable."
    }

    return $loadedConfig
  }

  throw "-Config must be a hashtable or the path to a PowerShell data file."
}

function Get-GchInstallConfigTemplateText {
  [CmdletBinding()]
  param()

  @'
@{
    Options = @{
        # Installation root. Scripts are installed under the bin subfolder.
        InstallDir = 'C:\IT\GetComputerHealth'
    }
    ConfigFiles = @{
        'Send-Message.psd1' = @{
            Server = 'smtp.contoso.com'
            From   = 'SERVER01+alerts@contoso.com'
            To     = 'ops@contoso.com;admin@contoso.com'
        }
        'gch.psd1' = @{
            AutomaticUpdates = $true
            SendReports = 'Auto' # 'Never', 'Always', 'Auto'
            ShowAsPostponedWindowDays = 15
            IpsOfAllDCs = @('10.1.2.3', '10.1.2.4')
        }
    }
}
'@
}

function Write-GchInstallConfigTemplate {
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$Path)

  $fullPath = [System.IO.Path]::GetFullPath($Path)
  $parentDir = Split-Path -Parent $fullPath
  if (-not [string]::IsNullOrWhiteSpace($parentDir) -and (-not (Test-Path -LiteralPath $parentDir -PathType Container))) {
    $null = New-Item -ItemType Directory -Path $parentDir -Force
  }

  Set-Content -LiteralPath $fullPath -Value (Get-GchInstallConfigTemplateText) -Encoding UTF8
  return $fullPath
}

function Get-GchInstallOption {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]$InstallConfig,
    [Parameter(Mandatory)][string]$Name
  )

  if (-not (Test-GchConfigKey -Config $InstallConfig -Key 'Options')) {
    return $null
  }

  $options = Get-GchConfigValue -Config $InstallConfig -Key 'Options'
  if ($null -eq $options) {
    return $null
  }

  if (-not (Test-GchConfigKey -Config $options -Key $Name)) {
    return $null
  }

  return (Get-GchConfigValue -Config $options -Key $Name)
}

function ConvertTo-GchPsd1Literal {
  [CmdletBinding()]
  param(
    [AllowNull()]$Value,
    [int]$Indent = 0
  )

  if ($null -eq $Value) {
    return '$null'
  }

  if ($Value -is [bool]) {
    if ($Value) { return '$true' }
    return '$false'
  }

  if ($Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal]) {
    return ([string]$Value)
  }

  if ($Value -is [string]) {
    return ("'{0}'" -f ($Value -replace "'", "''"))
  }

  if ($Value -is [hashtable]) {
    $lines = @('@{')
    foreach ($key in $Value.Keys) {
      $keyText = [string]$key
      $safeKey = if ($keyText -match '^[A-Za-z_][A-Za-z0-9_]*$') { $keyText } else { "'{0}'" -f ($keyText -replace "'", "''") }
      $child = ConvertTo-GchPsd1Literal -Value $Value[$key] -Indent ($Indent + 4)
      $lines += (' ' * ($Indent + 4)) + $safeKey + ' = ' + $child
    }
    $lines += (' ' * $Indent) + '}'
    return ($lines -join "`r`n")
  }

  if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
    $items = @()
    foreach ($item in $Value) {
      $items += (ConvertTo-GchPsd1Literal -Value $item -Indent $Indent)
    }
    return ('@(' + ($items -join ', ') + ')')
  }

  return ("'{0}'" -f (([string]$Value) -replace "'", "''"))
}

function ConvertTo-GchPsd1Text {
  [CmdletBinding()]
  param([Parameter(Mandatory)][hashtable]$Data)

  return (ConvertTo-GchPsd1Literal -Value $Data -Indent 0) + "`r`n"
}

function Write-GchConfigFilesFromInstallConfig {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]$InstallConfig,
    [Parameter(Mandatory)][string]$ConfigDirectory
  )

  if (-not (Test-GchConfigKey -Config $InstallConfig -Key 'ConfigFiles')) {
    return
  }

  $configFiles = Get-GchConfigValue -Config $InstallConfig -Key 'ConfigFiles'
  if ($null -eq $configFiles) {
    return
  }

  if ($configFiles -isnot [hashtable]) {
    throw "The ConfigFiles branch in -Config must be a hashtable."
  }

  if (-not (Test-Path -LiteralPath $ConfigDirectory -PathType Container)) {
    $null = New-Item -ItemType Directory -Path $ConfigDirectory -Force
  }

  foreach ($fileNameObject in $configFiles.Keys) {
    $fileName = [string]$fileNameObject
    if ([string]::IsNullOrWhiteSpace($fileName)) {
      throw "ConfigFiles contains an empty file name."
    }
    if ([System.IO.Path]::IsPathRooted($fileName) -or $fileName.Contains('..') -or $fileName.Contains('\') -or $fileName.Contains('/')) {
      throw "ConfigFiles entry '$fileName' is invalid. Use only a file name such as 'gch.psd1'."
    }
    if (-not $fileName.EndsWith('.psd1', [System.StringComparison]::OrdinalIgnoreCase)) {
      throw "ConfigFiles entry '$fileName' is invalid. Configuration file names must end with .psd1."
    }
    if ($configFiles[$fileNameObject] -isnot [hashtable]) {
      throw "ConfigFiles entry '$fileName' must contain a hashtable."
    }

    $targetPath = Join-Path $ConfigDirectory $fileName
    $text = ConvertTo-GchPsd1Text -Data $configFiles[$fileNameObject]
    Set-Content -LiteralPath $targetPath -Value $text -Encoding UTF8
    Write-UpdateEvent "Wrote configuration file '$targetPath'"
  }
}

function Get-GchDefaultConfigText {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$RepoUrl,
    [Parameter(Mandatory)][int]$ShowAsPostponedWindowDays
  )

  @"
@{
    AutomaticUpdates = `$true
    RepoUrl = '$RepoUrl'
    ShowAsPostponedWindowDays = $ShowAsPostponedWindowDays
}
"@
}

function Ensure-GchConfigFile {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$RepoUrl,
    [Parameter(Mandatory)][int]$ShowAsPostponedWindowDays
  )

  if (Test-Path -LiteralPath $Path -PathType Leaf) {
    return
  }

  $parentDir = Split-Path -Parent $Path
  if (-not [string]::IsNullOrWhiteSpace($parentDir) -and (-not (Test-Path -LiteralPath $parentDir -PathType Container))) {
    $null = New-Item -ItemType Directory -Path $parentDir -Force
  }

  $text = Get-GchDefaultConfigText -RepoUrl $RepoUrl -ShowAsPostponedWindowDays $ShowAsPostponedWindowDays
  Set-Content -LiteralPath $Path -Value $text -Encoding UTF8
}

function Read-GchConfigFile {
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$Path)

  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    return @{}
  }

  try {
    $config = Import-PowerShellDataFile -LiteralPath $Path -ErrorAction Stop
  } catch {
    throw "Failed reading configuration file '$Path': $($_.Exception.Message)"
  }

  if ($null -eq $config) {
    return @{}
  }

  return $config
}

function Test-GchConfigKey {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]$Config,
    [Parameter(Mandatory)][string]$Key
  )

  if ($Config -is [hashtable]) {
    return $Config.ContainsKey($Key)
  }

  return ($Config.PSObject.Properties[$Key] -ne $null)
}

function Get-GchConfigValue {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]$Config,
    [Parameter(Mandatory)][string]$Key
  )

  if ($Config -is [hashtable]) {
    return $Config[$Key]
  }

  return $Config.$Key
}

function Test-GchFalsyValue {
  [CmdletBinding()]
  param([AllowNull()]$Value)

  if ($null -eq $Value) { return $true }
  if ($Value -is [bool]) { return (-not $Value) }
  if ($Value -is [int]) { return ($Value -eq 0) }
  if ($Value -is [string]) {
    $text = $Value.Trim()
    if ([string]::IsNullOrWhiteSpace($text)) { return $true }
    return ($text -in @('0', 'false', 'no', 'off'))
  }

  return (-not [bool]$Value)
}

function Resolve-GchConfiguredRepoUrl {
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$RepoUrl)

  $value = $RepoUrl.Trim()
  $uri = $null
  if (([string]::IsNullOrWhiteSpace($value)) -or (-not [System.Uri]::TryCreate($value, [System.UriKind]::Absolute, [ref]$uri))) {
    throw "Invalid RepoUrl value in gch.psd1: '$RepoUrl'. Use a GitHub repository URL such as https://github.com/owner/repo."
  }

  if (($uri.Scheme -notin @('http', 'https')) -or ($uri.Host -ine 'github.com')) {
    throw "Invalid RepoUrl value in gch.psd1: '$RepoUrl'. Use a GitHub repository URL such as https://github.com/owner/repo."
  }

  $parts = @($uri.AbsolutePath.Trim('/') -split '/')
  if (($parts.Count -lt 2) -or [string]::IsNullOrWhiteSpace($parts[0]) -or [string]::IsNullOrWhiteSpace($parts[1])) {
    throw "Invalid RepoUrl value in gch.psd1: '$RepoUrl'. Use a GitHub repository URL such as https://github.com/owner/repo."
  }

  $normalizedPath = ('{0}/{1}' -f $parts[0], (($parts[1] -replace '\.git$', '')))
  return ('{0}://github.com/{1}' -f $uri.Scheme.ToLowerInvariant(), $normalizedPath)
}

function Resolve-GchConfiguredNonNegativeInteger {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]$Value,
    [Parameter(Mandatory)][string]$Key
  )

  $text = ([string]$Value).Trim()
  $number = 0
  if (([string]::IsNullOrWhiteSpace($text)) -or (-not [int]::TryParse($text, [ref]$number)) -or ($number -lt 0)) {
    throw "Invalid $Key value in gch.psd1: '$Value'. Use an integer greater than or equal to 0."
  }

  return $number
}

function Get-DiskFormatStateText {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][int]$CurrentDiskFormat,
    [Parameter(Mandatory)][int]$LatestCompatibleCodeVersion
  )

  @"
@{
  # This is the major version of the last code release that changed the On-Disk Format
  CurrentDiskFormat = $CurrentDiskFormat
  # This is the major version of the latest code that works fine with the above On-Disk Format
  LatestCompatibleCodeVersion = $LatestCompatibleCodeVersion
}
"@
}

function Read-DiskFormatState {
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$Path)

  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    return @{
      CurrentDiskFormat = 4
      LatestCompatibleCodeVersion = 4
    }
  }

  try {
    $state = Import-PowerShellDataFile -LiteralPath $Path -ErrorAction Stop
  } catch {
    throw "Failed reading disk format state file '$Path': $($_.Exception.Message)"
  }

  if ($null -eq $state) {
    throw "Disk format state file '$Path' did not contain a PowerShell data hash."
  }

  $current = Resolve-GchConfiguredNonNegativeInteger -Value $state.CurrentDiskFormat -Key 'CurrentDiskFormat'
  $latestCompatible = Resolve-GchConfiguredNonNegativeInteger -Value $state.LatestCompatibleCodeVersion -Key 'LatestCompatibleCodeVersion'

  return @{
    CurrentDiskFormat = $current
    LatestCompatibleCodeVersion = $latestCompatible
  }
}

function Write-DiskFormatState {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][int]$CurrentDiskFormat,
    [Parameter(Mandatory)][int]$LatestCompatibleCodeVersion
  )

  $parentDir = Split-Path -Parent $Path
  if (-not [string]::IsNullOrWhiteSpace($parentDir) -and (-not (Test-Path -LiteralPath $parentDir -PathType Container))) {
    $null = New-Item -ItemType Directory -Path $parentDir -Force
  }

  $text = Get-DiskFormatStateText -CurrentDiskFormat $CurrentDiskFormat -LatestCompatibleCodeVersion $LatestCompatibleCodeVersion
  Set-Content -LiteralPath $Path -Value $text -Encoding UTF8
}

function Get-GetComputerHealthMajorVersion {
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$Version)

  $match = [regex]::Match($Version.Trim(), '^(?:v)?(?<Major>\d+)\.\d+\.\d+$', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
  if (-not $match.Success) {
    throw "Invalid GetComputerHealth version '$Version'. Use semantic version format X.Y.Z."
  }

  return [int]$match.Groups['Major'].Value
}

function ConvertTo-DiskFormatManifestList {
  [CmdletBinding()]
  param([AllowNull()][string]$Value)

  $items = @()
  if ([string]::IsNullOrWhiteSpace($Value)) {
    return $items
  }

  foreach ($item in ($Value -split ',')) {
    $trimmed = $item.Trim()
    if (-not [string]::IsNullOrWhiteSpace($trimmed)) {
      $items += $trimmed
    }
  }

  return $items
}

function Read-DiskFormatMigrationManifest {
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$ScriptPath)

  $text = Get-Content -LiteralPath $ScriptPath -Raw -ErrorAction Stop
  $manifestMatch = [regex]::Match($text, '(?is)\.MANIFEST\s*(?<Body>.*?)(?:\r?\n\s*\.[A-Z][A-Z0-9_-]*|\r?\n\s*#>)')
  if (-not $manifestMatch.Success) {
    throw "Migration script '$ScriptPath' is missing a .MANIFEST block."
  }

  $modifiedTopFolders = @()
  $newTopFolders = @()
  $lines = $manifestMatch.Groups['Body'].Value -split "`r?`n"
  foreach ($line in $lines) {
    $cleanLine = ([string]$line).Trim()
    if ([string]::IsNullOrWhiteSpace($cleanLine) -or $cleanLine.StartsWith('#')) {
      continue
    }

    $keyValueMatch = [regex]::Match($cleanLine, '^(?<Key>[A-Za-z][A-Za-z0-9_]*)\s*=\s*(?<Value>.*)$')
    if (-not $keyValueMatch.Success) {
      continue
    }

    $key = $keyValueMatch.Groups['Key'].Value
    $value = $keyValueMatch.Groups['Value'].Value
    if ($key -ieq 'ModifiedTopFolders') {
      $modifiedTopFolders = ConvertTo-DiskFormatManifestList -Value $value
    } elseif ($key -ieq 'NewTopFolders') {
      $newTopFolders = ConvertTo-DiskFormatManifestList -Value $value
    }
  }

  return @{
    ModifiedTopFolders = @($modifiedTopFolders)
    NewTopFolders = @($newTopFolders)
  }
}

function Get-DiskFormatMigrationScripts {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$MigrationDir,
    [Parameter(Mandatory)][int]$SourceDiskFormat,
    [Parameter(Mandatory)][int]$TargetCodeVersion
  )

  if (-not (Test-Path -LiteralPath $MigrationDir -PathType Container)) {
    return @()
  }

  $results = @()
  $files = @(Get-ChildItem -LiteralPath $MigrationDir -File -Filter 'migrate-to-version-*.ps1' -ErrorAction Stop)
  foreach ($file in $files) {
    $match = [regex]::Match($file.Name, '^migrate-to-version-(?<Version>\d+)\.ps1$', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if (-not $match.Success) {
      continue
    }

    $migrationVersion = [int]$match.Groups['Version'].Value
    if (($migrationVersion -gt $SourceDiskFormat) -and ($migrationVersion -le $TargetCodeVersion)) {
      $results += [pscustomobject]@{
        Version = $migrationVersion
        Path = $file.FullName
      }
    }
  }

  return @($results | Sort-Object -Property Version)
}

function Remove-OldDiskFormatMigrationBackups {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$RootDir,
    [int]$RetentionDays = 7
  )

  try {
    $cutoff = (Get-Date).AddDays(-1 * $RetentionDays)
    $oldBackups = @()
    $backupCandidates = @(Get-ChildItem -LiteralPath $RootDir -Directory -Recurse -ErrorAction Stop)
    foreach ($candidate in $backupCandidates) {
      if (($candidate.Name -match '^\d+-to-\d+\.bak$') -and ($candidate.LastWriteTime -lt $cutoff)) {
        $oldBackups += $candidate
      }
    }

    foreach ($backup in $oldBackups) {
      Write-Verbose "Deleting old disk format migration backup '$($backup.FullName)'"
      Remove-Item -LiteralPath $backup.FullName -Recurse -Force -ErrorAction Stop
    }
  } catch {
    Write-Warning ("Failed pruning old disk format migration backups in {0}: {1}" -f $RootDir, $_.Exception.Message)
  }
}

function Backup-DiskFormatMigrationFolders {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$RootDir,
    [Parameter(Mandatory)][string[]]$TopFolders,
    [Parameter(Mandatory)][int]$FromVersion,
    [Parameter(Mandatory)][int]$ToVersion
  )

  $backups = @()
  foreach ($topFolder in $TopFolders) {
    if ([string]::IsNullOrWhiteSpace($topFolder)) {
      continue
    }

    if ($topFolder.IndexOfAny([System.IO.Path]::GetInvalidFileNameChars()) -ge 0) {
      throw "Invalid top folder name in migration manifest: '$topFolder'"
    }

    $sourcePath = Join-Path $RootDir $topFolder
    $backupPath = Join-Path $sourcePath ('{0}-to-{1}.bak' -f $FromVersion, $ToVersion)
    $backupLeafName = Split-Path -Leaf $backupPath

    if (Test-Path -LiteralPath $backupPath) {
      Write-Verbose "Deleting existing disk format migration backup '$backupPath'"
      Remove-Item -LiteralPath $backupPath -Recurse -Force -ErrorAction Stop
    }

    if (Test-Path -LiteralPath $sourcePath -PathType Container) {
      Write-Verbose "Creating disk format migration backup '$backupPath' from '$sourcePath'"
      New-Item -ItemType Directory -Path $backupPath -Force -ErrorAction Stop | Out-Null
      $sourceChildren = @(Get-ChildItem -LiteralPath $sourcePath -Force -ErrorAction Stop)
      foreach ($child in $sourceChildren) {
        if ($child.Name -ieq $backupLeafName) {
          continue
        }

        Copy-Item -LiteralPath $child.FullName -Destination $backupPath -Recurse -Force -ErrorAction Stop
      }

      Write-UpdateEvent "Created disk format migration backup '$backupPath'"
      $backups += [pscustomobject]@{
        TopFolder = $topFolder
        SourcePath = $sourcePath
        BackupPath = $backupPath
        HadSource = $true
      }
    } else {
      Write-Verbose "Top folder '$sourcePath' does not exist; no migration backup needed"
      $backups += [pscustomobject]@{
        TopFolder = $topFolder
        SourcePath = $sourcePath
        BackupPath = $backupPath
        HadSource = $false
      }
    }
  }

  return @($backups)
}

function Restore-DiskFormatMigrationFolders {
  [CmdletBinding()]
  param([Parameter(Mandatory)]$Backups)

  foreach ($backup in @($Backups)) {
    if ($backup.HadSource) {
      if (-not (Test-Path -LiteralPath $backup.BackupPath -PathType Container)) {
        throw "Cannot restore disk format migration backup because '$($backup.BackupPath)' no longer exists."
      }

      if (-not (Test-Path -LiteralPath $backup.SourcePath -PathType Container)) {
        New-Item -ItemType Directory -Path $backup.SourcePath -Force -ErrorAction Stop | Out-Null
      }

      $backupLeafName = Split-Path -Leaf $backup.BackupPath
      $sourceChildren = @(Get-ChildItem -LiteralPath $backup.SourcePath -Force -ErrorAction Stop)
      foreach ($child in $sourceChildren) {
        if ($child.Name -ieq $backupLeafName) {
          continue
        }

        Write-Verbose "Removing modified path '$($child.FullName)' before restore"
        Remove-Item -LiteralPath $child.FullName -Recurse -Force -ErrorAction Stop
      }

      Write-Verbose "Restoring disk format migration backup '$($backup.BackupPath)' to '$($backup.SourcePath)'"
      $backupChildren = @(Get-ChildItem -LiteralPath $backup.BackupPath -Force -ErrorAction Stop)
      foreach ($child in $backupChildren) {
        Copy-Item -LiteralPath $child.FullName -Destination $backup.SourcePath -Recurse -Force -ErrorAction Stop
      }
    } elseif (Test-Path -LiteralPath $backup.SourcePath) {
      Write-Verbose "Deleting folder '$($backup.SourcePath)' because it did not exist before the failed migration"
      Remove-Item -LiteralPath $backup.SourcePath -Recurse -Force -ErrorAction Stop
    }
  }
}

function Remove-DiskFormatMigrationNewFolders {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$RootDir,
    [Parameter(Mandatory)][string[]]$TopFolders,
    [string[]]$ExistingTopFolders = @()
  )

  $existing = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
  foreach ($topFolder in $ExistingTopFolders) {
    if (-not [string]::IsNullOrWhiteSpace($topFolder)) {
      $null = $existing.Add($topFolder)
    }
  }

  foreach ($topFolder in $TopFolders) {
    if ([string]::IsNullOrWhiteSpace($topFolder)) {
      continue
    }

    if ($existing.Contains($topFolder)) {
      Write-Verbose "Leaving existing folder '$topFolder' in place after failed migration"
      continue
    }

    $path = Join-Path $RootDir $topFolder
    if (Test-Path -LiteralPath $path) {
      Write-Verbose "Deleting new folder introduced by failed migration: '$path'"
      Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction Stop
    }
  }
}

function Invoke-DiskFormatMigrationScript {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$ScriptPath,
    [Parameter(Mandatory)][string]$WorkingDirectory
  )

  $powerShellExe = Join-Path $PSHOME 'powershell.exe'
  if (-not (Test-Path -LiteralPath $powerShellExe -PathType Leaf)) {
    $powerShellExe = 'powershell.exe'
  }

  $startInfo = New-Object System.Diagnostics.ProcessStartInfo
  $startInfo.FileName = $powerShellExe
  $startInfo.Arguments = ('-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f ($ScriptPath -replace '"', '\"'))
  $startInfo.UseShellExecute = $false
  $startInfo.RedirectStandardOutput = $true
  $startInfo.RedirectStandardError = $true
  $startInfo.CreateNoWindow = $true
  $startInfo.WorkingDirectory = $WorkingDirectory

  $process = New-Object System.Diagnostics.Process
  $process.StartInfo = $startInfo
  $null = $process.Start()
  $stdout = $process.StandardOutput.ReadToEnd()
  $stderr = $process.StandardError.ReadToEnd()
  $process.WaitForExit()

  if (-not [string]::IsNullOrWhiteSpace($stdout)) {
    Write-Host $stdout.TrimEnd()
  }
  if (-not [string]::IsNullOrWhiteSpace($stderr)) {
    Write-Warning $stderr.TrimEnd()
  }

  $stdoutLines = @()
  if (-not [string]::IsNullOrWhiteSpace($stdout)) {
    $stdoutLines = @($stdout -split "`r?`n")
  }

  $lastStdoutLine = ''
  for ($i = $stdoutLines.Count - 1; $i -ge 0; $i--) {
    $candidate = ([string]$stdoutLines[$i]).Trim()
    if (-not [string]::IsNullOrWhiteSpace($candidate)) {
      $lastStdoutLine = $candidate
      break
    }
  }

  $updaterPath = $null
  if ($lastStdoutLine -match '^PATH_TO_UPDATER=(?<Path>.+)$') {
    $updaterPath = $matches['Path']
  }

  return [pscustomobject]@{
    ExitCode = [int]$process.ExitCode
    LastStdoutLine = $lastStdoutLine
    UpdaterPath = $updaterPath
  }
}

function Invoke-DiskFormatMigrations {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$RootDir,
    [Parameter(Mandatory)][string]$ReleaseRoot,
    [Parameter(Mandatory)][string]$TargetCodeVersion
  )

  $targetCodeMajor = Get-GetComputerHealthMajorVersion -Version $TargetCodeVersion
  $dataDir = Join-Path $RootDir 'data'
  $statePath = Join-Path $dataDir 'disk-format.psd1'
  $state = Read-DiskFormatState -Path $statePath
  $sourceDiskFormat = [int]$state.CurrentDiskFormat

  Write-UpdateEvent "Detected source disk format: $sourceDiskFormat"
  Write-UpdateEvent "Target code major version: $targetCodeMajor"
  Write-Verbose "Detected source disk format: $sourceDiskFormat"
  Write-Verbose "Target code major version: $targetCodeMajor"

  if ($targetCodeMajor -lt $sourceDiskFormat) {
    throw "Format downgrade is not supported. Source disk format is $sourceDiskFormat but target code major version is $targetCodeMajor."
  }

  $mutex = New-Object System.Threading.Mutex($false, 'Global\GetComputerHealth-DiskFormatMigration')
  $hasMutex = $false
  try {
    try {
      $hasMutex = $mutex.WaitOne([TimeSpan]::FromSeconds(60))
    } catch [System.Threading.AbandonedMutexException] {
      $hasMutex = $true
      Write-Warning 'Recovered an abandoned disk format migration mutex.'
    }

    if (-not $hasMutex) {
      throw 'Another GetComputerHealth disk format migration is already running.'
    }

    Remove-OldDiskFormatMigrationBackups -RootDir $RootDir -RetentionDays 7

    $migrationDir = Join-Path $ReleaseRoot 'disk-format-migrations'
    $migrations = @(Get-DiskFormatMigrationScripts -MigrationDir $migrationDir -SourceDiskFormat $sourceDiskFormat -TargetCodeVersion $targetCodeMajor)
    $currentDiskFormat = $sourceDiskFormat
    $lastUpdaterPath = $null

    if ($migrations.Count -eq 0) {
      Write-Verbose "No disk format migration scripts found for versions greater than $sourceDiskFormat and less than or equal to $targetCodeMajor"
      Write-UpdateEvent "No disk format migration is needed."
      if ([int]$state.LatestCompatibleCodeVersion -ne $targetCodeMajor) {
        Write-DiskFormatState -Path $statePath -CurrentDiskFormat $currentDiskFormat -LatestCompatibleCodeVersion $targetCodeMajor
        Write-UpdateEvent "Persisted disk format: CurrentDiskFormat=$currentDiskFormat LatestCompatibleCodeVersion=$targetCodeMajor"
      }
      return [pscustomobject]@{
        CurrentDiskFormat = $currentDiskFormat
        LatestCompatibleCodeVersion = $targetCodeMajor
        UpdaterPath = $null
        RanMigrations = $false
      }
    }

    foreach ($migration in $migrations) {
      $manifest = Read-DiskFormatMigrationManifest -ScriptPath $migration.Path
      $modifiedTopFolders = @($manifest.ModifiedTopFolders)
      $newTopFolders = @($manifest.NewTopFolders)

      Write-UpdateEvent ("Running disk format migration {0} from '{1}'" -f $migration.Version, $migration.Path)
      $backups = @()
      $existingNewTopFolders = @()
      foreach ($topFolder in $newTopFolders) {
        if ([string]::IsNullOrWhiteSpace($topFolder)) {
          continue
        }

        if (Test-Path -LiteralPath (Join-Path $RootDir $topFolder)) {
          $existingNewTopFolders += $topFolder
        }
      }

      try {
        $backups = @(Backup-DiskFormatMigrationFolders -RootDir $RootDir -TopFolders $modifiedTopFolders -FromVersion $currentDiskFormat -ToVersion $migration.Version)
        Assert-HealthScriptPath $migration.Path
        $result = Invoke-DiskFormatMigrationScript -ScriptPath $migration.Path -WorkingDirectory $RootDir

        if ($result.ExitCode -eq 0) {
          if ([string]::IsNullOrWhiteSpace($result.UpdaterPath)) {
            throw "Migration '$($migration.Path)' succeeded but did not emit PATH_TO_UPDATER as the last stdout line."
          }
          $lastUpdaterPath = $result.UpdaterPath
          $currentDiskFormat = [int]$migration.Version
        } elseif (($result.ExitCode -eq 1) -and ($result.LastStdoutLine -eq 'No migration is needed')) {
          Write-Verbose "Migration '$($migration.Path)' reported that no action was needed"
          $currentDiskFormat = [int]$migration.Version
        } else {
          throw "Migration '$($migration.Path)' failed with exit code $($result.ExitCode)."
        }
      } catch {
        Write-Warning ("Disk format migration {0} failed; attempting restore: {1}" -f $migration.Version, $_.Exception.Message)
        Restore-DiskFormatMigrationFolders -Backups $backups
        Remove-DiskFormatMigrationNewFolders -RootDir $RootDir -TopFolders $newTopFolders -ExistingTopFolders $existingNewTopFolders
        throw
      }
    }

    Write-DiskFormatState -Path $statePath -CurrentDiskFormat $currentDiskFormat -LatestCompatibleCodeVersion $targetCodeMajor
    Write-UpdateEvent "Persisted disk format: CurrentDiskFormat=$currentDiskFormat LatestCompatibleCodeVersion=$targetCodeMajor"

    return [pscustomobject]@{
      CurrentDiskFormat = $currentDiskFormat
      LatestCompatibleCodeVersion = $targetCodeMajor
      UpdaterPath = $lastUpdaterPath
      RanMigrations = $true
    }
  } finally {
    if ($hasMutex) {
      $mutex.ReleaseMutex()
    }
    $mutex.Dispose()
  }
}

function Repair-LegacyTranscriptPermissions {
  # The 8.x parent moves its own transcript out of TEMP only after our
  # self-rerun returns. Recheck the log tree once on the next normal run.
  param([string]$LogDirectory, [switch]$Defer)

  $pending = Join-Path $LogDirectory '.legacy-transcript-acl-pending'
  if ($Defer) {
    if (-not (Test-Path -LiteralPath $pending)) {
      [IO.File]::Open($pending, 'CreateNew', 'Write', 'None').Dispose()
    }
    return
  }
  if (Test-Path -LiteralPath $pending) {
    Assert-ProtectedFilePath -Path $pending
    Invoke-PathSecurityPlan -Paths $LogDirectory -Recurse -AutoFix
    [IO.File]::Delete($pending)
  }
}

function Start-UpdateTranscript {
<#
.SYNOPSIS
Starts transcript logging for the updater when possible.
#>
  [CmdletBinding()]
  param()

  try {
    $tempRoot = $LOG_DIR
    $script:UpdateTranscriptTempPath = Join-Path $tempRoot ("Update-GetHealthCode-{0}.transcript.log" -f [guid]::NewGuid().ToString())

    Start-Transcript -Path $script:UpdateTranscriptTempPath -Force -ErrorAction Stop | Out-Null
    $script:UpdateTranscriptStarted = $true
  } catch {
    $script:UpdateTranscriptStarted = $false
    $script:UpdateTranscriptTempPath = $null
    Write-Warning ("Failed to start transcript log in temp storage: {0}" -f $_.Exception.Message)
  }
}

function Stop-UpdateTranscript {
<#
.SYNOPSIS
Stops transcript logging for the updater when it was started.
#>
  [CmdletBinding()]
  param()

  if (-not $script:UpdateTranscriptStarted) {
    return
  }

  try {
    Stop-Transcript | Out-Null
  } catch {
    Write-Warning ("Failed to stop transcript log at {0}: {1}" -f $script:UPDATE_LOG_PATH, $_.Exception.Message)
  } finally {
    $script:UpdateTranscriptStarted = $false
  }
}

function Finalize-UpdateTranscript {
<#
.SYNOPSIS
Moves a completed updater transcript from temp storage into the log folder.
#>
  [CmdletBinding()]
  param()

  if ([string]::IsNullOrWhiteSpace($script:UpdateTranscriptTempPath)) {
    return
  }

  try {
    if (-not (Test-Path -LiteralPath $script:UpdateTranscriptTempPath -PathType Leaf)) {
      return
    }

    $timestampText = $script:UpdateTranscriptTimestamp.ToString('yyyy-MM-dd_HH.mm.ss.fff')
    $script:UpdateTranscriptFinalPath = Join-Path $LOG_DIR ("Update-GetHealthCode-{0}.log" -f $timestampText)
    Move-Item -LiteralPath $script:UpdateTranscriptTempPath -Destination $script:UpdateTranscriptFinalPath -Force -ErrorAction Stop
  } catch {
    Write-Warning ("Failed to finalize transcript log from {0}: {1}" -f $script:UpdateTranscriptTempPath, $_.Exception.Message)
  } finally {
    $script:UpdateTranscriptTempPath = $null
  }
}

function New-UpdateStagingDirectory {
<#
.SYNOPSIS
Creates a fresh staging directory under the verified update cache.
#>
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$Parent)

  $path = Join-Path $Parent ('gch-' + [IO.Path]::GetRandomFileName())
  if ($null -ne $healthVerifiedPaths) {
    New-ProtectedDirectory -Path $path -VerifiedPaths $healthVerifiedPaths
  } else {
    $null = New-Item -ItemType Directory -Path $path -ErrorAction Stop
  }
  return $path
}

function Convert-GitHubRepoUrlToSlug {
<#
.SYNOPSIS
Converts a GitHub repo URL into "owner/repo" format.
#>
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$RepoUrl)

  Write-Verbose "Converting repository URL to slug: '$RepoUrl'"
  $slug = ($RepoUrl -replace '^https?://github\.com/','') -replace '\.git$',''
  $slug = $slug.Trim('/')
  if ([string]::IsNullOrWhiteSpace($slug)) {
    throw "Invalid GitHub repository URL: $RepoUrl"
  }
  Write-Verbose "Repository slug resolved to '$slug'"
  return $slug
}

function Convert-GetComputerHealthReleaseToMarker {
<#
.SYNOPSIS
Converts release metadata to a stable marker string.
#>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$RepositoryUrl,
    [Parameter(Mandatory)]$Release
  )

  $slug = Convert-GitHubRepoUrlToSlug -RepoUrl $RepositoryUrl
  $tag = [string]$Release.tag_name
  if ([string]::IsNullOrWhiteSpace($tag)) { $tag = 'untagged' }
  $id = [string]$Release.id
  if ([string]::IsNullOrWhiteSpace($id)) { $id = 'noid' }
  return ("{0}|{1}|{2}" -f $slug, $tag, $id)
}

function Get-GetComputerHealthVersionFromMarker {
<#
.SYNOPSIS
Extracts a comparable release version token from an installed/latest marker.
.DESCRIPTION
Returns values like 'v3.9.0' when the marker embeds a semantic-version tag,
or $null when no version-like token can be identified.
#>
  [CmdletBinding()]
  param([AllowNull()][string]$Marker)

  if ([string]::IsNullOrWhiteSpace($Marker)) {
    return $null
  }

  if ($Marker -match '(?i)\bv\d+\.\d+\.\d+\b') {
    return $matches[0].ToLowerInvariant()
  }

  if ($Marker -match '(?i)(?:^|[^A-Za-z0-9])(?<Version>\d+\.\d+\.\d+)(?:$|[^A-Za-z0-9])') {
    return ('v{0}' -f $matches['Version'])
  }

  return $null
}

function ConvertTo-GetComputerHealthVersionToken {
<#
.SYNOPSIS
Normalizes a user-provided version string into the internal vX.Y.Z form.
.DESCRIPTION
Accepts versions like 1.2.3 or v1.2.3 and returns v1.2.3.
Returns null when no value was provided.
#>
  [CmdletBinding()]
  param([AllowNull()][string]$Version)

  if ([string]::IsNullOrWhiteSpace($Version)) {
    return $null
  }

  $trimmedVersion = $Version.Trim()
  $match = [regex]::Match($trimmedVersion, '^(?:v)?(?<Version>\d+\.\d+\.\d+)$', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
  if (-not $match.Success) {
    throw "Invalid -Version value '$Version'. Use semantic version format X.Y.Z."
  }

  return ('v{0}' -f $match.Groups['Version'].Value)
}

function Test-OlderAutomaticRelease {
  # A manually installed build can be ahead of the published release.
  # Never undo its migration on the next unattended online check.
  param([string]$InstalledMarker, [string]$AvailableVersion)
  $installed = Get-GetComputerHealthVersionFromMarker -Marker $InstalledMarker
  if (-not $installed -or -not $AvailableVersion) { return $false }
  return [version]$installed.TrimStart('v') -gt [version]$AvailableVersion.TrimStart('v')
}

function Test-GetComputerHealthMarkerEquivalent {
<#
.SYNOPSIS
Determines whether two release markers should be treated as the same installed version.
.DESCRIPTION
Markers are considered equivalent if they match exactly, or if both embed the
same semantic-version token (for example GitHub marker vs manual-zip marker).
#>
  [CmdletBinding()]
  param(
    [AllowNull()][string]$LeftMarker,
    [AllowNull()][string]$RightMarker
  )

  if ([string]::IsNullOrWhiteSpace($LeftMarker) -or [string]::IsNullOrWhiteSpace($RightMarker)) {
    return $false
  }

  if ($LeftMarker -eq $RightMarker) {
    return $true
  }

  $leftVersion = Get-GetComputerHealthVersionFromMarker -Marker $LeftMarker
  $rightVersion = Get-GetComputerHealthVersionFromMarker -Marker $RightMarker

  if ($leftVersion -and $rightVersion -and ($leftVersion -ieq $rightVersion)) {
    return $true
  }

  return $false
}

function Get-GetComputerHealthLatestRelease {
<#.SYNOPSIS
Gets latest GitHub release metadata for the configured repository.
Uses a local metadata cache to avoid querying GitHub too frequently.
#>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$RepositoryUrl,
    [string]$CachePath,
    [int]$CacheTtlMinutes = 60,
    [switch]$ForceRefresh
  )

  if ((-not $ForceRefresh) -and $CachePath -and (Test-Path -LiteralPath $CachePath -PathType Leaf)) {
    try {
      Write-Verbose "Reading cached data from $CachePath"
      $cachedRaw = Get-Content -LiteralPath $CachePath -Raw -ErrorAction Stop
      if ([string]::IsNullOrWhiteSpace($cachedRaw)) {
        Write-Verbose "Cached release metadata file '$CachePath' is empty"
        return $null
      }

      $cached = $cachedRaw | ConvertFrom-Json -ErrorAction Stop
      $fetchedAtProp = $cached.PSObject.Properties['fetchedAt']
      $releaseProp = $cached.PSObject.Properties['release']
      if ($fetchedAtProp -and $releaseProp -and $fetchedAtProp.Value -and $releaseProp.Value) {
        $ageMinutes = ((Get-Date) - ([datetime]$fetchedAtProp.Value)).TotalMinutes
        if ($ageMinutes -lt $CacheTtlMinutes) {
          Write-Verbose ("Using cached release metadata from '{0}' (age {1:N1} minutes, TTL {2} minutes)" -f $CachePath, $ageMinutes, $CacheTtlMinutes)
          return $releaseProp.Value
        }
        Write-Verbose ("Cached release metadata is stale (age {0:N1} minutes >= TTL {1} minutes)" -f $ageMinutes, $CacheTtlMinutes)
      }
    } catch {
      Write-Warning ("Failed to read cached release metadata from {0}: {1}" -f $CachePath, $_.Exception.Message)
    }
  } elseif ($ForceRefresh) {
    Write-Verbose "Force refresh requested; bypassing cached release metadata"
  }

  Write-Verbose "Querying latest release metadata for '$RepositoryUrl' from GitHub"
  $slug = Convert-GitHubRepoUrlToSlug -RepoUrl $RepositoryUrl
  $api = "https://api.github.com/repos/$slug/releases/latest"
  $headers = @{
    'User-Agent' = 'PowerShell'
    'Accept'     = 'application/vnd.github+json'
  }
  $release = Invoke-RestMethod -Method Get -Uri $api -Headers $headers -ErrorAction Stop
  Write-Verbose ("Latest release metadata retrieved: tag='{0}', id='{1}'" -f $release.tag_name, $release.id)

  if ($CachePath) {
    try {
      $cacheDir = Split-Path -Parent $CachePath
      if ($cacheDir -and (-not (Test-Path -LiteralPath $cacheDir))) {
        $null = New-Item -ItemType Directory -Path $cacheDir -Force
      }

      $cachePayload = @{
        fetchedAt = (Get-Date).ToString('o')
        release   = $release
      }

      if (Test-Path -LiteralPath $CachePath -PathType Leaf) {
        try {
          Write-Verbose "Reading installedReleaseMarker from $CachePath"
          $existingRaw = Get-Content -LiteralPath $CachePath -Raw -ErrorAction Stop
          $existingCache = $existingRaw | ConvertFrom-Json -ErrorAction Stop
          $existingMarkerProp = $existingCache.PSObject.Properties['installedReleaseMarker']
          if ($existingMarkerProp -and $existingMarkerProp.Value) {
            $cachePayload['installedReleaseMarker'] = [string]$existingMarkerProp.Value
          }
        } catch {
          Write-Warning ("Failed to preserve installed release marker from {0}: {1}" -f $CachePath, $_.Exception.Message)
        }
      }

      $cachePayload | ConvertTo-Json -Depth 20 | Out-File -LiteralPath $CachePath -Encoding UTF8 -Force

      Write-Verbose "Updated release metadata cache at '$CachePath'"
    } catch {
      Write-Warning ("Failed to write release metadata cache to {0}: {1}" -f $CachePath, $_.Exception.Message)
    }
  }

  return $release
}

function Get-GetComputerHealthInstalledReleaseMarker {
<#
.SYNOPSIS
Reads the installed-release marker from the shared metadata cache file.
#>
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$CachePath)

  try {
    if (-not (Test-Path -LiteralPath $CachePath -PathType Leaf)) {
      return $null
    }

    Write-Verbose "Reading release marker from $CachePath"
    $cachedRaw = Get-Content -LiteralPath $CachePath -Raw -ErrorAction Stop
    if ([string]::IsNullOrWhiteSpace($cachedRaw)) {
      return $null
    }

    $cached = $cachedRaw | ConvertFrom-Json -ErrorAction Stop
    $markerProp = $cached.PSObject.Properties['installedReleaseMarker']
    if (-not $markerProp) {
      return $null
    }

    $marker = [string]$markerProp.Value
    if ([string]::IsNullOrWhiteSpace($marker)) {
      return $null
    }

    return $marker.Trim()
  } catch {
    Write-Warning ("Failed to read installed release marker from {0}: {1}" -f $CachePath, $_.Exception.Message)
    return $null
  }
}

function Set-GetComputerHealthInstalledReleaseMarker {
<#
.SYNOPSIS
Writes the installed-release marker into the shared metadata cache file.
#>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$CachePath,
    [Parameter(Mandatory)][string]$Marker,
    [string]$FetchedAt
  )

  try {
    $cacheDir = Split-Path -Parent $CachePath
    if ($cacheDir -and (-not (Test-Path -LiteralPath $cacheDir))) {
      $null = New-Item -ItemType Directory -Path $cacheDir -Force
    }

    $cachePayload = @{}
    if (Test-Path -LiteralPath $CachePath -PathType Leaf) {
      try {
        $cachedRaw = Get-Content -LiteralPath $CachePath -Raw -ErrorAction Stop
        if (-not [string]::IsNullOrWhiteSpace($cachedRaw)) {
          $cached = $cachedRaw | ConvertFrom-Json -ErrorAction Stop
          $fetchedAtProp = $cached.PSObject.Properties['fetchedAt']
          $releaseProp = $cached.PSObject.Properties['release']
          if ($fetchedAtProp -and $fetchedAtProp.Value) { $cachePayload['fetchedAt'] = $fetchedAtProp.Value }
          if ($releaseProp -and $releaseProp.Value) { $cachePayload['release'] = $releaseProp.Value }
        }
      } catch {
        Write-Warning ("Failed to parse existing metadata cache before writing marker to {0}: {1}" -f $CachePath, $_.Exception.Message)
      }
    }

    if (-not [string]::IsNullOrWhiteSpace($FetchedAt)) {
      $cachePayload['fetchedAt'] = $FetchedAt
    }
    $cachePayload['installedReleaseMarker'] = $Marker

    $cachePayload | ConvertTo-Json -Depth 20 | Out-File -LiteralPath $CachePath -Encoding UTF8 -Force
    Write-Verbose "Updated installed release marker in metadata cache '$CachePath'"
  } catch {
    Write-Warning ("Failed writing installed release marker to {0}: {1}" -f $CachePath, $_.Exception.Message)
  }
}

function Prepare-ManualUpdateZip {
<#
.SYNOPSIS
Prepares metadata for a manually provided update zip and copies it to temp cache.
.OUTPUTS
Hashtable with keys: SourceFullPath, ZipLastWriteTimeIso, CachedZipPath, ZipSha256, ManualMarker.
#>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$ZipPath,
    [Parameter(Mandatory)][string]$CacheDir,
    [string]$Version
  )

  if (-not (Test-Path -LiteralPath $ZipPath -PathType Leaf)) {
    throw "Zip file not found: $ZipPath"
  }

  if (-not (Test-Path -LiteralPath $CacheDir -PathType Container)) {
    $null = New-Item -ItemType Directory -Path $CacheDir -Force
  }

  $zipItem = Get-Item -LiteralPath $ZipPath -ErrorAction Stop
  $sourceFullPath = $zipItem.FullName
  $zipLastWrite = [datetime]$zipItem.LastWriteTime
  $zipLastWriteIso = $zipLastWrite.ToString('o')
  $zipHash = (Get-FileHash -LiteralPath $sourceFullPath -Algorithm SHA256 -ErrorAction Stop).Hash
  $zipLastWriteToken = $zipLastWrite.ToString('yyyyMMdd-HHmmss')
  $zipTag = [System.IO.Path]::GetFileNameWithoutExtension($zipItem.Name)
  if ([string]::IsNullOrWhiteSpace($zipTag)) { $zipTag = 'manual' }
  $manualMarker = ("manual-zip|{0}|{1}" -f $zipTag, $zipHash)
  $markerVersionToken = Get-GetComputerHealthVersionFromMarker -Marker $manualMarker
  $requestedVersionToken = ConvertTo-GetComputerHealthVersionToken -Version $Version

  if (-not $markerVersionToken) {
    if (-not $requestedVersionToken) {
      throw "Manual update zip file name must embed a semver tag like 'v1.2.3' unless -Version '1.2.3' is supplied. Zip: $sourceFullPath"
    }
    $manualMarker = ("manual-zip|{0}|{1}" -f $requestedVersionToken, $zipHash)
  } elseif ($requestedVersionToken -and ($requestedVersionToken -ine $markerVersionToken)) {
    throw "Provided -Version '$Version' does not match the semver '$markerVersionToken' embedded in zip file name '$($zipItem.Name)'."
  } else {
    $manualMarker = ("manual-zip|{0}|{1}" -f $markerVersionToken, $zipHash)
  }

  $cacheVersionToken = if ($markerVersionToken) { $markerVersionToken } else { $requestedVersionToken }
  $cachedZipPath = Join-Path $CacheDir ("GetComputerHealth-MANUAL-UPDATE-{0}-{1}.zip" -f $cacheVersionToken, $zipLastWriteToken)

  $samePath = $false
  if (Test-Path -LiteralPath $cachedZipPath -PathType Leaf) {
    try {
      $existingFullPath = (Get-Item -LiteralPath $cachedZipPath -ErrorAction Stop).FullName
      $samePath = ($existingFullPath.TrimEnd('\') -ieq $sourceFullPath.TrimEnd('\'))
    } catch {
      $samePath = ($cachedZipPath.TrimEnd('\') -ieq $sourceFullPath.TrimEnd('\'))
    }
  } else {
    $samePath = ($cachedZipPath.TrimEnd('\') -ieq $sourceFullPath.TrimEnd('\'))
  }

  if (Test-Path -LiteralPath $cachedZipPath) { Assert-HealthScriptPath $cachedZipPath }
  if ($samePath) {
    Write-Verbose "Manual update zip already in cache path '$cachedZipPath'; skipping copy"
  } else {
    Write-Verbose "Copying manual update zip to cache '$cachedZipPath'"
    Copy-Item -LiteralPath $sourceFullPath -Destination $cachedZipPath -Force -ErrorAction Stop
  }

  return @{
    SourceFullPath      = $sourceFullPath
    ZipLastWriteTimeIso = $zipLastWriteIso
    CachedZipPath       = $cachedZipPath
    ZipSha256           = $zipHash
    ManualMarker        = $manualMarker
  }
}

function Expand-GetComputerHealthLatestRelease {
<#.SYNOPSIS
Downloads and extracts the latest release zip into a temporary folder.
If a cached zip is corrupt or incomplete, it is deleted and downloaded again once.
.OUTPUTS
System.Collections.Hashtable with keys RootPath and ZipPath.
#>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$TempPath,
    [Parameter(Mandatory)][string]$ZipCacheDir,
    [Parameter(Mandatory)]$Release,
    [switch]$ForceDownload
  )

  Write-Verbose "Preparing latest release from GitHub"
  $release = $Release
  if (-not $release.zipball_url) {
    throw "Latest release does not include zipball_url."
  }

  $zipNameSafeTag = ([string]$release.tag_name -replace '[^a-zA-Z0-9._-]', '_').Trim('_')
  if ([string]::IsNullOrWhiteSpace($zipNameSafeTag)) { $zipNameSafeTag = 'untagged' }

  $zipPath = Join-Path $ZipCacheDir ("GetComputerHealth-release-{0}-{1}.zip" -f $zipNameSafeTag, $release.id)
  $extractPath = Join-Path $TempPath 'zip'

  Write-Verbose "Release zip will be cached at '$zipPath'"
  Write-Verbose "Release zip will be extracted to '$extractPath'"

  $headers = @{
    'User-Agent' = 'PowerShell'
    'Accept'     = 'application/vnd.github+json'
  }

  function Invoke-DownloadReleaseZip {
    param(
      [Parameter(Mandatory)][string]$Uri,
      [Parameter(Mandatory)][string]$OutFile,
      [Parameter(Mandatory)][hashtable]$Headers
    )

    if (Test-Path -LiteralPath $OutFile -PathType Leaf) {
      Write-Verbose "Deleting existing zip before download: '$OutFile'"
      Remove-Item -LiteralPath $OutFile -Force -ErrorAction Stop
    }

    Write-Verbose "Downloading release zip from GitHub"
    Write-UpdateEvent "Downloading release zip from GitHub"
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    try {
      Invoke-WebRequest -Uri $Uri -OutFile $OutFile -Headers $Headers -UseBasicParsing -ErrorAction Stop
    } finally {
      Write-UpdateTiming -Phase 'Release ZIP download' -Timer $timer
    }
  }

  function Invoke-ExpandReleaseZip {
    param(
      [Parameter(Mandatory)][string]$LiteralZipPath,
      [Parameter(Mandatory)][string]$DestinationPath
    )

    if (Test-Path -LiteralPath $DestinationPath -PathType Container) {
      Remove-Item -LiteralPath $DestinationPath -Recurse -Force -ErrorAction Stop
    }

    Write-Verbose "Expanding release zip '$LiteralZipPath'"
    Write-UpdateEvent "Expanding release zip '$LiteralZipPath'"
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    try {
      [System.IO.Compression.ZipFile]::ExtractToDirectory($LiteralZipPath, $DestinationPath)
    } finally {
      Write-UpdateTiming -Phase 'Release ZIP extraction' -Timer $timer
    }

    $root = Get-ChildItem -LiteralPath $DestinationPath -Directory -ErrorAction Stop | Select-Object -First 1
    if (-not $root) {
      throw 'Release zip extracted but no top-level folder was found.'
    }
    return $root
  }

  if (Test-Path -LiteralPath $zipPath) { Assert-HealthScriptPath $zipPath }
  if ($ForceDownload -or (-not (Test-Path -LiteralPath $zipPath -PathType Leaf))) {
    Invoke-DownloadReleaseZip -Uri $release.zipball_url -OutFile $zipPath -Headers $headers
  } else {
    Write-Verbose "Reusing cached release zip '$zipPath'"
    Write-UpdateEvent 'Release ZIP download skipped (cached ZIP)'
  }

  Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
  try {
    $root = Invoke-ExpandReleaseZip -LiteralZipPath $zipPath -DestinationPath $extractPath
  } catch {
    Write-Warning ("Cached or downloaded zip appears invalid: {0}" -f $_.Exception.Message)
    Write-Warning "Replacing bad cached zip '$zipPath' and retrying extraction once"
    Invoke-DownloadReleaseZip -Uri $release.zipball_url -OutFile $zipPath -Headers $headers
    $root = Invoke-ExpandReleaseZip -LiteralZipPath $zipPath -DestinationPath $extractPath
  }

  Write-Verbose "Extracted release root is '$($root.FullName)'"
  return @{
    RootPath = $root.FullName
    ZipPath  = $zipPath
  }
}

function Expand-LegacyUpdateStage {
  # 8.18 extracted into the account's TEMP. Rebuild under the protected cache
  # without copying code or accepting a download URL from the legacy stage.
  [CmdletBinding()]
  param([hashtable]$Stage, [string]$TempPath, [string]$ZipCacheDir, [string]$ManualZip)

  $ErrorActionPreference = 'Stop'
  if ($ManualZip) {
    if ($Stage.Marker -notmatch '^manual-zip\|v?\d+\.\d+\.\d+\|([0-9a-f]{64})$') {
      throw 'Invalid manual release marker.'
    }
    $digest = $Matches[1]
    $zip = Join-Path $TempPath 'release.zip'
    [IO.File]::Copy($ManualZip, $zip)
    if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $digest) {
      throw 'Release archive SHA-256 mismatch during protected restaging.'
    }
    $prepared = Expand-ReleaseFromZipFile -ZipPath $zip -TempPath $TempPath
  } else {
    if ($Stage.Marker -notmatch '^ndemou/GetComputerHealth\|(v\d+\.\d+\.\d+)\|(\d+)$') {
      throw 'Cannot identify the legacy release. Supply a trusted release ZIP.'
    }
    $release = @{
      tag_name = $Matches[1]
      id = $Matches[2]
      zipball_url = "https://api.github.com/repos/ndemou/GetComputerHealth/zipball/$($Matches[1])"
    }
    $prepared = Expand-GetComputerHealthLatestRelease -Release $release -TempPath $TempPath -ZipCacheDir $ZipCacheDir -ForceDownload
  }

  $updater = Join-Path $prepared.RootPath 'Update-GetHealthCode.ps1'
  if ((Get-UpdateFileSha256 $updater) -cne (Get-UpdateFileSha256 $PSCommandPath)) {
    throw 'The downloaded package does not match the running updater.'
  }
  return $prepared
}

function Expand-ReleaseFromZipFile {
<#.SYNOPSIS
Extracts a provided release zip into a temporary folder and returns extracted root path.
#>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$ZipPath,
    [Parameter(Mandatory)][string]$TempPath
  )

  Write-Verbose "Preparing release from provided zip '$ZipPath'"
  if (-not (Test-Path -LiteralPath $ZipPath -PathType Leaf)) {
    throw "Zip file not found: $ZipPath"
  }

  $extractPath = Join-Path $TempPath 'zip'
  Write-Verbose "Provided zip will be extracted to '$extractPath'"

  if (-not (Test-Path $extractPath)) {
    $null = New-Item -ItemType Directory -Path $extractPath
  }

  Write-Verbose "Expanding provided zip '$ZipPath'"
  Write-UpdateEvent "Expanding release zip '$ZipPath'"
  $timer = [System.Diagnostics.Stopwatch]::StartNew()
  try {
    Expand-Archive -LiteralPath $ZipPath -DestinationPath $extractPath -Force -ErrorAction Stop
  } finally {
    Write-UpdateTiming -Phase 'Release ZIP extraction' -Timer $timer
  }

  $root = Get-ChildItem -LiteralPath $extractPath -Directory | Select-Object -First 1
  if (-not $root) {
    throw "Provided zip extracted but no top-level folder was found."
  }

  Write-Verbose "Extracted provided release root is '$($root.FullName)'"
  return @{
    RootPath = $root.FullName
    ZipPath  = $ZipPath
  }
}

function Keep-OnlyLatestReleaseZips {
<#.SYNOPSIS
Keeps only the latest N cached release zips.
#>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$CacheDir,
    [Parameter(Mandatory)][string]$Pattern,
    [int]$KeepCount = 2
  )

  try {
    Write-Verbose "Pruning cached release zips in '$CacheDir' using pattern '$Pattern'; keeping newest $KeepCount"
    $cachedZips = Get-ChildItem -LiteralPath $CacheDir -File -Filter $Pattern -ErrorAction Stop |
      Sort-Object -Property LastWriteTime -Descending

    if ($null -eq $cachedZips) {
      $cachedZips = @()
    }

    $cachedZipCount = @($cachedZips).Length
    Write-Verbose ("Found {0} cached release zip(s)" -f $cachedZipCount)

    if (@($cachedZips).Count -gt $KeepCount) {
      $toDelete = @($cachedZips | Select-Object -Skip $KeepCount)
      foreach ($item in $toDelete) {
        Write-Verbose "Deleting old cached release zip '$($item.FullName)'"
      }
      if (@($toDelete).Length -gt 0) {
        $toDelete | Remove-Item -Force -ErrorAction Stop
      }
    } else {
      Write-Verbose "No cached release zips need pruning"
    }
  } catch {
    Write-Warning ("Failed pruning cached release zips in {0}: {1}" -f $CacheDir, $_.Exception.Message)
  }
}

function Get-UpdateFileSha256 {
  param([string]$Path)

  $sha256 = [System.Security.Cryptography.SHA256]::Create()
  try {
    $stream = [System.IO.File]::OpenRead($Path)
    try {
      return [Convert]::ToBase64String($sha256.ComputeHash($stream))
    } finally {
      $stream.Dispose()
    }
  } finally {
    $sha256.Dispose()
  }
}

function Copy-UpdateFile {
  param([string]$Source, [string]$Destination, [System.Diagnostics.Stopwatch]$Timer)

  $Timer.Start()
  try {
    Copy-Item -LiteralPath $Source -Destination $Destination -Force -ErrorAction Stop
  } finally {
    $Timer.Stop()
  }
}

function Replace-FileFromSource {
<#
.SYNOPSIS
Copies a file from the extracted release tree and updates the local copy if they differ.

.DESCRIPTION
Compares SourcePath\<relative FileName> to DestinationPath\<relative FileName>.

If the destination file does not exist, the downloaded file is placed into
DestinationPath.

If the destination file exists and content is identical, the destination file
remains unchanged.

If the destination file exists and content differs, the destination file is
replaced with the source file and the function returns $true. When replacing
an existing file, the function attempts to copy the prior file to BackupPath
with a timestamped `.bak` filename; backup failures do not prevent the update.

Copy or update failures abort the update before the installed marker advances.

.OUTPUTS
System.Boolean
$true  - DestinationPath\FileName was created or replaced.
$false - The files are identical.
#>
  [CmdletBinding()]
  param (
    [Parameter(Mandatory=$true)][string]$FileName,
    [Parameter(Mandatory=$true)][string]$SourcePath,
    [Parameter(Mandatory=$true)][string]$DestinationPath,
    [Parameter(Mandatory=$true)][string]$BackupPath,
    [Parameter(Mandatory=$true)][hashtable]$FileTimings
  )

  $releaseFile = [System.IO.FileInfo]::new([System.IO.Path]::Combine($SourcePath, $FileName))
  $finalFile = [System.IO.FileInfo]::new([System.IO.Path]::Combine($DestinationPath, $FileName))
  # Reject unsafe source and destination paths even if the hashes match.
  Assert-HealthScriptPath $releaseFile.FullName
  if ($null -ne $healthVerifiedPaths -or -not $finalFile.Directory.Exists) {
    New-ProtectedDirectory -Path $finalFile.DirectoryName -VerifiedPaths $healthVerifiedPaths
  }
  if ($finalFile.Exists) { Assert-HealthScriptPath $finalFile.FullName }

  try {
    if (-not $releaseFile.Exists) {
      throw "Expected file not found in release zip: $FileName"
    }

    $destinationExists = $finalFile.Exists
    if ($destinationExists -and $releaseFile.Length -eq $finalFile.Length) {
      $FileTimings.Sha256.Start()
      try {
        $newHash = Get-UpdateFileSha256 -Path $releaseFile.FullName
        $existingHash = $null
        try {
          $existingHash = Get-UpdateFileSha256 -Path $finalFile.FullName
        } catch {
          Write-Warning "Failed computing existing hash for '$($finalFile.FullName)'; proceeding as different"
        }
      } finally {
        $FileTimings.Sha256.Stop()
      }

      if ($newHash -ceq $existingHash) {
        Write-Verbose "No content change detected for '$FileName'"
        return $false
      }
    }
  } catch {
    throw "Failed to stage $FileName from extracted release: $($_.Exception.Message)"
  }

  if ([System.IO.File]::Exists($finalFile.FullName)) {
    $dateStr = Get-Date -Format 'yyyyMMdd.hhmmss'
    $backupFile = Join-Path $BackupPath ("{0}.{1}.bak" -f $finalFile.Name, $dateStr)

    try {
      Copy-UpdateFile -Source $finalFile.FullName -Destination $backupFile -Timer $FileTimings.Backup
      Write-Verbose "Per-file backup created: '$backupFile'"
    } catch {
      Write-Warning ("Failed to create per-file backup for {0}: {1}" -f $finalFile.Name, $_.Exception.Message)
    }
  }

  try {
    Copy-UpdateFile -Source $releaseFile.FullName -Destination $finalFile.FullName -Timer $FileTimings.Copy
  } catch {
    throw "Failed to update $($finalFile.FullName): $($_.Exception.Message)"
  }
  if ($null -ne $healthVerifiedPaths) { [void]$healthVerifiedPaths.Remove("F|$($finalFile.FullName)") }
  Assert-HealthScriptPath $finalFile.FullName
  Write-Verbose "Updated '$($finalFile.FullName)'"
  return $true
}

function Install-ReleaseFilesFromSource {
<#
.SYNOPSIS
Installs all files from an extracted release tree into the destination tree.

.DESCRIPTION
Walks SourcePath recursively, computes each file path relative to SourcePath, and
uses Replace-FileFromSource so files are only copied when missing or changed.
Files listed in ExcludeRelativePaths are skipped.

.OUTPUTS
System.Boolean
$true  - At least one file was created or replaced.
$false - No files changed.
#>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory=$true)][string]$SourcePath,
    [Parameter(Mandatory=$true)][string]$DestinationPath,
    [Parameter(Mandatory=$true)][string]$BackupPath,
    [Parameter(Mandatory=$true)][hashtable]$FileTimings,
    [string[]]$ExcludeRelativePaths = @()
  )

  $changed = $false
  $sourceRootFullPath = (Resolve-Path -LiteralPath $SourcePath).Path
  $sourceRootWithSeparator = $sourceRootFullPath.TrimEnd('\','/') + '\'
  $excluded = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

  foreach ($relativePath in $ExcludeRelativePaths) {
    if (-not [string]::IsNullOrWhiteSpace($relativePath)) {
      $null = $excluded.Add($relativePath.Replace('/','\'))
    }
  }

  Get-ChildItem -LiteralPath $sourceRootFullPath -Recurse -File | ForEach-Object {
    $fileFullPath = $_.FullName.Replace('/','\')
    if ($fileFullPath.StartsWith($sourceRootWithSeparator, [System.StringComparison]::OrdinalIgnoreCase)) {
      $relativePath = $fileFullPath.Substring($sourceRootWithSeparator.Length)
    } else {
      throw "Release file '$fileFullPath' is not under source root '$sourceRootFullPath'"
    }
    if ($excluded.Contains($relativePath)) {
      Write-Verbose "Skipping excluded release file '$relativePath'"
      return
    }

    if (Replace-FileFromSource -FileName $relativePath -SourcePath $sourceRootFullPath -DestinationPath $DestinationPath -BackupPath $BackupPath -FileTimings $FileTimings) {
      $changed = $true
    }
  }

  return $changed
}

function Get-NormalizedFileSystemPath {
<#
.SYNOPSIS
Returns a full filesystem path string suitable for path comparison.
.DESCRIPTION
Accepts existing and missing paths and removes trailing slashes.
Use it when Resolve-Path alone would reject paths that do not exist yet.
.OUTPUTS
System.String. A full path string without trailing slashes.
#>
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$Path)

  try {
    if (Test-Path -LiteralPath $Path) {
      return ((Resolve-Path -LiteralPath $Path -ErrorAction Stop).Path).TrimEnd('\','/')
    }
  } catch {
  }

  return ([System.IO.Path]::GetFullPath($Path)).TrimEnd('\','/')
}

#
#  HELPER FUNCTIONS END
#
####################################################################

####################################################################
#
#  MAIN CODE
#
$installConfig = ConvertTo-GchHashtable -Value $Config
if ($GenerateConfigPsd1) {
  $templatePath = Join-Path (Get-Location).Path 'GetComputerHealth.install.psd1'
  $writtenTemplatePath = Write-GchInstallConfigTemplate -Path $templatePath
  Write-UpdateEvent "Wrote installer configuration template '$writtenTemplatePath'"
  return
}

$configuredInstallDir = Get-GchInstallOption -InstallConfig $installConfig -Name 'InstallDir'
if (-not [string]::IsNullOrWhiteSpace([string]$configuredInstallDir)) {
  $ROOT_DIR = [System.IO.Path]::GetFullPath([string]$configuredInstallDir).TrimEnd('\','/')
  $DEST_DIR = Join-Path $ROOT_DIR 'bin'
  $SCRIPT_BIN_DIR = $DEST_DIR
} elseif ((Split-Path -Leaf $SCRIPT_BIN_DIR) -ieq 'bin') {
  $ROOT_DIR = Split-Path -Parent $SCRIPT_BIN_DIR
  $DEST_DIR = $SCRIPT_BIN_DIR
} else {
  throw "Refusing to run. Update-GetHealthCode.ps1 must be located in and executed from a 'bin' folder unless -Config Options.InstallDir is supplied. Current script location: '$SCRIPT_BIN_DIR'."
}

$BAK_DIR  = Join-Path $ROOT_DIR 'temp'
$CFG_DIR  = Join-Path $ROOT_DIR 'config'
$LOG_DIR  = Join-Path $ROOT_DIR 'log'
$GCH_CONFIG_PATH = Join-Path $CFG_DIR 'gch.psd1'
$LATEST_RELEASE_METADATA_CACHE_PATH = Join-Path $CFG_DIR 'Get-ComputerHealth-latest-release-meta.json'

Repair-GchITDirectory -InstallRoot $ROOT_DIR

if ($ScheduleDailyInvokationAt) {
  $invokeScriptPath = Join-Path $DEST_DIR 'Invoke-GetComputerHealth.ps1'
  if (-not (Test-Path -LiteralPath $invokeScriptPath -PathType Leaf)) {
    throw "Cannot schedule Invoke-GetComputerHealth.ps1 because it was not found at '$invokeScriptPath'."
  }

  New-ScheduledTaskForPSScript -ScriptPath $invokeScriptPath -ScheduleType Daily -Time $ScheduleDailyInvokationAt
  return
}

# Non-elevated runs cannot provision an administrator-owned installation.
# For privileged runs, validate existing directories as well as missing ones.
$healthVerifiedPaths = $null
if (Test-PrivilegedProcess) {
  $healthVerifiedPaths = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
}
foreach ($dir in $DEST_DIR, $BAK_DIR, $CFG_DIR, $LOG_DIR, (Join-Path $ROOT_DIR 'data')) {
  if ($null -ne $healthVerifiedPaths -or -not (Test-Path -LiteralPath $dir -PathType Container)) {
    New-ProtectedDirectory -Path $dir -VerifiedPaths $healthVerifiedPaths
  }
}
foreach ($file in $GCH_CONFIG_PATH, $LATEST_RELEASE_METADATA_CACHE_PATH) {
  if (Test-Path -LiteralPath $file) { Assert-HealthScriptPath $file }
}

$checkLegacyLogs = $null -ne $healthVerifiedPaths -and $LOG_DIR -match '^C:\\IT\\'
if ($checkLegacyLogs -and $SelfRerunCount -eq 0) {
  Repair-LegacyTranscriptPermissions -LogDirectory $LOG_DIR
}

Start-UpdateTranscript
$ownedTempPath = $null
try {
  $passNumber = $SelfRerunCount + 1
  $passLabel = "[pass $passNumber/2]"

  Write-Verbose "$passLabel Starting Update-GetHealthCode"
  Write-Verbose "$passLabel Parameters: Reinstall=$Reinstall UpdateFromZip='$UpdateFromZip' Version='$Version' ForceRefreshReleaseMetadata=$ForceRefreshReleaseMetadata ConfigSupplied=$($null -ne $Config) SelfRerunCount=$SelfRerunCount PersistReleaseMarker='$PersistReleaseMarker'"
  Write-UpdateEvent "$passLabel Parameters: Reinstall=$Reinstall UpdateFromZip='$UpdateFromZip' Version='$Version' ForceRefreshReleaseMetadata=$ForceRefreshReleaseMetadata ConfigSupplied=$($null -ne $Config) SelfRerunCount=$SelfRerunCount PersistReleaseMarker='$PersistReleaseMarker'"
  Write-GchConfigFilesFromInstallConfig -InstallConfig $installConfig -ConfigDirectory $CFG_DIR
  Ensure-GchConfigFile -Path $GCH_CONFIG_PATH -RepoUrl $REPO_URL -ShowAsPostponedWindowDays $SHOW_AS_POSTPONED_WINDOW_DAYS
  $gchConfig = Read-GchConfigFile -Path $GCH_CONFIG_PATH
  if (($null -eq $Config) -and (Test-GchConfigKey -Config $gchConfig -Key 'AutomaticUpdates') -and (Test-GchFalsyValue -Value (Get-GchConfigValue -Config $gchConfig -Key 'AutomaticUpdates'))) {
    Write-Warning "Automatic updates are disabled by '$GCH_CONFIG_PATH'. Update-GetHealthCode.ps1 will not make changes."
    return
  }
  if (Test-GchConfigKey -Config $gchConfig -Key 'RepoUrl') {
    $REPO_URL = Resolve-GchConfiguredRepoUrl -RepoUrl ([string](Get-GchConfigValue -Config $gchConfig -Key 'RepoUrl'))
  }
  if (Test-GchConfigKey -Config $gchConfig -Key 'ShowAsPostponedWindowDays') {
    $SHOW_AS_POSTPONED_WINDOW_DAYS = Resolve-GchConfiguredNonNegativeInteger -Value (Get-GchConfigValue -Config $gchConfig -Key 'ShowAsPostponedWindowDays') -Key 'ShowAsPostponedWindowDays'
  }
  $repoSlug = (($REPO_URL -replace '^https?://github\.com/','') -replace '\.git$','').Trim('/')
  Write-Verbose "Loaded Get-ComputerHealth configuration from '$GCH_CONFIG_PATH'"
  Write-Verbose "Configuration:"
  Write-Verbose "  DEST_DIR                    : $DEST_DIR"
  Write-Verbose "  BAK_DIR                     : $BAK_DIR"
  Write-Verbose "  CFG_DIR                     : $CFG_DIR"
  Write-Verbose "  GCH_CONFIG_PATH             : $GCH_CONFIG_PATH"
  Write-Verbose "  REPO_URL                    : $REPO_URL"
  Write-Verbose "  REPO_REF                    : $REPO_REF"
  Write-Verbose "  SHOW_AS_POSTPONED_WINDOW_DAYS : $SHOW_AS_POSTPONED_WINDOW_DAYS"
  Write-Verbose "  LATEST_RELEASE_METADATA_CACHE_PATH : $LATEST_RELEASE_METADATA_CACHE_PATH"
  Write-Verbose "  RELEASE_METADATA_CACHE_TTL_MINUTES : $RELEASE_METADATA_CACHE_TTL_MINUTES"
  Write-Verbose "  ZIP_CACHE_PATTERN           : $ZIP_CACHE_PATTERN"
  Write-Verbose "  MANUAL_ZIP_CACHE_PATTERN    : $MANUAL_ZIP_CACHE_PATTERN"
  Write-Verbose "  repoSlug                    : $repoSlug"

  $p = Join-Path $CFG_DIR 'Get-ComputerHealth.sigs-to-suppress.txt'
  if (-not (Test-Path $p)) {
    Write-Verbose "Creating default suppressions file '$p'"
    $null = mkdir $CFG_DIR -Force -ErrorAction Ignore
    "# $($env:COMPUTERNAME)" | Out-File $p -Encoding UTF8
  } else {
    Write-Verbose "Suppressions file already exists: '$p'"
  }

  $latestRelease = $null
  $latestReleaseMarker = $null
  $manualUpdateMarker = $null
  $manualUpdateFetchedAt = $null
  $versionToInstall = $null
  if ($StagedRelease) {
    if ($SelfRerunCount -ne 1 -or -not (Test-Path -LiteralPath $StagedRelease.RootPath -PathType Container)) {
      throw 'The staged release is only available during the second update pass and must still exist.'
    }
    if ($UpdateFromZip) {
      $manualUpdateMarker = [string]$StagedRelease.Marker
      $manualUpdateFetchedAt = [string]$StagedRelease.ManualFetchedAt
    } else {
      $latestReleaseMarker = [string]$StagedRelease.Marker
    }
    $versionToInstall = Get-GetComputerHealthVersionFromMarker -Marker $StagedRelease.Marker
  } elseif (-not $UpdateFromZip) {
    Write-Verbose "$passLabel Resolving latest release metadata (cache TTL $RELEASE_METADATA_CACHE_TTL_MINUTES minutes)"
    try {
      $latestRelease = Get-GetComputerHealthLatestRelease -RepositoryUrl $REPO_URL -CachePath $LATEST_RELEASE_METADATA_CACHE_PATH -CacheTtlMinutes $RELEASE_METADATA_CACHE_TTL_MINUTES -ForceRefresh:$ForceRefreshReleaseMetadata
      $latestReleaseMarker = Convert-GetComputerHealthReleaseToMarker -RepositoryUrl $REPO_URL -Release $latestRelease
      $versionToInstall = Get-GetComputerHealthVersionFromMarker -Marker $latestReleaseMarker
      Write-Verbose "$passLabel Latest release marker is '$latestReleaseMarker'"
      Write-UpdateEvent "$passLabel Latest release marker is '$latestReleaseMarker'"
    } catch {
      Write-Warning ("Could not query latest release metadata from {0}: {1}" -f $REPO_URL, $_.Exception.Message)
    }
  } else {
    Write-Verbose "-UpdateFromZip specified; skipping latest release marker query"
    $manualUpdateZip = Prepare-ManualUpdateZip -ZipPath $UpdateFromZip -CacheDir $BAK_DIR -Version $Version
    $manualUpdateMarker = [string]$manualUpdateZip.ManualMarker
    $manualUpdateFetchedAt = [string]$manualUpdateZip.ZipLastWriteTimeIso
    $versionToInstall = Get-GetComputerHealthVersionFromMarker -Marker $manualUpdateMarker
    Write-Verbose "Manual update marker is '$manualUpdateMarker'"
    Write-Verbose "Manual update fetchedAt is '$manualUpdateFetchedAt'"
  }

  if ($latestReleaseMarker) {
    if (-not $versionToInstall) {
      throw "Could not determine a valid semver-like versionToInstall from latest release marker '$latestReleaseMarker'. Aborting update."
    }

    $storedReleaseMarker = Get-GetComputerHealthInstalledReleaseMarker -CachePath $LATEST_RELEASE_METADATA_CACHE_PATH

    if ($storedReleaseMarker) {
      Write-Verbose "Stored installed release marker is '$storedReleaseMarker'"
      Write-UpdateEvent "Stored installed release marker is '$storedReleaseMarker'"
    } else {
      Write-Verbose "No stored installed release marker is available yet"
    }

    if ($SelfRerunCount -eq 0 -and -not $Reinstall -and
        (Test-OlderAutomaticRelease -InstalledMarker $storedReleaseMarker -AvailableVersion $versionToInstall)) {
      Write-UpdateEvent "Skipping automatic downgrade to $versionToInstall. Installed marker is $storedReleaseMarker."
      return
    }

    if (($SelfRerunCount -eq 0) -and (-not $Reinstall) -and $storedReleaseMarker -and (Test-GetComputerHealthMarkerEquivalent -LeftMarker $storedReleaseMarker -RightMarker $latestReleaseMarker)) {
      $storedVersion = Get-GetComputerHealthVersionFromMarker -Marker $storedReleaseMarker
      if (($storedReleaseMarker -ne $latestReleaseMarker) -and $storedVersion -and $versionToInstall -and ($storedVersion -ieq $versionToInstall)) {
        Write-Verbose "Installed marker came from a different source but matches latest version '$versionToInstall'; skipping update download"
        Write-UpdateEvent "Installed marker came from a different source but matches latest version '$versionToInstall'; skipping update download"
      } else {
        Write-Verbose "Latest release already downloaded and -Reinstall was not specified; skipping update download"
        Write-UpdateEvent "Latest release already downloaded and -Reinstall was not specified; skipping update download"
      }
      return
    }

    if (($SelfRerunCount -eq 0) -and $Reinstall -and $storedReleaseMarker -and (Test-GetComputerHealthMarkerEquivalent -LeftMarker $storedReleaseMarker -RightMarker $latestReleaseMarker)) {
      Write-Verbose "-Reinstall was specified; re-downloading current latest release"
    }
  } elseif ($manualUpdateMarker) {
    if (-not $versionToInstall) {
      throw "Could not determine a valid semver-like versionToInstall from manual update marker '$manualUpdateMarker'. Aborting update."
    }

    $storedReleaseMarker = Get-GetComputerHealthInstalledReleaseMarker -CachePath $LATEST_RELEASE_METADATA_CACHE_PATH

    if ($storedReleaseMarker) {
      Write-Verbose "Stored installed release marker is '$storedReleaseMarker'"
      Write-UpdateEvent "Stored installed release marker is '$storedReleaseMarker'"
    } else {
      Write-Verbose "No stored installed release marker is available yet"
    }

    if (($SelfRerunCount -eq 0) -and (-not $Reinstall) -and $storedReleaseMarker -and (Test-GetComputerHealthMarkerEquivalent -LeftMarker $storedReleaseMarker -RightMarker $manualUpdateMarker)) {
      $storedVersion = Get-GetComputerHealthVersionFromMarker -Marker $storedReleaseMarker
      if (($storedReleaseMarker -ne $manualUpdateMarker) -and $storedVersion -and $versionToInstall -and ($storedVersion -ieq $versionToInstall)) {
        Write-Verbose "Provided zip matches already installed version '$versionToInstall' even though the source marker differs; skipping update"
        Write-UpdateEvent "Provided zip matches already installed version '$versionToInstall' even though the source marker differs; skipping update"
      } else {
        Write-Verbose "Provided zip marker already installed and -Reinstall was not specified; skipping update"
        Write-UpdateEvent "Provided zip marker already installed and -Reinstall was not specified; skipping update"
      }
      return
    }
  } else {
    throw "$passLabel Could not determine a valid semver-like versionToInstall because no release marker is available. Aborting update."
  }

  Write-Verbose "$passLabel Checking for code updates; local files will be backed up before replacement if needed"
  try {
    if ($StagedRelease -and $null -ne $healthVerifiedPaths -and
        -not $StagedRelease.RootPath.StartsWith("$BAK_DIR\", [StringComparison]::OrdinalIgnoreCase)) {
      Write-UpdateEvent "$passLabel Rebuilding legacy staging in the protected cache"
      if ($checkLegacyLogs) { Repair-LegacyTranscriptPermissions -LogDirectory $LOG_DIR -Defer }
      $ownedTempPath = New-UpdateStagingDirectory -Parent $BAK_DIR
      $preparedRelease = Expand-LegacyUpdateStage -Stage $StagedRelease -TempPath $ownedTempPath -ZipCacheDir $BAK_DIR -ManualZip $UpdateFromZip
    } elseif ($StagedRelease) {
      $preparedRelease = $StagedRelease
      Write-UpdateEvent "$passLabel Reusing staged release files (download and extraction skipped)"
    } else {
      $ownedTempPath = New-UpdateStagingDirectory -Parent $BAK_DIR
      if ($UpdateFromZip) {
        Write-Verbose "$passLabel Updating from provided zip '$UpdateFromZip'"
        Write-UpdateEvent "$passLabel Updating from provided zip '$UpdateFromZip'"
        Assert-HealthScriptPath $manualUpdateZip.CachedZipPath
        $preparedRelease = Expand-ReleaseFromZipFile -ZipPath $manualUpdateZip.CachedZipPath -TempPath $ownedTempPath
        Keep-OnlyLatestReleaseZips -CacheDir $BAK_DIR -Pattern $MANUAL_ZIP_CACHE_PATTERN -KeepCount 4
      } else {
        Write-Verbose "$passLabel Updating from latest GitHub release"
        Write-UpdateEvent "$passLabel Updating from latest GitHub release"
        $preparedRelease = Expand-GetComputerHealthLatestRelease -TempPath $ownedTempPath -ZipCacheDir $BAK_DIR -Release $latestRelease -ForceDownload:$Reinstall
        Keep-OnlyLatestReleaseZips -CacheDir $BAK_DIR -Pattern $ZIP_CACHE_PATTERN -KeepCount 4
      }
    }
    $releaseRoot = $preparedRelease.RootPath
    $preparedZipPath = $preparedRelease.ZipPath
    Write-Verbose "$passLabel Release root resolved to '$releaseRoot'"
    Write-Verbose "$passLabel Prepared zip path is '$preparedZipPath'"
  } catch {
    throw "Unable to prepare release zip: $($_.Exception.Message)"
  }

  Assert-HealthScriptPath $releaseRoot -Directory
  $diskFormatMigration = Invoke-DiskFormatMigrations -RootDir $ROOT_DIR -ReleaseRoot $releaseRoot -TargetCodeVersion $versionToInstall
  if ($diskFormatMigration.RanMigrations -and (-not [string]::IsNullOrWhiteSpace($diskFormatMigration.UpdaterPath))) {
    $currentUpdaterPath = Get-NormalizedFileSystemPath -Path $PSCommandPath
    $migrationUpdaterPath = Get-NormalizedFileSystemPath -Path ([string]$diskFormatMigration.UpdaterPath)
    if ($migrationUpdaterPath -ine $currentUpdaterPath) {
      $expectedDestinationUpdaterPath = Get-NormalizedFileSystemPath -Path (Join-Path $DEST_DIR 'Update-GetHealthCode.ps1')
      if (-not (Test-Path -LiteralPath $migrationUpdaterPath -PathType Leaf)) {
        if ($migrationUpdaterPath -ieq $expectedDestinationUpdaterPath) {
          Write-Verbose "$passLabel Disk format migration returned destination updater path '$migrationUpdaterPath' before that file was staged; continuing with normal update flow."
        } else {
          throw "Disk format migration returned updater path '$migrationUpdaterPath', but that file does not exist."
        }
      } else {
        Write-Verbose "$passLabel Running updater returned by disk format migration: '$migrationUpdaterPath'"
        Stop-UpdateTranscript
        $migrationParameters = @{} + $PSBoundParameters
        $migrationParameters.Remove('StagedRelease')
        Assert-HealthScriptPath $migrationUpdaterPath
        & $migrationUpdaterPath @migrationParameters
        return
      }
    }
  }

  $fileTimings = @{
    Sha256 = [System.Diagnostics.Stopwatch]::new()
    Copy   = [System.Diagnostics.Stopwatch]::new()
    Backup = [System.Diagnostics.Stopwatch]::new()
  }
  $fileReplacementTimer = [System.Diagnostics.Stopwatch]::StartNew()
  if ($null -ne $healthVerifiedPaths) { $healthVerifiedPaths.Clear() }
  $updated = Replace-FileFromSource -FileName 'Update-GetHealthCode.ps1' -SourcePath $releaseRoot -DestinationPath $DEST_DIR -BackupPath $BAK_DIR -FileTimings $fileTimings
  $appliedUpdate = $updated
  if (-not $updated) {
    $appliedUpdate = Install-ReleaseFilesFromSource -SourcePath $releaseRoot -DestinationPath $DEST_DIR -BackupPath $BAK_DIR -FileTimings $fileTimings -ExcludeRelativePaths @('Update-GetHealthCode.ps1')
  }
  $fileReplacementTimer.Stop()
  Write-UpdateTiming -Phase "$passLabel File replacement" -Timer $fileReplacementTimer
  Write-UpdateTiming -Phase "$passLabel SHA-256" -Timer $fileTimings.Sha256
  Write-UpdateTiming -Phase "$passLabel File copies" -Timer $fileTimings.Copy
  Write-UpdateTiming -Phase "$passLabel Backups" -Timer $fileTimings.Backup

  if ($updated) {
    Write-Verbose "$passLabel This script updated itself"
    $zipName = if ($preparedZipPath) { Split-Path -Path $preparedZipPath -Leaf } else { '<unknown zip>' }
    Write-UpdateEvent "Applied GetComputerHealth update from zip '$zipName'"

    if ($SelfRerunCount -ge 1) {
      Write-Verbose "$passLabel Self-rerun already performed once; skipping additional rerun"
      return
    }

    $rerunPath = Join-Path $DEST_DIR 'Update-GetHealthCode.ps1'
    $rerunParameters = @{} + $PSBoundParameters
    $rerunParameters['SelfRerunCount'] = $SelfRerunCount + 1
    if ($preparedZipPath -and $UpdateFromZip) {
      $rerunParameters['UpdateFromZip'] = $preparedZipPath
    }
    if ($latestReleaseMarker) {
      $rerunParameters['PersistReleaseMarker'] = $latestReleaseMarker
    }
    # Published releases may still ship an updater that only accepts the ZIP path.
    Assert-HealthScriptPath $rerunPath
    if ((Get-Command -Name $rerunPath -CommandType ExternalScript).Parameters.ContainsKey('StagedRelease')) {
      $preparedRelease['Marker'] = if ($UpdateFromZip) { $manualUpdateMarker } else { $latestReleaseMarker }
      $preparedRelease['ManualFetchedAt'] = $manualUpdateFetchedAt
      $rerunParameters['StagedRelease'] = $preparedRelease
    }

    Write-Verbose "$passLabel Rerunning updated copy '$rerunPath' with one-time self-rerun guard"
    Stop-UpdateTranscript
    & $rerunPath @rerunParameters
    return
  }

  if ($appliedUpdate) {
    $zipName = if ($preparedZipPath) { Split-Path -Path $preparedZipPath -Leaf } else { '<unknown zip>' }
    Write-UpdateEvent "Applied GetComputerHealth update from zip '$zipName'"
  }

  if ($PersistReleaseMarker) {
    Set-GetComputerHealthInstalledReleaseMarker -CachePath $LATEST_RELEASE_METADATA_CACHE_PATH -Marker $PersistReleaseMarker
  } elseif ($latestReleaseMarker) {
    Set-GetComputerHealthInstalledReleaseMarker -CachePath $LATEST_RELEASE_METADATA_CACHE_PATH -Marker $latestReleaseMarker
  } elseif ($manualUpdateMarker) {
    Set-GetComputerHealthInstalledReleaseMarker -CachePath $LATEST_RELEASE_METADATA_CACHE_PATH -Marker $manualUpdateMarker -FetchedAt $manualUpdateFetchedAt
  }

  try {
    $backupRetentionCutoff = (Get-Date).AddMonths(-1)
    Write-Verbose "Pruning backup .bak files older than '$backupRetentionCutoff' from '$BAK_DIR'"

    $oldBackups = Get-ChildItem -LiteralPath $BAK_DIR -File -Filter '*.bak' -ErrorAction Stop |
      Where-Object { $_.LastWriteTime -lt $backupRetentionCutoff }

    foreach ($item in $oldBackups) {
      Write-Verbose "Deleting old backup file '$($item.FullName)'"
    }

    $oldBackups | Remove-Item -Force -ErrorAction Stop
  } catch {
    Write-Warning ("Failed pruning old backups in {0}: {1}" -f $BAK_DIR, $_.Exception.Message)
  }

  Write-Verbose "Update-GetHealthCode completed"
} finally {
  if ($ownedTempPath) {
    try {
      Remove-Item -LiteralPath $ownedTempPath -Recurse -Force -ErrorAction Stop
    } catch {
      Write-Warning ("Failed to remove update staging directory '{0}': {1}" -f $ownedTempPath, $_.Exception.Message)
    }
  }
  Stop-UpdateTranscript
  Finalize-UpdateTranscript
}
