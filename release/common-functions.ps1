<#
.SYNOPSIS
Single source of truth for functions shared by standalone PowerShell downloads.

.DESCRIPTION
Edit the definitions here, keeping each function's help inside its body.
From the scripts checkout, with GetComputerHealth checked out beside it, run

    .\release\Sync-EmbeddedFunctions.ps1 -Update
    .\release\Sync-EmbeddedFunctions.ps1 -Check

The sync tool parses this file without executing it. It embeds the selected
functions in standalone downloads and the GetComputerHealth scripts,
then copies the entire updater back here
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

function Test-CanPromptForPath {
    return [Environment]::UserInteractive -and
        -not [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem -and
        $Host.Name -eq 'ConsoleHost' -and -not [Console]::IsInputRedirected -and
        -not ([Environment]::GetCommandLineArgs() -match '^-(?:noni|noninteractive)$')
}

function Save-VerifiedScriptDownload {
    <#
    .SYNOPSIS
    Checks a staged GitHub Pages download against the same file on the
    repository's master branch over HTTPS. Both sources must agree.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    $ErrorActionPreference = 'Stop'
    $name = [IO.Path]::GetFileName($Path)
    if ($name -notmatch '^[a-z0-9._-]+\.ps1$') { throw "Invalid script name: $name" }
    Assert-ProtectedFilePath -Path ([IO.Path]::GetDirectoryName($Path)) -Directory
    if (Test-Path -LiteralPath $Path) { throw "Expected a new staging file: $Path" }
    $download = "$Path.$([guid]::NewGuid()).download"
    $reference = "$download.check"
    try {
        Invoke-WebRequest -UseBasicParsing -Uri "https://ndemou.github.io/scripts/$name" -OutFile $download -MaximumRedirection 0
        Assert-ProtectedFilePath $download
        Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/ndemou/scripts/master/$name" -OutFile $reference -MaximumRedirection 0
        if ((Get-FileHash -LiteralPath $download -Algorithm SHA256).Hash -ne
            (Get-FileHash -LiteralPath $reference -Algorithm SHA256).Hash) {
            throw "Published file differs from the repository. Refusing to install $name."
        }
        [IO.File]::Move($download, $Path)
    } finally {
        [IO.File]::Delete($download)
        [IO.File]::Delete($reference)
    }
}

function Test-PrivilegedProcess {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return $id.IsSystem -or [Security.Principal.WindowsPrincipal]::new($id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-HealthScriptPath {
    # Never accept a command-line opt-out when actually running elevated.
    param([Parameter(Mandatory)][string]$Path, [switch]$Directory)
    if ($null -ne $healthVerifiedPaths) {
        Assert-ProtectedFilePath -Path $Path -Directory:$Directory -VerifiedPaths $healthVerifiedPaths
    }
}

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
