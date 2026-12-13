<#
A collection of helper functions for handling files
#>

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
#endregion Generated functions

function Get-HardLinks {
<# 
.SYNOPSIS
Lists files in the current directory that have >1 hardlink, and shows all link paths
.EXAMPLE
Get-HardLinks|Format-List
#>
    Get-ChildItem -File | ForEach-Object {
      $links = & fsutil hardlink list $_.FullName 2>$null
      if ($LASTEXITCODE -eq 0 -and $links.Count -gt 1) {
        [pscustomobject]@{
          File      = $_.Name
          LinkCount = $links.Count
          Links     = ($links -join "`n")
        }
      }
    } 
}

function New-ZipFromFolder {
<#
.SYNOPSIS
Creates a zip file from a folder, keeping the folder as the top-level entry and allowing for exclusions.

.DESCRIPTION
Packages the source folder into a zip file whose top-level folder name
matches the source folder name. Allows for recursive exclusions based 
on file name, folder name, or relative path.

Creates a sibling staging folder next to the source folder and removes
it before returning. On NTFS volumes, included files are staged as
hardlinks unless DontUseHardLinks is set. Hardlinking is super-fast.

.PARAMETER Exclude
Wildcard patterns used to skip files or folders anywhere under the
source folder. A pattern can match an item name or a relative path.

.PARAMETER NoCompression
When set, writes the archive without compression. 

.PARAMETER Fast
When set, writes the archive with the fastest compression level.

.PARAMETER DontUseHardLinks
When set, stages included files by copying them; otherwise the function
uses hardlinks when the source volume supports them.

.EXAMPLE
New-ZipFromFolder .\App .\App.zip `
  -Exclude '*.bak','*.tmp','.git'

Creates the zip while skipping matching files and folders under App.
#>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$SourceFolderPath,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$DestinationPath,

    [string[]]$Exclude = @(),

    [switch]$NoCompression,
    [switch]$Fast,
    [switch]$DontUseHardLinks
  )

  Set-StrictMode -Version 2
  $ErrorActionPreference = 'Stop'

  function Test-ExcludeMatch {
    param(
      [Parameter(Mandatory = $true)][string]$Name,
      [Parameter(Mandatory = $true)][string]$RelativePath,
      [string[]]$Patterns
    )

    if (-not $Patterns -or $Patterns.Count -eq 0) { return $false }

    $relativePathNormalized = $RelativePath -replace '/', '\'

    foreach ($pattern in $Patterns) {
      if ([string]::IsNullOrWhiteSpace($pattern)) { continue }

      $patternNormalized = $pattern -replace '/', '\'

      if ($Name -like $patternNormalized) { return $true }
      if ($relativePathNormalized -like $patternNormalized) { return $true }
      if ($relativePathNormalized -like "*\$($patternNormalized)") {
        return $true
      }
    }

    return $false
  }

  function Get-VolumeRoot {
    param([Parameter(Mandatory = $true)][string]$Path)

    $resolved = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath
    return [System.IO.Path]::GetPathRoot($resolved)
  }

  function Test-PathIsNtfs {
    param([Parameter(Mandatory = $true)][string]$Path)

    $resolved = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath
    $root = [System.IO.Path]::GetPathRoot($resolved)
    if ([string]::IsNullOrWhiteSpace($root)) { return $false }

    $driveLetter = $root.TrimEnd('\').TrimEnd(':')
    if ([string]::IsNullOrWhiteSpace($driveLetter)) { return $false }

    $disk = Get-CimInstance -ClassName Win32_LogicalDisk `
      -Filter "DeviceID='$($driveLetter):'" -ErrorAction SilentlyContinue
    if (-not $disk) { return $false }

    return ($disk.FileSystem -eq 'NTFS')
  }

  function New-HardLinkFile {
    param(
      [Parameter(Mandatory = $true)][string]$Path,
      [Parameter(Mandatory = $true)][string]$Target
    )

    $null = New-Item -ItemType HardLink -Path $Path -Target $Target `
      -ErrorAction Stop
  }

  function Copy-TreeWithExclusions {
    param(
      [Parameter(Mandatory = $true)][string]$SourceRoot,
      [Parameter(Mandatory = $true)][string]$DestinationRoot,
      [string[]]$Patterns,
      [bool]$UseHardLinks
    )

    $sourceRootResolved = (
      Resolve-Path -LiteralPath $SourceRoot -ErrorAction Stop
    ).ProviderPath.TrimEnd('\')

    Get-ChildItem -LiteralPath $sourceRootResolved -Force | ForEach-Object {
      $stack = New-Object System.Collections.Stack
      $stack.Push($_)

      while ($stack.Count -gt 0) {
        $item = $stack.Pop()
        $relativePath = $item.FullName.Substring(
          $sourceRootResolved.Length
        ).TrimStart('\')

        if ([string]::IsNullOrWhiteSpace($relativePath)) { continue }

        if (Test-ExcludeMatch -Name $item.Name `
            -RelativePath $relativePath `
            -Patterns $Patterns) {
          continue
        }

        $targetPath = Join-Path -Path $DestinationRoot `
          -ChildPath $relativePath

        if ($item.PSIsContainer) {
          if (-not (Test-Path -LiteralPath $targetPath)) {
            New-Item -ItemType Directory -Path $targetPath -Force | Out-Null
          }

          Get-ChildItem -LiteralPath $item.FullName -Force |
            Sort-Object Name -Descending |
            ForEach-Object { $stack.Push($_) }
        } else {
          $targetParent = Split-Path -Path $targetPath -Parent
          if (-not (Test-Path -LiteralPath $targetParent)) {
            New-Item -ItemType Directory -Path $targetParent -Force | Out-Null
          }

          if ($UseHardLinks) {
            New-HardLinkFile -Path $targetPath -Target $item.FullName
          } else {
            Copy-Item -LiteralPath $item.FullName `
              -Destination $targetPath -Force
          }
        }
      }
    }
  }

  if ($NoCompression -and $Fast) {
    throw 'Use either -NoCompression or -Fast, not both.'
  }

  $compressionLevel = 'Optimal'
  if ($NoCompression) {
    $compressionLevel = 'NoCompression'
  } elseif ($Fast) {
    $compressionLevel = 'Fastest'
  }

  $sourceItem = Get-Item -LiteralPath $SourceFolderPath -ErrorAction Stop
  if (-not $sourceItem.PSIsContainer) {
    throw "SourceFolderPath must point to a folder: $($SourceFolderPath)"
  }

  $zipPathInput = $DestinationPath
  if ([System.IO.Path]::GetExtension($zipPathInput) -ne '.zip') {
    throw "DestinationPath must end with .zip: $($DestinationPath)"
  }

  $zipFileName = [System.IO.Path]::GetFileName($zipPathInput)
  $zipDirectoryInput = Split-Path -Path $zipPathInput -Parent
  if ([string]::IsNullOrWhiteSpace($zipDirectoryInput)) {
    $zipDirectoryInput = '.'
  }

  if (-not (Test-Path -LiteralPath $zipDirectoryInput)) {
    New-Item -ItemType Directory -Path $zipDirectoryInput -Force | Out-Null
  }

  $zipDirectory = (
    Resolve-Path -LiteralPath $zipDirectoryInput -ErrorAction Stop
  ).ProviderPath
  $zipPath = Join-Path -Path $zipDirectory -ChildPath $zipFileName

  $sourceParent = Split-Path -Path $sourceItem.FullName -Parent
  $rootFolderName = $sourceItem.Name
  $tempRoot = Join-Path -Path $sourceParent `
    -ChildPath ("~temp-" + [guid]::NewGuid().ToString())
  $stagingRoot = Join-Path -Path $tempRoot -ChildPath $rootFolderName

  $useHardLinks = $false
  if (-not $DontUseHardLinks) {
    $sourceVolumeRoot = Get-VolumeRoot -Path $sourceItem.FullName
    $stageVolumeRoot = [System.IO.Path]::GetPathRoot($tempRoot)

    if (($sourceVolumeRoot -eq $stageVolumeRoot) -and
        (Test-PathIsNtfs -Path $sourceItem.FullName)) {
      $useHardLinks = $true
    }
  }

  try {
    New-Item -ItemType Directory -Path $stagingRoot -Force | Out-Null

    Copy-TreeWithExclusions `
      -SourceRoot $sourceItem.FullName `
      -DestinationRoot $stagingRoot `
      -Patterns $Exclude `
      -UseHardLinks $useHardLinks

    if (Test-Path -LiteralPath $zipPath) {
      Remove-Item -LiteralPath $zipPath -Force
    }

    Compress-Archive -LiteralPath $stagingRoot `
      -DestinationPath $zipPath `
      -CompressionLevel $compressionLevel `
      -Force

    if (-not (Test-Path -LiteralPath $zipPath)) {
      throw "Zip file was not created: $($zipPath)"
    }

    Get-Item -LiteralPath $zipPath -ErrorAction Stop
  }
  finally {
    if (Test-Path -LiteralPath $tempRoot) {
      Remove-Item -LiteralPath $tempRoot -Recurse -Force `
        -ErrorAction SilentlyContinue
    }
  }
}

function Delete-OldFiles {
<#
.SYNOPSIS
Deletes old files under a directory tree, with WhatIf support.

.DESCRIPTION
Attempts to remove files under Root whose LastWriteTime is older than Cutoff.
Use this when you need recursive age-based cleanup with WhatIf support and
optional cleanup of child folders left empty by the cleanup.

Skips reparse points (junctions/symlinks/mount points) so cleanup stays inside
the intended tree.

By default, non-root child folders will be removed when they have no
remaining files or child folders after file cleanup. Root is not
removed. When LeaveEmptyFolders is set, folders are not removed.

Deletion failures for individual files or folders are reported as warnings.
Other matching files and folders may still be processed. Permission limits,
locked files, and enumeration errors can leave matching files or folders in
place.

.OUTPUTS
None. Does not write objects to the pipeline.

Writes scan and deletion status to the host.
Writes warnings for failed file or folder removals.

.PARAMETER Root
Directory tree to clean. The path must identify an existing directory.

.PARAMETER Cutoff
Files with LastWriteTime earlier than this value are candidates for removal.

.PARAMETER LeaveEmptyFolders
When set, only matching files are removed; otherwise, non-root child folders
left empty by the cleanup scope may also be removed.

.EXAMPLE
Delete-OldFiles -Root C:\Temp -Cutoff (Get-Date).AddMonths(-6) -WhatIf

Shows the files and folders that would be removed under C:\Temp.

.EXAMPLE
Delete-OldFiles -Root C:\Temp -Cutoff (Get-Date).AddMonths(-6) `
    -LeaveEmptyFolders

Removes old files under C:\Temp but does not remove empty folders.
#>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Root,

        [Parameter(Mandatory = $true)]
        [datetime]$Cutoff,

        [switch]$LeaveEmptyFolders
    )

    $RootItem = Get-Item -LiteralPath $Root -ErrorAction Stop
    $RootFullName = $RootItem.FullName.TrimEnd('\')
    $WouldDeleteDirs = @{}

    $Dirs = @(
        @($RootItem) + @(
            Get-ChildItem -LiteralPath $RootItem.FullName -Directory -Force -Recurse -ErrorAction SilentlyContinue
        ) |
            Sort-Object `
                @{ Expression = { ($_.FullName.TrimEnd('\') -split '\\').Count }; Descending = $true },
                @{ Expression = { $_.FullName }; Descending = $true }
    )

    $TotalDirs = $Dirs.Count
    $ScannedDirs = 0

    foreach ($DirItem in $Dirs) {
        $ScannedDirs++

        $Dir = $DirItem.FullName
        $DirFullName = $Dir.TrimEnd('\')

        $PercentComplete = 0
        if ($TotalDirs -gt 0) {
            $PercentComplete = [int](($ScannedDirs / $TotalDirs) * 100)
        }

        Write-Progress `
            -Activity "Deleting old files under $RootFullName" `
            -Status "Scanning folder $ScannedDirs of $TotalDirs" `
            -CurrentOperation $Dir `
            -PercentComplete $PercentComplete

        $TotalFiles = 0
        $OldCandidateFiles = 0
        $DeletedFiles = 0

        Get-ChildItem -LiteralPath $Dir -File -Force -ErrorAction SilentlyContinue |
            ForEach-Object {
                $TotalFiles++

                # Skip reparse points (junctions/symlinks/mount points) so cleanup stays inside the intended temp tree and does not follow links into unrelated locations.
                $reparsePoint = ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq [System.IO.FileAttributes]::ReparsePoint
                if ($_.LastWriteTime -lt $Cutoff -and -not $reparsePoint) {
                    $OldCandidateFiles++
                    $File = $_

                    if ($PSCmdlet.ShouldProcess($File.FullName, "Delete old file")) {
                        try {
                            Remove-Item -LiteralPath $File.FullName -Force -ErrorAction Stop
                            $DeletedFiles++
                            Write-Output "Deleted: $($File.FullName)"
                        }
                        catch {
                            Write-Warning "Failed: $($File.FullName) - $($_.Exception.Message)"
                        }
                    }
                }
            }

        if ($WhatIfPreference) {
            $EffectiveDeletedFiles = $OldCandidateFiles
        }
        else {
            $EffectiveDeletedFiles = $DeletedFiles
        }

        $IsRoot = [string]::Equals(
            $DirFullName,
            $RootFullName,
            [System.StringComparison]::OrdinalIgnoreCase
        )

        if (-not $LeaveEmptyFolders -and $TotalFiles -eq $EffectiveDeletedFiles -and -not $IsRoot) {
            $FirstRemainingSubDir = Get-ChildItem -LiteralPath $Dir -Directory -Force -ErrorAction SilentlyContinue |
                Where-Object {
                    $SubDirFullName = $_.FullName.TrimEnd('\')
                    -not ($WhatIfPreference -and $WouldDeleteDirs.ContainsKey($SubDirFullName))
                } |
                Select-Object -First 1

            if (-not $FirstRemainingSubDir) {
                if ($PSCmdlet.ShouldProcess($Dir, "Delete empty folder")) {
                    try {
                        Remove-Item -LiteralPath $Dir -Force -ErrorAction Stop
                        $WouldDeleteDirs[$DirFullName] = $true
                        Write-Output "Deleted folder: $Dir"
                    }
                    catch {
                        Write-Warning "Failed deleting folder: $Dir - $($_.Exception.Message)"
                    }
                }
                elseif ($WhatIfPreference) {
                    $WouldDeleteDirs[$DirFullName] = $true
                }
            }
        }
    }

    Write-Progress `
        -Activity "Deleting old files under $RootFullName" `
        -Completed
}

function Get-DiskInfo {
    <#
    .SYNOPSIS Gets Win32_LogicalDisk information for one disk.
    .DESCRIPTION Popular properties: FreeSpace, Size, VolumeName, DriveType
    .PARAMETER Disk Disk device ID, for example C:.
    #>
    param([Parameter(Mandatory = $true)][string]$Disk)
    Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID = '$Disk'")
}

function Test-NonReparseDirectory {
    <#
    .SYNOPSIS Returns true only for real directories, not junctions/symlinks.
    .PARAMETER LiteralPath Directory path to test without wildcard expansion.
    #>
    param([Parameter(Mandatory = $true)][string]$LiteralPath)
    $Item = Get-Item -LiteralPath $LiteralPath -Force -ErrorAction SilentlyContinue
    if (-not $Item) { return $false }
    if (-not $Item.PSIsContainer) { return $false }
    if (($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq [System.IO.FileAttributes]::ReparsePoint) { return $false }
    return $true
}

function Clear-OldTempFiles {
<#
.SYNOPSIS
Deletes old files from common Windows temporary file locations.

.DESCRIPTION
Attempts to remove old files from the current process TEMP and TMP
locations, the Windows temp location, and detected user temp folders under
C:\Users.

Skips reparse points (junctions/symlinks/mount points) so cleanup stays inside
the intended trees.

Use this as a safer temp cleanup entry point when you need age-based cleanup
across the usual system and user temp locations, WhatIf support, and optional
cleanup of child folders left empty by the cleanup.

The cutoff is calculated from the current time and MonthsOld. By default,
non-root child folders inside each temp root may also be removed when they
have no remaining detected files or child folders after file cleanup. Temp
root folders themselves are not removed.

Deletion failures for individual files or folders are reported as warnings.
Other matching files and folders may still be processed. Permission limits,
locked files, missing profiles, and enumeration errors can leave matching
files or folders in place. Run elevated to cover system and other-user temp
locations where required.

.OUTPUTS
None. Does not write objects to the pipeline.

Writes cutoff, scan, and deletion status to the host.
Writes warnings for failed file or folder removals.

.PARAMETER MonthsOld
Age threshold in months. Files older than the calculated cutoff are
candidates for removal.

.PARAMETER LeaveEmptyFolders
When set, only matching files are removed; otherwise, non-root child folders
left empty by the cleanup will also be removed.

.EXAMPLE
Clear-OldTempFiles -WhatIf

Shows the old temp files and folders that would be removed.

.EXAMPLE
Clear-OldTempFiles -MonthsOld 3 -LeaveEmptyFolders

Removes temp files older than the calculated cutoff and keeps folders.
#>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [int]$MonthsOld = 6,

        [switch]$LeaveEmptyFolders
    )

    $Cutoff = (Get-Date).AddMonths(-1 * $MonthsOld)

    $TempRoots = New-Object System.Collections.Generic.List[string]

    $CandidateRoots = @(
        $env:TEMP,
        $env:TMP,
        "$env:WINDIR\Temp"
    )

    foreach ($Path in $CandidateRoots) {
        if ($Path -and (Test-NonReparseDirectory -LiteralPath $Path)) {
            $TempRoots.Add((Get-Item -LiteralPath $Path -Force).FullName)
        }
    }

    $UserTempRoots = Get-ChildItem -LiteralPath "C:\Users" -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object {
            ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne [System.IO.FileAttributes]::ReparsePoint
        } |
        ForEach-Object {
            Join-Path $_.FullName "AppData\Local\Temp"
        } |
        Where-Object {
            Test-NonReparseDirectory -LiteralPath $_
        }

    foreach ($Path in $UserTempRoots) {
        $TempRoots.Add((Get-Item -LiteralPath $Path -Force).FullName)
    }

    $TempRoots = $TempRoots | Sort-Object -Unique

    Write-Output "Will delete files older than $($Cutoff.ToString('yyyy-MM-dd HH:mm:ss'))"
    Write-Output ""

    $SystemDisk = $env:SystemDrive.TrimEnd('\')
    $FreeBeforeBytes = 0
    try {$FreeBeforeBytes = (Get-DiskInfo $env:SystemDrive.TrimEnd('\')).FreeSpace} catch {}

    foreach ($Root in $TempRoots) {
        Delete-OldFiles `
            -Root $Root `
            -Cutoff $Cutoff `
            -LeaveEmptyFolders:$LeaveEmptyFolders `
            -WhatIf:$WhatIfPreference
    }

    $FreeAfterBytes = 0
    try {$FreeAfterBytes = (Get-DiskInfo $env:SystemDrive.TrimEnd('\')).FreeSpace} catch {}
    $FreeGainedBytes = $FreeAfterBytes - $FreeBeforeBytes

    Write-Output ""
    Write-Output "System disk($SystemDisk) free-space report:"
    Write-Output ("  Free before      : {0:N1} MB" -f ($FreeBeforeBytes / 1MB))
    Write-Output ("  Free after       : {0:N1} MB" -f ($FreeAfterBytes / 1MB))
    Write-Output ("  Free space gained: {0:N1} MB" -f ($FreeGainedBytes / 1MB))
}

