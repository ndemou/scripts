<#
.SYNOPSIS
Checks and helps secure file system paths used by code that runs with elevated privileges.
.DESCRIPTION
Anyone who can modify or replace code that runs with elevated privileges
can run their own code with those privileges.

Suppose a scheduled task runs C:\IT\bin\Backup.ps1 as SYSTEM or under a
Domain Admin account. Even if a user cannot edit Backup.ps1, permissions
on a parent directory may let them replace the file or an entire directory
such as C:\IT\bin. The next time the task runs, it follows the same path
and executes the user's code with the task's privileges.

Protect the entire path from the drive root to each file. Include the
paths to any modules or libraries the code loads. The tool checks
ownership and NTFS permissions at every level of each path you select.

Which files and directories can change?

With -Path, only the specified file or directory can change. Add -Recurse
to include all existing files and subdirectories below it. The tool stops
if a parent directory fails the security check. It leaves parents untouched.

Without parameters, the tool checks its own path. Run it from a directory
named bin. For example, in C:\IT\bin it can repair C:\IT, C:\IT\bin and
TestAndFix-PathSecurity.ps1 itself. It leaves C:\ and other files alone.
If bin is deeper under C:\IT (or another drive's top-level IT directory),
the tool includes every directory from IT down to bin.

Elsewhere, it can repair itself and bin. It also includes the directory
directly above bin if its name is GetComputerHealth or Get-ComputerHealth.

What permissions does a repair set?

The tool backs up the owner and discretionary access control list (DACL)
of each item it changes.
It sets the owner to BUILTIN\Administrators, disables inheritance from
the parent and replaces the DACL. Windows evaluates the rules in order.

- Deny Read and Execute to INTERACTIVE users who are not members of
  BUILTIN\Administrators.
- Allow Full Control to SYSTEM and BUILTIN\Administrators.
- Allow INTERACTIVE users Read and Execute on directories and Read on files.

The conditional Deny limits the last rule to interactive administrators.
They can browse directories and read files without elevating.

New files and subdirectories inherit the directory rules. A repair removes
all other grants on the items it changes, so service accounts may lose access.

When does the tool ask for approval?

Use -WhatIf to preview changes without writing anything. Use a trusted
copy in an elevated Windows PowerShell session to apply changes.

The tool shows the plan and asks for approval unless you use -AutoFix.
This applies to all recursive repairs.

Without -Recurse, there is one exception. The tool adds the interactive
access rules without prompting if every item needing a change meets both
conditions below. This also applies when you specify -Path.

- BUILTIN\Administrators owns the item and inheritance is disabled.
- The only two rules give SYSTEM and BUILTIN\Administrators Full Control.
  On directories, both rules also apply to subdirectories and files.

.PARAMETER Path
Existing absolute local path. Ancestors are verified and left untouched.
.PARAMETER Recurse
Include every existing object below the specified directory. Reject links.
.PARAMETER AutoFix
Apply the administrator policy without questions, after a complete preflight.
.PARAMETER WhatIf
Display the plan without writing a backup or changing permissions.
.EXAMPLE
.\TestAndFix-PathSecurity.ps1
.EXAMPLE
.\TestAndFix-PathSecurity.ps1 -Recurse -Path C:\IT -WhatIf
.EXAMPLE
.\TestAndFix-PathSecurity.ps1 -AutoFix -Recurse -Path C:\IT
#>
[CmdletBinding(DefaultParameterSetName='Self')]
param(
    [Parameter(Mandatory, ParameterSetName='Target', Position=0)]
    [ValidateNotNullOrEmpty()][string]$Path,
    [Parameter(ParameterSetName='Target')][switch]$Recurse,
    [switch]$AutoFix,
    [switch]$WhatIf
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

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
function Test-CanPromptForPath {
    return [Environment]::UserInteractive -and
        -not [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem -and
        $Host.Name -eq 'ConsoleHost' -and -not [Console]::IsInputRedirected -and
        -not ([Environment]::GetCommandLineArgs() -match '^-(?:noni|noninteractive)$')
}
#endregion Generated functions

function Get-GchPathScope {
    param([string]$Path, [switch]$Explicit)
    $Path = $Path.TrimEnd('\')
    if ($Path -notmatch '^[A-Za-z]:\\' -or $Path.Substring(3) -match '[:/"<>|?*%\x00-\x1f]|[. ](\\|$)' -or
        [IO.Path]::GetFullPath($Path) -cne $Path) {
        throw "Expected a canonical local path. Found '$Path'."
    }
    if ($Explicit) {
        # Reject the drive root, system trees and shared installation roots.
        if ($Path -match '^[A-Za-z]:\\Windows(\\|$)|^[A-Za-z]:\\(Users|ProgramData|Program Files( \(x86\))?)$') {
            throw "Choose a dedicated administration directory. Refusing '$Path'."
        }
        return $Path
    }
    $bin = [IO.FileInfo]::new($Path).Directory
    if ($bin.Name -ne 'bin') { throw 'Run this tool from the installed bin directory.' }

    # Only IT at the drive root is a dedicated administration tree. For a
    # custom installation, validate shared ancestors without rewriting them.
    $paths = @($bin.FullName, $Path)
    if ($Path -match '^[A-Za-z]:\\IT\\') {
        for ($parent = $bin.Parent; $parent.Parent; $parent = $parent.Parent) {
            $paths = @($parent.FullName) + $paths
        }
    } elseif ($bin.Parent.Name -in 'Get-ComputerHealth','GetComputerHealth') {
        $paths = @($bin.Parent.FullName) + $paths
    }
    return $paths
}

function Show-GchAclPlan {
    param($Changes, [switch]$ForApproval)
    Write-Host 'The following owners and DACLs will be replaced.'
    foreach ($item in $Changes) {
        Write-Host ""
        Write-Host "$($item.Path) - $($item.State)"
        Write-Host "  Current owner SID       $($item.Original.Owner)"
        Write-Host "  Current owner and DACL  $($item.Before)"
        foreach ($rule in $item.Original.DiscretionaryAcl) {
            if ($rule -is [Security.AccessControl.QualifiedAce]) {
                $rights = Format-FileAccessMask $rule.AccessMask -Directory:$item.Directory
                Write-Host "    $($rule.AceType) $($rule.SecurityIdentifier) $rights ($($rule.AceFlags))"
            }
        }
        Write-Host "  Proposed owner and DACL $($item.Target.GetSddlForm('Owner,Access'))"
    }
    Write-Host ''
    $permissionHelp = $null
    if ($ForApproval -and (Test-CanPromptForPath)) {
        Write-Host 'Why change these permissions?'
        if ($Changes.State -ne 'Admin-only') {
            Write-Host @'
The owner or permissions shown above differ from the policy for this path.
Only SYSTEM and local administrators should be able to change code here.
If another user can modify an executable or replace a file or directory
along this path, the next privileged task could run that user's code as
SYSTEM or a Domain Admin.
'@
        } else {
            Write-Host 'Access is already limited to SYSTEM and local administrators.'
            Write-Host 'This change lets administrators browse and read without elevating.'
        }
        Write-Host ''
        $description = $script:pathSecurityAst.GetHelpContent().Description
        $section = '(?s)What permissions does a repair set\?.*?(?=When does the tool ask for approval\?)'
        $permissionHelp = [regex]::Match($description, $section).Value.Trim()
    }
    if ($permissionHelp) {
        Write-Host $permissionHelp
        Write-Host ''
    } else {
        Write-Host 'BUILTIN\Administrators will own each listed object. Administrators and SYSTEM get Full Control.'
        Write-Host 'A conditional Deny blocks ordinary interactive users before Interactive receives Read.'
        Write-Host 'Administrators using a filtered token can browse directories and read files without elevation.'
        Write-Host 'All other grants will be removed. This can affect services. Inheritance from parents will be disabled.'
        Write-Host 'New children inherit the directory rules. Existing objects outside the list are left alone.'
    }
    Write-Host 'Use a trusted copy. Repairing permissions cannot undo earlier changes to file contents.'
}

# Use the help from the loaded copy, without reopening a potentially unsafe path.
$script:pathSecurityAst = $MyInvocation.MyCommand.ScriptBlock.Ast
if ($PSCmdlet.ParameterSetName -eq 'Target') {
    $paths = @(Get-GchPathScope $Path -Explicit)
} else {
    $paths = @(Get-GchPathScope $PSCommandPath)
}
Invoke-PathSecurityPlan -Paths $paths -AutoFix:$AutoFix -Recurse:$Recurse -WhatIfOnly:$WhatIf
