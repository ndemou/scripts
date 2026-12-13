<#
Only relevant to mazars (Install/Update mazars-prepare-laptop-code)
#>

#==========================================================================
#
# CONFIGURATION
#
    $SOURCE_DIR = "\\mazars-gr.local\NETLOGON\IT-scripts\prepare-laptop"
    $DEST_DIR = "C:\IT\bin"
    $MAIN_PREPLAPTOP_SCRIPT = "$DEST_DIR\mazars-prepare-laptop-code.ps1"
    $MAZARS_LAN = '10.30.0.0/16'
#
#==========================================================================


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
#endregion Generated functions

function Test-ShareLikelyUp {
<#
.SYNOPSIS
Quickly tests whether a UNC share host is LIKELY reachable over SMB.

.DESCRIPTION
Parses the host from a UNC share path, optionally verifies that at least one configured DNS server falls within an expected CIDR range, resolves the host to IPv4 and/or IPv6 addresses, and tests whether any resolved address accepts a TCP connection on port 445 within a short timeout.

This is a FAST reachability test, not a definitive share-access test. A positive result means the host likely has SMB available. It does not prove that the share exists or that the current user has access to it.

Supports hostnames, IPv4 UNC hosts, and Windows IPv6-literal UNC hosts.

.PARAMETER SharePath
UNC share path whose host will be tested.

.PARAMETER DnsCidrs
Optional CIDR ranges. When specified, at least one configured DNS server must fall within one of these ranges or the test returns a negative result.

.PARAMETER TcpTimeoutMs
For the connection test to TCP port 445 (SMB).

.OUTPUTS
A PSCustomObject with the test outcome and discovered details.

.EXAMPLE
Test-ShareLikelyUp -SharePath '\\server01\share'

.EXAMPLE
Test-ShareLikelyUp -SharePath '\\192.168.1.2\foo'

.EXAMPLE
Test-ShareLikelyUp -SharePath '\\server01.contoso.local\share' -DnsCidrs '10.30.0.0/16'
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$SharePath,
        [string[]]$DnsCidrs,
        [int]$TcpTimeoutMs = 400
    )

    function Convert-IpAddressToBigInteger {
        param([Parameter(Mandatory)][System.Net.IPAddress]$IpAddress)
        $bytes = $IpAddress.GetAddressBytes()
        [Array]::Reverse($bytes)
        $unsignedBytes = New-Object byte[] ($bytes.Length + 1)
        [Array]::Copy($bytes, 0, $unsignedBytes, 0, $bytes.Length)
        [System.Numerics.BigInteger]::new($unsignedBytes)
    }

    function Test-IpInCidr {
        param(
            [Parameter(Mandatory)][string]$IpAddress,
            [Parameter(Mandatory)][string]$Cidr
        )
        $parts = $Cidr -split '/'
        if ($parts.Count -ne 2) {
            throw "Invalid CIDR: $Cidr"
        }

        $networkIp = [System.Net.IPAddress]::Parse($parts[0])
        $candidateIp = [System.Net.IPAddress]::Parse($IpAddress)
        $prefixLength = [int]$parts[1]

        if ($networkIp.AddressFamily -ne $candidateIp.AddressFamily) {
            return $false
        }

        if ($candidateIp.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
            if ($prefixLength -lt 0 -or $prefixLength -gt 32) {
                throw "Invalid IPv4 CIDR prefix length in $Cidr"
            }
        } elseif ($candidateIp.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
            if ($prefixLength -lt 0 -or $prefixLength -gt 128) {
                throw "Invalid IPv6 CIDR prefix length in $Cidr"
            }
        } else {
            throw "Unsupported address family in $Cidr"
        }

        $candidateValue = Convert-IpAddressToBigInteger -IpAddress $candidateIp
        $networkValue = Convert-IpAddressToBigInteger -IpAddress $networkIp

        $bitCount = if ($candidateIp.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { 32 } else { 128 }

        if ($prefixLength -eq 0) {
            return $true
        }

        $hostBits = $bitCount - $prefixLength
        $candidatePrefix = $candidateValue -shr $hostBits
        $networkPrefix = $networkValue -shr $hostBits

        ($candidatePrefix -eq $networkPrefix)
    }

    function Test-Tcp445Open {
        param(
            [Parameter(Mandatory)][string]$ComputerName,
            [Parameter(Mandatory)][int]$TimeoutMs
        )
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            $async = $client.BeginConnect($ComputerName, 445, $null, $null)
            if (-not $async.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
                return $false
            }

            $null = $client.EndConnect($async)
            return $true
        } catch {
            return $false
        } finally {
            $client.Close()
        }
    }

    function ConvertFrom-Ipv6LiteralHost {
        param([Parameter(Mandatory)][string]$HostName)

        if ($HostName -notmatch '\.ipv6-literal\.net$') {
            return $null
        }

        $base = $HostName -replace '\.ipv6-literal\.net$', ''
        $ipv6 = $base.Replace('-', ':')

        try {
            $parsed = [System.Net.IPAddress]::Parse($ipv6)
            if ($parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
                return $parsed.IPAddressToString
            }
            return $null
        } catch {
            return $null
        }
    }

    function Test-IsIpAddress {
        param([Parameter(Mandatory)][string]$Text)
        try {
            $null = [System.Net.IPAddress]::Parse($Text)
            return $true
        } catch {
            return $false
        }
    }

    $result = [pscustomobject]@{
        MatchingDnsServers = @()
        ResolvedAddresses  = @()
        ReachableAddress   = $null
        LikelyUp           = $false
        FailureReason      = $null
    }

    if ($SharePath -notmatch '^[\\]{2}([^\\]+)\\') {
        $result.FailureReason = "SharePath is not a valid UNC path."
        return $result
    }

    $targetHost = $Matches[1]

    if ($DnsCidrs -and $DnsCidrs.Count -gt 0) {
        $dnsServers = @()
        try {
            $dnsServers = @(Get-DnsClientServerAddress -ErrorAction Stop |
                ForEach-Object { $_.ServerAddresses } |
                Where-Object { $_ } |
                Select-Object -Unique)
        } catch {
            $result.FailureReason = "Failed to read client DNS server configuration."
            return $result
        }

        foreach ($dnsServer in $dnsServers) {
            foreach ($cidr in $DnsCidrs) {
                try {
                    if (Test-IpInCidr -IpAddress $dnsServer -Cidr $cidr) {
                        $result.MatchingDnsServers += $dnsServer
                        break
                    }
                } catch {
                }
            }
        }

        $result.MatchingDnsServers = @($result.MatchingDnsServers | Select-Object -Unique)

        if ($result.MatchingDnsServers.Count -eq 0) {
            $result.FailureReason = "No configured DNS server matched the expected network list."
            return $result
        }
    }

    $ipv6LiteralAddress = ConvertFrom-Ipv6LiteralHost -HostName $targetHost
    if ($ipv6LiteralAddress) {
        $result.ResolvedAddresses = @($ipv6LiteralAddress)
    } elseif (Test-IsIpAddress -Text $targetHost) {
        $result.ResolvedAddresses = @(([System.Net.IPAddress]::Parse($targetHost)).IPAddressToString)
    } else {
        try {
            $result.ResolvedAddresses = @([System.Net.Dns]::GetHostAddresses($targetHost) |
                Where-Object {
                    $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -or
                    $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6
                } |
                Select-Object -ExpandProperty IPAddressToString -Unique)
        } catch {
            $result.FailureReason = "DNS resolution failed."
            return $result
        }

        if ($result.ResolvedAddresses.Count -eq 0) {
            $result.FailureReason = "DNS resolution returned no IP addresses."
            return $result
        }
    }

    foreach ($address in $result.ResolvedAddresses) {
        if (Test-Tcp445Open -ComputerName $address -TimeoutMs $TcpTimeoutMs) {
            $result.ReachableAddress = $address
            $result.LikelyUp = $true
            return $result
        }
    }

    $result.FailureReason = "No reachable TCP 445 endpoint was found."
    return $result
}

function Write-HowToCopyCode {
    Write-Host ""
    Write-Host -for Cyan     " %USERPROFILE%\enLogic\IT Support - Documents\scripts_and_SW_we_build\mazars\NETLOGON-IT-scripts-prepare-laptop\"
    Write-Host -for DarkCyan "       (YOUR PC)"
    Write-Host -for DarkCyan "          |"
    Write-Host -for DarkCyan "         _|_"
    Write-Host -for DarkCyan "         \ /"
    Write-Host -for DarkCyan "          V"
    Write-Host -for DarkCyan "  (Forvis Mazars LAPTOP)"
    Write-Host -for Cyan     "       $DEST_DIR"
}

function Install-NuGetNonInteractively {
    try {
        [Net.ServicePointManager]::SecurityProtocol =
            [Net.ServicePointManager]::SecurityProtocol -bor
            [Net.SecurityProtocolType]::Tls12

        Get-PackageProvider `
            -Name NuGet `
            -ForceBootstrap `
            -ErrorAction Stop |
            Out-Null

        Write-Host 'NuGet provider is available.' -ForegroundColor Green
    }
    catch {
        Write-Host 'Failed to install/load the NuGet provider.' -ForegroundColor Red
        Write-Host $_.Exception.Message -ForegroundColor Red
        throw
    }
}


function Set-PSGalleryTrusted {
    $repo = 'PSGallery'

    try {
        [Net.ServicePointManager]::SecurityProtocol =
            [Net.ServicePointManager]::SecurityProtocol -bor
            [Net.SecurityProtocolType]::Tls12

        try {
            $repository = Get-PSRepository `
                -Name $repo `
                -ErrorAction Stop
        }
        catch {
            Register-PSRepository `
                -Default `
                -ErrorAction Stop

            $repository = Get-PSRepository `
                -Name $repo `
                -ErrorAction Stop
        }

        if ($repository.InstallationPolicy -ne 'Trusted') {
            Set-PSRepository `
                -Name $repo `
                -InstallationPolicy Trusted `
                -ErrorAction Stop

            Write-Host 'PSGallery has been set to Trusted.' -ForegroundColor Green
        }
        else {
            Write-Host 'PSGallery is already Trusted.' -ForegroundColor Green
        }
    }
    catch {
        Write-Host 'Failed to configure PSGallery.' -ForegroundColor Red
        Write-Host $_.Exception.Message -ForegroundColor Red
        throw
    }
}


function Install-PowerShellModuleNonInteractively {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$ModuleName
    )

    try {
        [Net.ServicePointManager]::SecurityProtocol =
            [Net.ServicePointManager]::SecurityProtocol -bor
            [Net.SecurityProtocolType]::Tls12

        Install-Module `
            -Name $ModuleName `
            -Repository PSGallery `
            -Force `
            -Confirm:$false `
            -ErrorAction Stop

        Write-Host "PowerShell module '$ModuleName' installed successfully." -ForegroundColor Green
    }
    catch {
        Write-Host "Failed to install PowerShell module '$ModuleName'." -ForegroundColor Red
        Write-Host $_.Exception.Message -ForegroundColor Red
        throw
    }
}

New-ProtectedDirectory -Path $DEST_DIR

Install-NuGetNonInteractively
Set-PSGalleryTrusted
Install-PowerShellModuleNonInteractively -ModuleName PSWindowsUpdate

$copiedFilesFromDomain = $false
$r = Test-ShareLikelyUp -SharePath $SOURCE_DIR -DnsCidrs $MAZARS_LAN
if ($r.LikelyUp) {
    if (Test-Path $SOURCE_DIR) {
        Write-Host "Copying files from NETLOGON share of the domain:"
        Write-Host "    $SOURCE_DIR"
        foreach ($file in Get-ChildItem -LiteralPath $SOURCE_DIR -File -ErrorAction Stop) {
            $installed = Join-Path $DEST_DIR $file.Name
            if (Test-Path -LiteralPath $installed) { Assert-ProtectedFilePath $installed }
            Copy-Item -LiteralPath $file.FullName -Destination $installed -ErrorAction Stop
            Assert-ProtectedFilePath $installed
        }
        $copiedFilesFromDomain = $true
    }
}

if (-not $copiedFilesFromDomain) {
    if (Test-Path $MAIN_PREPLAPTOP_SCRIPT) {
        Assert-ProtectedFilePath $MAIN_PREPLAPTOP_SCRIPT
        Write-Host ""
        $lastWriteTime = (Get-Item $MAIN_PREPLAPTOP_SCRIPT).LastWriteTime
        $lastWriteTimeStr = Get-Date $lastWriteTime -format 'yyyy-MMM-dd'
        if ($lastWriteTime -ge (Get-Date).AddDays(-15)) {
            Write-Host -for DarkGray  "Can't update existing code because we can't access " -NoNewLine
            Write-Host -for DarkGray  "\\mazars-gr.local\NETLOGON\IT-scripts\prepare-laptop"
            Write-Host -for White     "But don't bother" -NoNewLine
            Write-Host -for DarkGray  " -- your code is fresh ($lastWriteTimeStr)."
        } else {
            Write-Host -for White     "Can't update existing code because we can't access " -NoNewLine
            Write-Host -for Cyan      "\\mazars-gr.local\NETLOGON\IT-scripts\prepare-laptop"
            Write-Host ""
            Write-Host -for White     "Your code was last udpated at $lastWriteTimeStr " -NoNewLine
            Write-Host -for Yellow    "If you want to update, " -NoNewLine
            Write-Host -for White     "manually copy these files:"
            Write-HowToCopyCode 
        }
    } else {
        Write-Host ""
        Write-Host -for Red  " _________________________________________________________________"
        Write-Host -for Red  "                        ERROR                                     "
        Write-Host -for Red  ""
        Write-Host -for Red  " Can't access \\mazars-gr.local\NETLOGON\IT-scripts\prepare-laptop"
        Write-Host -for Red  " _________________________________________________________________"
        Write-Host ""
        Write-Host -for Yellow  "Please manually copy these files:"
        explorer.exe "$DEST_DIR"
        Write-HowToCopyCode
    }
}
Write-Host ""
