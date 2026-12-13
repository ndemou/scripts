<#
.SYNOPSIS
Minimize copy-pasting and typing while using an LLM like Toula-the-fixer to troubleshoot issues.

.DESCRIPTION
HOW TO USE ME
-------------
Install a trusted copy under an administrator-protected directory.
Open a terminal and dot-source the script from there.

    . C:\IT\bin\Start-Copy4Toula.ps1

Then repeat these steps:
  1. Copy code from the LLM
  2. Run `q` in the terminal (it will execute the code _and_ copy back the results)
  3. Go back to the LLM and paste the output.

If you run commands directly, or accidentally press ctrl-C you can
run `q -CopyOnly` to copy all output since the last time you run either `q`.

DETAILS
-------
The script maintains two transcript files:
 - `$env:TEMP\TTFtrans-$PID.full.txt` has the cumulative raw history of the full session.
 - `$env:TEMP\TTFtrans-$PID.txt` has just the most recent chunk of output.

`q` will copy up to 5000 lines by default. You can change the limit: 
    $global:SctMaxLinesToCopy = 8000

The output of some rare legacy tools may not appear in the transcript.
It's extremely rare though and you can always copy-paste manually.

.EXAMPLE
. .\Start-Copy4Toula.ps1
q
...
q
...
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

$pathFailure = $aclFailurePath = $null
if (-not (Test-ProtectedFilePath -Path $PSCommandPath -FailureReason ([ref]$pathFailure) -AclFailurePath ([ref]$aclFailurePath))) {
    Show-UnprotectedPathHelp -Path $PSCommandPath -Reason $pathFailure -AclFailurePath $aclFailurePath -CanPrompt:(Test-CanPromptForPath)
    throw "Refusing to load Start-Copy4Toula. $pathFailure"
}

if (-not $global:SctMaxLinesToCopy) {
    $global:SctMaxLinesToCopy = 5000
}

function Write-SctConsoleDirect {
    [CmdletBinding()]
    param(
        [string]$Message,
        [System.ConsoleColor]$Color = [System.ConsoleColor]::Gray
    )

    $prevColor = [Console]::ForegroundColor
    try {
        [Console]::ForegroundColor = $Color
        [Console]::WriteLine($Message)
    } finally {
        [Console]::ForegroundColor = $prevColor
    }
}

function Get-SctTranscriptPath {
    "$env:TEMP\TTFtrans-$PID.txt"
}

function Get-SctFullTranscriptPath {
    "$env:TEMP\TTFtrans-$PID.full.txt"
}

function Strip-SctTranscriptBlocks {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()]
        [AllowEmptyString()]
        [string[]]$Lines = @()
    )

    $totalLines = $Lines.Count
    if ($totalLines -eq 0) { return @() }

    $startIndex = 0
    $asteriskCount = 0
    for ($i = 0; $i -lt $totalLines; $i++) {
        if ($Lines[$i] -match '\*{20,}') {
            $asteriskCount++
            if ($asteriskCount -eq 2) {
                $startIndex = $i + 1
                break
            }
        }
        if ($i -gt 30) { break }
    }

    $endIndex = $totalLines
    for ($i = $totalLines - 1; $i -ge $startIndex; $i--) {
        if ($Lines[$i] -match 'Windows PowerShell transcript end') {
            if ($i -gt 0 -and $Lines[$i - 1] -match '\*{20,}') {
                $endIndex = $i - 1
            } else {
                $endIndex = $i
            }
            break
        }
    }

    if ($endIndex -le $startIndex) { return @() }
    return $Lines[$startIndex..($endIndex - 1)]
}

function Get-SctCleanedUpText {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()]
        [AllowEmptyString()]
        [string[]]$Lines = @()
    )

    if ($Lines.Count -eq 0) { return @() }

    $processedLines = New-Object System.Collections.Generic.List[string]
    $promptRegex = '^\s*(?:(?:\[.*?\]\s*)?(?:PS\s*)?(?:[a-zA-Z]:[\\/][^>]*|\\\\[^>]+)>|PS>)'

    $i = 0
    while ($i -lt $Lines.Count) {
        $line = $Lines[$i].TrimEnd()

        if ($line -match "$promptRegex\s*(.*)$") {
            $cmd = $matches[1]

            if ($cmd.Trim() -eq '') {
                $i++
                continue
            }

            $line = "PS prompt>$cmd"

            if (($i + 2) -lt $Lines.Count) {
                $errLine = $Lines[$i + 1].TrimEnd()
                $emptyLine = $Lines[$i + 2].TrimEnd()

                $isPhantomError = ($errLine -match "^Missing closing '.*' in statement block") -or
                                  ($errLine -match "^The string is missing the terminator") -or
                                  ($errLine -match "^Missing expression after") -or
                                  ($errLine -match "^Incomplete string token")

                if ($isPhantomError -and $emptyLine -eq '') {
                    $i += 3
                    continue
                }
            }
        }

        if ($line -match '^(\s*)[\*\-\=#]{4,}$') {
            $line = "$($matches[1])---"
        }

        $processedLines.Add($line)
        $i++
    }

    $dedupedPrompts = New-Object System.Collections.Generic.List[string]
    $lastPromptLine = $null

    foreach ($line in $processedLines) {
        if ($line -match '^PS prompt>') {
            if ($line -eq $lastPromptLine) { continue }
            $lastPromptLine = $line
        } else {
            $lastPromptLine = $null
        }
        $dedupedPrompts.Add($line)
    }

    $finalLines = New-Object System.Collections.Generic.List[string]
    $emptyCount = 0

    foreach ($line in $dedupedPrompts) {
        if ($line -eq '') {
            $emptyCount++
            if ($emptyCount -le 1 -and $finalLines.Count -gt 0) {
                $finalLines.Add($line)
            }
        } else {
            $emptyCount = 0
            $finalLines.Add($line)
        }
    }

    while ($finalLines.Count -gt 0 -and $finalLines[$finalLines.Count - 1] -eq '') {
        $finalLines.RemoveAt($finalLines.Count - 1)
    }

    # Remove helper invocation commands themselves
    while ($finalLines.Count -gt 0) {
        $lastLine = $finalLines[$finalLines.Count - 1]
        if ($lastLine -match '^PS prompt>(?:q -CopyOnly|q -c|q|Invoke-CommandFromClipboard)\s*$') {
            $finalLines.RemoveAt($finalLines.Count - 1)
            while ($finalLines.Count -gt 0 -and $finalLines[$finalLines.Count - 1] -eq '') {
                $finalLines.RemoveAt($finalLines.Count - 1)
            }
            continue
        }
        break
    }

    return $finalLines.ToArray()
}

function Start-SctTranscriptIfNeeded {
    [CmdletBinding()]
    param()

    $transcriptPath = Get-SctTranscriptPath

    if (-not $global:SctTranscriptActive) {
        Start-Transcript -Path $transcriptPath -Append -Force | Out-Null
        $global:SctTranscriptActive = $true
    }
}

function Restart-SctTranscriptChunk {
    [CmdletBinding()]
    param()

    $transcriptPath = Get-SctTranscriptPath

    Stop-Transcript -ErrorAction SilentlyContinue | Out-Null

    $retryCount = 0
    while ((Test-Path $transcriptPath) -and $retryCount -lt 2) {
        try {
            Remove-Item $transcriptPath -Force -ErrorAction Stop
        } catch {
            Start-Sleep -Milliseconds 100
            $retryCount++
        }
    }

    if (Test-Path $transcriptPath) {
        Remove-Item $transcriptPath -Force -ErrorAction SilentlyContinue
    }

    Start-Transcript -Path $transcriptPath -Append -Force | Out-Null
    $global:SctTranscriptActive = $true
}

function Save-SctTranscriptChunk {
    [CmdletBinding()]
    param(
        [switch]$CopyToClipboard,
        [switch]$Quiet
    )

    $transcriptPath = Get-SctTranscriptPath
    $fullPath = Get-SctFullTranscriptPath

    if (-not (Test-Path $transcriptPath)) {
        if (-not $Quiet) {
            Write-SctConsoleDirect -Message "Transcript file not found. Is the session being recorded?" -Color Yellow
        }
        return [pscustomobject]@{
            RawLineCount = 0
            CleanLineCount = 0
            CopiedLineCount = 0
            Copied = $false
            HadData = $false
        }
    }

    Stop-Transcript -ErrorAction SilentlyContinue | Out-Null
    $rawLines = [System.IO.File]::ReadAllLines($transcriptPath)

    $retryCount = 0
    while ((Test-Path $transcriptPath) -and $retryCount -lt 2) {
        try {
            Remove-Item $transcriptPath -Force -ErrorAction Stop
        } catch {
            Start-Sleep -Milliseconds 100
            $retryCount++
        }
    }

    if (Test-Path $transcriptPath) {
        Remove-Item $transcriptPath -Force -ErrorAction SilentlyContinue
    }

    Start-Transcript -Path $transcriptPath -Append -Force | Out-Null
    $global:SctTranscriptActive = $true

    if ($null -eq $rawLines -or $rawLines.Count -eq 0 -or ($rawLines.Count -eq 1 -and $rawLines[0].Trim() -eq '')) {
        if (-not $Quiet) {
            Write-SctConsoleDirect -Message "No new lines to process." -Color Gray
        }
        return [pscustomobject]@{
            RawLineCount = 0
            CleanLineCount = 0
            CopiedLineCount = 0
            Copied = $false
            HadData = $false
        }
    }

    $strippedLines = Strip-SctTranscriptBlocks -Lines $rawLines

    if ($strippedLines.Count -le 0) {
        if (-not $Quiet) {
            Write-SctConsoleDirect -Message "No new lines to process." -Color Gray
        }
        return [pscustomobject]@{
            RawLineCount = $rawLines.Count
            CleanLineCount = 0
            CopiedLineCount = 0
            Copied = $false
            HadData = $false
        }
    }

    $textToAppend = ($strippedLines -join [Environment]::NewLine) + [Environment]::NewLine
    [System.IO.File]::AppendAllText($fullPath, $textToAppend, [System.Text.Encoding]::Default)

    $cleanedLines = Get-SctCleanedUpText -Lines $strippedLines
    $linesToProcess = $cleanedLines.Count
    $copiedLines = $linesToProcess

    if ($linesToProcess -le 0) {
        if (-not $Quiet) {
            Write-SctConsoleDirect -Message "No new lines to copy." -Color Gray
        }
        return [pscustomobject]@{
            RawLineCount = $rawLines.Count
            CleanLineCount = 0
            CopiedLineCount = 0
            Copied = $false
            HadData = $false
        }
    }

    if ($linesToProcess -gt $global:SctMaxLinesToCopy) {
        if (-not $Quiet) {
            Write-SctConsoleDirect -Message ("*" * 80) -Color Red
            Write-SctConsoleDirect -Message "WARNING: There are $linesToProcess useful lines to copy; only the last $global:SctMaxLinesToCopy will be copied." -Color Red
            Write-SctConsoleDirect -Message "" -Color Red
            Write-SctConsoleDirect -Message "You may wish to copy manually from the .full.txt transcript." -Color Red
            Write-SctConsoleDirect -Message ("*" * 80) -Color Red
        }

        $startIndex = $linesToProcess - $global:SctMaxLinesToCopy
        $cleanedLines = $cleanedLines[$startIndex..($linesToProcess - 1)]
        $copiedLines = $global:SctMaxLinesToCopy
    }

    if ($CopyToClipboard) {
        $textToCopy = $cleanedLines -join [Environment]::NewLine

        if (Get-Command Set-Clipboard -ErrorAction SilentlyContinue) {
            $textToCopy | Set-Clipboard
        } else {
            $tempClip = "$env:TEMP\Toula-clip-$PID.txt"
            [System.IO.File]::WriteAllText($tempClip, $textToCopy, [System.Text.Encoding]::Default)
            cmd.exe /c "clip.exe < `"$tempClip`""
            Remove-Item $tempClip -Force -ErrorAction SilentlyContinue
        }
    }

    if (-not $Quiet) {
        if ($CopyToClipboard) {
            Write-SctConsoleDirect -Message "Appended history to .full.txt and copied $copiedLines cleaned line(s) to clipboard." -Color Green
        } else {
            Write-SctConsoleDirect -Message "Appended history to .full.txt and reset the current transcript chunk." -Color Green
        }
    }

    return [pscustomobject]@{
        RawLineCount = $rawLines.Count
        CleanLineCount = $linesToProcess
        CopiedLineCount = $copiedLines
        Copied = [bool]$CopyToClipboard
        HadData = $true
    }
}

function Show-ClipboardParseErrors {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Code,
        [Parameter(Mandatory)][object[]]$ParseErrors
    )

    $lines = $Code -split "`r`n|`n|`r"

    foreach ($errItem in $ParseErrors) {
        $extent = $errItem.Extent
        $lineNumber = $extent.StartLineNumber
        $columnNumber = $extent.StartColumnNumber
        $endColumnNumber = $extent.EndColumnNumber

        if (-not $lineNumber -or $lineNumber -lt 1) { $lineNumber = 1 }
        if (-not $columnNumber -or $columnNumber -lt 1) { $columnNumber = 1 }
        if (-not $endColumnNumber -or $endColumnNumber -lt $columnNumber) { $endColumnNumber = $columnNumber }

        $startLineToShow = [Math]::Max(1, $lineNumber - 2)
        $endLineToShow = [Math]::Min($lines.Count, [Math]::Max($lineNumber, $extent.EndLineNumber))

        Write-Host ("-" * 80) -ForegroundColor DarkGray
        Write-Host ("Line $($lineNumber), Col $($columnNumber): $($errItem.Message)") -ForegroundColor Red

        if ($extent.Text) {
            Write-Host ("Token/Text: " + $extent.Text) -ForegroundColor DarkYellow
        }

        for ($i = $startLineToShow; $i -le $endLineToShow; $i++) {
            $prefix = "{0,5} | " -f $i
            $lineText = $lines[$i - 1]
            Write-Host ($prefix + $lineText) -ForegroundColor Cyan

            if ($i -eq $lineNumber) {
                $caretPad = (' ' * $prefix.Length) + (' ' * ([Math]::Max(0, $columnNumber - 1)))
                $caretLen = [Math]::Max(1, $endColumnNumber - $columnNumber)
                $caret = '^' * $caretLen
                Write-Host ($caretPad + $caret) -ForegroundColor Yellow
            }
        }

        Write-Host
    }

    Write-Host ("-" * 80) -ForegroundColor DarkGray
    Write-Host "Execution skipped because the clipboard contains PowerShell syntax errors." -ForegroundColor Yellow
}

function Invoke-CommandFromClipboard {
<#
.SYNOPSIS
Reads PowerShell code from the clipboard, validates it, executes it, and copies its output.

.DESCRIPTION
Reads the clipboard as raw text. If the clipboard is empty, reports that no code is available.
Before execution, the clipboard text is parsed as PowerShell code. If syntax errors are found,
execution is skipped and detailed parser diagnostics are shown, including the error line,
the two lines before it, and a caret marking the reported position.

If parsing succeeds, the function previews up to the first 4 lines of the clipboard content,
showing "..." only when more lines exist, executes the code, and then automatically copies
the cleaned transcript of that execution to the clipboard.

The amount copied is limited by $global:SctMaxLinesToCopy.

.NOTES
Requires this script to have been dot-sourced so transcript support is active.
#>
    [CmdletBinding()]
    param()

    Write-Host ("_" * 80) -ForegroundColor Cyan

    $clip = Get-Clipboard -Raw
    if ([string]::IsNullOrWhiteSpace($clip)) {
        Write-Host "You haven't copied any code" -ForegroundColor Yellow
        return
    }

    $tokens = $null
    $parseErrors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseInput($clip, [ref]$tokens, [ref]$parseErrors)

    if ($parseErrors.Count -gt 0) {
        Write-Host "Clipboard does not contain valid PowerShell code." -ForegroundColor Yellow
        Write-Host
        Show-ClipboardParseErrors -Code $clip -ParseErrors $parseErrors
        Write-Host ("_" * 80) -ForegroundColor Cyan
        return
    }

    $clipLines = $clip -split "`r`n|`n|`r"
    $previewCount = [Math]::Min(4, $clipLines.Count)

    $clipLines | Select-Object -First $previewCount | ForEach-Object {
        Write-Host $_ -ForegroundColor Cyan
    }

    if ($clipLines.Count -gt 4) {
        Write-Host "..." -ForegroundColor Cyan
    }

    Write-Host ("_" * 80) -ForegroundColor Cyan

    Start-SctTranscriptIfNeeded | Out-Null
    Save-SctTranscriptChunk -Quiet | Out-Null

    try {
        Invoke-Expression $clip
    } finally {
        $saveResult = Save-SctTranscriptChunk -CopyToClipboard -Quiet
        if ($saveResult.HadData -and $saveResult.Copied) {
            Write-SctConsoleDirect -Message "Copied $($saveResult.CopiedLineCount) cleaned line(s) of command output to clipboard." -Color Green
            Write-SctConsoleDirect -Message "Full transcript: $(Get-SctFullTranscriptPath)" -Color DarkGray
        } elseif (-not $saveResult.HadData) {
            Write-SctConsoleDirect -Message "The command produced no transcripted output to copy." -Color Gray
        }
    }
}

function Clean-OldTranscripts {
    $oldFiles = Get-ChildItem -Path $env:TEMP -Filter "TTFtrans-*.txt*" -ErrorAction SilentlyContinue
    $cleanedCount = 0
    foreach ($file in $oldFiles) {
        if ($file.Name -match 'TTFtrans-(\d+)(?:\.full)?\.txt') {
            $filePid = $matches[1]
            if (-not (Get-Process -Id $filePid -ErrorAction SilentlyContinue)) {
                Remove-Item $file.FullName -Force -ErrorAction SilentlyContinue
                $cleanedCount++
            }
        }
    }
    if ($cleanedCount -gt 0) {
        Write-Host "(Cleaned up $cleanedCount orphaned transcript files from previous sessions.)" -ForegroundColor DarkGray
    }
}

function Invoke-C4TCommand {
    param(
        [switch]$CopyOnly
    )
    if ($CopyOnly) {
        $null = Save-SctTranscriptChunk -CopyToClipboard
        return
    }
    Invoke-CommandFromClipboard
}

$transcriptPath = Get-SctTranscriptPath
$fullPath = Get-SctFullTranscriptPath
$isDotSourced = $MyInvocation.InvocationName -eq '.' -or $MyInvocation.InvocationName -eq 'source'

if ($isDotSourced) {
    Clean-OldTranscripts
    Set-Alias -Name q -Value Invoke-C4TCommand -Scope Global
    Start-SctTranscriptIfNeeded

    Write-SctConsoleDirect -Color Green -Message @"
HOW TO USE ME
-------------
Repeat these steps:
1. Copy code from the LLM
2. Run `q` in the terminal (it will execute the code _and_ copy back the results)
3. Go back to the LLM and paste the output.

If you run commands directly, or accidentally press ctrl-C you can
run `q -CopyOnly` to copy all output since the last time you run `q`.
"@
    Write-SctConsoleDirect -Color DarkGray -Message @"

MORE DETAILS
------------
All* output since the begining will be recorded at: $fullPath
Output since last capture will be recorded at     : $transcriptPath
Will copy at most $($global:SctMaxLinesToCopy) lines of output. 
    (Set `$global:SctMaxLinesToCopy to change this limit.)

*: Some rare legacy tools may bypass the transcript.
"@
} else {
    $scriptPath = if ($MyInvocation.MyCommand.Path) { $MyInvocation.MyCommand.Path } else { ".\Start-Copy4Toula.ps1" }
    Write-Host "To use this tool, dot-source the script:" -ForegroundColor Yellow
    Write-Host ""
    Write-Host ". $scriptPath" -ForegroundColor White -BackgroundColor DarkBlue
}
