<# Tests the startup path check and its display-only remediation menu. #>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$helper = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\WindowsUpdatesHelper.ps1')).Path
$ast = [Management.Automation.Language.Parser]::ParseFile($helper, [ref]$null, [ref]$null)
# Stub the kernel device lookup while exercising the real path and ACL checks.
class WuPathTestDevice {
    static [string] GetTarget([string]$Name) { return '\Device\HarddiskVolume1' }
}
foreach ($name in 'Get-AdminReadDescriptor', 'Test-AdminReadAcl', 'Format-FileAccessMask', 'Test-ProtectedFilePath', 'Show-UnprotectedPathHelp', 'Show-UnprotectedParentHelp') {
    $definition = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $false)
    . ([scriptblock]::Create($definition.Extent.Text.Replace('ProtectedFilePathNative', 'WuPathTestDevice')))
}
function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

# Standalone downloads must embed the same checks, including folder creation.
$expected = @{}
foreach ($file in 'helpers-files.ps1', 'helpers-processes.ps1', 'Update-GetHealthCode.ps1', 'WindowsUpdatesHelper.ps1') {
    $tree = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot "..\$file"), [ref]$null, [ref]$null)
    if ($file -eq 'Update-GetHealthCode.ps1') {
        foreach ($name in 'Assert-ProtectedFilePath', 'Save-GchAclBackup') {
            $definition = $tree.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $false)
            . ([scriptblock]::Create($definition.Extent.Text))
        }
    }
    foreach ($name in 'Test-ProtectedFilePath', 'New-ProtectedDirectory') {
        if ($file -eq 'WindowsUpdatesHelper.ps1' -and $name -eq 'New-ProtectedDirectory') { continue }
        $definition = $tree.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $false)
        Assert-True ($null -ne $definition) "$file must embed $name."
        $body = $definition.Extent.Text.Replace("`r", '')
        if ($file -eq 'helpers-files.ps1') { $expected[$name] = $body }
        Assert-True ($body -ceq $expected[$name]) "$file has a different copy of $name."
    }
}
. ([scriptblock]::Create($expected['New-ProtectedDirectory']))

# Supply controlled volume metadata and ACLs without changing real permissions.
$fixture = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())))
try {
    $script:volumeReads = $script:aclReads = 0
    function Get-CimInstance { param($ClassName, $Filter) $script:volumeReads++; [pscustomobject]@{ DriveType = 3; FileSystem = 'NTFS'; DeviceID = '\\?\Volume{00000000-0000-0000-0000-000000000001}\' } }
    $unsafePath = ''
    $policies = @{}
    $competingPath = $null
    function Get-Acl {
        param($LiteralPath)
        $script:aclReads++
        if ($competingPath -and $LiteralPath -eq $fixture.FullName) {
            [void][IO.Directory]::CreateDirectory($competingPath)
        }
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $sddl = if ($unsafePath -and $LiteralPath.EndsWith("::$unsafePath")) { 'O:BAD:P(A;;FW;;;BU)' } else { 'O:BAD:P(A;;FA;;;BA)(A;;FRFX;;;BU)' }
        $key = $LiteralPath.Substring($LiteralPath.IndexOf('::') + 2)
        if ($policies.ContainsKey($key)) { $sddl = $policies[$key] }
        $acl.SetSecurityDescriptorSddlForm($sddl)
        $acl
    }

    foreach ($name in 'update.ps1', 'notes.txt', 'LICENSE') {
        $path = Join-Path $fixture.FullName $name
        [IO.File]::WriteAllText($path, '')
        $reason = $null
        $protected = Test-ProtectedFilePath $path -FailureReason ([ref]$reason)
        Assert-True $protected "Expected to accept $name with protected ACLs. $reason"
    }
    # Windows may reorder allows or mark inherited rules. The first ACE
    # must still deny non-admin Interactive users before granting Read.
    $folder = 'O:BAD:P(XD;OICI;FRFX;;;IU;(!(Member_of {SID(BA)})))(A;OIIO;FR;;;IU)(A;CI;FRFX;;;IU)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)'
    $fileAcl = 'O:BAD:AI(XD;ID;FRFX;;;IU;(!(Member_of {SID(BA)})))(A;ID;FR;;;IU)(A;ID;FA;;;BA)(A;ID;FA;;;SY)'
    $policies[$fixture.FullName] = $folder
    $policies[$path] = $fileAcl
    Assert-True (Test-ProtectedFilePath $path -FailureReason ([ref]$reason)) "Rejected conditional permissions. $reason"
    foreach ($bad in @(
        $fileAcl.Substring(0,8) + $fileAcl.Substring($fileAcl.IndexOf('(A;'))
        $fileAcl.Replace('SID(BA)', 'SID(BU)')
        $fileAcl.Replace('FR;;;IU','FW;;;IU')
        $fileAcl.Replace('O:BA','O:BU')
        $fileAcl + '(A;;FR;;;BU)'
    )) {
        $policies[$path] = $bad
        Assert-True (-not (Test-ProtectedFilePath $path)) "Accepted corrupt file ACL $bad"
    }
    $policies[$path] = $fileAcl
    $policies[$fixture.FullName] = $folder.Replace('XD;OICI','XD;CI')
    Assert-True (-not (Test-ProtectedFilePath $path)) 'Accepted a parent missing file Deny inheritance.'
    $policies.Clear()
    $policies[$path] = 'O:BAD:P(A;;GA;;;BU)'
    Assert-True (-not (Test-ProtectedFilePath $path -FailureReason ([ref]$reason))) 'Accepted GENERIC_ALL for Users.'
    Assert-True ($reason -like '*Unsafe permissions*GENERIC_ALL*') "Lost the reason for the unsafe grant. $reason"
    $policies.Clear()

    # Reproduce the MHOST3 volume root, including its inherit-only grants.
    $vm = 'S-1-5-83-0'
    $cap = 'S-1-15-3-1024-2268835264-3721307629-241982045-173645152-1490879176-104643441-2915960892-1612460704'
    $root = $fixture.Root.FullName
    $owner = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    $policies[$root] = "O:$($owner)G:$($owner)D:PAI(A;OICIIO;GA;;;CO)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;CIIO;DC;;;BU)(A;CI;LC;;;BU)(A;OICI;0x1200a9;;;BU)(A;;0x12008f;;;$vm)(A;CIIO;DCLCGR;;;$vm)(A;CIIO;DCLCGR;;;$cap)(A;;0x12008f;;;$cap)"
    $firstChild = Join-Path $root $fixture.FullName.Split('\')[1]
    $verified = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    Assert-True (Test-ProtectedFilePath $root -Directory -ForChildDirectory) 'Rejected the external root during repair.'
    Assert-True (Test-ProtectedFilePath $firstChild -Directory -VerifiedPaths $verified -FailureReason ([ref]$reason)) "Rejected MHOST3 root. $reason"
    Assert-True (Test-ProtectedFilePath $path -VerifiedPaths $verified) 'Rejected a nested protected file.'
    Assert-True (-not (Test-ProtectedFilePath $root -Directory -VerifiedPaths $verified)) 'Ancestor cache authorized the root itself.'
    $blocked = $null
    $directFile = Join-Path $root 'direct.ps1'
    Assert-True (-not (Test-ProtectedFilePath $directFile -VerifiedPaths $verified -AclFailurePath ([ref]$blocked))) 'Accepted a direct file.'
    Assert-True ($blocked -eq $root) 'A root file must fail at the root before opening the file.'

    $base = 'O:BAD:P(A;;FA;;;BA)(A;;0x1200af;;;AU)'
    $policies[$root] = $base
    Assert-True (Test-ProtectedFilePath $path) 'Creation of siblings must not depend on specific SIDs.'
    foreach ($bits in '0x2','0x4') {
        $policies[$firstChild] = "O:BAD:P(A;;$bits;;;BU)"
        Assert-True (-not (Test-ProtectedFilePath $path)) "Accepted write access $bits in the protected directory."
    }
    $policies.Clear()
    foreach ($mask in '0x40','0x10000','0x40000','0x80000','0x100','0x10','GW','GA','0x1301bf','FA') {
        $policies[$root] = $base + "(A;;$mask;;;BU)"
        Assert-True (-not (Test-ProtectedFilePath $path -FailureReason ([ref]$reason))) "Accepted unsafe additional grant $mask."
        Assert-True ($reason -like '*Unsafe permissions*') "Unexpected failure for $mask. $reason"
    }
    $policies[$root] = $base.Replace('O:BA','O:BU')
    Assert-True (-not (Test-ProtectedFilePath $path -FailureReason ([ref]$reason)) -and $reason -like '*Untrusted owner*') 'Trusted a user-owned root.'
    $policies.Clear()

    # One volume lookup and one ACL read per distinct component in a batch.
    $verified = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $script:volumeReads = $script:aclReads = 0
    foreach ($file in 'update.ps1','notes.txt','LICENSE','notes.txt','update.ps1') {
        $candidate = Join-Path $fixture.FullName $file
        Assert-True (Test-ProtectedFilePath $candidate -VerifiedPaths $verified) "Rejected $candidate"
    }
    $expectedReads = $fixture.FullName.Split('\').Count + 3
    Assert-True ($script:aclReads -eq $expectedReads -and $script:volumeReads -eq 1) "Repeated work: $script:aclReads ACLs / $script:volumeReads volume reads."
    Assert-True (-not (Test-ProtectedFilePath $candidate -Directory -VerifiedPaths $verified)) 'File cache hit bypassed a directory check.'
    $unsafePath = $candidate
    $verified.Clear()
    Assert-True (-not (Test-ProtectedFilePath $candidate -VerifiedPaths $verified)) 'A new pass reused stale privileges.'
    Assert-True (-not (Test-ProtectedFilePath $candidate -VerifiedPaths $verified)) 'A failure was cached as a success.'
    $unsafePath = ''
    Assert-True (Test-ProtectedFilePath $candidate -VerifiedPaths $verified) 'Failed check poisoned the cache.'
    $verified.Clear()
    $unsafePath = $candidate
    Assert-True (Test-ProtectedFilePath $candidate -VerifiedPaths $verified -AdditionalTrustedSids 'S-1-5-32-545') 'Explicit trust was ignored.'
    Assert-True (-not (Test-ProtectedFilePath $candidate -VerifiedPaths $verified)) 'Explicit trust leaked to a normal check.'
    $unsafePath = ''

    foreach ($unsafePath in $path, $fixture.FullName) {
        $reason = $null
        $blocked = $null
        Assert-True (-not (Test-ProtectedFilePath $path -FailureReason ([ref]$reason) -AclFailurePath ([ref]$blocked))) "Accepted writable path $unsafePath."
        Assert-True ($blocked -eq $unsafePath) 'Remediation must identify the object that failed.'
        Assert-True ($reason.Contains($unsafePath)) "Expected the warning to identify $unsafePath."
    }
    $unsafePath = $fixture.FullName
    $child = Join-Path $fixture.FullName 'missing\bin'
    try { New-ProtectedDirectory -Path $child; throw 'Created a folder under an unsafe parent.' }
    catch { if ($_.Exception.Message -notmatch 'Unsafe permissions') { throw } }
    Assert-True (-not (Test-Path -LiteralPath (Split-Path $child))) 'An unsafe parent must stop creation.'
    $unsafePath = ''
    Assert-True (-not (Test-ProtectedFilePath $fixture.FullName)) 'A directory must not pass as a file.'
    Assert-True (Test-ProtectedFilePath $fixture.Root.FullName -Directory) 'A protected drive root must pass.'
    Assert-True (-not (Test-ProtectedFilePath $path -Directory)) 'A file must not pass as a directory.'
    New-ProtectedDirectory -Path $fixture.FullName

    # Exercise the actual creation APIs without needing administrator ownership.
    # Use this test account in place of Administrators only inside the fixture.
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $testCreator = $expected['New-ProtectedDirectory'].Replace('O:BA', "O:$sid").Replace(';;;BA)', ";;;$sid)")
    . ([scriptblock]::Create($testCreator))
    try {
        $competingPath = Join-Path $fixture.FullName 'competing'
        try {
            New-ProtectedDirectory -Path $competingPath
            throw 'Accepted a competing creator.'
        } catch {
            if ($_.Exception.Message -notmatch 'Win32 183') { throw }
        } finally {
            if ([IO.Directory]::Exists($competingPath)) { [IO.Directory]::Delete($competingPath) }
            $competingPath = $null
        }

        $child = Join-Path $fixture.FullName 'Program Files\GetComputerHealth-AclBackups'
        $change = [pscustomobject]@{ Path = $path; Before = $fileAcl }
        $backup = Save-GchAclBackup -Changes @($change) -Store $child
        try {
            Assert-True ([IO.Path]::GetDirectoryName($backup) -eq $child) 'The backup escaped its directory.'
            $line = [IO.File]::ReadAllLines($backup)
            Assert-True ($line.Count -eq 1 -and $line[0] -ceq ($path + [char]9 + $fileAcl)) 'Lost the original owner or DACL.'
            $saved = Microsoft.PowerShell.Security\Get-Acl -LiteralPath $backup
            Assert-True ($saved.Access.Count -eq 2) 'The backup did not inherit the protected directory ACL.'
        } finally {
            if ([IO.Path]::GetDirectoryName($backup) -eq $child) { [IO.File]::Delete($backup) }
        }
        foreach ($dir in (Split-Path $child), $child) {
            $acl = Microsoft.PowerShell.Security\Get-Acl -LiteralPath $dir
            Assert-True $acl.AreAccessRulesProtected "Inherited permissions on $dir."
            $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
            Assert-True ($rules.Count -eq 2) "Unexpected ACL on $dir."
            foreach ($id in $sid, 'S-1-5-18') {
                $rule = $rules | Where-Object { $_.IdentityReference.Value -eq $id }
                Assert-True ($rule.AccessControlType -eq 'Allow' -and $rule.FileSystemRights -eq 'FullControl' -and
                    $rule.InheritanceFlags -eq 'ContainerInherit, ObjectInherit') "Missing inheritable full control for $id."
            }
        }
    } finally {
        if ([IO.Directory]::Exists($child)) { [IO.Directory]::Delete($child) }
        if ([IO.Directory]::Exists((Split-Path $child))) { [IO.Directory]::Delete((Split-Path $child)) }
    }

    # A noncanonical filename reliably fails the real startup check before any mode runs.
    $unsafeHelper = Join-Path $fixture.FullName 'unsafe%.ps1'
    [IO.File]::Copy($helper, $unsafeHelper)
    $output = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $unsafeHelper | Out-String
    Assert-True ($LASTEXITCODE -eq 1 -and $output.Contains($unsafeHelper)) 'An unsafe invocation must report its path and exit with failure.'
    Assert-True ($output -notmatch 'choose one mode|New-Item|Set-Acl') 'A rejected unattended invocation must exit before dispatch or remediation.'
} finally {
    foreach ($name in 'update.ps1', 'notes.txt', 'LICENSE', 'unsafe%.ps1') {
        [IO.File]::Delete((Join-Path $fixture.FullName $name))
    }
    $fixture.Delete()
}

function Test-Menu([string[]]$Answers, [bool]$CanPrompt = $true, [string]$Path = "C:\Nick's files\WindowsUpdatesHelper.ps1", [string]$Blocked = "C:\Nick's files") {
    $messages = [Collections.Generic.List[object]]::new()
    $inputQueue = [Collections.Generic.Queue[string]]::new()
    foreach ($answer in $Answers) { $inputQueue.Enqueue($answer) }
    function Write-Host { param($Object, $ForegroundColor, $BackgroundColor)
        $messages.Add([pscustomobject]@{ Text = [string]$Object; Foreground = $ForegroundColor; Background = $BackgroundColor })
    }
    function Read-Host {
        $messages.Add([pscustomobject]@{ Text = 'Choice prompt'; Foreground = $null; Background = $null })
        if ($inputQueue.Count -eq 0) { throw 'Unexpected prompt.' }
        Assert-True (-not ($messages | Where-Object Foreground -eq Cyan)) 'Commands must appear only after a choice.'
        $inputQueue.Dequeue()
    }
    Show-UnprotectedPathHelp -Path $Path -Reason 'Untrusted owner' -AclFailurePath $Blocked -CanPrompt:$CanPrompt
    Assert-True ($inputQueue.Count -eq 0) 'The menu failed to read the expected input.'
    Assert-True (@($messages | Where-Object Text -eq 'Choice prompt').Count -eq @($Answers | Where-Object { $null -ne $_ }).Count) 'Unexpected number of prompts.'
    Assert-True ($messages[0].Foreground -eq 'White' -and $messages[0].Background -eq 'DarkRed' -and $messages[0].Text.Contains('Untrusted owner')) 'Expected a white-on-dark-red explanation.'
    if ($CanPrompt) {
        $menu = @($messages | Where-Object Text -Match '^[12]\. ')
        Assert-True ($menu.Count -eq 2 -and -not $menu[0].Foreground -and -not $menu[1].Background) 'Show both choices in normal colors.'
    }
    ($messages | Where-Object Foreground -eq Cyan | ForEach-Object Text) -join "`n"
}
foreach ($choice in '1','2') {
    $commands = Test-Menu -Answers @('invalid', $choice)
    Assert-True ($commands.Contains("Nick''s files")) 'Commands must quote the real script path.'
    Assert-True ($commands.Contains('New-Item') -eq ($choice -eq '1')) 'Only the move option should create a folder.'
    Assert-True ($commands.Contains('Copy-Item') -eq ($choice -eq '1')) 'Only the move option should copy the file.'
    Assert-True ($commands.Contains('Set-Acl -LiteralPath $file') -and $commands.Contains('Set-Acl -LiteralPath $folder')) 'Protect the file and its folder.'
    $null = [scriptblock]::Create($commands) # Parse the displayed commands without executing them.
}
Assert-True ([string]::IsNullOrEmpty((Test-Menu -Answers @('')))) 'Enter should exit without displaying commands.'
Assert-True ([string]::IsNullOrEmpty((Test-Menu -CanPrompt $false))) 'Unattended runs should only report the warning.'

# Simulate the recommended C:\IT\bin installation with an already protected bin folder.
# Capture the proposed ACL in memory. Never write to the real folder.
function Test-ParentRepair {
    $scriptFile = 'C:\IT\bin\WindowsUpdatesHelper.ps1'
    $before = [Security.AccessControl.DirectorySecurity]::new()
    $before.SetSecurityDescriptorSddlForm('O:BUD:(A;OICIID;FA;;;BA)(A;OICIID;FA;;;SY)(A;OICIID;0x1200a9;;;BU)(A;ID;0x1301bf;;;AU)(A;OICIIOID;SDGXGWGR;;;AU)')
    function Get-Item { param($LiteralPath, [switch]$Force)
        [pscustomobject]@{ Parent = [pscustomobject]@{ Parent = $null }; Name = 'IT'; Attributes = [IO.FileAttributes]::Directory }
    }
    function Get-Acl { param($LiteralPath) $before }
    function Set-Acl { param($LiteralPath, $AclObject)
        Assert-True ($LiteralPath -eq 'C:\IT') 'Only the failing parent should be changed.'
        $AclObject
    }
    $commands = Test-Menu -Answers '2' -Path $scriptFile -Blocked 'C:\IT'
    $after = & ([scriptblock]::Create($commands))
    Assert-True ($after.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-544') 'Administrators must own the repaired parent.'
    $rules = @($after.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq 'S-1-5-11' })
    Assert-True ($rules.Count -eq 1 -and $rules[0].PropagationFlags -eq 'InheritOnly') 'Remove effective Modify and preserve the child inheritance rule.'
    $review = Test-Menu -Answers '2' -Path $scriptFile -Blocked 'C:\IT'
    Assert-True ($review -match 'Get-Acl' -and $review -notmatch 'Set-Acl') 'Custom parent permissions require review.'
    Assert-True ([string]::IsNullOrEmpty((Test-Menu -Answers '2' -Path $scriptFile -Blocked 'C:\'))) 'Never suggest replacing drive root permissions.'
}
Test-ParentRepair
Write-Output 'All WindowsUpdatesHelper path tests passed.'
