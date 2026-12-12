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
foreach ($name in 'Test-WuProtectedScriptPath', 'Show-WuUnsafeScriptPath') {
    $definition = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $false)
    . ([scriptblock]::Create($definition.Extent.Text.Replace('WuProtectedPathNative', 'WuPathTestDevice')))
}
function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

# Supply controlled volume metadata and ACLs without changing real permissions.
$fixture = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())))
try {
    function Get-CimInstance { param($ClassName, $Filter) [pscustomobject]@{ DriveType = 3; FileSystem = 'NTFS'; DeviceID = '\\?\Volume{00000000-0000-0000-0000-000000000001}\' } }
    $unsafePath = ''
    function Get-Acl {
        param($LiteralPath)
        $acl = [Security.AccessControl.FileSecurity]::new()
        $sddl = if ($unsafePath -and $LiteralPath.EndsWith("::$unsafePath")) { 'O:BAD:P(A;;FW;;;BU)' } else { 'O:BAD:P(A;;FA;;;BA)(A;;FRFX;;;BU)' }
        $acl.SetSecurityDescriptorSddlForm($sddl)
        $acl
    }

    foreach ($name in 'update.ps1', 'notes.txt', 'LICENSE') {
        $path = Join-Path $fixture.FullName $name
        [IO.File]::WriteAllText($path, '')
        $reason = $null
        $protected = Test-WuProtectedScriptPath $path -FailureReason ([ref]$reason)
        Assert-True $protected "Expected to accept $name with protected ACLs. $reason"
    }
    foreach ($unsafePath in $path, $fixture.FullName) {
        $reason = $null
        Assert-True (-not (Test-WuProtectedScriptPath $path -FailureReason ([ref]$reason))) "Accepted writable path $unsafePath."
        Assert-True ($reason.Contains($unsafePath)) "Expected the warning to identify $unsafePath."
    }
    $unsafePath = ''
    Assert-True (-not (Test-WuProtectedScriptPath $fixture.FullName)) 'A directory must not pass as a file.'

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

function Test-Menu([string[]]$Answers, [bool]$CanPrompt = $true) {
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
    Show-WuUnsafeScriptPath -Path "C:\Nick's files\WindowsUpdatesHelper.ps1" -Reason 'Untrusted owner' -CanPrompt:$CanPrompt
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
Write-Output 'All WindowsUpdatesHelper path tests passed.'
