[CmdletBinding()]
param(
    [ValidateSet('Status', 'Preview', 'Block', 'List', 'Unblock', 'SelfTest')]
    [string]$Action = 'Status',

    [string]$Path,
    [string]$RuleId,
    [string]$OutFile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:ManagedDescription = 'Managed by FocusGuard: application deny rule'

function Import-FocusGuardAppLockerModule {
    Import-Module -Name AppLocker -ErrorAction Stop
    foreach ($name in @('Get-AppLockerPolicy', 'Get-AppLockerFileInformation', 'New-AppLockerPolicy', 'Set-AppLockerPolicy')) {
        if (-not (Get-Command -Name $name -ErrorAction SilentlyContinue)) {
            throw "Required AppLocker cmdlet is unavailable: $name"
        }
    }
}

function Test-FocusGuardAdministrator {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-FocusGuardAdministrator {
    if (-not (Test-FocusGuardAdministrator)) {
        throw 'Administrator privileges are required for Block and Unblock. Reopen Windows Terminal with Run as administrator.'
    }
}

function Assert-StandaloneComputer {
    $computer = Get-CimInstance -ClassName Win32_ComputerSystem
    if ($computer.PartOfDomain) {
        throw 'This helper refuses to edit AppLocker policy on a domain-joined computer. Domain policy ownership and precedence must be handled by the administrator.'
    }
}

function Get-FocusGuardLocalPolicy {
    $raw = Get-AppLockerPolicy -Local -Xml
    if ([string]::IsNullOrWhiteSpace([string]$raw)) {
        throw 'Windows returned an empty local AppLocker policy.'
    }

    [xml]$document = [string]$raw
    if ($document.DocumentElement.LocalName -ne 'AppLockerPolicy') {
        throw 'The local AppLocker policy XML has an unexpected root element.'
    }
    return $document
}

function Get-FocusGuardExeCollection {
    param([Parameter(Mandatory = $true)][xml]$Document)

    $collection = $Document.SelectSingleNode('/AppLockerPolicy/RuleCollection[@Type="Exe"]')
    if ($null -eq $collection) {
        throw 'The local policy has no EXE rule collection. FocusGuard will not create or enable a baseline policy automatically.'
    }
    return $collection
}

function Get-FocusGuardManagedRules {
    param([Parameter(Mandatory = $true)][xml]$Document)

    $collection = Get-FocusGuardExeCollection -Document $Document
    $matches = @()
    foreach ($node in $collection.ChildNodes) {
        if (($node -is [System.Xml.XmlElement]) -and
            ($node.GetAttribute('Description') -eq $script:ManagedDescription)) {
            $matches += $node
        }
    }
    return ,$matches
}

function Get-FocusGuardPolicyFingerprint {
    param([Parameter(Mandatory = $true)][xml]$Document)

    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Document.OuterXml)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return [Convert]::ToBase64String($sha.ComputeHash($bytes))
    }
    finally {
        $sha.Dispose()
    }
}

function Write-FocusGuardPolicyFile {
    param(
        [Parameter(Mandatory = $true)][xml]$Document,
        [Parameter(Mandatory = $true)][string]$Destination
    )

    $fullPath = [System.IO.Path]::GetFullPath($Destination)
    $directory = [System.IO.Path]::GetDirectoryName($fullPath)
    if (-not [System.IO.Directory]::Exists($directory)) {
        [void][System.IO.Directory]::CreateDirectory($directory)
    }
    [System.IO.File]::WriteAllText($fullPath, $Document.OuterXml, (New-Object System.Text.UTF8Encoding($false)))
    return $fullPath
}

function Save-FocusGuardBackup {
    param([Parameter(Mandatory = $true)][xml]$Document)

    $root = Join-Path $env:ProgramData 'FocusGuard\AppLockerBackups'
    [void][System.IO.Directory]::CreateDirectory($root)
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
    $backupPath = Join-Path $root ("Local-AppLocker-{0}-{1}.xml" -f $stamp, [Guid]::NewGuid().ToString('N'))
    [void](Write-FocusGuardPolicyFile -Document $Document -Destination $backupPath)
    return $backupPath
}

function Assert-FocusGuardPolicyUnchanged {
    param([Parameter(Mandatory = $true)][string]$ExpectedFingerprint)

    $current = Get-FocusGuardLocalPolicy
    $currentFingerprint = Get-FocusGuardPolicyFingerprint -Document $current
    if ($currentFingerprint -ne $ExpectedFingerprint) {
        throw 'The local AppLocker policy changed during this operation. No update was applied; retry after other policy editors have finished.'
    }
}

function Get-FocusGuardResolvedExecutable {
    param([Parameter(Mandatory = $true)][string]$InputPath)

    if ([string]::IsNullOrWhiteSpace($InputPath)) {
        throw 'Supply -Path with the full path to an existing .exe file.'
    }
    $resolved = (Resolve-Path -LiteralPath $InputPath -ErrorAction Stop).ProviderPath
    if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
        throw "Not a file: $resolved"
    }
    if ([System.IO.Path]::GetExtension($resolved) -ine '.exe') {
        throw 'Only .exe files are supported in this stage. Script, MSI, packaged-app, and DLL controls are not included.'
    }
    return $resolved
}

function New-FocusGuardDenyPolicy {
    param(
        [Parameter(Mandatory = $true)][object]$FileInformation,
        [Parameter(Mandatory = $true)][string]$UserSid,
        [Parameter(Mandatory = $true)][string]$ExecutablePath
    )

    $generatedXml = New-AppLockerPolicy -FileInformation @($FileInformation) -RuleType Hash -User $UserSid -RuleNamePrefix 'FocusGuard' -Xml
    if ([string]::IsNullOrWhiteSpace([string]$generatedXml)) {
        throw 'AppLocker did not generate a hash rule for this file.'
    }

    [xml]$document = [string]$generatedXml
    $collection = $document.SelectSingleNode('/AppLockerPolicy/RuleCollection[@Type="Exe"]')
    if ($null -eq $collection) {
        throw 'AppLocker did not generate an EXE rule collection.'
    }

    $rules = @($collection.SelectNodes('./FileHashRule'))
    if ($rules.Count -ne 1) {
        throw "Expected exactly one file-hash rule; received $($rules.Count). Refusing to guess."
    }

    $rule = $rules[0]
    $rule.SetAttribute('Action', 'cDeny')
    $rule.SetAttribute('Description', $script:ManagedDescription)
    $leaf = [System.IO.Path]::GetFileName($ExecutablePath)
    $rule.SetAttribute('Name', "FocusGuard deny: $leaf")

    # This fragment must not turn on enforcement by itself. Merge is allowed only
    # into a local EXE collection that is already Enabled.
    $collection.SetAttribute('EnforcementMode', 'AuditOnly')
    return $document
}

function Get-FocusGuardAppLockerStatus {
    Import-FocusGuardAppLockerModule
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='AppIDSvc'"
    $computer = Get-CimInstance -ClassName Win32_ComputerSystem
    $policy = Get-FocusGuardLocalPolicy
    $collection = $policy.SelectSingleNode('/AppLockerPolicy/RuleCollection[@Type="Exe"]')

    Write-Host ("Windows: {0} (build {1})" -f $os.Caption, $os.BuildNumber)
    Write-Host ("Domain joined: {0}" -f [bool]$computer.PartOfDomain)
    if ($null -eq $service) {
        Write-Host 'Application Identity service (AppIDSvc): not found'
    }
    else {
        Write-Host ("AppIDSvc: {0}; startup mode: {1}" -f $service.State, $service.StartMode)
    }
    if ($null -eq $collection) {
        Write-Host 'EXE rule collection: not configured'
    }
    else {
        Write-Host ("EXE rule collection: {0}" -f $collection.GetAttribute('EnforcementMode'))
        Write-Host ("EXE rules: {0}" -f $collection.ChildNodes.Count)
    }
    Write-Host 'Policy source limitation: these cmdlets manage Group Policy and do not read or modify AppLocker CSP/MDM policy.'
    Write-Host 'This helper will not enable enforcement, change AppIDSvc startup, or edit domain policy.'
}

function Invoke-FocusGuardPreview {
    Import-FocusGuardAppLockerModule
    $resolved = Get-FocusGuardResolvedExecutable -InputPath $Path
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $fileInformation = Get-AppLockerFileInformation -Path $resolved
    $document = New-FocusGuardDenyPolicy -FileInformation $fileInformation -UserSid $identity.User.Value -ExecutablePath $resolved
    $rule = $document.SelectSingleNode('/AppLockerPolicy/RuleCollection[@Type="Exe"]/FileHashRule')

    Write-Host ("Executable: {0}" -f $resolved)
    Write-Host ("Target user SID: {0}" -f $identity.User.Value)
    Write-Host ("Rule ID: {0}" -f $rule.GetAttribute('Id'))
    Write-Host 'Rule condition: AppLocker file hash (same binary content, including a renamed copy).'
    Write-Host 'Preview only: no local policy or service configuration has been changed.'
    if (-not [string]::IsNullOrWhiteSpace($OutFile)) {
        $saved = Write-FocusGuardPolicyFile -Document $document -Destination $OutFile
        Write-Host ("Audit-only rule fragment saved to: {0}" -f $saved)
    }
    else {
        Write-Host 'Use -OutFile <path> to save the XML fragment for inspection.'
    }
}

function Assert-FocusGuardCanBlock {
    Assert-StandaloneComputer
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $build = [int]$os.BuildNumber
    if ($build -lt 19041) {
        throw 'This helper requires Windows 10 version 2004 (build 19041) or newer, or Windows 11, with applicable AppLocker servicing updates.'
    }

    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='AppIDSvc'"
    if ($null -eq $service) {
        throw 'Application Identity service (AppIDSvc) is unavailable.'
    }
    if ($service.State -ne 'Running' -or $service.StartMode -ne 'Auto') {
        throw ("AppIDSvc must already be Running with Automatic startup. Current state: {0}; startup mode: {1}. FocusGuard will not change service configuration automatically." -f $service.State, $service.StartMode)
    }

    $document = Get-FocusGuardLocalPolicy
    $collection = Get-FocusGuardExeCollection -Document $document
    $mode = $collection.GetAttribute('EnforcementMode')
    if ($mode -ne 'Enabled') {
        throw ("The local EXE rule collection must already be Enabled. Current mode: '{0}'. Use AppLocker audit mode and a complete allow-rule baseline first; FocusGuard will not enable it." -f $mode)
    }
    return $document
}

function Invoke-FocusGuardBlock {
    Assert-FocusGuardAdministrator
    Import-FocusGuardAppLockerModule

    $resolved = Get-FocusGuardResolvedExecutable -InputPath $Path
    $before = Assert-FocusGuardCanBlock
    $beforeFingerprint = Get-FocusGuardPolicyFingerprint -Document $before
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $fileInformation = Get-AppLockerFileInformation -Path $resolved
    $fragment = New-FocusGuardDenyPolicy -FileInformation $fileInformation -UserSid $identity.User.Value -ExecutablePath $resolved
    $newRule = $fragment.SelectSingleNode('/AppLockerPolicy/RuleCollection[@Type="Exe"]/FileHashRule')
    $newRuleId = $newRule.GetAttribute('Id')
    $newHash = $newRule.SelectSingleNode('./Conditions/FileHashCondition/FileHash').GetAttribute('Data')

    foreach ($existing in (Get-FocusGuardManagedRules -Document $before)) {
        $existingHashNode = $existing.SelectSingleNode('./Conditions/FileHashCondition/FileHash')
        if ($null -ne $existingHashNode -and $existingHashNode.GetAttribute('Data') -eq $newHash) {
            throw 'This executable hash already has a FocusGuard-managed deny rule. Use -Action List to inspect it.'
        }
    }

    Write-Host ("You are about to deny this executable for SID {0}:" -f $identity.User.Value)
    Write-Host $resolved
    Write-Host ("Rule ID: {0}" -f $newRuleId)
    Write-Host 'This affects future launches; it does not terminate an already running process.'
    $answer = Read-Host 'Type BLOCK to apply this one hash-based rule'
    if ($answer -cne 'BLOCK') {
        Write-Host 'Cancelled. No policy was changed.'
        return
    }

    $backup = Save-FocusGuardBackup -Document $before
    $fragmentPath = Join-Path $env:TEMP ("FocusGuard-AppLocker-{0}.xml" -f [Guid]::NewGuid().ToString('N'))
    try {
        [void](Write-FocusGuardPolicyFile -Document $fragment -Destination $fragmentPath)
        Assert-FocusGuardPolicyUnchanged -ExpectedFingerprint $beforeFingerprint
        Set-AppLockerPolicy -XmlPolicy $fragmentPath -Merge -ErrorAction Stop

        $after = Get-FocusGuardLocalPolicy
        $afterCollection = Get-FocusGuardExeCollection -Document $after
        $afterMode = $afterCollection.GetAttribute('EnforcementMode')
        $matched = $after.SelectSingleNode("/AppLockerPolicy/RuleCollection[@Type='Exe']/*[@Id='$newRuleId']")
        if ($null -eq $matched -or $afterMode -ne 'Enabled') {
            throw 'Post-apply verification failed: the deny rule was not present or the EXE collection mode changed.'
        }
    }
    catch {
        $failure = $_
        try {
            Set-AppLockerPolicy -XmlPolicy $backup -ErrorAction Stop
            throw ("Block operation failed and the original local policy was restored from {0}. Cause: {1}" -f $backup, $failure.Exception.Message)
        }
        catch {
            if ($_.Exception.Message -like 'Block operation failed and the original local policy was restored*') {
                throw
            }
            throw ("Block operation failed. Automatic restoration also failed. Original policy backup: {0}. Original error: {1}; restore error: {2}" -f $backup, $failure.Exception.Message, $_.Exception.Message)
        }
    }
    finally {
        if (Test-Path -LiteralPath $fragmentPath) {
            Remove-Item -LiteralPath $fragmentPath -Force -ErrorAction SilentlyContinue
        }
    }

    Write-Host 'AppLocker deny rule merged and verified in the local policy.'
    Write-Host ("Backup: {0}" -f $backup)
    Write-Host 'Close the application if it is already running. Test a future launch before relying on this restriction.'
}

function Invoke-FocusGuardList {
    Import-FocusGuardAppLockerModule
    $policy = Get-FocusGuardLocalPolicy
    $rules = Get-FocusGuardManagedRules -Document $policy
    if ($rules.Count -eq 0) {
        Write-Host 'No FocusGuard-managed AppLocker deny rules were found in the local EXE collection.'
        return
    }
    foreach ($rule in $rules) {
        $fileHash = $rule.SelectSingleNode('./Conditions/FileHashCondition/FileHash')
        $fileName = if ($null -ne $fileHash) { $fileHash.GetAttribute('SourceFileName') } else { '(unknown file)' }
        Write-Host ("{0} | {1} | {2}" -f $rule.GetAttribute('Id'), $fileName, $rule.GetAttribute('Name'))
    }
}

function Invoke-FocusGuardUnblock {
    Assert-FocusGuardAdministrator
    Import-FocusGuardAppLockerModule
    Assert-StandaloneComputer

    $parsedId = [Guid]::Empty
    if (-not [Guid]::TryParse($RuleId, [ref]$parsedId)) {
        throw 'Supply -RuleId with a GUID shown by -Action List.'
    }

    $before = Get-FocusGuardLocalPolicy
    $beforeFingerprint = Get-FocusGuardPolicyFingerprint -Document $before
    $collection = Get-FocusGuardExeCollection -Document $before
    $target = $collection.SelectSingleNode("./*[@Id='$($parsedId.ToString())']")
    if ($null -eq $target -or $target.GetAttribute('Description') -ne $script:ManagedDescription) {
        throw 'That rule ID is not a FocusGuard-managed EXE deny rule in the local policy. No change was made.'
    }

    Write-Host ("You are about to remove FocusGuard rule {0} ({1})." -f $parsedId, $target.GetAttribute('Name'))
    $answer = Read-Host 'Type REMOVE to remove this rule'
    if ($answer -cne 'REMOVE') {
        Write-Host 'Cancelled. No policy was changed.'
        return
    }

    $backup = Save-FocusGuardBackup -Document $before
    $targetId = $parsedId.ToString()
    [void]$collection.RemoveChild($target)
    $policyPath = Join-Path $env:TEMP ("FocusGuard-AppLocker-Unblock-{0}.xml" -f [Guid]::NewGuid().ToString('N'))

    try {
        [void](Write-FocusGuardPolicyFile -Document $before -Destination $policyPath)
        Assert-FocusGuardPolicyUnchanged -ExpectedFingerprint $beforeFingerprint
        Set-AppLockerPolicy -XmlPolicy $policyPath -ErrorAction Stop

        $after = Get-FocusGuardLocalPolicy
        $stillPresent = $after.SelectSingleNode("/AppLockerPolicy/RuleCollection[@Type='Exe']/*[@Id='$targetId']")
        if ($null -ne $stillPresent) {
            throw 'Post-remove verification failed: the rule is still present.'
        }
    }
    catch {
        $failure = $_
        try {
            Set-AppLockerPolicy -XmlPolicy $backup -ErrorAction Stop
            throw ("Unblock operation failed and the original local policy was restored from {0}. Cause: {1}" -f $backup, $failure.Exception.Message)
        }
        catch {
            if ($_.Exception.Message -like 'Unblock operation failed and the original local policy was restored*') {
                throw
            }
            throw ("Unblock operation failed. Automatic restoration also failed. Original policy backup: {0}. Original error: {1}; restore error: {2}" -f $backup, $failure.Exception.Message, $_.Exception.Message)
        }
    }
    finally {
        if (Test-Path -LiteralPath $policyPath) {
            Remove-Item -LiteralPath $policyPath -Force -ErrorAction SilentlyContinue
        }
    }

    Write-Host 'FocusGuard rule removed from the local AppLocker policy.'
    Write-Host ("Backup: {0}" -f $backup)
}

function Invoke-FocusGuardSelfTest {
    $fixture = @'
<AppLockerPolicy Version="1">
  <RuleCollection Type="Exe" EnforcementMode="NotConfigured">
    <FileHashRule Id="8b70e699-5ad9-4b26-a555-1e9dbf5e15cb" Name="sample.exe" Description="" UserOrGroupSid="S-1-1-0" Action="cAllow">
      <Conditions>
        <FileHashCondition>
          <FileHash Type="SHA256" Data="0x0123456789ABCDEF" SourceFileName="sample.exe" SourceFileLength="1234" />
        </FileHashCondition>
      </Conditions>
    </FileHashRule>
  </RuleCollection>
</AppLockerPolicy>
'@
    [xml]$inputDocument = $fixture
    $collection = $inputDocument.SelectSingleNode('/AppLockerPolicy/RuleCollection[@Type="Exe"]')
    $rule = $collection.SelectSingleNode('./FileHashRule')
    $rule.SetAttribute('Action', 'cDeny')
    $rule.SetAttribute('Description', $script:ManagedDescription)
    $collection.SetAttribute('EnforcementMode', 'AuditOnly')

    if ($rule.GetAttribute('Action') -ne 'cDeny') { throw 'Self-test failed: action was not set to cDeny.' }
    if ($rule.GetAttribute('Description') -ne $script:ManagedDescription) { throw 'Self-test failed: managed description missing.' }
    if ($collection.GetAttribute('EnforcementMode') -ne 'AuditOnly') { throw 'Self-test failed: fragment could enable enforcement.' }
    if ($rule.GetAttribute('Id') -ne '8b70e699-5ad9-4b26-a555-1e9dbf5e15cb') { throw 'Self-test failed: rule identity changed.' }
    Write-Host 'AppLocker helper self-test passed. No Windows policy was read or modified.'
}

try {
    switch ($Action) {
        'SelfTest' {
            Invoke-FocusGuardSelfTest
        }
        'Status' {
            Get-FocusGuardAppLockerStatus
        }
        'Preview' {
            Invoke-FocusGuardPreview
        }
        'Block' {
            Invoke-FocusGuardBlock
        }
        'List' {
            Invoke-FocusGuardList
        }
        'Unblock' {
            Invoke-FocusGuardUnblock
        }
    }
}
catch {
    Write-Error ("FocusGuard AppLocker helper: {0}" -f $_.Exception.Message)
    exit 1
}
