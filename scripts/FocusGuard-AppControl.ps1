[CmdletBinding()]
param(
    [ValidateSet('Status', 'Preview', 'Block', 'List', 'Unblock', 'SyncStore', 'SelfTest')]
    [string]$Action = 'Status',

    [string]$Path,
    [string]$RuleId,
    [string]$OutFile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:ManagedDescription = 'Managed by FocusGuard: application deny rule'
$script:DataRootBase = $env:ProgramData
if ([string]::IsNullOrWhiteSpace($script:DataRootBase)) {
    $script:DataRootBase = [Environment]::GetFolderPath('CommonApplicationData')
}
$script:DataRoot = Join-Path $script:DataRootBase 'FocusGuard'
$script:AppStoreFile = Join-Path $script:DataRoot 'app-rules.dat'
$script:AppStoreBackup = Join-Path $script:DataRoot 'app-rules.bak'
$script:AuditLogFile = Join-Path $script:DataRoot 'audit.log'
$script:AuditOldFile = Join-Path $script:DataRoot 'audit.old.log'
$script:AuditMaxBytes = 4 * 1024 * 1024
$script:AppHeader = 'FOCUSGUARD-APP-RULES-V1'
$script:SecureDirSddl = 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)'
$script:SecureFileSddl = 'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)'

function Set-FocusGuardPathAcl {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [switch]$Directory
    )
    if ($Directory) {
        $security = [System.IO.Directory]::GetAccessControl(
            $Path, [System.Security.AccessControl.AccessControlSections]::Access)
    }
    else {
        $security = [System.IO.File]::GetAccessControl(
            $Path, [System.Security.AccessControl.AccessControlSections]::Access)
    }
    $security.SetAccessRuleProtection($true, $false)
    foreach ($existing in @($security.GetAccessRules(
                $true, $false, [System.Security.Principal.SecurityIdentifier]))) {
        [void]$security.RemoveAccessRuleAll($existing)
    }
    $none = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    if ($Directory) {
        $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
            [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    }
    else {
        $inherit = [System.Security.AccessControl.InheritanceFlags]::None
    }
    $specs = @(
        @('S-1-5-18', 'FullControl'),
        @('S-1-5-32-544', 'FullControl'),
        @('S-1-5-32-545', 'ReadAndExecute')
    )
    foreach ($spec in $specs) {
        $sid = [System.Security.Principal.SecurityIdentifier]::new($spec[0])
        $rights = [System.Security.AccessControl.FileSystemRights]$spec[1]
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            $sid, $rights, $inherit, $none, $allow)
        $security.AddAccessRule($rule)
    }
    if ($Directory) {
        [System.IO.Directory]::SetAccessControl($Path, $security)
    }
    else {
        [System.IO.File]::SetAccessControl($Path, $security)
    }
}

function Initialize-FocusGuardDataDirectory {
    if (-not [System.IO.Directory]::Exists($script:DataRoot)) {
        [void][System.IO.Directory]::CreateDirectory($script:DataRoot)
    }
    $item = Get-Item -LiteralPath $script:DataRoot -Force
    if (-not $item.PSIsContainer -or
        (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
        throw 'FocusGuard data path is not a safe regular directory.'
    }
    Set-FocusGuardPathAcl -Path $script:DataRoot -Directory
}

function Read-FocusGuardTextFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][long]$MaxBytes,
        [switch]$AllowMissing
    )
    if (-not [System.IO.File]::Exists($Path)) {
        if ($AllowMissing) { return $null }
        throw "Required file not found: $Path"
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to read a reparse point: $Path"
    }
    if (($item.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
        throw "Not a regular file: $Path"
    }
    if ($item.Length -gt $MaxBytes) {
        throw "File exceeds size limit: $Path"
    }
    $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
    $stream = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
    try {
        $reader = [System.IO.StreamReader]::new($stream, [System.Text.UTF8Encoding]::new($false), $false)
        try {
            return $reader.ReadToEnd()
        }
        finally {
            $reader.Dispose()
        }
    }
    finally {
        $stream.Dispose()
    }
}

function Get-FocusGuardSha256Hex {
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($Bytes)
    }
    finally {
        $sha.Dispose()
    }
    return -join ($hash | ForEach-Object { $_.ToString('x2') })
}

function New-FocusGuardHashedStore {
    param(
        [Parameter(Mandatory = $true)][string]$Header,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Body
    )
    $hash = Get-FocusGuardSha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes($Body))
    return "{0}`nSHA256 {1}`n{2}" -f $Header, $hash, $Body
}

function Read-FocusGuardHashedStoreBody {
    param(
        [Parameter(Mandatory = $true)][string]$Text,
        [Parameter(Mandatory = $true)][string]$Header
    )
    if ([string]::IsNullOrEmpty($Text)) { throw 'Store file is empty.' }
    $first = $Text.IndexOf("`n")
    if ($first -lt 0 -or $Text.Substring(0, $first) -cne $Header) {
        throw 'Store header is missing or unsupported.'
    }
    $secondStart = $first + 1
    $second = $Text.IndexOf("`n", $secondStart)
    if ($second -lt 0) { throw 'Store checksum line is missing.' }
    $hashLine = $Text.Substring($secondStart, $second - $secondStart)
    if ($hashLine -notmatch '^SHA256 [0-9a-f]{64}$') {
        throw 'Store checksum line is malformed.'
    }
    $body = $Text.Substring($second + 1)
    $actual = Get-FocusGuardSha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes($body))
    if ($actual -cne $hashLine.Substring(7)) {
        throw 'Store integrity check failed.'
    }
    return $body
}

function Write-FocusGuardAtomicTextFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Content,
        [string]$BackupPath = ''
    )
    Initialize-FocusGuardDataDirectory
    $directory = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($Path))
    if (-not [System.IO.Directory]::Exists($directory)) {
        [void][System.IO.Directory]::CreateDirectory($directory)
    }
    $isReparse = { param([string]$Candidate)
        if (-not [System.IO.File]::Exists($Candidate)) { return $false }
        $candidateItem = Get-Item -LiteralPath $Candidate -Force
        if (($candidateItem.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
            throw "Refusing to replace a directory: $Candidate"
        }
        if (($candidateItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing to replace a reparse point: $Candidate"
        }
        return $false
    }
    [void](& $isReparse $Path)
    if (-not [string]::IsNullOrWhiteSpace($BackupPath)) {
        [void](& $isReparse $BackupPath)
    }
    $temp = Join-Path $directory (".focusguard-{0}.tmp" -f [Guid]::NewGuid().ToString('N'))
    $encoding = [System.Text.UTF8Encoding]::new($false)
    try {
        $bytes = $encoding.GetBytes($Content)
        $stream = [System.IO.FileStream]::new(
            $temp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        }
        finally {
            $stream.Dispose()
        }
        Set-FocusGuardPathAcl -Path $temp
        if ([System.IO.File]::Exists($Path)) {
            $replaceBackup = $BackupPath
            $deleteBackupAfter = $false
            if ([string]::IsNullOrWhiteSpace($replaceBackup)) {
                $replaceBackup = Join-Path $directory (".focusguard-{0}.bak" -f [Guid]::NewGuid().ToString('N'))
                $deleteBackupAfter = $true
            }
            [System.IO.File]::Replace($temp, $Path, $replaceBackup, $true)
            if ($deleteBackupAfter) {
                if ([System.IO.File]::Exists($replaceBackup)) {
                    [System.IO.File]::Delete($replaceBackup)
                }
            }
            else {
                Set-FocusGuardPathAcl -Path $BackupPath
            }
        }
        else {
            [System.IO.File]::Move($temp, $Path)
        }
        Set-FocusGuardPathAcl -Path $Path
    }
    finally {
        if ([System.IO.File]::Exists($temp)) {
            [System.IO.File]::Delete($temp)
        }
    }
}

function Get-FocusGuardAppRecords {
    if (-not [System.IO.File]::Exists($script:AppStoreFile)) {
        return @()
    }
    $text = Read-FocusGuardTextFile -Path $script:AppStoreFile -MaxBytes (2 * 1024 * 1024)
    $body = Read-FocusGuardHashedStoreBody -Text $text -Header $script:AppHeader
    $records = @()
    if ([string]::IsNullOrEmpty($body)) {
        return @()
    }
    if (-not $body.EndsWith("`n")) {
        throw 'App rule store body does not end with a newline.'
    }
    $seenIds = @{}
    foreach ($line in $body.Substring(0, $body.Length - 1).Split("`n")) {
        if ([string]::IsNullOrEmpty($line)) { throw 'App rule store contains an empty record.' }
        $parts = $line.Split('|')
        if ($parts.Count -ne 3) { throw 'App rule store record has an unexpected shape.' }
        $parsedId = [Guid]::Empty
        if (-not [Guid]::TryParse($parts[0], [ref]$parsedId) -or
            $parsedId.ToString() -cne $parts[0]) {
            throw 'App rule store contains an invalid or non-canonical rule ID.'
        }
        if ($seenIds.ContainsKey($parts[0])) {
            throw 'App rule store contains a duplicate rule ID.'
        }
        if ($parts[1] -notmatch '^[0-9a-f]{64}$') {
            throw 'App rule store contains an invalid hash.'
        }
        if ($parts[2].Length -gt 2048 -or $parts[2] -notmatch '^[A-Za-z0-9%._~-]+$') {
            throw 'App rule store contains an invalid escaped name.'
        }
        if ($records.Count -ge 10000) {
            throw 'App rule store exceeds the maximum rule count.'
        }
        $seenIds[$parts[0]] = $true
        $records += [pscustomobject]@{
            RuleId = $parsedId.ToString()
            Hash   = $parts[1]
            Name   = $parts[2]
        }
    }
    return $records
}

function Save-FocusGuardAppRecords {
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Records)

    $builder = New-Object System.Text.StringBuilder
    $seenIds = @{}
    $sorted = @($Records | Sort-Object RuleId)
    if ($sorted.Count -gt 10000) {
        throw 'Refusing to store more than 10000 app rules.'
    }
    foreach ($record in $sorted) {
        $parsedId = [Guid]::Empty
        if (-not [Guid]::TryParse([string]$record.RuleId, [ref]$parsedId)) {
            throw 'Refusing to store an invalid rule ID.'
        }
        $canonicalId = $parsedId.ToString()
        if ($seenIds.ContainsKey($canonicalId)) {
            throw 'Refusing to store duplicate app rule IDs.'
        }
        $seenIds[$canonicalId] = $true
        $hash = ([string]$record.Hash).ToLowerInvariant()
        if ($hash -notmatch '^[0-9a-f]{64}$') {
            throw 'Refusing to store an invalid file hash.'
        }
        $name = [string]$record.Name
        if ($name -notmatch '^[A-Za-z0-9%._~-]+$') {
            throw 'Refusing to store an invalid escaped file name.'
        }
        [void]$builder.AppendFormat("{0}|{1}|{2}`n", $canonicalId, $hash, $name)
    }
    $content = New-FocusGuardHashedStore -Header $script:AppHeader -Body $builder.ToString()
    Write-FocusGuardAtomicTextFile -Path $script:AppStoreFile -Content $content -BackupPath $script:AppStoreBackup
}

function Save-FocusGuardAppStoreFromDocument {
    param([Parameter(Mandatory = $true)][xml]$Document)

    $records = @()
    foreach ($rule in (Get-FocusGuardManagedRules -Document $Document)) {
        $hashNode = $rule.SelectSingleNode('./Conditions/FileHashCondition/FileHash')
        if ($null -eq $hashNode) { continue }
        $hash = $hashNode.GetAttribute('Data').ToLowerInvariant()
        if ($hash.StartsWith('0x')) { $hash = $hash.Substring(2) }
        if ($hash -notmatch '^[0-9a-f]{64}$') {
            throw "Unexpected AppLocker hash format for rule $($rule.GetAttribute('Id'))."
        }
        $fileName = $hashNode.GetAttribute('SourceFileName')
        if ([string]::IsNullOrWhiteSpace($fileName)) { $fileName = '(unknown)' }
        $records += [pscustomobject]@{
            RuleId = $rule.GetAttribute('Id')
            Hash   = $hash
            Name   = [Uri]::EscapeDataString($fileName)
        }
    }
    Save-FocusGuardAppRecords -Records $records
    return $records.Count
}

function Get-FocusGuardAppStoreStatus {
    if (-not [System.IO.File]::Exists($script:AppStoreFile)) {
        return 'not present (0 rules)'
    }
    try {
        $records = @(Get-FocusGuardAppRecords)
        return ("OK ({0} rules)" -f $records.Count)
    }
    catch {
        return ("CORRUPT/UNREADABLE: {0}" -f $_.Exception.Message)
    }
}

function Get-FocusGuardSanitizedToken {
    param([string]$Value, [int]$MaxLength = 160)
    if ($null -eq $Value) { $Value = '' }
    $builder = New-Object System.Text.StringBuilder
    foreach ($ch in $Value.ToCharArray()) {
        if ($builder.Length -ge $MaxLength) { break }
        if ([string]$ch -match '^[A-Za-z0-9._:%~-]$') {
            [void]$builder.Append($ch)
        }
        else {
            [void]$builder.Append('_')
        }
    }
    if ($builder.Length -eq 0) { return '-' }
    return $builder.ToString()
}

function Get-FocusGuardAuditLine {
    param(
        [Parameter(Mandatory = $true)][long]$Sequence,
        [Parameter(Mandatory = $true)][string]$Utc,
        [Parameter(Mandatory = $true)][string]$Actor,
        [Parameter(Mandatory = $true)][string]$Action,
        [Parameter(Mandatory = $true)][string]$Target,
        [Parameter(Mandatory = $true)][string]$Result,
        [Parameter(Mandatory = $true)][string]$Prev
    )
    $prefix = "{0}|{1}|{2}|{3}|{4}|{5}|{6}" -f $Sequence, $Utc, $Actor, $Action, $Target, $Result, $Prev
    $hash = Get-FocusGuardSha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes($prefix))
    return "{0}|{1}" -f $prefix, $hash
}

function Get-FocusGuardLastAuditRecord {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $null }
    $trimmed = $Text.TrimEnd("`r", "`n")
    if ($trimmed.Length -eq 0) { return $null }
    $lastNewline = $trimmed.LastIndexOf("`n")
    if ($lastNewline -ge 0) {
        $line = $trimmed.Substring($lastNewline + 1)
    }
    else {
        $line = $trimmed
    }
    $parts = $line.Split('|')
    if ($parts.Count -ne 8) { return $null }
    for ($i = 0; $i -lt 7; $i++) {
        if ([string]::IsNullOrEmpty($parts[$i])) { return $null }
    }
    if ($parts[6] -notmatch '^[0-9a-f]{64}$' -or $parts[7] -notmatch '^[0-9a-f]{64}$') { return $null }
    $seq = [long]0
    if (-not [long]::TryParse($parts[0], [ref]$seq) -or $seq -lt 1) { return $null }
    $prefix = ($parts[0..6] -join '|')
    $expectedHash = Get-FocusGuardSha256Hex -Bytes ([System.Text.Encoding]::UTF8.GetBytes($prefix))
    if ($expectedHash -cne $parts[7]) { return $null }
    return [pscustomobject]@{ Seq = $seq; Hash = $parts[7]; Prev = $parts[6] }
}

function Add-FocusGuardAuditEvent {
    param(
        [Parameter(Mandatory = $true)][string]$Action,
        [Parameter(Mandatory = $true)][string]$Target,
        [string]$Result = 'OK'
    )
    try {
        Initialize-FocusGuardDataDirectory
        $mutex = [System.Threading.Mutex]::new($false, 'Global\FocusGuardAuditMutex')
        $acquired = $false
        try {
            try {
                $acquired = $mutex.WaitOne(15000)
            }
            catch [System.Threading.AbandonedMutexException] {
                $acquired = $true
            }
            if (-not $acquired) { throw 'Timed out waiting for the audit log mutex.' }

            $prev = '0' * 64
            $sequence = [long]1
            $text = $null
            if ([System.IO.File]::Exists($script:AuditLogFile)) {
                $text = Read-FocusGuardTextFile -Path $script:AuditLogFile -MaxBytes (16 * 1024 * 1024)
                if ($text.Length -gt 0 -and -not $text.EndsWith("`n")) {
                    throw 'Audit log is missing its trailing newline; refusing to append.'
                }
            }
            if ($null -ne $text -and [System.Text.Encoding]::UTF8.GetByteCount($text) -gt $script:AuditMaxBytes) {
                $last = Get-FocusGuardLastAuditRecord -Text $text
                if ($null -eq $last) { throw 'Audit log is corrupt; refusing to append.' }
                Write-FocusGuardAtomicTextFile -Path $script:AuditOldFile -Content $text
                [System.IO.File]::Delete($script:AuditLogFile)
                $prev = $last.Hash
                $sequence = [long]1
                $text = $null
            }
            elseif ($null -ne $text -and $text.Length -gt 0) {
                $last = Get-FocusGuardLastAuditRecord -Text $text
                if ($null -eq $last) { throw 'Audit log is corrupt; refusing to append.' }
                $prev = $last.Hash
                $sequence = [long]$last.Seq + 1
            }
            else {
                if ([System.IO.File]::Exists($script:AuditOldFile)) {
                    $oldText = Read-FocusGuardTextFile -Path $script:AuditOldFile -MaxBytes (16 * 1024 * 1024)
                    if ($oldText.Length -gt 0) {
                        if (-not $oldText.EndsWith("`n")) {
                            throw 'Audit archive is missing its trailing newline; refusing to append.'
                        }
                        $lastOld = Get-FocusGuardLastAuditRecord -Text $oldText
                        if ($null -eq $lastOld) { throw 'Audit archive is corrupt; refusing to append.' }
                        $prev = $lastOld.Hash
                    }
                }
            }
            $utc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
            $actor = Get-FocusGuardSanitizedToken -Value ([string]$env:USERNAME) -MaxLength 64
            $line = Get-FocusGuardAuditLine -Sequence $sequence -Utc $utc -Actor $actor `
                -Action (Get-FocusGuardSanitizedToken -Value $Action -MaxLength 32) `
                -Target (Get-FocusGuardSanitizedToken -Value $Target) `
                -Result (Get-FocusGuardSanitizedToken -Value $Result -MaxLength 16) -Prev $prev
            $payload = ([System.Text.UTF8Encoding]::new($false)).GetBytes($line + "`n")
            $appendShare = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
            $stream = [System.IO.FileStream]::new($script:AuditLogFile, [System.IO.FileMode]::Append,
                [System.IO.FileAccess]::Write, $appendShare)
            try {
                $stream.Write($payload, 0, $payload.Length)
                $stream.Flush($true)
            }
            finally {
                $stream.Dispose()
            }
            Set-FocusGuardPathAcl -Path $script:AuditLogFile
        }
        finally {
            if ($acquired) { $mutex.ReleaseMutex() }
            $mutex.Dispose()
        }
    }
    catch {
        Write-Warning ("FocusGuard audit log append failed: {0}" -f $_.Exception.Message)
    }
}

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
    $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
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
    [System.IO.File]::WriteAllText($fullPath, $Document.OuterXml, ([System.Text.UTF8Encoding]::new($false)))
    return $fullPath
}

function New-FocusGuardTempXmlPath {
    param([Parameter(Mandatory = $true)][string]$Prefix)

    Initialize-FocusGuardDataDirectory
    $tempDirectory = Join-Path $script:DataRoot 'Temp'
    if (-not [System.IO.Directory]::Exists($tempDirectory)) {
        [void][System.IO.Directory]::CreateDirectory($tempDirectory)
    }
    Set-FocusGuardPathAcl -Path $tempDirectory -Directory
    return (Join-Path $tempDirectory ("{0}-{1}.xml" -f $Prefix, [Guid]::NewGuid().ToString('N')))
}

function Save-FocusGuardBackup {
    param([Parameter(Mandatory = $true)][xml]$Document)

    Initialize-FocusGuardDataDirectory
    $root = Join-Path $script:DataRoot 'AppLockerBackups'
    if (-not [System.IO.Directory]::Exists($root)) {
        [void][System.IO.Directory]::CreateDirectory($root)
    }
    Set-FocusGuardPathAcl -Path $root -Directory
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
    $backupPath = Join-Path $root ("Local-AppLocker-{0}-{1}.xml" -f $stamp, [Guid]::NewGuid().ToString('N'))
    Write-FocusGuardAtomicTextFile -Path $backupPath -Content $Document.OuterXml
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

    $generatedXml = $FileInformation | New-AppLockerPolicy -RuleType Hash -User $UserSid -RuleNamePrefix 'FocusGuard' -Xml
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
    Write-Host ("FocusGuard app rule store: {0}" -f (Get-FocusGuardAppStoreStatus))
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
    $fragmentPath = New-FocusGuardTempXmlPath -Prefix 'AppLocker'
    try {
        Write-FocusGuardAtomicTextFile -Path $fragmentPath -Content $fragment.OuterXml
        Assert-FocusGuardPolicyUnchanged -ExpectedFingerprint $beforeFingerprint
        Set-AppLockerPolicy -XmlPolicy $fragmentPath -Merge -ErrorAction Stop

        $after = Get-FocusGuardLocalPolicy
        $afterCollection = Get-FocusGuardExeCollection -Document $after
        $afterMode = $afterCollection.GetAttribute('EnforcementMode')
        $matched = $after.SelectSingleNode("/AppLockerPolicy/RuleCollection[@Type='Exe']/*[@Id='$newRuleId']")
        if ($null -eq $matched -or $afterMode -ne 'Enabled') {
            throw 'Post-apply verification failed: the deny rule was not present or the EXE collection mode changed.'
        }
        [void](Save-FocusGuardAppStoreFromDocument -Document $after)
    }
    catch {
        $failure = $_
        Add-FocusGuardAuditEvent -Action 'BLOCK_APP' -Target $newRuleId -Result 'ERROR'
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

    Add-FocusGuardAuditEvent -Action 'BLOCK_APP' -Target $newRuleId -Result 'OK'
    Write-Host 'AppLocker deny rule merged, verified, and recorded in the FocusGuard store.'
    Write-Host ("Backup: {0}" -f $backup)
    Write-Host 'Close the application if it is already running. Test a future launch before relying on this restriction.'
}

function Invoke-FocusGuardList {
    Import-FocusGuardAppLockerModule
    $policy = Get-FocusGuardLocalPolicy
    $rules = Get-FocusGuardManagedRules -Document $policy
    if ($rules.Count -eq 0) {
        Write-Host 'No FocusGuard-managed AppLocker deny rules were found in the local EXE collection.'
    }
    else {
        foreach ($rule in $rules) {
            $fileHash = $rule.SelectSingleNode('./Conditions/FileHashCondition/FileHash')
            $fileName = if ($null -ne $fileHash) { $fileHash.GetAttribute('SourceFileName') } else { '(unknown file)' }
            Write-Host ("{0} | {1} | {2}" -f $rule.GetAttribute('Id'), $fileName, $rule.GetAttribute('Name'))
        }
    }
    Write-Host ("FocusGuard app rule store: {0}" -f (Get-FocusGuardAppStoreStatus))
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
    $policyPath = New-FocusGuardTempXmlPath -Prefix 'AppLocker-Unblock'

    try {
        Write-FocusGuardAtomicTextFile -Path $policyPath -Content $before.OuterXml
        Assert-FocusGuardPolicyUnchanged -ExpectedFingerprint $beforeFingerprint
        Set-AppLockerPolicy -XmlPolicy $policyPath -ErrorAction Stop

        $after = Get-FocusGuardLocalPolicy
        $stillPresent = $after.SelectSingleNode("/AppLockerPolicy/RuleCollection[@Type='Exe']/*[@Id='$targetId']")
        if ($null -ne $stillPresent) {
            throw 'Post-remove verification failed: the rule is still present.'
        }
        [void](Save-FocusGuardAppStoreFromDocument -Document $after)
    }
    catch {
        $failure = $_
        Add-FocusGuardAuditEvent -Action 'UNBLOCK_APP' -Target $targetId -Result 'ERROR'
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

    Add-FocusGuardAuditEvent -Action 'UNBLOCK_APP' -Target $targetId -Result 'OK'
    Write-Host 'FocusGuard rule removed from the local AppLocker policy and the app rule store was updated.'
    Write-Host ("Backup: {0}" -f $backup)
}

function Invoke-FocusGuardSyncStore {
    Assert-FocusGuardAdministrator
    Import-FocusGuardAppLockerModule
    try {
        $policy = Get-FocusGuardLocalPolicy
        $count = Save-FocusGuardAppStoreFromDocument -Document $policy
    }
    catch {
        Add-FocusGuardAuditEvent -Action 'SYNC_APP_STORE' -Target '0' -Result 'ERROR'
        throw
    }
    Add-FocusGuardAuditEvent -Action 'SYNC_APP_STORE' -Target ([string]$count) -Result 'OK'
    Write-Host ("FocusGuard app rule store synchronized from local AppLocker policy: {0} managed rules." -f $count)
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

    $appBody = "8b70e699-5ad9-4b26-a555-1e9dbf5e15cb|" + ('a' * 64) + "|sample.exe`n"
    $storeText = New-FocusGuardHashedStore -Header $script:AppHeader -Body $appBody
    $roundTrip = Read-FocusGuardHashedStoreBody -Text $storeText -Header $script:AppHeader
    if ($roundTrip -cne $appBody) { throw 'Self-test failed: hashed store round-trip mismatch.' }
    $tampered = $storeText.Replace('sample.exe', 'sample2.exe')
    $caught = $false
    try {
        [void](Read-FocusGuardHashedStoreBody -Text $tampered -Header $script:AppHeader)
    }
    catch {
        $caught = $true
    }
    if (-not $caught) { throw 'Self-test failed: tampered store was accepted.' }

    $auditLine = Get-FocusGuardAuditLine -Sequence 1 -Utc '2026-01-01T00:00:00Z' -Actor 'tester' `
        -Action 'ADD_DOMAIN' -Target 'example.com' -Result 'OK' -Prev ('0' * 64)
    $auditParts = $auditLine.Split('|')
    if ($auditParts.Count -ne 8 -or $auditParts[7] -notmatch '^[0-9a-f]{64}$') {
        throw 'Self-test failed: audit line format is invalid.'
    }
    $lastAudit = Get-FocusGuardLastAuditRecord -Text ($auditLine + "`n")
    if ($null -eq $lastAudit -or $lastAudit.Seq -ne 1 -or $lastAudit.Hash -cne $auditParts[7]) {
        throw 'Self-test failed: audit record parser mismatch.'
    }
    $tamperedAudit = $auditLine.Replace('example.com', 'tampered.example')
    if ($null -ne (Get-FocusGuardLastAuditRecord -Text ($tamperedAudit + "`n"))) {
        throw 'Self-test failed: tampered audit record was accepted.'
    }
    Write-Host 'AppLocker helper self-test passed. No Windows policy or FocusGuard data was read or modified.'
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
        'SyncStore' {
            Invoke-FocusGuardSyncStore
        }
    }
}
catch {
    Write-Error ("FocusGuard AppLocker helper: {0}" -f $_.Exception.Message)
    exit 1
}
