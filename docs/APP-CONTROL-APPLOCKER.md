# Application blocking: AppLocker integration

**Status:** implementation preview. This is an opt-in companion PowerShell helper; it does not silently enable AppLocker.

## What this stage adds

- Read-only AppLocker status and FocusGuard-rule listing.
- Preview generation for a hash-based EXE deny rule.
- Explicit interactive addition of one deny rule for the current user.
- Explicit removal of one FocusGuard-managed rule by GUID.
- Local policy backup, concurrent-change detection, and post-change verification.
- Persistent app-rule catalog at `%ProgramData%\FocusGuard\app-rules.dat` with SHA-256 integrity check, atomic replace, and `app-rules.bak` last-known-good backup.
- `-Action SyncStore` to rebuild the stored catalog from the live local AppLocker policy.
- Hash-chained audit events appended to the shared `%ProgramData%\FocusGuard\audit.log` (`BLOCK_APP`, `UNBLOCK_APP`, `SYNC_APP_STORE`).
- Protected ACL on the FocusGuard data directory and all store/backup/temp files: `SYSTEM`/`Administrators` full control, `Users` read/execute only. Internal policy fragments and backups are written atomically inside the protected data directory instead of `%TEMP%`.
- A Windows PowerShell 5.1 self-test that does not read or modify the computer's AppLocker policy or FocusGuard data.

The helper is intentionally separate from the small C++ executable in this stage. It uses Windows' built-in AppLocker PowerShell module only when the user runs it.

## Why AppLocker

AppLocker is a documented Windows application-control mechanism. Its Get-AppLockerFileInformation and New-AppLockerPolicy cmdlets can create hash rules, and Set-AppLockerPolicy -Merge can merge rules into the local Group Policy Object. Test-AppLockerPolicy can evaluate a policy before deployment.

A hash rule targets the file's system-computed Authenticode hash. The same binary content remains matched if renamed or copied, but an application update changes the hash and needs a new rule. A rule does not terminate a process that is already running.

References:
- Requirements and supported Windows versions: https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/requirements-to-use-applocker
- AppLocker rule behavior (deny overrides allow): https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-applocker-rule-behavior
- Hash-rule properties: https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-file-hash-rule-condition-in-applocker
- PowerShell cmdlets: https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/use-the-applocker-windows-powershell-cmdlets
- Policy merge behavior: https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/merge-applocker-policies-by-using-set-applockerpolicy
- Application Identity service: https://learn.microsoft.com/en-us/windows/security/threat-protection/windows-defender-application-control/applocker/configure-the-application-identity-service

## Requirements and deliberate refusal conditions

- Windows 10 version 2004 (build 19041) or newer with the AppLocker servicing requirements, or Windows 11.
- Windows PowerShell 5.1 and the AppLocker PowerShell module.
- Local administrator rights to apply or remove a rule.
- The local EXE rule collection must already have EnforcementMode="Enabled".
- The Application Identity (AppIDSvc) service must already be running and configured for automatic startup.
- This helper refuses to edit a domain-joined computer.
- Do not use this helper to manage a device whose AppLocker policy is managed by MDM/CSP. The AppLocker PowerShell policy cmdlets operate on Group Policy and do not manage AppLocker CSP policy.
- An elevated PowerShell session should run as the same Windows account whose applications are to be blocked. If a different administrator account is used, the rule targets that different account's SID.

If any prerequisite is missing, Block stops without creating a rule. The helper does not enable the EXE collection, change service startup, create broad allow rules, or disable existing application controls.

## Commands

Run from the folder containing FocusGuard-AppControl.ps1.

Read-only status:

```powershell
powershell.exe -NoProfile -File .\FocusGuard-AppControl.ps1 -Action Status
```

Preview a deny rule; this does not apply it:

```powershell
powershell.exe -NoProfile -File .\FocusGuard-AppControl.ps1 -Action Preview -Path "C:\Program Files\Example\Example.exe" -OutFile .\Example-preview.xml
```

List rules managed by FocusGuard:

```powershell
powershell.exe -NoProfile -File .\FocusGuard-AppControl.ps1 -Action List
```

Apply one deny rule (open Windows Terminal as Administrator, use the same account, and type BLOCK at the prompt):

```powershell
powershell.exe -NoProfile -File .\FocusGuard-AppControl.ps1 -Action Block -Path "C:\Program Files\Example\Example.exe"
```

Remove exactly one managed rule (type REMOVE at the prompt):

```powershell
powershell.exe -NoProfile -File .\FocusGuard-AppControl.ps1 -Action Unblock -RuleId "GUID-FROM-LIST"
```

Rebuild the persistent app-rule store from the current local AppLocker policy (Administrator, no interactive prompt; does not change AppLocker):

```powershell
powershell.exe -NoProfile -File .\FocusGuard-AppControl.ps1 -Action SyncStore
```

Run non-mutating helper self-tests:

```powershell
powershell.exe -NoProfile -File .\FocusGuard-AppControl.ps1 -Action SelfTest
```

If Windows marks the downloaded script as coming from the internet, inspect it before unblocking it. Do not lower the machine-wide execution policy. An explicit per-file Unblock-File may be needed after the script has been reviewed.

## Policy safety model

### Block

1. Checks Windows build, local-machine status, AppIDSvc state/start mode, and local EXE enforcement mode.
2. Resolves a single .exe file and obtains Windows AppLocker file information.
3. Generates a hash rule scoped to the current token user's SID.
4. Changes the generated rule action to deny and tags it with a FocusGuard-owned description.
5. Marks the input fragment AuditOnly; the fragment is merged only into a pre-existing local EXE collection already in Enabled mode. The helper verifies that the local EXE collection remains enabled after merge.
6. Saves a pre-change policy backup under %ProgramData%\FocusGuard\AppLockerBackups.
7. Detects concurrent policy changes before applying.
8. Verifies the rule ID exists after the merge, then writes the full managed-rule catalog to `app-rules.dat` atomically (with `app-rules.bak`). A store write/verification failure enters the same restore path and restores the previous AppLocker policy.
9. Appends a hash-chained `BLOCK_APP` audit event (`OK` or `ERROR`).

The BLOCK confirmation makes the write explicit. The helper does not kill an already-running process. Use `-Action List` or `-Action Status` to see whether the stored catalog is `OK`, `not present`, or `CORRUPT/UNREADABLE`; `FocusGuard.exe verify` independently checks the store checksum.

### Unblock

Unblock accepts only a GUID whose rule has the exact FocusGuard-managed description. It removes that single rule, writes a backup first, detects concurrent changes, updates the local GPO policy, verifies removal, rewrites `app-rules.dat` from the resulting live policy, and appends an `UNBLOCK_APP` audit event. It does not remove rules created by the user, Windows, an administrator, or another tool.

The stored catalog is a durable inventory and audit aid, not the source of enforcement. If the store is stale or corrupt, an administrator can rebuild it with `-Action SyncStore`; the live FocusGuard-managed AppLocker rules remain authoritative. Stored rule IDs must be canonical lowercase GUIDs and duplicates are rejected. Integrity checks detect accidental corruption and casual tampering but are not signatures; a local administrator can still modify local policy, the store, backups, or logs. Audit appends validate the last record's hash and previous-record linkage, and refuse to append to a corrupt or unterminated log.

### Residual risks

- AppLocker policy precedence, domain Group Policy, MDM/CSP policy, and other security products can affect effective results.
- Hash rules require maintenance after application updates.
- This stage covers .exe files only. Packaged apps, scripts, installers, DLLs, and service enforcement are separate rule collections and are not managed here.
- Administrators can change local policy. This is application control, not protection against a determined administrator or kernel compromise.
- AppLocker logging and a controlled test launch should be checked on the target laptop before relying on the rule.

## Enabling AppLocker is intentionally outside this helper

A computer with no pre-existing enabled EXE rule collection must first be assessed and configured by its owner or administrator. Microsoft documents that creating any rule in a collection changes the default allow behavior: files not explicitly allowed can be blocked, and deny rules override allow rules. A correct baseline therefore requires auditing the machine's installed and portable applications, creating suitable allow rules, reviewing audit events, and testing recovery before enforcement. This helper refuses to build that baseline automatically.

Do not enable an unreviewed allow-list on a daily-use laptop. Test policy changes on a VM or spare device first and retain a known-good policy backup.

## Memory boundary

The C++ hosts-file executable remains a small native command-line process. The AppLocker helper starts Windows PowerShell briefly when invoked and is not a resident FocusGuard service. PowerShell's temporary working set and Windows' existing Application Identity service are separate from the FocusGuard executable's idle-memory measurement. A complete product memory claim must measure all resident FocusGuard components and disclose the Windows service overhead separately.
