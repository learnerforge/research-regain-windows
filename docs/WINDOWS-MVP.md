# Windows native MVP: FocusGuard

**Status:** early prototype; unsigned development software. Builds are verified by the Windows Actions workflow. No memory or security claim covers a full future service/driver product.

## What the executable does

`FocusGuard.exe` is a native x64 C++ console program. It manages a dedicated, clearly marked block in the Windows hosts file and keeps a durable, integrity-checked local policy store.

- `add hostname [hostname ...]` adds IPv4 `0.0.0.0` and IPv6 `::` hosts entries and stores the policy.
- `list` / `status` displays managed domains from the policy store (or the legacy hosts block if no store exists yet). Read-only; no Administrator rights required.
- `remove hostname [hostname ...]` removes selected managed hostnames from the store and hosts file.
- `clear` removes only the FocusGuard-managed block and stores an empty policy.
- `import <hostname-list.txt>` validates and adds plain hostname lines (blank lines and `#` comments ignored). The import is all-or-nothing and bounded to 4 MiB.
- `sync` applies the stored policy to the hosts file, repairing drift. If no policy store exists yet, it migrates the existing hosts-managed block into a store first.
- `restore` restores the last-known-good `policy.bak` after checksum validation, quarantines a corrupt current store, and resynchronizes hosts.
- `verify` checks the policy store, policy backup, app-rule store and backup, hosts block consistency, and the audit hash chain. Read-only.
- `history [1..200]` prints the most recent audit records from the live log and rotated archive (default 20). Read-only.
- Successful `add`/`remove` audit records use result `OK` when state changed and `NOCHANGE` when the domain was already present/absent.
- `self-test` runs non-privileged, non-mutating validation tests.

Example from an elevated PowerShell or Windows Terminal:

```powershell
.\FocusGuard.exe add example.com www.example.com
.\FocusGuard.exe list
.\FocusGuard.exe remove example.com
.\FocusGuard.exe verify
.\FocusGuard.exe sync
.\FocusGuard.exe restore
.\FocusGuard.exe clear
```

Changes require Administrator rights. Read-only listing does not. Domain input accepts ASCII hostnames and punycode, not Unicode labels, wildcard patterns, URLs, or paths. Hosts files do not support wildcard subdomain matching, so each hostname must be added explicitly.

## Blocking data storage

All FocusGuard blocking data lives under `%ProgramData%\FocusGuard` (resolved with the Windows Known Folder API):

| File | Owner | Purpose | Integrity / recovery |
|---|---|---|---|
| `policy.dat` | `FocusGuard.exe` | Canonical sorted blocked-domain list | Versioned header, SHA-256 over body, atomic replace, `policy.bak` last-known-good backup |
| `app-rules.dat` | `FocusGuard-AppControl.ps1` | Persistent app deny-rule catalog (rule ID, file hash, escaped file name) | Versioned header, SHA-256 over body, atomic replace, `app-rules.bak` backup, reconciled from live AppLocker policy with `-Action SyncStore` |
| `audit.log` | both tools | Hash-chained local action/blocking history | One append-only line per event with SHA-256 chain; rotates at 4 MiB to `audit.old.log` (single bounded archive) |
| `AppLockerBackups\` | AppLocker helper | Pre-change AppLocker policy XML backups | Written atomically with protected ACL |
| `policy.corrupt.dat` | `FocusGuard.exe restore` | Quarantined corrupt policy for inspection | Written only during restore |

The data directory and store files use a protected DACL: `SYSTEM` and `Administrators` have full control; `Users` have read/execute only. Standard users can list status but cannot modify policy, app rules, backups, or audit data. Writes are rejected if the data directory, store files, backups, or audit logs are reparse points or fail integrity checks. Policy updates roll back both `policy.dat` and `policy.bak` to their prior contents if the hosts update fails; `verify` detects store/hosts mismatch and `sync` repairs it.

The audit log is verified as a full hash chain before every C++ append; corrupt, out-of-sequence, or unterminated logs are refused until repaired or explicitly archived by an administrator. The PowerShell helper also validates the last record's hash and linkage before appending and refuses corrupt/unterminated logs. Rotation keeps one bounded `audit.old.log`, so older history beyond that single archive is intentionally discarded.

The app-rule store is an inventory/audit cache, not the enforcement source: AppLocker's local policy remains authoritative. Rule IDs must be canonical lowercase GUIDs and duplicate IDs are rejected. `Block` and `Unblock` update the store inside the same verification block, so a store write failure restores the previous AppLocker policy. `FocusGuard-AppControl.ps1 -Action SyncStore` rebuilds the store from current FocusGuard-managed AppLocker rules.

Integrity checks are SHA-256 checksums and a hash chain, not digital signatures. They detect accidental corruption and casual tampering; a local administrator can still replace or delete the files, rewrite history, or alter enforcement. The audit log is tamper-evident, not tamper-proof.

## Write-safety and security hardening

- Reads the Windows hosts file from the system Windows directory and rejects reparse points.
- Refuses to proceed if FocusGuard markers are malformed, duplicated, asymmetric, contain unexpected tokens/lines, or are not canonical valid hostnames.
- Rewrites only its managed section; other hosts-file content is preserved byte-for-byte.
- Rejects hosts files containing NUL bytes (for example UTF-16 files) rather than appending ASCII text into an incompatible encoding.
- Uses random temporary file names in the same directory, flushes, and replaces atomically with `ReplaceFileW`/`MoveFileExW`.
- Uses named mutexes to serialize policy/store/hosts mutations and audit appends.
- Flushes the Windows DNS resolver cache when the resolver API is available.
- Rejects numeric/IP-like hostnames, single-label names, empty labels, overlong labels, wildcards, URL paths, and Unicode.
- Does not create hidden services, scheduled tasks, drivers, startup entries, or network connections.

## Known bypasses and limitations

This is hosts-file domain blocking, not comprehensive traffic filtering. It can be bypassed by:
- DNS-over-HTTPS or other application-controlled resolvers;
- VPNs, proxies, tunnels, direct IP connections, or cached resolver state;
- applications that ignore the system hosts resolution path;
- existing browser connections that were established before a rule was added;
- a local administrator, who can edit or delete FocusGuard's store, hosts block, and logs.

A hosts file maps hostnames; it does not enforce URL paths, page content, or per-browser policy. It does not block app execution. App execution is addressed separately by the opt-in AppLocker helper below. A dependable launch-denial feature should use a carefully managed Windows application-control policy such as WDAC or AppLocker, subject to the Windows edition, policy deployment, signing, and administrator constraints. A process-killing loop is deliberately not presented as equivalent to launch prevention.

## Build and memory validation

The GitHub Actions workflow uses a Windows x64 runner and CMake/MSVC, runs `self-test`, checks read-only `verify` on a fresh host, and uploads an artifact. File size is not RAM usage. The under-15-MB resident-memory target is **not yet measured or guaranteed** for this upgraded build. Measure private bytes, working set, and peak memory on Windows with a declared Windows build, policy size, and idle/active workload before making a performance claim. Earlier CI idle-probe numbers in the project history apply only to the earlier build and must be re-measured.

## Safety

This is unsigned development software, not a production security product. Test in a disposable Windows VM first. Keep an administrator recovery route. The user remains responsible for Windows firewall, DNS, network, and hosts-file configuration. Do not use strict enforcement that prevents emergency access or system recovery.

## Application-blocking companion

Application launch blocking is prototyped separately in [the AppLocker helper](APP-CONTROL-APPLOCKER.md), source at `scripts/FocusGuard-AppControl.ps1`. It is not called by the C++ executable yet and is available only when the local EXE AppLocker collection is already enforced with the Application Identity service running. Read its prerequisites and safety limits before use. The helper now stores managed app rules in `app-rules.dat` and appends `BLOCK_APP`, `UNBLOCK_APP`, and `SYNC_APP_STORE` events to the shared `audit.log`.
