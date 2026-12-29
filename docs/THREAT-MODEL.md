# Threat model and security controls

## Assets

- Availability and integrity of the user's network connectivity.
- Integrity of blocking policy and strict-session state.
- Confidentiality of browsing/app-usage metadata.
- Integrity of the privileged service, driver, update channel, and recovery process.

## Attacker profiles

| Attacker | Capability | Security objective |
|---|---|---|
| Distracted user | Can close UI, change browser, use alternate DNS | Resist casual bypass |
| Standard local user | Can modify own files/settings, start permitted apps | Prevent policy tampering within documented boundary |
| Local administrator | Can stop services, change firewall, alter boot/policy | Cannot honestly promise resistance to a determined administrator |
| Malware in user context | Can manipulate user processes and IPC attempts | Contain privilege escalation and policy corruption |
| Kernel-level malware | Can tamper with OS enforcement | Out of scope for reliable self-protection |
| Network adversary | Controls hostile Wi-Fi/DNS/proxy | Preserve TLS validation; avoid leaking policy data |
| Malicious update source | Serves tampered/stale rules | Reject unsigned, replayed, or malformed updates |

## STRIDE worksheet

| Threat | Example | Mitigation | Residual risk |
|---|---|---|---|
| Spoofing | Fake UI sends policy command | Pipe ACL + client token validation | Admin can impersonate/replace components |
| Tampering | Modify local rules | ACLs, integrity checks, atomic updates | Admin/kernel attacker |
| Repudiation | Deny a policy change | Bounded local audit trail | Logs can be altered by admin |
| Information disclosure | Leak domains to cloud | Local-first, no telemetry | Optional list source sees update request metadata |
| Denial of service | Corrupt policy disables network | Last-known-good policy + recovery | OS/driver failure |
| Elevation of privilege | IPC parser exploit | Minimal service API, fuzzing, least privilege | Unknown implementation bugs |

## Security requirements

- S-01: UI runs unprivileged.
- S-02: Service exposes only typed, allowlisted operations.
- S-03: Every IPC request is authorized against caller identity and policy state.
- S-04: All parsers have strict size/depth/count limits.
- S-05: Updates are signed, versioned, freshness-checked, and rollback-aware.
- S-06: Driver/service binaries are Authenticode-signed in production.
- S-07: Secure Boot / HVCI compatibility is tested; no unsupported kernel patching.
- S-08: No hidden persistence, stealth, credential collection, or security-product evasion.
- S-09: Recovery and uninstall are documented and tested before strict mode ships.
- S-10: Failures are visible; do not silently claim blocking is active if enforcement is unhealthy.

## Strict mode and anti-tamper

Use transparent friction, not covert persistence. A session may require an explicit delay or trusted recovery confirmation for user-initiated disablement. Do not make the product impossible to uninstall, suppress Task Manager, block Windows Update/security tools, or trap users in a broken network state. An administrator must retain a documented recovery route.

## Controls implemented in the native MVP

- **Protected local store:** `%ProgramData%\FocusGuard` and its files use a protected DACL (`SYSTEM`/`Administrators` full control, `Users` read/execute). Reparse points are rejected on the directory, stores, audit log, imports, and hosts-file reads/writes.
- **Integrity and recovery:** `policy.dat` and `app-rules.dat` carry versioned headers and SHA-256 checksums over canonical bodies; writes are atomic and keep a last-known-good backup (`policy.bak`, `app-rules.bak`). Corrupt stores are refused for mutation; `restore`, `verify`, and `sync` provide explicit recovery paths. Store updates roll back both current and backup policy files if the hosts update fails; reparse-point targets and backups are rejected.
- **Strict parsing:** hostnames are ASCII/punycode only, normalized and validated (no wildcard, URL, single-label, IP-like/numeric-TLD, empty/overlong label, or control characters). The hosts block requires symmetric IPv4/IPv6 entries and rejects duplicated/malformed markers, unexpected lines, and NUL/UTF-16 content. Import files are size-bounded and all-or-nothing. App-rule stores require canonical rule IDs, reject duplicates, and bound record/name sizes.
- **Serialized mutation:** named mutexes serialize policy/store/hosts changes and audit appends; temporary files use random names in the same directory, are opened exclusively, and use atomic replace with write-through.
- **Tamper-evident local audit:** `audit.log` records seq/timestamp/actor/action/target/result with a SHA-256 previous-hash chain; rotations retain one bounded `audit.old.log`. Full-chain verification runs before C++ appends and `verify` reports chain breaks; the helper validates the last record hash/linkage and refuses corrupt or unterminated logs. `history` includes the archive.
- **AppLocker helper:** app-policy backups and temporary policy XML are written inside the protected data directory instead of `%TEMP%`; the persistent app-rule catalog is updated in the same transaction as policy verification, with policy restore on store failure; `-Action SyncStore` reconciles the catalog from live AppLocker policy and records failures in the audit log.
- **Honest residual risk:** checksums and hash chains are not signatures and the software is unsigned. A local administrator can stop/alter enforcement, rewrite or delete stores and logs, and bypass hosts-file blocking; root/kernel compromise remains out of scope.

## Security testing

Threat-model review, static analysis, fuzzing of IPC/policy parsers, Windows Defender Application Control compatibility tests, Driver Verifier for any driver, WFP stress tests, privilege-boundary tests, update signature negative tests, and independent review before release. For the MVP, `FocusGuard.exe self-test`, `FocusGuard.exe verify`, and `FocusGuard-AppControl.ps1 -Action SelfTest` provide non-mutating regression coverage; real Administrator mutation/restore tests should be run on a disposable VM.
