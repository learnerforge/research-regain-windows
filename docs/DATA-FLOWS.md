# Network, data-flow, and privacy model

## Core principle

Blocking should operate locally. A normal session should not need to upload browsing history, process names, domain requests, or focus schedules. Remote blocklist updates are optional and should be disabled or user-configurable; pin versions and verify signatures if enabled.

## Data-flow diagram

```mermaid
flowchart LR
  U[User policy input] --> V[Local validation]
  V --> P[(Encrypted or ACL-protected local policy)]
  P --> S[Privileged service]
  S --> W[WFP enforcement]
  W --> C[Connection decision]
  S --> L[(Bounded local event log)]
  R[Optional signed list source] --> T[TLS transport]
  T --> Sig[Signature + freshness validation]
  Sig --> V
```

## Data inventory

| Data | Purpose | Default location | Network transfer |
|---|---|---|---|
| Domain rules | Blocking decisions | `%ProgramData%\FocusGuard\policy.dat` (+ `policy.bak`) | None |
| Executable identity rules | App restrictions | `%ProgramData%\FocusGuard\app-rules.dat` (+ `app-rules.bak`) | None |
| AppLocker policy backups | Recovery before app-rule changes | `%ProgramData%\FocusGuard\AppLockerBackups\` | None |
| Session start/deadline | Session lifecycle | Local state | None |
| Block/policy events | User feedback / diagnostics / audit | `%ProgramData%\FocusGuard\audit.log` (+ bounded `audit.old.log`) | None by default |
| Update metadata | Optional blocklist refresh | Memory / cache | Only if enabled |
| Crash diagnostics | Debugging | Local opt-in export | None by default |

The current native MVP implements the local policy, app-rule, backup, and audit stores above. Store files have a protected ACL (`SYSTEM`/`Administrators` full control, `Users` read/execute) and SHA-256 integrity checks; policy/app-rule updates are atomic with last-known-good backups. Audit records are hash-chained and rotate to one bounded archive at 4 MiB. These controls are not signatures: a local administrator can still modify or delete local data.

## Data minimization controls

- No telemetry by default; no analytics SDK.
- Do not collect full URLs when a domain decision suffices.
- Do not persist process command lines, document paths, or user content.
- Local logs have size caps, retention limits, and a clear operation. The MVP audit log caps the live file at 4 MiB and keeps one rotated archive; `history` is read-only, bounded to 200 records, and includes the rotated archive. Appends verify chain integrity first and refuse corrupt or unterminated logs.
- Blocking-policy files reject reparse points, oversized input, duplicate/malformed records, and checksum failures. Writes occur only in the protected `%ProgramData%\FocusGuard` directory with atomic replacement and rollback on hosts failure.
- Exported diagnostics are previewed and scrubbed before user-initiated sharing.
- HTTPS alone does not authenticate a blocklist's publisher; verify a detached signature rooted in a pinned public key.
- Do not put secrets in logs, command-line arguments, crash dumps, or repository files.

## Network transfer analysis checklist

For every outbound request record: destination hostname, IP family, port, protocol, initiating component, trigger, bytes sent/received, TLS certificate validation, signature validation, retry behavior, timeout, proxy behavior, and retention. Capture with Windows Firewall logging, ETW/WFP diagnostics, and a controlled test network. Do not intercept unrelated user TLS traffic.

## Live blocking semantics

A block decision may happen at DNS resolution, connect authorization, packet/flow processing, or browser request time. These are not interchangeable:
- DNS blocking cannot reliably stop cached records, hard-coded IPs, or alternate resolvers.
- Connect-layer filtering can deny network connections but may lack URL path visibility.
- Browser extensions can see URL-level requests but do not cover non-browser applications or all browsers.
- VPN/proxy tunnels may expose only the outer tunnel to host filtering.
- Existing established connections may need explicit flow teardown; policy update semantics must define whether they are terminated immediately.
