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
| Domain rules | Blocking decisions | Local policy store | None |
| Executable identity rules | App restrictions | Local policy store | None |
| Session start/deadline | Session lifecycle | Local state | None |
| Block events | User feedback / diagnostics | Bounded local log | None by default |
| Update metadata | Optional blocklist refresh | Memory / cache | Only if enabled |
| Crash diagnostics | Debugging | Local opt-in export | None by default |

## Data minimization controls

- No telemetry by default; no analytics SDK.
- Do not collect full URLs when a domain decision suffices.
- Do not persist process command lines, document paths, or user content.
- Local logs have size caps, retention limits, and a clear operation.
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
