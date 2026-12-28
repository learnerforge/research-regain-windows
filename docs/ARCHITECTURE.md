# Proposed Windows architecture

**Status:** proposal; no enforcement implementation exists yet.

## Goals and trust boundaries

- Local-first policy engine; no account or cloud service required for core blocking.
- Separate unprivileged UI from privileged enforcement service.
- Use documented Windows security boundaries; minimize privileged code.
- Policy changes are authenticated, authorized, versioned, and auditable locally.
- Explicit recovery path prevents a focus tool from permanently denying access to the machine.

## Component diagram

```mermaid
flowchart TB
  User[User] --> UI[Unprivileged UI]
  UI --> IPC[Authenticated local IPC]
  IPC --> Svc[Windows service: policy + orchestration]
  Svc --> Store[(ACL-protected local policy store)]
  Svc --> WFP[WFP filtering provider / callout]
  Svc --> AppCtl[Application control adapter]
  WFP --> Net[Network stack]
  AppCtl --> Proc[Process creation / application control]
  Svc --> Audit[Local bounded audit log]
  Admin[Administrator / recovery operator] --> Recovery[Documented recovery workflow]
  Recovery --> Svc
```

## Component responsibilities

| Component | Privilege | Responsibility | Security constraint |
|---|---|---|---|
| UI | Standard user | Session setup, status, explain blocks | Never trusted to enforce policy |
| Service | LocalService or narrowly scoped service identity where feasible | Validate policy, manage session state, coordinate adapters | No arbitrary command execution; strict IPC ACL |
| Policy store | Service-writable ACL | Signed/versioned policy records, atomic updates | Reject malformed, stale, oversized data |
| WFP adapter | Kernel component only if required | Enforce network policy at selected layers | Keep kernel code minimal; driver signing and verifier |
| App-control adapter | Depends on selected mechanism | Restrict executable launch | Prefer supported OS policy mechanisms over brittle process-kill loops |
| Recovery | Administrator-mediated | Restore service/network access | Documented, logged, tested; no hidden persistence |

## Website enforcement strategy

Candidate layers:
1. WFP filtering at appropriate ALE layers for process-aware and connection-aware enforcement.
2. DNS policy for name resolution assistance, not as the sole security boundary.
3. Optional browser-specific integration only where documented and supportable.

WFP can filter network flows but domain attribution is not universally reliable after DNS caching, encrypted DNS, shared hosting, proxies, QUIC, VPN tunnels, and direct-IP connections. TLS SNI is not a universal answer and encrypted ClientHello further limits hostname visibility. Define policy semantics precisely: domain block, IP block, app+domain block, or browser URL path block are different capabilities.

## Application blocking strategy

Evaluate Windows Defender Application Control (WDAC), AppLocker, Software Restriction Policies (legacy), and controlled service-side launch restrictions. WDAC/AppLocker policy deployment has edition, configuration, signing, and administrative implications. A user-mode watcher that terminates processes after launch is race-prone and not equivalent to launch prevention.

## Strict-mode state machine

```mermaid
stateDiagram-v2
  [*] --> Idle
  Idle --> Preparing: user starts session
  Preparing --> Active: policy validated + enforcement confirmed
  Preparing --> FailedSafe: enforcement setup fails
  Active --> Paused: explicitly permitted pause
  Paused --> Active: resume
  Active --> Expired: monotonic deadline reached
  Active --> Recovery: authenticated recovery request
  FailedSafe --> Recovery: operator action
  Expired --> Idle: policy cleanup verified
  Recovery --> Idle: baseline restored and verified
```

A strict session should never be represented as active until all required enforcement adapters report healthy. Use monotonic time for durations; persist wall-clock metadata only for display and audit.

## IPC and policy

- Prefer named pipes with explicit DACLs, client identity checks, message framing, bounded message sizes, and request authorization.
- Reject unknown fields and unsupported policy versions.
- Avoid shell invocation; use typed API calls.
- Use atomic write/rename and durable state transitions.
- Treat UI text, imported blocklists, and IPC payloads as untrusted input.
