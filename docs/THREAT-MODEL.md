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

## Security testing

Threat-model review, static analysis, fuzzing of IPC/policy parsers, Windows Defender Application Control compatibility tests, Driver Verifier for any driver, WFP stress tests, privilege-boundary tests, update signature negative tests, and independent review before release.
