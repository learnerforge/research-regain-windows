# Validation and test plan

## Test matrix

| Area | Cases | Pass condition |
|---|---|---|
| Network | IPv4, IPv6, TCP, UDP, QUIC, direct IP | Documented policy behavior consistent |
| DNS | System resolver, alternate resolver, DoH, cache, hosts file | Limitations accurately detected and documented |
| Tunnels | VPN, proxy, split tunnel, Tor-like routing | No unsupported guarantee; behavior measured |
| Browser | Edge, Chrome, Firefox, other installed browsers | Domain policy behavior reproducible; URL-path claims excluded unless extension exists |
| App control | Signed/unsigned, renamed binary, child process, packaged app | Identity policy cannot be trivially bypassed within declared threat model |
| Lifecycle | Boot, logon, sleep/resume, fast startup, service restart | Filters reconcile safely; no stale state |
| Strict session | Clock changes, daylight saving, reboot, crash | Monotonic duration semantics and recovery hold |
| Security | IPC fuzz, malformed policy, ACL abuse, update tamper | No crash, privilege escalation, or silent policy corruption |
| Recovery | Partial install, bad update, driver failure, uninstall | Product-owned filters removed; network baseline restored |
| Performance | 10k/100k/1M rules, churn, soak | Memory and latency meet published measured thresholds |
| Accessibility | Screen readers, assistive apps, keyboard-only UI | Core accessibility software remains usable |

## Release gates

1. Requirements and threat model reviewed.
2. No known critical/high security defects.
3. Recovery and uninstall drill passed on clean VM snapshots.
4. Driver signing and supported Windows-version matrix documented.
5. WFP and application-control behavior tested on all declared Windows editions.
6. Privacy review confirms no unexpected network transfer.
7. Performance results include raw methodology and build identifiers.
8. Independent security review for privileged components.

## Suggested tools

Microsoft Windows Performance Recorder/Analyzer, Windows Driver Kit, Driver Verifier, Application Verifier, WinDbg, ETW, Windows Event Viewer, static analysis, fuzzing harnesses, and isolated Hyper-V test VMs.
