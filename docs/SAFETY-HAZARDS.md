# Safety hazards, failure modes, and recovery

## Hazard register

| ID | Hazard | Severity | Detection | Required control |
|---|---|---:|---|---|
| H-01 | WFP filter accidentally blocks all traffic | Critical | Connectivity health check | Staged filters, allowlisted recovery path, rollback |
| H-02 | DNS policy blocks captive portal / resolver | High | Network transition tests | Explicit resolver/captive portal handling |
| H-03 | Driver/service crash leaves stale filters | Critical | Service health + WFP enumeration | Startup reconciliation and safe cleanup |
| H-04 | User cannot end a strict session | High | Recovery drill | Documented administrator recovery |
| H-05 | Clock change extends/shortens session | Medium | Time-shift tests | Monotonic clock for active duration |
| H-06 | Update poisoning or rollback | High | Signature/freshness failure | Signed manifests, anti-rollback metadata |
| H-07 | IPv6 bypasses IPv4-only policy | High | Dual-stack test | Equivalent IPv4/IPv6 policy coverage |
| H-08 | VPN/proxy/DoH bypasses domain rules | High | Controlled bypass matrix | Clearly scoped guarantees; no false assurance |
| H-09 | App watcher race allows brief launch | Medium | Process-launch stress | OS-supported application control |
| H-10 | Overbroad app block breaks accessibility/security software | Critical | Compatibility suite | Protected allowlist and recovery exception |
| H-11 | Policy corruption bricks enforcement | High | Fault injection | Last-known-good policy and schema migration |
| H-12 | Log captures sensitive data | High | Privacy review | Data minimization, bounded retention |

## Recovery architecture

```mermaid
flowchart TD
  Detect[Failure detected] --> Classify{Enforcement state known?}
  Classify -->|Yes| Rollback[Restore last-known-good policy]
  Classify -->|No| Safe[Disable product-owned filters only]
  Rollback --> Verify[Verify baseline connectivity]
  Safe --> Verify
  Verify -->|Pass| Report[Show recovery result]
  Verify -->|Fail| Admin[Documented elevated recovery procedure]
  Admin --> Verify
```

Recovery must remove only product-owned WFP provider/sublayer/filter objects. Never flush all system firewall rules or reset unrelated network configuration.

## Operational safeguards

- Do not block Windows Update, Defender, accessibility tools, password managers, emergency services, or system recovery.
- Protect local loopback, DHCP, DNS required for recovery, and network bootstrap flows according to a reviewed policy.
- Detect network profile changes and revalidate assumptions.
- Provide a signed, offline recovery utility or documented Windows Safe Mode procedure only after security review.
- Test uninstall after interrupted upgrades, service crashes, and partially applied policies.
- Explain administrator privilege requirements before applying them.
