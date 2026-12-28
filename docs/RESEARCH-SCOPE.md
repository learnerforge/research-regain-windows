# Research scope and evidence ledger

**Research date:** 2026-12-28  
**Target:** independent, free Windows focus and blocking utility inspired by user-visible Regain features.  
**Boundary:** lawful public-source research and authorized testing only. No access-control bypass, credential extraction, private API probing, decompilation of protected components, or reuse of proprietary code/assets.

## Questions to answer

1. Which Regain features are publicly documented and observable?
2. What Windows primitives can enforce domain and process restrictions?
3. Which bypasses remain possible under standard-user, administrator, and kernel-compromise threat models?
4. Can the enforcement core remain below 15 MB resident memory, and under which measurement boundary?
5. What network data is required, transmitted, retained, and exposed?
6. How can strict mode resist accidental disablement without creating an unrecoverable or coercive device state?

## Evidence ledger

| Claim | Classification | Evidence / caveat |
|---|---|---|
| A Google Play listing exists at the supplied package URL | Verified from supplied URL | Listing metadata and current feature text must be captured and dated during research. |
| Regain's internal architecture, network protocol, storage schema, and anti-tamper implementation | Unknown | Public listing does not establish internals. |
| Windows Filtering Platform (WFP) is a Windows network filtering platform | Verified platform fact | Microsoft documentation: https://learn.microsoft.com/windows-hardware/drivers/network/windows-filtering-platform |
| A 15 MB total application footprint is achievable | Unverified | Must measure service, UI, drivers, runtime, and peak working set separately. |
| A WFP callout driver plus service is a candidate architecture | Proposal | Requires driver signing, code review, compatibility and operational testing. |

## Research protocol

- Record URL, publisher, publication/update date, access date, exact observation, and confidence.
- Prefer vendor documentation, Microsoft Learn, standards, source repositories, and reproducible experiments.
- For every app behavior, distinguish listing claims from hands-on observations.
- Do not infer that absence of a feature from marketing copy proves absence in the product.
- Record app version, Windows build, test account privileges, network conditions, and reproduction steps.
- Never transmit user browsing history or process lists to a research service.

## Acceptance criteria

- Each major design choice has an ADR and a testable rationale.
- Each security claim names its attacker capability and residual risk.
- Each performance claim names the metric, measurement tool, build, duration, and load.
- No claim of complete bypass prevention or administrator-proof enforcement.
