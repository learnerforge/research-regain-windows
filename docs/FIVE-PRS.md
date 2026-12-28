# Exactly five pull requests

The repository is initialized on `main`. These five PRs are the planned delivery sequence. Do not claim they exist until branches, commits, and PRs have actually been created.

## PR 1 — Evidence baseline and research scope
**Branch:** `research/evidence-baseline`  
**Files:** README, docs index, scope ledger, public product observations, source register.  
**Acceptance:** Every Regain-specific statement has evidence status; unknown internals are explicitly unknown.

## PR 2 — Windows enforcement architecture
**Branch:** `research/windows-architecture`  
**Files:** architecture, WFP/app-control analysis, state machine, IPC and data-flow diagrams.  
**Acceptance:** Domain vs URL semantics, IPv4/IPv6, DNS, VPN/proxy/DoH limitations, and OS edition constraints documented.

## PR 3 — Threat model and safety
**Branch:** `research/security-safety`  
**Files:** STRIDE, hazard register, privilege boundaries, recovery/uninstall, update security.  
**Acceptance:** Admin/kernel threat boundaries explicit; no unrecoverable lock-in; recovery drill specified.

## PR 4 — Performance and validation
**Branch:** `research/performance-validation`  
**Files:** memory budget, benchmark protocol, test matrix, measurement templates.  
**Acceptance:** 15 MB target defined by measurement boundary; no unsupported performance claim.

## PR 5 — Roadmap and traceability
**Branch:** `research/implementation-roadmap`  
**Files:** ADRs, roadmap, requirements traceability, release gates, contribution guidance.  
**Acceptance:** Every requirement maps to design and test; dependencies, signing, licensing, and release risks listed.

## Merge policy

One topic per PR, reviewable diffs, no generated binaries, no secrets, and no unverified claims. Require CI markdown/link checks and security review for any future privileged code. PRs should remain drafts until their acceptance criteria are met.
