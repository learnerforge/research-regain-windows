# Regain-inspired Windows Focus Guard — Research

This repository is an independent, evidence-led research and engineering plan for a free Windows application providing strict website blocking, application blocking, and focus enforcement.

**Status:** research and design only. No Windows enforcement engine is implemented or security-validated yet.

Start with [the research index](docs/README.md). The documentation explicitly separates verified public facts, inferences, unknowns, and proposed designs. It does not claim access to Regain's private source code or internal telemetry.

## Goals

- Free-to-use Windows implementation with auditable architecture.
- Strict, fail-safe website and application blocking.
- Privacy by default: local policy, no telemetry by default, minimal network traffic.
- A measured low-memory core; the aspirational 15 MB target is not a promise for the complete Windows service, driver, UI, and runtime.
- Safe recovery, transparent administration, and clear limits against determined local administrators.

## Research sequence

Five reviewable pull requests are planned:

1. Evidence baseline, scope, and research index.
2. Windows enforcement architecture and data-flow design.
3. Threat model, security controls, and recovery safety.
4. Performance, memory budget, validation, and test strategy.
5. Implementation roadmap, ADRs, operations, and final traceability.

No PR should be merged without review and validation.