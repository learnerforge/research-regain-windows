# Architecture decision records

## ADR-001: Local-first operation

**Status:** Proposed  
**Decision:** Core enforcement and policy storage work offline. No account or telemetry is required.  
**Rationale:** Reduces data exposure, dependency failures, and network complexity.  
**Consequences:** Blocklist updates need a safe optional update channel.

## ADR-002: Separate UI and privileged service

**Status:** Proposed  
**Decision:** Keep UI unprivileged; expose a narrow authenticated IPC interface to a service.  
**Rationale:** Reduces privileged attack surface and prevents UI compromise from directly becoming kernel/service compromise.  
**Consequences:** IPC authorization, lifecycle, and recovery need careful design.

## ADR-003: WFP as a candidate network enforcement layer

**Status:** Proposed  
**Decision:** Evaluate WFP before relying on hosts-file or DNS-only blocking.  
**Rationale:** WFP provides documented network filtering layers and flow controls.  
**Consequences:** Driver complexity, signing, compatibility, and domain attribution limitations must be addressed.

## ADR-004: Do not equate domain blocking with URL blocking

**Status:** Proposed  
**Decision:** Product claims distinguish domain, IP, process, and full-URL/path enforcement.  
**Rationale:** Encrypted transport and browser architecture constrain host visibility.  
**Consequences:** Browser-level URL filtering requires separately scoped integrations.

## ADR-005: Transparent recoverability over administrator-proof lock-in

**Status:** Proposed  
**Decision:** Strict mode resists casual changes but preserves documented administrator recovery.  
**Rationale:** Prevents accidental network lockout and unsafe persistence.  
**Consequences:** A determined local administrator remains able to defeat enforcement.

## ADR-006: Measure the 15 MB target

**Status:** Proposed  
**Decision:** Apply the target to the user-mode core first; publish UI, service, driver pool, and peak totals separately.  
**Rationale:** Working set and kernel allocations are not captured by a single process number.  
**Consequences:** Benchmarks are a release artifact, not a marketing assertion.
