# Memory and performance budget

## The 15 MB requirement needs a boundary

A target of less than 15 MB RAM for the **entire product** (UI + service + driver + runtime + caches) is not a responsible promise before implementation and measurement. Kernel pool, mapped pages, shared libraries, and working-set trimming complicate simple process totals.

Treat 15 MB as an aspirational budget for the always-on **user-mode enforcement core**, measured separately from UI and kernel allocations. Publish both private bytes and working set; report peak and steady-state.

## Proposed budget (hypothesis, not measurement)

| Component | Budget hypothesis |
|---|---:|
| Service code/data + policy index | 5 MB |
| IPC buffers and bounded event queue | 1 MB |
| Domain rule index / hot cache | 4 MB |
| Runtime overhead / allocator slack | 3 MB |
| Reserve | 2 MB |
| **Core total target** | **15 MB** |

Large blocklists can exceed this budget. Use compact normalized suffix structures, memory-mapped read-only datasets only after measurement, bounded LRU caches, and avoid retaining raw event histories. UI memory is excluded and must be reported separately.

## Measurement protocol

- Record Windows edition/build, architecture, CPU, RAM, policy-set size, number of active filters, and build configuration.
- Measure idle, active focus session, policy reload, burst traffic, sleep/resume, network switch, and long-duration soak.
- Use Windows Performance Recorder/Analyzer, Process Explorer, Performance Monitor, and driver pool counters as appropriate.
- Report private working set, working set, private bytes, commit size, nonpaged/paged pool attributable to driver, CPU, context switches, and p50/p95/p99 decision latency.
- Repeat at least five runs; report median and worst observed peak.
- Include cold start and steady-state; do not use memory trimming as a way to disguise actual allocation.
- Verify no unbounded growth under repeated policy updates and connection churn.

## Performance acceptance gates

- No blocking decision on the UI thread.
- Bounded queues and backpressure; drop diagnostics before enforcement state.
- Policy reload is atomic; no interval with unintended allow-all.
- Benchmark domain lookup at 10k, 100k, and 1M rules.
- Stress IPv4/IPv6, TCP/UDP, QUIC, DNS cache, high connection churn, and concurrent app launches.

## Initial measured datapoint

On 2026-12-28, a single x64 Release build on a GitHub-hosted Windows runner recorded **3.89 MiB peak working set** and **0.74 MiB peak private bytes** during a 15-second idle probe. The executable was 306,688 bytes. Its self-test passed. This validates only a small idle command-line process on that runner; it does not validate sustained enforcement, large rulesets, or a future service + UI + kernel-filter total. Keep the 15 MB target open until repeated laptop and load tests are complete.
