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

## Native Windows MVP

The first native Windows prototype and build instructions are in [docs/WINDOWS-MVP.md](docs/WINDOWS-MVP.md). Source: `src/focusguard.cpp`. The executable is built by `.github/workflows/build-windows.yml`. The C++ executable implements hosts-file domain rules only. Application blocking is supplied separately by the opt-in AppLocker helper below and is not yet integrated into the executable's command menu. The latest single Windows CI idle probe measured 3.86 MiB working set / 0.75 MiB private bytes; representative workload and laptop measurements remain open.

## Application blocking stage

An opt-in AppLocker companion helper is included in `scripts/FocusGuard-AppControl.ps1`. Read [the AppLocker integration guide](docs/APP-CONTROL-APPLOCKER.md) before using it. It can preview, add, list, and remove per-user hash-based EXE deny rules, but only when a local EXE AppLocker collection is already enforced and the Application Identity service is already running with automatic startup. It refuses domain-joined devices and does not enable AppLocker, change service startup, or construct a broad allow-list.

The helper is a one-shot Windows PowerShell 5.1 tool, not a resident process. It does not yet provide a graphical application-blocking UI or cover packaged apps, scripts, installers, DLLs, or already-running processes.

## Adult-content domain blocking

FocusGuard now has an opt-in adult-domain feed updater. It downloads the curated HaGeZi NSFW list over HTTPS, validates the feed, and writes the domains into a separate marked section of the Windows hosts file. Read [the adult-blocking guide](docs/ADULT-BLOCKLIST.md) and [the security posture](docs/SECURITY-POSTURE.md) before use.

From an Administrator Windows Terminal:
```powershell
.\FocusGuard.exe adult validate
.\FocusGuard.exe adult update
.\FocusGuard.exe adult status
.\FocusGuard.exe adult remove
```

The inspected upstream feed version listed 314,143 domain entries. This is not an exhaustive list of all adult websites. Hosts-file filtering can be bypassed by DoH, VPNs, proxies, direct IP connections, and applications that do not use the system resolver. Updating is manual. The updater streams the list and backs up the existing hosts file before replacing it.
