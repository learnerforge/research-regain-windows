# Regain-inspired Windows Focus Guard — Research

This repository is an independent, evidence-led research and engineering plan for a free Windows application providing strict website blocking, application blocking, and focus enforcement.

**Status:** early prototype. The native Windows hosts-file MVP (`src/focusguard.cpp`) and opt-in AppLocker helper (`scripts/FocusGuard-AppControl.ps1`) are unsigned development software, not production security products and not independently security-validated. The wider service/driver/UI architecture remains research and design only.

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

The first native Windows prototype and build instructions are in [docs/WINDOWS-MVP.md](docs/WINDOWS-MVP.md). Source: `src/focusguard.cpp`. The executable is built by `.github/workflows/build-windows.yml`. The C++ executable implements hosts-file domain rules only. Application blocking is supplied separately by the opt-in AppLocker helper below and is not yet integrated into the executable's command menu. Earlier CI idle-probe numbers (3.86 MiB working set / 0.75 MiB private bytes) apply to an earlier build only; representative workload, upgraded-build, and laptop measurements remain open.

### Blocking data store and security hardening

The native MVP now stores all blocking data under `%ProgramData%\FocusGuard` with a protected ACL (`SYSTEM`/`Administrators` full control, `Users` read/execute only):

- `policy.dat` — canonical blocked-domain policy with SHA-256 integrity check, atomic replace, and `policy.bak` last-known-good backup.
- `app-rules.dat` — persistent app deny-rule catalog maintained by the AppLocker helper with the same checksum/backup approach.
- `audit.log` — shared hash-chained local audit trail (`audit.old.log` bounded archive after 4 MiB).
- `AppLockerBackups\` — pre-change AppLocker policy backups.

New commands: `import`, `sync`, `restore`, `verify`, `history`. Hosts parsing is strict (rejects malformed/duplicated/asymmetric markers, unexpected entries, and UTF-16/NUL-corrupted files), writes reject reparse points, mutations are serialized with named mutexes, and store/backup changes roll back if the hosts write fails. The audit log verifies its chain before appending, refuses corrupt or unterminated logs, and `history` includes the rotated archive. Run `FocusGuard.exe verify` to check policy/app stores and backups, hosts consistency, and the audit chain. Integrity checks are checksums/hash chain, not signatures; a local administrator can still tamper with policy or logs. See [docs/WINDOWS-MVP.md](docs/WINDOWS-MVP.md).

## Application blocking stage

An opt-in AppLocker companion helper is included in `scripts/FocusGuard-AppControl.ps1`. Read [the AppLocker integration guide](docs/APP-CONTROL-APPLOCKER.md) before using it. It can preview, add, list, and remove per-user hash-based EXE deny rules, but only when a local EXE AppLocker collection is already enforced and the Application Identity service is already running with automatic startup. It refuses domain-joined devices and does not enable AppLocker, change service startup, or construct a broad allow-list.

The helper is a one-shot Windows PowerShell 5.1 tool, not a resident process. It does not yet provide a graphical application-blocking UI or cover packaged apps, scripts, installers, DLLs, or already-running processes. Block/Unblock now also persist managed rules to `app-rules.dat` (with `app-rules.bak`) and append hash-chained audit records to the shared `audit.log`; `-Action SyncStore` rebuilds the catalog from live AppLocker policy.
