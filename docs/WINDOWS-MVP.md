# Windows native MVP: FocusGuard

**Status:** early prototype; builds are not yet verified until the Windows Actions runner completes.

## What the executable does

`FocusGuard.exe` is a native x64 C++ console program. It manages a dedicated, clearly marked block in the Windows hosts file:

- `add hostname [hostname ...]` adds IPv4 `0.0.0.0` and IPv6 `::` entries.
- `list` / `status` displays entries managed by FocusGuard.
- `remove hostname [hostname ...]` removes selected managed hostnames.
- `clear` removes only the FocusGuard-managed block.
- `self-test` runs non-privileged validation tests.

Example from an elevated PowerShell or Windows Terminal:

```powershell
.\FocusGuard.exe add example.com www.example.com
.\FocusGuard.exe list
.\FocusGuard.exe remove example.com
.\FocusGuard.exe clear
```

Changes require Administrator rights. Read-only listing does not. Domain input accepts ASCII hostnames and punycode, not Unicode labels, wildcard patterns, URLs, or paths. Hosts files do not support wildcard subdomain matching, so each hostname must be added explicitly.

## Write-safety behavior

- Reads the Windows hosts file from the system Windows directory.
- Refuses to proceed if FocusGuard markers are malformed or duplicated.
- Rewrites only its managed section; other hosts-file content is preserved.
- Writes a temporary file, flushes it, and uses `ReplaceFileW` for replacement.
- Flushes the Windows DNS resolver cache when the resolver API is available.
- Does not create hidden services, scheduled tasks, drivers, startup entries, or network connections.

## Known bypasses and limitations

This is hosts-file domain blocking, not comprehensive traffic filtering. It can be bypassed by:
- DNS-over-HTTPS or other application-controlled resolvers;
- VPNs, proxies, tunnels, direct IP connections, or cached resolver state;
- applications that ignore the system hosts resolution path;
- existing browser connections that were established before a rule was added.

A hosts file maps hostnames; it does not enforce URL paths, page content, or per-browser policy. It does not block app execution. No application-blocking code is included in this build. A dependable launch-denial feature should use a carefully managed Windows application-control policy such as WDAC or AppLocker, subject to the Windows edition, policy deployment, signing, and administrator constraints. A process-killing loop is deliberately not presented as equivalent to launch prevention.

## Build and memory validation

The GitHub Actions workflow uses a Windows x64 runner and CMake/MSVC, runs `self-test`, and uploads an artifact. File size is not RAM usage. The under-15-MB resident-memory target is **not yet measured or guaranteed**. Measure private bytes, working set, and peak memory on Windows with a declared Windows build, policy size, and idle/active workload before making a performance claim.

## Safety

This is unsigned development software, not a production security product. Test in a disposable Windows VM first. Keep an administrator recovery route. The user remains responsible for Windows firewall, DNS, network, and hosts-file configuration. Do not use strict enforcement that prevents emergency access or system recovery.

## First Windows CI measurement (2026-12-28)

The x64 Release build compiled and its self-test passed on a GitHub-hosted Windows runner. The 15-second idle probe recorded:

| Metric | Observed value |
|---|---:|
| Peak process working set | 3.88 MiB |
| Peak private bytes | 0.75 MiB |
| Executable file size | 306,688 bytes |

This is a single CI observation of the idle probe process, not a representative stress test or a guarantee for all PCs. The next validation must measure repeated runs, actual hosts-file operations, larger domain sets, and long-duration operation on supported Windows laptop builds. The executable has no always-on service in this MVP, so these figures must not be generalized to a future full product.

## Application-blocking companion

Application launch blocking is now prototyped separately in [the AppLocker helper](APP-CONTROL-APPLOCKER.md), source at `scripts/FocusGuard-AppControl.ps1`. It is not called by the C++ executable yet and is available only when the local EXE AppLocker collection is already enforced with the Application Identity service running. Read its prerequisites and safety limits before use.

## Curated adult-domain feed

The native executable also supports `adult validate`, `adult update`, `adult status`, `adult remove`, and `adult self-test`. It uses the HaGeZi NSFW feed, validates only strict domain rules, downloads from a fixed HTTPS source, and streams the hosts-file update. See [Adult-content domain blocking](ADULT-BLOCKLIST.md) for source, licensing, limitations, and recovery. A complete list of every adult website cannot be guaranteed.
