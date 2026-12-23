<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=500&size=28&duration=3500&pause=1200&color=F97316&center=true&vCenter=true&width=700&lines=unhide-tool.;DKOM+Hidden-Process+Detector.;Windows+x64+Console+Utility." />

<p>
  <a href="https://github.com/hatingnights/unhide-tool/actions/workflows/ci.yml">
    <img src="https://github.com/hatingnights/unhide-tool/actions/workflows/ci.yml/badge.svg" />
  </a>
  <img src="https://img.shields.io/badge/C%2B%2B-17-F97316?style=flat-square&logo=cplusplus&logoColor=white" />
  <img src="https://img.shields.io/badge/Platform-Windows%20x64-181818?style=flat-square" />
  <img src="https://img.shields.io/badge/License-MIT-5865F2?style=flat-square" />
  <a href="https://github.com/hatingnights">
    <img src="https://img.shields.io/badge/Author-hatingnights-181818?style=flat-square&logo=github" />
  </a>
</p>

</div>

<br />

## Overview

**unhide-tool** is a Windows console utility that detects processes hidden via **DKOM** (Direct Kernel Object Manipulation) by cross-checking several independent data sources that a process can appear in.

Most process-enumeration APIs read from the same kernel-linked process list. A rootkit that unlinks an `EPROCESS` entry from that list disappears from all of them at once. This tool supplements standard enumeration with channels that confirm a process's existence through entirely different paths — a direct `OpenProcess` sweep, the system handle table, and visible windows — and flags anything that's reachable through one of those but invisible to every normal enumeration API, **stably, across two separate scan passes**.

This is a fork of [coldless0x/unhide-tool](https://github.com/coldless0x/unhide-tool) — see [Fork notes](#fork-notes) below for exactly what changed and why.

> **Security Notice**: This is a user-mode tool. It does not load a kernel driver and does not perform offline memory analysis. A sophisticated kernel rootkit that hooks or filters every channel used here — including `OpenProcess` itself — may evade detection. Use it as one practical layer in a broader assessment workflow, not as a standalone guarantee of a clean system. Intended for security research, malware analysis, and system administration on systems you own or are authorized to test.

<br />

## Detection Channels

| Source | What it sees |
|--------|--------------|
| `EnumProcesses` (PSAPI) | Standard process enumeration |
| `CreateToolhelp32Snapshot` | Toolhelp process snapshot |
| `NtQuerySystemInformation` | Native kernel process list |
| PID bruteforce | `OpenProcess` + `GetProcessId` sweep across a PID range |
| `SystemExtendedHandleInformation` | PIDs referenced anywhere in the system handle table |
| `EnumWindows` | Processes that own at least one visible window |

A finding is only reported when the process is **absent from the first three (the "normal" APIs) in both of two passes** taken ~150ms apart, **and** is confirmed alive right now via a final `OpenProcess` check. This two-pass, re-verified design rejects the two common sources of false positives: a process that merely started or exited during the scan, and a transient enumeration race in one API.

### Alert Types

- **hidden (PID bruteforce)** — opens via `OpenProcess`, missing from every enumeration API
- **hidden (handle table)** — referenced in the system handle table, missing from every enumeration API
- **ghost window** — owns a window, missing from every enumeration API

<br />

## Showcase

<div align="center">
<img src="docs/images/demo.svg" alt="unhide-tool example output: clean scan, no suspicious processes" width="599" />
</div>

<br />

## Usage

```
unhide-tool.exe [options]
```

| Option | Description |
| :--- | :--- |
| `-h`, `--help` | Show help and exit |
| `-V`, `--version` | Show version and exit |
| `--json <path>` | Also write a machine-readable JSON report |
| `--delay-ms <n>` | Gap between the two scan passes, in ms (default `150`) |
| `--pid-min <n>` | Lowest PID probed by the bruteforce channel (default `8`) |
| `--pid-max <n>` | Highest PID probed by the bruteforce channel (default `65535`) |
| `--skip-bruteforce` | Skip the `OpenProcess` PID-sweep channel (faster, less thorough) |
| `--no-pause` | Don't wait for a keypress before exiting (also skipped automatically when stdin isn't a terminal, so it's safe to run from scripts/CI without this flag) |

**Exit codes:** `0` clean · `1` hidden process(es) found · `2` usage error · `3` no enumeration source returned data.

Run from an **elevated** command prompt for full handle-table visibility — the tool detects and warns when it isn't elevated, instead of silently under-reporting.

<br />

## Building

Requires CMake 3.16+ and a Windows C++17 compiler (MSVC/Visual Studio, or Clang targeting the MSVC ABI).

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build --output-on-failure -C Release
```

The binary is written to `build/Release/unhide-tool.exe` (or `build/unhide-tool.exe` with a single-config generator). Visual Studio can open this folder directly (**File → Open → Folder**) via its built-in CMake support — no `.sln`/`.vcxproj` needed.

<br />

## Architecture

The code is split so the actual classification logic has no Windows dependency and can be unit tested with synthetic data, independent of the real OS-touching collectors:

```
include/unhide/analysis.hpp   Pure classification logic (RawSnapshot -> Classification -> stable DkomHit list)
src/analysis.cpp              ^ implementation - no Windows API, no I/O
src/collectors.hpp/.cpp       Everything that touches the Windows API: the six channels, elevation check
src/scanner.hpp/.cpp          Orchestrates two collection passes + classification into one ScanResult
src/cli.hpp/.cpp              Argument parsing, help/version text, JSON rendering - also Windows-API-free
src/main.cpp                  Wires it together: banner, elevation warning, console output, exit codes
tests/test_analysis.cpp       Unit tests for the classification logic (12 cases, synthetic data)
tests/test_cli.cpp            Unit tests for argument parsing and JSON rendering (12 cases)
```

<br />

## Fork Notes

What changed from [coldless0x/unhide-tool](https://github.com/coldless0x/unhide-tool), and why:

- **Removed the string/API-name obfuscation.** Every Win32/NTDLL function name (`OpenProcess`, `CloseHandle`, `CreateToolhelp32Snapshot`, …) and every console message was previously XOR-"encrypted" with a single fixed byte and resolved at runtime via `GetProcAddress`. None of these names are secret — a disassembler recovers them from the `GetProcAddress` call sites as easily as from an import table — so this bought the tool nothing, while making a legitimate security-research tool look more like it's hiding its imports from static analysis/AV heuristics. All API calls are now statically linked under their real names; `NtQuerySystemInformation` alone is still resolved dynamically (with a plain, unobfuscated string), because it's a long-undocumented NTDLL export whose declaration availability varies across SDKs, not to hide anything.
- **Fixed a dead-code bug found while writing tests for this fork**: the `handle (hidden)` alert type could never actually fire. Its liveness check required the PID to already be a member of the exact same `live` set that defines the higher-precedence `bruteforce (hidden)` signal — so satisfying the handle-table condition always also satisfied the bruteforce one, which wins. Liveness is now checked once, uniformly, for every channel at the final decision point.
- **Split logic from I/O.** The classification rules are now pure functions over plain PID sets (`include/unhide/analysis.hpp`), independent of any Windows API — this is what makes real unit tests possible at all; the original had it all inlined into one function that called `OpenProcess` directly mid-loop.
- **Added a CLI**: `--json`, `--delay-ms`, `--pid-min`/`--pid-max`, `--skip-bruteforce`, `--no-pause`, `--help`, `--version`, plus documented exit codes for scripting. The pause-for-keypress at the end is now skipped automatically when stdin isn't a terminal, so the tool runs cleanly in CI/scripts.
- **Added an elevation check.** The tool now detects and warns when it isn't running as Administrator instead of silently seeing fewer handles.
- **Replaced raw `malloc`/`free` NT-buffer handling with `std::vector<BYTE>`**, removing a class of potential leak-on-early-return bugs (none were found in the original's specific code paths, but the pattern was fragile).
- **Replaced the Visual Studio `.sln`/`.vcxproj` with CMake**, for scriptable builds and CI; Visual Studio still opens the project directly via its CMake folder support.
- **Added 24 unit tests** (12 for the classification logic, 12 for CLI parsing/JSON rendering) and a GitHub Actions CI that builds, runs them, and additionally runs the real compiled tool once as a smoke test on every push.
- **Added `--json`** machine-readable output for integration into other tooling/scripts.

The underlying detection methodology — the six channels and the two-pass stability check — is unchanged; that part of the original design was sound and is the whole value of this tool.

<br />

## Limitations

This is a user-mode tool. It does not load a kernel driver and does not perform offline memory analysis. A kernel rootkit sophisticated enough to hook or filter every channel used here — including `OpenProcess` itself — can evade all of them. The PID-bruteforce channel also costs real time (a few seconds across the full 16-bit PID space); use `--skip-bruteforce` or a narrower `--pid-min`/`--pid-max` range where that matters more than thoroughness. Use this as a practical layer in a broader assessment workflow, not as a standalone guarantee of a clean system.

<br />

## License

MIT for this fork's own code (see [LICENSE](LICENSE)) — the restructuring, fixes, CLI, tests, build system and documentation described above. The upstream repository this was forked from currently carries no license of its own; full credit for the original detection methodology and implementation goes to [coldless0x](https://github.com/coldless0x).

<br />

---

<div align="center">

### Built for clean, modern C++.

<a href="https://github.com/hatingnights">GitHub</a> ·
<a href="https://discord.com/users/459272143528525834">Discord</a> ·
<a href="https://ragestudios.it/">Rage Studios</a>

<br /><br />

<sub>Designed & developed by hatingnights · Rage Studios · Fork of coldless0x/unhide-tool · MIT License</sub>

</div>
