---
title: "Windows Kernel Internals Lab"
subtitle: "Observable Ring 3 to Ring 0 Simulations & Process Hollowing PoC"
description: "Structured Windows 10/11 VM laboratory guides and an annotated 615-line C Process Hollowing implementation for observing Ring 3/Ring 0 boundaries, IOCTL channels, kernel callbacks, and minifilters."
pubDate: 2026-04-25
status: "active"
categories:
  - "Windows Security"
  - "Research"
technologies:
  - "C"
  - "Windows API"
  - "WinDbg"
  - "Process Hacker 2"
  - "DebugView++"
  - "Sysmon"
  - "WDK"
tags:
  - "windows-internals"
  - "kernel"
  - "process-hollowing"
  - "ioctl"
  - "callbacks"
  - "edr-telemetry"
github: "https://github.com/Nimesh-Nakum/windows-kernel-internals-lab"
ownership: "Original Repository"
featured: true
order: 3
verificationNote: "Audited against Nimesh-Nakum/windows-kernel-internals-lab: contains 6 lab walkthroughs (docs/01..06), observation templates (notes/observations.md), driver/userland build & observation READMEs, and the full 615-line C source Process_hollowing/process_hollowing.c (compiled driver .c source files are referenced in the lab guides rather than committed directly)."
---

## Overview

**Windows Kernel Internals Lab** is a hands-on companion lab built alongside the research article *BYOVD Explained — How Attackers Use Signed Drivers to Kill EDRs*. Rather than shipping weaponized exploit binaries, the repository provides safe, VM-isolated observation walkthroughs and heavily annotated C code so researchers can watch Windows OS structures change in real time.

---

## Lab Architecture

```text
 User Mode (Ring 3)                               Kernel Mode (Ring 0)
┌──────────────────────────────────┐             ┌──────────────────────────────────┐
│ Process Hollowing PoC (hollow.exe│             │ Kernel Driver (.sys)             │
│  - CreateProcessA(SUSPENDED)     │             │  - DriverEntry()                 │
│  - NtUnmapViewOfSection          │  Syscall /  │  - IoCreateDevice / SymbolicLink │
│  - VirtualAllocEx + WriteMem     │─── IOCTL ──>│  - PsSetCreateProcessNotify...   │
│ Userland IOCTL Client            │             │  - Minifilter Registration       │
└──────────────────────────────────┘             └──────────────────────────────────┘
                 │                                                │
                 ▼                                                ▼
      Process Hacker 2 / x64dbg                    WinDbg (Local Kernel) + DebugView++
      Inspects VADs (MEM_IMAGE -> MEM_PRIVATE)     Inspects _EPROCESS & Kernel Logs
```

---

## Verified Repository Contents

### 1. Six Sequential Lab Walkthroughs (`docs/`)
| Guide | Focus | Key Observation |
|---|---|---|
| `01-ring3-vs-ring0.md` | Ring 3 vs. Ring 0 Boundary | Kernel address ranges, `_EPROCESS` inspection, and user-mode access denials |
| `02-driver-loading.md` | Driver Loading | Loading `HelloDriver.sys` in Test Mode (`sc create/start`) and verifying via `DebugView++` and `WinDbg lm` |
| `03-ioctl-communication.md` | IOCTL Bridge | `CreateFile` + `DeviceIoControl` communication between Ring 3 client and Ring 0 device |
| `04-callbacks.md` | Process Callbacks | Observing `PsSetCreateProcessNotifyRoutineEx` monitoring every process launch—and going silent when unregistered |
| `05-minifilters.md` | File System Minifilters | Inspecting the filter stack with `fltMC` before/after minifilter registration |
| `06-full-picture.md` | End-to-End Sequence | Running Process Hacker, DebugView++, WinDbg, and Event Viewer (Event ID 7045) together |

### 2. Full Annotated Process Hollowing C Implementation (`Process_hollowing/process_hollowing.c`)
The repository includes a complete **615-line annotated C implementation** demonstrating all 7 stages of Process Hollowing in a lab VM:
1. Reads target payload PE headers (`IMAGE_DOS_HEADER`, `IMAGE_NT_HEADERS`) into memory.
2. Spawns a legitimate binary (e.g., `notepad.exe`) with `CREATE_SUSPENDED`.
3. Queries `PEB` location and target `ImageBaseAddress`.
4. Unmaps the file-backed `MEM_IMAGE` section via dynamically resolved `NtUnmapViewOfSection`.
5. Allocates `MEM_PRIVATE` memory, writes PE headers and sections, and handles base relocations/context updates.
6. Redirects the suspended thread entrypoint and calls `ResumeThread`.

Crucially, the code includes a **Lab Observation Guide** explaining why defenders catch this technique structurally: Virtual Address Descriptor (VAD) inspection in Process Hacker reveals `MEM_PRIVATE` executable pages where a file-backed `MEM_IMAGE` section should exist.

### 3. Structured Observation Templates (`notes/observations.md`)
Provides structured logging templates for recording WinDbg `!process` output, `DebugView++` logs, `fltMC` filter stacks, Event Viewer `7045` driver load events, and defender alerting ideas.

---

## Verified Limitations & Future Development

- **Limitations**:
  - The repository commits the full 615-line userland `Process_hollowing/process_hollowing.c` source file and all 6 lab walkthroughs (`docs/01..06`), while kernel driver `.c` source files are referenced as build exercises in the lab guides rather than committed directly as prebuilt `.sys` binaries.
  - Running `bcdedit /set testsigning on` weakens driver signature enforcement and **must never** be enabled outside disposable VM snapshots.
- **Future Development**:
  - Add companion Sysmon/ETW-Ti capture configs aligned with each lab (`01`–`06`) so readers can correlate `WinDbg` output directly against Windows Event Logs.
  - Document memory-integrity (HVCI) behavior deltas observed when testing the same driver-loading steps on Windows 11.

---

## References

- **Microsoft Learn** — *Windows Kernel-Mode Driver Architecture*, *Filter Manager Concepts*, *`CreateProcessW` / `NtUnmapViewOfSection`*
- **MITRE ATT&CK T1055.012** — *Process Hollowing*
- **Pavel Yosifovich, Alex Ionescu, Mark Russinovich, David Solomon** — *Windows Internals, Part 1 & 2* (7th Edition)

---

## Related Research

- [Windows API Stack, Native Transitions & Process Memory Boundaries](/research/windows-api-and-process-boundaries/)
- [EDR Hooking, Kernel Callbacks & BYOVD Blinding Mechanics](/research/edr-hooking-callbacks-and-byovd/)
- [Process Hollowing from First Principles](/blog/process-hollowing/)
- [BYOVD Explained — How Attackers Use Signed Drivers to Kill EDRs](/blog/byovd-explained/)

---

## Lab Safety & VM Requirements

- **Environment**: Isolated Windows 10/11 VM (VMware or VirtualBox, 4GB+ RAM) with snapshots before every run.
- **Test Configuration**: `bcdedit /debug on`, `bcdedit /dbgsettings local`, `bcdedit /set testsigning on`.
- **Tooling**: Process Hacker 2, WinDbg, DebugView++, x64dbg, Sysmon, Visual Studio 2022 + WDK.
- **Status**: **Active Research Lab** — documentation, observation checklists, and `process_hollowing.c` are live on GitHub.
