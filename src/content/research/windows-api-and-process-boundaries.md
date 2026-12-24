---
title: "Windows API Stack, Native Transitions & Process Memory Boundaries"
description: "Analysis of the Win32-to-Native API call chain (kernel32 -> ntdll -> syscall), Ring 3 vs. Ring 0 privilege separation, and process/thread structures."
pubDate: 2026-04-12
category: "Windows Internals"
status: "lab-verified"
tags: ["windows-internals", "ntdll", "syscalls", "ring0", "eprocess"]
relatedRepo: "https://github.com/Nimesh-Nakum/windows-kernel-internals-lab"
relatedArticle: "/blog/win32-api-vs-native-api/"
order: 1
---

## Research Summary & Scope

Understanding Windows from an offensive and defensive perspective begins with recognizing that user-mode code **never** touches hardware, page tables, or kernel objects directly. Every Win32 operation (`CreateFileW`, `VirtualAllocEx`, `OpenProcess`) descends through subsystem DLLs (`kernel32.dll`, `kernelbase.dll`) into the Native API (`ntdll.dll`), which executes a hardware-enforced `SYSCALL` transition into `ntoskrnl.exe`.

This brief summarizes the architectural invariants tested across `windows-kernel-internals-lab` and their direct impact on API hooking, injection, and kernel driver security.

---

## Key Architectural Findings

### 1. Dual-Layer API Surface (Win32 vs. Native)
- **Win32 Subsystem Layer (`kernel32.dll`, `kernelbase.dll`, `advapi32.dll`)**: Documented, ABI-stable wrappers that perform Unicode conversion, flag normalization, and subsystem bookkeeping before calling into `ntdll.dll`.
- **Native API (`ntdll.dll`)**: Exposes thin `Nt*` / `Zw*` stubs that load a **System Service Number (SSN)** into `EAX`, move `RCX` into `R10`, and execute `SYSCALL` to enter `KiSystemCall64` inside `ntoskrnl.exe`. In user mode, `Nt*` and `Zw*` share identical stub code; inside kernel drivers, `Zw*` transitions back through the system service dispatcher with `PreviousMode = KernelMode` (skipping user-mode pointer probes).

### 2. Process vs. Program Distinction
A PE executable on disk is passive data. A running **process** is a kernel **`_EPROCESS`** executive object owning:
- An isolated virtual address space (managed via **VAD trees** and page tables).
- A **handle table** mapping integer handles to kernel objects (`_OBJECT_HEADER`).
- A **primary access token** (`_TOKEN`) encoding user SID, groups, privileges, and Integrity Level.
- One or more **`_ETHREAD`** execution units scheduled by the kernel.

### 3. Ring 3 / Ring 0 Enforcement & IOCTL Gateways
As verified in `windows-kernel-internals-lab/docs/01-ring3-vs-ring0.md`, user-mode attempts to dereference kernel virtual addresses (`0xFFFF...`) immediately trigger access violations enforced by CPU page-table privilege bits (`U/S`). Controlled crossing occurs strictly via:
- **`SYSCALL`** into the SSDT (`ntoskrnl.exe`).
- **Device I/O Control (`DeviceIoControl`)** targeting a registered driver device object (e.g., `\\.\IoctlDriver`), where improper input validation inside the driver's dispatch routine becomes a local privilege escalation or BYOVD primitive.

---

## Security Implications & References

- User-mode EDR hooks placed inside `ntdll.dll` sit **above** the `SYSCALL` transition—explaining why attackers target direct/indirect syscalls or `.text` unhooking, while defenders pair Ring 3 visibility with **ETW-Ti** and kernel callbacks.
- **Microsoft Learn** — *Using the Windows Headers*, *Kernel-Mode Driver Architecture*, *Memory Management*.
- **Windows Internals, 7th Edition (Part 1 & 2)** — Pavel Yosifovich, Alex Ionescu, Mark Russinovich, David Solomon.

---

## Linked Material

- [Win32 API vs. Native API: What's the Difference and Why Attackers Care](/blog/win32-api-vs-native-api/)
- [Windows Processes vs. Programs — An Attacker's Mental Model](/blog/processes-vs-programs/)
- [Windows Kernel Internals Lab](/projects/windows-kernel-internals-lab/)
