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

## Research Summary

Understanding Windows from an offensive and defensive perspective starts with recognizing that user-mode applications never directly manipulate hardware or kernel structures. Every Win32 call (`CreateFile`, `VirtualAllocEx`, `OpenProcess`) flows down through documented subsystem wrappers (`kernel32.dll`, `kernelbase.dll`) into the Native API (`ntdll.dll`), which executes a `SYSCALL` transition into `ntoskrnl.exe`.

---

## Key Architectural Findings

1. **Dual-Layer API Surface**:
   - **Win32 Subsystem Layer**: Documented APIs in `kernel32.dll` / `advapi32.dll` / `user32.dll` perform argument validation and bookkeeping before forwarding to Native APIs.
   - **Native API (`ntdll.dll`)**: Exposes `Nt*` stubs containing System Service Numbers (SSNs) and `SYSCALL` instructions; `Zw*` prefixes behave identically in user mode but skip parameter validation inside kernel drivers.
2. **Process vs. Program Distinction**:
   - A binary on disk is passive PE data; a running process is a kernel `_EPROCESS` object paired with virtual address space, a handle table, an access token, and one or more `_ETHREAD` execution units.
3. **Ring 3 / Ring 0 Enforcement**:
   - Verified in `windows-kernel-internals-lab/docs/01-ring3-vs-ring0.md`: user-mode attempts to inspect kernel memory ranges (`0xFFFF...`) fail with access restrictions unless mediated by a kernel driver over an IOCTL device object (`\\.\IoctlDriver`).

---

## Linked Material

- [Win32 API vs. Native API: What's the Difference and Why Attackers Care](/blog/win32-api-vs-native-api/)
- [Windows Processes vs. Programs — An Attacker's Mental Model](/blog/processes-vs-programs/)
- [Windows Kernel Internals Lab](/projects/windows-kernel-internals-lab/)
