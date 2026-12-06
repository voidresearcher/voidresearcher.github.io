---
title: "In-Memory Execution: Reflective DLL Injection, Process Hollowing & DLL Hijacking"
description: "First-principles study of fileless loading (ReflectiveLoader), suspended-process replacement, DLL search-order hijacking, and resulting memory artifacts."
pubDate: 2026-08-27
category: "Red Teaming"
status: "lab-verified"
tags: ["reflective-dll-injection", "process-hollowing", "dll-hijacking", "red-team"]
relatedRepo: "https://github.com/Nimesh-Nakum/windows-kernel-internals-lab"
relatedArticle: "/blog/meterpreter-internals/"
order: 4
---

## Research Summary

Offensive execution techniques frequently abuse or reimplement the Windows PE loader to execute payloads without invoking `LoadLibrary` on a newly dropped DLL on disk. Examining these methods from first principles reveals both how they execute and what structural anomalies remain in process memory.

---

## Investigated Techniques

1. **Reflective DLL Injection (Meterpreter Internals)**:
   - Replicates `LdrLoadDll` inside self-bootstrapping `ReflectiveLoader` code: walking PEB/export tables to resolve `LoadLibraryA`, `GetProcAddress`, and `VirtualAlloc`, copying PE sections, patching relocations and IAT, and invoking `DllMain`.
   - **Detection Surface**: Executable `MEM_PRIVATE` pages absent from `PEB->Ldr` module lists.
2. **Process Hollowing (`process_hollowing.c`)**:
   - Launches a legitimate host executable (`CREATE_SUSPENDED`), unmaps its original `MEM_IMAGE` view via `NtUnmapViewOfSection`, writes payload sections into `VirtualAllocEx` memory, updates `RCX` / `ImageBaseAddress`, and resumes execution.
   - **Detection Surface**: VAD tree transition from `MEM_IMAGE` to `MEM_PRIVATE` at the process base address.
3. **DLL Search-Order Hijacking (ProcMon Methodology)**:
   - Classifies phantom DLLs, missing search-path entries, and DLL proxying using Process Monitor (`NAME NOT FOUND` filtering) across writable locations.

---

## Linked Material

- [Meterpreter Internals — How Reflective DLL Injection Actually Works](/blog/meterpreter-internals/)
- [Process Hollowing from First Principles](/blog/process-hollowing/)
- [DLL Hijacking — Three Variants with ProcMon Methodology](/blog/dll-hijacking/)
