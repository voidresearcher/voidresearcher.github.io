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

## Research Summary & Scope

Offensive execution techniques frequently bypass standard disk-based loading (`LoadLibrary`) either by **reimplementing parts of the Windows PE loader in memory** or by **hijacking the legitimate loader's search order**. Analyzing these primitives from first principles explains both how execution succeeds and which structural memory/OS invariants defenders can reliably detect.

---

## Investigated Techniques & Memory Artifacts

### 1. Reflective DLL Injection (Meterpreter Internals)
Originally popularized by Stephen Fewer, **Reflective DLL Injection** embeds a position-independent `ReflectiveLoader` export directly inside the payload DLL. Once injected into a target process's virtual address space, it:
1. Walks the **PEB** (`PEB->Ldr->InMemoryOrderModuleList`) to locate `kernel32.dll` and `ntdll.dll` without calling `GetModuleHandle`.
2. Parses export tables to resolve `LoadLibraryA`, `GetProcAddress`, `VirtualAlloc`, and `NtFlushInstructionCache`.
3. Allocates a fresh executable region, copies PE sections, applies **base relocations**, resolves the **Import Address Table (IAT)**, and invokes `DllMain(DLL_PROCESS_ATTACH)`.

- **Primary Detection Surface**: Unbacked executable **`MEM_PRIVATE`** pages (`PAGE_EXECUTE_READ` / `PAGE_EXECUTE_READWRITE`) containing PE headers or shellcode stubs that do **not** correspond to any module listed in `PEB->Ldr` or backed by a disk image section (`MEM_IMAGE`).

### 2. Process Hollowing (`process_hollowing.c`)
**Process Hollowing** abuses a legitimate signed binary to camouflage malicious code under a trusted image path and parent-child context:
1. Spawns the target host binary with `CREATE_SUSPENDED`.
2. Reads its `PEB->ImageBaseAddress` via thread context (`RDX` on x64).
3. Unmaps the original `MEM_IMAGE` view using `NtUnmapViewOfSection`.
4. Allocates memory (`VirtualAllocEx`), writes the replacement PE headers and sections, fixes relocations, updates the thread entry point (`RCX` on x64), and calls `ResumeThread`.

- **Primary Detection Surface**: **VAD (Virtual Address Descriptor)** tree mismatch where the process's base address holds `MEM_PRIVATE` memory instead of a `MEM_IMAGE` file-backed mapping, alongside `NtUnmapViewOfSection` / `WriteProcessMemory` / `SetThreadContext` API sequences.

### 3. DLL Search-Order Hijacking (ProcMon Methodology)
Rather than injecting across process boundaries, **DLL hijacking** redirects a legitimate process's own `LoadLibrary` call toward an attacker-controlled file:
- **Phantom DLLs**: Missing DLLs probed by signed binaries (`NAME NOT FOUND` in Process Monitor).
- **Search-Order Abuse**: Placing a DLL earlier in the Windows loader search path when safe DLL search mode or absolute paths are missing.
- **DLL Proxying**: Exporting/forwarding legitimate functions to the real system DLL while executing payload code inside `DllMain` or a targeted export.

- **Primary Detection Surface**: **Sysmon Event ID `7`** (Image Loaded) showing expected system DLL names loaded from writable user directories (`\Users\`, `\Temp\`, `\AppData\`) or unexpected unsigned hashes.

---

## References

- **Microsoft Learn** — *Dynamic-Link Library Search Order*, *PE Format Specification*
- **MITRE ATT&CK** — `T1620` (Reflective Code Loading), `T1055.012` (Process Hollowing), `T1574.001` / `T1574.002` (DLL Search Order Hijacking & Side-Loading)

---

## Linked Material

- [Meterpreter Internals — How Reflective DLL Injection Actually Works](/blog/meterpreter-internals/)
- [Process Hollowing from First Principles](/blog/process-hollowing/)
- [DLL Hijacking — Three Variants with ProcMon Methodology](/blog/dll-hijacking/)
