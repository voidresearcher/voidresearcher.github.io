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

## Mechanics, Limits, and Evasion Boundaries

### 1. What the Windows Loader Normally Does — and What Reflective Loader Reimplements
A normal `LoadLibrary` call invokes the loader in `ntdll.dll` (`LdrLoadDll` / `LdrpLoadDll`), which locates a DLL using the search order, creates a file-backed section (`MEM_IMAGE`), maps it at a base address, applies base relocations if needed, resolves the Import Address Table, runs TLS callbacks, and calls `DllMain` with `DLL_PROCESS_ATTACH`. Reflective loading skips the OS loader and does these steps from inside the target process:

1. **Find the image base of the injected DLL** using a call/pop or position-independent stub. `ReflectiveLoader` must locate its own mapped copy before it can parse headers.
2. **Resolve APIs without imports** by walking `PEB->Ldr->InMemoryOrderModuleList` (or the `InLoadOrderModuleList`) for `kernel32.dll`/`ntdll.dll`, then parsing the PE export directory. Export names, ordinals, and forwarders must be handled; a minimal resolver often hashes names to avoid clear strings, though hashing is an evasion detail rather than a loader requirement.
3. **Allocate memory and copy sections** according to `SizeOfImage`, respecting section characteristics. Header and section alignment matter; a naive raw-copy of section data can fail for images with unusual alignment or security cookies.
4. **Apply relocations** (`IMAGE_DIRECTORY_ENTRY_BASERELOC`) if the image is not at its preferred `ImageBase`, then **resolve imports** (`IMAGE_DIRECTORY_ENTRY_IMPORT` and delay-load imports if supported) by loading modules or finding already-loaded modules and writing function addresses into the IAT.
5. **Set page protections and flush instruction cache** (`VirtualProtect`, `FlushInstructionCache`) and transfer execution to `DllMain` or an exported entry point. TLS callbacks are often omitted by simple reflective loaders, which can break legitimate DLLs that rely on TLS initialization.

The loader's fidelity determines reliability: missing relocations, imports, TLS, exception directories, or CFG registration can cause crashes or broken library state. Mapping code from attacker memory also produces memory artifacts:

- Executable `MEM_PRIVATE` regions containing PE headers or recognizable code stubs without a corresponding module in `PEB->Ldr` or a file-backed `MEM_IMAGE` mapping.
- RX/RWX transitions and `VirtualProtect` calls changing private pages to executable.
- Module list entries that do not match the actual PE headers or VAD backing type.
- Cross-process handles and memory-write APIs preceding execution, visible through kernel telemetry and ETW-TI.

These are probabilistic indicators: JIT engines and unpacking runtimes also create private executable memory, so defenders baseline legitimate software and correlate sequences rather than alerting on a single property.

### 2. Process Hollowing: A Legitimate Process With Replaced Contents
Process hollowing does not need to implement a full PE loader for its own code if it maps an entire replacement image into the suspended host. The essential sequence is:

1. Create a target process (often a benign signed host) suspended (`CREATE_SUSPENDED`), or open an existing suspended process and suspend its threads.
2. Read the host process's `PEB->ImageBaseAddress` from the remote process (for x64, the PEB base can be obtained through the thread's `RDX` register in the initial thread context on many Windows versions; alternate methods query the PEB via `NtQueryInformationProcess`).
3. `NtUnmapViewOfSection` the original image section, leaving an empty address space region; allocate memory at the original preferred base if possible (`VirtualAllocEx`), or at another base and handle relocation.
4. Write the replacement PE headers/sections (`WriteProcessMemory` or `NtWriteVirtualMemory`), patch relocations and imports if needed, and write the new entry point into the thread context (`SetThreadContext`/`NtSetContextThread`). Some implementations use `QueueUserAPC` or `NtCreateThreadEx` instead of resuming the original thread.
5. Resume execution. The process now has the host's image name, token, and much of its metadata, but executes replacement code.

**Detection mechanics:** the canonical mismatch is between the process name/image path and the memory backing type at its base address: the host's original `MEM_IMAGE` section is gone and replaced by `MEM_PRIVATE` memory, so the VAD/`NtQueryVirtualMemory` view does not show the expected mapped file. Other signals include `NtUnmapViewOfSection` on the process's own image base, large `WriteProcessMemory` writes, `SetThreadContext` modifying the entry point, and the original image's mapped pages being discarded. Note that some hollowing/replacement techniques map the replacement as an image section or use module stomping/overwriting an existing module to blend in; those trade the simple VAD mismatch for other anomalies such as changed section contents, thread start outside expected code, or image page modification.

**Limits and failures:** Control Flow Guard (CFG) and Arbitrary Code Guard (ACG) can block calls into non-CFG-valid or non-image-backed executable memory depending on configuration; process mitigation policies vary by process. The replacement image must match the host architecture and account for ASLR/relocations. Security tools can register image/process/thread callbacks and inspect thread creation/entry points via kernel telemetry, so a successful unmap/write sequence does not guarantee stealth.

### 3. DLL Hijacking: Abuse the Search Order Rather Than Inject
The loader's search order is the attack surface:

- **Legacy/standard search order:** with Safe DLL Search Mode enabled (default), the application directory and system directories precede the current directory and `PATH` at the appropriate stages; behavior depends on whether the DLL is known to the system, whether it is a "known DLL" (`KnownDLLs`), and whether the process uses altered search paths. `SetDefaultDllDirectories`/`AddDllDirectory` and application manifests can change the order, and `.local` redirection/SxS can redirect loads.
- **Phantom DLL hijacking:** a signed executable attempts to load a DLL that does not exist in its expected directory; an attacker who can write to a directory searched before the intended one (often the application directory in a user-writable install path, or a working directory in legacy configurations) places a malicious DLL with the expected name.
- **Search-order hijacking:** a required DLL is legitimately present in a later search directory, but a malicious copy in an earlier user-writable directory is loaded first.
- **DLL side-loading/proxying:** a signed application loads a legitimate-looking DLL from its own directory; the malicious DLL forwards exports to the real DLL so the application continues to function while executing payload code in `DllMain` or a proxied export.

**Detection mechanics:** Sysmon Event ID 7 (Image Loaded) with the loaded image path in a user-writable directory, unsigned/mismatched signer, or unexpected hash; file-creation events (Sysmon 11 / Windows 4663 or EDR file telemetry) placing a DLL next to a signed binary; process access/creation context that does not match normal user behavior. **Defensive controls:** install applications in administrator-only directories, use `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`/absolute paths where possible, enable Safe DLL Search Mode, maintain application allowlisting/WDAC, and audit user-writable directories in service or scheduled-task paths.

### 4. Telemetry Correlation and Limitations
No single artifact proves in-memory execution or hollowing. Defenders should correlate:

- process/thread/image-load callbacks and ETW-TI events with stack/return-address validation;
- memory scans for unbacked executable private pages and PE headers/strings in private memory;
- VAD/image backing discrepancies and changes in previously mapped image pages;
- Sysmon Event IDs 1 (process create), 7 (image load), 8 (CreateRemoteThread), 10 (ProcessAccess), 11 (FileCreate), 25 (ProcessTampering where supported), and Windows Security process-access/audit events;
- network and file telemetry after the memory transition. Memory-only execution eventually interacts with the OS (network, files, registry, named pipes) and often does so from an unusual process context.

Limitations: EDR vendors implement these detections differently, and kernel-level attackers can tamper with sensors; false positives occur with JITs, unpackers, and legitimate injectors; and some techniques (module stomping, process doppelgänging, transacted file tricks) do not fit a single artifact model. The analytical goal is to understand the invariants each technique must break, not to memorize one indicator.

---

## References

- **Microsoft Learn** — [Dynamic-Link Library Search Order](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order), [PE Format Specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format), [Process Mitigation Policy Attributes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- **Stephen Fewer** — *Reflective DLL Injection* (original technique paper, 2008)
- **MITRE ATT&CK** — `T1620` (Reflective Code Loading), `T1055.012` (Process Hollowing), `T1574.001` / `T1574.002` (DLL Search Order Hijacking & Side-Loading)
- **Microsoft Learn** — [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) (Event IDs used in detection)

---

## Linked Material

- [Meterpreter Internals — How Reflective DLL Injection Actually Works](/blog/meterpreter-internals/)
- [Process Hollowing from First Principles](/blog/process-hollowing/)
- [DLL Hijacking — Three Variants with ProcMon Methodology](/blog/dll-hijacking/)
