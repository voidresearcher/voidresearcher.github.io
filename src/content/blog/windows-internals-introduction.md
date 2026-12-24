---
title: "Windows Internals Introduction: Architecture, Processes & Security Boundaries"
description: "First-principles overview of Windows OS architecture for security researchers: CPU rings vs VTLs, core user/kernel binaries, EPROCESS/PEB structures, Object Manager & handles, system call transitions, security model, and ETW telemetry."
pubDate: 2026-07-26
series: "Windows Internals"
part: 0
order: 0
tags:
  - Windows
  - Windows Internals
  - Operating System
  - Red Team
  - Security
category: "Windows Internals"
featured: false
---

Nearly every offensive technique on Windows—process injection, token manipulation, DLL hijacking, credential dumping, and EDR evasion—reuses legitimate operating-system primitives. Understanding **Windows Internals** means knowing what happens beneath Win32 APIs and graphical tools: how processes are represented in kernel memory, how privileges are enforced, and where telemetry is actually generated.

This article establishes the architectural map used across the **Windows Internals** series.

---

## Privilege Separation: Rings and Virtual Trust Levels

Modern x64 Windows enforces two complementary hardware-assisted isolation boundaries:

```text
User Mode (Ring 3)
  ├─ Applications (chrome.exe, notepad.exe, custom tooling)
  ├─ Subsystem DLLs (kernel32.dll, kernelbase.dll, advapi32.dll, user32.dll)
  ├─ Native API Layer (ntdll.dll)
  └─ System Processes (smss.exe, csrss.exe, wininit.exe, lsass.exe, services.exe)
─────────────────────────────────────────────────── syscall / sysret boundary ───
Kernel Mode (Ring 0)
  ├─ Executive & Kernel (ntoskrnl.exe)
  ├─ Hardware Abstraction Layer (hal.dll)
  ├─ Graphics & Windowing Subsystem (win32k.sys)
  └─ Drivers (.sys): Filesystem Minifilters, Network (WFP), EDR Sensors
─────────────────────────────────────────────────── Hyper-V VTL boundary (VBS) ────
VTL1 (Isolated User Mode — when VBS / Credential Guard is enabled)
  └─ lsaiso.exe (secrets isolated even from Ring 0 kernel drivers)
```

- **User Mode (Ring 3):** Each process receives a private virtual address space (`0x0000000000000000`–`0x00007FFFFFFFFFFF` on x64). A crash in one user process terminates only that process.
- **Kernel Mode (Ring 0):** All kernel components share a single address space (`0xFFFF800000000000` and above) with direct access to hardware and every process's memory. An unhandled exception triggers a bug check (BSOD).
- **VTL0 vs VTL1 (VBS):** On systems with Virtualization-Based Security (VBS) and Credential Guard enabled, Hyper-V enforces a separate trust level (`VTL1`) where `lsaiso.exe` stores secrets out of reach even from compromised Ring 0 code in `VTL0`.

---

## Core System Binaries & Call Path

When an application opens a file or allocates memory, control flows down a layered stack:

| Layer | Binary | Primary Responsibility |
|---|---|---|
| **Win32 API** | `kernel32.dll` / `kernelbase.dll` | Documented application APIs (`CreateProcessW`, `VirtualAllocEx`, `OpenProcess`) |
| **Native API** | `ntdll.dll` | Lowest user-mode layer; executes `syscall` stubs (`NtCreateFile`, `NtAllocateVirtualMemory`) |
| **Kernel Executive** | `ntoskrnl.exe` | Object Manager, Memory Manager, Process/Thread Manager, I/O Manager, Security Reference Monitor |
| **HAL** | `hal.dll` | Abstracts chipset, interrupt controller, and timer differences |
| **Session / Auth** | `csrss.exe` / `lsass.exe` | Windows subsystem coordination (`csrss`), authentication & token issuance (`lsass`) |

Security tools hook at different points in this stack: user-mode EDR hooks commonly patch function prologues inside `ntdll.dll`, while kernel callbacks (`PsSetCreateProcessNotifyRoutineEx`, `ObRegisterCallbacks`, `FltRegisterFilter`) run inside `ntoskrnl.exe` and registered drivers.

---

## Processes, Threads & Key Structures

Windows tracks every running process and thread with paired **kernel-mode** and **user-mode** structures:

- **Kernel Mode (`ntoskrnl.exe`):**
  - `EPROCESS` (wraps `KPROCESS`): PID, parent PID, image file name, `Token`, virtual address descriptors (`VAD` tree), handle table pointer, and `Protection` level (PPL).
  - `ETHREAD` (wraps `KTHREAD`): thread ID, execution state, kernel/user stack pointers, scheduling priority, and `KAPC_STATE` (APC queues).
- **User Mode (mapped in process memory):**
  - `PEB` (Process Environment Block): `ImageBaseAddress`, `Ldr` (loaded DLL doubly linked lists), `ProcessParameters` (command line, environment variables), and `BeingDebugged` flag.
  - `TEB` (Thread Environment Block): last error value, TLS slots, stack limits, and pointer back to the owning `PEB`.

Because `PEB` resides in **user-mode writable memory**, fields like command line or module lists can be modified or inspected by the process itself—whereas `EPROCESS` and the VAD tree live exclusively in kernel memory and serve as ground truth for defenders.

---

## Object Manager, Handles & Access Control

Windows represents nearly every kernel resource—files, processes, threads, registry keys, mutexes, tokens, and section objects—as a typed **kernel object** managed by the Object Manager (`Ob*` routines).

User-mode processes never hold raw kernel pointers. Instead, they request an opaque **handle** (an index into the process's private kernel-managed handle table). Each handle entry stores:
1. Pointer to the underlying kernel object.
2. **Granted access mask** (e.g., `PROCESS_VM_READ`, `THREAD_SET_CONTEXT`).

When a handle is opened, the **Security Reference Monitor (SRM)** compares:
- The caller's **Access Token** (user SID, group SIDs, privileges, integrity level).
- The target object's **Security Descriptor** (owner, group, and Discretionary Access Control List / `DACL`).

If allowed, the kernel records the granted access mask in the handle table; subsequent API calls check only that cached mask, which is why handle-stripping via `ObRegisterCallbacks` occurs during handle creation/duplication rather than every read/write.

---

## System Call Transition (`syscall`)

Every user-to-kernel service request passes through a tiny stub in `ntdll.dll`:

```text
mov r10, rcx             ; kernel syscall convention expects arg1 in r10
mov eax, <SSN>           ; System Service Number (e.g., NtAllocateVirtualMemory)
syscall                  ; CPU transitions Ring 3 -> Ring 0 (RIP = MSR_LSTAR)
ret
```

Inside Ring 0, `KiSystemCall64` validates the SSN against the **System Service Descriptor Table (SSDT)**, copies user arguments safely onto the kernel stack, and dispatches to the real `Nt*` implementation inside `ntoskrnl.exe`. Direct-syscall and indirect-syscall offensive techniques exist specifically to bypass user-mode hooks placed inside those `ntdll.dll` stubs.

---

## Telemetry & Security Foundations

Security monitoring relies on three primary OS-level telemetry pipelines:

- **Kernel Callbacks:** `PsSetCreateProcessNotifyRoutineEx` (process creation), `PsSetCreateThreadNotifyRoutine` (thread creation), `PsSetLoadImageNotifyRoutine` (image/DLL loads), `ObRegisterCallbacks` (handle opens/duplications), and `CmRegisterCallbackEx` (registry activity).
- **ETW (Event Tracing for Windows):** High-throughput structured event streams emitted by kernel and user providers—notably `Microsoft-Windows-Threat-Intelligence` (restricted to PPL-protected anti-malware consumers) for cross-process injection APIs.
- **Filesystem Minifilters & WFP:** Filter Manager (`FltMgr.sys`) intercepts file I/O; Windows Filtering Platform (`WFP`) inspects network traffic.

Generating an event is distinct from detecting malicious intent: defenders correlate multiple telemetry streams (e.g., `OpenProcess` handle mask + unbacked `MEM_PRIVATE` executable region + suspicious parent/child lineage) to build high-confidence detections.

---

## Series Roadmap

1. **Part 0 (this article):** Windows Architecture, Processes & Security Boundaries
2. **Part 1:** [APC Injection: Alertable Threads, KAPC Internals & QueueUserAPC](/blog/apc-injection/)
3. [Processes vs Programs: Inside the Windows Execution Model](/blog/processes-vs-programs/)
4. [Win32 API vs Native API: Crossing the User/Kernel Boundary](/blog/win32-api-vs-native-api/)
5. [DLL Hijacking & Search Order Abuse](/blog/dll-hijacking/)
6. [Why Attackers Love LSASS.exe](/blog/lsass-deep-dive/)
7. [Process Hollowing from First Principles](/blog/process-hollowing/)
8. [BYOVD Explained: Signed Drivers & Kernel Abuse](/blog/byovd-explained/)

---

## References

- Microsoft Learn — [Windows Architecture Overview](https://learn.microsoft.com/en-us/windows-hardware/drivers/gettingstarted/user-mode-and-kernel-mode)
- Microsoft Learn — [Virtualization-Based Security (VBS) & Credential Guard](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/)
- Microsoft Learn — [Event Tracing for Windows (ETW)](https://learn.microsoft.com/en-us/windows/win32/etw/about-event-tracing)
- Pavel Yosifovich, Alex Ionescu, Mark Russinovich, David Solomon — *Windows Internals, Part 1 & Part 2* (7th Edition)
- Microsoft Learn — [Object Manager & Handles](https://learn.microsoft.com/en-us/windows/win32/sysinfo/object-categories)
