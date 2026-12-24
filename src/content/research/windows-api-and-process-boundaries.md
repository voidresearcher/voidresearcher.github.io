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
- **Native API (`ntdll.dll`)**: Exposes thin `Nt*` stubs that load a **System Service Number (SSN)** into `EAX`, preserve the first argument in `R10`, and execute `SYSCALL` to enter `KiSystemCall64` inside `ntoskrnl.exe`. In user mode, `Nt*` and `Zw*` share identical stub code. In kernel mode, both prefixes reach the same native service routine, but `Zw*` sets the effective `PreviousMode` to `KernelMode` (so parameters are treated as trusted kernel values), whereas `Nt*` honors the caller's `PreviousMode` and probes/captures user-originated parameters when appropriate. Neither prefix is a general "skip validation" switch for untrusted pointers.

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

## Deeper Architectural Mechanics

### 1. The syscall Instruction and the System Service Dispatcher
On x64 Windows, a native stub in `ntdll.dll` follows the pattern:

```asm
mov r10, rcx        ; preserve the first argument before RCX is clobbered
mov eax, <SSN>      ; System Service Number (build-specific)
syscall             ; transition to Ring 0; RIP <- IA32_LSTAR
ret
```

`SYSCALL` copies the return `RIP` into `RCX` and `RFLAGS` into `R11`, loads `RIP` from `IA32_LSTAR` (pointing at the kernel's system call entry, commonly `KiSystemCall64`), and loads `CS`/`SS` from `IA32_STAR` to switch to Ring 0; `IA32_FMASK` masks selected flags. The kernel entry saves the user context, builds a trap frame, and dispatches using the SSN in `EAX`. On 64-bit Windows, `KiServiceTable` entries are 32-bit relative values: the handler offset is obtained by shifting the entry right by 4 bits and adding the table base (low bits encode stack-argument count). PatchGuard monitors critical structures such as the SSDT and MSR targets, so kernel drivers modifying them risk bug checks.

The SSN table is not stable across Windows releases and builds. That is why tools that bypass the loader (SysWhispers, HellsGate-style resolvers, fresh-`ntdll` mapping, or dynamically parsed export tables) resolve numbers at runtime or derive them from the target system's own `ntdll.dll`. Hardcoding `0xBD` or `0x06` from a blog post is a common way to crash on a different build. The `EAX` values in examples are illustrative unless tied to a specific Windows build.

### 2. `Nt*` vs. `Zw*` and PreviousMode
Both exported names map to the same system service routine in the kernel; the distinction is how the call is made and what `PreviousMode` the service routine observes:

- `Nt*` routines can be called from user mode and, from kernel mode, are used when parameters may have originated in user mode. The kernel checks the caller's previous mode and, for user-originated parameters, uses `ProbeForRead`/`ProbeForWrite` and structured exception handling to safely read/capture the request. This protects the kernel from invalid or malicious user addresses.
- `Zw*` routines are generally called by kernel-mode drivers for kernel-originated requests. The system service dispatcher sets the effective previous mode to `KernelMode`, so the native routine does not treat pointers as user buffers. Drivers must therefore ensure parameters are valid kernel addresses; passing an unvalidated user pointer to a `Zw` routine is a bug that can lead to memory corruption or elevated access rather than safe probing.

This is why driver vulnerability analysis looks carefully at whether user input reaches a `Zw*` call or raw kernel pointer, and why `METHOD_NEITHER` IOCTL handlers that fail to `ProbeForRead`/`ProbeForWrite` are dangerous.

### 3. Process and Thread Objects
A process is a kernel-managed execution environment plus resources. Key structures:

- **`_EPROCESS` / `_KPROCESS`:** kernel representation including PID, parent/child links, image file name, directory table base (address space root), `PEB` pointer, handle table pointer, token, protection level (`_PS_PROTECTION`), job/object/callback fields, and VAD root. `_KPROCESS` holds scheduler-process fields nested in `_EPROCESS`.
- **VAD tree:** virtual address descriptors describe mapped regions (image sections, mapped files, private allocations) and their protections. Querying process memory (`NtQueryVirtualMemory`, `VirtualQueryEx`, debugger/EDR memory scans) walks the VAD; mismatches between image name/loading and VAD backing type are how hollowing and unbacked executable memory are detected.
- **Handle table:** per-process table mapping handles to object pointers, with granted access masks. Handles can be duplicated into other processes if rights allow, which is why handle-based attacks and object callbacks matter.
- **Token (`_TOKEN`):** primary token (and thread impersonation tokens) hold SIDs, group memberships, privileges, integrity level, session ID, and sandbox/app-container attributes. The Security Reference Monitor uses tokens plus object security descriptors to authorize access.
- **`_ETHREAD` / `_KTHREAD`:** thread scheduling state, stack pointers, priority, affinity, APC state (`KAPC_STATE` with kernel/user APC queues), trap frame, and start address. Thread creation/exit and context changes are registerable kernel telemetry sources.

User-mode mirrored structures:

- **`PEB`:** `ImageBaseAddress`, `Ldr` module lists (`InLoadOrderModuleList`, `InMemoryOrderModuleList`, `InInitializationOrderModuleList`), `ProcessParameters` (command line, environment, image path), heap pointers, and mitigation/debug flags. Because it is user-writable, malware can hide modules from `PEB` walks; attackers can also inspect it without touching kernel memory.
- **`TEB`:** thread-local storage, stack bounds, last error, and pointer to the PEB. On x64 the TEB is reachable via `GS:[0x30]`/`GS:[0x60]` patterns depending on field, and the PEB via `GS:[0x60]`.

Because a process can modify its own user-mode PEB, security tools must not rely solely on user-mode module lists or command-line strings; kernel objects, image sections, and VADs provide stronger grounding.

### 4. Memory Boundaries and Cross-Boundary Interfaces
User and kernel modes are enforced by CPU privilege levels and page-table user/supervisor bits. User-mode addresses cannot directly dereference kernel addresses; the OS catches invalid accesses with an access violation rather than a graceful API error. Crossing the boundary happens through controlled interfaces:

- **System services (`syscall`)** for most OS functionality: files, registry, memory, processes, synchronization, and networking.
- **Device I/O Control (`DeviceIoControl` / `IRP_MJ_DEVICE_CONTROL`)** into driver dispatch routines. The I/O Manager validates the device handle and access rights, but the driver must validate IOCTL codes, buffer sizes, and user pointers (`METHOD_BUFFERED` vs `METHOD_NEITHER` vs MDL-based methods). Vulnerable IOCTL handlers are a major local privilege-escalation and BYOVD surface.
- **ALPC/LPC, RPC, named pipes, and shared memory sections** for inter-process communication. These carry structured data and access checks; misconfigured permissions or parsers can become privilege-escalation paths.
- **Kernel callbacks and minifilters** for security drivers. Registration is restricted to kernel mode, but once registered, callback behavior is trusted kernel behavior.

### 5. Telemetry: What the Boundary Generates
Windows produces visibility from multiple layers:

- **Kernel process/thread/image callbacks and handle callbacks** (`PsSetCreateProcessNotifyRoutineEx`, `PsSetCreateThreadNotifyRoutineEx`, `PsSetLoadImageNotifyRoutineEx`, `ObRegisterCallbacks`) used by EDR/AV.
- **ETW providers**, including kernel providers and restricted `Microsoft-Windows-Threat-Intelligence` (ETW-TI) for cross-process memory operations; user-mode ETW traces API calls/tool behavior but can be tampered with from user mode.
- **Sysmon** (driver-assisted) for process creation, network, image loads, process access, registry, and file events; and Windows Security auditing for logon/process/object access.
- **Minifilters and WFP** for file and network visibility.

Telemetry is not equivalent to intent: an `OpenProcess` with `PROCESS_VM_READ`, a private executable allocation, or a `syscall` from unusual memory may each be benign in isolation (debuggers, JIT compilers, antivirus, browsers). High-confidence detection relies on correlated sequences and baselined system behavior. Attackers respond by unhooking user-mode paths, using indirect syscalls, or blinding kernel telemetry via BYOVD; defenders respond with PPL-protected sensors, HVCI/VBS, kernel callbacks, and ETW-TI. The architectural lesson is to know which layer each observation comes from and what an attacker must control to suppress it.

---

## Security Implications & References

- User-mode EDR hooks placed inside `ntdll.dll` sit **above** the `SYSCALL` transition—explaining why attackers target direct/indirect syscalls or `.text` unhooking, while defenders pair Ring 3 visibility with **ETW-Ti** and kernel callbacks.
- **Microsoft Learn** — [User Mode and Kernel Mode](https://learn.microsoft.com/en-us/windows-hardware/drivers/gettingstarted/user-mode-and-kernel-mode), [Using Nt and Zw Versions of the Native System Services Routines](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/using-nt-and-zw-versions-of-the-native-system-services-routines), [Memory Management](https://learn.microsoft.com/en-us/windows/win32/memory/memory-management), [DeviceIoControl](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-deviceiocontrol).
- **Windows Internals, 7th Edition (Part 1 & 2)** — Pavel Yosifovich, Alex Ionescu, Mark Russinovich, David Solomon.
- **Sysmon** — [Microsoft Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) (event telemetry reference).

---

## Linked Material

- [Win32 API vs. Native API: What's the Difference and Why Attackers Care](/blog/win32-api-vs-native-api/)
- [Windows Processes vs. Programs — An Attacker's Mental Model](/blog/processes-vs-programs/)
- [Windows Kernel Internals Lab](/projects/windows-kernel-internals-lab/)
