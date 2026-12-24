---
title: "EDR Hooking, Kernel Callbacks & BYOVD Blinding Mechanics"
description: "How EDRs combine user-mode ntdll inline hooks with kernel callbacks and minifilters—and how BYOVD abuse or callback removal creates telemetry blind spots."
pubDate: 2026-04-25
category: "Endpoint Security and EDR"
status: "lab-verified"
tags: ["edr", "byovd", "callbacks", "minifilters", "lsass"]
relatedRepo: "https://github.com/Nimesh-Nakum/windows-kernel-internals-lab"
relatedArticle: "/blog/byovd-explained/"
order: 2
---

## Research Summary & Scope

Modern Endpoint Detection and Response (EDR) products correlate telemetry across **both Ring 3 (user mode) and Ring 0 (kernel mode)**. Studying those layers side by side in isolated Windows lab VMs clarifies exactly where each sensor intercepts behavior, what bypass primitives target it, and why disabling one layer never eliminates visibility across the entire stack.

---

## Observed Telemetry Layers

### 1. User-Mode Inline Hooking (`ntdll.dll`)
When a new process starts, EDR user-mode sensors typically inject an inspection DLL and overwrite the first bytes of sensitive Native API stubs (such as `NtCreateThreadEx`, `NtAllocateVirtualMemory`, or `NtWriteVirtualMemory`) with an unconditional `JMP` into inspection logic before the `SYSCALL` instruction executes.

Offensive techniques studied in lab notes include:
- **Direct syscalls** (invoking `SYSCALL` from attacker-allocated memory with resolved SSNs).
- **Indirect syscalls** (jumping straight to the `syscall; ret` instruction inside `ntdll.dll` to preserve clean return addresses).
- **`.text` unhooking** (overwriting hooked `ntdll.dll` code pages from a clean disk mapping or `\KnownDlls\ntdll.dll`).

Each technique leaves secondary telemetry: RIP/return-address anomalies on stack walks (ETW-Ti), suspicious `MEM_PRIVATE` executable pages, or duplicate `ntdll.dll` mappings.

### 2. Kernel Callbacks & Minifilters (`windows-kernel-internals-lab`)
Because user-mode hooks share address space with the monitored process, authoritative enforcement lives in Ring 0:
- **Process / Thread / Image Callbacks**: Kernel drivers register `PsSetCreateProcessNotifyRoutineEx`, `PsSetCreateThreadNotifyRoutine`, and `PsSetLoadImageNotifyRoutine` (`docs/04-callbacks.md`) to intercept process launches, remote thread injection, and DLL loads before execution proceeds.
- **Object Manager Callbacks**: `ObRegisterCallbacks` strips dangerous access rights (e.g., `PROCESS_VM_READ`) when callers attempt `OpenProcess` against protected processes such as `lsass.exe`.
- **File System Minifilters**: Drivers register with **Filter Manager** (`fltmc`) at assigned altitudes (`docs/05-minifilters.md`) to inspect file creates, reads, and writes before NTFS commits them.

### 3. BYOVD & Callback Blinding
**Bring Your Own Vulnerable Driver (BYOVD)** exploits legitimately signed third-party drivers that expose unsafe `IOCTL` handlers (arbitrary kernel read/write or arbitrary process termination). Abuse of those primitives lets an elevated attacker patch out kernel callback arrays or kill PPL-protected EDR services—but leaves clear artifacts including Windows **System Event ID `7045`** (new kernel service installed), **Sysmon Event ID `6`** (driver loaded with hash/signature), and driver-blocklist violations (`docs/06-full-picture.md`).

### 4. Credential Store Protections (`lsass.exe`)
Examined LSASS virtual memory isolation, **Protected Process Light (PPL)** (`_PS_PROTECTION` in `_EPROCESS`), and **Credential Guard** (isolating derived secrets inside `VTL1` via VBS/hypervisor) in *Why Attackers Love lsass.exe*.

---

## First-Principles Mechanics & Telemetry Limits

### Inline Hooks, IAT/EAT Hooks, and What They Can Observe
User-mode EDR sensors do not all work the same way. The classic approach is an **inline hook** in `ntdll.dll` that replaces the first bytes of an `Nt*` stub with a jump to the sensor's detour. Alternatives include Import Address Table (IAT) patching inside a specific module, export-directory (EAT) redirection from the sensor's own DLL, and instrumentation via hardware breakpoints or page-fault mechanisms. Each has different blind spots:

- Inline hooks in `ntdll.dll` are process-local. A process that executes its own syscall stub, maps a clean copy of `ntdll.dll`, or calls a syscall through a different path can bypass the hook. They also create code-page differences that memory scanners can compare against the on-disk image.
- IAT hooks only catch calls that resolve through the patched import table. Calls through `GetProcAddress`, manual export parsing, or code that never imports the symbol can miss them.
- User-mode hooks are also fragile: an EDR must inject into or otherwise instrument processes, must handle protected processes where injection is refused, and must avoid being bypassed by tampering with its own sensor process.

### Direct and Indirect Syscalls: What the Kernel Can See
A direct syscall executes `syscall` from a region that is not `ntdll.dll`. The kernel still performs the system service; what changes is the caller context and the stack/return-address telemetry. Indirect syscalls resolve the SSN dynamically and jump to a `syscall; ret` sequence inside `ntdll.dll` to make the return address look more legitimate. Defenders should not rely on "syscall came from ntdll" as proof of benign behavior: EDRs compare return addresses and call stacks against loaded module ranges, inspect suspicious executable allocations, and consume kernel-side ETW Threat Intelligence (`ETW-TI`) events that are emitted by the kernel rather than by the hooked user-mode stub. ETW-TI is restricted to appropriately protected consumers, which is why protecting anti-malware components (PPL) matters: if the consumer can be terminated or its ETW session disabled, the visibility disappears.

### Kernel Callbacks: Registration, Invocation, and Removal
The kernel exposes registration APIs, not arbitrary hooks:

- `PsSetCreateProcessNotifyRoutineEx` / `Ex2` registers a process-creation callback; `PsSetCreateThreadNotifyRoutineEx` registers a thread callback; `PsSetLoadImageNotifyRoutineEx` registers an image-load callback. These callbacks are invoked synchronously at the relevant transition and can often block or veto an operation through their return status, unlike a passive logging hook.
- The registrations are stored in kernel-maintained arrays/list structures (for example `PspCreateProcessNotifyRoutine`). Each entry points to a callback block containing the function pointer and context. An attacker with arbitrary kernel read/write can locate those arrays and zero or replace entries, which is why callback removal is a core BYOVD objective.
- `ObRegisterCallbacks` registers pre/post operations for handle creation/duplication on object types such as processes and threads. Anti-malware drivers use pre-operations to strip access rights (for example `PROCESS_VM_READ` on `lsass.exe`) rather than only alerting after the handle exists. Callback altitude and registration ordering affect interaction with other drivers.
- File-system **minifilters** register at altitudes with the Filter Manager. They see IRPs such as create/read/write and can inspect content, but they sit on the file-system path and do not automatically see memory-only execution or network operations. They also depend on the filter manager and can be unloaded or bypassed in kernel-compromise scenarios.

These callbacks are powerful but not omniscient: they report the kernel event and whatever context the EDR gathers at that moment. Process creation callbacks do not inherently know the final intent of a process; a legitimate signed binary launching an unusual child can be benign or malicious. Correlation and baseline data matter.

### Minifilters and the I/O Path
A minifilter attaches to a volume/stack via `FltRegisterFilter` and Filter Manager callbacks (`FLT_REGISTRATION`). Its altitude determines its position relative to other filters; a filter at a given altitude may see I/O before or after encryption, deduplication, or other filters. Micro-filters can be bypassed by direct volume access, kernel-mode I/O, or disabling the filter, and they produce high-volume telemetry that requires filtering. They are therefore one sensor among several, not a complete endpoint defense.

### BYOVD: Trust Misplacement and the IOCTL Surface
BYOVD abuses a driver that is already signed and trusted by the platform. The vulnerable driver needs to do at least one of the following from a user-triggerable IOCTL:

- read/write arbitrary kernel virtual or physical memory;
- read/write MSRs or control registers;
- terminate or alter protection of a process/thread;
- map physical memory or expose device memory;
- perform unvalidated DMA-like or port I/O operations.

The IOCTL's buffer method matters. `METHOD_NEITHER` hands raw user pointers to the driver, which must probe and validate them; `METHOD_BUFFERED` uses a system buffer but still requires size/type validation; `METHOD_IN_DIRECT`/`METHOD_OUT_DIRECT` use MDLs and still need access and length checks. Even a driver that uses `METHOD_BUFFERED` can be vulnerable if it trusts caller-supplied offsets, lengths, or handle values. A device object with a permissive DACL can make the primitive reachable by non-administrators.

Once arbitrary kernel memory access exists, callback arrays and process protection fields are data structures to be edited; PatchGuard is not a general-purpose runtime protector of every pointer or data field. HVCI/VBS changes the cost of some code-modification attacks and enforces code-integrity and blocklist policy, but a listed-absent signed vulnerable driver can still be loaded and exploited for a data-only attack. The practical defense stack is layered: WDAC/blocklist and HVCI to reduce exposure, driver-load telemetry (System 7045, Sysmon 6) and hash/signer allowlisting to detect unexpected loads, controlled driver installation and least privilege to limit who can install drivers, and EDR self-protection/PPL plus kernel telemetry to raise the cost of blinding. None is sufficient alone.

### Detection Boundaries and Failure Modes
- **Telemetry tampering is itself an event:** stopping/altering an ETW session, unloading a minifilter, disabling a security service, or installing a new kernel driver should generate alerts on a healthy system. If the logging pipeline is compromised, the absence of alerts cannot be trusted; out-of-band logging and secure boot/integrity checks help.
- **Callback removal does not erase all evidence:** the driver load and service creation usually precede it, and later malicious activity still generates kernel/ETW/network/file signals from other sources. Conversely, an attacker who achieves kernel code execution may tamper with multiple sources before they emit; detection must not depend on one callback.
- **PPL and VBS are boundaries, not immunity:** PPL prevents ordinary user-mode processes from obtaining dangerous handle rights, but a kernel driver can still manipulate kernel structures unless protections such as HVCI/VBS, driver blocklists, and kernel-mode telemetry raise the bar. Credential Guard isolates specific secrets in VTL1; it does not make the rest of the system unaffected.

---

## Defensive Implications & References

- Enable **HVCI / Memory Integrity** and the **Microsoft Vulnerable Driver Blocklist** (or WDAC policy) to reduce known BYOVD exposure before `DriverEntry` — noting compatibility constraints and that blocklists are reactive to new drivers.
- Correlate **Sysmon Event ID `6`** and **System Event ID `7045`** against unexpected driver paths (`\Users\`, `\Temp\`, `\ProgramData\`) and against known-vulnerable hashes/signers (LOLDrivers).
- Protect EDR services/drivers with PPL/tamper protection and monitor for attempts to stop them, unload filters, or disable ETW providers.
- **Microsoft Learn** — [Using Nt and Zw Versions of the Native System Services Routines](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/using-nt-and-zw-versions-of-the-native-system-services-routines), [Filter Manager Concepts](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/filter-manager-concepts), [ObRegisterCallbacks](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obregistercallbacks), [HVCI](https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity).
- **LOLDrivers Project** — [Living Off The Land Drivers](https://www.loldrivers.io/) — catalog of signed drivers with documented vulnerable IOCTL primitives.
- **MITRE ATT&CK** — `T1068` (Exploitation for Privilege Escalation), `T1562.001` (Disable or Modify Tools), `T1014` (Rootkit).

---

## Linked Material

- [BYOVD Explained — How Attackers Use Signed Drivers to Kill EDRs](/blog/byovd-explained/)
- [Why Attackers Love lsass.exe](/blog/lsass-deep-dive/)
- [WinTrace Telemetry Research Concept](/projects/wintrace/)
