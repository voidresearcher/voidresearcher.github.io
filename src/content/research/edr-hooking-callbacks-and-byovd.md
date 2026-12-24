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

## Defensive Implications & References

- Enable **HVCI / Memory Integrity** and the **Microsoft Vulnerable Driver Blocklist** (or WDAC) to block known BYOVD binaries prior to `DriverEntry`.
- Correlate **Sysmon Event ID `6`** and **System Event ID `7045`** against unexpected driver paths (`\Users\`, `\Temp\`, `\ProgramData\`).
- **Microsoft Learn** — *Windows Kernel-Mode Process and Thread Manager*, *Filter Manager Concepts*, *Driver Security Checklist*.
- **LOLDrivers Project** — Catalog of signed drivers with documented vulnerable IOCTL primitives.
- **MITRE ATT&CK** — `T1068` (Exploitation for Privilege Escalation), `T1562.001` (Disable or Modify Tools).

---

## Linked Material

- [BYOVD Explained — How Attackers Use Signed Drivers to Kill EDRs](/blog/byovd-explained/)
- [Why Attackers Love lsass.exe](/blog/lsass-deep-dive/)
- [WinTrace Telemetry Research Concept](/projects/wintrace/)
