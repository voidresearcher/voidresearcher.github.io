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

## Research Summary

Modern Endpoint Detection and Response (EDR) products inspect behavior across both Ring 3 and Ring 0. Investigating both layers in isolated VM simulations reveals where telemetry originates and how offensive techniques attempt to bypass or blind each sensor.

---

## Observed Telemetry Layers

### 1. User-Mode Inline Hooking (`ntdll.dll`)
- EDRs inject an inspection DLL into new processes and patch the prologue of sensitive `Nt*` stubs (such as `NtCreateThreadEx`) with a `JMP` to user-mode inspection code before `SYSCALL` executes.
- Bypass concepts studied in research notes include **direct syscalls**, **unhooking `.text` from disk**, and **loading a clean secondary `ntdll.dll`**—each introducing detectable behavioral artifacts (non-`ntdll` `SYSCALL` return addresses or duplicate `ntdll` mappings).

### 2. Kernel Callbacks & Minifilters (`windows-kernel-internals-lab`)
- **Process/Thread Callbacks**: Drivers register `PsSetCreateProcessNotifyRoutineEx` and `PsSetCreateThreadNotifyRoutine` to intercept launches prior to execution (`docs/04-callbacks.md`).
- **File System Minifilters**: Filter drivers register with Filter Manager (`fltMC`) to observe file opens and writes (`docs/05-minifilters.md`).
- **BYOVD & Driver Load Observables**: Loading a signed-but-vulnerable driver exposes an IOCTL channel to Ring 0, while leaving Windows Event ID `7045` service creation telemetry (`docs/06-full-picture.md`).

### 3. Credential Store Protections (`lsass.exe`)
- Examined LSASS virtual memory isolation, Protected Process Light (PPL), and Credential Guard (`VTL1` via VBS) in *Why Attackers Love lsass.exe*.

---

## Linked Material

- [BYOVD Explained — How Attackers Use Signed Drivers to Kill EDRs](/blog/byovd-explained/)
- [Why Attackers Love lsass.exe](/blog/lsass-deep-dive/)
- [WinTrace Telemetry Research Concept](/projects/wintrace/)
