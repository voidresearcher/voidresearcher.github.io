---
title: "AV/EDR Architecture, Evasion & Windows Internals Tradecraft"
description: "First-principles guide to modern AV/EDR detection across Ring 3 and Ring 0: signature/heuristic/behavioral/ML layers, ntdll hooks, direct vs indirect syscalls, AMSI/ETW telemetry, reflective loading, hollowing, APC injection, BYOVD, OPSEC hygiene, and defensive priorities."
chapter: 11
phase: "Defense Evasion"
difficulty: "advanced"
order: 11
tags: ["edr", "evasion", "windows-internals", "syscalls", "amsi", "etw", "byovd", "injection"]
relatedLinks:
  - label: "Win32 API vs Native API"
    href: "/blog/win32-api-vs-native-api/"
  - label: "BYOVD Explained"
    href: "/blog/byovd-explained/"
  - label: "APC Injection Internals"
    href: "/blog/apc-injection/"
  - label: "Process Hollowing from First Principles"
    href: "/blog/process-hollowing/"
  - label: "Meterpreter & Reflective DLL Injection"
    href: "/blog/meterpreter-internals/"
---

## Mental Model

Modern EDR platforms are **distributed telemetry pipelines spanning Ring 3 (user mode), Ring 0 (kernel mode), and cloud correlation analytics**. Static hash evasion alone rarely survives execution: durable offensive engineering—and effective detection engineering—starts by understanding **every layer that inspects a process**.

---

## 1. The Four Detection Layers

| Layer | Underlying Mechanism | Strengths | Blind Spots / Trade-Offs |
|---|---|---|---|
| **Signature-Based** | File hashes, byte sequences, YARA rules | Fast, near-zero false positives | Defeated by recompilation, encryption, polymorphism |
| **Heuristic / Static** | Suspicious imports (`VirtualAllocEx`), RWX sections, high entropy, unsigned PE | Flags packed/obfuscated variants | Higher false positives; bypassed with dynamic API resolution |
| **Behavioral / Runtime** | API call chains, cross-process allocations, thread creation, registry/file ops | Detects custom tooling using known TTPs | Requires deep kernel/ETW sensors |
| **Cloud / Graph Correlation** | Process ancestry, multi-host lateral movement, anomalous user behavior | Catches low-and-slow multi-stage intrusions | Depends on intact endpoint telemetry |

---

## 2. Where EDRs Instrument Windows

```text
User Mode (Ring 3)
 ├── AMSI (amsi.dll)           ──> Scans PowerShell, .NET, JScript, VBA buffers before execution
 ├── ETW (ntdll!EtwEventWrite) ──> Streams runtime events (CLR loads, script blocks, network)
 └── Inline Hooks (ntdll.dll)  ──> Patches Nt* stubs (JMP to EDR DLL) before SYSCALL

          ────────────── Ring 3 / Ring 0 Boundary (SYSCALL) ──────────────

Kernel Mode (Ring 0)
 ├── PsSetCreateProcessNotifyRoutineEx  ──> Process creation, command line, parent PID
 ├── PsSetCreateThreadNotifyRoutine     ──> Local & remote thread creation
 ├── PsSetLoadImageNotifyRoutine        ──> DLL / EXE / Driver loads
 ├── ObRegisterCallbacks                ──> Handle creation/duplication (e.g. protecting lsass.exe)
 ├── Minifilter Drivers (fltMC)         ──> Filesystem & registry I/O interception
 └── ETW-Ti (Threat Intelligence)       ──> PPL-protected kernel telemetry for memory injection
```

---

## 3. Core Evasion Concepts & Architectural Trade-Offs

### A. User-Mode Hook Evasion (`ntdll.dll`)

EDRs commonly patch the prologue of sensitive `ntdll.dll` stubs (`NtAllocateVirtualMemory`, `NtWriteVirtualMemory`, `NtCreateThreadEx`, `NtQueueApcThread`).

- **Direct Syscalls:** Resolve the **System Service Number (SSN)** dynamically (Hell's Gate / Halo's Gate / Tartarus Gate) and execute `syscall` directly inside your own binary. *Trade-off:* modern EDRs flag kernel syscalls whose `RIP` return address does not reside inside `ntdll.dll`.
- **Indirect Syscalls:** Resolve the SSN dynamically, load arguments, and **`jmp` to the real `syscall; ret` instruction inside `ntdll.dll`** so the kernel still sees an `ntdll.dll`-backed return address.
- **`.text` Unhooking:** Map a clean copy of `ntdll.dll` from `\KnownDlls\ntdll.dll` or `C:\Windows\System32\ntdll.dll` and overwrite the hooked `.text` section. *Trade-off:* modifying `ntdll.dll` permissions (`RX → RW → RX`) is itself observable via memory-integrity telemetry.

```asm
; Indirect syscall pattern (conceptual x64 stub)
mov r10, rcx              ; Kernel syscall ABI expects arg1 in r10
mov eax, dword ptr [ssn]  ; Dynamically resolved System Service Number
jmp qword ptr [gadget]    ; Jump to legitimate "syscall; ret" inside ntdll.dll
```

**How dynamic SSN resolution works internally (`Hell's Gate` → `Halo's Gate`):**
Every unhooked `Zw*` / `Nt*` stub in `ntdll.dll` begins with the exact x64 byte sequence:
`4C 8B D1 B8 <SSN_low> <SSN_high> 00 00` (`mov r10, rcx; mov eax, <SSN>`).
- **Hell's Gate** parses `ntdll.dll`'s Export Directory and reads the 2-byte `<SSN>` directly at offset `+4` inside the stub.
- **Halo's Gate / Tartarus Gate** handles stubs already overwritten with an EDR `JMP` (`0xE9`): because `Zw*` syscall stubs are ordered monotonically by SSN at **`32`-byte (`0x20`) intervals**, it walks neighboring stubs at `±32 * idx` bytes until finding an unhooked neighbor, reads `neighbor_SSN`, and adjusts by `∓idx`.

> **Critical Reality:** Bypassing Ring 3 `ntdll.dll` hooks **does not** disable kernel callbacks (`PsSet*`, `ObRegisterCallbacks`) or **`ETW-Ti`**. Modern defenses increasingly rely on kernel call-stack walking rather than user-mode hooks alone.

### B. AMSI & ETW Telemetry

- **AMSI (`amsi.dll`):** Scans script buffers (PowerShell, JScript, VBScript) and in-memory `.NET` assemblies (`Assembly.Load`). Defenders reinforce AMSI with **PowerShell Script Block Logging (Event ID `4104`)** and **Constrained Language Mode (CLM)**.
- **ETW (`Event Tracing for Windows`):** Emits structured telemetry across user mode (`EtwEventWrite`) and kernel (`Microsoft-Windows-Threat-Intelligence` / `ETW-Ti`, restricted to PPL-protected consumers).

### C. In-Memory Execution & Injection Comparison

| Technique | Core Mechanism | Key Detection Artifact |
|---|---|---|
| **Reflective DLL Injection** | Self-bootstrapping `ReflectiveLoader` maps PE in memory without `LoadLibrary` | Executable `MEM_PRIVATE` region absent from `PEB->Ldr` ([deep dive](/blog/meterpreter-internals/)) |
| **Process Hollowing** | Spawns `CREATE_SUSPENDED` host, unmaps image via `NtUnmapViewOfSection`, replaces payload | `MEM_IMAGE → MEM_PRIVATE` VAD transition ([deep dive](/blog/process-hollowing/)) |
| **APC Injection** | Queues callback onto existing alertable thread (`QueueUserAPC` / Early Bird / `QueueUserAPC2`) | Cross-process `WriteProcessMemory` + unbacked `KiUserApcDispatcher` stack ([deep dive](/blog/apc-injection/)) |
| **DLL Hijacking / Side-Loading** | Exploits Windows DLL search order on trusted signed executables | Unsigned DLL loaded from writable path by signed host ([deep dive](/blog/dll-hijacking/)) |

### D. Kernel-Level Blinding (BYOVD)

Bring Your Own Vulnerable Driver (BYOVD) abuses **legitimate, signed third-party kernel drivers** with unsafe IOCTL handlers to gain arbitrary Ring 0 read/write—allowing attackers to strip `_EPROCESS.Protection` (PPL) or clear kernel notify callback arrays. See [BYOVD Explained](/blog/byovd-explained/) and [Windows Kernel Internals Lab](/projects/windows-kernel-internals-lab/).

---

## 4. Payload Engineering OPSEC & Verification

```cmd
# Verify loaded minifilter drivers in an isolated lab VM
fltmc

# Check HVCI / VBS / Credential Guard status via PowerShell
Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard
```

1. **Entropy & static hygiene:** Avoid raw encrypted blobs with entropy > `7.2`, default framework strings, and leaked PDB paths.
2. **Process ancestry:** Match child processes to realistic parents (avoid `winword.exe → cmd.exe` or `spoolsv.exe → powershell.exe`).
3. **Memory protection discipline:** Avoid leaving static `RWX` (`PAGE_EXECUTE_READWRITE`) pages; transition cleanly `RW → RX` and encrypt heap/beacon memory while sleeping.
4. **Call-stack integrity:** Ensure syscall transitions originate from valid, signed module frames.

---

## 5. Mechanics, Limits & Validation Notes

### User-mode hooking and syscall evasion
EDR user-mode hooks usually alter the prologue of selected `ntdll.dll` `Nt*`/`Zw*` stubs so calls are inspected before executing `syscall`. Direct and indirect syscalls avoid those *user-mode* hooks, but they still enter the same kernel service and remain subject to kernel callbacks, minifilters, Object Manager callbacks, and `ETW-Ti`. Indirect syscalls place the `syscall` instruction inside `ntdll.dll` and can satisfy checks that only verify the instruction pointer, while call-stack inspection, return-address heuristics, and kernel-side telemetry may still expose the difference. Success is product-, version-, and policy-dependent.

- **System Service Numbers are build-specific.** Dynamic resolution reads the SSN from an unhooked stub; hard-coded SSNs or stale neighbor offsets break across Windows updates and can call the wrong service.
- **Unhooking is local and observable.** Mapping a clean `ntdll.dll` copy from disk or `\KnownDlls` restores only that process's stubs. The mapping, section permissions, and `RX → RW → RX` transitions (`NtProtectVirtualMemory`) can themselves be telemetry.
- **Syscall evasion is not kernel evasion.** Kernel callbacks and protected ETW providers remain active regardless of user-mode stub modifications.

### AMSI, ETW and script visibility
- **AMSI is opt-in by the host process.** Scripting engines and .NET loaders submit buffers to the installed AMSI provider, while arbitrary native PE code is not automatically scanned. Patching `amsi.dll` or returning a clean result blinds that process, but the tampering, suspicious module state, and script-block logging (`4104`) are separate signals.
- **ETW is provider-based.** Patching `EtwEventWrite` or disabling a provider can suppress particular user-mode events in one process, but does not silence kernel callbacks, minifilters, or `ETW-Ti` (consumed by PPL-protected anti-malware). Forwarding logs off-host preserves evidence even if an endpoint is impaired.

### Injection artifacts and limitations
| Technique | Requirement / Constraint | Why a Single Indicator Is Not Proof |
|---|---|---|
| **Reflective DLL injection** | Code must self-map and resolve imports/relocations; executable private memory must be usable | Mapped modules can hide from `PEB->Ldr`, but private executable pages and call-stack origins remain; legitimate JIT/CLR memory can look similar without tuning |
| **Process hollowing** | Suspended target, compatible image layout, and ability to unmap/replace image sections | Image-backed vs private VAD transitions are strong, but only occur on specific hollowing variants; parent/child timing and unmapped-image telemetry add context |
| **APC injection** | Target thread must be alertable or be queued before thread start (Early Bird) | Cross-process allocation and remote thread/APC queueing generate handle and memory telemetry; alertable waits are normal in some applications |
| **DLL hijacking / side-loading** | Writable directory in the search path and a trusted host that loads the name | Unsigned image loads from user-writable paths are suspicious but can be legitimate updater/plugin behavior |

Object access, allocation protection, thread creation, image loads, and process lineage should be correlated. Attack techniques also depend on privileges (for example, `SeDebugPrivilege` or same-user access) and are affected by Protected Process Light, process mitigation policies, WDAC, and LSASS protections.

### BYOVD boundaries
Loading a driver requires appropriate privilege and a driver that passes code-integrity policy. HVCI enforces kernel code integrity in VTL1 and blocks known vulnerable drivers through the Microsoft vulnerable-driver blocklist when policy/updates are applied, but it is not a complete defense against validly signed drivers with data-only bugs or unknown IOCTL flaws. Effective controls combine HVCI, WDAC/blocklist policy, least privilege, driver-load telemetry (`7045`, Sysmon `6`, code-integrity events), and timely updates; test on the target OS build and policy because blocklist availability and enforcement vary.

### Measurement discipline
There is no universal "EDR bypass." Record the OS build, EDR product/version and policy, test procedure, and observed events; a technique that avoids one sensor may still be caught by another layer. Use isolated, authorized lab systems, and treat operational security as risk reduction—not invisibility.

---

## 6. Defensive Priorities & References

- Enable **Microsoft Vulnerable Driver Blocklist** and **HVCI (Memory Integrity)** to blunt BYOVD, and keep blocklist/OS updates current.
- Collect **Sysmon Events `1, 3, 6, 7, 8, 10, 11, 13, 19–21`** alongside **PowerShell Script Block Logging (`4104`)**, **Windows `7045`**, and **directory/service auditing** where applicable.
- Prioritize **structural memory invariants** (`MEM_PRIVATE` executable pages, VAD mismatches, unbacked return addresses) over brittle static signatures, and forward telemetry off-host.

- Microsoft Learn — [Antimalware Scan Interface (AMSI)](https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal)
- Microsoft Learn — [Hypervisor-Protected Code Integrity (HVCI)](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-hvci-enablement)
- Microsoft Learn — [Event Tracing for Windows (ETW)](https://learn.microsoft.com/en-us/windows/win32/etw/event-tracing-portal)
- Microsoft Learn — [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- Microsoft Learn — [Microsoft Vulnerable Driver Blocklist](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules)
- MITRE ATT&CK — [T1055: Process Injection](https://attack.mitre.org/techniques/T1055/) & [T1562.001: Impair Defenses](https://attack.mitre.org/techniques/T1562/001/)
