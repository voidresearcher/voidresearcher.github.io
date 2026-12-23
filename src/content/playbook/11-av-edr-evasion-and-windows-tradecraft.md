---
title: "AV/EDR Architecture, Evasion & Windows Internals Tradecraft"
description: "How modern AV and EDR engines detect offensive tooling across Ring 3 and Ring 0, paired with first-principles Windows internals tradecraft: syscalls, unhooking, AMSI/ETW, in-memory loading, process injection, and BYOVD."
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

Modern Endpoint Detection and Response (EDR) products do not rely on simple file hashes. They operate as **multi-layer telemetry pipelines spanning user mode (Ring 3), kernel mode (Ring 0), and cloud behavioral analytics**. Effective red-team tradecraft—and resilient detection engineering—starts by understanding **every layer that observes your code**.

---

## 1. The Four Detection Layers

| Detection Layer | How It Works | Strengths | Blind Spots / Trade-offs |
|---|---|---|---|
| **Signature-Based** | Matches known hashes, byte sequences, and YARA patterns | Instant, near-zero false positives | Defeated by recompilation, encoding, encryption, or polymorphism |
| **Heuristic / Static** | Evaluates suspicious imports (`VirtualAllocEx`), RWX sections, high entropy | Catches packed/obfuscated variants | Higher false-positive rate; defeated by benign padding & dynamic resolution |
| **Behavioral / Runtime** | Tracks live API call chains, memory allocations, thread creation, registry/file ops | Detects novel tooling using known techniques | Requires deep Ring 3/0 sensors; noisy if poorly tuned |
| **ML / Cloud Correlation** | Models process ancestry, telemetry graphs, and cross-host anomalies | Spots multi-stage adversary behavior | Depends on clean telemetry integrity and baseline data |

---

## 2. Where EDRs Instrument Windows

```text
User Mode (Ring 3)
 ├── AMSI (amsi.dll)           ──> Inspects PowerShell, .NET, JScript, VBA buffers before execution
 ├── ETW (ntdll!EtwEventWrite) ──> Streams runtime events (CLR loads, script blocks, network)
 └── Inline Hooks (ntdll.dll)  ──> Patches Nt* stubs (JMP to EDR DLL) before SYSCALL

          ────────────── Ring 3 / Ring 0 Boundary (SYSCALL) ──────────────

Kernel Mode (Ring 0)
 ├── PsSetCreateProcessNotifyRoutineEx  ──> Process creation / command line / parent PID
 ├── PsSetCreateThreadNotifyRoutine     ──> Local & remote thread creation
 ├── PsSetLoadImageNotifyRoutine        ──> DLL / EXE / Driver loads
 ├── ObRegisterCallbacks                ──> Handle creation/duplication (e.g. protecting lsass.exe)
 ├── Minifilter Drivers (fltMC)         ──> Filesystem & registry I/O interception
 └── ETW-Ti (Threat Intelligence)       ──> Unpatchable kernel telemetry for memory injection
```

---

## 3. Core Evasion Concepts & Trade-Offs

### A. User-Mode Hook Evasion (`ntdll.dll`)

EDRs patch sensitive stubs inside `ntdll.dll` (e.g., `NtAllocateVirtualMemory`, `NtWriteVirtualMemory`, `NtCreateThreadEx`). Common research concepts to bypass Ring 3 hooks include:

- **Direct / Indirect Syscalls**: Resolving the System Service Number (SSN) directly (e.g., Hell's Gate / Halo's Gate) and jumping either to a custom `SYSCALL` instruction (direct—detectable via return-address call-stack inspection) or back to a legitimate `SYSCALL; RET` gadget inside `ntdll.dll` (indirect).
- **Unhooking `.text`**: Mapping a clean copy of `ntdll.dll` from `\KnownDlls\ntdll.dll` or disk and overwriting the hooked `.text` section.

> **Important:** Bypassing Ring 3 `ntdll.dll` hooks **does not** blind kernel callbacks (`PsSet*`, `ObRegisterCallbacks`) or **ETW-Ti**. Defenders increasingly rely on kernel call-stack walking and ETW-Ti rather than user-mode hooks alone.

### B. AMSI & ETW Telemetry

- **AMSI (Antimalware Scan Interface)**: Inspects dynamic scripts and in-memory `.NET` assemblies (`Assembly.Load`). Offensive operators study execution-layer alternatives, obfuscation, or lab-based telemetry behavior; defenders pair AMSI with **Script Block Logging (Event ID 4104)** and **Constrained Language Mode**.
- **ETW (Event Tracing for Windows)**: Emits high-fidelity process/CLR telemetry from user mode and kernel (`ETW-Ti`). Tampering with user-mode ETW creates detectable memory-integrity anomalies (`MEM_PRIVATE` or patched `.text` pages).

### C. In-Memory Execution & Process Injection

Every injection technique leaves structural memory invariants. Compare the core primitives documented across this site's deep-dive articles:

| Technique | Core Mechanism | Key Detection Artifact |
|---|---|---|
| **Reflective DLL Injection** | Self-bootstrapping `ReflectiveLoader` maps PE in memory without `LoadLibrary` | Executable `MEM_PRIVATE` region missing from `PEB->Ldr` ([deep dive](/blog/meterpreter-internals/)) |
| **Process Hollowing** | Spawns `CREATE_SUSPENDED` host, unmaps image via `NtUnmapViewOfSection`, replaces payload | `MEM_IMAGE` → `MEM_PRIVATE` VAD transition & header mismatch ([deep dive](/blog/process-hollowing/)) |
| **APC Injection** | Queues payload onto existing alertable thread (`QueueUserAPC` / Early Bird) | Cross-process `WriteProcessMemory` + unbacked execution pointer ([deep dive](/blog/apc-injection/)) |
| **DLL Hijacking / Side-Loading** | Abuses Windows DLL search order on trusted signed binaries | Unsigned DLL loaded from user-writable path by signed host ([deep dive](/blog/dll-hijacking/)) |

### D. Kernel-Level Blinding (BYOVD)

Bring Your Own Vulnerable Driver (BYOVD) exploits **legitimate, Microsoft-signed third-party kernel drivers** with exposed dangerous IOCTLs to gain arbitrary Ring 0 read/write—allowing attackers to terminate PPL-protected EDR processes or unregister kernel notify callbacks. Explore the mechanics and lab telemetry in [BYOVD Explained](/blog/byovd-explained/) and [Windows Kernel Internals Lab](/projects/windows-kernel-internals-lab/).

---

## 4. Payload Engineering OPSEC Checklist

1. **Entropy & Static Hygiene**: Avoid raw XOR blobs with entropy > 7.2 or known framework strings/PDB paths.
2. **Process Ancestry**: Match spawned child processes to realistic parents (e.g., avoid `word.exe -> cmd.exe` or `spoolsv.exe -> powershell.exe`).
3. **Sleep & Memory Masking**: During C2 beacons, encrypt sleep-state memory and avoid leaving static `RWX` regions (`PAGE_EXECUTE_READWRITE`). Use `RW -> RX` transitions (`VirtualProtect`).
4. **Call-Stack Integrity**: Modern EDRs walk thread call stacks back to `ntdll` / `kernel32` — unbacked return addresses trigger high-confidence alerts.

---

## 5. Defensive Detection Priorities

- Deploy **Microsoft Vulnerable Driver Blocklist** & **HVCI (Memory Integrity)** to blunt BYOVD.
- Monitor **Sysmon Event ID 7** (Image Load), **Event ID 8** (CreateRemoteThread), **Event ID 10** (ProcessAccess), and **Event ID 1** (ProcessCreate ancestry).
- Audit **Event ID 7045** for unexpected kernel driver registrations (`sc create ... type= kernel`).
- Prioritize **structural memory invariants** (unbacked RX memory, VAD mismatches, missing `PEB->Ldr` entries) over brittle static signatures.

---

## Next Step

Bring the entire offensive lifecycle together in **Chapter 12: Red Team Tradecraft, Persistence, C2 Operations & Hardening**.
