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

## 6. Windows Internals for Detection Engineers

### Memory, Images, and Process Objects

Detection quality depends on understanding what the kernel and telemetry actually describe. Key objects and transitions:

| Concept | What It Means | Telemetry / Detection Relevance |
|---|---|---|
| **Process (`EPROCESS`)** | Kernel object containing PID, parent, token, address space, protection, image path, handle table | Process creation events, parent spoofing (`CreateProcess` parent PID), protection level (PPL), token/integrity |
| **Thread (`ETHREAD`)** | Scheduling entity with start address, stack, token context, alertable state | Remote thread creation, thread start address outside image, stack anomalies, APC dispatch |
| **Virtual address space / VAD** | Recorded memory regions with type (`MEM_IMAGE`, `MEM_MAPPED`, `MEM_PRIVATE`) and protection | Hollowing (image→private), private executable memory (reflective loaders/JIT), unbacked executable pages |
| **PEB / TEB** | User-mode process/thread environment; PEB includes loader lists (`PEB->Ldr`) | Mapped-but-unlinked modules, command line/environment tampering, debugging flags |
| **Image section** | Section backed by a file on disk (`SEC_IMAGE`) | Image loads, unsigned/renamed drivers/DLLs, ModuleLoad telemetry, path/volume shadow copies |
| **Handle table** | Process/thread/file/process handles and access rights | Handle duplication, LSASS access masks (`0x1010`, `0x1FFFFF`), protected process handle blocks |
| **Token** | Security context (SID, groups, privileges, IL, session, logon type) | Token theft/impersonation, `SeDebugPrivilege` use, integrity-level changes, service SYSTEM context |
| **Call stack / return addresses** | Kernel and user stack frames at syscall/API time | Unbacked return addresses, syscall origin outside `ntdll.dll`, stack spoofing indicators |
| **Process mitigation policy** | CFG, CIG, ACG, CET/shadow stack, extension-point disable, load restrictions | Hardening posture; exploit/injection constraints; EDR/XDR posture telemetry |
| **ETW / ETW-Ti** | Event providers in user and kernel modes, with ETW-Ti restricted to PPL consumers | Runtime events (image, network, script, WMI, kernel threat intelligence) |

**Memory protections:** `PAGE_NOACCESS`, `PAGE_READONLY`, `PAGE_READWRITE`, `PAGE_EXECUTE_READ`, `PAGE_EXECUTE_READWRITE`, `PAGE_EXECUTE_WRITECOPY`, guard/no-cache modifiers. A process can legitimately allocate `RWX` memory (JIT engines, some old software), so a single `RWX` allocation is not proof of malice. Context—call stack, thread start address, module backing, and subsequent transfers of execution—matters.

### Process Lineage and Command-Line Reality

Windows exposes two process-creation paths: `CreateProcess*` (via `kernelbase/kernel32`, passing `STARTUPINFOEX` attributes) and native `NtCreateUserProcess`. Parent PID (`InheritedFromUniqueProcessId`) can be spoofed by reparenting or by launching via `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`; command line is supplied by whoever calls the API and is not self-authenticating. Defenders should correlate:

- `ParentProcessId` + `ParentImage` + timing (parent alive/dead)
- User/Session/Integrity/Token of parent and child
- Executable image hash/signature and path
- Command-line arguments and environment block (where collected)
- Network connection immediately following (Sysmon 3, proxy/firewall)
- Script content (PowerShell 4104/4103, AMSI) and loaded modules/images (Sysmon 7)

This is why process ancestry heuristics alone are brittle: attackers can choose parents, run from signed hosts, and inject into existing processes. Behavioral sequences and memory invariants are stronger.

---

## 7. Telemetry Map: Sysmon, Windows Events, AMSI, ETW & Defender

### Sysmon Event Reference

| Event ID | Name | Detection Use |
|---|---|---|
| 1 | ProcessCreate | Command line, parent, user, hash, integrity level |
| 2 | FileCreateTime | Timestomping / file creation metadata changes |
| 3 | NetworkConnect | Process → destination IP/port, protocol, initiated/reversed |
| 4 | Sysmon service state changed | Service/config tampering |
| 5 | ProcessTerminated | Process exit, abuse of short-lived processes |
| 6 | DriverLoaded | BYOVD, vulnerable/unsigned drivers, driver path/hash |
| 7 | ImageLoad | DLL/side-loading, unsigned/rare paths, signed-host loads |
| 8 | CreateRemoteThread | Cross-process thread creation, remote call addresses |
| 9 | RawAccessRead | Raw disk access (`\\.\PhysicalDrive`), credential/disk theft |
| 10 | ProcessAccess | OpenProcess with sensitive access masks (LSASS, EDR) |
| 11 | FileCreate | Dropped files, temp paths, suspicious names |
| 12 | RegistryEvent (Create/Delete) | Run keys, services, COM/CLSID, security settings |
| 13 | RegistryEvent (Value Set) | Registry persistence/config changes |
| 14 | RegistryEvent (Rename) | Key/value rename techniques |
| 15 | FileCreateStreamHash | Zone.Identifier/MOTW and ADS writes |
| 16 | ServiceConfigurationChange | Sysmon config updates |
| 17/18 | PipeEvent (Created/Connected) | Named pipe impersonation, PsExec, C2 pipes |
| 19/20/21 | WmiEvent (Filter/Consumer/Binding) | WMI persistence and event subscription abuse |
| 22 | DNSEvent | Process DNS queries, DGA/tunneling/c2 domain lookups |
| 23 | FileDelete (archived) | Anti-forensics, deletion events |
| 24 | ClipboardChange | Credential/data exfiltration via clipboard |
| 25 | ProcessTampering | Image tampering/hollowing/process replacement indicators |
| 26 | FileDeleteDetected | Deletion without archive |
| 27/28/29 | FileBlockExecutable/Shredding/ExecutableDetected | Sysmon file blocking/executable writes |

Install/update and verify Sysmon in an isolated lab:

```powershell
# Install (elevated), apply a tuned config from a trusted source, and verify
.\Sysmon64.exe -accepteula -i .\sysmonconfig.xml
.\Sysmon64.exe -c .\sysmonconfig.xml
Get-Service Sysmon64
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 20 |
  Format-Table TimeCreated, Id, @{n='Message';e={$_.Message.Substring(0,[Math]::Min(220,$_.Message.Length))}} -Wrap
```

### Critical Windows Event IDs

| Area | Event IDs / Logs | What to Look For |
|---|---|---|
| Process/Service | 4688, 4689, 7045 (System), 4697, 4698/4699/4700/4701/4702 | Command lines, service binary paths, scheduled task creation/change |
| Logon/Auth | 4624, 4625, 4634, 4648, 4672, 4776, 4768, 4769, 4771 | Logon types, explicit creds, special privileges, NTLM/Kerberos failures/anomalies |
| Account/Group | 4720, 4722–4726, 4728, 4732, 4756, 4781 | Account creation/password change/group membership changes |
| Directory Service | 4662, 5136, 5137, 5141, 4928/4929 | DCSync/replication rights, object/ACL changes, replication events |
| PowerShell | 4103 (module logging), 4104 (script block), 4105/4106 | Encoded/suspicious scripts, in-memory loaders, credential access |
| Defender | 1116/1117, 1121/1122 (ASR), 5001, 5007 | Malware detections/actions, ASR block/audit, protection disabled/config changes |
| System | 7034/7035/7036/7040/7045 | Service crashes, start/stop, service configuration |
| SMB/Share | 5140, 5142, 5143, 5144, 5145 | Admin share access, suspicious files, lateral movement |
| Terminal Services | 4624 type 10, 4778/4779, Microsoft-Windows-TerminalServices-* | RDP logons/reconnects/session behavior |
| WMI | Microsoft-Windows-WMI-Activity/Operational (5857/5858/5860/5861) | WMI process creation/persistence queries |

```powershell
# Query examples for triage/detection development
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688} -MaxEvents 5 |
  Select-Object TimeCreated, Id, Message | Format-List

Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104} -MaxEvents 5 |
  ForEach-Object { $_.Message }

wevtutil qe Security /q:"*[System[(EventID=4688)]]" /c:5 /f:text /rd:true
Get-WinEvent -ListLog * | Where-Object { $_.LogName -match 'PowerShell|Sysmon|Defender|Sysmon|TerminalServices' } |
  Select-Object LogName, RecordCount, IsEnabled
```

Ensure command-line auditing is enabled (`Audit Process Creation` and `Include command line in process creation events` via GPO/registry) and PowerShell logging is configured; otherwise 4688 often lacks arguments and 4104 may be absent.

### ETW, Logging and Forensics Tooling

```powershell
# ETW providers and a short trace (lab)
logman query providers | Select-String 'PowerShell|Threat-Intelligence|Win32k|Kernel-Process'
logman create trace EngagementPS -p Microsoft-Windows-PowerShell 0xffffffffffffffff 0xff -o C:\Temp\ps.etl -ets
# ... exercise the scenario ...
logman stop EngagementPS -ets
tracerpt C:\Temp\ps.etl -o C:\Temp\ps.xml -of XML

# Defender status and policies
Get-MpComputerStatus | Format-List
Get-MpPreference | Select-Object ExclusionPath,ExclusionProcess,AttackSurfaceReductionRules_Ids,AttackSurfaceReductionRules_Actions | Format-List
Get-MpThreatDetection
Get-MpThreat
```

**ETW/AMSI limits:** ETW provider visibility depends on provider enablement, consumer permissions, and runtime state. AMSI scans buffers submitted by participating engines (PowerShell, .NET assembly load, JScript/VBScript) but not arbitrary native code. ETW-Ti is designed to be protected, yet adversarial tampering with user-mode ETW/AMSI is a separate detection signal via logging, module integrity, and behavior. Kernel telemetry and off-host forwarding remain important if an endpoint is impaired.

### Detection Content & Tooling

| Tool | Purpose | Example |
|---|---|---|
| **Atomic Red Team** | Reproducible adversary tests mapped to ATT&CK | `Invoke-AtomicTest T1059.001 -ShowDetailsBrief`; run/cleanup in isolated lab |
| **MITRE Caldera** | Automated adversary emulation/blue-team exercises | Deploy per official docs; run abilities and collect endpoint telemetry |
| **Mordor Security Datasets** | Pre-recorded event datasets for detection development | Download datasets; replay/query with SIEM |
| **Sigma** | Vendor-neutral detection rule format | `sigma check rule.yml`; `sigma convert -t splunk rule.yml` |
| **Chainsaw / Hayabusa** | Fast EVTX triage/search with Sigma-style rules | `chainsaw hunt evtx/ -s sigma/`; `hayabusa.exe csv-timeline -d evtx -o timeline.csv` |
| **Velociraptor** | Endpoint DFIR/telemetry collection at scale | Query artifacts (`Windows.System.Processes`, `Windows.EventLogs.Evtx`) |
| **pe-sieve / Moneta / hollows_hunter** | Process memory anomaly/injection scanning | `pe-sieve64.exe /pid <PID> /shellc /dir out`; `Moneta64.exe -pid <PID>` |
| **System Informer / Process Explorer / Procmon** | Live process/handle/network/file/registry analysis | Check loaded modules, handles, stacks, network connections, file/registry events |
| **WinDbg / x64dbg / API Monitor** | Debugging/tracing API and memory behavior | Analyze call stacks, PEB, VADs, API parameters in lab |
| **Volatility 3** | Memory forensics | `vol -f memory.raw windows.pslist` / `windows.malfind` / `windows.cmdline` |
| **Sysinternals Autoruns** | Persistence inventory | `autorunsc.exe -accepteula -a * -csv` |
| **Velociraptor/Sysmon configs** | Telemetry coverage validation | Validate config covers relevant event IDs and paths; test with Atomic Red Team |

### Detection Engineering Loop

```text
1. Threat hypothesis (ATT&CK technique + expected behavior + data sources)
2. Validate telemetry exists and is parsed (event IDs, fields, timing, clock sync)
3. Build detection (Sigma/KQL/SPL/EDR query) and baseline false positives
4. Run controlled test in isolated lab (Atomic Red Team / Caldera / manual)
5. Tune logic; add context (parent, user, host role, asset criticality, time)
6. Document rule, mapping, test evidence, blind spots, and response playbook
7. Forward logs to SIEM/off-host storage; monitor sensor health
```

Example Sigma-style logic (conceptual, not a complete rule): detect `certutil.exe` HTTP download (`-urlcache`/`-f`) followed by a network connection and executable write by a non-admin user on a workstation; correlate `Sysmon 1` + `3` + `11`/`15` and allow known software deployment behavior. Another: `rundll32.exe` loading `comsvcs.dll` with `MiniDump` and an LSASS PID, correlated with `Sysmon 10` access to `lsass.exe` image. Write rules to minimize false positives from legitimate admin/backup tools while retaining high-risk combinations.

---

## 8. Endpoint Hardening Controls That Constrain Tradecraft

| Control | Role | Verification / Notes |
|---|---|---|
| **Microsoft Defender Antivirus** | Signature, heuristic, behavior monitoring, cloud protection, tamper protection | `Get-MpComputerStatus`; keep updates/cloud protection enabled; test exclusions |
| **Attack Surface Reduction (ASR)** | Blocks common Office/script/credential-theft behaviors | `Get-MpPreference`; deploy in audit then block; monitor events 1121/1122 |
| **Controlled Folder Access** | Protects user documents from unauthorized writes | Can break line-of-business apps; pilot first |
| **WDAC / AppLocker** | Application allow-listing; limits unsigned/untrusted binaries | Audit policy first; prevent writable allow-listed paths; combine with script enforcement |
| **Windows Defender Exploit Guard / Process Mitigations** | CFG, CIG, ACG, extension-point disable, import/load restrictions | `Get-ProcessMitigation -System`; test compatibility before enforcing ACG/CIG |
| **Credential Guard + LSA PPL + HVCI** | Protect secrets and kernel code integrity | Requires hardware/firmware and GPO/Intune; check `Win32_DeviceGuard`; not available everywhere |
| **PowerShell security** | Script block/module logging, transcription, Constrained Language Mode, AMSI | 4103/4104; CLM blocks many dynamic APIs; protect logs off-host |
| **Sysmon + Windows audit policy** | Rich endpoint telemetry | Tune config, forward events to SIEM; validate event collection |
| **EDR + XDR** | Kernel/user telemetry, memory scanning, cloud correlation | Validate sensor health/tamper protection; test detection content |
| **Least privilege / PAWs / LAPS** | Reduces token theft and lateral admin reuse | Tier admin model, gMSA, local admin removal, Windows LAPS |
| **Network controls** | Egress filtering, proxy, DNS security, SMB/LDAP signing, firewall segmentation | Block direct internet egress from servers/workstations; inspect TLS metadata where permitted |
| **Application allow-listing paths** | Prevent execution from Temp/Downloads/AppData | Block writable paths for service/admin processes; secure service binary directories |
| **Patch & vulnerability management** | Removes exploited CVEs and weak defaults | Prioritize internet-facing, ADCS, DC, Exchange, VPN, browser, and kernel patches |

```powershell
# Inspect hardening posture (lab/admin)
Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard |
  Select-Object VirtualizationBasedSecurityStatus,CodeIntegrityPolicyEnforcementStatus,UsermodeCodeIntegrityPolicyEnforcementStatus,SecurityServicesRunning,SecurityServicesConfigured
Get-ProcessMitigation -System | Format-List
Get-AppLockerPolicy -Effective | Test-AppLockerPolicy -Path C:\Windows\System32\cmd.exe
Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,IsTamperProtected
```

**Expect trade-offs:** aggressive ASR/ACG/WDAC can break legacy applications and admin workflows. Pilot in audit mode, measure false positives, stage rollout, and document exceptions. Security architecture should make attacks expensive and detectable rather than relying on a single control.

---

## 9. Lab Exercises: Measure Detection, Not Just “Bypass”

1. Build an isolated Windows VM with Sysmon + Windows audit logging + Defender (or a trial EDR). Install a tuned Sysmon config from a trusted source and enable PowerShell script block logging.
2. Run benign versions of common behaviors (encoded PowerShell that prints a string, a scheduled task, a service install, registry Run key, `certutil` download of a local test file) and capture exact event IDs, fields, and gaps.
3. Use Atomic Red Team tests for scripting, scheduled tasks, credential access (non-destructive), and process injection in the lab; record which events fire and which do not. Clean up with test cleanup commands and snapshots.
4. Create three Sigma rules for the observed behaviors; convert to your SIEM query language; measure true/false positives against baseline lab activity.
5. Compare telemetry with and without a control enabled (e.g., PowerShell script block logging, ASR rule, Credential Guard, HVCI). Write a short detection report explaining coverage, blind spots, noise, and recommended hardening.
6. Use `pe-sieve`, `Process Explorer`/System Informer, and `WinDbg` to inspect a lab process before/after a benign injection test; note private executable regions, thread starts, call stacks, and image loads.

---

## 10. Defensive Priorities & References

- Enable **Microsoft Vulnerable Driver Blocklist** and **HVCI (Memory Integrity)** to blunt BYOVD, and keep blocklist/OS updates current.
- Collect **Sysmon Events `1, 3, 6, 7, 8, 10, 11, 13, 19–21`** alongside **PowerShell Script Block Logging (`4104`)**, **Windows `7045`**, and **directory/service auditing** where applicable.
- Prioritize **structural memory invariants** (`MEM_PRIVATE` executable pages, VAD mismatches, unbacked return addresses) over brittle static signatures, and forward telemetry off-host.

- Microsoft Learn — [Antimalware Scan Interface (AMSI)](https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal)
- Microsoft Learn — [Hypervisor-Protected Code Integrity (HVCI)](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-hvci-enablement)
- Microsoft Learn — [Event Tracing for Windows (ETW)](https://learn.microsoft.com/en-us/windows/win32/etw/event-tracing-portal)
- Microsoft Learn — [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- Microsoft Learn — [Microsoft Vulnerable Driver Blocklist](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules)
- MITRE ATT&CK — [T1055: Process Injection](https://attack.mitre.org/techniques/T1055/) & [T1562.001: Impair Defenses](https://attack.mitre.org/techniques/T1562/001/)
- Microsoft Learn — [Microsoft Defender Attack Surface Reduction Rules](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference)
- Microsoft Learn — [Windows Defender Application Control (WDAC)](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/windows-defender-application-control/wdac)
- Microsoft Learn — [Sysmon Events Documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) and [Sysmon Community Config](https://github.com/SwiftOnSecurity/sysmon-config)
- Red Canary — [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) & [Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam)
- MITRE — [Caldera](https://github.com/mitre/caldera)
- Sigma — [SigmaHQ](https://github.com/SigmaHQ/sigma)
- Mordor — [Security Datasets](https://github.com/OTRF/Security-Datasets)
- Velociraptor — [Official Documentation](https://docs.velociraptor.app/)
- `pe-sieve` / `Moneta` / `hollows_hunter` — [hasherezade](https://github.com/hasherezade)
- Volatility Foundation — [Volatility 3](https://github.com/volatilityfoundation/volatility3)
- Microsoft Learn — [Windows Defender Exploit Guard / Process Mitigation](https://learn.microsoft.com/en-us/defender-endpoint/customize-exploit-protection)
