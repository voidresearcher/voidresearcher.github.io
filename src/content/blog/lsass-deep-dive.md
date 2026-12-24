---
title: 'Why Attackers Love LSASS.exe: A Deep Dive into the Windows Credential Store'
description: 'After getting SYSTEM, one process stands between you and every credential on the machine. Here''s what lives inside it - and what modern Windows does to stop you.'
pubDate: 2026-04-06
order: 3
tags: ['windows-internals', 'credential-dumping', 'lsass', 'mimikatz']
category: "Windows Internals"
mediumUrl: "https://medium.com/@nimeshnakum3/why-attackers-love-lsass-exe-a-deep-dive-into-the-windows-credential-store-46c28ee3d345"
featured: true
---

After getting SYSTEM, one process stands between you and every credential on the machine. Here’s what lives inside it — and what modern Windows does to stop you.

You’ve just popped a shell. You have SYSTEM. The next question is always the same — _what credentials can I pull?_

The answer lives in one process: `lsass.exe`. Not because it's a vulnerability. Because it is literally the Windows credential store, by design. Understanding what lives inside it — and what modern defenses do to protect it — is what separates someone who runs Mimikatz from someone who understands why it sometimes fails.

## What is lsass.exe

`lsass.exe` — Local Security Authority Subsystem Service — is the single process responsible for enforcing Windows security policy. Every login, every token creation, every credential cache on the machine flows through it.

It runs as `NT AUTHORITY\SYSTEM` (`S-1-5-18`) and starts during boot under Session 0. It is not optional. If lsass dies, Windows immediately reboots — the OS cannot function without its security authority.

> _Why attackers care: lsass is the only process authorized to hold NTLM hashes, Kerberos tickets, and sometimes cleartext passwords in memory simultaneously. One successful memory read = credentials for the entire domain._

## How LSASS Gets Spawned

lsass doesn’t start from `services.exe` or `explorer.exe`. It has a very specific parent — and that parent matters for detection.  
LSASS starts very early in the Windows boot sequence as part of the Session 0 initialization.

it’s birth follows:


Windows Process Tree

*   SMSS.exe (Session Manager Subsystem) starts at boot and creates the first system session (Session 0).
*   SMSS launches Wininit.exe (Windows Initialization Process).
*   Wininit.exe is the direct parent of LSASS. It spawns `lsass.exe`, along with `services.exe` (Service Control Manager) and `lsaiso.exe` (if Credential Guard is on).
*   Once started, LSASS runs indefinitely. If it is terminated or crashes, Windows will immediately trigger a system reboot because the OS cannot function without its security authority.

## Privileges and Capabilities it Has

LSASS runs under the NT AUTHORITY\\SYSTEM account (the highest possible privilege on a local machine) and possesses near-total control over security-related operations.  
Its key “superpowers” includes:

*   Security Token Generation: It creates the access tokens that determine exactly what files, folders, and network resources a user can access.
*   Credential Handling: It is the only process authorized to handle and cache sensitive material like NTLM hashes, Kerberos tickets (TGTs), and sometimes plaintext passwords for Single Sign-On (SSO).
*   Security Policy Enforcement: It enforces password complexity, account lockouts, and user rights (e.g., who can shut down the system or back up files).
*   Writing to Security Logs: LSASS is responsible for generating and writing events to the Windows Security Log, such as successful and failed login attempts.
*   Memory Isolation (RunAsPPL): On modern Windows, it has the capability to run as a Protected Process Light (PPL). This prevents even other Administrator-level processes from reading its memory or injecting code into it, unless they are also specifically signed and trusted by Microsoft.

## LSASS Internal Architecture and Components

LSASS is not a single tool but a host process for several critical security services and “Security Support Providers” (SSPs) .

These components work together to handle different types of login:

*   Security Support Providers (SSPs): These are DLLs loaded into the LSASS process that implement specific authentication protocols:

— Kerberos (`kerberos.dll`): The primary protocol for Active Directory domain environments.

— MSV1\_0 (`msv1_0.dll`): Handles local interactive logons by checking credentials against the Security Account Manager (SAM) database.

— WDigest: A legacy protocol that can store passwords in plaintext if enabled, making it a favorite target for attackers.

— Schannel: Manages SSL/TLS for secure web and network communication.

*   NetLogon Service: Maintains the “secure channel” between a local machine and a Domain Controller (DC) to verify domain credentials.
*   SAM Service (`SamSs`): Manages local user and group information stored in the SAM registry hive.

As an attacker, you don’t care about all of them. You care about three:


The wdigest story matters.

wdigest was designed for HTTP Digest authentication — a protocol that mathematically requires the plaintext password to function. So Windows stored it. In memory. In lsass. Microsoft disabled wdigest by default in Windows 8.1+ but the registry key still exists:

```text
HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest
UseLogonCredential = 1  ← re-enables cleartext storage
```

Attackers with admin access can flip this key, wait for a user to re-authenticate, and then pull cleartext from lsass memory.

## LSASS As Attacker’s Perspective

After Getting the Shell on victim’s Machine , Always the Same Question — What can i do next ?

Password Dumping ? . Let’s Run Mimikatz .

## How Mimikatz Actually Works — The Internals

Mimikatz does not “hack” anything — it reads `lsass.exe` memory and decrypts the cached credential blobs in-place using the session keys Windows itself keeps in `lsasrv.dll`.
The key insight: even before Credential Guard, `LsaProtectMemory()` encrypts SSP buffers on the heap with symmetric 3DES/AES keys—but because those exact keys live inside the same user-mode address space (`lsasrv.dll`), anyone who can read `lsass.exe` memory recovers both the ciphertext and the key.


Mimikatz Internals with Complete Attack plan.

### How `sekurlsa::logonpasswords` Finds and Decrypts Credentials

Mimikatz does **not** use static hardcoded addresses for credentials—every Windows build shifts heap layouts and global offsets. Instead, `sekurlsa` works through four concrete steps:

1. **Locate `lsasrv.dll` inside `lsass.exe`**: Enumerates loaded modules in `lsass.exe` to get the base address and size of `lsasrv.dll` (and SSP DLLs such as `kerberos.dll`, `wdigest.dll`, and `tspkg.dll`).
2. **Pattern-scan `.text` for Build-Specific Signatures**: Scans `lsasrv.dll`'s code section for known byte sequences referencing two non-exported globals:
   - `LogonSessionList` — a doubly-linked list of **`_KIWI_MSV1_0_LIST_*`** structures (one per active logon session, keyed by **LUID**).
   - `LogonSessionListCount` — the number of active sessions.
3. **Extract the In-Memory LSA Encryption Keys**: Even before Credential Guard, Windows calls **`LsaProtectMemory()`** to encrypt sensitive credential buffers on the `lsass.exe` heap using symmetric **3DES-CBC** or **AES-256-CFB** keys stored right inside `lsasrv.dll`'s data section (`h3DesKey`, `hAesKey`, and `InitializationVector`). Mimikatz locates those key structures via pattern matching and copies the key material straight out of `lsass.exe`.
4. **Walk & Decrypt Each SSP Structure**: For every LUID entry in `LogonSessionList`, Mimikatz follows pointers into `msv1_0.dll`, `kerberos.dll`, and `wdigest.dll`, reads the encrypted credential blob, decrypts it locally using the extracted `h3DesKey`/`hAesKey` + IV, and prints the resulting NTLM hash, Kerberos ticket/key, or cleartext password.

* **Flow**: `privilege::debug` (`SeDebugPrivilege`) → `OpenProcess(lsass, PROCESS_VM_READ)` → `ReadProcessMemory` → signature-scan `lsasrv.dll` → extract `h3DesKey`/`hAesKey` + `LogonSessionList` → decrypt SSP blobs locally.
* **Why `privilege::debug` is needed**: `lsass.exe`'s DACL blocks standard administrators; `SeDebugPrivilege` instructs the kernel's Security Reference Monitor to bypass the DACL check on non-PPL processes.
* **Why Credential Guard breaks this**: With Credential Guard enabled, `LsaProtectMemory` no longer holds the master key in `lsasrv.dll` (VTL0). Secrets are isolated inside **`lsaiso.exe` in VTL1**, protected by the hypervisor.

## Why Mimikatz Fails In Modern Systems

Two defenses break the standard Mimikatz flow. They operate at completely different layers.


### 1. Protected Process Light (PPL)

PPL is not a firewall rule. It is a protection level field inside `_EPROCESS` — the kernel's process object. When lsass runs as PPL, the kernel refuses to grant `PROCESS_VM_READ` access to any process that isn't also PPL-signed by Microsoft.

```text
OpenProcess(lsass) with SeDebugPrivilege
        ↓
Kernel checks _EPROCESS.Protection field
        ↓
lsass = PsProtectedSignerLsa-Light
        ↓
Access Denied — even from SYSTEM
```

How to check:

```text
Process Hacker → lsass.exe → right-click → Properties
Look for: Protection: PsProtectedSignerLsa-Light
```

Bypass: `mimidrv.sys` — Mimikatz's own kernel driver. It directly zeroes the `Protection` field in `_EPROCESS` at the kernel level. Once stripped, lsass is no longer protected and the standard dump flow works again.

This is exactly why [BYOVD](/blog/byovd-explained/) exists as an attack class. PPL cannot be defeated from userland — you need ring 0.

### 2. Credential Guard — The Hard Wall

Credential Guard doesn’t just protect lsass — it moves the credentials out of lsass entirely.

Introduced in Windows 10 with VBS (Virtualization-Based Security), it adds a new process: `lsaiso.exe` (Isolated LSA). This process runs in VTL1 — a separate trust zone enforced by the hypervisor, completely invisible to ring 0.

```text
VTL0 (normal world)          VTL1 (secure world)
┌─────────────────┐          ┌─────────────────┐
│  lsass.exe      │  ←ALPC→  │  lsaiso.exe     │
│  (your target)  │          │  (holds secrets)│
│                 │          │                 │
│  Gets encrypted │          │  Holds plaintext│
│  blobs only     │          │  Kerberos keys  │
│                 │          │  NTLM hashes    │
└─────────────────┘          └─────────────────┘
    Ring 0 can reach              Ring 0 cannot reach
```

Even with a kernel driver and ring-0 access, you cannot read VTL1 memory. The hypervisor enforces the boundary.

What you get when Credential Guard is active: encrypted blobs inside lsass — useless without the keys that live in VTL1.

The four scenarios where Credential Guard can still be bypassed:

1.  Physical access / offline attack — boot from external media, extract credentials from offline hive
2.  Downgrade attack — disable Credential Guard via Group Policy if you have domain admin
3.  NTLM relay — you don’t need the hash, just relay the authentication challenge
4.  Cached credentials — domain cached credentials (DCC2) stored in the registry, not protected by CG .

## Attack Surface Map — What You Can Still Get

| Target Artifact | No PPL / No CG | PPL (`RunAsPPL`) Only | PPL + Credential Guard (`VTL1`) |
|---|---|---|---|
| **NTLM Hash (`msv1_0.dll`)** | Direct read (`OpenProcess` + `ReadProcessMemory`) | Blocked from user mode; requires kernel driver (`_PS_PROTECTION` strip) | Encrypted in `lsass.exe`; plaintext held in `lsaiso.exe` (`VTL1`) |
| **Kerberos TGT/TGS (`kerberos.dll`)** | Direct read / `sekurlsa::tickets` | Blocked from user mode without Ring 0 | Keys/secrets isolated in `VTL1`; user session tickets usable via relay/delegation |
| **WDigest Cleartext (`wdigest.dll`)** | Only if `UseLogonCredential = 1` (Windows 8.1+ default `0`) | Same + blocked from user mode | Cleartext never cached in `lsass.exe` |
| **SAM / SECURITY Hives** | Readable as `SYSTEM` / `SeBackupPrivilege` | Unaffected by LSASS PPL | Unaffected by Credential Guard (offline/local hashes) |
| **DPAPI Master Keys** | Extractable from LSASS or `%APPDATA%\Microsoft\Protect` | Needs Ring 0 for LSASS cache; disk blobs remain | Isolated domain backup keys still recoverable with DA |

### Understanding `_PS_PROTECTION`

On Windows 8.1+, `_EPROCESS.Protection` is a single byte (`_PS_PROTECTION`) combining `Type` (bits 0–2: `PsProtectedTypeProtectedLight = 2`, `PsProtectedTypeProtected = 3`), `Audit` (bit 3), and `Signer` (bits 4–7: `PsProtectedSignerLsa = 4`). Reading `lsass.exe` requires a process with an equal or higher protection level and compatible signer.


## Other Places Credentials Live

lsass isn’t the only store. When CG blocks you, pivot here:

*   SAM hive — local account NTLM hashes. Readable via `SeBackupPrivilege` or VSS shadow copy
*   DPAPI — browser saved passwords, Wi-Fi keys, certificate private keys
*   LSA secrets — service account passwords, cached domain credentials stored in registry

> _Note: Each of these deserves its own blog. They’re listed here so you know where to pivot — not as a dead end._

## Lab — See It Yourself

What you need: Process Hacker, Mimikatz, a Windows lab VM without Credential Guard

Lab 1 — Identify lsass protection status

Process Hacker → find lsass.exe → right-click → Properties → General tab

Look for the Protection field. Two possible states:

```text
Protection: None                        ← PPL disabled, standard dump works
Protection: PsProtectedSignerLsa-Light  ← PPL enabled, need driver
```

Also check the Modules tab — confirm these are loaded:

```text
msv1_0.dll    ← NTLM credential store
kerberos.dll  ← Kerberos ticket store
wdigest.dll   ← cleartext store (if enabled)
```

What this proves: You can identify exactly what defenses are active before attempting a dump.

Lab 2 — Check if Credential Guard is running

```powershell
Get-ComputerInfo | select *guard*
```

Or via GUI:

msinfo32 → System Summary → Virtualization-based security

If Credential Guard is active, you will see `lsaiso.exe` running in Process Hacker. Its presence alone confirms VTL1 is active.

What this proves: You know before touching lsass whether you’ll get usable credentials or encrypted blobs.

Lab 3 — Run Mimikatz (lab VM, no Credential Guard)

```bash
privilege::debug  
sekurlsa::logonpasswords  
sekurlsa::tickets
```

Read the output carefully. Each credential block tells you which DLL sourced it:

```text
Authentication Id : 0 ; 123456  
Package          : NTLM         msv1_0.dll  
Username         : Administrator  
NTLM             : aad3b435b51404eeaad3b435b51404ee

Package          : Kerberos     kerberos.dll  
[Ticket info here]
```

What this proves: You can see exactly which SSP stored which credential — and understand why disabling wdigest breaks the cleartext output.

## Detection, Telemetry & Hardening

| Telemetry Source | Signal / Event | Notes |
|---|---|---|
| **Sysmon Event ID 10** | `ProcessAccess` targeting `*\lsass.exe` with `GrantedAccess` matching `0x1010`, `0x1410`, `0x1F3FFF`, or `0x0010` (`PROCESS_VM_READ`) | Tune out legitimate AV/EDR/monitoring agents by `SourceImage` + signature |
| **Windows Security `4656` / `4663`** | Handle request and object access on `lsass.exe` | Requires *Audit Kernel Object* / *Audit Handle Manipulation* enabled |
| **Windows System `7045` / Sysmon `6`** | Loading unsigned or known-vulnerable kernel drivers (e.g., `mimidrv.sys` / BYOVD) | Key indicator for Ring-0 PPL bypass attempts |
| **Registry Modification** | Write to `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential` set to `1` | High-confidence downgrade indicator |

*Note on event vs detection:* Generating Event ID `10` only proves a handle was opened—correlation with unbacked calling stacks (`CallTrace`), unexpected source binaries, and elevated access masks separates credential dumping from benign telemetry tools.

## References

- Microsoft Learn — [Configuring Additional LSA Protection (`RunAsPPL`)](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection)
- Microsoft Learn — [Windows Defender Credential Guard Overview](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/)
- Microsoft Learn — [Sysmon Event ID 10: ProcessAccess](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- MITRE ATT&CK — [T1003.001: OS Credential Dumping — LSASS Memory](https://attack.mitre.org/techniques/T1003/001/)

## What’s Next
Next → [BYOVD Explained: How Attackers Use Signed Drivers to Kill EDRs](/blog/byovd-explained/). PPL bypass requires a kernel driver. Blog 4 explains exactly how attackers load one — and why a _signed_ vulnerable driver is more dangerous than unsigned malware.