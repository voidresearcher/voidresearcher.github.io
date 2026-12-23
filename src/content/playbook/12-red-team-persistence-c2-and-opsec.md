---
title: "Red Team Tradecraft: Persistence, C2 Operations & Hardening"
description: "End-to-end red-team operations manual: host and Active Directory persistence (Golden/Silver tickets, GPOs, services), C2 infrastructure & OPSEC, engagement lifecycle, reporting, and defensive hardening."
chapter: 12
phase: "Red Team Operations"
difficulty: "advanced"
order: 12
tags: ["red-team", "persistence", "golden-ticket", "c2", "opsec", "hardening", "playbook"]
relatedLinks:
  - label: "Metasploit & Meterpreter Post-Exploitation"
    href: "/blog/metasploit-post-exploitation/"
  - label: "Lab Environments & Topologies"
    href: "/labs/"
---

## The End-to-End Red Team Kill Chain

Red teaming is **not** a checklist of CVEs. It is goal-oriented adversary emulation measuring how well **people, processes, and detections** withstand a realistic, stealthy intrusion from initial recon to objective completion.

```text
1. Scope & RoE  ──>  2. Recon & OSINT  ──>  3. Initial Access  ──>  4. Host Triage & PrivEsc
                                                                            │
8. Reporting & Remediation  <──  7. Objectives & Exfil  <──  6. AD Dominance & Persistence  <──  5. Creds & Pivoting
```

---

## 1. Host & Active Directory Persistence Mechanisms

Persistence ensures durable access across reboots, password changes, and defensive cleanups. **Document every persistence artifact** so nothing is left behind after an authorized engagement.

### Host-Level Persistence (Windows & Linux)

| Platform | Mechanism | Operational Notes |
|---|---|---|
| **Windows** | Scheduled Tasks (`schtasks`) | Common and blends with IT tooling; logged via Event ID `4698` |
| **Windows** | Registry Run Keys (`HKCU\...\Run`) | Survives user logon without admin; heavily monitored (Sysmon `13`) |
| **Windows** | Windows Services (`sc create`) | Runs as `SYSTEM` at boot; generates Event ID `7045` |
| **Windows** | WMI Event Subscriptions | Fileless persistence using `__EventFilter` + `CommandLineEventConsumer` |
| **Windows** | DLL Search-Order Hijacking | Quiet execution when a legitimate app launches |
| **Linux** | Cron jobs / `systemd` timers | Standard persistence; monitor `/etc/cron*` & `~/.config/systemd` |
| **Linux** | SSH `authorized_keys` | Clean interactive access; remove key during teardown |

### Active Directory Persistence (Domain-Level)

- **Golden Ticket**: Forged Kerberos **TGT** encrypted with the compromised **`krbtgt`** AES-256 or RC4 hash. Grants impersonation of any domain user (including `Domain Admins`) until `krbtgt` is **rotated twice**.
  ```cmd
  # Mimikatz (lab only) — prefer AES256 to avoid noisy RC4 (0x17) alerts
  kerberos::golden /user:Administrator /domain:corp.local /sid:<DOMAIN_SID> /aes256:<KRBTGT_AES256> /ptt
  ```
- **Silver Ticket**: Forged Kerberos **TGS** encrypted with a target service account's hash (e.g., `CIFS`, `HTTP`, `MSSQL`). Never touches the KDC—making it harder to detect centrally.
- **Skeleton Key**: In-memory patch to `lsass.exe` on a DC allowing a master password alongside real passwords (cleared on reboot; heavily alerted by PPL/Credential Guard).
- **ACL / AdminSDHolder Backdoor**: Adding a controlled low-priv account to `AdminSDHolder` causes `SDProp` to re-apply full privileges to protected groups hourly.
- **GPO Persistence**: Deploying an immediate scheduled task or startup script via a compromised GPO.

---

## 2. Command & Control (C2) Architecture & OPSEC

Resilient authorized red-team infrastructure isolates operators from exposed redirectors:

```text
Target Host ──[ HTTPS / DNS ]──> Edge Redirector (Nginx/Apache/Caddy) ──> Team Server (Private VLAN)
                                  └─ Filters non-matching URI/UA ──> Decoy Site
```

### Core C2 OPSEC Principles

1. **Segregate Redirectors**: Never expose the Team Server IP directly to targets. Route traffic through ephemeral redirectors filtering by URI path, User-Agent, or mTLS.
2. **Realistic Traffic Profiles**: Match beacon intervals with **jitter** (e.g., `60s ± 35%`), blend headers/URIs with normal HTTPS egress, and avoid default framework certificates or strings (`Meterpreter`, default Cobalt Strike malleable profiles).
3. **Minimize Disk Drops**: Prefer in-memory execution (BOFs, reflective loaders, carefully staged payloads) over dropping raw executables into `C:\Users\Public`.
4. **Operational Logging**: Maintain a timestamped **operator log** of every IP, command, created file, registry modification, user/group edit, and credential touched. This enables effortless deconfliction with Blue Team and accurate cleanup.

---

## 3. Active Directory Hardening & Blue Team Playbook

Every offensive technique maps cleanly to a concrete, durable defense. Prioritize controls that **break entire attack classes**, not single tools:

| Tier | Control | What It Eliminates |
|---|---|---|
| **Identity** | **Tiered Admin Model** (Tier 0 / 1 / 2) + PAWs | Prevents workstation compromise from harvesting Domain Admin creds |
| **Identity** | **Protected Users** group + **Credential Guard** + **RunAsPPL** | Blocks NTLM fallback, WDigest cleartext, and casual LSASS dumping |
| **Identity** | **gMSA** (Group Managed Service Accounts) + 25+ char passwords | Eliminates Kerberoasting risk on service accounts |
| **Identity** | Rotate `krbtgt` **twice** (10+ hours apart) during IR | Invalidates forged Golden Tickets across the domain |
| **Network** | Require **SMB Signing**, **LDAP Signing & EPA**, disable **LLMNR/NBT-NS/WPAD** | Kills Responder poisoning & `ntlmrelayx` relaying |
| **Network** | Deploy **LAPS** + block workstation-to-workstation `445`/`5985`/`3389` | Stops horizontal lateral movement via local admin reuse |
| **AD Hygiene** | Set `ms-DS-MachineAccountQuota = 0` & audit BloodHound ACLs monthly | Removes noPac, RBCD, and unintended `GenericAll`/`WriteDacl` paths |
| **Endpoint** | HVCI + Vulnerable Driver Blocklist + **Sysmon** (EID `1, 3, 7, 8, 10, 11, 13`) | Hardens Ring 0 against BYOVD & lights up memory injection telemetry |
| **Auditing** | Alert on EID **`4662`** (DCSync), **`4769`** (RC4 TGS), **`7045`** (Services), **`4698`** (Tasks) | High-signal detections mapped directly to real attacker tradecraft |

---

## 4. Assessment Execution Checklist (Quick Reference)

1. **Pre-Engagement**: Written authorization, explicit IP/domain scope, emergency contacts, and deconfliction channel.
2. **External**: Passive OSINT → DNS/CT logs → full TCP + top UDP scans → web/vhost/API enumeration.
3. **Internal Foothold**: SMB signing check → LLMNR/relay posture → null/guest shares → password policy before spraying.
4. **Privilege Escalation**: Native token/service triage (`whoami /all`, `sudo -l`, `ss -lntp`) → targeted automated checks → verify findings manually.
5. **Domain Expansion**: BloodHound graph → ACLs/delegation/AD CS → Kerberoasting/AS-REP → `DCSync` (only when in scope).
6. **Cleanup & Reporting**: Revert **every** persistence artifact, deliver an executive summary + prioritized remediation table + reproducible evidence.

---

## Continue Exploring

You have reached the end of the **12-Chapter Offensive Security Playbook**. Dive deeper into specific mechanisms in the [Blog Archive](/blog/), review hands-on walkthroughs in [Labs](/labs/), or inspect the source-level security tools in [Projects](/projects/).
