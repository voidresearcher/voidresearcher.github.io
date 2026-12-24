---
title: "Red Team Tradecraft: Persistence, C2 Operations & Hardening"
description: "End-to-end red-team operations manual: host and AD persistence syntax (Golden/Silver Tickets, schtasks, registry, services, WMI, cron/systemd), C2 redirector architecture & OPSEC, tiered AD hardening, engagement lifecycle, and authoritative references."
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

Red teaming is **goal-oriented adversary emulation**—measuring how well **people, telemetry, processes, and architectural controls** withstand a realistic intrusion from external recon through objective completion and incident response.

```text
1. Scope & RoE  ──>  2. Recon & OSINT  ──>  3. Initial Access  ──>  4. Host Triage & PrivEsc
                                                                            │
8. Reporting & Cleanup  <──  7. Objectives  <──  6. AD Dominance & Persistence  <──  5. Creds & Pivoting
```

---

## 1. Host & Active Directory Persistence Mechanisms

Persistence preserves access across reboots, password resets, and routine cleanup. **Record every artifact created** so authorized teardown removes 100% of operator modifications.

### Host-Level Persistence (Windows & Linux)

| Platform | Mechanism | Event / Telemetry | Example Command |
|---|---|---|---|
| **Windows** | Scheduled Task | Windows `4698` / Sysmon `1` | `schtasks /create /tn "HealthSync" /tr "C:\Temp\agent.exe" /sc onlogon /rl highest` |
| **Windows** | Registry Run Key | Sysmon `13` (RegistryEvent) | `reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Sync /d "C:\Temp\agent.exe" /f` |
| **Windows** | Windows Service | System `7045` / Security `4697` | `sc create SyncSvc binPath= "C:\Temp\agent.exe" start= auto` |
| **Windows** | WMI Event Subscription | Sysmon `19`, `20`, `21` | Fileless `__EventFilter` + `CommandLineEventConsumer` bound via `__FilterToConsumerBinding` |
| **Windows** | DLL Search-Order Hijack | Sysmon `7` (ImageLoad) | Unsigned proxy DLL dropped beside signed executable |
| **Linux** | Cron / `systemd` timer | `auditd` / `/var/log/cron` | `(crontab -l 2>/dev/null; echo "@reboot /tmp/agent") \| crontab -` |
| **Linux** | SSH `authorized_keys` | `/var/log/auth.log` | `echo "<PUBKEY>" >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys` |

### Active Directory Domain Persistence

- **Golden Ticket (forged TGT):** Encrypted using the compromised **`krbtgt`** account's AES key (preferred over RC4 `0x17` where the domain/accounts support it, to avoid encryption-downgrade signals). Allows impersonating users while the KDC still accepts a ticket encrypted with the current or previous `krbtgt` key. Remediation is to reset the `krbtgt` password **twice**, waiting longer than the configured maximum ticket lifetime (default 10 hours) between resets so the two-password history is cleared and existing tickets expire.

```cmd
# Windows (Mimikatz — lab only; AES-256 avoids noisy RC4 downgrade alerts)
kerberos::golden /user:Administrator /domain:corp.local /sid:<DOMAIN_SID> /aes256:<KRBTGT_AES256> /ptt
```

```bash
# Linux (Impacket ticketer.py -> .ccache)
impacket-ticketer -aesKey <KRBTGT_AES256> -domain-sid <DOMAIN_SID> -domain corp.local Administrator
export KRB5CCNAME=Administrator.ccache
```

- **Silver Ticket (forged TGS):** Encrypted with a target service account's long-term key (`CIFS`, `HTTP`, `MSSQL`). Never contacts the KDC, so no `4769` event appears on the Domain Controller; the ticket only works against the targeted service (and only if that service does not perform strict PAC validation that rejects the forged PAC).
- **Skeleton Key:** In-memory patch to DC `lsass.exe` adding a master password accepted alongside valid passwords. It requires very high privilege on a DC, is cleared on reboot, and is made materially harder by LSASS protections such as `RunAsPPL` and VBS/Credential Guard; it should never be used outside a fully isolated, authorized lab.
- **`AdminSDHolder` / `SDProp` Backdoor:** Granting a controlled account rights on `CN=AdminSDHolder,CN=System,...` causes `SDProp` (runs every 60 minutes by default) to re-apply the template ACL to objects flagged as protected (`adminCount = 1`), including privileged groups. This also means legitimate ACL hardening on protected objects can be overwritten by `SDProp`.
- **GPO Persistence:** Pushing an immediate scheduled task or startup script via a compromised Group Policy Object.

---

## 2. Command & Control (C2) Architecture & OPSEC

Resilient authorized red-team infrastructure isolates the Team Server behind disposable edge redirectors:

```text
Target Host ──[ HTTPS / DNS ]──> Edge Redirector (Nginx / Caddy) ──> Team Server (Private VLAN)
                                  └─ Non-matching URI / UA ────────> Benign Decoy Site
```

### Core C2 OPSEC Rules

1. **Segregate Redirectors:** Never expose the Team Server IP directly to targets. Filter strictly by URI path, User-Agent, or mTLS headers; redirect scanners and defenders to a benign site.
2. **Realistic Traffic Profiles:** Configure beacon intervals with **jitter** (e.g., `60s ± 35%`), blend headers with legitimate HTTPS egress, and avoid default framework certificates/strings.
3. **Minimize Disk Drops:** Prefer in-memory execution (BOFs, reflective loaders) over dropping raw binaries into `C:\Users\Public` or `/tmp`.
4. **Timestamped Operator Logging:** Log every source IP, command, created file, registry key, user/group modification, and credential touched to support instant Blue Team deconfliction and complete cleanup.

---

## 3. Prioritized Hardening & Blue Team Playbook

Prioritize controls that **eliminate entire attack classes**, not individual tool signatures:

| Tier | Defensive Control | Attack Class Eliminated |
|---|---|---|
| **Identity** | **Tiered Admin Model** (Tier 0/1/2) + PAWs | Reduces exposure of Tier-0 credentials to lower-tier endpoints; does not replace patching, monitoring, or least privilege |
| **Identity** | **Protected Users** + **Credential Guard** + `RunAsPPL` | Blocks NTLM authentication for Protected Users members and disables WDigest; Credential Guard isolates LSA secrets in VTL1; `RunAsPPL` restricts user-mode LSASS access. Local accounts, Microsoft accounts, service tickets, and offline/physical attacks are outside full coverage |
| **Identity** | **gMSA** (managed high-entropy, auto-rotated passwords) + unique strong human service accounts | Makes offline Kerberoasting cracking of managed service accounts impractical; restrict which hosts may retrieve gMSA passwords and audit ACLs/delegation |
| **Identity** | Rotate `krbtgt` **twice** (> maximum ticket lifetime apart, default 10 h) during IR | Invalidates forged Golden Tickets and clears the two-password history; reset does not remove malware or other persistence |
| **Network** | Require **SMB Signing**, **LDAP Signing & Channel Binding/EPA**, AD CS EPA, and disable **LLMNR/NBT-NS/mDNS/WPAD** | SMB signing blocks SMB relay/tampering (where enforced); LDAP/HTTP/AD CS relay needs its own signing, channel-binding, and EPA controls; disabling fallback name resolution reduces poisoning exposure |
| **Network** | Deploy **LAPS** + block workstation-to-workstation `445`/`5985`/`3389` | Limits horizontal reuse of local-admin passwords and workstation-to-workstation admin protocols; does not stop domain credential theft or in-scope admin paths |
| **AD Hygiene** | `ms-DS-MachineAccountQuota = 0` + monthly ACL/delegation audits + remove unneeded Print Spooler on DCs | Blocks easy machine-account creation used by noPac and some RBCD chains; existing accounts/ACLs can still permit RBCD, so audit write access on computer objects and keep coercion surfaces patched |
| **Endpoint** | HVCI + Vulnerable Driver Blocklist + **Sysmon** (`1,3,6,7,8,10,11,13,19-21`) | Blocks known vulnerable drivers and kernel code-integrity attacks; HVCI does not prevent all signed-driver or data-only exploits; forward and tune telemetry |
| **Auditing** | High-signal alerts on `4662` (replication GUIDs), `4769`/`4768` anomalies, `5136`, `7045`/`4697`, `4698`, `4886`/`4887`, `4104` | Correlates DCSync, Kerberoasting, directory/ACL changes, service/task persistence, AD CS issuance, and script activity; baseline legitimate admin behavior to reduce noise |

---

## 4. Engagement Lifecycle Checklist

1. **Pre-Engagement:** Signed authorization, explicit IP/domain scope, emergency stop contacts, and deconfliction channel.
2. **External:** Passive OSINT → DNS/CT logs → full TCP + priority UDP → web/vhost/API testing.
3. **Internal Foothold:** SMB signing → LLMNR/relay exposure → shares/GPP → password policy before spraying.
4. **Privilege Escalation:** Native token/service triage (`whoami /all`, `sudo -l`, `ss -lntp`) → targeted checks → manual verification.
5. **Domain Expansion:** BloodHound graph → ACLs/delegation/AD CS → Kerberoasting/AS-REP → `DCSync` (in scope only).
6. **Cleanup & Reporting:** Revert every persistence artifact; deliver executive summary, prioritized remediation plan, and reproducible technical evidence.

---

## 5. Mechanics, Limits & Deconfliction Notes

### Persistence artifacts and cleanup
Each persistence mechanism has a distinct storage location, trigger, privilege requirement, and event trail:

- **Windows services** require administrative rights to create and write under `HKLM\SYSTEM\CurrentControlSet\Services`; creation produces System `7045` (and Security `4697` when service creation auditing is enabled). Driver services are additionally subject to code-integrity policy, HVCI, and the vulnerable-driver blocklist.
- **Scheduled tasks** persist XML definitions under `C:\Windows\System32\Tasks` plus registry metadata. Monitor Task Scheduler operational logs, Security `4698`/`4702`, and Sysmon process creation; trigger conditions (logon, boot, idle, repetition) affect when activity appears.
- **Registry Run keys** are user- or machine-scoped and execute at logon/interactive shell start; Sysmon `13` captures the registry write if configured. WMI event subscriptions (`__EventFilter`, `CommandLineEventConsumer`, `__FilterToConsumerBinding`) live in the WMI repository and generate Sysmon `19–21`/WMI-Activity telemetry.
- **Linux persistence** commonly uses user/system crontabs, `/etc/cron.*`, systemd unit files and timers, `~/.ssh/authorized_keys`, shell profiles, or `rc.local`. Collect auditd/file-integrity/process telemetry and review startup units; container-only changes may disappear on container replacement unless the host or volume is modified.

Maintain a **cleanup manifest** as artifacts are created: host, path, registry key, service/task name, account/credential changed, and removal command. Verify teardown by re-enumerating artifacts and, where safe, rebooting to confirm removal. GPO persistence must include cleanup of links, policy settings, and SYSVOL scripts/preferences after replication.

### Kerberos forgery and directory-persistence limits
- **Golden Tickets** are accepted because the KDC decrypts the TGT with the `krbtgt` key and trusts its PAC; no password verification occurs when the ticket is presented. Forged tickets may lack corresponding `4768` AS-REQ/AS-REP activity and may use anomalous lifetimes, encryption types, or account/SID combinations, but careful operators can mimic normal ticket fields. Rotating `krbtgt` twice with sufficient delay is the definitive key-rotation step; it does not evict other persistence such as Golden Ticket-adjacent ACLs, services, or domain-controller implants.
- **Silver Tickets** require the target service account's key and work without KDC contact. Impact is bounded to services trusting that key; services that validate PAC signatures or enforce strict checks may reject forged tickets. Rotating the service account password/key invalidates them.
- **`AdminSDHolder` abuse** requires write access to the object and propagates through `SDProp`; monitoring should baseline protected-object ACLs and alert on changes to `AdminSDHolder` itself (`5136`/`4662`) rather than only endpoint artifacts.
- **Skeleton Key** and similar LSASS patches target a DC's authentication path and must survive in memory. LSASS protection (`RunAsPPL`), VBS/Credential Guard isolation, and DC tiering materially raise the bar; a reboot clears in-memory patches, but the operator's original access vector may not be gone.

### C2 infrastructure and detection realities
Redirectors exist to keep the Team Server off the target's direct path and to separate operator infrastructure from disposable egress. Filtering on URI, Host, User-Agent, or client certificate reduces casual scanning, but any internet-facing redirector can be fingerprinted by defenders or researchers; use dedicated domains/certificates, minimize default framework indicators, and rotate compromised infrastructure according to the rules of engagement.

Beaconing remains detectable through **timing statistics**, repeated destination/SNI patterns, JA3/JA4 or certificate fingerprints, payload-size distributions, DNS query patterns, and proxy/firewall flow logs. Jitter reduces simple periodicity but does not make traffic invisible. On hosts, Sysmon network/DNS/process events (`3`, `22`, `1`), firewall logs, and proxy telemetry complement network sensors; inspect TLS only where lawful and in scope. Operational logging—timestamped commands, source IPs, artifact paths, and credential use—is essential for deconfliction, safety stops, and complete cleanup. Segregate operator credentials and infrastructure from client networks, use MFA/SSH keys or equivalent controls, and never let a lab range touch unscoped production systems.

---

## References

- Microsoft Learn — [Securing Privileged Access (Tier Model & PAWs)](https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model)
- Microsoft Learn — [Resetting the `krbtgt` Account Password](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password)
- Microsoft Learn — [Protected Users Security Group](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- Microsoft Learn — [Credential Guard Overview](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/)
- Microsoft Learn — [SMB Signing Overview](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing)
- MITRE ATT&CK — [T1558.001: Golden Ticket](https://attack.mitre.org/techniques/T1558/001/), [T1053.005: Scheduled Task](https://attack.mitre.org/techniques/T1053/005/), [T1090.002: External Proxy / Redirectors](https://attack.mitre.org/techniques/T1090/002/)
