# Void Researcher — Editorial Audit & Publication Tracker

Last updated: 2026-12-24

## Status Legend
- **PUBLISHABLE** — Technically complete, first-principles depth, accurate commands/mechanisms, authoritative references, detection/defense context.
- **NEEDS MINOR REVISION** — Solid technical substance; needs references, minor structural/editorial polish, or expanded defensive notes.
- **NEEDS TECHNICAL REVISION** — Useful core content; missing major internal mechanics, incomplete sections, or broken hierarchy.
- **INCOMPLETE — SOURCE MATERIAL REQUIRED** — Placeholder/concept or intentionally restricted unpublished research.

---

## Batch 1 — Completed (Blog Priority Upgrade)

| Article | File | Before | After / Work Completed | Status |
|---|---|---|---|---|
| APC Injection: Alertable Threads & QueueUserAPC Internals | `src/content/blog/apc-injection.md` | 314 words, placeholder snippet, analogy-only | Preserved full C PoC, build steps & Process Explorer notes; added `KAPC`/`KAPC_STATE`/`KiDeliverApc` kernel internals, `NtQueueApcThread`, alertable wait mechanics, Early Bird APC, Special User APC (`QueueUserAPC2`), `RW -> RX` OPSEC, ETW-TI/Sysmon detection, mitigations, Microsoft Learn + MITRE T1055.004 refs. | PUBLISHABLE |
| Active Directory Introduction: Architecture, Authentication & Security | `src/content/blog/active-directory-introduction.md` | 435 words, syllabus only | Preserved series scope & roadmap; expanded into full architectural foundation (Directory partitions/NCs, Global Catalog, Forest/Tree/Domain/OU boundaries, FSMO roles, protocol stack DNS/LDAP/Kerberos/NTLM/SMB, Security Principals/SIDs/ACLs/GPOs, attack-surface map, Microsoft Learn + RFC refs). | PUBLISHABLE |
| Windows Internals Introduction: Architecture, Processes & APIs | `src/content/blog/windows-internals-introduction.md` | 436 words, syllabus only | Preserved series scope & roadmap links; expanded into full OS foundation (Ring 3/Ring 0 & VTL0/VTL1, `ntoskrnl`/`hal`/`ntdll`/`kernel32`/`csrss`/`lsass`, `EPROCESS`/`ETHREAD`/`PEB`/`TEB`, Object Manager & Handle Tables, `syscall`/`KiSystemCall64`/SSDT, Tokens/SDs/ILs, ETW & kernel callbacks, Microsoft Learn + Windows Internals refs). | PUBLISHABLE |
| Attacking Active Directory Authentication: Kerberoasting & AS-REP Roasting | `src/content/blog/kerberoasting-and-asrep-roasting.md` | 1,206 words, truncated at Windows Step 1, missing AS-REP Roasting, 1 H2 | Preserved author's Linux lab outputs (flagged mixed `HACKYCORP`/`INLANEFREIGHT` lab note); corrected SPN syntax nuance; added Kerberos ticket/crypto internals (RC4 `etype 23` vs AES `etype 17/18`), completed Windows host Kerberoasting (`Rubeus`, PowerShell, `setspn`), added full AS-REP Roasting (`DONT_REQ_PREAUTH`, `GetNPUsers.py`, `Rubeus`, Hashcat `18200`), Event IDs `4768`/`4769`/`4771`, gMSA/AES mitigations, RFC 4120/4757 + MITRE T1558.003/004 refs. | PUBLISHABLE |

---

## Remaining Inventory — Queued for Subsequent Batches

### Blog (`src/content/blog/`) — All 13 Articles Upgraded
| Article | Status | Key Additions |
|---|---|---|
| `active-directory-domain-authentication.md` | PUBLISHABLE | Full Kerberos/NTLM flows, diagrams, authoritative refs |
| `active-directory-introduction.md` | PUBLISHABLE | Batch 1: Partitions, GC, FSMO, protocol stack, refs |
| `apc-injection.md` | PUBLISHABLE | Batch 1: `KAPC`/`KiDeliverApc`, Early Bird, `QueueUserAPC2`, C PoC, refs |
| `byovd-explained.md` | PUBLISHABLE | Batch 2A: IOCTL primitives, Event `7045`/Sysmon `6`, HVCI/WDAC, LOLDrivers refs |
| `dll-hijacking.md` | PUBLISHABLE | Batch 2B: Wrapped C/cmd blocks, Microsoft Learn & MITRE T1574.001/002 refs |
| `kerberoasting-and-asrep-roasting.md` | PUBLISHABLE | Batch 1: RC4 vs AES crypto, Windows & AS-REP sections, Event `4768`/`4769`, refs |
| `lsass-deep-dive.md` | PUBLISHABLE | Batch 2A: Filled Attack Surface Map, `_PS_PROTECTION`, Event `10`/`4656`/`4663`, refs |
| `metasploit-post-exploitation.md` | PUBLISHABLE | Batch 2B: Defensive telemetry notes & Rapid7/Sysmon/MITRE refs |
| `meterpreter-internals.md` | PUBLISHABLE | Batch 2B: Detection artifacts & Stephen Fewer/PE/MITRE T1620 refs |
| `process-hollowing.md` | PUBLISHABLE | Batch 2B: Restructured 21 child `H2`s into proper `H3`s + Microsoft/MITRE refs |
| `processes-vs-programs.md` | PUBLISHABLE | Batch 2A: `EX_FAST_REF` mask nuance, filled attack-flow diagram, refs |
| `win32-api-vs-native-api.md` | PUBLISHABLE | Batch 2A: Indirect syscalls / call-stack walking note & refs |
| `windows-internals-introduction.md` | PUBLISHABLE | Batch 1: Rings/VTLs, `EPROCESS`/`PEB`, Object Manager, `syscall`/SSDT, refs |

### Offensive Security Playbook (`src/content/playbook/`) — All 12 Chapters Upgraded
| Chapter | Status | Key Additions |
|---|---|---|
| `01-reconnaissance-and-enumeration.md` | PUBLISHABLE | Batch 3A: CT/Amass/dnsx/httpx pipeline, TCP/UDP scan-state internals, RustScan, feroxbuster/arjun, refs |
| `02-service-and-protocol-attacks.md` | PUBLISHABLE | Batch 3A: SMB signing/GPP internals, `nxc`/`enum4linux-ng`/SNMP/IMAP/WinRM/SQL/NFS full syntax, refs |
| `03-web-application-exploitation.md` | PUBLISHABLE | Batch 3A: Parser context mental model, full SQLi/XSS/CSP/CMDi/LFI/SSRF/SSTI/upload/JWT/IDOR syntax, refs |
| `04-initial-access-and-file-transfers.md` | PUBLISHABLE | Batch 3A: PTY internals, `rlwrap`/`socat`, HTTP/HTTPS/SMB/Bash `/dev/tcp`/LOLBins/OpenSSL syntax, refs |
| `05-windows-privilege-escalation.md` | PUBLISHABLE | Batch 3B: Token privilege mechanics, `WinPEAS`/`SharpUp`/`Seatbelt`/`wes.py`, Potato/groups/services/UAC, refs |
| `06-linux-privilege-escalation.md` | PUBLISHABLE | Batch 3B: `LinPEAS`/`pspy64`, `LD_PRELOAD`/GTFOBins/SUID/PATH/caps/tar wildcard/Docker escapes, refs |
| `07-credential-harvesting-and-cracking.md` | PUBLISHABLE | Batch 3B: `SAM`/`SECURITY`/`NTDS`/`DCSync`/`LSASS`/`DPAPI`/`SharpChrome`/`Snaffler`/Hashcat/John, refs |
| `08-lateral-movement-and-pivoting.md` | PUBLISHABLE | Batch 3B: PtH/PtT/PKINIT, `psexec`/`smbexec`/`wmiexec`/`atexec`, SSH/`ligolo-ng`/`chisel`/`netsh`/`socat`, refs |
| `09-active-directory-architecture-and-enumeration.md` | PUBLISHABLE | Batch 3C: Forest/Domain boundaries, protocol map, `nxc`/`ldapsearch`/`kerbrute`/`bloodhound-python`/`SharpHound`, refs |
| `10-active-directory-attacks-and-abuse.md` | PUBLISHABLE | Batch 3C: `Responder`/`ntlmrelayx`, spraying, `bloodyAD`/`pywhisker`, RBCD chain, AD CS ESC1/4/8, `DCSync`, refs |
| `11-av-edr-evasion-and-windows-tradecraft.md` | PUBLISHABLE | Batch 3C: Ring 3/0 sensors, indirect syscall asm stub, AMSI/ETW-Ti, injection matrix, `fltmc`/HVCI checks, refs |
| `12-red-team-persistence-c2-and-opsec.md` | PUBLISHABLE | Batch 3C: Host & AD persistence commands (`schtasks`/`reg`/`sc`/Golden/Silver/Ticketer), C2 redirectors, hardening, refs |

### Labs (`src/content/labs/`)
- `devhub.md` (3,244 words) — NEEDS MINOR REVISION (add summary & defensive lessons)
- `active.md` (580 words), `bedside.md` (570 words), `forest.md` (584 words) — NEEDS TECHNICAL REVISION (expand why each vuln works + detection/remediation)
- `reactor.md` (438 words), `sauna.md` (460 words) — NEEDS TECHNICAL REVISION (expand underlying protocol/exploit reasoning + remediation)

### Research Briefs (`src/content/research/`)
All 6 briefs (`189–248` words) are concise index summaries linking to full blog posts/projects — expand into standalone technical summaries with clear scope, methodology, and authoritative references.

### Projects (`src/content/projects/`)
- `reflexionx.md` (526 words), `swath.md` (698 words), `windows-kernel-internals-lab.md` (437 words) — NEEDS MINOR REVISION (add execution flow, dependencies, verified limitations & future work)
- `wintrace.md` (285 words) — INCOMPLETE — SOURCE MATERIAL REQUIRED (intentionally restricted unpublished research concept)
