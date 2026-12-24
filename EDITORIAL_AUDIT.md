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

### Labs (`src/content/labs/`) — All 6 Walkthroughs Upgraded (Batch 4A)
| Lab | Status | Key Additions |
|---|---|---|
| `active.md` | PUBLISHABLE | SMB null session & MS14-025 AES-256 static key internals, flag tables, Kerberos TGS-REP mechanics, `psexec` artifacts, Event IDs `4769`/`5140`/`5145`/`7045`, refs |
| `bedside.md` | PUBLISHABLE | VHost `Host`-header routing, `pdfminer.six` CMap/`pickle.__reduce__` VM (`CVE-2025-64512`), container boundary checks, `esm.sh` traversal (`CVE-2025-59341`), PyTorch ZIP+pickle (`CVE-2025-58756`), refs |
| `devhub.md` | PUBLISHABLE | Preserved all 42 walkthrough sections; added Section 43 Defensive Lessons & Remediation Matrix + Section 44 References |
| `forest.md` | PUBLISHABLE | `MS-SAMR` null-session mechanics, `UF_DONT_REQUIRE_PREAUTH` & AS-REP theory, nested `Account Operators` -> `Exchange Windows Permissions` -> `MS-DRSR` DCSync, Event IDs `4768`/`4720`/`4728`/`5136`/`4662`, refs |
| `reactor.md` | PUBLISHABLE | RSC Flight protocol headers (`CVE-2025-55182`), SQLite/unsalted MD5 rationale, V8 Inspector/CDP `Runtime.evaluate` & SSH `-L` tunnel mechanics, remediation matrix, refs |
| `sauna.md` | PUBLISHABLE | OSINT + `kerbrute userenum` lockout safety, corrected `$23$` (`-m 18200`) vs `$18$` (`-m 32200`) Hashcat guidance, Winlogon AutoLogon vs LSA Secrets, `MS-DRSR` DCSync, Event IDs `4768`/`4771`/`4662`, refs |

### Research Briefs (`src/content/research/`) — All 6 Briefs Upgraded (Batch 4B)
| Brief | Status | Key Additions |
|---|---|---|
| `active-directory-authentication-internals.md` | PUBLISHABLE | Standalone scope, Kerberos `AS`/`TGS`/PAC & NTLM breakdown, telemetry/hardening matrix, RFC 4120/4757 & MS-NLMP/MS-PAC refs |
| `context-aware-xss-and-csp-validation.md` | PUBLISHABLE | 4-way reflection grammar, CSP nonce/hash parsing, DOM/stored flow mechanics, Playwright limits, W3C/OWASP/CWE-79 refs |
| `edr-hooking-callbacks-and-byovd.md` | PUBLISHABLE | User-mode hooks & indirect/unhook artifacts, kernel callbacks/`ObRegisterCallbacks`/minifilters, BYOVD Event IDs `7045`/`6`, LOLDrivers/MITRE refs |
| `in-memory-execution-and-hollowing.md` | PUBLISHABLE | `ReflectiveLoader` steps, Process Hollowing VAD transition mechanics, DLL hijacking variants & Sysmon Event `7`, MITRE refs |
| `tag-driven-recon-and-siem-telemetry.md` | PUBLISHABLE | Tag DAG gating, `ScopeEnforcer`/`BudgetTracker`/Phase 7 gate, `psutil` scheduling/checkpoints, CEF/LEEF normalization, limitations & refs |
| `windows-api-and-process-boundaries.md` | PUBLISHABLE | `Nt*` vs `Zw*` `PreviousMode` nuance, `_EPROCESS`/VAD/token/handle invariants, Ring 3/0 `SYSCALL`/IOCTL boundaries, Windows Internals refs |

### Projects (`src/content/projects/`) — Batch 4C
| Project | Status | Key Additions |
|---|---|---|
| `reflexionx.md` | PUBLISHABLE | Added Dependencies & Runtime Requirements, Verified Limitations & Roadmap, Related Research link |
| `swath.md` | PUBLISHABLE | Added Dependencies & Runtime Environment, Verified Limitations (19 vs 31 README audit) & Future Development, Related Research link |
| `windows-kernel-internals-lab.md` | PUBLISHABLE | Added Verified Limitations (driver source notes & `testsigning` safety) & Future Development, Related Research links |
| `wintrace.md` | INCOMPLETE — SOURCE MATERIAL REQUIRED | Intentionally restricted unpublished research concept (kept intact) |
