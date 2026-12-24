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

### Blog (`src/content/blog/`)
| Article | Words | Current Notes | Status |
|---|---|---|---|
| `active-directory-domain-authentication.md` | 5,997 | Strong depth, has refs; minor formatting/review pass | NEEDS MINOR REVISION |
| `byovd-explained.md` | 1,992 | Good prose; add IOCTL/driver internals, Event 7045, HVCI/WDAC, refs | NEEDS MINOR REVISION |
| `dll-hijacking.md` | 3,227 | Strong + wrapped C/cmd blocks; add KnownDLLs/SafeDllSearchMode internals & refs | NEEDS MINOR REVISION |
| `lsass-deep-dive.md` | 1,483 | Empty `Attack Surface Map` section; add `_PS_PROTECTION`, ALPC VTL1 details & refs | NEEDS TECHNICAL REVISION |
| `metasploit-post-exploitation.md` | 3,497 | Strong command coverage; add references & defensive telemetry notes | NEEDS MINOR REVISION |
| `meterpreter-internals.md` | 3,288 | Strong reflective DLL coverage; clean placeholder note & add refs | NEEDS MINOR REVISION |
| `process-hollowing.md` | 3,121 | 29 H2s (flat hierarchy — needs H2/H3 structuring), add VAD/PEB refs | NEEDS MINOR REVISION |
| `processes-vs-programs.md` | 1,624 | Good prose; add references & `EPROCESS`/`PEB` structure summary | NEEDS MINOR REVISION |
| `win32-api-vs-native-api.md` | 1,412 | Good prose; add `syscall` stub & hook/unhook telemetry notes + refs | NEEDS MINOR REVISION |

### Offensive Security Playbook (`src/content/playbook/`)
12 chapters currently `519–1,017` words each (all concise cheat-sheet depth, 0 formal References sections). Target: deepen each chapter's internal mechanics, argument explanations, failure modes, and detection/hardening notes across Batches 3–5.

### Labs (`src/content/labs/`)
- `devhub.md` (3,244 words) — NEEDS MINOR REVISION (add summary & defensive lessons)
- `active.md` (580 words), `bedside.md` (570 words), `forest.md` (584 words) — NEEDS TECHNICAL REVISION (expand why each vuln works + detection/remediation)
- `reactor.md` (438 words), `sauna.md` (460 words) — NEEDS TECHNICAL REVISION (expand underlying protocol/exploit reasoning + remediation)

### Research Briefs (`src/content/research/`)
All 6 briefs (`189–248` words) are concise index summaries linking to full blog posts/projects — expand into standalone technical summaries with clear scope, methodology, and authoritative references.

### Projects (`src/content/projects/`)
- `reflexionx.md` (526 words), `swath.md` (698 words), `windows-kernel-internals-lab.md` (437 words) — NEEDS MINOR REVISION (add execution flow, dependencies, verified limitations & future work)
- `wintrace.md` (285 words) — INCOMPLETE — SOURCE MATERIAL REQUIRED (intentionally restricted unpublished research concept)
