# Void Researcher — Content Inventory

Last updated: 2026-12-24

This inventory covers every Markdown content item under `src/content/` (41 files across 5 Astro content collections). Word counts are approximate body word counts (code blocks included; YAML frontmatter excluded). Editorial status is owned by [`EDITORIAL_AUDIT.md`](./EDITORIAL_AUDIT.md); this file records what exists, what it is based on, and what remains unverified.

## Summary

| Collection | Files | Approx. words | Notes |
|---|---:|---:|---|
| `blog/` | 13 | 38,723 | 13 technical articles; two series (Windows Internals with 9 parts, Active Directory with 3 parts) |
| `playbook/` | 12 | 23,387 | Numbered 12-chapter offensive security curriculum |
| `labs/` | 6 | 10,927 | HTB/AD walkthroughs preserving original notes and flags |
| `research/` | 6 | 9,847 | Standalone research briefs linked to articles and repositories |
| `projects/` | 4 | 2,677 | 3 public repo dossiers + 1 restricted research concept (`wintrace.md`) |
| **Total** | **41** | **85,561** | All frontmatter parses; 0 missing internal links/images; 0 heading-level jumps |

Other site content and assets verified:

- Site pages under `src/pages/` (home, about, blog/labs/playbook/projects/research indexes and detail routes, contact, 404, RSS, robots, search index).
- Local images under `public/images/` (`domain-authentication/`, `meterpreter-internals/`, `vault/`) and fonts under `public/fonts/`; all markdown image references and frontmatter `coverImage` paths resolve.
- `src/components/TableOfContents.astro` mobile disclosure closes after anchor jump; rail TOC marks active heading with `aria-current="location"`.
- Prior content counts corrected in `README.md` (6 practical HTB labs) and `src/pages/about.astro` (13 technical deep dives).

## Blog — `src/content/blog/` (13 articles)

| File | Words | Series / Part | Source basis | Editorial status | Missing or unverified information |
|---|---:|---|---|---|---|
| `active-directory-domain-authentication.md` | 6,284 | AD / 1 | Original author notes + RFC 4120/4757 + MS-NLMP + Microsoft Learn | PUBLISHABLE | Conceptual/teaching formulas labeled as simplified; no packet capture included; key-usage/ticket-vs-outer-`enc-part` corrected |
| `active-directory-introduction.md` | 1,645 | AD / 0 | Original author notes + Microsoft Learn/OpenSpecs + RFC 4120 | PUBLISHABLE | Architecture primer; no lab commands/outputs; replication/site and boundary sections added |
| `apc-injection.md` | 2,053 | Windows Internals / 1 | Original author PoC + kernel/APC references | NEEDS MINOR REVISION | C PoC and lab steps preserved but not recompiled/re-executed in this audit; verify behavior on current Windows builds |
| `byovd-explained.md` | 2,579 | Windows Internals / 7 | Original author essay + Microsoft Learn HVCI/VBS/blocklist + LOLDrivers + MITRE | PUBLISHABLE | HVCI/WDAC limits clarified; original Lazarus/real-world claims remain high-level without case citations; lab is isolated-VM oriented |
| `dll-hijacking.md` | 3,684 | Windows Internals / 4 | Original author notes + Microsoft Learn DLL search order + MITRE T1574 | PUBLISHABLE | ProcMon/C code examples not re-run in this audit; build-specific behavior should be rechecked on current Windows |
| `kerberoasting-and-asrep-roasting.md` | 2,218 | AD / 2 | Original HTB/Academy outputs + RFC 4120/4757 + Hashcat docs + Microsoft Learn | PUBLISHABLE | Original mixed `HACKYCORP`/`INLANEFREIGHT` lab captures and `sqldev`/`sqlprod`/`sqlqa` naming inconsistency are explicitly flagged, not fabricated into one transcript |
| `lsass-deep-dive.md` | 2,717 | Windows Internals / 5 | Original author notes + Microsoft Learn LSA/Credential Guard/PPL + Sysmon/MITRE | PUBLISHABLE | Credential Guard/LSAIso scope corrected; live dump behavior depends on build/patch/LSA protection configuration |
| `metasploit-post-exploitation.md` | 4,117 | none | Original author notes + Rapid7 documentation | NEEDS MINOR REVISION | Broad tutorial with preserved placeholders (`CONNECTION_IP`) and residual copy typos; heading hierarchy normalized; commands/payload outputs not re-run here |
| `meterpreter-internals.md` | 4,776 | Windows Internals / 8 | Original author research + Stephen Fewer RDI + PE/Windows internals + MITRE | PUBLISHABLE | Original diagrams/screenshots preserved; behavior depends on Meterpreter build/architecture and loader implementation |
| `process-hollowing.md` | 3,275 | Windows Internals / 6 | Original author notes + Microsoft Learn/Nt APIs + MITRE T1055.012 | PUBLISHABLE | Seven-step mechanics and VAD invariants documented; PoC/code not re-executed in this audit |
| `processes-vs-programs.md` | 1,643 | Windows Internals / 2 | Original author notes + Windows Internals references | NEEDS MINOR REVISION | Compact conceptual article; lab section is brief and could use deeper token/VAD/process context or a preserved capture |
| `win32-api-vs-native-api.md` | 2,086 | Windows Internals / 3 | Original author notes + Microsoft Learn Nt/Zw + Windows Internals | PUBLISHABLE | SSN example qualified as build-dependent/illustrative; corrected `Nt*`/`Zw*` and `PreviousMode`; diagram visuals are text |
| `windows-internals-introduction.md` | 1,646 | Windows Internals / 0 | Original author notes + Microsoft Learn + *Windows Internals* 7th ed. | PUBLISHABLE | Architecture primer; memory/token/mitigation/boundary sections added; no lab commands by design |

## Playbook — `src/content/playbook/` (12 chapters)

| File | Words | Source basis | Editorial status | Missing or unverified information |
|---|---:|---|---|---|
| `01-reconnaissance-and-enumeration.md` | 2,186 | Original vault notes + tool documentation | PUBLISHABLE | Commands are reference syntax with placeholders; not live-tested in this environment; scan/IDS effects depend on target network |
| `02-service-and-protocol-attacks.md` | 2,426 | Original notes + Microsoft Learn SMB/MS14-025/Remote Credential Guard + tool docs | PUBLISHABLE | SMB signing defaults corrected and qualified by Windows version/SKU; commands not live-tested |
| `03-web-application-exploitation.md` | 2,059 | Original notes + W3C/OWASP/CWE + tool docs | NEEDS MINOR REVISION | Breadth-first coverage of many vulnerability classes; each class is compact and would benefit from deeper per-class mechanics and current tool syntax checks |
| `04-initial-access-and-file-transfers.md` | 1,839 | Original notes + shell/tool documentation + Microsoft Learn Sysmon | PUBLISHABLE | Transfer commands are reference patterns; version-specific shell behavior/encoding not re-tested |
| `05-windows-privilege-escalation.md` | 1,815 | Original notes + Microsoft Learn privilege constants/AccessChk + tool docs | PUBLISHABLE | Potato/token/UAC examples remain compact; current Windows patch levels can change which techniques work |
| `06-linux-privilege-escalation.md` | 1,816 | Original notes + GTFOBins/LinPEAS/HackTricks + tool docs | PUBLISHABLE | GTFOBins/HackTricks URLs updated to live pages; kernel/container escapes depend on configuration/version |
| `07-credential-harvesting-and-cracking.md` | 1,570 | Original notes + Microsoft Learn LSA/Credential Guard + Hashcat/Impacket docs | NEEDS MINOR REVISION | Broad coverage of SAM/LSASS/DPAPI/browser/Snaffler/Hashcat/John; compact per secret store and tools not re-run here |
| `08-lateral-movement-and-pivoting.md` | 1,916 | Original notes + Microsoft Learn Remote Credential Guard/Protected Users + tool docs | PUBLISHABLE | Tunnel/remote-exec syntax is reference-level; EDR/network telemetry depends on environment |
| `09-active-directory-architecture-and-enumeration.md` | 1,904 | Original notes + Microsoft Learn AD DS/OpenSpecs + BloodHound/NetExec docs | PUBLISHABLE | Enumeration commands are reference syntax; BloodHound collection impact/scope depends on engagement |
| `10-active-directory-attacks-and-abuse.md` | 2,339 | Original notes + Certipy/SpecterOps + Microsoft Learn + MITRE | PUBLISHABLE | Shadow Credentials/UnPAC and delegation limits qualified; ESC families evolve and require version-specific verification |
| `11-av-edr-evasion-and-windows-tradecraft.md` | 1,668 | Original notes + Microsoft Learn AMSI/HVCI/ETW/Sysmon/blocklist + MITRE | PUBLISHABLE | Mechanics/limits/telemetry added; EDR effectiveness is product/version/policy-specific and not generalized as a universal bypass |
| `12-red-team-persistence-c2-and-opsec.md` | 1,849 | Original notes + Microsoft Learn privileged access/krbtgt/Protected Users/Credential Guard/SMB signing + MITRE | PUBLISHABLE | Golden/Silver Ticket, `AdminSDHolder`, Skeleton Key, C2 and hardening table qualified; operational commands require authorized scope and lab validation |

## Labs — `src/content/labs/` (6 walkthroughs)

| File | Words | Source basis | Editorial status | Missing or unverified information |
|---|---:|---|---|---|
| `active.md` | 1,491 | Author's preserved HTB/AD notes + MS14-025/SMB/Kerberos mechanics + references | PUBLISHABLE | Original commands/outputs preserved; target hostnames/credentials are lab-placeholder or redacted; lab behavior not re-run |
| `bedside.md` | 1,233 | Author's preserved notes + verified CVEs `CVE-2025-64512`, `CVE-2025-70559`, `CVE-2025-59341`, `CVE-2025-58756` + references | NEEDS MINOR REVISION | Exact vulnerable package/image versions inside the HTB box were not archived; walkthrough is concise |
| `devhub.md` | 5,036 | Author's preserved 42-section walkthrough + plant/API analysis + remediation matrix/references | PUBLISHABLE | Original `<REDACTED>` secrets remain redacted; `PATH` escalation vector remains untested as noted in source audit |
| `forest.md` | 1,291 | Author's preserved HTB notes + `MS-SAMR`/Kerberos/DCSync mechanics + references | PUBLISHABLE | Original chain preserved with placeholder/redacted values; not re-run in this audit |
| `reactor.md` | 948 | Author's preserved notes + `CVE-2025-55182` + Flask/Node/V8/SQLite mechanics + references | NEEDS MINOR REVISION | Compact walkthrough with limited command/output granularity; exact lab versions/timing not archived |
| `sauna.md` | 928 | Author's preserved HTB notes + `kerbrute`/AS-REP/Hashcat/DCSync mechanics + references | NEEDS MINOR REVISION | Exact returned `etype` (`$krb5asrep$18$` vs `-m 18200`) is ambiguous in the original capture; preserved as noted in source audit |

## Research — `src/content/research/` (6 briefs)

| File | Words | Source basis | Editorial status | Missing or unverified information |
|---|---:|---|---|---|
| `active-directory-authentication-internals.md` | 1,346 | Protocol specs (RFC 4120/4757, MS-NLMP) + Microsoft Learn + MITRE | NEEDS MINOR REVISION | Some references (MS-PAC, MS-NRPC, event-ID article, MITRE T1558 entries) are named without direct URLs; brief remains concise |
| `context-aware-xss-and-csp-validation.md` | 1,767 | W3C CSP3/HTML/Trusted Types + OWASP + CWE-79 + ReflexionX repo audit | PUBLISHABLE | Browser behavior verified in the brief conceptually; ReflexionX pipeline was not rebuilt/re-run in this audit |
| `edr-hooking-callbacks-and-byovd.md` | 1,726 | Microsoft Learn Nt/Zw, Filter Manager, ObRegisterCallbacks, HVCI + LOLDrivers + repo lab notes | NEEDS MINOR REVISION | Frontmatter `lab-verified` reflects author/repo lab notes; this audit did not capture fresh WinDbg/Sysmon output; some MITRE references lack direct URLs |
| `in-memory-execution-and-hollowing.md` | 1,755 | Microsoft Learn PE/DLL/mitigation APIs + Stephen Fewer RDI + repo analysis + Sysmon | NEEDS MINOR REVISION | Fewer paper and MITRE entries are named without direct URLs; no new memory-artifact capture was produced |
| `tag-driven-recon-and-siem-telemetry.md` | 1,639 | SWATH code/dossier audit + MITRE + Sysmon + CEF/LEEF/Splunk references | NEEDS MINOR REVISION | CEF/LEEF/Splunk references are named without direct URLs; code-audit claims were not runtime-tested in this environment |
| `windows-api-and-process-boundaries.md` | 1,614 | Original notes + Microsoft Learn user/kernel mode, Nt/Zw, memory, DeviceIoControl, Sysmon + *Windows Internals* | PUBLISHABLE | Corrected `Nt*`/`Zw*`/`PreviousMode` and illustrative SSN caveats; lab statements are documentation-based |

## Projects — `src/content/projects/` (4 dossiers)

| File | Words | Source basis | Editorial status | Missing or unverified information |
|---|---:|---|---|---|
| `reflexionx.md` | 860 | Direct audit of `Nimesh-Nakum/ReflexionX` repository + docs/references | PUBLISHABLE | 10-phase pipeline verified from repository structure; dependencies/limitations documented; not built or executed in this environment |
| `swath.md` | 902 | Direct audit of `SWATH-Project/SWATH---AI-Powered-Bug-Hunter` repository + docs/references | PUBLISHABLE | 19-module implementation vs README "31 tools" discrepancy explicitly documented; not run in this environment |
| `windows-kernel-internals-lab.md` | 645 | Direct audit of `Nimesh-Nakum/windows-kernel-internals-lab` repository + docs/references | PUBLISHABLE | 6 guides and 615-line `process_hollowing.c` verified; compiled driver `.c` files are referenced rather than committed; `testsigning` safety warning present |
| `wintrace.md` | 270 | Original restricted research concept note | INCOMPLETE — SOURCE MATERIAL REQUIRED | Intentionally restricted/unpublished concept; architecture details withheld pending source/design publication |

## Cross-Checks and Known Gaps

- **Not run:** `npm run check` / `npm run build` — `npm`/`npx`/`node_modules` are absent in this environment and `corepack npm` cannot fetch the registry. All validation was static; see `SOURCE_INTEGRITY_AUDIT.md` for the build limitation and commands to run when dependencies are available.
- **Static checks:** 41/41 frontmatter files parsed; 0 heading-level jumps; 0 missing internal routes/images/asset references; `git diff --check` clean.
- **External references:** 128 unique URLs extracted from content/frontmatter; 118 returned HTTP 200 to scripted requests. 10 returned HTTP 403 bot protection (8 Medium author mirrors and 2 W3C specs); W3C CSP3 and a Medium sample opened successfully with alternate fetching. Medium mirrors remain as preserved author links and were not individually dereferenced in this environment.
- **Original research identity:** no original files were deleted and no lab results/screenshots/tool output were fabricated. Preserved original outputs with known inconsistencies are explicitly annotated where corrected or contextualized.
