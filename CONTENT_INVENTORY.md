# Void Researcher — Content Inventory

Last updated: 2026-12-24

This inventory covers every Markdown content item under `src/content/` (46 files across 5 Astro content collections). Word counts are approximate body word counts (code blocks included; YAML frontmatter excluded). Editorial status is owned by [`EDITORIAL_AUDIT.md`](./EDITORIAL_AUDIT.md); this file records what exists, what it is based on, and what remains unverified.

## Summary

| Collection | Files | Approx. words | Notes |
|---|---:|---:|---|
| `blog/` | 13 | 38,723 | 13 technical articles; two series (Windows Internals with 9 parts, Active Directory with 3 parts) |
| `playbook/` | 17 | 76,209 | Expanded 17-chapter offensive security, red-team operations, cloud/container, human-layer, physical/wireless, research, and purple-team curriculum |
| `labs/` | 6 | 10,927 | HTB/AD walkthroughs preserving original notes and flags |
| `research/` | 6 | 9,847 | Standalone research briefs linked to articles and repositories |
| `projects/` | 4 | 2,677 | 3 public repo dossiers + 1 restricted research concept (`wintrace.md`) |
| **Total** | **46** | **138,383** | All frontmatter parses; 0 missing internal links/images; 0 heading-level jumps |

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

## Playbook — `src/content/playbook/` (17 chapters)

| File | Words | Source basis | Editorial status | Missing or unverified information |
|---|---:|---|---|---|
| `01-reconnaissance-and-enumeration.md` | 4,769 | Original vault notes + tool documentation + RFCs | PUBLISHABLE | Expanded with scoping/RoE, passive/active recon, IPv6, JS/API discovery, automation/evidence discipline; commands remain reference syntax with placeholders and were not live-tested |
| `02-service-and-protocol-attacks.md` | 4,827 | Original notes + Microsoft Learn SMB/MS14-025/Remote Credential Guard + tool docs | PUBLISHABLE | Expanded service-depth, database/container/K8s/Jenkins/IPMI/SIP checks, brute-force safety and labs; SMB signing defaults version/SKU-qualified; commands not live-tested |
| `03-web-application-exploitation.md` | 5,926 | Original notes + W3C/OWASP/CWE + tool docs | PUBLISHABLE | Expanded Burp workflow, advanced SQLi/NoSQL/ORM, XSS/CSP/CSRF/CORS, SSRF/XXE/desync, LFI/upload/deserialization, JWT/OAuth/SAML/API/GraphQL, logic/race/cache/WAF; not live-tested |
| `04-initial-access-and-file-transfers.md` | 4,448 | Original notes + shell/tool documentation + Microsoft Learn Sysmon | PUBLISHABLE | Expanded initial-access taxonomy, shell selection, native execution primitives, payload/build formats, phishing delivery layer, egress/transfer cookbook, telemetry and labs; not live-tested |
| `05-windows-privilege-escalation.md` | 5,377 | Original notes + Microsoft Learn privilege constants/AccessChk + tool docs | PUBLISHABLE | Expanded token/integrity/UAC model, `Se*` privilege abuse matrix, enumeration, Potato/token, service/task/registry/DLL/backup abuse, UAC/AppLocker/WDAC/kernel boundary, credential/AD-host paths; patch-level sensitivity remains |
| `06-linux-privilege-escalation.md` | 5,045 | Original notes + GTFOBins/LinPEAS/HackTricks + tool docs | PUBLISHABLE | Expanded manual enum, sudo/GTFOBins/capabilities, SUID/SGID/library/cron/systemd/logrotate/wildcard injection, kernel CVE workflow, credential hunting, container/K8s paths and labs; kernel/container behavior environment-dependent |
| `07-credential-harvesting-and-cracking.md` | 5,166 | Original notes + Microsoft Learn LSA/Credential Guard + Hashcat/Impacket docs | PUBLISHABLE | Expanded Windows/Linux credential extraction matrix, DCSync/DPAPI/browser/ticket mechanics, relay workflows, Hashcat modes/attack strategies/rules, John/archive/keys, wordlists, defense and labs; commands not re-run |
| `08-lateral-movement-and-pivoting.md` | 4,452 | Original notes + Microsoft Learn Remote Credential Guard/Protected Users + tool docs | PUBLISHABLE | Expanded remote-execution comparison, Impacket/NetExec/PsExec/WMI/DCOM/WinRM/RDP, credential/ticket guidance, tunnels/pivots, double-pivot routing, telemetry and references; updated Ligolo-ng syntax and tool name; commands reference-level |
| `09-active-directory-architecture-and-enumeration.md` | 4,765 | Original notes + Microsoft Learn AD DS/OpenSpecs + BloodHound/NetExec docs | PUBLISHABLE | Expanded logical/physical structure, partitions/filters, LDAP cookbook, NetExec/BloodHound/ldapdomaindump/enum4linux/PowerView/SharpHound, ADCS/trust/GPO/delegation/DNS enum, BloodHound edge interpretation and OPSEC; commands reference-level |
| `10-active-directory-attacks-and-abuse.md` | 6,487 | Original notes + Certipy wiki/SpecterOps + Microsoft Learn + MITRE | PUBLISHABLE | Expanded Kerberos roasting/brute force/delegation/RBCD/tickets, ACL/Shadow Credentials, ESC1–ESC17 reference with Certipy commands, coercion/relay/CVE boundaries, trusts/DCSync/DCShadow and labs; ESC coverage evolves and requires version-specific verification |
| `11-av-edr-evasion-and-windows-tradecraft.md` | 3,870 | Original notes + Microsoft Learn AMSI/HVCI/ETW/Sysmon/blocklist + MITRE + detection tooling docs | PUBLISHABLE | Added Windows internals for detection engineers, Sysmon/Windows event map, ETW/AMSI tooling, detection-engineering workflow, endpoint hardening controls, labs and references; EDR effectiveness is product/version/policy-specific and not generalized as a universal bypass |
| `12-red-team-persistence-c2-and-opsec.md` | 4,844 | Original notes + Microsoft Learn privileged access/krbtgt/Protected Users/Credential Guard/SMB signing + MITRE + Sliver/Mythic/Cobalt Strike docs | PUBLISHABLE | Expanded Windows/Linux/cloud/K8s persistence, C2 framework commands, redirector architecture/TLS/OPSEC, objective/data/cleanup discipline and labs; commands are authorized-lab reference syntax and were not live-tested |
| `13-phishing-social-engineering-and-human-layer-attacks.md` | 3,275 | MITRE ATT&CK + Microsoft Learn/Entra + RFC 7208/6376/7489 + GoPhish/Evilginx/CISA docs | PUBLISHABLE | New chapter: authorization/safety, human-risk taxonomy, OSINT pretexting, SPF/DKIM/DMARC and sending hygiene, GoPhish workflow, Evilginx/AiTM and session-token limits, OAuth consent/MFA fatigue/token attacks, vishing/smishing/deepfakes, safety/metrics/defense and labs; no real employee campaign executed |
| `14-cloud-hybrid-identity-and-container-red-teaming.md` | 4,125 | AWS/Azure/GCP/Kubernetes/Microsoft Learn/Entra docs + ROADtools/AADInternals/AzureHound/Pacu/ScoutSuite/Prowler/CloudFox docs | PUBLISHABLE | New chapter: cloud identity/trust model, unauthenticated recon, IMDS/metadata paths, AWS/Azure-Entra/GCP privilege escalation, Kubernetes RBAC/container/kubelet and hybrid AD Connect/AD FS/PRT paths, persistence/detection/cleanup and labs; commands require authorized tenant/account scope and current-version checks |
| `15-engagement-management-reporting-and-purple-teaming.md` | 3,055 | MITRE ATT&CK/CTID + NIST SP 800-115 + CVSS/EPSS/CISA KEV + Atomic Red Team/Caldera/Sigma docs | PUBLISHABLE | New chapter: engagement types, scoping/RoE/legal, threat-informed emulation planning, communication/evidence/safe exploitation, purple-team workflow/test cards/detection-as-code/metrics, scoring, report/QA standards, cleanup/retest and templates; operational templates not yet exercised in a client engagement here |
| `16-wireless-physical-and-hardware-red-teaming.md` | 2,845 | Wi-Fi Alliance/IEEE/NIST + aircrack-ng/hcxtools/hashcat/eaphammer/hostapd-mana/Proxmark3/bettercap/kismet docs + USB/DMA/MITRE | PUBLISHABLE | New chapter: RF/Wi-Fi/WPA/WPA3/802.1X/rfid/bluetooth/SDR fundamentals, monitor-mode capture/cracking, WPS/enterprise/rogue AP, physical access/badge/lock/reader testing, USB/HID/implants, detection/hardening and labs; legal/RF safety strongly bounded, no real-site entry executed |
| `17-vulnerability-research-fuzzing-and-exploit-development.md` | 2,933 | CVE/NVD/CVSS + AFL++/libFuzzer/honggfuzz/boofuzz/radamsa + Ghidra/radare2/pwndbg/pwntools + Semgrep/CodeQL/capa/BinDiff docs | PUBLISHABLE | New chapter: vulnerability classes, research workflow, source/static audit, binary RE/dynamic analysis, fuzzing harnesses/corpus/crash triage, mitigations/exploitability constraints, patch diffing, mobile/firmware basics, coordinated disclosure/CVE reporting and labs; no live vulnerability discovery or exploit execution performed in this audit |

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
- **Static checks:** 46/46 frontmatter files parsed; 0 heading-level jumps; 0 missing internal routes/images/asset references; `git diff --check` clean.
- **External references:** 307 unique external Markdown links extracted from content files; 305 returned HTTP 200 to scripted requests; 2 returned HTTP 403 bot-protection (`cobaltstrike.com`, `iso.org` standard page), which are official vendor/standards sites and remain as primary references.
- **Original research identity:** no original files were deleted and no lab results/screenshots/tool output were fabricated. Preserved original outputs with known inconsistencies are explicitly annotated where corrected or contextualized. The Playbook expansion adds explicit authorized/lab framing, primary-source links, and reference-only command syntax rather than fabricated live output.
