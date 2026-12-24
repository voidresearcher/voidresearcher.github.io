# Void Researcher — Editorial Audit & Publication Tracker

Last updated: 2026-12-24

> **Correction to prior audit:** earlier revisions rated essentially all 41 content files **PUBLISHABLE**. That rating was overstated. A standalone site can publish technically useful notes with transparent caveats, but several articles, labs, and research briefs remain compact, lack preserved runtime evidence, or have incomplete reference links. This revision assigns honest, differentiated statuses and records residual work rather than treating the audit as complete praise.

## Audit Scope and Method

- **Reviewed statically/source-side:** all 46 Markdown files under `src/content/` (including the expanded 17-chapter Playbook), frontmatter schemas, internal links/images, headings, references, series metadata, and the site's reading components.
- **Primary-source checks applied where claims were corrected:** RFC 4120/4757/6376/7208/7489/8446, Microsoft Learn (HVCI/VBS, Credential Guard, LSA protection, SMB signing, Nt/Zw and `PreviousMode`, Sysmon, Protected Users, Remote Credential Guard, driver blocklist, ETW, Defender/ASR, Entra ID/AD Connect/AD FS/device control), Hashcat example hashes, W3C CSP3/HTML/Trusted Types, OWASP/CWE-79, MITRE ATT&CK/CTID, CISA phishing-resistant MFA, GoPhish/Evilginx, AWS/Azure/GCP/Kubernetes docs, Sliver/Mythic/Cobalt Strike docs, aircrack-ng/hcxtools/eaphammer/Proxmark3 docs, and AFL++/libFuzzer/honggfuzz/boofuzz/Ghidra/pwntools/Semgrep/CodeQL project documentation.
- **Not performed:** no live Windows VM, HTB instance, exploit, or tool command was re-executed, and `npm run check` / `npm run build` could not run because this environment has no `npm`/`node_modules` (see “Build & QA Status”). Existing author lab notes, commands, screenshots, and outputs were preserved; nothing was fabricated to fill gaps.

## Status Legend

- **PUBLISHABLE** — Reviewed for major factual/structural issues, has enough depth for its stated scope, and any remaining limitations are documented. Does not mean every command/exploit was re-executed or that detections are universal.
- **NEEDS MINOR REVISION** — Useful, reviewed content, but still compact/shallow in places, missing direct citation links, relies on an unarchived lab version, or has not been re-validated at runtime.
- **NEEDS TECHNICAL REVISION** — Missing major mechanics, contains unresolved core factual errors, or has broken structure. (None currently assigned after this pass.)
- **INCOMPLETE — SOURCE MATERIAL REQUIRED** — Intentionally restricted concept or placeholder lacking source material.

## Status Summary

| Collection | PUBLISHABLE | NEEDS MINOR REVISION | NEEDS TECHNICAL REVISION | INCOMPLETE |
|---|---:|---:|---:|---:|
| Blog (13) | 10 | 3 | 0 | 0 |
| Playbook (17) | 17 | 0 | 0 | 0 |
| Labs (6) | 3 | 3 | 0 | 0 |
| Research (6) | 2 | 4 | 0 | 0 |
| Projects (4) | 3 | 0 | 0 | 1 |
| **Total (46)** | **35** | **10** | **0** | **1** |

Per-file source basis and missing-information flags are recorded in [`CONTENT_INVENTORY.md`](./CONTENT_INVENTORY.md). Factual corrections and validation notes are in [`SOURCE_INTEGRITY_AUDIT.md`](./SOURCE_INTEGRITY_AUDIT.md).

---

## Blog — `src/content/blog/`

| Article | Status | Review Notes / Remaining Work |
|---|---|---|
| `active-directory-domain-authentication.md` | PUBLISHABLE | Long-form Kerberos/NTLM walkthrough; AS-REP/TGS-REP ticket vs outer `enc-part` and key-usage explanations added; NTLM validation path qualified. Formulas are explicitly teaching simplifications; no packet capture included. |
| `active-directory-introduction.md` | PUBLISHABLE | Expanded architecture primer with replication/sites, directory attributes that drive auth, forest/domain boundary nuance, and defensive telemetry. No lab output expected at this level. |
| `apc-injection.md` | NEEDS MINOR REVISION | Strong `KAPC`/user-APC/alertable-wait mechanics and preserved C PoC, but code was not recompiled or run in this audit; verify current Windows build behavior/offsets before claiming current lab validation. |
| `byovd-explained.md` | PUBLISHABLE | HVCI/VBS/WDAC/blocklist claims corrected and qualified; retains original essay/PoC narrative. Real-world claims are contextual, not newly sourced case studies. |
| `dll-hijacking.md` | PUBLISHABLE | Detailed search-order, ProcMon methodology, proxy DLL, and detection content; commands/screenshots preserved and not re-run here. |
| `kerberoasting-and-asrep-roasting.md` | PUBLISHABLE | Corrected RFC 4757/4120 key-usage and ticket-vs-outer-`enc-part` distinctions, AES salt/etype negotiation, Hashcat modes, gMSA wording, and `Get-ADUser` filter. Original lab captures retained with mixed-domain/account-name inconsistency explicitly flagged. |
| `lsass-deep-dive.md` | PUBLISHABLE | Corrected LSAIso/Credential Guard scope, PPL nuances, WDigest behavior, `_PS_PROTECTION` values, tables, diagnostic commands, and references. Runtime behavior remains configuration/build-dependent. |
| `metasploit-post-exploitation.md` | NEEDS MINOR REVISION | Broad reference tutorial; heading hierarchy was normalized (H2/H3), but residual copy typos/placeholders (`CONNECTION_IP`) remain and generated payload/output steps were not re-run. |
| `meterpreter-internals.md` | PUBLISHABLE | Deep reflective-injection/PE/relocation/IAT/loader walkthrough with preserved original diagrams; series metadata added (Part 8). Loader behavior depends on implementation/build. |
| `process-hollowing.md` | PUBLISHABLE | Seven-step hollowing mechanics, VAD/memory invariants, failure modes, and detection artifacts; headings restructured for readable hierarchy. PoC not re-executed. |
| `processes-vs-programs.md` | NEEDS MINOR REVISION | Compact conceptual article (~1.6k words); lab section is brief and could be deepened with actual process-memory/token observations or captures. |
| `win32-api-vs-native-api.md` | PUBLISHABLE | `Nt*`/`Zw*` and `PreviousMode` corrected; SSN/binary examples qualified as build-dependent/illustrative; heading/table presentation retained. |
| `windows-internals-introduction.md` | PUBLISHABLE | Added memory/VAD/page-protection, tokens/integrity levels, VBS/HVCI/PPL/Credential Guard boundaries, and roadmap Part 9 link to Meterpreter. |

### Blog Priority Follow-ups

1. Recompile/run the `apc-injection.md` and `process-hollowing.md` PoCs in an isolated Windows lab and replace “working” claims with dated build/version notes.
2. Tighten `processes-vs-programs.md` with a concrete token/EPROCESS/VAD observation or trimmed claims if no capture is available.
3. Copy-edit `metasploit-post-exploitation.md` for residual typos/inconsistent punctuation and clearly mark `CONNECTION_IP` placeholders.

---

## Playbook — `src/content/playbook/`

| Chapter | Status | Review Notes / Remaining Work |
|---|---|---|
| `01-reconnaissance-and-enumeration.md` | PUBLISHABLE | Expanded with engagement scoping/RoE, OSINT/RDAP/ASN/TLS/subdomain-takeover/cloud-storage recon, Masscan/Naabu/IPv6, JS/API discovery, automation/evidence discipline, labs and references. Commands use placeholders and are reference syntax, not live transcripts. |
| `02-service-and-protocol-attacks.md` | PUBLISHABLE | Expanded SSH/Telnet/VNC/X11, RPC/LDAP/Kerberos/WinRM, MSSQL/MySQL/PostgreSQL/Oracle/Redis/MongoDB/Elasticsearch/Docker/K8s/Jenkins/Tomcat/IPMI/NTP/rsync/SIP checks, brute-force/spray safety, labs and references; SMB signing defaults version/SKU-qualified. |
| `03-web-application-exploitation.md` | PUBLISHABLE | Expanded with Burp workflow, advanced SQLi/NoSQL/ORM, XSS/CSP/CSRF/CORS/postMessage, SSRF/cloud metadata/XXE/desync, LFI/RFI/upload/deserialization, JWT/OAuth/OIDC/SAML/API/GraphQL/WebSocket, logic/race/cache/host-header/WAF bypass, labs and references. Tool behavior still requires version-specific lab validation. |
| `04-initial-access-and-file-transfers.md` | PUBLISHABLE | Expanded with initial-access taxonomy, shell decision matrix, native Windows/Linux primitives, payload formats/msfvenom/handlers/loaders, phishing/SMTP layer, egress checks and transfer cookbook, detection/hardening, labs and references; still version-dependent and not live-tested. |
| `05-windows-privilege-escalation.md` | PUBLISHABLE | Expanded with token/integrity/UAC model, full `Se*` privilege abuse matrix, native/PowerShell/AccessChk/ACL enumeration, SeImpersonate/Potato, service/task/registry/DLL/backup abuse, UAC/AppLocker/WDAC/kernel/CVE boundaries, credential hunting and AD-host paths; patch-level sensitivity remains. |
| `06-linux-privilege-escalation.md` | PUBLISHABLE | Expanded with manual/tool enumeration, sudo/GTFOBins/environment attacks, capabilities, SUID/SGID/Glibc/library analysis, cron/systemd/logrotate/wildcard injection, kernel CVE workflow, credential hunting, container/Kubernetes paths, labs and references; container/kernel behavior environment-dependent. |
| `07-credential-harvesting-and-cracking.md` | PUBLISHABLE | Expanded with Windows/Linux credential-extraction matrix, hives/LSASS/DCSync/DPAPI/browser/tickets, relay workflows, comprehensive Hashcat modes/attack modes/rules/sessions, John/archive/private-key cracking, wordlists/strategy, defense and labs; commands not re-run here. |
| `08-lateral-movement-and-pivoting.md` | PUBLISHABLE | Expanded with remote-execution comparison, Impacket/NetExec/PsExec/WMI/DCOM/WinRM/RDP/schtasks/service syntax, credential/ticket guidance, SSH/sshuttle/socat/Chisel/Gost/DNS/ICMP/C2 tunnels, double-pivot caveats, telemetry/hardening, labs and references; updated Sliver/Ligolo-ng syntax. |
| `09-active-directory-architecture-and-enumeration.md` | PUBLISHABLE | Expanded with logical/physical architecture, partitions/attributes/bitwise filters, LDAP cookbook, NetExec/BloodHound/ldapdomaindump/enum4linux/PowerView/SharpHound, ADCS/trust/GPO/DNS/delegation enumeration, BloodHound edge interpretation, OPSEC/telemetry and labs. |
| `10-active-directory-attacks-and-abuse.md` | PUBLISHABLE | Expanded with Kerberos roasting/brute force/delegation/RBCD/tickets, ACL/Shadow Credentials, ESC1–ESC17 reference with Certipy commands, coercion/relay/CVE boundaries, trusts/DCSync/DCShadow, labs and telemetry; ESC families evolve and require version-specific verification. |
| `11-av-edr-evasion-and-windows-tradecraft.md` | PUBLISHABLE | Expanded with Windows internals for detection engineers, Sysmon/Windows event map, ETW/AMSI tooling, detection-engineering workflow, endpoint hardening controls (ASR/WDAC/CIG/ACG/Credential Guard/HVCI/PowerShell), labs and references; explicitly avoids universal bypass claims. |
| `12-red-team-persistence-c2-and-opsec.md` | PUBLISHABLE | Expanded with Windows/Linux/cloud/K8s persistence, C2 framework command references (Metasploit, Sliver, Mythic, Cobalt Strike concepts), redirector architecture/TLS/OPSEC, objective execution/data handling/cleanup, labs and references; commands are authorized-lab reference syntax. |
| `13-phishing-social-engineering-and-human-layer-attacks.md` | PUBLISHABLE | New comprehensive chapter: authorization/safety/RoE, human-risk taxonomy, OSINT pretexting, SPF/DKIM/DMARC and sending hygiene, GoPhish workflow, Evilginx/AiTM/session capture limits, OAuth consent/MFA fatigue/token attacks, vishing/smishing/deepfakes/helpdesk, safety/metrics/defense and labs; no real employee campaign executed. |
| `14-cloud-hybrid-identity-and-container-red-teaming.md` | PUBLISHABLE | New comprehensive chapter: cloud identity/trust model, unauthenticated recon, IMDS/metadata paths, AWS/Azure-Entra/GCP privilege escalation, Kubernetes RBAC/container/kubelet testing, hybrid AD Connect/AD FS/PRT paths, persistence/detection/cleanup and labs; requires authorized scope and current-version checks. |
| `15-engagement-management-reporting-and-purple-teaming.md` | PUBLISHABLE | New comprehensive chapter: engagement types, scoping/RoE/legal, threat-informed emulation planning, communication/evidence discipline, purple-team workflow/test cards/detection-as-code/metrics, scoring/report structure/QA, cleanup/retesting, templates and labs. |
| `16-wireless-physical-and-hardware-red-teaming.md` | PUBLISHABLE | New comprehensive chapter: RF/Wi-Fi/WPA/WPA3/802.1X/RFID/Bluetooth/SDR fundamentals, monitor-mode capture/cracking, WPS/enterprise/rogue AP, physical access/badge/lock/reader testing, USB/HID/network implants, detection/hardening and labs; strict legal/RF safety bounds. |
| `17-vulnerability-research-fuzzing-and-exploit-development.md` | PUBLISHABLE | New comprehensive chapter: vulnerability classes, research workflow, source/static audit, binary RE/dynamic analysis, AFL++/libFuzzer/honggfuzz/boofuzz/radamsa fuzzing and crash triage, mitigations/exploitability, patch diffing, mobile/firmware basics, coordinated disclosure/CVE reporting and labs. |

### Playbook Priority Follow-ups

1. Execute representative Playbook command blocks in isolated labs and attach dated environment/tool-version notes—especially phishing/GoPhish/Evilginx, cloud/AWS/Azure/GCP/Kubernetes, C2/persistence, wireless/RFID/USB hardware, and fuzzing/exploit-development workflows.
2. Periodically revalidate fast-moving techniques/CVEs/tool syntax (AD CS ESC families, CVEs, Sliver/Mythic/Certipy/CloudFox/AADInternals/AzureHound/kube tooling, Hashcat modes, Wi-Fi tooling).
3. Add preserved telemetry/screenshots from purple-team test cards where available; keep reference-only commands clearly distinguished from executed evidence.

---

## Labs — `src/content/labs/`

| Lab | Status | Review Notes / Remaining Work |
|---|---|---|
| `active.md` | PUBLISHABLE | Original chain preserved with GPP/MS14-025, SMB/Kerberos, `psexec`, and detection notes. Values remain lab-placeholder/redacted; not re-run. |
| `bedside.md` | NEEDS MINOR REVISION | CVE details and exploit mechanics validated (`pickle.loads(gzfile.read())`, `CVE-2025-70559`, `CVE-2025-59341`, MONAI/PyTorch scope), but exact container package/image versions were not archived and the walkthrough is compact. |
| `devhub.md` | PUBLISHABLE | All 42 original sections retained with remediation matrix and references; secret redactions preserved. Alternate `PATH` escalation remains noted as untested. |
| `forest.md` | PUBLISHABLE | Preserved attack chain with `MS-SAMR`/AS-REP/nested group/DCSync mechanics and telemetry; not re-run. |
| `reactor.md` | NEEDS MINOR REVISION | Corrected `CVE-2025-55182` scope and added RSC/SQLite/CDP/SSH mechanics, but walkthrough is compact and lacks archived command/output detail for reproduction. |
| `sauna.md` | NEEDS MINOR REVISION | Hashcat/AES guidance corrected and AS-REP etype ambiguity explicitly documented; original capture remains ambiguous and compact. |

### Labs Priority Follow-ups

1. Add dated environment notes (HTB target version/image, tool versions) to `bedside.md`, `reactor.md`, and `sauna.md` if the original artifacts are still available.
2. Re-run or annotate the ambiguous AS-REP `etype` output in `sauna.md`; never invent a replacement transcript.

---

## Research Briefs — `src/content/research/`

| Brief | Status | Review Notes / Remaining Work |
|---|---|---|
| `active-directory-authentication-internals.md` | NEEDS MINOR REVISION | Mechanics/telemetry/hardening expanded and gMSA wording tightened; still has some named references without direct URLs (MS-PAC, MS-NRPC, event-ID article, MITRE entries) and remains a concise brief. |
| `context-aware-xss-and-csp-validation.md` | PUBLISHABLE | Parser/context/CSP/DOM/headless-triage mechanics and primary W3C/OWASP/CWE references are strong for a brief; ReflexionX pipeline itself was not rebuilt/re-run here. |
| `edr-hooking-callbacks-and-byovd.md` | NEEDS MINOR REVISION | Mechanism/limits/telemetry expanded with primary links; frontmatter `lab-verified` comes from author/repo notes, and this audit did not capture fresh WinDbg/Sysmon evidence; some MITRE references lack direct URLs. |
| `in-memory-execution-and-hollowing.md` | NEEDS MINOR REVISION | Loader/hollowing/hijacking mechanics and limits expanded with Microsoft references; Fewer/MITRE references lack direct URLs and no new artifact capture was produced. |
| `tag-driven-recon-and-siem-telemetry.md` | NEEDS MINOR REVISION | Strong code-audit-oriented mechanics/limits for SWATH; CEF/LEEF/Splunk references are named without direct URLs and runtime behavior was not re-tested in this environment. |
| `windows-api-and-process-boundaries.md` | PUBLISHABLE | Corrected `Nt*`/`Zw*`/`PreviousMode`, syscall/SSDT caveats, memory boundaries, telemetry and references. Documentation-based lab claims remain clearly scoped. |

### Research Priority Follow-ups

1. Add direct primary URLs for every named standard/reference in the four `NEEDS MINOR REVISION` briefs.
2. Either attach dated observed telemetry captures (bounded and redacted) for “lab-verified” claims or soften metadata/language to distinguish repo/code audit from live experiment.

---

## Projects — `src/content/projects/`

| Project | Status | Review Notes / Remaining Work |
|---|---|---|
| `reflexionx.md` | PUBLISHABLE | Dossier verified against repository structure (10 phases, modules, dependencies); limitations/roadmap and related research present. Not built/executed here. |
| `swath.md` | PUBLISHABLE | Repository-audited dossier documenting 7 phases, 19 implemented modules vs README “31 tools” discrepancy, dependencies and limitations. |
| `windows-kernel-internals-lab.md` | PUBLISHABLE | Audited 6 guides + 615-line `process_hollowing.c`; clearly notes compiled driver sources are referenced rather than committed and warns about `testsigning`. |
| `wintrace.md` | INCOMPLETE — SOURCE MATERIAL REQUIRED | Intentionally restricted/unpublished research concept, preserved as-is pending public source/design material. |

---

## Cross-Cutting Changes Completed in This Pass

### Accuracy and consistency corrections
- **HVCI/BYOVD:** clarified VTL1 enforcement, kernel code-integrity/blocklist behavior, and limits against signed-driver/data-only attacks; added validated Learn references.
- **Credential Guard/LSASS:** corrected LSAIso/VTL1/RPC architecture, protected credential scope and exclusions, WDigest behavior, PPL boundaries, `_PS_PROTECTION` values, and diagnostic commands.
- **Kerberos/Hashcat:** corrected RFC 4757/4120 key-usage interpretation, ticket `enc-part` vs TGS-REP outer `enc-part`, RC4/AES derivation, etype negotiation, Hashcat mode mapping, and gMSA rotation/cracking language.
- **SMB signing:** replaced blanket claim with Windows 11 24H2 and Server 2025 version/SKU defaults; emphasized verify-don't-assume.
- **`Nt*`/`Zw*`/`PreviousMode`:** corrected native API behavior in blog, playbook, and research briefs; removed blanket “skip validation” implication and qualified illustrative SSNs.
- **Persistence/C2/AD:** qualified Golden/Silver Ticket scope, `krbtgt` double-reset wait relative to configured ticket lifetime, `AdminSDHolder`/`SDProp` behavior, Skeleton Key/PPL limits, delegation/Shadow Credentials/UnPAC caveats, and C2/EDR detection limits.
- **Links:** replaced broken Microsoft Restricted Admin, HackTricks, memory-management, and process-mitigation-policy URLs; fixed Markdown escaping for the NTLM restriction link.

### Playbook expansion pass (2026-12-24)
- Rebuilt all 12 original Playbook chapters into a substantially deeper real-world red-team operations manual (23,387 → 76,209 playbook words across 17 chapters), preserving original observations, commands, and structure while appending new sections before references.
- Added 5 new chapters: Phishing/Social Engineering (13), Cloud/Hybrid Identity/Container Red Teaming (14), Engagement Management/Reporting/Purple Teaming (15), Wireless/Physical/Hardware Red Teaming (16), and Vulnerability Research/Fuzzing/Exploit Development (17).
- Added authorized/lab framing, safety/legal boundaries, primary-source references, detection/hardening guidance, and lab exercises throughout; commands remain reference syntax with placeholders and were not claimed as executed evidence.
- Verified/corrected key primary-source details: RFC 4757/4120 key usage, Hashcat modes, HVCI/VBS/Credential Guard limits, SMB signing defaults, `Nt*`/`Zw*`/`PreviousMode`, `_PS_PROTECTION`, Certipy ESC1–ESC17 (including ESC15/CVE-2024-49019 "EKUwu"), Sliver/Ligolo-ng updated syntax, and Mythic 4.x `mythic-cli` workflow.
- Updated Playbook/site metadata: `src/pages/playbook/index.astro` (17-chapter description), `src/pages/index.astro`, and `README.md` (17-chapter curriculum).
- Added new chapters with compatible frontmatter; static checks confirm 46/46 valid YAML frontmatter, 0 heading jumps, 0 missing internal links/assets.
- Fixed broken/outdated external links found during validation (ProjectDiscovery tlsx, radamsa, Microsoft device-control/DMA pages, CISA phishing-resistant MFA, PTES/MITRE Engenuity dead links, aircrack-ng, FCC→eCFR, etc.).

### Reading/UX and site consistency
- `TableOfContents.astro`: mobile TOC closes after anchor click; active rail links receive `aria-current="location"` (existing heading anchors, table overflow, callout/diagram treatment, lightbox, and scroll margin verified intact).
- `blog/[slug].astro`: removed hardcoded fake series entries and now derives series navigation from real content metadata.
- Added missing Windows Internals `series`/`part` metadata to 7 posts; updated Windows Internals roadmap with Meterpreter Part 8.
- Normalized heading hierarchy in `metasploit-post-exploitation.md` and `devhub.md` (H4-under-H2 jumps removed).
- Corrected counts in `README.md` (6 practical HTB labs, added `playbook/` and `labs/`) and `src/pages/about.astro` (13 technical deep dives).
- Created `CONTENT_INVENTORY.md`; expanded this audit and `SOURCE_INTEGRITY_AUDIT.md`.

## Build & QA Status

- **Build/typecheck limitation:** `npm`/`npx` and `node_modules` are unavailable; `corepack npm --version` fails while fetching `https://registry.npmjs.org/npm/latest`. `npm run check` and `npm run build` could not be executed here.
- **Static QA completed:**
  - YAML frontmatter parse: 46/46 valid; required fields present per collection schema; enum values valid.
  - Heading hierarchy: 0 level jumps across all content bodies (fenced code ignored).
  - Internal links/routes/assets: 0 missing targets; frontmatter `coverImage`/`diagramImage` and `relatedLinks` resolve.
  - External references: 307 unique external Markdown links; 305 returned HTTP 200 to scripted requests; 2 returned HTTP 403 bot-protection (`www.cobaltstrike.com`, `www.iso.org/standard/27001.html`). Both are official vendor/standards sites and remain as primary references; no 404/connection failures remain.
  - `git diff --check`: clean.
- **Required before release:** run `npm install && npm run check && npm run build` on a machine/CI with registry access; verify Astro content/render output, TOC/lightbox behavior in browser, and deploy workflow.

## Release Recommendation

The site is **technically reviewable and largely publishable as an honest research archive**, with 35 items marked PUBLISHABLE under the definition above and 10 items explicitly flagged for minor revision. The Playbook is now a 17-chapter, ~76k-word operations manual with reference-backed depth; its commands are still reference syntax unless explicitly marked as preserved lab observations. It should not be described as a fully verified exploit corpus or as “all content publishable” until the listed live-lab, citation, and build-check items are completed. One restricted concept (`wintrace.md`) remains intentionally incomplete and is not marketed as finished research.
