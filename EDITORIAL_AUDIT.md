# Void Researcher — Editorial Audit & Publication Tracker

Last updated: 2026-12-24

> **Correction to prior audit:** earlier revisions rated essentially all 41 content files **PUBLISHABLE**. That rating was overstated. A standalone site can publish technically useful notes with transparent caveats, but several articles, labs, and research briefs remain compact, lack preserved runtime evidence, or have incomplete reference links. This revision assigns honest, differentiated statuses and records residual work rather than treating the audit as complete praise.

## Audit Scope and Method

- **Reviewed statically/source-side:** all 41 Markdown files under `src/content/`, frontmatter schemas, internal links/images, headings, references, series metadata, and the site's reading components.
- **Primary-source checks applied where claims were corrected:** RFC 4120/4757, Microsoft Learn (HVCI/VBS, Credential Guard, LSA protection, SMB signing, Nt/Zw and `PreviousMode`, Sysmon, Protected Users, Remote Credential Guard, driver blocklist, ETW), Hashcat example hashes, W3C CSP3/HTML/Trusted Types, OWASP/CWE-79, and MITRE ATT&CK pages.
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
| Playbook (12) | 10 | 2 | 0 | 0 |
| Labs (6) | 3 | 3 | 0 | 0 |
| Research (6) | 2 | 4 | 0 | 0 |
| Projects (4) | 3 | 0 | 0 | 1 |
| **Total (41)** | **28** | **12** | **0** | **1** |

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
| `01-reconnaissance-and-enumeration.md` | PUBLISHABLE | Recon pipeline, scans, vhost/parameter discovery, plus mechanics/limits/telemetry/references. Commands use placeholders and are reference syntax, not live transcripts. |
| `02-service-and-protocol-attacks.md` | PUBLISHABLE | SMB signing blanket claim replaced with version/SKU-aware defaults; SMB/GPP/SNMP/IMAP/WinRM/SQL/NFS content and defenses expanded. |
| `03-web-application-exploitation.md` | NEEDS MINOR REVISION | Covers many vulnerability classes (SQLi/XSS/CSP/command injection/LFI/SSRF/SSTI/upload/JWT/IDOR) in compact form; each class deserves more mechanics and current tool-output validation. |
| `04-initial-access-and-file-transfers.md` | PUBLISHABLE | PTY/shell stabilization and transfer methods documented with mechanisms/limits/references; still version-dependent and not live-tested. |
| `05-windows-privilege-escalation.md` | PUBLISHABLE | Token privilege mechanics, WinPEAS/SharpUp/Seatbelt/wes.py, Potato/groups/UAC, and references; patch-level sensitivity remains. |
| `06-linux-privilege-escalation.md` | PUBLISHABLE | LinPEAS/pspy, GTFOBins/SUID/PATH/caps/tar/Docker content with defensive limits; HackTricks reference fixed to a live page. |
| `07-credential-harvesting-and-cracking.md` | NEEDS MINOR REVISION | Broad secret-store/cracking chapter (~1.6k words); each secret store/tool path is compact and commands were not re-run, so deeper per-store mechanics/telemetry would strengthen it. |
| `08-lateral-movement-and-pivoting.md` | PUBLISHABLE | PtH/PtT/PKINIT, remote exec, SSH/ligolo/chisel/netsh/socat, telemetry/limits, references; Restricted Admin link fixed to live Remote Credential Guard page. |
| `09-active-directory-architecture-and-enumeration.md` | PUBLISHABLE | Forest/domain/protocol map and enumeration tooling with mechanics/limits/defenses. Commands remain reference-level. |
| `10-active-directory-attacks-and-abuse.md` | PUBLISHABLE | Expanded poisoning/relay/spraying/ACL/Shadow Credentials/delegation/coercion/AD CS/DCSync mechanics and limits; Shadow Credentials/UnPAC wording qualified. |
| `11-av-edr-evasion-and-windows-tradecraft.md` | PUBLISHABLE | Added hook/syscall, AMSI/ETW, injection-constraint, BYOVD-boundary, validation/measurement notes and references; explicitly avoids universal bypass claims. |
| `12-red-team-persistence-c2-and-opsec.md` | PUBLISHABLE | Corrected/qualified Golden/Silver Ticket, Skeleton Key, `AdminSDHolder`, C2 detection, hardening table, cleanup manifest, and references; commands are authorized-lab reference syntax. |

### Playbook Priority Follow-ups

1. Deepen `03-web-application-exploitation.md` by splitting at least one class per major section with exact parser/state mechanics rather than keeping every class at summary depth.
2. Expand `07-credential-harvesting-and-cracking.md` per secret store (where each secret lives, protection/unlock key, access prerequisite, telemetry) and verify tool flags against current releases.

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
  - YAML frontmatter parse: 41/41 valid; required fields present per collection schema; enum values valid.
  - Heading hierarchy: 0 level jumps across all content bodies (fenced code ignored).
  - Internal links/routes/assets: 0 missing targets; frontmatter `coverImage`/`diagramImage` and `relatedLinks` resolve.
  - External references: 128 unique URLs; 118 returned HTTP 200 to scripted requests; 10 returned HTTP 403 bot-protection (8 Medium author mirrors, 2 W3C specs). W3C CSP3 and a Medium sample were successfully retrieved with alternate fetching; Medium author mirrors remain preserved.
  - `git diff --check`: clean.
- **Required before release:** run `npm install && npm run check && npm run build` on a machine/CI with registry access; verify Astro content/render output, TOC/lightbox behavior in browser, and deploy workflow.

## Release Recommendation

The site is **technically reviewable and largely publishable as an honest research archive**, with 28 items marked PUBLISHABLE under the definition above and 12 items explicitly flagged for minor revision. It should not be described as a fully verified exploit corpus or as “all content publishable” until the listed live-lab, citation, and build-check items are completed. One restricted concept (`wintrace.md`) remains intentionally incomplete and is not marketed as finished research.
