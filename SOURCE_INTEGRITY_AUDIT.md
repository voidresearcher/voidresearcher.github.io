# Void Researcher — Source-Integrity Audit

Last updated: 2026-12-24
Audited commits: `42f66c2` (Batch 1), `95040d9` (Batch 2), `6796fc6` (Batch 3), `3ce742b` (Batch 4), `5461c43` (HOW/WHY internals pass).

---

## Classification Key

1. **[1] Original Research Notes / Repo Source** — Directly preserved from the author's original Markdown notes, lab captures, or audited GitHub repositories (`ReflexionX`, `SWATH`, `windows-kernel-internals-lab`).
2. **[2] Independently Verified Authoritative Reference** — Checked directly against primary specifications, CVEs/NVD, RFCs, Microsoft Learn/OpenSpecs, or official tool documentation.
3. **[3] Technically Reasoned Explanation** — Standard systems/protocol explanation derived from documented OS/protocol behavior; illustrative examples are explicitly **theoretical**, not claimed as live lab captures.
4. **[4] Assumption / Requires Validation** — Item whose exact runtime behavior depends on OS build, patch level, tool version, or unavailable original lab artifacts.

---

## Corrections Applied During This Audit

| File | Original Statement | Correction Made | Basis |
|---|---|---|---|
| `src/content/labs/bedside.md` | Stated `pdfminer.six` calls `pickle.load()` without version notes | Corrected to **`pickle.loads(gzfile.read())`**, added fix version `20251107` and companion bypass `CVE-2025-70559` (`20251230`) | [2] CVE-2025-64512 / NVD |
| `src/content/labs/bedside.md` | Attributed `CVE-2025-58756` vaguely to PyTorch `torch.load()` | Scoped accurately to **MONAI (`<= 1.5.0`)** insecure checkpoint loading (`CheckpointLoader`) calling `torch.load()` without `weights_only=True` | [2] CVE-2025-58756 / GitHub Advisory |
| `src/content/labs/sauna.md` | Listed Hashcat mode `32200` without version caveat | Noted that `-m 32200` (`etype 18` AES-256 AS-REP) requires **Hashcat post-v6.2.6** and added `-m 32100` (`etype 17` AES-128) | [2] Hashcat documentation |
| `src/content/blog/lsass-deep-dive.md` | Earlier prose said LSASS heap creds are "not encrypted" before Credential Guard | Fixed in `5461c43` to explain `LsaProtectMemory()` (3DES/AES keys held in `lsasrv.dll`) | [2] Windows security architecture |
| `src/content/blog/win32-api-vs-native-api.md` | Layer 2 listed Win32 API names (`OpenProcess`, `ReadFile`) instead of Native API names | Fixed in `5461c43` to map Win32 → real `Nt*` equivalents | [2] Microsoft / Native API |

---

## Verified Authoritative Claims ([2])

- **`CVE-2025-64512`** (`pdfminer.six` < `20251107` CMapDB path/pickle RCE) & **`CVE-2025-70559`** (< `20251230`).
- **`CVE-2025-59341`** (`esm.sh` <= `136` path traversal / LFI).
- **`CVE-2025-58756`** (`MONAI` <= `1.5.0` insecure `.pt`/`.pth` checkpoint deserialization).
- **`CVE-2025-55182`** (React Server Components / Next.js "React2Shell" unauthenticated RCE, CVSS 10.0).
- **`CVE-2026-23744`** (MCPJam Inspector <= `1.4.2` unauthenticated `0.0.0.0` binding RCE).
- **RFC 4757** key usage **`T = 2`** (`0x02 0x00 0x00 0x00`) for RC4-HMAC ticket `enc-part` encryption in `AS-REP`/`TGS-REP`.
- **MS-NLMP** NTLMv2 derivations: `ResponseKeyNT`, `NTProofStr`, `SessionBaseKey`, and `MsvAvChannelBindings` (`GSS_S_BAD_BINDINGS` on mismatch).
- **Hashcat modes**: `13100` (TGS-REP `etype 23`), `19600`/`19700` (TGS-REP `etype 17/18`), `18200` (AS-REP `etype 23`), `32100`/`32200` (AS-REP `etype 17/18`, post-v6.2.6), `5600` (NetNTLMv2).
- **Windows x64 `ntdll.dll` unhooked syscall prologue**: `4C 8B D1 B8 <SSN>` (`mov r10, rcx; mov eax, <SSN>`).

---

## Source Classification Summary by Collection

| Collection | Primary Basis | Notes on Theoretical vs. Experimental Content |
|---|---|---|
| `src/content/blog/` (13 articles) | [1] Original notes + [2] MS/RFC/MITRE specs + [3] diagrams & structs | Preserved author's original captures (e.g., `kerberoasting-and-asrep-roasting.md` explicitly flags mixed `HACKYCORP`/`INLANEFREIGHT` lab captures). C structs & asm stubs are reference/educational examples, not newly executed exploit logs. |
| `src/content/playbook/` (12 chapters) | [1] Vault notes + [2] tool CLI specs + [3] methodology | Commands use generic placeholders (`<TARGET_IP>`, `<DC_IP>`, `<USER>`) and are labeled as reference syntax rather than live output. |
| `src/content/labs/` (6 walkthroughs) | [1] Author's HTB notes + [2] CVE/protocol specs + [3] remediation | `devhub.md` keeps all original walkthrough sections intact with redacted secrets. `active`, `forest`, `sauna`, `reactor`, and `bedside` combine public HTB chain mechanics with placeholder IPs and verified CVEs. |
| `src/content/research/` (6 briefs) | [1] Audited repos & blogs + [2] specs | Summaries reflect only verified code/modules in the linked repositories. |
| `src/content/projects/` (3 public + 1 restricted) | [1] Direct repository audits | `swath.md` explicitly documents the 19-module vs "31 tools" README discrepancy. `wintrace.md` remains restricted/unpublished. |

---

## Unresolved Technical Questions ([4] — Requiring Lab Validation)

1. **Windows 11 24H2 / Server 2025 Syscall & Callback Offsets**: Exact `PspCreateProcessNotifyRoutine` discovery heuristics and PatchGuard (`KPP`) behavior vary across cumulative updates and require live WinDbg verification per target build.
2. **Halo's Gate Non-Uniform Stub Spacing**: While standard `ntdll.dll` `Zw*` stubs are commonly aligned at `32`-byte (`0x20`) intervals on Windows 10/11 x64, specific builds or instrumented binaries can break fixed-stride neighbor assumptions.
3. **HTB `sauna.md` Exact `etype` Returned**: The original note pasted `$krb5asrep$18$` while referencing Hashcat `-m 18200`; live behavior depends on the exact Impacket version and KDC `msDS-SupportedEncryptionTypes` configuration.
4. **HTB `bedside.md` Exact Vulnerable Package Versions**: The walkthrough notes `pdfminer.six`, `esm.sh`, and `MONAI` CVEs; exact container image versions inside the HTB box were not archived in this repo.
5. **HTB `devhub.md` Alternate `PATH` Escalation**: LinPEAS flagged writable `/home/analyst/jupyter-env/bin` on root systemd services, but the author escalated via `server.py` / `ops._admin_dump`; whether the `PATH` vector is practically exploitable without service restarts was not tested.
6. **Direct vs. Indirect Syscall Telemetry Across Modern EDRs**: Specific stack-walk heuristics (ETW-Ti + kernel call-stack unwinding) are vendor-proprietary and cannot be generalized across all EDR products without controlled purple-team testing.
7. **`wintrace.md` Architecture Details**: Intentionally excluded from verification until source code or design notes are published.
8. **Research Brief “lab-verified” Metadata**: Several `src/content/research/*.md` files carry frontmatter `status: "lab-verified"` from the author/repository phase. This pass verified code/document structure and mechanics statically but did not capture new WinDbg/Sysmon/browser traces; metadata is preserved rather than silently re-labelled.
9. **Authenticated/Live Command Outputs**: Playbook and many lab/tool commands use placeholders (`<TARGET_IP>`, `CONNECTION_IP`, `corp.local`) and were reviewed against documentation/known syntax, not executed against live targets in this environment.
10. **Mixed / Ambiguous Preserved Captures**: `kerberoasting-and-asrep-roasting.md` preserves both `HACKYCORP` and `INLANEFREIGHT` account outputs; `sauna.md` preserves an AS-REP hash prefix whose etype ambiguously conflicts with legacy Hashcat mode guidance. Both are explicitly annotated rather than rewritten into fabricated single transcripts.

---

## Extended Review — Primary-Source Validations and Corrections (2026-12-24)

Baseline audited commit: `0f3b6da`. Review changes committed in `c032f9d` (site/UX/counts), `bd820cd` (blog), `d970674` (Playbook/Research/Labs), and this documentation commit; all edits were reviewed statically.

### Additional Corrections Applied

| File(s) | Original / Prior Statement | Correction / Qualification | Basis |
|---|---|---|---|
| `src/content/blog/byovd-explained.md`, `src/content/playbook/11-av-edr-evasion-and-windows-tradecraft.md`, `src/content/research/edr-hooking-callbacks-and-byovd.md` | HVCI described broadly as protecting kernel memory from modification / making BYOVD ineffective; WDAC implied as complete blocklist control | Clarified that HVCI/VBS moves kernel code-integrity decisions into VTL1, prevents execution of unvalidated kernel code, restricts kernel executable allocations, and enforces the vulnerable-driver blocklist when applied—but does not make a validly signed vulnerable driver safe, stop all data-only attacks, or replace WDAC/least privilege/monitoring. Added limits and blocking-policy caveats. | [2] Microsoft Learn HVCI/VBS + Microsoft recommended driver block rules |
| `src/content/blog/lsass-deep-dive.md` | Credential Guard implied to protect all LSASS credentials; PPL wording and `_PS_PROTECTION` values were inconsistent | Clarified `LSAIso.exe` isolated LSA process in VTL1, ordinary LSA/lsass RPC interaction, protected credential types (NTLM hashes, TGTs, domain credentials) and exclusions (local accounts, Microsoft accounts, service tickets, cached verifiers), unconstrained delegation/NTLMv1 SSO limits, physical/offline/keylogger/privileged-malware limits; corrected PPL/user-mode boundary; `_PS_PROTECTION` Type `0=None`, `1=ProtectedLight`, `2=Protected`; Signer bits 4–7, Audit bit 3, LSA signer `4`; updated WDigest and `Win32_DeviceGuard` diagnostic notes. | [2] Microsoft Learn Credential Guard overview/how-it-works/considerations-known-issues + LSA protection |
| `src/content/blog/kerberoasting-and-asrep-roasting.md`, `src/content/blog/active-directory-domain-authentication.md`, `src/content/research/active-directory-authentication-internals.md` | Key-usage/ticket terminology conflated; TGS-REP outer `enc-part` vs service-ticket `enc-part` ambiguous; Hashcat modes `19800`/`19900` could be misread as AES AS-REP | Distinguished service-ticket `enc-part` (encrypted with service long-term key; Kerberoasting target) from TGS-REP outer `enc-part` (encrypted with TGS session key). Recorded RFC 4757 `T=2` ticket usage and `T=8` encrypted-part usage, and RFC 4120 ticket usage `2`, AS-REP outer `enc-part` `3`, TGS-REP outer `enc-part` `8/9`. Qualified AES salt/etype negotiation and gMSA rotation wording. Confirmed Hashcat `18200` = etype 23 AS-REP; `19600`/`19700` = etype 17/18 TGS-REP; `19800`/`19900` = AS-REQ Pre-Auth (not AES AS-REP). Corrected `Get-ADUser` filter. | [2] RFC 4120, RFC 4757, Hashcat example hashes |
| `src/content/playbook/02-service-and-protocol-attacks.md`, `src/content/playbook/10-active-directory-attacks-and-abuse.md`, `src/content/playbook/12-red-team-persistence-c2-and-opsec.md` | Blanket SMB signing statement; hardening table overclaimed that signing/gMSA/MAQ/HVCI controls “eliminate” or “stop” entire classes | Replaced with current defaults: Windows 11 24H2 Enterprise/Pro/Education require SMB signing inbound and outbound, Home neither; Server 2025 outbound only; verify per host. Qualified relay, Protected Users/Credential Guard, gMSA, LAPS/segmentation, MAQ, HVCI/blocklist, and Event-ID telemetry with their actual scope and limits. Qualified Shadow Credentials/UnPAC and delegation/coercion mechanics. | [2] Microsoft Learn SMB signing, Protected Users, Credential Guard, driver block rules |
| `src/content/blog/win32-api-vs-native-api.md`, `src/content/research/windows-api-and-process-boundaries.md`, `src/content/blog/windows-internals-introduction.md` | Broad “`Zw*` skips validation” implication; example SSN treated as universal; some “real Windows 10 binary” phrasing too definitive | Corrected: user-mode `Nt*`/`Zw*` stubs are identical; in kernel mode `Zw*` sets effective `PreviousMode = KernelMode` and treats parameters as trusted kernel values, while `Nt*` honors caller `PreviousMode` and probes/captures user-originated parameters; neither is a blanket skip-validation switch. Qualified example SSNs/binary offsets as build-dependent/illustrative. Added memory/token/mitigation boundary detail. | [2] Microsoft Learn “Using Nt and Zw versions of the native system services routines” + Windows Internals |
| `src/content/playbook/12-red-team-persistence-c2-and-opsec.md` | Golden Ticket recovery described as “10+ hours”; Skeleton Key “blocked by PPL/Credential Guard”; persistence/C2 detection implied straightforward | Clarified double `krbtgt` reset must wait longer than configured maximum ticket lifetime (default 10 h, per Microsoft guidance) to clear two-password history/expire tickets. Qualified Skeleton Key as requiring very high privilege and made harder (not universally “blocked”) by LSASS protections; added Silver Ticket PAC/service-scope caveats, `AdminSDHolder`/`SDProp` 60-minute default, cleanup manifest, C2 beacon detection realities, and engagement limits. | [2] Microsoft Learn krbtgt reset, Protected Users, Credential Guard; MITRE ATT&CK |
| `src/content/blog/active-directory-introduction.md`, `src/content/blog/windows-internals-introduction.md` | Short syllabi/overviews with limited boundary/replication/telemetry context; roadmap omitted Meterpreter Part 8 | Added replication/sites/DC locator/KCC/RODC context, directory attributes driving authentication, forest/domain/OU boundary nuance, and defensive telemetry; added memory/VAD/page protections, tokens/privileges/integrity levels, VBS/HVCI/PPL/Credential Guard boundaries, and roadmap link to Meterpreter Part 9 (article metadata Part 8). | [2] Microsoft Learn AD DS / OpenSpecs / Windows security docs |
| `src/content/blog/active-directory-domain-authentication.md` (reference), `src/content/playbook/06-linux-privilege-escalation.md`, `src/content/research/windows-api-and-process-boundaries.md`, `src/content/playbook/02-service-and-protocol-attacks.md`, `src/content/playbook/08-lateral-movement-and-pivoting.md` | Broken/outdated URLs: Restricted Admin page 404, HackTricks old host/path 404, Microsoft driver memory-management page 404, process-mitigation-policies page 404, Markdown-escaped NTLM URL parsing issue | Replaced with live URLs: Remote Credential Guard (covers Restricted Admin comparison), HackTricks Linux Privilege Escalation Checklist, Win32 Memory Management, `UpdateProcThreadAttribute` mitigation-policy documentation; wrapped parenthesized Learn URL in `<...>` for valid Markdown. | [2] HTTP retrieval checks |

### Validated Primary Sources (Directly Retrieved This Pass)

- **RFC 4757** — RC4-HMAC Kerberos encryption types; ticket vs encrypted-part usage/message-type table.
- **RFC 4120** — Kerberos v5 key-usage registry and protocol fields.
- **Microsoft Learn** — HVCI/VBS enablement & memory-integrity concepts; Credential Guard overview, how-it-works, and considerations/known issues; LSA protection (`RunAsPPL`); Protected Users Security Group; Remote Credential Guard; SMB signing overview; Resetting the `krbtgt` password; Privileged Access model; Microsoft recommended driver block rules; Sysmon; ETW portal; Nt/Zw system-service routines; Access Tokens; Win32 Memory Management; `UpdateProcThreadAttribute`; DeviceIoControl; Filter Manager; ObRegisterCallbacks; PE/DLL search-order/mitigation docs.
- **Hashcat Wiki** — example hashes and mode IDs (`13100`, `18200`, `19600`/`19700`, `19800`/`19900`, `32100`/`32200`, `5600`).
- **W3C / OWASP / MITRE** — CSP Level 3, WHATWG HTML, Trusted Types, OWASP XSS Prevention Cheat Sheet, CWE-79, MITRE ATT&CK technique/tactic pages.
- **LOLDrivers / official tool docs** — Living Off The Land Drivers, Impacket/Certipy/NetExec/Rapid7/Metasploit documentation references as cited.

### External URL Validation Snapshot

- Extracted **128 unique URLs** from 41 Markdown bodies and frontmatter fields.
- **118 returned HTTP 200** to scripted requests.
- **10 returned HTTP 403** bot-protection responses: 8 Medium author-mirror URLs and 2 W3C URLs (`CSP3`, `Trusted Types`). W3C CSP3 and a Medium sample were successfully fetched with alternate browser-style retrieval, confirming they are live; Medium mirrors remain preserved author links without individual scripted dereference.
- Earlier 404/400 link issues (Restricted Admin, HackTricks, kernel memory-management, process-mitigation-policies, escaped NTLM URL) were fixed before the final snapshot.

---

## Per-File Integrity & Missing-Information Flags

Editorial ratings live in `EDITORIAL_AUDIT.md`; this table focuses on source integrity and what could not be independently verified.

| File | Source basis | Integrity flag / missing information |
|---|---|---|
| `blog/active-directory-domain-authentication.md` | Author notes + RFC/MS specs | Conceptual formulas explicitly simplified; no packet capture; reviewed statically |
| `blog/active-directory-introduction.md` | Author notes + Microsoft Learn/RFC | Architecture primer; no live output; reviewed statically |
| `blog/apc-injection.md` | Author PoC + kernel references | PoC/commands not recompiled or re-run in this audit |
| `blog/byovd-explained.md` | Author notes + Microsoft Learn/LOLDrivers | No new lab/EDR capture; real-world case claims contextual |
| `blog/dll-hijacking.md` | Author notes + Microsoft Learn/MITRE | ProcMon/C examples not re-run; build-specific behavior may vary |
| `blog/kerberoasting-and-asrep-roasting.md` | Preserved author captures + RFC/Hashcat | Mixed lab domains/account names deliberately preserved and flagged; exact original environment not archived |
| `blog/lsass-deep-dive.md` | Author notes + Microsoft Learn/MITRE | LSA/credential behavior depends on build/patch/policy; no fresh dump capture |
| `blog/metasploit-post-exploitation.md` | Author notes + Rapid7 docs | Placeholders/typos preserved; payload generation/session outputs not re-run |
| `blog/meterpreter-internals.md` | Author notes + Fewer RDI + Windows internals | No fresh loader/debugger capture; depends on architecture/build |
| `blog/process-hollowing.md` | Author notes + Microsoft Learn/MITRE | PoC not re-run; mechanics verified via docs/source reasoning |
| `blog/processes-vs-programs.md` | Author notes + Windows Internals | Compact; lab capture minimal/not re-run |
| `blog/win32-api-vs-native-api.md` | Author notes + Microsoft Learn Nt/Zw | SSNs/binary examples qualified as build-specific; no fresh disassembly |
| `blog/windows-internals-introduction.md` | Author notes + Microsoft Learn + Windows Internals | Primer; no live lab claims added |
| `playbook/01-reconnaissance-and-enumeration.md` | Author vault notes + tool docs | Reference placeholder commands; not live-tested |
| `playbook/02-service-and-protocol-attacks.md` | Author notes + Microsoft Learn + tool docs | SMB defaults version/SKU-qualified; commands not live-tested |
| `playbook/03-web-application-exploitation.md` | Author notes + W3C/OWASP/CWE | Compact per-class depth; payload/output behavior not re-tested |
| `playbook/04-initial-access-and-file-transfers.md` | Author notes + tool docs | Reference syntax; version-specific shell/transfer behavior not re-tested |
| `playbook/05-windows-privilege-escalation.md` | Author notes + Microsoft Learn + tool docs | Patch-level sensitivity; commands not live-tested |
| `playbook/06-linux-privilege-escalation.md` | Author notes + GTFOBins/HackTricks docs | No live Linux target test; URLs validated after update |
| `playbook/07-credential-harvesting-and-cracking.md` | Author notes + Microsoft Learn + Hashcat/Impacket | Broad/compact per secret store; commands not re-run |
| `playbook/08-lateral-movement-and-pivoting.md` | Author notes + Microsoft Learn + tool docs | Reference patterns; detection depends on environment; link fixed |
| `playbook/09-active-directory-architecture-and-enumeration.md` | Author notes + Microsoft Learn/OpenSpecs | Commands reference-only; SQL/AD enumeration impact depends on target |
| `playbook/10-active-directory-attacks-and-abuse.md` | Author notes + SpecterOps/Certipy + Microsoft Learn | AD CS ESC families evolve; Shadow Credentials/UnPAC behavior configuration-dependent |
| `playbook/11-av-edr-evasion-and-windows-tradecraft.md` | Author notes + Microsoft Learn + MITRE | No product-specific EDR lab validation; explicitly framed as non-universal |
| `playbook/12-red-team-persistence-c2-and-opsec.md` | Author notes + Microsoft Learn + MITRE | Reference-only; cleanup/deconfliction requirements stressed; no live AD/C2 test |
| `labs/active.md` | Author HTB notes + MS14-025/SMB/Kerberos docs | Original values redacted/placeholder; not re-run |
| `labs/bedside.md` | Author HTB notes + verified CVEs/NVD/Advisories | Exact vulnerable package versions not archived; flagged |
| `labs/devhub.md` | Author preserved 42-section walkthrough | Secrets redacted; alternate `PATH` vector untested |
| `labs/forest.md` | Author HTB notes + MS-SAMR/Kerberos/DCSync docs | Placeholder/redacted values; not re-run |
| `labs/reactor.md` | Author HTB notes + `CVE-2025-55182` + docs | Compact walkthrough; exact lab versions/timing not archived |
| `labs/sauna.md` | Author HTB notes + Hashcat/Kerberos docs | AS-REP `etype` from preserved capture ambiguous; flagged |
| `research/active-directory-authentication-internals.md` | RFC/MS specs + MITRE | Some named references lack direct URLs; concise brief |
| `research/context-aware-xss-and-csp-validation.md` | W3C/OWASP/CWE + ReflexionX audit | Pipeline not rebuilt/re-run; browser/tool behavior depends on versions |
| `research/edr-hooking-callbacks-and-byovd.md` | Microsoft Learn/LOLDrivers + repo lab notes | `lab-verified` metadata not freshly re-captured here; some MITRE links absent |
| `research/in-memory-execution-and-hollowing.md` | Microsoft Learn + Fewer RDI + repo audit | Fewer/MITRE named references lack direct URLs; no fresh artifact capture |
| `research/tag-driven-recon-and-siem-telemetry.md` | SWATH code/dossier audit + references | CEF/LEEF/Splunk refs lack direct URLs; runtime not tested here |
| `research/windows-api-and-process-boundaries.md` | Author notes + Microsoft Learn + Windows Internals | Lab-verified metadata from author/repo; this pass verified docs/structure statically |
| `projects/reflexionx.md` | Direct repo audit | Dossier verified structurally; project not built/executed here |
| `projects/swath.md` | Direct repo audit | 19 modules vs README “31 tools” discrepancy documented; not executed here |
| `projects/windows-kernel-internals-lab.md` | Direct repo audit | Driver `.c` sources referenced rather than committed; VM safety note present |
| `projects/wintrace.md` | Author concept note | Intentionally restricted/unpublished; missing source/architecture material |

---

## Build & Static QA Limitations

- **Environment blocker:** `node` v20.19.5 exists at `/usr/bin/node`, but `npm`, `npx`, `bun`, `deno`, and `node_modules` are absent. `corepack npm --version` fails while fetching `https://registry.npmjs.org/npm/latest`.
- **Consequences:** `npm run check` (Astro/Zod/TS validation) and `npm run build` could not be run. Schema/type correctness was approximated with YAML/frontmatter checks against `src/content.config.ts`; Astro rendering/integration must still be verified by CI or a machine with registry access.
- **Completed static checks:**
  - `python3` + PyYAML: 41/41 Markdown frontmatter parsed successfully; required fields and enum values checked per collection.
  - Heading hierarchy: 0 jumps (H4-under-H2 jumps in `metasploit-post-exploitation.md` and `devhub.md` fixed).
  - Internal routes/links/images + frontmatter assets/`relatedLinks`: 0 missing targets.
  - External URL snapshot: 118/128 HTTP 200; 10 bot-protection 403s documented and spot-checked with alternate retrieval.
  - `git diff --check`: clean.
- **Required release step:** run `npm install`, `npm run check`, `npm run build`, and browser QA for TOC/lightbox/mobile layout once dependencies are available; then update this audit with the resulting build status.
