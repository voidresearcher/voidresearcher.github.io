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
