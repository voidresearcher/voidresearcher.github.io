---
title: "Tag-Driven Recon Orchestration, WAF Adaptation & SIEM Normalization"
description: "Engineering resilient offensive automation in SWATH: conditional DAG execution via TagManager, resource-aware scheduling, and Splunk/ArcSight/QRadar event formatting."
pubDate: 2026-08-30
category: "Security Engineering"
status: "lab-verified"
tags: ["security-engineering", "automation", "siem", "docker", "waf-evasion"]
relatedRepo: "https://github.com/SWATH-Project/SWATH---AI-Powered-Bug-Hunter"
relatedArticle: "/projects/swath/"
order: 6
---

## Research Summary & Problem Statement

Linear bash scripts fail quickly on real-world reconnaissance engagements: they waste hours scanning dead hosts, trigger WAF rate limits indiscriminately, exhaust container memory under parallel tool runs, and leave no structured audit trail for defensive correlation.

Building and hardening **SWATH** surfaced four practical security-engineering patterns for turning heterogeneous offensive CLI tools into an observable, resumable, scope-safe pipeline.

---

## Engineering Patterns Verified in Code

### 1. Conditional DAG Execution via Confidence-Tiered Tags (`TagManager`)
Instead of hardcoding sequential tool chains, SWATH decouples discovery from active probing through a confidence-scored tag bus:
- `httpx` emits `has_live_web` alongside confidence-tiered `has_waf` signals when WAF headers or block pages appear.
- `whatweb` / `wappalyzer` emit stack tags such as `has_wordpress` or `has_api`.
- Downstream YAML workflow definitions gate heavy modules (`wpscan`, `arjun`, template scanners) on explicit `if_tag` preconditions—eliminating irrelevant scans automatically.

### 2. Safety Guardrails (`ScopeEnforcer`, `BudgetTracker`, Phase 7 Gate)
Automation amplifies mistakes if scope checks are optional. SWATH enforces three hard boundaries:
- **`ScopeEnforcer`**: Validates wildcard domain/CIDR patterns prior to invoking any subprocess, blocking out-of-scope redirects or newly discovered third-party domains.
- **`BudgetTracker`**: Caps total runtime and request volume to prevent accidental denial-of-service against fragile targets.
- **Phase 7 Interactive Gate**: Pauses before active vulnerability exploitation probes, requiring explicit operator `y/N` confirmation.

### 3. Resource-Aware Scheduling & Crash Resumption
Parallel subprocess orchestration inside a memory-capped Kali Docker container requires active backpressure:
- `AdaptiveScheduler` and `SmartTimeoutV2` monitor real-time output growth, CPU load, and memory/IO deltas via `psutil`, killing genuinely stalled processes while letting productive long-running scans finish.
- State snapshots written to `checkpoint.json` allow interrupted scans to resume cleanly from the last completed phase without re-running noisy early recon.

### 4. Blue-Team Telemetry Bridge (`core/siem_formatter.py`)
Offensive engineering benefits from understanding defender visibility. SWATH enriches tool execution events with metadata from `data/tool_fingerprints.json` (`detection_risk`, `defender_visibility`) and normalizes output directly into:
- **Splunk** JSON event streams
- **Micro Focus ArcSight** Common Event Format (CEF)
- **IBM QRadar** Log Event Extended Format (LEEF)

---

## Deeper Mechanics: Why These Patterns Matter

### 1. Tag Bus as a Contract, Not Just a Flag
The tag bus turns each tool's output into facts about a target and lets workflow authors express dependencies declaratively. Two details make it more than string matching:

- **Discovery vs. inference:** `httpx` emits `has_live_web` based on actual HTTP probing; `whatweb`/`wappalyzer` emit stack tags based on observed fingerprints. A tag should record provenance (which tool, which target, confidence/tier) so downstream modules can decide whether a precondition is strong enough. A low-confidence WAF heuristic ("block page looks like Cloudflare") should not silence all scanning for a target that may have a benign CDN error page.
- **Idempotence and replay:** if a workflow is resumed or re-run, tags and module results should be keyed by target identity and tool/version so stale findings do not mark a target as complete incorrectly. Tag confidence is also useful for prioritization: a high-confidence `has_wordpress` tag justifies a WordPress-specific scanner, while an ambiguous one may only justify lightweight version checks.
- **Failure semantics:** a failed probe (timeout, DNS failure, TLS error) is not equivalent to a negative result ("no WAF", "no WordPress"). The tag model should distinguish unknown from absent; otherwise downstream gating decisions produce false negatives and wasted budget.

### 2. Scope Enforcement and Safety Boundaries
`ScopeEnforcer` is a security and legality boundary for authorized testing, not a performance optimization. Useful enforcement has to go beyond matching the initial hostname:

- **Wildcard and CIDR matching:** domain wildcard rules must be anchored correctly (avoid suffix confusion such as trusting `evil-example.com` for `example.com`), and CIDR checks must normalize IPv4/IPv6 and reject ambiguous forms.
- **Redirects and discovered hosts:** an in-scope target can redirect to or reference an out-of-scope third-party host (login provider, CDN, shared SaaS). Scope validation should be applied before following redirects or invoking tools on newly discovered hostnames; scope decisions should be logged.
- **SSRF-like tool behavior:** vulnerability scanners and crawlers may follow links into internal address space or cloud metadata endpoints. A scope- and address-family-aware guard reduces accidental access to unintended systems; it does not replace engagement rules or network controls.
- **Budget and rate constraints:** `BudgetTracker` limits runtime/request volume to reduce accidental denial of service and to keep expensive scans bounded. Budgets should be enforced at the subprocess/workflow level and account for retries and concurrency, not just an initial estimate.
- **Interactive gate:** the Phase 7 `y/N` confirmation ensures exploitation-like or high-impact probes require explicit operator action. This is a human-in-the-loop safety control, not an authentication mechanism; logs should record who approved and when.

### 3. Resource-Aware Scheduling and Checkpoint Consistency
Running many offensive CLI tools concurrently inside a memory-capped container creates failure modes that naive `subprocess` orchestration hides:

- `SmartTimeoutV2` and `AdaptiveScheduler` monitor output growth, CPU, memory, and I/O. Killing only stalled processes while allowing slow-but-productive scans to finish is a heuristic trade-off: a quiet scanner may be stalled on a slow network or merely quiet because it found nothing. Thresholds need per-tool tuning, and a timeout should be recorded as a distinct outcome rather than as "no findings."
- `checkpoint.json` allows resumption after interruption. For correctness, the checkpoint needs a clear schema/version and should be written atomically (temporary file plus replace) so a crash during write does not corrupt state. On resume, completed phases should not be re-executed blindly, especially noisy active probes; partial module output needs explicit completeness markers.
- **Subprocess hygiene:** tool invocations should use argument arrays rather than shell interpolation, pass target values through validated structures, capture stdout/stderr separately with size caps, and avoid leaving child processes orphaned when a parent times out. These are general engineering controls; they also reduce injection bugs in the orchestration layer itself.
- **Determinism and version pinning:** CLI output formats change between tool releases. Pinning tool versions inside the Docker image and adding parser fixtures or schema checks keeps tag extraction stable. When parsers cannot understand a new format, surfacing "parse error" is safer than silently dropping findings.

### 4. WAF Adaptation: Signal and Limits
WAF-related tags and adaptive scheduling should be treated as traffic-shaping decisions, not as an evasion guarantee. Observable signals include HTTP status changes (for example 403/429), challenge/block pages, rate-limit headers, connection resets, and sudden response-time/latency changes. Adaptive behavior typically reduces concurrency, adds delays, or avoids repeating identical probes. It cannot know whether a block is due to a WAF rule, application logic, or a broken target, and it should not turn a reconnaissance tool into a denial-of-service source. Any WAF-evasion or payload-mutation capability must stay within authorized scope and be documented; the current SWATH design adjusts concurrency/timing rather than performing semantic payload mutation.

### 5. SIEM Normalization and Defensive Visibility
`core/siem_formatter.py` and `data/tool_fingerprints.json` bridge offensive execution and blue-team observability:

- **Schema mapping:** Splunk JSON events, ArcSight CEF, and IBM QRadar LEEF are different encodings with different field-name escaping rules. A shared internal event model (timestamp, target, tool, phase, severity, signature/source, request metadata) mapped per exporter avoids leaking tool-specific field names into every downstream parser. CEF and LEEF require careful escaping of delimiters and header fields; malformed escaping either drops events or creates injection-like ambiguity in the SIEM.
- **What defenders can actually see:** the tool's `detection_risk` and `defender_visibility` metadata are estimates to guide operator awareness, not ground truth. Real detection depends on the target's logging (web server access logs, WAF logs, DNS, proxy, EDR, authentication logs), network topology, and detection rules. Reconnaissance tools generate distinctive user agents, request patterns, scan cadence, and TLS fingerprints; defenders can baseline normal crawler/asset-management traffic and alert on bursts, directory traversal probes, or unusual parameter fuzzing.
- **Audit value:** structured phase/tool logs help the engagement team prove what ran, when, against which scope, and with what result. They also support cleanup (for example identifying data written to a target) and reproducibility. Logs should avoid storing secrets or unnecessary response bodies; sensitive findings need controlled handling.
- **Limits:** normalization does not create visibility on a target with no logging or encrypted traffic it cannot inspect. Conversely, high-volume scanner noise can cause alert fatigue; tuning should focus on correlated behavior (same source probing many paths, repeated 403s followed by evasion changes, authentication attempts from unexpected origins) rather than single requests.

### 6. Operational Risks and Ethical Boundaries
Automation makes scope mistakes and runaway concurrency easier, not harder. Before running a pipeline: confirm written authorization and rules of engagement, verify the target list and exclusions, cap concurrency and request rate, choose non-destructive probes by default, protect collected evidence and credentials, and preserve stop controls. The SIEM/audit output should be treated as sensitive engagement data. The engineering patterns above improve safety and observability, but they do not establish legal authorization or replace human judgment on impact.

---

## Limitations & Future Directions

- Subprocess parsing remains coupled to upstream CLI output formats; version pinning inside Docker keeps schemas deterministic.
- WAF adaptation currently tunes concurrency and timing rather than performing semantic payload mutating evasion.
- Tag confidence/thresholds and scheduler timeouts are heuristics that need per-tool validation against real targets; false negatives (mistaking a block or crash for "nothing found") remain a risk.
- Future work could add explicit provenance/confidence schemas for tags, atomic checkpointing with completeness markers, pluggable scope resolvers, and export validation tests for CEF/LEEF escaping.

---

## References

- **ArcSight Common Event Format (CEF) Implementation Standard** & **IBM QRadar LEEF** event formats
- **MITRE ATT&CK TA0043** — *Reconnaissance* — https://attack.mitre.org/tactics/TA0043/
- **MITRE ATT&CK T1595** — *Active Scanning*
- **Microsoft Learn** — [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) (host-level telemetry complementing network logs)
- **Splunk Docs** — *Event formats and HEC JSON* (implementation reference for structured ingest)

---

## Linked Material

- [SWATH Project Architecture & Audit](/projects/swath/)
- [SWATH GitHub Repository ↗](https://github.com/SWATH-Project/SWATH---AI-Powered-Bug-Hunter)
