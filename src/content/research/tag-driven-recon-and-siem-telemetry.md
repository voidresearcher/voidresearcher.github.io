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

## Limitations & Future Directions

- Subprocess parsing remains coupled to upstream CLI output formats; version pinning inside Docker keeps schemas deterministic.
- WAF adaptation currently tunes concurrency and timing rather than performing semantic payload mutating evasion.

---

## References

- **ArcSight Common Event Format (CEF)** & **IBM QRadar LEEF** normalization specifications
- **MITRE ATT&CK TA0043** — *Reconnaissance*

---

## Linked Material

- [SWATH Project Architecture & Audit](/projects/swath/)
- [SWATH GitHub Repository ↗](https://github.com/SWATH-Project/SWATH---AI-Powered-Bug-Hunter)
